package cluster

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/store"
)

const (
	HeaderNodeID    = "X-Vortex-Node-ID"
	HeaderTimestamp = "X-Vortex-Timestamp"
	HeaderSignature = "X-Vortex-Signature"
)

// ZoneBundle packages an authoritative zone together with its records for replication.
type ZoneBundle struct {
	Zone    store.Zone     `json:"zone"`
	Records []store.Record `json:"records"`
}

// ReplicationSnapshot is the signed full state exported by the primary and applied by replicas.
type ReplicationSnapshot struct {
	PrimaryID       string               `json:"primary_id"`
	GeneratedAt     time.Time            `json:"generated_at"`
	Zones           []ZoneBundle         `json:"zones"`
	Blocklists      []store.Blocklist    `json:"blocklists"`
	FilterRules     []store.FilterRule   `json:"filter_rules"`
	DNSRewrites     []store.DNSRewrite   `json:"dns_rewrites,omitempty"`
	BlockedServices []string             `json:"blocked_services"`
	Clients         []store.ClientPolicy `json:"clients"`
}

// NodeMetricsProvider provides live node metrics for cluster heartbeats.
type NodeMetricsProvider interface {
	CurrentQPS() float64
	ZoneCount() int
	RuleCount() int
}

// ReloadCallback is invoked on replicas after applying a replicated snapshot.
type ReloadCallback func(ctx context.Context) error

// Manager coordinates primary/replica cluster registration, signed HTTPS replication,
// and node liveness tracking.
type Manager struct {
	nodeCfg  config.NodeConfig
	cfg      config.ClusterConfig
	store    store.Store
	metrics  NodeMetricsProvider
	onReload ReloadCallback
	version  string
	client   *http.Client
	logger   *slog.Logger
}

// New creates a Cluster Manager.
func New(nodeCfg config.NodeConfig, cfg config.ClusterConfig, st store.Store, metrics NodeMetricsProvider, onReload ReloadCallback, version string, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	return &Manager{
		nodeCfg:  nodeCfg,
		cfg:      cfg,
		store:    st,
		metrics:  metrics,
		onReload: onReload,
		version:  version,
		client:   &http.Client{Timeout: 15 * time.Second},
		logger:   logger,
	}
}

// Sign computes an HMAC-SHA256 signature over timestamp + method + path + body.
func Sign(secret, nodeID string, ts int64, method, path string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(nodeID))
	mac.Write([]byte("\n"))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("\n"))
	mac.Write([]byte(method))
	mac.Write([]byte("\n"))
	mac.Write([]byte(path))
	mac.Write([]byte("\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyRequest validates the signed cluster request headers and replay window (5 minutes).
func (m *Manager) VerifyRequest(r *http.Request, body []byte) error {
	if !m.cfg.Enabled {
		return errors.New("clustering disabled")
	}
	nodeID := r.Header.Get(HeaderNodeID)
	tsRaw := r.Header.Get(HeaderTimestamp)
	sig := r.Header.Get(HeaderSignature)
	if nodeID == "" || tsRaw == "" || sig == "" {
		return errors.New("missing cluster auth headers")
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return errors.New("invalid cluster timestamp")
	}
	if math.Abs(float64(time.Now().Unix()-ts)) > 300 {
		return errors.New("cluster request timestamp outside replay window")
	}
	expected := Sign(m.cfg.SharedSecret, nodeID, ts, r.Method, r.URL.Path, body)
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return errors.New("invalid cluster HMAC signature")
	}
	return nil
}

// BuildSnapshot exports the primary node's complete zones, blocklists, rules, and client policies.
func (m *Manager) BuildSnapshot(ctx context.Context) (*ReplicationSnapshot, error) {
	zones, err := m.store.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	bundles := make([]ZoneBundle, 0, len(zones))
	for _, z := range zones {
		recs, err := m.store.ListRecords(ctx, z.ID)
		if err != nil {
			return nil, err
		}
		bundles = append(bundles, ZoneBundle{Zone: z, Records: recs})
	}
	lists, err := m.store.ListBlocklists(ctx)
	if err != nil {
		return nil, err
	}
	rules, err := m.store.ListFilterRules(ctx)
	if err != nil {
		return nil, err
	}
	clients, err := m.store.ListClientPolicies(ctx)
	if err != nil {
		return nil, err
	}
	rewrites, _ := m.store.ListDNSRewrites(ctx)
	blockedServices := []string{}
	if rawSvc, serr := m.store.GetSetting(ctx, "blocked_services"); serr == nil && rawSvc != "" {
		_ = json.Unmarshal([]byte(rawSvc), &blockedServices)
	}
	return &ReplicationSnapshot{
		PrimaryID:       m.nodeCfg.ID,
		GeneratedAt:     time.Now().UTC(),
		Zones:           bundles,
		Blocklists:      lists,
		FilterRules:     rules,
		DNSRewrites:     rewrites,
		BlockedServices: blockedServices,
		Clients:         clients,
	}, nil
}

// ApplySnapshot reconciles a replica's local storage with a primary snapshot and triggers hot-reload.
func (m *Manager) ApplySnapshot(ctx context.Context, snap *ReplicationSnapshot) error {
	// 1. Sync zones & records
	existingZones, err := m.store.ListZones(ctx)
	if err != nil {
		return err
	}
	existingByKey := make(map[string]store.Zone, len(existingZones))
	for _, z := range existingZones {
		existingByKey[z.Name+"|"+z.View] = z
	}
	seenZones := make(map[string]bool, len(snap.Zones))
	for _, zb := range snap.Zones {
		key := zb.Zone.Name + "|" + zb.Zone.View
		seenZones[key] = true
		cur, exists := existingByKey[key]
		if !exists {
			zCopy := zb.Zone
			zCopy.ID = 0
			if err := m.store.CreateZone(ctx, &zCopy); err != nil {
				return err
			}
			cur = zCopy
		} else {
			zCopy := zb.Zone
			zCopy.ID = cur.ID
			if err := m.store.UpdateZone(ctx, &zCopy); err != nil {
				return err
			}
		}
		if err := m.store.ReplaceZoneRecords(ctx, cur.ID, zb.Zone.Serial, zb.Records); err != nil {
			return err
		}
	}
	for key, z := range existingByKey {
		if !seenZones[key] {
			_ = m.store.DeleteZone(ctx, z.ID)
		}
	}

	// 2. Sync blocklists
	existingLists, _ := m.store.ListBlocklists(ctx)
	listByURL := make(map[string]store.Blocklist, len(existingLists))
	for _, l := range existingLists {
		listByURL[l.URL] = l
	}
	seenLists := make(map[string]bool, len(snap.Blocklists))
	for _, bl := range snap.Blocklists {
		seenLists[bl.URL] = true
		if cur, ok := listByURL[bl.URL]; ok {
			bl.ID = cur.ID
			_ = m.store.UpdateBlocklist(ctx, &bl)
		} else {
			bl.ID = 0
			_ = m.store.CreateBlocklist(ctx, &bl)
		}
	}
	for url, bl := range listByURL {
		if !seenLists[url] {
			_ = m.store.DeleteBlocklist(ctx, bl.ID)
		}
	}

	// 3. Sync custom filter rules (replace)
	existingRules, _ := m.store.ListFilterRules(ctx)
	for _, r := range existingRules {
		_ = m.store.DeleteFilterRule(ctx, r.ID)
	}
	for _, r := range snap.FilterRules {
		r.ID = 0
		_ = m.store.CreateFilterRule(ctx, &r)
	}

	// 4. Sync client policies
	existingClients, _ := m.store.ListClientPolicies(ctx)
	cliByID := make(map[string]store.ClientPolicy, len(existingClients))
	for _, c := range existingClients {
		cliByID[c.Identifier] = c
	}
	seenCli := make(map[string]bool, len(snap.Clients))
	for _, p := range snap.Clients {
		seenCli[p.Identifier] = true
		if cur, ok := cliByID[p.Identifier]; ok {
			p.ID = cur.ID
			_ = m.store.UpdateClientPolicy(ctx, &p)
		} else {
			p.ID = 0
			_ = m.store.CreateClientPolicy(ctx, &p)
		}
	}
	for ident, p := range cliByID {
		if !seenCli[ident] {
			_ = m.store.DeleteClientPolicy(ctx, p.ID)
		}
	}

	// 5. Sync lightweight DNS rewrites
	existingRewrites, _ := m.store.ListDNSRewrites(ctx)
	for _, rw := range existingRewrites {
		_ = m.store.DeleteDNSRewrite(ctx, rw.ID)
	}
	for _, rw := range snap.DNSRewrites {
		rw.ID = 0
		_ = m.store.CreateDNSRewrite(ctx, &rw)
	}

	// 6. Sync globally blocked services
	if snap.BlockedServices != nil {
		if rawSvc, err := json.Marshal(snap.BlockedServices); err == nil {
			_ = m.store.SetSetting(ctx, "blocked_services", string(rawSvc))
		}
	}

	if m.onReload != nil {
		return m.onReload(ctx)
	}
	return nil
}

// RegisterHeartbeat records a node's liveness into storage.
func (m *Manager) RegisterHeartbeat(ctx context.Context, n store.ClusterNode) error {
	n.LastSeen = time.Now().UTC()
	n.Status = "healthy"
	return m.store.UpsertClusterNode(ctx, &n)
}

// ListNodes returns all known cluster nodes with live liveness status computed from HeartbeatTimeout.
func (m *Manager) ListNodes(ctx context.Context) ([]store.ClusterNode, error) {
	// Always ensure self is up to date.
	_ = m.upsertSelf(ctx)
	nodes, err := m.store.ListClusterNodes(ctx)
	if err != nil {
		return nil, err
	}
	timeout := m.cfg.HeartbeatTimeout.Duration
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	now := time.Now().UTC()
	for i := range nodes {
		if nodes[i].ID == m.nodeCfg.ID {
			nodes[i].Status = "healthy"
			continue
		}
		age := now.Sub(nodes[i].LastSeen)
		switch {
		case age > timeout*2:
			nodes[i].Status = "offline"
		case age > timeout:
			nodes[i].Status = "degraded"
		default:
			nodes[i].Status = "healthy"
		}
	}
	return nodes, nil
}

// Start launches background cluster heartbeat / replication loops.
func (m *Manager) Start(ctx context.Context) {
	_ = m.upsertSelf(ctx)
	if !m.cfg.Enabled {
		return
	}
	interval := m.cfg.SyncInterval.Duration
	if interval <= 0 {
		interval = 15 * time.Second
	}

	go func() {
		if m.cfg.Role == "replica" {
			m.syncOnce(ctx)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = m.upsertSelf(ctx)
				if m.cfg.Role == "replica" {
					m.syncOnce(ctx)
				}
			}
		}
	}()
}

// SyncNow triggers an immediate replica sync from the primary node.
func (m *Manager) SyncNow(ctx context.Context) error {
	if !m.cfg.Enabled || m.cfg.Role != "replica" {
		return errors.New("sync is only available on enabled replica nodes")
	}
	if err := m.sendHeartbeat(ctx); err != nil {
		m.logger.Warn("cluster heartbeat failed", "err", err)
	}
	return m.pullAndApply(ctx)
}

func (m *Manager) syncOnce(ctx context.Context) {
	if err := m.sendHeartbeat(ctx); err != nil {
		m.logger.Warn("cluster heartbeat failed", "primary", m.cfg.PrimaryURL, "err", err)
	}
	if err := m.pullAndApply(ctx); err != nil {
		m.logger.Warn("cluster replication pull failed", "primary", m.cfg.PrimaryURL, "err", err)
	}
}

func (m *Manager) selfNode() store.ClusterNode {
	role := m.cfg.Role
	if role == "" {
		role = "primary"
	}
	n := store.ClusterNode{
		ID:           m.nodeCfg.ID,
		Name:         m.nodeCfg.Name,
		Role:         role,
		AdvertiseURL: m.cfg.AdvertiseURL,
		Status:       "healthy",
		Version:      m.version,
		LastSeen:     time.Now().UTC(),
	}
	if m.metrics != nil {
		n.QPS = m.metrics.CurrentQPS()
		n.ZoneCount = m.metrics.ZoneCount()
		n.RuleCount = m.metrics.RuleCount()
	}
	return n
}

func (m *Manager) upsertSelf(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	n := m.selfNode()
	return m.store.UpsertClusterNode(ctx, &n)
}

func (m *Manager) sendHeartbeat(ctx context.Context) error {
	path := "/api/v1/cluster/heartbeat"
	body, _ := json.Marshal(m.selfNode())
	req, err := m.newSignedRequest(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat HTTP %d", resp.StatusCode)
	}
	return nil
}

func (m *Manager) pullAndApply(ctx context.Context) error {
	path := "/api/v1/cluster/snapshot"
	req, err := m.newSignedRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("snapshot HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024*1024))
	if err != nil {
		return err
	}
	var snap ReplicationSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return err
	}
	return m.ApplySnapshot(ctx, &snap)
}

func (m *Manager) newSignedRequest(ctx context.Context, method, path string, body []byte) (*http.Request, error) {
	base := strings.TrimRight(m.cfg.PrimaryURL, "/")
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	sig := Sign(m.cfg.SharedSecret, m.nodeCfg.ID, ts, method, path, body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderNodeID, m.nodeCfg.ID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, sig)
	return req, nil
}
