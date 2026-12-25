package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound  = errors.New("record not found")
	ErrConflict  = errors.New("record already exists")
	ErrProtected = errors.New("protected system record cannot be deleted")
)

// Zone represents an authoritative DNS zone (primary or secondary).
type Zone struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`                     // FQDN with trailing dot, e.g. "example.com."
	Type          string    `json:"type"`                     // "primary" or "secondary"
	View          string    `json:"view"`                     // "" (default) or split-horizon view name
	Serial        uint32    `json:"serial"`                   // SOA serial
	PrimaryNS     string    `json:"primary_ns"`               // SOA MNAME
	AdminEmail    string    `json:"admin_email"`              // SOA RNAME
	Refresh       uint32    `json:"refresh"`                  // SOA refresh
	Retry         uint32    `json:"retry"`                    // SOA retry
	Expire        uint32    `json:"expire"`                   // SOA expire
	MinTTL        uint32    `json:"min_ttl"`                  // SOA minimum/negative TTL
	MasterAddr    string    `json:"master_addr,omitempty"`    // Secondary zone upstream master IP:port
	AllowTransfer []string  `json:"allow_transfer,omitempty"` // CIDRs permitted for AXFR/IXFR
	NotifyTargets []string  `json:"notify_targets,omitempty"` // Secondary IP:port list to NOTIFY
	TSIGKeyName   string    `json:"tsig_key_name,omitempty"`  // Optional RFC 8945 TSIG key name for AXFR/IXFR/NOTIFY
	DNSSECEnabled bool      `json:"dnssec_enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Record represents a single DNS resource record within a zone.
type Record struct {
	ID        int64     `json:"id"`
	ZoneID    int64     `json:"zone_id"`
	Name      string    `json:"name"`     // FQDN with trailing dot (supports wildcard "*.example.com.")
	Type      string    `json:"type"`     // A, AAAA, CNAME, DNAME, ANAME, ALIAS, DS, MX, TXT, SRV, CAA, PTR, NS, SOA
	TTL       uint32    `json:"ttl"`
	Value     string    `json:"value"`    // Canonical RDATA text representation
	Priority  uint16    `json:"priority"` // Used for MX, SRV
	Weight    uint16    `json:"weight"`   // Used for SRV
	Port      uint16    `json:"port"`     // Used for SRV
	Disabled  bool      `json:"disabled"`
	Comment   string    `json:"comment,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ZoneChange records a record addition or deletion between two SOA serials (for IXFR).
type ZoneChange struct {
	ID         int64     `json:"id"`
	ZoneID     int64     `json:"zone_id"`
	FromSerial uint32    `json:"from_serial"`
	ToSerial   uint32    `json:"to_serial"`
	Action     string    `json:"action"` // "add" or "delete"
	RecordName string    `json:"record_name"`
	RecordType string    `json:"record_type"`
	RecordTTL  uint32    `json:"record_ttl"`
	RecordData string    `json:"record_data"`
	CreatedAt  time.Time `json:"created_at"`
}

// DNSSECKey stores a zone's ECDSA P-256 KSK/ZSK key material.
type DNSSECKey struct {
	ID         int64     `json:"id"`
	ZoneID     int64     `json:"zone_id"`
	KeyTag     uint16    `json:"key_tag"`
	Algorithm  uint8     `json:"algorithm"` // 13 = ECDSAP256SHA256
	Flags      uint16    `json:"flags"`     // 257 = KSK, 256 = ZSK
	PrivatePEM string    `json:"-"`
	PublicKey  string    `json:"public_key"` // Base64 DNSKEY public key
	DSRecord   string    `json:"ds_record"`  // Delegation Signer text
	Active     bool      `json:"active"`
	CreatedAt  time.Time `json:"created_at"`
}

// TSIGKey stores an RFC 8945 HMAC shared secret for authenticating AXFR/IXFR/NOTIFY.
type TSIGKey struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`      // Canonical lowercased FQDN, e.g. "xfr-key.example.com."
	Algorithm string    `json:"algorithm"` // e.g. "hmac-sha256.", "hmac-sha512."
	Secret    string    `json:"secret"`    // Base64-encoded HMAC secret
	CreatedAt time.Time `json:"created_at"`
}

// FilterGroup groups blocklists, allowlist subscriptions, custom rules, and clients
// in a Pi-hole-style many-to-many policy graph. Group 0 ("Default") is protected and immutable.
type FilterGroup struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// Blocklist represents a remote or local filter subscription (blocklist or allowlist).
type Blocklist struct {
	ID                int64      `json:"id"`
	Name              string     `json:"name"`
	URL               string     `json:"url"`
	Format            string     `json:"format"`                // "hosts", "domains", "adblock"
	ListType          string     `json:"list_type"`             // "block" (default) or "allow"
	GroupIDs          []int64    `json:"group_ids,omitempty"`   // Assigned filter_groups (defaults to [0])
	Enabled           bool       `json:"enabled"`
	State             string     `json:"state"`                 // "idle", "downloading", "compiling", "ok", "failed", "disabled"
	RuleCount         int        `json:"rule_count"`
	ETag              string     `json:"etag,omitempty"`
	LastModified      string     `json:"last_modified,omitempty"`
	SHA256            string     `json:"sha256,omitempty"`
	LastUpdated       *time.Time `json:"last_updated,omitempty"`
	LastSuccessAt     *time.Time `json:"last_success_at,omitempty"`
	LastAttemptAt     *time.Time `json:"last_attempt_at,omitempty"`
	NextRetryAt       *time.Time `json:"next_retry_at,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	LastErrorFriendly string     `json:"last_error_friendly,omitempty"`
	ConsecFailures    int        `json:"consec_failures,omitempty"`
	Content           string     `json:"-"` // Cached raw content for fast offline reload & cluster replication
	CreatedAt         time.Time  `json:"created_at"`
}

// DNSRewrite maps an exact domain or wildcard suffix to a synthetic IP or CNAME answer
// without requiring a full authoritative zone + SOA.
type DNSRewrite struct {
	ID        int64     `json:"id"`
	Domain    string    `json:"domain"` // exact ("app.lan") or wildcard ("*.lab.local")
	Answer    string    `json:"answer"` // IPv4, IPv6, or target hostname (CNAME)
	Comment   string    `json:"comment,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// FilterRule represents a user-defined allow/block/regex/wildcard rule.
type FilterRule struct {
	ID        int64     `json:"id"`
	Action    string    `json:"action"` // "block" or "allow"
	Pattern   string    `json:"pattern"`
	MatchType string    `json:"match_type"`          // "exact", "wildcard", "regex"
	GroupID   int64     `json:"group_id"`            // Legacy primary group (0 = Default); synced with GroupIDs[0]
	GroupIDs  []int64   `json:"group_ids,omitempty"` // Many-to-many filter_groups assignment
	Comment   string    `json:"comment,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// ClientPolicy configures per-client, CIDR, or ClientID filtering policies.
type ClientPolicy struct {
	ID                 int64     `json:"id"`
	Name               string    `json:"name"`
	Identifier         string    `json:"identifier"` // IP address, CIDR, or DNS-label ClientID
	GroupID            int64     `json:"group_id"`   // Legacy primary group; synced with GroupIDs[0]
	GroupIDs           []int64   `json:"group_ids,omitempty"`
	FilteringEnabled   bool      `json:"filtering_enabled"`
	SafeSearch         bool      `json:"safe_search"`
	ParentalCategories []string  `json:"parental_categories,omitempty"`
	BlockedServices    []string  `json:"blocked_services,omitempty"`
	BlockMode          string    `json:"block_mode,omitempty"`
	AAAAPolicy         string    `json:"aaaa_policy,omitempty"` // "", "pass", "filter-when-ipv6-down", or "always-filter"
	CustomUpstreams    []string  `json:"custom_upstreams,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// User represents an administrative API/UI user.
type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"` // "admin", "readonly"
	CreatedAt    time.Time `json:"created_at"`
}

// APIToken represents a long-lived bearer API token.
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	TokenHash  string     `json:"-"`
	Prefix     string     `json:"prefix"`
	Role       string     `json:"role"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// ClusterNode represents a member of a Vortex DNS cluster.
type ClusterNode struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Role         string    `json:"role"` // "primary" or "replica"
	AdvertiseURL string    `json:"advertise_url"`
	Status       string    `json:"status"` // "healthy", "degraded", "offline"
	Version      string    `json:"version"`
	ZoneCount    int       `json:"zone_count"`
	RuleCount    int       `json:"rule_count"`
	QPS          float64   `json:"qps"`
	LastSeen     time.Time `json:"last_seen"`
}

// TimeSeriesBucket holds aggregated query metrics per bucket (e.g., 5 minutes or 1 hour).
type TimeSeriesBucket struct {
	Timestamp     time.Time `json:"timestamp"`
	TotalQueries  uint64    `json:"total_queries"`
	Blocked       uint64    `json:"blocked"`
	Cached        uint64    `json:"cached"`
	Forwarded     uint64    `json:"forwarded"`
	Authoritative uint64    `json:"authoritative"`
	AvgLatencyMs  float64   `json:"avg_latency_ms"`
}

// ZoneStore defines the pluggable persistence contract for authoritative DNS data.
// Implementations for PostgreSQL or MySQL only need to satisfy this interface.
type ZoneStore interface {
	ListZones(ctx context.Context) ([]Zone, error)
	GetZone(ctx context.Context, id int64) (*Zone, error)
	GetZoneByName(ctx context.Context, name, view string) (*Zone, error)
	CreateZone(ctx context.Context, z *Zone) error
	UpdateZone(ctx context.Context, z *Zone) error
	DeleteZone(ctx context.Context, id int64) error

	ListRecords(ctx context.Context, zoneID int64) ([]Record, error)
	GetRecord(ctx context.Context, id int64) (*Record, error)
	CreateRecord(ctx context.Context, r *Record) error
	UpdateRecord(ctx context.Context, r *Record) error
	DeleteRecord(ctx context.Context, id int64) error
	ReplaceZoneRecords(ctx context.Context, zoneID int64, serial uint32, records []Record) error

	AppendZoneChanges(ctx context.Context, changes []ZoneChange) error
	ListZoneChangesSince(ctx context.Context, zoneID int64, fromSerial uint32) ([]ZoneChange, error)

	ListDNSSECKeys(ctx context.Context, zoneID int64) ([]DNSSECKey, error)
	SaveDNSSECKey(ctx context.Context, k *DNSSECKey) error

	ListTSIGKeys(ctx context.Context) ([]TSIGKey, error)
	GetTSIGKey(ctx context.Context, id int64) (*TSIGKey, error)
	GetTSIGKeyByName(ctx context.Context, name string) (*TSIGKey, error)
	CreateTSIGKey(ctx context.Context, k *TSIGKey) error
	DeleteTSIGKey(ctx context.Context, id int64) error
}

// ConfigStore defines persistence for filtering, groups, clients, users, cluster state, and stats history.
type ConfigStore interface {
	ListFilterGroups(ctx context.Context) ([]FilterGroup, error)
	GetFilterGroup(ctx context.Context, id int64) (*FilterGroup, error)
	CreateFilterGroup(ctx context.Context, g *FilterGroup) error
	UpdateFilterGroup(ctx context.Context, g *FilterGroup) error
	DeleteFilterGroup(ctx context.Context, id int64) error

	ListBlocklists(ctx context.Context) ([]Blocklist, error)
	GetBlocklist(ctx context.Context, id int64) (*Blocklist, error)
	CreateBlocklist(ctx context.Context, b *Blocklist) error
	UpdateBlocklist(ctx context.Context, b *Blocklist) error
	DeleteBlocklist(ctx context.Context, id int64) error

	ListFilterRules(ctx context.Context) ([]FilterRule, error)
	CreateFilterRule(ctx context.Context, r *FilterRule) error
	UpdateFilterRule(ctx context.Context, r *FilterRule) error
	DeleteFilterRule(ctx context.Context, id int64) error

	ListDNSRewrites(ctx context.Context) ([]DNSRewrite, error)
	CreateDNSRewrite(ctx context.Context, rw *DNSRewrite) error
	UpdateDNSRewrite(ctx context.Context, rw *DNSRewrite) error
	DeleteDNSRewrite(ctx context.Context, id int64) error

	ListClientPolicies(ctx context.Context) ([]ClientPolicy, error)
	CreateClientPolicy(ctx context.Context, p *ClientPolicy) error
	UpdateClientPolicy(ctx context.Context, p *ClientPolicy) error
	DeleteClientPolicy(ctx context.Context, id int64) error

	GetUserByUsername(ctx context.Context, username string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	CreateUser(ctx context.Context, u *User) error
	DeleteUser(ctx context.Context, id int64) error

	CreateAPIToken(ctx context.Context, t *APIToken) error
	GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error)
	ListAPITokens(ctx context.Context) ([]APIToken, error)
	TouchAPIToken(ctx context.Context, id int64, at time.Time) error
	DeleteAPIToken(ctx context.Context, id int64) error

	UpsertClusterNode(ctx context.Context, n *ClusterNode) error
	ListClusterNodes(ctx context.Context) ([]ClusterNode, error)

	InsertTimeSeriesBucket(ctx context.Context, b TimeSeriesBucket) error
	QueryTimeSeries(ctx context.Context, since time.Time) ([]TimeSeriesBucket, error)
	UpsertTimeSeriesRollup(ctx context.Context, granularity string, b TimeSeriesBucket) error
	QueryTimeSeriesRollup(ctx context.Context, granularity string, since time.Time) ([]TimeSeriesBucket, error)
	PruneTimeSeries(ctx context.Context, before time.Time) error

	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// Store combines ZoneStore and ConfigStore with lifecycle controls.
type Store interface {
	ZoneStore
	ConfigStore
	Ping(ctx context.Context) error
	Close() error
}
