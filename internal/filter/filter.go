package filter

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/netutil"
	"github.com/vortex-dns/vortex/internal/store"
	"github.com/vortex-dns/vortex/internal/sysmem"
)

// Action represents a filter decision.
type Action uint8

const (
	ActionAllow Action = iota
	ActionBlock
	ActionSafeSearch
	ActionRewrite
)

// Decision is the result of evaluating a DNS query against the filter engine.
type Decision struct {
	Action      Action
	Reason      string
	MatchedRule string
	RuleSource  string // "list", "rule", "parental", "rewrite", or ""
	RuleID      int64  // Matched blocklist ID, filter rule ID, or rewrite ID (0 if none)
	BlockMode   string
	RewriteTo   string          // Non-empty for Safe Search CNAME/host rewrites
	RewriteSpec *DNSRewriteSpec // Non-nil for ActionRewrite ($dnsrewrite or lightweight DNSRewrite)
}

type compiledRegex struct {
	re   *regexp.Regexp
	meta uint32
}

type compiledModRule struct {
	domain       string
	dotDomain    string
	re           *regexp.Regexp
	isAllow      bool
	important    bool
	includeTypes []uint16
	excludeTypes []uint16
	includeCIDRs []netip.Prefix
	includeIDs   map[string]struct{}
	excludeCIDRs []netip.Prefix
	excludeIDs   map[string]struct{}
	rewrite      *DNSRewriteSpec
	meta         uint32
}

type compiledRewrite struct {
	id     int64
	domain string
	answer string
}

type groupRules struct {
	allowExact         *DomainSet
	allowSuffix        *DomainSet
	blockExact         *DomainSet
	blockSuffix        *DomainSet
	importantAllow     *DomainSet
	importantBlock     *DomainSet
	allowRegex         []compiledRegex
	blockRegex         []compiledRegex
	importantAllowMods []compiledModRule
	importantBlockMods []compiledModRule
	allowMods          []compiledModRule
	blockMods          []compiledModRule
	hasAdvanced        bool
}

type compiledClient struct {
	prefix          netip.Prefix
	clientID        string
	policy          store.ClientPolicy
	groupIDs        []int64               // active filter_group IDs for overlay lookup
	groups          []*groupRules         // pre-resolved active filter_groups for this client (0 map lookups on hot path!)
	blockedServices map[string]*DomainSet // optional per-client blocked services
	customKey       string                // precomputed hash of CustomUpstreams for cache & singleflight isolation
}

// snapshot is an immutable, lock-free read view swapped atomically on reload.
type snapshot struct {
	enabled        bool
	blockMode      string
	customIPv4     net.IP
	customIPv6     net.IP
	blockTTL       uint32
	cnameCloaking  bool
	safeSearch     bool
	globalParental map[string]bool

	globalBlockedServices map[string]*DomainSet
	globalServiceIDs      []string

	defaultGroup       *groupRules // direct pointer to Default group 0 (zero map lookups for unassigned clients)
	groups             map[int64]*groupRules
	clients            []compiledClient
	clientsByID        map[string]*compiledClient
	hasCustomUpstreams bool
	hasModRules        bool

	rewritesExact   map[string]compiledRewrite
	rewritesWild    map[string]compiledRewrite
	rewriteExactSet *DomainSet
	rewriteWildSet  *DomainSet
	hasRewrites     bool

	parental map[string]*DomainSet

	totalRules int
}

// SafeSearchRewrites maps search domains to their vendor-official safe-search endpoints.
var SafeSearchRewrites = map[string]string{
	"google.com":          "forcesafesearch.google.com.",
	"www.google.com":      "forcesafesearch.google.com.",
	"bing.com":            "strict.bing.com.",
	"www.bing.com":        "strict.bing.com.",
	"youtube.com":         "restrict.youtube.com.",
	"www.youtube.com":     "restrict.youtube.com.",
	"m.youtube.com":       "restrict.youtube.com.",
	"duckduckgo.com":      "safe.duckduckgo.com.",
	"www.duckduckgo.com":  "safe.duckduckgo.com.",
}

// Curated built-in parental control category seed domains (extensible via custom rules/lists).
var builtInParentalCategories = map[string][]string{
	"adult": {
		"pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
		"youporn.com", "onlyfans.com", "chaturbate.com", "brazzers.com",
	},
	"gambling": {
		"bet365.com", "draftkings.com", "fanduel.com", "pokerstars.com",
		"888casino.com", "betway.com", "williamhill.com", "stake.com",
	},
	"social": {
		"tiktok.com", "instagram.com", "facebook.com", "snapchat.com",
		"twitter.com", "x.com", "reddit.com", "threads.net",
	},
	"gaming": {
		"roblox.com", "steampowered.com", "epicgames.com", "twitch.tv",
		"battle.net", "riotgames.com", "minecraft.net",
	},
}

// ListRefreshResult summarizes the refresh outcome for a single blocklist subscription.
type ListRefreshResult struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status"` // "updated", "unchanged", "failed", "cancelled"
	RuleCount     int    `json:"rule_count"`
	Error         string `json:"error,omitempty"`
	ErrorFriendly string `json:"error_friendly,omitempty"`
}

// RefreshSummary aggregates the outcomes of a bounded concurrent RefreshAllBlocklists run.
type RefreshSummary struct {
	Updated   int                 `json:"updated"`
	Unchanged int                 `json:"unchanged"`
	Failed    int                 `json:"failed"`
	Results   []ListRefreshResult `json:"results"`
}

// servicesOverlay is a small, immutable compiled overlay for globally blocked services.
// Swapped atomically via Engine.globalSvc so service toggles never touch the 1.29M-rule snapshot.
type servicesOverlay struct {
	sets        map[string]*DomainSet
	ids         []string
	domainTotal int
}

// customOverlay is a small, immutable compiled overlay for user-defined filter rules
// (allow/block/regex/modifiers) and lightweight DNS rewrites. Swapped atomically via
// Engine.customOv so adding/editing/deleting custom rules or rewrites applies in
// microseconds without recompiling subscribed blocklists.
type customOverlay struct {
	defaultGroup    *groupRules
	groups          map[int64]*groupRules
	hasRules        bool
	hasModRules     bool
	hasBadfilter    bool
	rewritesExact   map[string]compiledRewrite
	rewritesWild    map[string]compiledRewrite
	rewriteExactSet *DomainSet
	rewriteWildSet  *DomainSet
	hasRewrites     bool
	totalBlockRules int
}

// Engine evaluates DNS queries against blocklists, allowlists, Adblock modifiers,
// lightweight DNS rewrites, regexes, safe search, parental categories, per-client policies,
// CNAME cloaking, and HTTPS SVCB hints.
type Engine struct {
	snap      atomic.Pointer[snapshot]
	globalSvc atomic.Pointer[servicesOverlay]
	customOv  atomic.Pointer[customOverlay]
	loading   atomic.Bool // true during initial startup until first Reload swaps the compiled filter in
	svcMu     sync.Mutex  // serializes only tiny SQLite service-toggle mutations, never touches snap
	customMu  sync.Mutex  // serializes only tiny custom-rule/rewrite overlay swaps, never touches snap
	store     store.ConfigStore
	logger    *slog.Logger
	cfg       atomic.Pointer[config.FilterConfig]

	dialMu    sync.RWMutex
	dialCtxFn DialContextFunc
	outbound  *netutil.OutboundDialer
	cacheDir  string
	version   string
	retryBase time.Duration // optional test override for retry backoff

	// Per-list in-flight operation tracker (short lock ONLY for map mutations, never across I/O).
	opsMu    sync.Mutex
	opsSeq   uint64
	inflight map[int64]*listOp

	// Coalesced background reload coordinator so Disable/Delete respond in <20ms while
	// large 1.29M-rule compiles run off-request and swap atomically.
	reloadMu      sync.Mutex
	reloadRunning bool
	reloadPending bool
	reloadHooks   []func()
}

type listOp struct {
	seq    uint64
	cancel context.CancelFunc
	done   chan struct{}
}

// New creates a new Filter Engine initialized from cfg and optional store.
func New(cfg config.FilterConfig, st store.ConfigStore, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	e := &Engine{
		store:    st,
		logger:   logger,
		version:  "dev",
		inflight: make(map[int64]*listOp),
	}
	e.cfg.Store(&cfg)
	e.snap.Store(e.buildEmptySnapshot(cfg))
	e.globalSvc.Store(&servicesOverlay{})
	e.customOv.Store(&customOverlay{})
	if st != nil && cfg.Enabled {
		e.loading.Store(true)
	}
	return e
}

// IsLoading reports whether the initial filter index is still being compiled in the background.
func (e *Engine) IsLoading() bool {
	return e.loading.Load()
}

// SetLoading explicitly toggles fail-open startup mode.
func (e *Engine) SetLoading(v bool) {
	e.loading.Store(v)
}

// CancelBlocklistOp cancels any in-flight download or compile for blocklist id without blocking.
func (e *Engine) CancelBlocklistOp(id int64) bool {
	e.opsMu.Lock()
	op, ok := e.inflight[id]
	if ok {
		delete(e.inflight, id)
	}
	e.opsMu.Unlock()
	if ok && op.cancel != nil {
		op.cancel()
		return true
	}
	return false
}

// RemoveListCache deletes the on-disk cached payload for a deleted blocklist.
func (e *Engine) RemoveListCache(id int64) {
	e.removeListCache(id)
}

// TriggerReload schedules a coalesced background filter Reload without blocking HTTP handlers.
// Multiple concurrent triggers coalesce into at most one queued rebuild after the active one.
func (e *Engine) TriggerReload(onDone func()) {
	e.reloadMu.Lock()
	if onDone != nil {
		e.reloadHooks = append(e.reloadHooks, onDone)
	}
	if e.reloadRunning {
		e.reloadPending = true
		e.reloadMu.Unlock()
		return
	}
	e.reloadRunning = true
	e.reloadMu.Unlock()

	go func() {
		for {
			if err := e.Reload(context.Background()); err != nil {
				e.logger.Error("background filter reload failed", "err", err)
			}
			e.reloadMu.Lock()
			hooks := e.reloadHooks
			e.reloadHooks = nil
			again := e.reloadPending
			e.reloadPending = false
			if !again {
				e.reloadRunning = false
			}
			e.reloadMu.Unlock()

			for _, h := range hooks {
				h()
			}
			if !again {
				return
			}
		}
	}()
}

// startListOp registers a per-list cancellable context (single-flight per list ID: if a prior
// op is already running for the same list ID, it is cancelled cleanly before starting the new one).
func (e *Engine) startListOp(parent context.Context, id int64) (context.Context, func()) {
	opCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})

	e.opsMu.Lock()
	e.opsSeq++
	seq := e.opsSeq
	prev := e.inflight[id]
	e.inflight[id] = &listOp{seq: seq, cancel: cancel, done: done}
	e.opsMu.Unlock()

	if prev != nil && prev.cancel != nil {
		prev.cancel()
	}

	cleanup := func() {
		cancel()
		e.opsMu.Lock()
		if cur, ok := e.inflight[id]; ok && cur.seq == seq {
			delete(e.inflight, id)
		}
		e.opsMu.Unlock()
		close(done)
	}
	return opCtx, cleanup
}

// SetOutboundDialer attaches the shared Happy-Eyeballs OutboundDialer for list downloads.
func (e *Engine) SetOutboundDialer(d *netutil.OutboundDialer) {
	e.dialMu.Lock()
	e.outbound = d
	e.dialMu.Unlock()
}

// SetCacheDir configures the on-disk directory where last-known-good blocklist payloads are cached.
func (e *Engine) SetCacheDir(dir string) {
	e.dialMu.Lock()
	e.cacheDir = dir
	e.dialMu.Unlock()
}

// SetVersion sets the Vortex version string used in outbound HTTP User-Agent headers.
func (e *Engine) SetVersion(ver string) {
	if strings.TrimSpace(ver) == "" {
		return
	}
	e.dialMu.Lock()
	e.version = strings.TrimSpace(ver)
	e.dialMu.Unlock()
}

func (e *Engine) downloadSettings() (DialContextFunc, *netutil.OutboundDialer, string, string, time.Duration) {
	e.dialMu.RLock()
	fn := e.dialCtxFn
	ob := e.outbound
	cd := e.cacheDir
	ver := e.version
	rb := e.retryBase
	e.dialMu.RUnlock()
	if ver == "" {
		ver = "dev"
	}
	return fn, ob, cd, ver, rb
}

func (e *Engine) saveListCache(id int64, content string) error {
	_, _, dir, _, _ := e.downloadSettings()
	if dir == "" || id <= 0 || content == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	dst := filepath.Join(dir, fmt.Sprintf("list-%d.txt", id))
	f, err := os.CreateTemp(dir, fmt.Sprintf("list-%d-*.tmp", id))
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (e *Engine) listCachePath(id int64) string {
	_, _, dir, _, _ := e.downloadSettings()
	if dir == "" || id <= 0 {
		return ""
	}
	return filepath.Join(dir, fmt.Sprintf("list-%d.txt", id))
}

func (e *Engine) hasListCache(id int64) bool {
	p := e.listCachePath(id)
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && info.Size() > 0
}

func (e *Engine) loadListCache(id int64) string {
	p := e.listCachePath(id)
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func (e *Engine) removeListCache(id int64) {
	_, _, dir, _, _ := e.downloadSettings()
	if dir == "" || id <= 0 {
		return
	}
	_ = os.Remove(filepath.Join(dir, fmt.Sprintf("list-%d.txt", id)))
}

// SetBootstrapDialer configures an alternate dialer (e.g., backed by BootstrapResolver) for
// remote blocklist downloads so Vortex never self-blocks its own subscription hosts.
func (e *Engine) SetBootstrapDialer(fn DialContextFunc) {
	e.dialMu.Lock()
	e.dialCtxFn = fn
	e.dialMu.Unlock()
}

func (e *Engine) getBootstrapDialer() DialContextFunc {
	e.dialMu.RLock()
	fn := e.dialCtxFn
	e.dialMu.RUnlock()
	return fn
}

func newGroupRules(estBlock, estAllow int) *groupRules {
	if estBlock < 16 {
		estBlock = 16
	}
	if estAllow < 16 {
		estAllow = 16
	}
	return &groupRules{
		allowExact:  NewDomainSet(16),
		allowSuffix: NewDomainSet(estAllow),
		blockExact:  NewDomainSet(16),
		blockSuffix: NewDomainSet(estBlock),
	}
}

func (e *Engine) buildEmptySnapshot(cfg config.FilterConfig) *snapshot {
	def := newGroupRules(64, 64)
	s := &snapshot{
		enabled:        cfg.Enabled,
		blockMode:      cfg.BlockMode,
		customIPv4:     net.ParseIP(cfg.CustomBlockIPv4),
		customIPv6:     net.ParseIP(cfg.CustomBlockIPv6),
		blockTTL:       cfg.BlockTTL,
		cnameCloaking:  cfg.CNAMECloaking,
		safeSearch:     cfg.SafeSearch,
		globalParental: make(map[string]bool),
		defaultGroup:   def,
		groups:         map[int64]*groupRules{0: def},
		clientsByID:    make(map[string]*compiledClient),
		parental:       buildParentalSets(),
	}
	if s.blockTTL == 0 {
		s.blockTTL = 60
	}
	for _, cat := range cfg.ParentalCategories {
		s.globalParental[strings.ToLower(cat)] = true
	}
	return s
}

func buildParentalSets() map[string]*DomainSet {
	out := make(map[string]*DomainSet, len(builtInParentalCategories))
	for cat, domains := range builtInParentalCategories {
		ds := NewDomainSet(len(domains))
		for _, d := range domains {
			ds.Add(d)
		}
		out[cat] = ds
	}
	return out
}

// UpdateConfig hot-reloads filter settings and rebuilds the immutable snapshot.
func (e *Engine) UpdateConfig(ctx context.Context, cfg config.FilterConfig) error {
	e.cfg.Store(&cfg)
	return e.Reload(ctx)
}

// Reload compiles all enabled blocklists, custom rules, and client policies from storage
// and swaps the active snapshot atomically with zero query drops.
func (e *Engine) Reload(ctx context.Context) error {
	start := time.Now()
	cfg := *e.cfg.Load()
	s := e.buildEmptySnapshot(cfg)
	if e.store == nil {
		e.snap.Store(s)
		e.loading.Store(false)
		return nil
	}

	filterGroups, err := e.store.ListFilterGroups(ctx)
	if err != nil {
		return err
	}
	lists, err := e.store.ListBlocklists(ctx)
	if err != nil {
		return err
	}
	rules, err := e.store.ListFilterRules(ctx)
	if err != nil {
		return err
	}
	policies, err := e.store.ListClientPolicies(ctx)
	if err != nil {
		return err
	}
	rewrites, err := e.store.ListDNSRewrites(ctx)
	if err != nil {
		return err
	}
	var globalServiceList []string
	if rawSvc, serr := e.store.GetSetting(ctx, SettingBlockedServices); serr == nil && rawSvc != "" {
		_ = json.Unmarshal([]byte(rawSvc), &globalServiceList)
	}

	// Track which filter groups are enabled (Default group 0 defaults to enabled if absent).
	enabledGroups := make(map[int64]bool, len(filterGroups)+1)
	enabledGroups[0] = true
	for _, fg := range filterGroups {
		enabledGroups[fg.ID] = fg.Enabled
	}

	// Pass 1 (low-memory streaming): collect only $badfilter directives across enabled lists
	// and custom rules without retaining parsed domain slices for every list in memory at once.
	badfilters := make(map[string]struct{})
	for i := range lists {
		if !lists[i].Enabled {
			continue
		}
		if cachePath := e.listCachePath(lists[i].ID); cachePath != "" {
			if f, ferr := os.Open(cachePath); ferr == nil {
				scanBadfilterLines(f, lists[i].Format, badfilters)
				_ = f.Close()
				continue
			}
		}
		if lists[i].Content != "" {
			scanBadfilterLines(strings.NewReader(lists[i].Content), lists[i].Format, badfilters)
			// Migrate legacy SQLite payload to disk cache atomically so subsequent boots stream from disk.
			_ = e.saveListCache(lists[i].ID, lists[i].Content)
		}
	}
	// Also scan custom rules for Adblock $badfilter overrides.
	for _, r := range rules {
		if !r.Enabled || !strings.ContainsRune(r.Pattern, '$') {
			continue
		}
		p := ParseList(strings.NewReader(r.Pattern), "adblock")
		for _, bf := range p.BadfilterKeys {
			badfilters[bf] = struct{}{}
		}
	}

	// Pre-size per-group block/allow domain sets to avoid repeated resizing.
	estBlock := make(map[int64]int)
	estAllow := make(map[int64]int)
	for _, l := range lists {
		if !l.Enabled || l.RuleCount <= 0 {
			continue
		}
		gids := l.GroupIDs
		if len(gids) == 0 {
			gids = []int64{0}
		}
		for _, gid := range gids {
			if !enabledGroups[gid] {
				continue
			}
			if strings.EqualFold(l.ListType, "allow") {
				estAllow[gid] += l.RuleCount
			} else {
				estBlock[gid] += l.RuleCount
			}
		}
	}

	s.groups = make(map[int64]*groupRules, len(enabledGroups))
	ensureGroup := func(gid int64) *groupRules {
		if !enabledGroups[gid] {
			return nil
		}
		if gr, ok := s.groups[gid]; ok {
			return gr
		}
		gr := newGroupRules(estBlock[gid]+64, estAllow[gid]+32)
		s.groups[gid] = gr
		return gr
	}
	if enabledGroups[0] {
		s.defaultGroup = ensureGroup(0)
	} else {
		s.defaultGroup = nil
	}

	isSuppressed := func(isAllow bool, dom, rx string) bool {
		if len(badfilters) == 0 {
			return false
		}
		_, ok := badfilters[badfilterRuleKey(isAllow, dom, rx)]
		return ok
	}

	// Pass 2 (low-memory streaming): parse ONE list at a time from disk and immediately release
	// its temporary ParsedList slices before opening the next list, cutting peak RAM sharply.
	for _, l := range lists {
		if !l.Enabled {
			continue
		}
		var parsed ParsedList
		var parsedOK bool
		if cachePath := e.listCachePath(l.ID); cachePath != "" {
			if f, ferr := os.Open(cachePath); ferr == nil {
				parsed = ParseList(f, l.Format)
				_ = f.Close()
				parsedOK = true
			}
		}
		if !parsedOK && l.Content != "" {
			parsed = ParseList(strings.NewReader(l.Content), l.Format)
			parsedOK = true
		}
		if !parsedOK {
			continue
		}
		gids := l.GroupIDs
		if len(gids) == 0 {
			gids = []int64{0}
		}
		meta := PackProvenance(SourceBlocklist, l.ID)
		isAllowList := strings.EqualFold(l.ListType, "allow")

		var compiledBlkRx, compiledAllowRx []compiledRegex
		for _, rx := range parsed.BlockRegex {
			if isSuppressed(isAllowList, "", rx) {
				continue
			}
			if re, err := regexp.Compile(rx); err == nil {
				compiledBlkRx = append(compiledBlkRx, compiledRegex{re: re, meta: meta})
			}
		}
		for _, rx := range parsed.AllowRegex {
			if isSuppressed(true, "", rx) {
				continue
			}
			if re, err := regexp.Compile(rx); err == nil {
				compiledAllowRx = append(compiledAllowRx, compiledRegex{re: re, meta: meta})
			}
		}

		compiledMods := make([]compiledModRule, 0, len(parsed.ModRules))
		for _, mr := range parsed.ModRules {
			if isSuppressed(mr.IsAllow, mr.Domain, mr.Regex) {
				continue
			}
			if cm, ok := compileModRule(mr, meta); ok {
				if isAllowList && cm.rewrite == nil {
					cm.isAllow = true
				}
				compiledMods = append(compiledMods, cm)
			}
		}

		for _, gid := range gids {
			gr := ensureGroup(gid)
			if gr == nil {
				continue
			}
			if isAllowList {
				for _, d := range parsed.BlockDomains {
					if !isSuppressed(true, d, "") {
						gr.allowSuffix.AddWithMeta(d, meta)
					}
				}
				for _, d := range parsed.AllowDomains {
					if !isSuppressed(true, d, "") {
						gr.allowSuffix.AddWithMeta(d, meta)
					}
				}
				for _, d := range parsed.ImportantBlockDomains {
					if !isSuppressed(true, d, "") {
						gr.addImportantAllow(d, meta)
						s.hasModRules = true
					}
				}
				for _, d := range parsed.ImportantAllowDomains {
					if !isSuppressed(true, d, "") {
						gr.addImportantAllow(d, meta)
						s.hasModRules = true
					}
				}
				gr.allowRegex = append(gr.allowRegex, compiledBlkRx...)
				gr.allowRegex = append(gr.allowRegex, compiledAllowRx...)
			} else {
				for _, d := range parsed.BlockDomains {
					if !isSuppressed(false, d, "") {
						gr.blockSuffix.AddWithMeta(d, meta)
					}
				}
				for _, d := range parsed.AllowDomains {
					if !isSuppressed(true, d, "") {
						gr.allowSuffix.AddWithMeta(d, meta)
					}
				}
				for _, d := range parsed.ImportantBlockDomains {
					if !isSuppressed(false, d, "") {
						gr.addImportantBlock(d, meta)
						s.hasModRules = true
					}
				}
				for _, d := range parsed.ImportantAllowDomains {
					if !isSuppressed(true, d, "") {
						gr.addImportantAllow(d, meta)
						s.hasModRules = true
					}
				}
				gr.blockRegex = append(gr.blockRegex, compiledBlkRx...)
				gr.allowRegex = append(gr.allowRegex, compiledAllowRx...)
			}
			for _, cm := range compiledMods {
				gr.addModRule(cm)
				s.hasModRules = true
			}
		}
	}

	// Compile custom filter rules and lightweight DNS rewrites into a dedicated
	// incremental overlay so subsequent rule/rewrite edits swap atomically in microseconds
	// without rebuilding the heavy blocklist snapshot.
	customOv := e.buildCustomOverlay(rules, rewrites, isSuppressed)
	e.customOv.Store(customOv)

	svcSets, svcIDs, svcDomainTotal := compileServiceSets(globalServiceList)
	e.globalSvc.Store(&servicesOverlay{
		sets:        svcSets,
		ids:         svcIDs,
		domainTotal: svcDomainTotal,
	})

	for _, p := range policies {
		customKey := computeCustomUpstreamsKey(p.CustomUpstreams)
		if customKey != "" {
			s.hasCustomUpstreams = true
		}
		gids := p.GroupIDs
		if len(gids) == 0 {
			gids = []int64{p.GroupID}
		}
		activeGroups := make([]*groupRules, 0, len(gids))
		activeGroupIDs := make([]int64, 0, len(gids))
		for _, gid := range gids {
			if gr := s.groups[gid]; gr != nil {
				activeGroups = append(activeGroups, gr)
				activeGroupIDs = append(activeGroupIDs, gid)
			}
		}
		cliServices, _, _ := compileServiceSets(p.BlockedServices)
		if pfx, err := parseClientPrefix(p.Identifier); err == nil {
			s.clients = append(s.clients, compiledClient{
				prefix:          pfx,
				policy:          p,
				groupIDs:        activeGroupIDs,
				groups:          activeGroups,
				blockedServices: cliServices,
				customKey:       customKey,
			})
			continue
		}
		if id, ok := normalizeClientIDLabel(p.Identifier); ok {
			cc := compiledClient{
				clientID:        id,
				policy:          p,
				groupIDs:        activeGroupIDs,
				groups:          activeGroups,
				blockedServices: cliServices,
				customKey:       customKey,
			}
			s.clientsByID[id] = &cc
		}
	}

	total := 0
	for _, gr := range s.groups {
		total += gr.blockSuffix.Len() + gr.blockExact.Len() + len(gr.blockRegex)
	}
	s.totalRules = total
	e.snap.Store(s)
	e.loading.Store(false)

	// Reclaim temporary build slices promptly on < 2 GiB RAM devices so peak RSS stays bounded.
	if total > 100000 && sysmem.IsLowMemoryDevice() {
		runtime.GC()
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	e.logger.Info("filter index loaded",
		"rules", total+customOv.totalBlockRules+svcDomainTotal,
		"duration_ms", time.Since(start).Milliseconds(),
		"alloc_mb", float64(ms.Alloc)/(1024*1024),
		"sys_mb", float64(ms.Sys)/(1024*1024),
	)
	return nil
}

// scanBadfilterLines performs a streaming low-allocation scan extracting only $badfilter
// directives so Reload() does not need to buffer every list's parsed domain slices in RAM.
func scanBadfilterLines(r io.Reader, format string, dst map[string]struct{}) {
	if strings.EqualFold(format, "hosts") || strings.EqualFold(format, "domains") {
		return
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "badfilter") {
			continue
		}
		p := ParseList(strings.NewReader(line), format)
		for _, bf := range p.BadfilterKeys {
			dst[bf] = struct{}{}
		}
	}
}

// ReloadCustomOverlay recompiles ONLY custom filter rules and lightweight DNS rewrites
// from the store and atomically swaps the small overlay in microseconds without rebuilding
// the subscribed blocklist snapshot. If any rule uses $badfilter (which suppresses entries
// inside subscribed lists), a coalesced background full reload is also scheduled.
func (e *Engine) ReloadCustomOverlay(ctx context.Context) error {
	if e.store == nil {
		return nil
	}
	e.customMu.Lock()
	rules, err := e.store.ListFilterRules(ctx)
	if err != nil {
		e.customMu.Unlock()
		return err
	}
	rewrites, err := e.store.ListDNSRewrites(ctx)
	if err != nil {
		e.customMu.Unlock()
		return err
	}
	prev := e.customOv.Load()
	prevHadBadfilter := prev != nil && prev.hasBadfilter

	ov := e.buildCustomOverlay(rules, rewrites, nil)
	e.customOv.Store(ov)
	e.customMu.Unlock()

	if prevHadBadfilter || ov.hasBadfilter {
		e.TriggerReload(nil)
	}
	return nil
}

func (e *Engine) buildCustomOverlay(
	rules []store.FilterRule,
	rewrites []store.DNSRewrite,
	isSuppressed func(isAllow bool, dom, rx string) bool,
) *customOverlay {
	ov := &customOverlay{}
	if isSuppressed == nil {
		isSuppressed = func(bool, string, string) bool { return false }
	}

	if len(rules) > 0 {
		ov.groups = make(map[int64]*groupRules, 4)
		ensureOverlayGroup := func(gid int64) *groupRules {
			if gr, ok := ov.groups[gid]; ok {
				return gr
			}
			gr := newGroupRules(4, 4)
			ov.groups[gid] = gr
			return gr
		}
		tmpSnap := &snapshot{}
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			if strings.Contains(strings.ToLower(r.Pattern), "badfilter") {
				ov.hasBadfilter = true
			}
			e.applyCustomRule(tmpSnap, r, ensureOverlayGroup, isSuppressed)
		}
		ov.hasModRules = tmpSnap.hasModRules
		ov.defaultGroup = ov.groups[0]
		for _, gr := range ov.groups {
			ov.totalBlockRules += gr.blockSuffix.Len() + gr.blockExact.Len() + len(gr.blockRegex)
			if gr.hasAdvanced || gr.blockSuffix.Len() > 0 || gr.blockExact.Len() > 0 ||
				gr.allowSuffix.Len() > 0 || gr.allowExact.Len() > 0 ||
				len(gr.blockRegex) > 0 || len(gr.allowRegex) > 0 {
				ov.hasRules = true
			}
		}
	}

	if len(rewrites) > 0 {
		ov.rewritesExact = make(map[string]compiledRewrite, len(rewrites))
		ov.rewritesWild = make(map[string]compiledRewrite)
		ov.rewriteExactSet = NewDomainSet(len(rewrites))
		ov.rewriteWildSet = NewDomainSet(len(rewrites))
		for _, rw := range rewrites {
			if !rw.Enabled {
				continue
			}
			dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rw.Domain)), ".")
			ans := strings.TrimSpace(rw.Answer)
			if dom == "" || ans == "" {
				continue
			}
			if strings.HasPrefix(dom, "*.") {
				base := strings.TrimPrefix(dom, "*.")
				if base != "" {
					ov.rewritesWild[base] = compiledRewrite{id: rw.ID, domain: base, answer: ans}
					ov.rewriteWildSet.Add(base)
					ov.hasRewrites = true
				}
			} else {
				ov.rewritesExact[dom] = compiledRewrite{id: rw.ID, domain: dom, answer: ans}
				ov.rewriteExactSet.Add(dom)
				ov.hasRewrites = true
			}
		}
	}

	return ov
}

// BlockedServices returns the currently active globally blocked service IDs.
func (e *Engine) BlockedServices() []string {
	ov := e.globalSvc.Load()
	if ov == nil || len(ov.ids) == 0 {
		return []string{}
	}
	out := make([]string, len(ov.ids))
	copy(out, ov.ids)
	return out
}

func (e *Engine) globalServiceSets() map[string]*DomainSet {
	if ov := e.globalSvc.Load(); ov != nil {
		return ov.sets
	}
	return nil
}

// SetBlockedServices persists and atomically swaps ONLY the small blocked-services overlay
// in microseconds without rebuilding the compiled blocklist snapshot.
func (e *Engine) SetBlockedServices(ctx context.Context, ids []string) error {
	e.svcMu.Lock()
	defer e.svcMu.Unlock()

	sets, normalized, domTotal := compileServiceSets(ids)
	if normalized == nil {
		normalized = []string{}
	}
	if e.store != nil {
		raw, err := json.Marshal(normalized)
		if err != nil {
			return err
		}
		if err := e.store.SetSetting(ctx, SettingBlockedServices, string(raw)); err != nil {
			return err
		}
	}
	e.globalSvc.Store(&servicesOverlay{
		sets:        sets,
		ids:         normalized,
		domainTotal: domTotal,
	})
	return nil
}

// ToggleBlockedService idempotently blocks or unblocks a single service ID, swapping ONLY
// the incremental services overlay in microseconds without touching the blocklist index.
func (e *Engine) ToggleBlockedService(ctx context.Context, serviceID string, blocked bool) ([]string, error) {
	id := strings.ToLower(strings.TrimSpace(serviceID))
	if _, ok := serviceIndex[id]; !ok {
		return nil, fmt.Errorf("unknown service %q", serviceID)
	}

	e.svcMu.Lock()
	defer e.svcMu.Unlock()

	cur := e.globalSvc.Load()
	nextSet := make(map[string]struct{}, 16)
	if cur != nil {
		for _, existing := range cur.ids {
			nextSet[existing] = struct{}{}
		}
	}
	if blocked {
		nextSet[id] = struct{}{}
	} else {
		delete(nextSet, id)
	}
	nextIDs := make([]string, 0, len(nextSet))
	for k := range nextSet {
		nextIDs = append(nextIDs, k)
	}

	sets, normalized, domTotal := compileServiceSets(nextIDs)
	if normalized == nil {
		normalized = []string{}
	}
	if e.store != nil {
		raw, err := json.Marshal(normalized)
		if err != nil {
			return nil, err
		}
		if err := e.store.SetSetting(ctx, SettingBlockedServices, string(raw)); err != nil {
			return nil, err
		}
	}
	e.globalSvc.Store(&servicesOverlay{
		sets:        sets,
		ids:         normalized,
		domainTotal: domTotal,
	})
	out := make([]string, len(normalized))
	copy(out, normalized)
	return out, nil
}

// LoadInMemory directly installs block/allow domains into Default group 0 (for tests, benchmarks, or standalone mode).
func (e *Engine) LoadInMemory(blockDomains, allowDomains []string, blockRegex, allowRegex []string) {
	cfg := *e.cfg.Load()
	s := e.buildEmptySnapshot(cfg)
	gr := newGroupRules(len(blockDomains), len(allowDomains))
	for _, d := range blockDomains {
		gr.blockSuffix.Add(d)
	}
	for _, d := range allowDomains {
		gr.allowSuffix.Add(d)
	}
	for _, rx := range blockRegex {
		if re, err := regexp.Compile(rx); err == nil {
			gr.blockRegex = append(gr.blockRegex, compiledRegex{re: re})
		}
	}
	for _, rx := range allowRegex {
		if re, err := regexp.Compile(rx); err == nil {
			gr.allowRegex = append(gr.allowRegex, compiledRegex{re: re})
		}
	}
	s.defaultGroup = gr
	s.groups = map[int64]*groupRules{0: gr}
	s.totalRules = gr.blockSuffix.Len() + len(gr.blockRegex)
	e.snap.Store(s)
	e.loading.Store(false)
}

func (e *Engine) applyCustomRule(
	s *snapshot,
	r store.FilterRule,
	ensureGroup func(int64) *groupRules,
	isSuppressed func(isAllow bool, dom, rx string) bool,
) {
	gids := r.GroupIDs
	if len(gids) == 0 {
		gids = []int64{r.GroupID}
	}
	meta := PackProvenance(SourceFilterRule, r.ID)
	isAllow := strings.EqualFold(r.Action, "allow")
	matchType := strings.ToLower(r.MatchType)

	// Allow full Adblock modifier rules inside custom FilterRules (e.g., "||ads.com^$important,dnstype=HTTPS").
	if matchType != "regex" && (strings.ContainsRune(r.Pattern, '$') || strings.HasPrefix(r.Pattern, "||") || strings.HasPrefix(r.Pattern, "@@")) {
		parsed := ParseList(strings.NewReader(r.Pattern), "adblock")
		for _, gid := range gids {
			gr := ensureGroup(gid)
			if gr == nil {
				continue
			}
			for _, d := range parsed.ImportantAllowDomains {
				if !isSuppressed(true, d, "") {
					gr.addImportantAllow(d, meta)
					s.hasModRules = true
				}
			}
			for _, d := range parsed.ImportantBlockDomains {
				if !isSuppressed(false, d, "") {
					gr.addImportantBlock(d, meta)
					s.hasModRules = true
				}
			}
			for _, d := range parsed.AllowDomains {
				if !isSuppressed(true, d, "") {
					gr.allowSuffix.AddWithMeta(d, meta)
				}
			}
			for _, d := range parsed.BlockDomains {
				if !isSuppressed(false, d, "") {
					gr.blockSuffix.AddWithMeta(d, meta)
				}
			}
			for _, mr := range parsed.ModRules {
				if isSuppressed(mr.IsAllow, mr.Domain, mr.Regex) {
					continue
				}
				if cm, ok := compileModRule(mr, meta); ok {
					gr.addModRule(cm)
					s.hasModRules = true
				}
			}
		}
		return
	}

	var compiledRE *regexp.Regexp
	if matchType == "regex" {
		if isSuppressed(isAllow, "", r.Pattern) {
			return
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return
		}
		compiledRE = re
	} else {
		clean := cleanDomain(r.Pattern)
		if clean != "" && isSuppressed(isAllow, clean, "") {
			return
		}
	}

	for _, gid := range gids {
		gr := ensureGroup(gid)
		if gr == nil {
			continue
		}
		switch matchType {
		case "regex":
			if isAllow {
				gr.allowRegex = append(gr.allowRegex, compiledRegex{re: compiledRE, meta: meta})
			} else {
				gr.blockRegex = append(gr.blockRegex, compiledRegex{re: compiledRE, meta: meta})
			}
		case "wildcard":
			if isAllow {
				gr.allowSuffix.AddWithMeta(r.Pattern, meta)
			} else {
				gr.blockSuffix.AddWithMeta(r.Pattern, meta)
			}
		default: // exact
			if isAllow {
				gr.allowExact.AddWithMeta(r.Pattern, meta)
			} else {
				gr.blockExact.AddWithMeta(r.Pattern, meta)
			}
		}
	}
}

// retryBackoff returns the automatic retry delay after consecutive blocklist download failures:
// 1 min -> 5 min -> 15 min -> 60 min (capped at 60 min).
func retryBackoff(failures int) time.Duration {
	switch {
	case failures <= 1:
		return 1 * time.Minute
	case failures == 2:
		return 5 * time.Minute
	case failures == 3:
		return 15 * time.Minute
	default:
		return 60 * time.Minute
	}
}

// RefreshBlocklist downloads a subscription using the shared Happy-Eyeballs OutboundDialer,
// conditional ETag/If-Modified-Since headers, SHA-256 diffing, HTML/binary payload rejection,
// on-disk caching (preserving last-known-good rules on failure), and exponential retry backoff.
func (e *Engine) RefreshBlocklist(ctx context.Context, id int64) error {
	_, err := e.refreshBlocklistInternal(ctx, id, true)
	return err
}

func (e *Engine) refreshBlocklistInternal(ctx context.Context, id int64, reloadAfter bool) (ListRefreshResult, error) {
	if e.store == nil {
		return ListRefreshResult{ID: id, Status: "unchanged"}, nil
	}
	opCtx, doneOp := e.startListOp(ctx, id)
	defer doneOp()

	bl, err := e.store.GetBlocklist(opCtx, id)
	if err != nil {
		return ListRefreshResult{ID: id, Status: "failed", Error: err.Error(), ErrorFriendly: netutil.FriendlyError(err)}, err
	}
	if !bl.Enabled {
		return ListRefreshResult{ID: bl.ID, Name: bl.Name, Status: "unchanged", RuleCount: bl.RuleCount}, nil
	}

	attemptAt := time.Now().UTC()
	bl.State = "downloading"
	bl.LastAttemptAt = &attemptAt
	_ = e.store.UpdateBlocklist(opCtx, bl)

	dialFn, outbound, _, ver, retryBase := e.downloadSettings()
	dlOpts := DownloadOptions{
		ETag:         bl.ETag,
		LastModified: bl.LastModified,
		DialContext:  dialFn,
		Outbound:     outbound,
		UserAgent:    "Vortex/" + ver,
		RetryBase:    retryBase,
	}
	res, err := DownloadListWithOptions(opCtx, bl.URL, dlOpts)
	now := time.Now().UTC()
	if err != nil {
		if errors.Is(err, context.Canceled) || opCtx.Err() == context.Canceled {
			return ListRefreshResult{ID: bl.ID, Name: bl.Name, Status: "cancelled", RuleCount: bl.RuleCount}, context.Canceled
		}
		// Re-fetch latest metadata so we don't clobber a concurrent Disable/Delete!
		latest, gerr := e.store.GetBlocklist(context.Background(), id)
		if gerr != nil {
			return ListRefreshResult{ID: bl.ID, Name: bl.Name, Status: "cancelled"}, err
		}
		if !latest.Enabled {
			latest.State = "disabled"
			_ = e.store.UpdateBlocklist(context.Background(), latest)
			return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "cancelled", RuleCount: latest.RuleCount}, err
		}
		// Preserve existing Content, RuleCount, and LastSuccessAt intact!
		latest.ConsecFailures++
		nextRetry := now.Add(retryBackoff(latest.ConsecFailures))
		latest.State = "failed"
		latest.LastAttemptAt = &now
		latest.NextRetryAt = &nextRetry
		latest.LastError = err.Error()
		latest.LastErrorFriendly = netutil.FriendlyError(err)
		_ = e.store.UpdateBlocklist(context.Background(), latest)
		return ListRefreshResult{
			ID:            latest.ID,
			Name:          latest.Name,
			Status:        "failed",
			RuleCount:     latest.RuleCount,
			Error:         latest.LastError,
			ErrorFriendly: latest.LastErrorFriendly,
		}, err
	}

	// Re-check DB state before committing results (handle concurrent disable/delete).
	latest, gerr := e.store.GetBlocklist(ctx, id)
	if gerr != nil {
		return ListRefreshResult{ID: bl.ID, Name: bl.Name, Status: "cancelled"}, gerr
	}
	if !latest.Enabled {
		latest.State = "disabled"
		_ = e.store.UpdateBlocklist(context.Background(), latest)
		return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "cancelled", RuleCount: latest.RuleCount}, nil
	}

	hasExistingPayload := e.hasListCache(latest.ID) || latest.Content != ""

	// HTTP 304 Not Modified or identical SHA-256: skip re-parse and snapshot rebuild.
	if res.NotModified || (res.SHA256 != "" && latest.SHA256 == res.SHA256 && hasExistingPayload) {
		latest.ETag = firstNonEmpty(res.ETag, latest.ETag)
		latest.LastModified = firstNonEmpty(res.LastModified, latest.LastModified)
		latest.LastUpdated = &now
		latest.LastSuccessAt = &now
		latest.LastAttemptAt = &now
		latest.NextRetryAt = nil
		latest.LastError = ""
		latest.LastErrorFriendly = ""
		latest.ConsecFailures = 0
		latest.State = "ok"
		if uerr := e.store.UpdateBlocklist(ctx, latest); uerr != nil {
			return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "failed", Error: uerr.Error()}, uerr
		}
		return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "unchanged", RuleCount: latest.RuleCount}, nil
	}

	// Parse off-lock before touching SQLite or active filter snapshot.
	parsed := ParseList(strings.NewReader(res.Content), latest.Format)
	ruleCount := len(parsed.BlockDomains) + len(parsed.BlockRegex) +
		len(parsed.AllowDomains) + len(parsed.AllowRegex) +
		len(parsed.ImportantBlockDomains) + len(parsed.ImportantAllowDomains) +
		len(parsed.ModRules)
	// Reject zero-rule replacement when we already have a valid cached list (corrupt upstream guard).
	if ruleCount == 0 && hasExistingPayload {
		latest.ConsecFailures++
		nextRetry := now.Add(retryBackoff(latest.ConsecFailures))
		latest.State = "failed"
		latest.LastAttemptAt = &now
		latest.NextRetryAt = &nextRetry
		latest.LastError = "downloaded list parsed 0 rules; keeping cached version"
		latest.LastErrorFriendly = "Downloaded list was empty; keeping previous rules."
		_ = e.store.UpdateBlocklist(context.Background(), latest)
		retErr := fmt.Errorf("%w: 0 rules parsed", ErrInvalidListPayload)
		return ListRefreshResult{
			ID:            latest.ID,
			Name:          latest.Name,
			Status:        "failed",
			RuleCount:     latest.RuleCount,
			Error:         latest.LastError,
			ErrorFriendly: latest.LastErrorFriendly,
		}, retErr
	}

	// Save last-known-good payload to disk cache atomically (write-to-temp + fsync + rename).
	// When disk cache is configured, keep SQLite metadata-only (Content="") so concurrent
	// list updates never bloat vortex.db / vortex.db-wal with multi-MB text blobs!
	_, _, cacheDir, _, _ := e.downloadSettings()
	if cacheDir != "" {
		if serr := e.saveListCache(latest.ID, res.Content); serr != nil {
			return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "failed", Error: serr.Error()}, serr
		}
		latest.Content = ""
	} else {
		latest.Content = res.Content
	}
	latest.RuleCount = ruleCount
	latest.ETag = res.ETag
	latest.LastModified = res.LastModified
	latest.SHA256 = res.SHA256
	latest.LastUpdated = &now
	latest.LastSuccessAt = &now
	latest.LastAttemptAt = &now
	latest.NextRetryAt = nil
	latest.LastError = ""
	latest.LastErrorFriendly = ""
	latest.ConsecFailures = 0
	latest.State = "compiling"
	if err := e.store.UpdateBlocklist(ctx, latest); err != nil {
		return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "failed", Error: err.Error()}, err
	}

	if reloadAfter {
		if err := e.Reload(ctx); err != nil {
			return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "failed", Error: err.Error()}, err
		}
	}

	latest.State = "ok"
	_ = e.store.UpdateBlocklist(context.Background(), latest)
	return ListRefreshResult{ID: latest.ID, Name: latest.Name, Status: "updated", RuleCount: ruleCount}, nil
}

const maxRefreshWorkers = 3

// RefreshAllBlocklists updates every enabled blocklist subscription using a bounded
// worker pool (3 at a time) so one slow/failing list never blocks or fails the others.
// Rebuilds the compiled filter snapshot once at the end if any list changed.
func (e *Engine) RefreshAllBlocklists(ctx context.Context) RefreshSummary {
	var summary RefreshSummary
	if e.store == nil {
		return summary
	}
	lists, err := e.store.ListBlocklists(ctx)
	if err != nil {
		e.logger.Error("list blocklists failed", "err", err)
		return summary
	}

	var targets []store.Blocklist
	for _, l := range lists {
		if l.Enabled && l.URL != "" {
			targets = append(targets, l)
		}
	}
	if len(targets) == 0 {
		return summary
	}

	results := make([]ListRefreshResult, len(targets))
	workers := maxRefreshWorkers
	if sysmem.IsLowMemoryDevice() {
		// Cap concurrent list downloads/parses to 1 on < 2 GiB devices to avoid memory spikes.
		workers = 1
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var anyUpdated atomic.Bool

	for i, l := range targets {
		wg.Add(1)
		go func(idx int, bl store.Blocklist) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = ListRefreshResult{ID: bl.ID, Name: bl.Name, Status: "cancelled"}
				return
			}
			res, rerr := e.refreshBlocklistInternal(ctx, bl.ID, false)
			results[idx] = res
			if rerr != nil {
				e.logger.Warn("blocklist update failed", "name", bl.Name, "url", bl.URL, "err", rerr)
			} else {
				if res.Status == "updated" {
					anyUpdated.Store(true)
				}
				e.logger.Info("blocklist refreshed", "name", bl.Name, "status", res.Status, "rules", res.RuleCount)
			}
		}(i, l)
	}
	wg.Wait()

	if anyUpdated.Load() {
		if err := e.Reload(ctx); err != nil {
			e.logger.Error("filter reload after batch refresh failed", "err", err)
		}
	}

	summary.Results = results
	for _, r := range results {
		switch r.Status {
		case "updated":
			summary.Updated++
		case "unchanged":
			summary.Unchanged++
		case "failed":
			summary.Failed++
		}
	}
	return summary
}

// RetryDueBlocklists retries any enabled blocklists in failed state whose next_retry_at has passed.
func (e *Engine) RetryDueBlocklists(ctx context.Context) int {
	if e.store == nil {
		return 0
	}
	lists, err := e.store.ListBlocklists(ctx)
	if err != nil {
		return 0
	}
	now := time.Now().UTC()
	var due []int64
	for _, l := range lists {
		if !l.Enabled || l.URL == "" || l.State != "failed" || l.NextRetryAt == nil {
			continue
		}
		if !l.NextRetryAt.After(now) {
			due = append(due, l.ID)
		}
	}
	if len(due) == 0 {
		return 0
	}
	retried := 0
	anyUpdated := false
	for _, id := range due {
		if ctx.Err() != nil {
			break
		}
		res, _ := e.refreshBlocklistInternal(ctx, id, false)
		retried++
		if res.Status == "updated" {
			anyUpdated = true
		}
	}
	if anyUpdated {
		_ = e.Reload(ctx)
	}
	return retried
}

// StartAutoUpdater runs a background loop refreshing enabled blocklists on a jittered schedule
// (±15% random jitter) and automatically retrying failed subscriptions when their backoff expires.
func (e *Engine) StartAutoUpdater(ctx context.Context) {
	interval := e.cfg.Load().UpdateInterval.Duration
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	go func() {
		fullTimer := time.NewTimer(jitterDuration(interval, 0.15))
		defer fullTimer.Stop()
		retryTicker := time.NewTicker(30 * time.Second)
		defer retryTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-retryTicker.C:
				e.RetryDueBlocklists(ctx)
			case <-fullTimer.C:
				e.RefreshAllBlocklists(ctx)
				nextInterval := e.cfg.Load().UpdateInterval.Duration
				if nextInterval <= 0 {
					nextInterval = 24 * time.Hour
				}
				fullTimer.Reset(jitterDuration(nextInterval, 0.15))
			}
		}
	}()
}

func jitterDuration(base time.Duration, pct float64) time.Duration {
	if base <= 0 || pct <= 0 {
		return base
	}
	// Uniformly sample in [1-pct, 1+pct].
	factor := (1.0 - pct) + rand.Float64()*(2.0*pct)
	out := time.Duration(float64(base) * factor)
	if out <= 0 {
		return base
	}
	return out
}

// matchClient resolves the most specific client policy:
//  1. Exact ClientID label (from DoH path / DoT/DoQ SNI)
//  2. Longest-prefix IP/CIDR match (exact /32 or /128 beats subnet CIDR)
func (s *snapshot) matchClient(clientIP netip.Addr, clientID string) *compiledClient {
	if clientID != "" && len(s.clientsByID) > 0 {
		if cc, ok := s.clientsByID[clientID]; ok {
			return cc
		}
	}
	var best *compiledClient
	bestBits := -1
	if clientIP.IsValid() && len(s.clients) > 0 {
		for i := range s.clients {
			if s.clients[i].prefix.Contains(clientIP) {
				if bits := s.clients[i].prefix.Bits(); bits > bestBits {
					bestBits = bits
					best = &s.clients[i]
				}
			}
		}
	}
	return best
}

// ClientUpstreams returns the configured per-client CustomUpstreams slice and its deterministic
// cache/singleflight isolation key for (clientIP, clientID). Zero allocations on the common path
// when no client policies configure custom upstreams.
func (e *Engine) ClientUpstreams(clientIP netip.Addr, clientID string) ([]string, string) {
	s := e.snap.Load()
	if s == nil || !s.hasCustomUpstreams {
		return nil, ""
	}
	cc := s.matchClient(clientIP, clientID)
	if cc == nil || cc.customKey == "" {
		return nil, ""
	}
	return cc.policy.CustomUpstreams, cc.customKey
}

// ClientAAAAPolicy returns any per-client AAAA filtering override ("", "pass",
// "filter-when-ipv6-down", or "always-filter") with zero allocations on the hot path.
func (e *Engine) ClientAAAAPolicy(clientIP netip.Addr, clientID string) string {
	s := e.snap.Load()
	if s == nil {
		return ""
	}
	if cc := s.matchClient(clientIP, clientID); cc != nil {
		return cc.policy.AAAAPolicy
	}
	return ""
}

// Check evaluates a domain query for a client IP in the hot path (lock-free).
func (e *Engine) Check(domain string, clientIP netip.Addr) Decision {
	return e.CheckQuery(domain, 0, clientIP, "")
}

// CheckForClient evaluates a domain query using ClientID (priority) or IP/CIDR client policy.
func (e *Engine) CheckForClient(domain string, clientIP netip.Addr, clientID string) Decision {
	return e.CheckQuery(domain, 0, clientIP, clientID)
}

// CheckQuery evaluates a full DNS query (domain, qtype, clientIP, clientID) against
// lightweight DNS rewrites, $important rules, allowlists, parental categories, blocklists,
// and Adblock modifier rules ($dnstype, $client, $dnsrewrite).
func (e *Engine) CheckQuery(domain string, qtype uint16, clientIP netip.Addr, clientID string) Decision {
	if e.loading.Load() {
		return Decision{Action: ActionAllow, Reason: "filter-loading"}
	}
	s := e.snap.Load()
	if s == nil || !s.enabled {
		return Decision{Action: ActionAllow}
	}
	co := e.customOv.Load()

	var policy *store.ClientPolicy
	var activeGroups []*groupRules
	var activeGroupIDs []int64
	var clientServices map[string]*DomainSet
	if cc := s.matchClient(clientIP, clientID); cc != nil {
		policy = &cc.policy
		activeGroups = cc.groups
		activeGroupIDs = cc.groupIDs
		clientServices = cc.blockedServices
	}

	if policy != nil && !policy.FilteringEnabled {
		return Decision{Action: ActionAllow, Reason: "client_bypass"}
	}

	blockMode := s.blockMode
	if policy != nil && policy.BlockMode != "" {
		blockMode = policy.BlockMode
	}

	// 1. Safe Search check
	safeSearch := s.safeSearch
	if policy != nil && policy.SafeSearch {
		safeSearch = true
	}
	if safeSearch {
		clean := strings.TrimSuffix(strings.ToLower(domain), ".")
		if target, ok := SafeSearchRewrites[clean]; ok {
			return Decision{Action: ActionSafeSearch, Reason: "safe_search", RewriteTo: target}
		}
	}

	// 2. Lightweight DNS Rewrites (exact > longest-suffix wildcard, with CNAME loop guard).
	if co != nil && co.hasRewrites {
		if rw, ok := matchDNSRewriteMaps(co.rewritesExact, co.rewritesWild, domain); ok {
			return Decision{
				Action:      ActionRewrite,
				Reason:      "dns_rewrite",
				MatchedRule: rw.domain,
				RuleSource:  "rewrite",
				RuleID:      rw.id,
				RewriteSpec: &DNSRewriteSpec{Rcode: dns.RcodeSuccess, Value: rw.answer},
			}
		}
	} else if s.hasRewrites {
		if rw, ok := s.matchDNSRewrite(domain); ok {
			return Decision{
				Action:      ActionRewrite,
				Reason:      "dns_rewrite",
				MatchedRule: rw.domain,
				RuleSource:  "rewrite",
				RuleID:      rw.id,
				RewriteSpec: &DNSRewriteSpec{Rcode: dns.RcodeSuccess, Value: rw.answer},
			}
		}
	}

	// Fast path: unassigned client uses Default group 0 directly (zero slice allocation).
	if policy == nil {
		var cgr *groupRules
		if co != nil && co.hasRules {
			cgr = co.defaultGroup
		}
		gr := s.defaultGroup

		// $important allow
		if cgr != nil && cgr.hasAdvanced {
			if dec, matched := checkGroupImportantAllow(cgr, domain, qtype, clientIP, clientID); matched {
				return dec
			}
		}
		if gr != nil && gr.hasAdvanced {
			if dec, matched := checkGroupImportantAllow(gr, domain, qtype, clientIP, clientID); matched {
				return dec
			}
		}
		// $important block / $dnsrewrite
		if cgr != nil && cgr.hasAdvanced {
			if dec, matched := checkGroupImportantBlock(cgr, domain, qtype, clientIP, clientID, blockMode); matched {
				return dec
			}
		}
		if gr != nil && gr.hasAdvanced {
			if dec, matched := checkGroupImportantBlock(gr, domain, qtype, clientIP, clientID, blockMode); matched {
				return dec
			}
		}
		// Normal allow (custom rules + subscribed allowlists)
		if cgr != nil {
			if dec, matched := checkGroupAllow(cgr, domain, qtype, clientIP, clientID); matched {
				return dec
			}
		}
		if gr != nil {
			if dec, matched := checkGroupAllow(gr, domain, qtype, clientIP, clientID); matched {
				return dec
			}
		}
		// Parental & blocked services
		if dec, matched := checkParental(s, policy, domain, blockMode); matched {
			return dec
		}
		if dec, matched := checkBlockedServices(e.globalServiceSets(), nil, domain, blockMode); matched {
			return dec
		}
		// Normal block (custom rules + subscribed blocklists)
		if cgr != nil {
			if dec, matched := checkGroupBlock(cgr, domain, qtype, clientIP, clientID, blockMode); matched {
				return dec
			}
		}
		if gr != nil {
			if dec, matched := checkGroupBlock(gr, domain, qtype, clientIP, clientID, blockMode); matched {
				return dec
			}
		}
		return Decision{Action: ActionAllow}
	}

	// 3. $important allow rules across all active groups (highest priority).
	if co != nil && co.hasModRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil && cgr.hasAdvanced {
				if dec, matched := checkGroupImportantAllow(cgr, domain, qtype, clientIP, clientID); matched {
					return dec
				}
			}
		}
	}
	if s.hasModRules {
		for _, gr := range activeGroups {
			if gr.hasAdvanced {
				if dec, matched := checkGroupImportantAllow(gr, domain, qtype, clientIP, clientID); matched {
					return dec
				}
			}
		}
	}
	// 4. $important block / $dnsrewrite rules across all active groups (beats normal allowlists!).
	if co != nil && co.hasModRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil && cgr.hasAdvanced {
				if dec, matched := checkGroupImportantBlock(cgr, domain, qtype, clientIP, clientID, blockMode); matched {
					return dec
				}
			}
		}
	}
	if s.hasModRules {
		for _, gr := range activeGroups {
			if gr.hasAdvanced {
				if dec, matched := checkGroupImportantBlock(gr, domain, qtype, clientIP, clientID, blockMode); matched {
					return dec
				}
			}
		}
	}

	// 5. Normal allow rules across ALL of the client's active groups.
	if co != nil && co.hasRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil {
				if dec, matched := checkGroupAllow(cgr, domain, qtype, clientIP, clientID); matched {
					return dec
				}
			}
		}
	}
	for _, gr := range activeGroups {
		if dec, matched := checkGroupAllow(gr, domain, qtype, clientIP, clientID); matched {
			return dec
		}
	}

	// 6. Parental control categories & one-click Blocked Services (global + per-client)
	if dec, matched := checkParental(s, policy, domain, blockMode); matched {
		return dec
	}
	if dec, matched := checkBlockedServices(e.globalServiceSets(), clientServices, domain, blockMode); matched {
		return dec
	}

	// 7. Normal block / $dnsrewrite rules across ALL of the client's active groups.
	if co != nil && co.hasRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil {
				if dec, matched := checkGroupBlock(cgr, domain, qtype, clientIP, clientID, blockMode); matched {
					return dec
				}
			}
		}
	}
	for _, gr := range activeGroups {
		if dec, matched := checkGroupBlock(gr, domain, qtype, clientIP, clientID, blockMode); matched {
			return dec
		}
	}

	return Decision{Action: ActionAllow}
}

func checkGroupImportantAllow(gr *groupRules, domain string, qtype uint16, clientIP netip.Addr, clientID string) (Decision, bool) {
	if gr.importantAllow != nil {
		if ok, m, meta := gr.importantAllow.MatchSuffixMeta(domain); ok {
			src, id := UnpackProvenance(meta)
			return Decision{Action: ActionAllow, Reason: "important_allowlist", MatchedRule: m, RuleSource: src, RuleID: id}, true
		}
	}
	for i := range gr.importantAllowMods {
		if gr.importantAllowMods[i].matches(domain, qtype, clientIP, clientID) {
			src, id := UnpackProvenance(gr.importantAllowMods[i].meta)
			return Decision{Action: ActionAllow, Reason: "important_allowlist", MatchedRule: gr.importantAllowMods[i].domain, RuleSource: src, RuleID: id}, true
		}
	}
	return Decision{}, false
}

func checkGroupImportantBlock(gr *groupRules, domain string, qtype uint16, clientIP netip.Addr, clientID, blockMode string) (Decision, bool) {
	if gr.importantBlock != nil {
		if ok, m, meta := gr.importantBlock.MatchSuffixMeta(domain); ok {
			src, id := UnpackProvenance(meta)
			return Decision{Action: ActionBlock, Reason: "important_blocklist", MatchedRule: m, RuleSource: src, RuleID: id, BlockMode: blockMode}, true
		}
	}
	for i := range gr.importantBlockMods {
		mr := &gr.importantBlockMods[i]
		if mr.matches(domain, qtype, clientIP, clientID) {
			src, id := UnpackProvenance(mr.meta)
			if mr.rewrite != nil {
				return Decision{Action: ActionRewrite, Reason: "dnsrewrite", MatchedRule: mr.domain, RuleSource: src, RuleID: id, RewriteSpec: mr.rewrite}, true
			}
			return Decision{Action: ActionBlock, Reason: "important_blocklist", MatchedRule: mr.domain, RuleSource: src, RuleID: id, BlockMode: blockMode}, true
		}
	}
	return Decision{}, false
}

func checkGroupAllow(gr *groupRules, domain string, qtype uint16, clientIP netip.Addr, clientID string) (Decision, bool) {
	if ok, meta := gr.allowExact.MatchExactMeta(domain); ok {
		src, id := UnpackProvenance(meta)
		return Decision{Action: ActionAllow, Reason: "allowlist", MatchedRule: domain, RuleSource: src, RuleID: id}, true
	}
	if ok, m, meta := gr.allowSuffix.MatchSuffixMeta(domain); ok {
		src, id := UnpackProvenance(meta)
		return Decision{Action: ActionAllow, Reason: "allowlist", MatchedRule: m, RuleSource: src, RuleID: id}, true
	}
	for _, rx := range gr.allowRegex {
		if rx.re.MatchString(domain) {
			src, id := UnpackProvenance(rx.meta)
			return Decision{Action: ActionAllow, Reason: "allow_regex", MatchedRule: rx.re.String(), RuleSource: src, RuleID: id}, true
		}
	}
	for i := range gr.allowMods {
		if gr.allowMods[i].matches(domain, qtype, clientIP, clientID) {
			src, id := UnpackProvenance(gr.allowMods[i].meta)
			return Decision{Action: ActionAllow, Reason: "allowlist", MatchedRule: gr.allowMods[i].domain, RuleSource: src, RuleID: id}, true
		}
	}
	return Decision{}, false
}

func checkGroupBlock(gr *groupRules, domain string, qtype uint16, clientIP netip.Addr, clientID, blockMode string) (Decision, bool) {
	if ok, meta := gr.blockExact.MatchExactMeta(domain); ok {
		src, id := UnpackProvenance(meta)
		return Decision{Action: ActionBlock, Reason: "blocklist", MatchedRule: domain, RuleSource: src, RuleID: id, BlockMode: blockMode}, true
	}
	if ok, m, meta := gr.blockSuffix.MatchSuffixMeta(domain); ok {
		src, id := UnpackProvenance(meta)
		return Decision{Action: ActionBlock, Reason: "blocklist", MatchedRule: m, RuleSource: src, RuleID: id, BlockMode: blockMode}, true
	}
	for _, rx := range gr.blockRegex {
		if rx.re.MatchString(domain) {
			src, id := UnpackProvenance(rx.meta)
			return Decision{Action: ActionBlock, Reason: "block_regex", MatchedRule: rx.re.String(), RuleSource: src, RuleID: id, BlockMode: blockMode}, true
		}
	}
	for i := range gr.blockMods {
		mr := &gr.blockMods[i]
		if mr.matches(domain, qtype, clientIP, clientID) {
			src, id := UnpackProvenance(mr.meta)
			if mr.rewrite != nil {
				return Decision{Action: ActionRewrite, Reason: "dnsrewrite", MatchedRule: mr.domain, RuleSource: src, RuleID: id, RewriteSpec: mr.rewrite}, true
			}
			return Decision{Action: ActionBlock, Reason: "blocklist", MatchedRule: mr.domain, RuleSource: src, RuleID: id, BlockMode: blockMode}, true
		}
	}
	return Decision{}, false
}

func checkParental(s *snapshot, policy *store.ClientPolicy, domain, blockMode string) (Decision, bool) {
	if policy != nil && len(policy.ParentalCategories) > 0 {
		for _, cat := range policy.ParentalCategories {
			if ds, ok := s.parental[strings.ToLower(cat)]; ok {
				if matched, m := ds.MatchSuffix(domain); matched {
					return Decision{Action: ActionBlock, Reason: "parental:" + cat, MatchedRule: m, RuleSource: "parental", BlockMode: blockMode}, true
				}
			}
		}
	} else if len(s.globalParental) > 0 {
		for cat := range s.globalParental {
			if ds, ok := s.parental[cat]; ok {
				if matched, m := ds.MatchSuffix(domain); matched {
					return Decision{Action: ActionBlock, Reason: "parental:" + cat, MatchedRule: m, RuleSource: "parental", BlockMode: blockMode}, true
				}
			}
		}
	}
	return Decision{}, false
}

func checkBlockedServices(globalSvc, clientSvc map[string]*DomainSet, domain, blockMode string) (Decision, bool) {
	for svcID, ds := range clientSvc {
		if matched, m := ds.MatchSuffix(domain); matched {
			return Decision{Action: ActionBlock, Reason: "service:" + svcID, MatchedRule: m, RuleSource: "service", BlockMode: blockMode}, true
		}
	}
	for svcID, ds := range globalSvc {
		if matched, m := ds.MatchSuffix(domain); matched {
			return Decision{Action: ActionBlock, Reason: "service:" + svcID, MatchedRule: m, RuleSource: "service", BlockMode: blockMode}, true
		}
	}
	return Decision{}, false
}

// IsAllowedBytes performs a zero-allocation fast-path check on a lowercased dotted byte slice.
// Returns true iff the query is plainly allowed (not blocked and not safe-search rewritten).
func (e *Engine) IsAllowedBytes(domain []byte, clientIP netip.Addr) bool {
	return e.IsAllowedBytesForClient(domain, clientIP, "")
}

// IsAllowedBytesForClient performs a zero-allocation fast-path check for (clientIP, clientID).
func (e *Engine) IsAllowedBytesForClient(domain []byte, clientIP netip.Addr, clientID string) bool {
	if e.loading.Load() {
		return false
	}
	s := e.snap.Load()
	if s == nil || !s.enabled {
		return true
	}
	co := e.customOv.Load()

	var policy *store.ClientPolicy
	var activeGroups []*groupRules
	var activeGroupIDs []int64
	var clientServices map[string]*DomainSet
	if cc := s.matchClient(clientIP, clientID); cc != nil {
		policy = &cc.policy
		activeGroups = cc.groups
		activeGroupIDs = cc.groupIDs
		clientServices = cc.blockedServices
	}
	if policy != nil && !policy.FilteringEnabled {
		return true
	}

	// 1. Safe Search (fall back to full CheckQuery if safe search is enabled)
	if s.safeSearch || (policy != nil && policy.SafeSearch) {
		clean := domain
		if len(clean) > 0 && clean[len(clean)-1] == '.' {
			clean = clean[:len(clean)-1]
		}
		if _, ok := SafeSearchRewrites[string(clean)]; ok {
			return false
		}
	}

	// 2. Lightweight DNS rewrites (fall back to full CheckQuery only if domain matches a rewrite).
	if co != nil && co.hasRewrites {
		if co.rewriteExactSet.MatchExactBytes(domain) || co.rewriteWildSet.MatchSuffixBytes(domain) {
			return false
		}
	} else if s.hasRewrites {
		if s.rewriteExactSet.MatchExactBytes(domain) || s.rewriteWildSet.MatchSuffixBytes(domain) {
			return false
		}
	}

	// Fast path: unassigned client uses Default group 0 directly (0 allocs).
	if policy == nil {
		var cgr *groupRules
		if co != nil && co.hasRules {
			cgr = co.defaultGroup
		}
		gr := s.defaultGroup
		if cgr != nil && cgr.hasAdvanced && groupNeedsFullEvalBytes(cgr, domain) {
			return false
		}
		if gr != nil && gr.hasAdvanced && groupNeedsFullEvalBytes(gr, domain) {
			return false
		}
		if (cgr != nil && groupAllowsBytes(cgr, domain)) || (gr != nil && groupAllowsBytes(gr, domain)) {
			return true
		}
		if parentalBlocksBytes(s, nil, domain) || servicesBlockBytes(e.globalServiceSets(), nil, domain) {
			return false
		}
		if (cgr != nil && groupBlocksBytes(cgr, domain)) || (gr != nil && groupBlocksBytes(gr, domain)) {
			return false
		}
		return true
	}

	// If any active group has $important or modifier rules matching domain, defer to full CheckQuery.
	if co != nil && co.hasModRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil && cgr.hasAdvanced && groupNeedsFullEvalBytes(cgr, domain) {
				return false
			}
		}
	}
	if s.hasModRules {
		for _, gr := range activeGroups {
			if gr.hasAdvanced && groupNeedsFullEvalBytes(gr, domain) {
				return false
			}
		}
	}

	// 3. Allow rules across all active groups
	if co != nil && co.hasRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil && groupAllowsBytes(cgr, domain) {
				return true
			}
		}
	}
	for _, gr := range activeGroups {
		if groupAllowsBytes(gr, domain) {
			return true
		}
	}

	// 3. Parental categories & Blocked Services
	if parentalBlocksBytes(s, policy, domain) || servicesBlockBytes(e.globalServiceSets(), clientServices, domain) {
		return false
	}

	// 4. Block rules across all active groups
	if co != nil && co.hasRules {
		for _, gid := range activeGroupIDs {
			if cgr := co.groups[gid]; cgr != nil && groupBlocksBytes(cgr, domain) {
				return false
			}
		}
	}
	for _, gr := range activeGroups {
		if groupBlocksBytes(gr, domain) {
			return false
		}
	}
	return true
}

func groupAllowsBytes(gr *groupRules, domain []byte) bool {
	if gr.allowExact.MatchExactBytes(domain) || gr.allowSuffix.MatchSuffixBytes(domain) {
		return true
	}
	for _, rx := range gr.allowRegex {
		if rx.re.Match(domain) {
			return true
		}
	}
	return false
}

func groupBlocksBytes(gr *groupRules, domain []byte) bool {
	if gr.blockExact.MatchExactBytes(domain) || gr.blockSuffix.MatchSuffixBytes(domain) {
		return true
	}
	for _, rx := range gr.blockRegex {
		if rx.re.Match(domain) {
			return true
		}
	}
	return false
}

func parentalBlocksBytes(s *snapshot, policy *store.ClientPolicy, domain []byte) bool {
	if policy != nil && len(policy.ParentalCategories) > 0 {
		for _, cat := range policy.ParentalCategories {
			if ds, ok := s.parental[strings.ToLower(cat)]; ok && ds.MatchSuffixBytes(domain) {
				return true
			}
		}
	} else if len(s.globalParental) > 0 {
		for cat := range s.globalParental {
			if ds, ok := s.parental[cat]; ok && ds.MatchSuffixBytes(domain) {
				return true
			}
		}
	}
	return false
}

func servicesBlockBytes(globalSvc, clientSvc map[string]*DomainSet, domain []byte) bool {
	for _, ds := range clientSvc {
		if ds.MatchSuffixBytes(domain) {
			return true
		}
	}
	for _, ds := range globalSvc {
		if ds.MatchSuffixBytes(domain) {
			return true
		}
	}
	return false
}

// CheckCNAMECloaking inspects CNAME targets and HTTPS/SVCB targets/hints in an upstream response.
func (e *Engine) CheckCNAMECloaking(resp *dns.Msg, clientIP netip.Addr) Decision {
	return e.CheckCNAMECloakingForClient(resp, clientIP, "")
}

// CheckCNAMECloakingForClient inspects CNAME targets AND HTTPS/SVCB TargetName + SVCBIPv4Hint/SVCBIPv6Hint
// parameters against the filter engine (AdGuard filterHTTPSRecords defense).
func (e *Engine) CheckCNAMECloakingForClient(resp *dns.Msg, clientIP netip.Addr, clientID string) Decision {
	s := e.snap.Load()
	if s == nil || !s.enabled || !s.cnameCloaking || resp == nil {
		return Decision{Action: ActionAllow}
	}
	checkTarget := func(target, prefix string) (Decision, bool) {
		if target == "" || target == "." {
			return Decision{}, false
		}
		if dec := e.CheckQuery(target, 0, clientIP, clientID); dec.Action == ActionBlock {
			dec.Reason = prefix + dec.Reason
			return dec, true
		}
		return Decision{}, false
	}
	checkSVCBHints := func(vals []dns.SVCBKeyValue) (Decision, bool) {
		for _, kv := range vals {
			switch h := kv.(type) {
			case *dns.SVCBIPv4Hint:
				for _, ip := range h.Hint {
					if ip == nil {
						continue
					}
					if ip.IsUnspecified() {
						return Decision{Action: ActionBlock, Reason: "https_hint:unspecified_ipv4", BlockMode: s.blockMode}, true
					}
					if dec := e.CheckQuery(ip.String(), dns.TypeA, clientIP, clientID); dec.Action == ActionBlock {
						dec.Reason = "https_ipv4hint:" + dec.Reason
						return dec, true
					}
				}
			case *dns.SVCBIPv6Hint:
				for _, ip := range h.Hint {
					if ip == nil {
						continue
					}
					if ip.IsUnspecified() {
						return Decision{Action: ActionBlock, Reason: "https_hint:unspecified_ipv6", BlockMode: s.blockMode}, true
					}
					if dec := e.CheckQuery(ip.String(), dns.TypeAAAA, clientIP, clientID); dec.Action == ActionBlock {
						dec.Reason = "https_ipv6hint:" + dec.Reason
						return dec, true
					}
				}
			}
		}
		return Decision{}, false
	}

	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.CNAME:
			if dec, blocked := checkTarget(v.Target, "cname_cloaking:"); blocked {
				return dec
			}
		case *dns.HTTPS:
			if dec, blocked := checkTarget(v.Target, "https_cloaking:"); blocked {
				return dec
			}
			if dec, blocked := checkSVCBHints(v.Value); blocked {
				return dec
			}
		case *dns.SVCB:
			if dec, blocked := checkTarget(v.Target, "svcb_cloaking:"); blocked {
				return dec
			}
			if dec, blocked := checkSVCBHints(v.Value); blocked {
				return dec
			}
		}
	}
	return Decision{Action: ActionAllow}
}

// BuildBlockResponse constructs a synthetic DNS response for ActionBlock, ActionSafeSearch, or ActionRewrite.
func (e *Engine) BuildBlockResponse(req *dns.Msg, dec Decision) *dns.Msg {
	s := e.snap.Load()
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeRefused
		return resp
	}
	q := req.Question[0]

	if dec.Action == ActionSafeSearch && dec.RewriteTo != "" {
		resp.Answer = append(resp.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: s.blockTTL},
			Target: dec.RewriteTo,
		})
		return resp
	}

	if dec.Action == ActionRewrite && dec.RewriteSpec != nil {
		return buildRewriteResponse(resp, q, dec.RewriteSpec, s.blockTTL)
	}

	mode := dec.BlockMode
	if mode == "" {
		mode = s.blockMode
	}

	switch mode {
	case "nxdomain":
		resp.Rcode = dns.RcodeNameError
	case "refused":
		resp.Rcode = dns.RcodeRefused
	case "custom_ip":
		switch q.Qtype {
		case dns.TypeA:
			ip := s.customIPv4
			if ip == nil {
				ip = net.IPv4zero
			}
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: s.blockTTL},
				A:   ip.To4(),
			})
		case dns.TypeAAAA:
			ip := s.customIPv6
			if ip == nil {
				ip = net.IPv6zero
			}
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: s.blockTTL},
				AAAA: ip.To16(),
			})
		default:
			resp.Rcode = dns.RcodeSuccess
		}
	default: // "zero_ip"
		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: s.blockTTL},
				A:   net.IPv4zero,
			})
		case dns.TypeAAAA:
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: s.blockTTL},
				AAAA: net.IPv6zero,
			})
		default:
			resp.Rcode = dns.RcodeSuccess
		}
	}
	return resp
}

// RuleCount returns the number of active blocking rules loaded into memory (blocklists + services overlay).
func (e *Engine) RuleCount() int {
	total := 0
	if s := e.snap.Load(); s != nil {
		total += s.totalRules
	}
	if ov := e.globalSvc.Load(); ov != nil {
		total += ov.domainTotal
	}
	if co := e.customOv.Load(); co != nil {
		total += co.totalBlockRules
	}
	return total
}

// MemoryBytes returns the approximate RAM footprint of the compiled blocklist sets across all groups.
func (e *Engine) MemoryBytes() int64 {
	if s := e.snap.Load(); s != nil {
		var total int64
		for _, gr := range s.groups {
			total += gr.blockSuffix.MemoryBytes() + gr.allowSuffix.MemoryBytes() +
				gr.blockExact.MemoryBytes() + gr.allowExact.MemoryBytes()
		}
		return total
	}
	return 0
}

func parseClientPrefix(id string) (netip.Prefix, error) {
	if strings.Contains(id, "/") {
		return netip.ParsePrefix(id)
	}
	addr, err := netip.ParseAddr(id)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func normalizeClientIDLabel(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 63 {
		return "", false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

func computeCustomUpstreamsKey(upstreams []string) string {
	h := fnv.New64a()
	count := 0
	for _, u := range upstreams {
		s := strings.TrimSpace(u)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{'\n'})
		count++
	}
	if count == 0 {
		return ""
	}
	var sum [8]byte
	return hex.EncodeToString(h.Sum(sum[:0]))
}

func (gr *groupRules) addImportantAllow(domain string, meta uint32) {
	if gr.importantAllow == nil {
		gr.importantAllow = NewDomainSet(16)
	}
	gr.importantAllow.AddWithMeta(domain, meta)
	gr.hasAdvanced = true
}

func (gr *groupRules) addImportantBlock(domain string, meta uint32) {
	if gr.importantBlock == nil {
		gr.importantBlock = NewDomainSet(16)
	}
	gr.importantBlock.AddWithMeta(domain, meta)
	gr.hasAdvanced = true
}

func (gr *groupRules) addModRule(cm compiledModRule) {
	gr.hasAdvanced = true
	if cm.important {
		if cm.isAllow {
			gr.importantAllowMods = append(gr.importantAllowMods, cm)
		} else {
			gr.importantBlockMods = append(gr.importantBlockMods, cm)
		}
		return
	}
	if cm.isAllow {
		gr.allowMods = append(gr.allowMods, cm)
	} else {
		gr.blockMods = append(gr.blockMods, cm)
	}
}

func compileModRule(mr AdblockModRule, meta uint32) (compiledModRule, bool) {
	cm := compiledModRule{
		domain:       mr.Domain,
		dotDomain:    "." + mr.Domain,
		isAllow:      mr.IsAllow,
		important:    mr.Important,
		includeTypes: mr.IncludeTypes,
		excludeTypes: mr.ExcludeTypes,
		rewrite:      mr.Rewrite,
		meta:         meta,
	}
	if mr.Regex != "" {
		re, err := regexp.Compile(mr.Regex)
		if err != nil {
			return compiledModRule{}, false
		}
		cm.re = re
	}
	for _, c := range mr.IncludeClients {
		if pfx, err := parseClientPrefix(c); err == nil {
			cm.includeCIDRs = append(cm.includeCIDRs, pfx)
		} else if id, ok := normalizeClientIDLabel(c); ok {
			if cm.includeIDs == nil {
				cm.includeIDs = make(map[string]struct{})
			}
			cm.includeIDs[id] = struct{}{}
		}
	}
	for _, c := range mr.ExcludeClients {
		if pfx, err := parseClientPrefix(c); err == nil {
			cm.excludeCIDRs = append(cm.excludeCIDRs, pfx)
		} else if id, ok := normalizeClientIDLabel(c); ok {
			if cm.excludeIDs == nil {
				cm.excludeIDs = make(map[string]struct{})
			}
			cm.excludeIDs[id] = struct{}{}
		}
	}
	return cm, true
}

func (r *compiledModRule) matches(domain string, qtype uint16, clientIP netip.Addr, clientID string) bool {
	if r.re != nil {
		if !r.re.MatchString(domain) {
			return false
		}
	} else {
		clean := strings.TrimSuffix(strings.ToLower(domain), ".")
		if clean != r.domain && !strings.HasSuffix(clean, r.dotDomain) {
			return false
		}
	}

	if qtype != 0 {
		if len(r.includeTypes) > 0 {
			found := false
			for _, t := range r.includeTypes {
				if t == qtype {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		for _, t := range r.excludeTypes {
			if t == qtype {
				return false
			}
		}
	}

	if len(r.includeCIDRs) > 0 || len(r.includeIDs) > 0 {
		matched := false
		if clientID != "" {
			if _, ok := r.includeIDs[clientID]; ok {
				matched = true
			}
		}
		if !matched && clientIP.IsValid() {
			for _, pfx := range r.includeCIDRs {
				if pfx.Contains(clientIP) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if len(r.excludeCIDRs) > 0 || len(r.excludeIDs) > 0 {
		if clientID != "" {
			if _, ok := r.excludeIDs[clientID]; ok {
				return false
			}
		}
		if clientIP.IsValid() {
			for _, pfx := range r.excludeCIDRs {
				if pfx.Contains(clientIP) {
					return false
				}
			}
		}
	}
	return true
}

func groupNeedsFullEvalBytes(gr *groupRules, domain []byte) bool {
	if gr.importantAllow != nil && gr.importantAllow.MatchSuffixBytes(domain) {
		return true
	}
	if gr.importantBlock != nil && gr.importantBlock.MatchSuffixBytes(domain) {
		return true
	}
	if len(gr.importantAllowMods) > 0 || len(gr.importantBlockMods) > 0 || len(gr.allowMods) > 0 || len(gr.blockMods) > 0 {
		return true
	}
	return false
}

// matchDNSRewrite looks up exact or longest-suffix wildcard rewrites with CNAME loop guard (max 4 hops).
func (s *snapshot) matchDNSRewrite(domain string) (compiledRewrite, bool) {
	return matchDNSRewriteMaps(s.rewritesExact, s.rewritesWild, domain)
}

func matchDNSRewriteMaps(exact, wild map[string]compiledRewrite, domain string) (compiledRewrite, bool) {
	clean := strings.TrimSuffix(strings.ToLower(domain), ".")
	if clean == "" {
		return compiledRewrite{}, false
	}
	lookupOnce := func(d string) (compiledRewrite, bool) {
		if rw, ok := exact[d]; ok {
			return rw, true
		}
		if len(wild) == 0 {
			return compiledRewrite{}, false
		}
		cur := d
		for {
			if rw, ok := wild[cur]; ok {
				return rw, true
			}
			dot := strings.IndexByte(cur, '.')
			if dot < 0 {
				break
			}
			cur = cur[dot+1:]
		}
		return compiledRewrite{}, false
	}

	rw, ok := lookupOnce(clean)
	if !ok {
		return compiledRewrite{}, false
	}

	// Follow chained local rewrites (e.g. a.lan -> b.lan -> 10.0.0.1) with strict loop guard.
	seen := map[string]struct{}{clean: {}}
	for hop := 0; hop < 4; hop++ {
		if net.ParseIP(rw.answer) != nil {
			return rw, true
		}
		nextTarget := strings.TrimSuffix(strings.ToLower(rw.answer), ".")
		if _, loop := seen[nextTarget]; loop {
			return compiledRewrite{}, false // break rewrite CNAME loop!
		}
		seen[nextTarget] = struct{}{}
		nextRW, found := lookupOnce(nextTarget)
		if !found {
			return rw, true
		}
		rw.answer = nextRW.answer
	}
	return rw, true
}

func buildRewriteResponse(resp *dns.Msg, q dns.Question, spec *DNSRewriteSpec, ttl uint32) *dns.Msg {
	if spec.Rcode > 0 {
		resp.Rcode = spec.Rcode
		return resp
	}
	val := strings.TrimSpace(spec.Value)
	if val == "" {
		resp.Rcode = dns.RcodeSuccess
		return resp
	}
	if spec.QType == dns.TypeTXT {
		resp.Answer = append(resp.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: []string{val},
		})
		return resp
	}
	if ip := net.ParseIP(val); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
					A:   ip4,
				})
			}
			return resp
		}
		if q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY {
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: ip.To16(),
			})
		}
		return resp
	}
	// Hostname target -> synthesize CNAME.
	resp.Answer = append(resp.Answer, &dns.CNAME{
		Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
		Target: dns.Fqdn(val),
	})
	return resp
}
