package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration wraps time.Duration for clean YAML and JSON serialization.
type Duration struct {
	time.Duration
}

// UnmarshalYAML parses duration strings such as "5s" or "24h".
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return err
	}
	if raw == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalYAML encodes the duration as a human-readable string.
func (d Duration) MarshalYAML() (any, error) {
	return d.Duration.String(), nil
}

// UnmarshalJSON parses duration strings in JSON payloads.
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// MarshalJSON encodes the duration as a JSON string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + d.Duration.String() + `"`), nil
}

// NetworkConfig controls outbound transport and IPv6 reachability behavior.
type NetworkConfig struct {
	IPv6 string `yaml:"ipv6" json:"ipv6"` // "auto" (default), "prefer-ipv4", or "disable"
}

// Config is the root configuration for Vortex DNS Server.
type Config struct {
	Node      NodeConfig      `yaml:"node" json:"node"`
	Network   NetworkConfig   `yaml:"network" json:"network"`
	DNS       DNSConfig       `yaml:"dns" json:"dns"`
	Storage   StorageConfig   `yaml:"storage" json:"storage"`
	Cache     CacheConfig     `yaml:"cache" json:"cache"`
	Resolver  ResolverConfig  `yaml:"resolver" json:"resolver"`
	Authority AuthorityConfig `yaml:"authority" json:"authority"`
	Filter    FilterConfig    `yaml:"filter" json:"filter"`
	Security  SecurityConfig  `yaml:"security" json:"security"`
	Stats     StatsConfig     `yaml:"stats" json:"stats"`
	API       APIConfig       `yaml:"api" json:"api"`
	Cluster   ClusterConfig   `yaml:"cluster" json:"cluster"`
}

type NodeConfig struct {
	ID        string `yaml:"id" json:"id"`
	Name      string `yaml:"name" json:"name"`
	LogLevel  string `yaml:"log_level" json:"log_level"`
	LogFormat string `yaml:"log_format" json:"log_format"`
}

type DNSConfig struct {
	ListenUDP    string    `yaml:"listen_udp" json:"listen_udp"`
	ListenTCP    string    `yaml:"listen_tcp" json:"listen_tcp"`
	ServerName   string    `yaml:"server_name" json:"server_name"` // Optional FQDN for DoT/DoH/DoQ SNI/Host ClientID subdomain extraction
	AAAAPolicy   string    `yaml:"aaaa_policy" json:"aaaa_policy"` // "pass" (default), "filter-when-ipv6-down", or "always-filter"
	UDPListeners int       `yaml:"udp_listeners" json:"udp_listeners"`
	Workers      int       `yaml:"workers" json:"workers"`
	MaxInflight  int       `yaml:"max_inflight" json:"max_inflight"`
	ReadTimeout  Duration  `yaml:"read_timeout" json:"read_timeout"`
	WriteTimeout Duration  `yaml:"write_timeout" json:"write_timeout"`
	DoT          DoTConfig `yaml:"dot" json:"dot"`
	DoH          DoHConfig `yaml:"doh" json:"doh"`
	DoQ          DoQConfig `yaml:"doq" json:"doq"`
}

type DoTConfig struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Listen   string `yaml:"listen" json:"listen"`
	CertFile string `yaml:"cert_file" json:"cert_file"`
	KeyFile  string `yaml:"key_file" json:"key_file"`
}

type DoHConfig struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Listen   string `yaml:"listen" json:"listen"`
	Path     string `yaml:"path" json:"path"`
	CertFile string `yaml:"cert_file" json:"cert_file"`
	KeyFile  string `yaml:"key_file" json:"key_file"`
}

type DoQConfig struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Listen   string `yaml:"listen" json:"listen"`
	CertFile string `yaml:"cert_file" json:"cert_file"`
	KeyFile  string `yaml:"key_file" json:"key_file"`
}

type StorageConfig struct {
	Driver       string `yaml:"driver" json:"driver"`
	DSN          string `yaml:"dsn" json:"dsn"`
	MaxOpenConns int    `yaml:"max_open_conns" json:"max_open_conns"`
}

type CacheConfig struct {
	Enabled                bool    `yaml:"enabled" json:"enabled"`
	MaxMemoryMB            int     `yaml:"max_memory_mb" json:"max_memory_mb"`
	PacketCacheEnabled     bool    `yaml:"packet_cache_enabled" json:"packet_cache_enabled"`
	PacketCacheMaxMemoryMB int     `yaml:"packet_cache_max_memory_mb" json:"packet_cache_max_memory_mb"`
	MinTTL                 uint32  `yaml:"min_ttl" json:"min_ttl"`
	MaxTTL                 uint32  `yaml:"max_ttl" json:"max_ttl"`
	NegativeTTL            uint32  `yaml:"negative_ttl" json:"negative_ttl"`
	FailureTTL             uint32  `yaml:"failure_ttl" json:"failure_ttl"`
	PrefetchThreshold      float64 `yaml:"prefetch_threshold" json:"prefetch_threshold"`
	PrefetchMinHits        uint64  `yaml:"prefetch_min_hits" json:"prefetch_min_hits"`
	ServeStale             bool    `yaml:"serve_stale" json:"serve_stale"`
	StaleMaxAge            uint32  `yaml:"stale_max_age" json:"stale_max_age"`
}

type UpstreamConfig struct {
	ID          string   `yaml:"id,omitempty" json:"id,omitempty"`
	Address     string   `yaml:"address" json:"address"`
	Name        string   `yaml:"name" json:"name"`
	Protocol    string   `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	Enabled     *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Domains     []string `yaml:"domains,omitempty" json:"domains,omitempty"`
	BootstrapIP string   `yaml:"bootstrap_ip,omitempty" json:"bootstrap_ip,omitempty"`
	Priority    int      `yaml:"priority,omitempty" json:"priority,omitempty"`
}

// IsEnabled returns true when Enabled is nil (default enabled) or explicitly true.
func (u UpstreamConfig) IsEnabled() bool {
	return u.Enabled == nil || *u.Enabled
}

// ConditionalUpstreamConfig routes matching domain suffixes to dedicated upstream servers.
type ConditionalUpstreamConfig struct {
	Domains   []string         `yaml:"domains" json:"domains"`
	Upstreams []UpstreamConfig `yaml:"upstreams" json:"upstreams"`
	Priority  int              `yaml:"priority,omitempty" json:"priority,omitempty"`
	Fallback  bool             `yaml:"fallback,omitempty" json:"fallback,omitempty"`
}

type ResolverConfig struct {
	Mode                 string                      `yaml:"mode" json:"mode"`
	Strategy             string                      `yaml:"strategy" json:"strategy"`
	Upstreams            []UpstreamConfig            `yaml:"upstreams" json:"upstreams"`
	FallbackUpstreams    []UpstreamConfig            `yaml:"fallback_upstreams" json:"fallback_upstreams"`
	ConditionalUpstreams []ConditionalUpstreamConfig `yaml:"conditional_upstreams" json:"conditional_upstreams"`
	BootstrapDNS         []string                    `yaml:"bootstrap_dns" json:"bootstrap_dns"`
	Timeout              Duration                    `yaml:"timeout" json:"timeout"`
	HealthCheckInterval  Duration                    `yaml:"health_check_interval" json:"health_check_interval"`
	EDNS0UDPSize         uint16                      `yaml:"edns0_udp_size" json:"edns0_udp_size"`
	ECSEnabled           bool                        `yaml:"ecs_enabled" json:"ecs_enabled"`
	ECSIPv4Prefix        uint8                       `yaml:"ecs_ipv4_prefix" json:"ecs_ipv4_prefix"`
	ECSIPv6Prefix        uint8                       `yaml:"ecs_ipv6_prefix" json:"ecs_ipv6_prefix"`
	DNSSECValidate       bool                        `yaml:"dnssec_validate" json:"dnssec_validate"`
	Use0x20              bool                        `yaml:"use_0x20" json:"use_0x20"`
	QNAMEMinimization    bool                        `yaml:"qname_minimization" json:"qname_minimization"`
	MaxDepth             int                         `yaml:"max_depth" json:"max_depth"`
	NSCacheMaxEntries    int                         `yaml:"ns_cache_max_entries" json:"ns_cache_max_entries"`
	ServerDownMaxFails   int                         `yaml:"server_down_max_fails" json:"server_down_max_fails"`
}

type ViewConfig struct {
	Name  string   `yaml:"name" json:"name"`
	CIDRs []string `yaml:"cidrs" json:"cidrs"`
}

// TSIGKeyConfig defines a static RFC 8945 TSIG shared secret in vortex.yaml.
type TSIGKeyConfig struct {
	Name      string `yaml:"name" json:"name"`
	Algorithm string `yaml:"algorithm" json:"algorithm"`
	Secret    string `yaml:"secret" json:"secret"`
}

type AuthorityConfig struct {
	Enabled               bool            `yaml:"enabled" json:"enabled"`
	LocalZonesEnabled     bool            `yaml:"local_zones_enabled" json:"local_zones_enabled"`
	DefaultAllowTransfer  []string        `yaml:"default_allow_transfer" json:"default_allow_transfer"`
	AllowNotifyFrom       []string        `yaml:"allow_notify_from" json:"allow_notify_from"`
	DNSSECEnabled         bool            `yaml:"dnssec_enabled" json:"dnssec_enabled"`
	DNSSECSigValidity     Duration        `yaml:"dnssec_sig_validity" json:"dnssec_sig_validity"`
	DNSSECProofMode       string          `yaml:"dnssec_proof_mode" json:"dnssec_proof_mode"`             // "nsec" (default) or "nsec3"
	DNSSECNSEC3Iterations uint16          `yaml:"dnssec_nsec3_iterations" json:"dnssec_nsec3_iterations"` // RFC 9276 default: 0
	DNSSECNSEC3Salt       string          `yaml:"dnssec_nsec3_salt" json:"dnssec_nsec3_salt"`             // hex salt, empty per RFC 9276
	TSIGKeys              []TSIGKeyConfig `yaml:"tsig_keys" json:"tsig_keys"`
	Views                 []ViewConfig    `yaml:"views" json:"views"`
}

type DefaultListConfig struct {
	Name    string `yaml:"name" json:"name"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format" json:"format"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

type FilterConfig struct {
	Enabled            bool                `yaml:"enabled" json:"enabled"`
	BlockMode          string              `yaml:"block_mode" json:"block_mode"`
	CustomBlockIPv4    string              `yaml:"custom_block_ipv4" json:"custom_block_ipv4"`
	CustomBlockIPv6    string              `yaml:"custom_block_ipv6" json:"custom_block_ipv6"`
	BlockTTL           uint32              `yaml:"block_ttl" json:"block_ttl"`
	CNAMECloaking      bool                `yaml:"cname_cloaking" json:"cname_cloaking"`
	UpdateInterval     Duration            `yaml:"update_interval" json:"update_interval"`
	SafeSearch         bool                `yaml:"safe_search" json:"safe_search"`
	ParentalCategories []string            `yaml:"parental_categories" json:"parental_categories"`
	DefaultLists       []DefaultListConfig `yaml:"default_lists" json:"default_lists"`
}

type SecurityConfig struct {
	AllowCIDRs              []string `yaml:"allow_cidrs" json:"allow_cidrs"`
	DenyCIDRs               []string `yaml:"deny_cidrs" json:"deny_cidrs"`
	RateLimitQPS            float64  `yaml:"rate_limit_qps" json:"rate_limit_qps"`
	RateLimitBurst          int      `yaml:"rate_limit_burst" json:"rate_limit_burst"`
	RRLEnabled              bool     `yaml:"rrl_enabled" json:"rrl_enabled"`
	RRLResponsesPerSec      int      `yaml:"rrl_responses_per_sec" json:"rrl_responses_per_sec"`
	RRLSlip                 int      `yaml:"rrl_slip" json:"rrl_slip"`
	DNSRebindingProtection  bool     `yaml:"dns_rebinding_protection" json:"dns_rebinding_protection"`
	RebindingAllowDomains   []string `yaml:"rebinding_allow_domains" json:"rebinding_allow_domains"`
	RefuseAnyUDP            bool     `yaml:"refuse_any_udp" json:"refuse_any_udp"`
}

type StatsConfig struct {
	QueryLogSize          int    `yaml:"query_log_size" json:"query_log_size"`
	QueryLogDBPath        string `yaml:"query_log_db_path" json:"query_log_db_path"`
	QueryLogRetentionDays int    `yaml:"query_log_retention_days" json:"query_log_retention_days"`
	RetentionDays         int    `yaml:"retention_days" json:"retention_days"`
	PrometheusEnabled     bool   `yaml:"prometheus_enabled" json:"prometheus_enabled"`
}

type APITLSConfig struct {
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	CertFile         string   `yaml:"cert_file" json:"cert_file"`
	KeyFile          string   `yaml:"key_file" json:"key_file"`
	Autocert         bool     `yaml:"autocert" json:"autocert"`
	AutocertDomains  []string `yaml:"autocert_domains" json:"autocert_domains"`
	AutocertCacheDir string   `yaml:"autocert_cache_dir" json:"autocert_cache_dir"`
}

type APIConfig struct {
	Enabled              bool         `yaml:"enabled" json:"enabled"`
	Listen               string       `yaml:"listen" json:"listen"`
	TLS                  APITLSConfig `yaml:"tls" json:"tls"`
	JWTSecret            string       `yaml:"jwt_secret" json:"jwt_secret"`
	JWTTTL               Duration     `yaml:"jwt_ttl" json:"jwt_ttl"`
	DefaultAdminUser     string       `yaml:"default_admin_user" json:"default_admin_user"`
	DefaultAdminPassword string       `yaml:"default_admin_password" json:"default_admin_password"`
	CORSOrigins          []string     `yaml:"cors_origins" json:"cors_origins"`
}

type ClusterConfig struct {
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	Role             string   `yaml:"role" json:"role"`
	SharedSecret     string   `yaml:"shared_secret" json:"shared_secret"`
	AdvertiseURL     string   `yaml:"advertise_url" json:"advertise_url"`
	PrimaryURL       string   `yaml:"primary_url" json:"primary_url"`
	SyncInterval     Duration `yaml:"sync_interval" json:"sync_interval"`
	HeartbeatTimeout Duration `yaml:"heartbeat_timeout" json:"heartbeat_timeout"`
}

// Default returns a complete configuration with safe production defaults.
func Default() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "vortex-node"
	}
	return &Config{
		Node: NodeConfig{
			ID:        hostname,
			Name:      "Vortex DNS",
			LogLevel:  "info",
			LogFormat: "json",
		},
		Network: NetworkConfig{
			IPv6: "auto",
		},
		DNS: DNSConfig{
			ListenUDP:    ":5353",
			ListenTCP:    ":5353",
			AAAAPolicy:   "pass",
			UDPListeners: 0,
			Workers:      0,
			MaxInflight:  65536,
			ReadTimeout:  Duration{5 * time.Second},
			WriteTimeout: Duration{5 * time.Second},
			DoH: DoHConfig{
				Listen: ":443",
				Path:   "/dns-query",
			},
			DoT: DoTConfig{Listen: ":853"},
			DoQ: DoQConfig{Listen: ":853"},
		},
		Storage: StorageConfig{
			Driver:       "sqlite",
			DSN:          "./data/vortex.db",
			MaxOpenConns: 4,
		},
		Cache: CacheConfig{
			Enabled:                true,
			MaxMemoryMB:            128,
			PacketCacheEnabled:     true,
			PacketCacheMaxMemoryMB: 64,
			MinTTL:                 0,
			MaxTTL:                 86400,
			NegativeTTL:            300,
			FailureTTL:             30,
			PrefetchThreshold:      0.15,
			PrefetchMinHits:        3,
			ServeStale:             true,
			StaleMaxAge:            86400,
		},
		Resolver: ResolverConfig{
			Mode:     "forward",
			Strategy: "fastest",
			Upstreams: []UpstreamConfig{
				{Address: "https://1.1.1.1/dns-query", Name: "Cloudflare DoH", BootstrapIP: "1.1.1.1"},
				{Address: "tls://1.0.0.1:853", Name: "Cloudflare DoT", BootstrapIP: "1.0.0.1"},
				{Address: "https://8.8.8.8/dns-query", Name: "Google DoH", BootstrapIP: "8.8.8.8"},
				{Address: "udp://9.9.9.9:53", Name: "Quad9 UDP"},
			},
			BootstrapDNS:        []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
			Timeout:             Duration{3 * time.Second},
			HealthCheckInterval: Duration{30 * time.Second},
			EDNS0UDPSize:        1232,
			ECSEnabled:          false,
			ECSIPv4Prefix:       24,
			ECSIPv6Prefix:       56,
			DNSSECValidate:      true,
			Use0x20:             true,
			QNAMEMinimization:   true,
			MaxDepth:            16,
			NSCacheMaxEntries:   16384,
			ServerDownMaxFails:  5,
		},
		Authority: AuthorityConfig{
			Enabled:               true,
			LocalZonesEnabled:     true,
			DefaultAllowTransfer:  []string{"127.0.0.1/32", "::1/128"},
			AllowNotifyFrom:       []string{"127.0.0.1/32", "::1/128"},
			DNSSECEnabled:         true,
			DNSSECSigValidity:     Duration{720 * time.Hour},
			DNSSECProofMode:       "nsec",
			DNSSECNSEC3Iterations: 0,
			DNSSECNSEC3Salt:       "",
		},
		Filter: FilterConfig{
			Enabled:         true,
			BlockMode:       "zero_ip",
			CustomBlockIPv4: "0.0.0.0",
			CustomBlockIPv6: "::",
			BlockTTL:        60,
			CNAMECloaking:   true,
			UpdateInterval:  Duration{24 * time.Hour},
		},
		Security: SecurityConfig{
			RateLimitQPS:           100,
			RateLimitBurst:         250,
			RRLEnabled:             true,
			RRLResponsesPerSec:     20,
			RRLSlip:                2,
			DNSRebindingProtection: true,
			RebindingAllowDomains:  []string{"local", "lan", "home.arpa"},
			RefuseAnyUDP:           true,
		},
		Stats: StatsConfig{
			QueryLogSize:          50000,
			QueryLogDBPath:        "./data/querylog.db",
			QueryLogRetentionDays: 7,
			RetentionDays:         30,
			PrometheusEnabled:     true,
		},
		API: APIConfig{
			Enabled:              true,
			Listen:               ":8080",
			JWTTTL:               Duration{24 * time.Hour},
			DefaultAdminUser:     "admin",
			DefaultAdminPassword: "vortex-change-me",
			CORSOrigins:          []string{"http://localhost:4200"},
			TLS: APITLSConfig{
				AutocertCacheDir: "./data/autocert",
			},
		},
		Cluster: ClusterConfig{
			Enabled:          false,
			Role:             "primary",
			AdvertiseURL:     "http://127.0.0.1:8080",
			SyncInterval:     Duration{15 * time.Second},
			HeartbeatTimeout: Duration{45 * time.Second},
		},
	}
}

// Load reads YAML from path (if non-empty and exists), applies VORTEX_* env overrides, and validates.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read config %s: %w", path, err)
			}
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse yaml %s: %w", path, err)
			}
		}
	}
	cfg.ApplyEnv()
	if cfg.API.JWTSecret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err == nil {
			cfg.API.JWTSecret = hex.EncodeToString(b)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ApplyEnv overrides configuration values from VORTEX_* environment variables.
func (c *Config) ApplyEnv() {
	envStr("VORTEX_NODE_ID", &c.Node.ID)
	envStr("VORTEX_NODE_NAME", &c.Node.Name)
	envStr("VORTEX_LOG_LEVEL", &c.Node.LogLevel)
	envStr("VORTEX_LOG_FORMAT", &c.Node.LogFormat)
	envStr("VORTEX_NETWORK_IPV6", &c.Network.IPv6)

	envStr("VORTEX_DNS_LISTEN_UDP", &c.DNS.ListenUDP)
	envStr("VORTEX_DNS_LISTEN_TCP", &c.DNS.ListenTCP)
	envStr("VORTEX_DNS_SERVER_NAME", &c.DNS.ServerName)
	envInt("VORTEX_DNS_WORKERS", &c.DNS.Workers)
	envInt("VORTEX_DNS_MAX_INFLIGHT", &c.DNS.MaxInflight)

	envStr("VORTEX_STORAGE_DRIVER", &c.Storage.Driver)
	envStr("VORTEX_STORAGE_DSN", &c.Storage.DSN)

	envBool("VORTEX_CACHE_ENABLED", &c.Cache.Enabled)
	envInt("VORTEX_CACHE_MAX_MEMORY_MB", &c.Cache.MaxMemoryMB)
	envBool("VORTEX_CACHE_PACKET_ENABLED", &c.Cache.PacketCacheEnabled)
	envInt("VORTEX_CACHE_PACKET_MAX_MEMORY_MB", &c.Cache.PacketCacheMaxMemoryMB)

	envStr("VORTEX_RESOLVER_MODE", &c.Resolver.Mode)
	envStr("VORTEX_RESOLVER_STRATEGY", &c.Resolver.Strategy)
	envBool("VORTEX_RESOLVER_DNSSEC", &c.Resolver.DNSSECValidate)
	envBool("VORTEX_RESOLVER_0X20", &c.Resolver.Use0x20)
	envBool("VORTEX_RESOLVER_QNAME_MIN", &c.Resolver.QNAMEMinimization)

	envBool("VORTEX_FILTER_ENABLED", &c.Filter.Enabled)
	envStr("VORTEX_FILTER_BLOCK_MODE", &c.Filter.BlockMode)

	envStr("VORTEX_STATS_QUERY_LOG_DB_PATH", &c.Stats.QueryLogDBPath)
	envInt("VORTEX_STATS_QUERY_LOG_RETENTION_DAYS", &c.Stats.QueryLogRetentionDays)

	envBool("VORTEX_API_ENABLED", &c.API.Enabled)
	envStr("VORTEX_API_LISTEN", &c.API.Listen)
	envStr("VORTEX_API_JWT_SECRET", &c.API.JWTSecret)
	envStr("VORTEX_API_ADMIN_USER", &c.API.DefaultAdminUser)
	envStr("VORTEX_API_ADMIN_PASSWORD", &c.API.DefaultAdminPassword)

	envBool("VORTEX_CLUSTER_ENABLED", &c.Cluster.Enabled)
	envStr("VORTEX_CLUSTER_ROLE", &c.Cluster.Role)
	envStr("VORTEX_CLUSTER_SECRET", &c.Cluster.SharedSecret)
	envStr("VORTEX_CLUSTER_PRIMARY_URL", &c.Cluster.PrimaryURL)
	envStr("VORTEX_CLUSTER_ADVERTISE_URL", &c.Cluster.AdvertiseURL)
}

func envStr(key string, dst *string) {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		*dst = v
	}
}

func envInt(key string, dst *int) {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			*dst = parsed
		}
	}
}

func envBool(key string, dst *bool) {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if parsed, err := strconv.ParseBool(v); err == nil {
			*dst = parsed
		}
	}
}

// Validate performs strict validation on all configuration options.
func (c *Config) Validate() error {
	switch strings.ToLower(c.Node.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid node.log_level %q", c.Node.LogLevel)
	}
	switch strings.ToLower(c.Node.LogFormat) {
	case "json", "text":
	default:
		return fmt.Errorf("invalid node.log_format %q", c.Node.LogFormat)
	}
	switch strings.ToLower(strings.TrimSpace(c.Network.IPv6)) {
	case "", "auto", "prefer-ipv4", "disable":
		if strings.TrimSpace(c.Network.IPv6) == "" {
			c.Network.IPv6 = "auto"
		}
	default:
		return fmt.Errorf("invalid network.ipv6 %q (want auto, prefer-ipv4, or disable)", c.Network.IPv6)
	}
	switch strings.ToLower(strings.TrimSpace(c.DNS.AAAAPolicy)) {
	case "", "pass":
		c.DNS.AAAAPolicy = "pass"
	case "filter-when-ipv6-down", "always-filter":
		c.DNS.AAAAPolicy = strings.ToLower(strings.TrimSpace(c.DNS.AAAAPolicy))
	default:
		return fmt.Errorf("invalid dns.aaaa_policy %q (want pass, filter-when-ipv6-down, or always-filter)", c.DNS.AAAAPolicy)
	}
	if c.DNS.ListenUDP == "" && c.DNS.ListenTCP == "" && !c.DNS.DoT.Enabled && !c.DNS.DoH.Enabled && !c.DNS.DoQ.Enabled {
		return errors.New("at least one DNS listener must be configured")
	}
	if c.DNS.DoT.Enabled && (c.DNS.DoT.CertFile == "" || c.DNS.DoT.KeyFile == "") {
		return errors.New("dns.dot requires cert_file and key_file when enabled")
	}
	if c.DNS.DoQ.Enabled && (c.DNS.DoQ.CertFile == "" || c.DNS.DoQ.KeyFile == "") {
		return errors.New("dns.doq requires cert_file and key_file when enabled")
	}
	switch c.Resolver.Mode {
	case "forward", "recursive":
	default:
		return fmt.Errorf("invalid resolver.mode %q (want forward or recursive)", c.Resolver.Mode)
	}
	switch c.Resolver.Strategy {
	case "fastest", "parallel", "failover", "round_robin":
	default:
		return fmt.Errorf("invalid resolver.strategy %q", c.Resolver.Strategy)
	}
	if c.Resolver.Mode == "forward" && len(c.Resolver.Upstreams) == 0 {
		return errors.New("resolver.upstreams must not be empty when resolver.mode is forward")
	}
	for _, b := range c.Resolver.BootstrapDNS {
		if err := validateBootstrapAddr(b); err != nil {
			return fmt.Errorf("invalid resolver.bootstrap_dns %q: %w", b, err)
		}
	}
	for i, cu := range c.Resolver.ConditionalUpstreams {
		if len(cu.Domains) == 0 {
			return fmt.Errorf("resolver.conditional_upstreams[%d].domains must not be empty", i)
		}
		if len(cu.Upstreams) == 0 {
			return fmt.Errorf("resolver.conditional_upstreams[%d].upstreams must not be empty", i)
		}
	}
	if c.Resolver.EDNS0UDPSize < 512 || c.Resolver.EDNS0UDPSize > 4096 {
		return fmt.Errorf("resolver.edns0_udp_size %d out of range [512, 4096]", c.Resolver.EDNS0UDPSize)
	}
	switch c.Filter.BlockMode {
	case "zero_ip", "nxdomain", "refused", "custom_ip":
	default:
		return fmt.Errorf("invalid filter.block_mode %q", c.Filter.BlockMode)
	}
	if c.Filter.BlockMode == "custom_ip" {
		if net.ParseIP(c.Filter.CustomBlockIPv4) == nil {
			return fmt.Errorf("invalid filter.custom_block_ipv4 %q", c.Filter.CustomBlockIPv4)
		}
		if net.ParseIP(c.Filter.CustomBlockIPv6) == nil {
			return fmt.Errorf("invalid filter.custom_block_ipv6 %q", c.Filter.CustomBlockIPv6)
		}
	}
	for _, list := range [][]string{c.Security.AllowCIDRs, c.Security.DenyCIDRs, c.Authority.DefaultAllowTransfer, c.Authority.AllowNotifyFrom} {
		for _, cidr := range list {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
			}
		}
	}
	for _, view := range c.Authority.Views {
		if view.Name == "" {
			return errors.New("authority view name must not be empty")
		}
		for _, cidr := range view.CIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("invalid CIDR %q in view %q: %w", cidr, view.Name, err)
			}
		}
	}
	if c.Cache.MaxMemoryMB < 1 {
		return errors.New("cache.max_memory_mb must be >= 1")
	}
	if c.Cache.PacketCacheEnabled && c.Cache.PacketCacheMaxMemoryMB < 1 {
		return errors.New("cache.packet_cache_max_memory_mb must be >= 1 when packet cache is enabled")
	}
	if c.Cache.PrefetchThreshold < 0 || c.Cache.PrefetchThreshold > 0.5 {
		return errors.New("cache.prefetch_threshold must be between 0.0 and 0.5")
	}
	if c.Cache.FailureTTL > 300 {
		return errors.New("cache.failure_ttl must be <= 300 seconds (RFC 9520 §3.2)")
	}
	switch strings.ToLower(c.Authority.DNSSECProofMode) {
	case "", "nsec", "nsec3":
	default:
		return fmt.Errorf("invalid authority.dnssec_proof_mode %q (want nsec or nsec3)", c.Authority.DNSSECProofMode)
	}
	if c.Authority.DNSSECNSEC3Iterations > 100 {
		return fmt.Errorf("authority.dnssec_nsec3_iterations %d exceeds safe cap 100", c.Authority.DNSSECNSEC3Iterations)
	}
	if s := c.Authority.DNSSECNSEC3Salt; s != "" {
		if len(s) > 32 || len(s)%2 != 0 {
			return fmt.Errorf("authority.dnssec_nsec3_salt %q must be even-length hex <= 32 chars", s)
		}
		if _, err := hex.DecodeString(s); err != nil {
			return fmt.Errorf("invalid authority.dnssec_nsec3_salt %q: %w", s, err)
		}
	}
	if c.Stats.RetentionDays > 30 {
		c.Stats.RetentionDays = 30
	}
	if c.Stats.QueryLogRetentionDays > 30 {
		c.Stats.QueryLogRetentionDays = 30
	}
	if c.Cluster.Enabled {
		switch c.Cluster.Role {
		case "primary", "replica":
		default:
			return fmt.Errorf("invalid cluster.role %q", c.Cluster.Role)
		}
		if c.Cluster.SharedSecret == "" {
			return errors.New("cluster.shared_secret is required when clustering is enabled")
		}
		if c.Cluster.Role == "replica" && c.Cluster.PrimaryURL == "" {
			return errors.New("cluster.primary_url is required when cluster.role is replica")
		}
	}
	return nil
}

// Redacted returns a shallow copy safe for exposure over the REST API.
func (c *Config) Redacted() Config {
	cp := *c
	if cp.API.JWTSecret != "" {
		cp.API.JWTSecret = "***REDACTED***"
	}
	if cp.API.DefaultAdminPassword != "" {
		cp.API.DefaultAdminPassword = "***REDACTED***"
	}
	if cp.Cluster.SharedSecret != "" {
		cp.Cluster.SharedSecret = "***REDACTED***"
	}
	if len(cp.Authority.TSIGKeys) > 0 {
		redactedKeys := make([]TSIGKeyConfig, len(cp.Authority.TSIGKeys))
		for i, k := range cp.Authority.TSIGKeys {
			k.Secret = "***REDACTED***"
			redactedKeys[i] = k
		}
		cp.Authority.TSIGKeys = redactedKeys
	}
	return cp
}

func validateBootstrapAddr(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("bootstrap address must not be empty")
	}
	s = strings.TrimPrefix(s, "udp://")
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("must be an IP or IP:port: %w", err)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return fmt.Errorf("bootstrap host %q must be an IP literal, not a hostname", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid bootstrap port %q", port)
	}
	return nil
}
