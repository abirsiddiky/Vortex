export interface QueryEvent {
  id: number;
  timestamp: string;
  domain: string;
  type: string;
  client: string;
  client_id?: string;
  protocol: string;
  status: 'allowed' | 'blocked' | 'cached' | 'forwarded' | 'authoritative' | 'error';
  rcode: string;
  latency_ms: number;
  upstream?: string;
  reason?: string;
  rule_source?: string;
  rule_id?: number;
}

export interface TopItem {
  key: string;
  count: number;
}

export interface QPSPoint {
  timestamp: number;
  queries: number;
  blocked: number;
}

export interface SystemInfo {
  uptime_seconds: number;
  num_cpu: number;
  goroutines: number;
  alloc_mb: number;
  sys_mb: number;
  go_version: string;
}

export interface FailureCounters {
  servfail: number;
  refused: number;
  upstream_timeout: number;
  upstream_failed: number;
  total: number;
}

export interface StatsSummary {
  total_queries: number;
  blocked: number;
  cached: number;
  forwarded: number;
  authoritative: number;
  errors: number;
  failures?: FailureCounters;
  blocked_pct: number;
  cache_hit_pct: number;
  avg_latency_ms: number;
  current_qps: number;
  live_qps: QPSPoint[];
  top_domains: TopItem[];
  top_blocked: TopItem[];
  top_clients: TopItem[];
  top_upstreams: TopItem[];
  query_types?: TopItem[];
  protocols?: TopItem[];
  rcodes?: TopItem[];
  dropped_events?: number;
  system: SystemInfo;
}

export interface CacheStats {
  hits: number;
  misses: number;
  stale_hits: number;
  prefetches: number;
  evictions: number;
  entries: number;
  memory_used_bytes: number;
  hit_ratio: number;
}

export interface UpstreamStats {
  id?: string;
  name: string;
  address: string;
  protocol: string;
  enabled?: boolean;
  domains?: string[];
  bootstrap_ip?: string;
  priority?: number;
  healthy: boolean;
  avg_rtt_ms: number;
  queries: number;
  won?: number;
  cancelled?: number;
  errors: number;
  last_error?: string;
  last_check?: string;
}

export interface UpstreamsState {
  upstreams: UpstreamStats[];
  fallbacks: UpstreamStats[];
  bootstrap_dns: string[];
  mode: string;
  strategy: string;
}

export interface UpstreamTestResult {
  ok: boolean;
  address: string;
  protocol: string;
  latency_ms: number;
  resolved_ip?: string;
  domains?: string[];
  error?: string;
}

export interface DashboardPayload {
  summary: StatsSummary;
  cache: CacheStats;
  upstreams: UpstreamStats[];
  filter_rules: number;
  zones: number;
}

export interface TimeSeriesBucket {
  timestamp: string;
  total_queries: number;
  blocked: number;
  cached: number;
  forwarded: number;
  authoritative: number;
  avg_latency_ms: number;
}

export interface Zone {
  id: number;
  name: string;
  type: 'primary' | 'secondary';
  view: string;
  serial: number;
  primary_ns: string;
  admin_email: string;
  refresh: number;
  retry: number;
  expire: number;
  min_ttl: number;
  master_addr?: string;
  allow_transfer?: string[];
  notify_targets?: string[];
  dnssec_enabled: boolean;
}

export interface DnsRecord {
  id: number;
  zone_id: number;
  name: string;
  type: string;
  ttl: number;
  value: string;
  priority: number;
  weight: number;
  port: number;
  disabled: boolean;
  comment?: string;
}

export interface DNSSECKey {
  id: number;
  key_tag: number;
  algorithm: number;
  flags: number;
  public_key: string;
  ds_record: string;
  active: boolean;
}

export interface Blocklist {
  id: number;
  name: string;
  url: string;
  format: string;
  list_type?: 'block' | 'allow';
  enabled: boolean;
  state?: 'idle' | 'downloading' | 'compiling' | 'ok' | 'failed' | 'disabled';
  rule_count: number;
  last_updated?: string;
  last_success_at?: string;
  last_attempt_at?: string;
  next_retry_at?: string;
  last_error?: string;
  last_error_friendly?: string;
  consec_failures?: number;
}

export interface ListRefreshResult {
  id: number;
  name: string;
  status: 'updated' | 'unchanged' | 'failed' | 'cancelled';
  rule_count: number;
  error?: string;
  error_friendly?: string;
}

export interface RefreshSummary {
  updated: number;
  unchanged: number;
  failed: number;
  results: ListRefreshResult[];
}

export interface CatalogBlocklist {
  id: string;
  name: string;
  url: string;
  format: string;
  list_type: 'block' | 'allow';
  category: 'general' | 'privacy' | 'security' | 'annoyances' | 'allowlist';
  description: string;
  homepage: string;
  recommended?: boolean;
  installed: boolean;
  blocklist_id?: number;
}

export interface ServiceDefinition {
  id: string;
  name: string;
  category: 'video' | 'social' | 'messaging' | 'gaming' | 'ai' | 'shopping';
  domain_count: number;
}

export interface BlockedServicesState {
  catalog: ServiceDefinition[];
  blocked: string[];
}

export interface DNSRewrite {
  id: number;
  domain: string;
  answer: string;
  comment?: string;
  enabled: boolean;
}

export interface FilterRule {
  id: number;
  action: 'block' | 'allow';
  pattern: string;
  match_type: 'exact' | 'wildcard' | 'regex' | 'adblock';
  group_id: number;
  comment?: string;
  enabled: boolean;
}

export interface ClientPolicy {
  id: number;
  name: string;
  identifier: string;
  group_id: number;
  filtering_enabled: boolean;
  safe_search: boolean;
  parental_categories: string[];
  blocked_services?: string[];
  custom_upstreams?: string[];
  block_mode: string;
  aaaa_policy?: string;
}

export interface ClusterNode {
  id: string;
  name: string;
  role: string;
  advertise_url: string;
  status: string;
  version: string;
  zone_count: number;
  rule_count: number;
  qps: number;
  last_seen: string;
}

export interface APIToken {
  id: number;
  name: string;
  prefix: string;
  role: string;
  expires_at?: string;
  last_used_at?: string;
  created_at: string;
}
