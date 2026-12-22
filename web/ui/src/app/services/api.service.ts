import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import {
  APIToken,
  BlockedServicesState,
  Blocklist,
  CatalogBlocklist,
  ClientPolicy,
  ClusterNode,
  DNSRewrite,
  DNSSECKey,
  DashboardPayload,
  DnsRecord,
  FilterRule,
  QueryEvent,
  RefreshSummary,
  TimeSeriesBucket,
  UpstreamStats,
  UpstreamTestResult,
  UpstreamsState,
  Zone,
} from '../models/vortex.models';

@Injectable({ providedIn: 'root' })
export class ApiService {
  private readonly http = inject(HttpClient);
  private readonly base = '/api/v1';

  getSummary() {
    return this.http.get<DashboardPayload>(`${this.base}/stats/summary`);
  }

  getHistory(window: '24h' | '7d' | '30d' | '1y') {
    return this.http.get<TimeSeriesBucket[]>(`${this.base}/stats/history`, {
      params: { window },
    });
  }

  getUpstreams() {
    return this.http.get<UpstreamStats[]>(`${this.base}/stats/upstreams`);
  }
  listUpstreamsState() {
    return this.http.get<UpstreamsState>(`${this.base}/upstreams`);
  }
  createUpstream(payload: { name: string; address: string; enabled?: boolean; bootstrap_ip?: string }) {
    return this.http.post<{ upstream: UpstreamStats; state: UpstreamsState }>(`${this.base}/upstreams`, payload);
  }
  patchUpstream(id: string, patch: { name?: string; address?: string; enabled?: boolean; bootstrap_ip?: string }) {
    return this.http.patch<UpstreamsState>(`${this.base}/upstreams/${encodeURIComponent(id)}`, patch);
  }
  deleteUpstream(id: string) {
    return this.http.delete<UpstreamsState>(`${this.base}/upstreams/${encodeURIComponent(id)}`);
  }
  testUpstream(address: string) {
    return this.http.post<UpstreamTestResult>(`${this.base}/upstreams/test`, { address });
  }
  setBootstrapDNS(servers: string[]) {
    return this.http.put<UpstreamsState>(`${this.base}/upstreams/bootstrap`, { servers });
  }
  setFallbackUpstreams(lines: string[]) {
    return this.http.put<UpstreamsState>(`${this.base}/upstreams/fallback`, { lines });
  }
  bulkSetUpstreams(lines: string[]) {
    return this.http.put<UpstreamsState>(`${this.base}/upstreams/bulk`, { lines });
  }

  flushCache(domain = '') {
    return this.http.post<{ flushed_entries: number }>(`${this.base}/cache/flush`, { domain });
  }

  getQueryLog(filters: {
    search?: string;
    status?: string;
    client?: string;
    type?: string;
    before_id?: number;
    limit?: number;
  }) {
    let params = new HttpParams();
    if (filters.search) params = params.set('search', filters.search);
    if (filters.status) params = params.set('status', filters.status);
    if (filters.client) params = params.set('client', filters.client);
    if (filters.type) params = params.set('type', filters.type);
    if (filters.before_id) params = params.set('before_id', String(filters.before_id));
    if (filters.limit) params = params.set('limit', String(filters.limit));
    return this.http.get<QueryEvent[]>(`${this.base}/querylog`, { params, observe: 'response' });
  }

  // Zones & Records
  listZones() {
    return this.http.get<Zone[]>(`${this.base}/zones`);
  }
  createZone(z: Partial<Zone>) {
    return this.http.post<Zone>(`${this.base}/zones`, z);
  }
  deleteZone(id: number) {
    return this.http.delete(`${this.base}/zones/${id}`);
  }
  listRecords(zoneId: number) {
    return this.http.get<DnsRecord[]>(`${this.base}/zones/${zoneId}/records`);
  }
  createRecord(zoneId: number, rec: Partial<DnsRecord>) {
    return this.http.post<DnsRecord>(`${this.base}/zones/${zoneId}/records`, rec);
  }
  deleteRecord(zoneId: number, recId: number) {
    return this.http.delete(`${this.base}/zones/${zoneId}/records/${recId}`);
  }
  exportZone(zoneId: number) {
    return this.http.get(`${this.base}/zones/${zoneId}/export`, { responseType: 'text' });
  }
  importZone(origin: string, view: string, content: string) {
    let params = new HttpParams().set('origin', origin);
    if (view) params = params.set('view', view);
    return this.http.post<{ zone: Zone; imported_records: number }>(`${this.base}/zones/import`, content, {
      params,
      headers: { 'Content-Type': 'text/plain' },
    });
  }
  getZoneDNSSEC(zoneId: number) {
    return this.http.get<DNSSECKey[]>(`${this.base}/zones/${zoneId}/dnssec`);
  }

  // Filtering
  listBlocklists() {
    return this.http.get<Blocklist[]>(`${this.base}/filter/lists`);
  }
  createBlocklist(b: Partial<Blocklist>) {
    return this.http.post<Blocklist>(`${this.base}/filter/lists`, b);
  }
  updateBlocklist(id: number, b: Partial<Blocklist>) {
    return this.http.put<Blocklist>(`${this.base}/filter/lists/${id}`, b);
  }
  deleteBlocklist(id: number) {
    return this.http.delete(`${this.base}/filter/lists/${id}`);
  }
  refreshBlocklist(id: number) {
    return this.http.post<Blocklist>(`${this.base}/filter/lists/${id}/refresh`, {});
  }
  refreshAllBlocklists() {
    return this.http.post<RefreshSummary>(`${this.base}/filter/lists/refresh`, {});
  }
  listFilterRules() {
    return this.http.get<FilterRule[]>(`${this.base}/filter/rules`);
  }
  createFilterRule(r: Partial<FilterRule>) {
    return this.http.post<FilterRule>(`${this.base}/filter/rules`, r);
  }
  deleteFilterRule(id: number) {
    return this.http.delete(`${this.base}/filter/rules/${id}`);
  }
  getFilterStatus() {
    return this.http.get<{ rule_count: number; memory_bytes: number }>(`${this.base}/filter/status`);
  }
  getBlocklistCatalog() {
    return this.http.get<CatalogBlocklist[]>(`${this.base}/filter/catalog`);
  }
  subscribeCatalogList(id: string) {
    return this.http.post<Blocklist>(`${this.base}/filter/catalog/${encodeURIComponent(id)}`, {});
  }
  getBlockedServices() {
    return this.http.get<BlockedServicesState>(`${this.base}/filter/services`);
  }
  setBlockedServices(blocked: string[]) {
    return this.http.put<BlockedServicesState>(`${this.base}/filter/services`, { blocked });
  }
  toggleBlockedService(id: string, blocked: boolean) {
    return this.http.put<BlockedServicesState>(`${this.base}/filter/services/${encodeURIComponent(id)}`, { blocked });
  }
  listDNSRewrites() {
    return this.http.get<DNSRewrite[]>(`${this.base}/filter/rewrites`);
  }
  createDNSRewrite(rw: Partial<DNSRewrite>) {
    return this.http.post<DNSRewrite>(`${this.base}/filter/rewrites`, rw);
  }
  deleteDNSRewrite(id: number) {
    return this.http.delete(`${this.base}/filter/rewrites/${id}`);
  }

  // Clients
  listClients() {
    return this.http.get<ClientPolicy[]>(`${this.base}/clients`);
  }
  createClient(c: Partial<ClientPolicy>) {
    return this.http.post<ClientPolicy>(`${this.base}/clients`, c);
  }
  updateClient(id: number, c: Partial<ClientPolicy>) {
    return this.http.put<ClientPolicy>(`${this.base}/clients/${id}`, c);
  }
  deleteClient(id: number) {
    return this.http.delete(`${this.base}/clients/${id}`);
  }

  // Cluster
  getCluster() {
    return this.http.get<{ enabled: boolean; role: string; node_id: string; nodes: ClusterNode[] }>(
      `${this.base}/cluster/nodes`,
    );
  }
  syncCluster() {
    return this.http.post(`${this.base}/cluster/sync`, {});
  }

  // Config & Tokens
  getConfig() {
    return this.http.get<Record<string, any>>(`${this.base}/config`);
  }
  updateConfig(patch: Record<string, any>) {
    return this.http.put<Record<string, any>>(`${this.base}/config`, patch);
  }
  listTokens() {
    return this.http.get<APIToken[]>(`${this.base}/tokens`);
  }
  createToken(name: string, role: string, expiresInDays: number) {
    return this.http.post<{ token: string; record: APIToken }>(`${this.base}/tokens`, {
      name,
      role,
      expires_in_days: expiresInDays,
    });
  }
  deleteToken(id: number) {
    return this.http.delete(`${this.base}/tokens/${id}`);
  }
}
