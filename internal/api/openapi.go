package api

import "net/http"

const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "Vortex DNS REST API",
    "version": "1.0.0",
    "description": "High-performance Authoritative, Recursive, Filtering, and Clustered DNS Server API."
  },
  "servers": [{ "url": "/api/v1" }],
  "components": {
    "securitySchemes": {
      "bearerAuth": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT or vtx_ API Token" }
    }
  },
  "security": [{ "bearerAuth": [] }],
  "paths": {
    "/auth/login": {
      "post": { "summary": "Authenticate with username and password to receive a JWT (brute-force rate limited per IP)", "security": [], "responses": { "200": { "description": "JWT issued" }, "429": { "description": "Too many failed login attempts" } } }
    },
    "/auth/me": {
      "get": { "summary": "Get currently authenticated identity", "responses": { "200": { "description": "Current user" } } }
    },
    "/auth/refresh": {
      "post": { "summary": "Refresh a valid interactive JWT session before expiration", "responses": { "200": { "description": "Fresh JWT issued" }, "401": { "description": "Session expired or invalid" } } }
    },
    "/stats/summary": {
      "get": { "summary": "Live dashboard overview (QPS, blocked %, cache/packet-cache ratio, recursive NS/throttle stats, top lists, query_types/protocols/rcodes breakdowns, system metrics)", "responses": { "200": { "description": "Summary snapshot" } } }
    },
    "/stats/history": {
      "get": { "summary": "Aggregated multi-granularity time-series metrics (window=1h|24h|7d|30d|1y, optional granularity=1m|1h|1d)", "responses": { "200": { "description": "Time-series buckets" } } }
    },
    "/stats/upstreams": {
      "get": { "summary": "Per-upstream health and EWMA latency stats", "responses": { "200": { "description": "Upstream metrics" } } }
    },
    "/stats/cache": {
      "get": { "summary": "Sharded RRset LRU cache (including RFC 9520 failure_hits) and zero-alloc wire packet cache counters and memory footprint", "responses": { "200": { "description": "Cache stats including failure_hits and packet_cache metrics" } } }
    },
    "/cache/flush": {
      "post": { "summary": "Flush entire cache or a specific domain suffix", "responses": { "200": { "description": "Flushed count" } } }
    },
    "/querylog": {
      "get": { "summary": "Search and filter persistent querylog.db (or in-memory ring) with keyset cursor pagination (before_id, since, until, search, status, client, type, limit, offset) and X-Next-Before-ID header", "responses": { "200": { "description": "Query events with rule provenance" } } }
    },
    "/ws": {
      "get": { "summary": "Realtime WebSocket feed of DNS queries and 1s dashboard summaries", "responses": { "101": { "description": "WebSocket upgraded" } } }
    },
    "/events": {
      "get": { "summary": "Server-Sent Events (SSE) fallback stream", "responses": { "200": { "description": "SSE stream" } } }
    },
    "/zones": {
      "get": { "summary": "List authoritative zones", "responses": { "200": { "description": "Zone list" } } },
      "post": { "summary": "Create primary or secondary authoritative zone", "responses": { "201": { "description": "Zone created" } } }
    },
    "/zones/{id}": {
      "get": { "summary": "Get authoritative zone", "responses": { "200": { "description": "Zone details" } } },
      "put": { "summary": "Update authoritative zone", "responses": { "200": { "description": "Zone updated" } } },
      "delete": { "summary": "Delete authoritative zone", "responses": { "204": { "description": "Zone deleted" } } }
    },
    "/zones/{id}/records": {
      "get": { "summary": "List records in zone", "responses": { "200": { "description": "Record list" } } },
      "post": { "summary": "Create DNS record (A, AAAA, CNAME, DNAME, ANAME, ALIAS, DS, MX, TXT, SRV, CAA, PTR, NS) and auto-increment SOA serial", "responses": { "201": { "description": "Record created" } } }
    },
    "/zones/{id}/records/{recId}": {
      "put": { "summary": "Update DNS record", "responses": { "200": { "description": "Record updated" } } },
      "delete": { "summary": "Delete DNS record", "responses": { "204": { "description": "Record deleted" } } }
    },
    "/zones/import": {
      "post": { "summary": "Import RFC 1035 BIND zone file", "responses": { "200": { "description": "Imported zone" } } }
    },
    "/zones/{id}/export": {
      "get": { "summary": "Export zone in BIND master file syntax", "responses": { "200": { "description": "BIND text" } } }
    },
    "/zones/{id}/dnssec": {
      "get": { "summary": "List ECDSA P-256 DNSSEC keys and DS records for zone", "responses": { "200": { "description": "DNSSEC keys" } } }
    },
    "/zones/{id}/sync": {
      "post": { "summary": "Trigger immediate AXFR pull for secondary zone (uses TSIG & RFC 7314 EDNS EXPIRE if configured)", "responses": { "200": { "description": "Synced" } } }
    },
    "/tsig-keys": {
      "get": { "summary": "List configured RFC 8945 TSIG keys (secrets redacted)", "responses": { "200": { "description": "TSIG keys" } } },
      "post": { "summary": "Create RFC 8945 TSIG key for AXFR/IXFR/NOTIFY authentication", "responses": { "201": { "description": "TSIG key created" } } }
    },
    "/tsig-keys/{id}": {
      "delete": { "summary": "Delete RFC 8945 TSIG key", "responses": { "204": { "description": "TSIG key deleted" } } }
    },
    "/filter/catalog": {
      "get": { "summary": "List curated one-click blocklist/allowlist subscriptions with installed status", "responses": { "200": { "description": "Blocklist catalog" } } }
    },
    "/filter/catalog/{id}": {
      "post": { "summary": "Subscribe to a curated catalog blocklist and trigger immediate download", "responses": { "201": { "description": "Subscribed" }, "409": { "description": "Already subscribed" } } }
    },
    "/filter/services": {
      "get": { "summary": "List built-in blockable services catalog and currently blocked service IDs", "responses": { "200": { "description": "Services state" } } },
      "put": { "summary": "Update globally blocked service IDs (e.g. youtube, tiktok, discord, roblox)", "responses": { "200": { "description": "Updated blocked services" } } }
    },
    "/filter/groups": {
      "get": { "summary": "List many-to-many filter groups (including protected Default group 0)", "responses": { "200": { "description": "Filter groups" } } },
      "post": { "summary": "Create filter group", "responses": { "201": { "description": "Created" } } }
    },
    "/filter/groups/{id}": {
      "put": { "summary": "Update filter group name, description, or enabled state", "responses": { "200": { "description": "Updated" } } },
      "delete": { "summary": "Delete filter group (group 0 is protected and returns 400)", "responses": { "204": { "description": "Deleted" }, "400": { "description": "Cannot delete Default group 0" } } }
    },
    "/filter/lists": {
      "get": { "summary": "List blocklist and allowlist subscriptions (list_type=block|allow, group_ids)", "responses": { "200": { "description": "Subscriptions" } } },
      "post": { "summary": "Create blocklist or allowlist subscription", "responses": { "201": { "description": "Created" } } }
    },
    "/filter/lists/{id}": {
      "put": { "summary": "Update blocklist subscription", "responses": { "200": { "description": "Updated" } } },
      "delete": { "summary": "Delete blocklist subscription", "responses": { "204": { "description": "Deleted" } } }
    },
    "/filter/lists/{id}/refresh": {
      "post": { "summary": "Download and reload a single blocklist", "responses": { "200": { "description": "Refreshed" } } }
    },
    "/filter/lists/refresh": {
      "post": { "summary": "Refresh all enabled blocklists asynchronously", "responses": { "202": { "description": "Accepted" } } }
    },
    "/filter/rules": {
      "get": { "summary": "List custom allow/block/regex/wildcard filter rules", "responses": { "200": { "description": "Rules" } } },
      "post": { "summary": "Create custom filter rule", "responses": { "201": { "description": "Created" } } }
    },
    "/filter/rules/{id}": {
      "put": { "summary": "Update custom filter rule", "responses": { "200": { "description": "Updated" } } },
      "delete": { "summary": "Delete custom filter rule", "responses": { "204": { "description": "Deleted" } } }
    },
    "/filter/rewrites": {
      "get": { "summary": "List lightweight exact/wildcard DNS rewrites", "responses": { "200": { "description": "DNS rewrites" } } },
      "post": { "summary": "Create lightweight DNS rewrite (exact or *.wildcard -> IPv4/IPv6/CNAME)", "responses": { "201": { "description": "Created" } } }
    },
    "/filter/rewrites/{id}": {
      "put": { "summary": "Update lightweight DNS rewrite", "responses": { "200": { "description": "Updated" } } },
      "delete": { "summary": "Delete lightweight DNS rewrite", "responses": { "204": { "description": "Deleted" } } }
    },
    "/clients": {
      "get": { "summary": "List per-client (IP, CIDR, or DoH/DoT/DoQ ClientID) filtering and custom-upstream policies", "responses": { "200": { "description": "Client policies" } } },
      "post": { "summary": "Create client policy (supports IP, CIDR, or DNS-label ClientID and custom_upstreams)", "responses": { "201": { "description": "Created" } } }
    },
    "/clients/{id}": {
      "put": { "summary": "Update client policy (invalidates lazy per-client upstream pool)", "responses": { "200": { "description": "Updated" } } },
      "delete": { "summary": "Delete client policy", "responses": { "204": { "description": "Deleted" } } }
    },
    "/filter/services/{id}": {
      "put": { "summary": "Idempotently block or unblock a single service via incremental overlay", "responses": { "200": { "description": "Updated services state" } } }
    },
    "/upstreams": {
      "get": { "summary": "List configured primary upstreams, fallbacks, bootstrap DNS, and live health/won/error metrics", "responses": { "200": { "description": "Upstreams state" } } },
      "post": { "summary": "Add a custom upstream server (UDP, TCP, DoT, DoH, H3, DoQ, sdns:// stamp, or [/domain/]addr)", "responses": { "201": { "description": "Created" } } }
    },
    "/upstreams/{id}": {
      "patch": { "summary": "Enable, disable, rename, or update an upstream server", "responses": { "200": { "description": "Updated" } } },
      "delete": { "summary": "Delete an upstream server (refuses last enabled default unless fallback exists)", "responses": { "200": { "description": "Deleted" } } }
    },
    "/upstreams/test": {
      "post": { "summary": "Test an upstream address with a live example.com A query", "responses": { "200": { "description": "Test result" } } }
    },
    "/upstreams/bootstrap": {
      "put": { "summary": "Update plain-IP bootstrap DNS servers", "responses": { "200": { "description": "Updated" } } }
    },
    "/upstreams/fallback": {
      "put": { "summary": "Update fallback upstream servers", "responses": { "200": { "description": "Updated" } } }
    },
    "/upstreams/bulk": {
      "put": { "summary": "Bulk replace upstream servers from AdGuard-style newline list", "responses": { "200": { "description": "Updated" } } }
    },
    "/config": {
      "get": { "summary": "Get redacted runtime configuration", "responses": { "200": { "description": "Config" } } },
      "put": { "summary": "Hot-reload network.ipv6, resolver, authority, filter, and security configuration", "responses": { "200": { "description": "Updated config" } } }
    },
    "/cluster/nodes": {
      "get": { "summary": "Get cluster status and member nodes", "responses": { "200": { "description": "Cluster status" } } }
    },
    "/cluster/sync": {
      "post": { "summary": "Trigger immediate replica replication from primary", "responses": { "200": { "description": "Synced" } } }
    },
    "/tokens": {
      "get": { "summary": "List API tokens", "responses": { "200": { "description": "Tokens" } } },
      "post": { "summary": "Generate new API bearer token", "responses": { "201": { "description": "Token generated" } } }
    },
    "/tokens/{id}": {
      "delete": { "summary": "Revoke API token", "responses": { "204": { "description": "Revoked" } } }
    },
    "/users": {
      "get": { "summary": "List admin/readonly users", "responses": { "200": { "description": "Users" } } },
      "post": { "summary": "Create user", "responses": { "201": { "description": "Created" } } }
    },
    "/users/{id}": {
      "delete": { "summary": "Delete user", "responses": { "204": { "description": "Deleted" } } }
    }
  }
}`

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(openAPISpec))
}
