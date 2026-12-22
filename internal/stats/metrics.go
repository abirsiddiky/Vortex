package stats

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds Prometheus instrumentation registered on a dedicated registry.
type Metrics struct {
	Registry       *prometheus.Registry
	QueriesTotal   *prometheus.CounterVec
	QueryDuration  *prometheus.HistogramVec
	CacheEntries        prometheus.Gauge
	CacheHitRatio       prometheus.Gauge
	PacketCacheEntries  prometheus.Gauge
	PacketCacheDeferred prometheus.Gauge
	FilterRules         prometheus.Gauge
	ZonesLoaded         prometheus.Gauge
	InflightQueries     prometheus.Gauge
	StatsDroppedEvents  prometheus.Counter
}

// NewMetrics constructs and registers all Vortex Prometheus metrics.
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()
	m := &Metrics{
		Registry: reg,
		QueriesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "vortex",
			Name:      "dns_queries_total",
			Help:      "Total DNS queries processed partitioned by status, type, protocol, and rcode.",
		}, []string{"status", "qtype", "protocol", "rcode"}),
		QueryDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: "vortex",
			Name:      "dns_query_duration_seconds",
			Help:      "DNS query processing latency in seconds.",
			Buckets:   []float64{0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5},
		}, []string{"status"}),
		CacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "cache_entries",
			Help:      "Current number of entries in the sharded DNS cache.",
		}),
		CacheHitRatio: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "cache_hit_ratio",
			Help:      "Current cache hit ratio (0.0 to 1.0).",
		}),
		PacketCacheEntries: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "packet_cache_entries",
			Help:      "Current number of serialized wire packets in the sharded packet cache.",
		}),
		PacketCacheDeferred: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "packet_cache_deferred_total",
			Help:      "Cumulative non-blocking TryRLock/TryLock deferrals in the wire packet cache.",
		}),
		FilterRules: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "filter_rules_total",
			Help:      "Number of active domain filter rules loaded in memory.",
		}),
		ZonesLoaded: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "authoritative_zones_total",
			Help:      "Number of authoritative DNS zones loaded in memory.",
		}),
		InflightQueries: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: "vortex",
			Name:      "inflight_queries",
			Help:      "Current number of in-flight DNS queries.",
		}),
		StatsDroppedEvents: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "vortex",
			Name:      "stats_dropped_events_total",
			Help:      "Total DNS query events dropped due to stats aggregator channel saturation.",
		}),
	}
	reg.MustRegister(
		m.QueriesTotal,
		m.QueryDuration,
		m.CacheEntries,
		m.CacheHitRatio,
		m.PacketCacheEntries,
		m.PacketCacheDeferred,
		m.FilterRules,
		m.ZonesLoaded,
		m.InflightQueries,
		m.StatsDroppedEvents,
	)
	return m
}

// ObserveQuery records one DNS query into Prometheus counters and latency histograms.
func (m *Metrics) ObserveQuery(status, qtype, protocol, rcode string, seconds float64) {
	m.QueriesTotal.WithLabelValues(status, qtype, protocol, rcode).Inc()
	m.QueryDuration.WithLabelValues(status).Observe(seconds)
}

// Handler returns the HTTP handler for the /metrics endpoint.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}
