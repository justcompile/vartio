package proxy

import (
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics counts what the proxy does. The counts are plain integers, so that the summary at shutdown can read them too,
// and a Prometheus registry of the proxy's own publishes them.
type Metrics struct {
	EventsReceived   atomic.Int64
	EventsForwarded  atomic.Int64
	EventsDropped    atomic.Int64
	EventsFailed     atomic.Int64
	BytesReceived    atomic.Int64
	BytesForwarded   atomic.Int64
	BytesSaved       atomic.Int64
	UpstreamRequests atomic.Int64
	UpstreamErrors   atomic.Int64
	RequestsRefused  atomic.Int64
	Crashes          atomic.Int64

	PolicyReloads        atomic.Int64
	PolicyReloadFailures atomic.Int64
	PolicyOutdated       atomic.Int64 // 1 while the policy file can't be used

	AuthFailures   atomic.Int64
	TLSErrors      atomic.Int64
	TLSOutdated    atomic.Int64 // 1 while the TLS files can't be used
	TokensOutdated atomic.Int64 // 1 while the client tokens file can't be used
	certExpiry     atomic.Int64 // Unix time

	Processing   prometheus.Histogram
	UpstreamTime prometheus.Histogram

	piiScrubbed map[engine.PIIType]*atomic.Int64
	registry    *prometheus.Registry
}

func NewMetrics() *Metrics {
	m := &Metrics{
		piiScrubbed: map[engine.PIIType]*atomic.Int64{},
		registry:    prometheus.NewRegistry(),
	}
	m.registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		collectors.NewBuildInfoCollector(), // Includes vartio's version
	)

	m.counter("events_received_total", "Total log events ingested by the proxy.", &m.EventsReceived)
	m.counter("events_forwarded_total", "Total log events forwarded upstream after filtering.", &m.EventsForwarded)
	m.counter("events_dropped_total", "Total noisy log events dropped by policy.", &m.EventsDropped)
	m.counter("events_failed_total", "Total log events the upstream did not accept. Clients may resend them, unless the upstream rejected them individually.", &m.EventsFailed)
	m.counter("bytes_received_total", "Raw uncompressed payload bytes received.", &m.BytesReceived)
	m.counter("bytes_forwarded_total", "Uncompressed payload bytes forwarded upstream.", &m.BytesForwarded)
	m.counter("bytes_saved_total", "Uncompressed payload bytes saved before upstream ingestion.", &m.BytesSaved)
	m.counter("upstream_requests_total", "Total upstream HTTP forwarding attempts.", &m.UpstreamRequests)
	m.counter("upstream_errors_total", "Total upstream HTTP forwarding failures.", &m.UpstreamErrors)
	m.counter("requests_refused_total", "Requests refused because too much data was in progress. Clients should resend them.", &m.RequestsRefused)
	m.counter("crashes_total", "Requests that failed because of a bug in the proxy.", &m.Crashes)
	m.counter("policy_reloads_total", "Times a changed policy file was put into effect.", &m.PolicyReloads)
	m.counter("policy_reload_failures_total", "Times a changed policy file couldn't be used.", &m.PolicyReloadFailures)
	m.gauge("policy_outdated", "1 while the policy file can't be used and an earlier policy is in effect.", m.PolicyOutdated.Load)

	m.counter("auth_failures_total", "Requests refused because the client's token was missing or wrong.", &m.AuthFailures)
	m.counter("tls_errors_total", "Connections that failed because of TLS, such as a missing or expired client certificate.", &m.TLSErrors)
	m.gauge("tls_outdated", "1 while changed TLS files can't be used and the earlier ones are in effect.", m.TLSOutdated.Load)
	m.gauge("client_tokens_outdated", "1 while a changed client tokens file can't be used and the earlier tokens are in effect.", m.TokensOutdated.Load)

	m.Processing = m.histogram("processing_seconds", "Time to decode, filter and scrub a batch, not counting any wait for a free CPU.")
	m.UpstreamTime = m.histogram("upstream_seconds", "Time the upstream took to answer each try at sending a batch, or to fail.")

	for _, t := range engine.AllPIITypes() {
		m.piiScrubbed[t] = &atomic.Int64{}
		m.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        metricPrefix + "pii_scrubbed_total",
			Help:        "Total PII and secret tokens hashed or redacted.",
			ConstLabels: prometheus.Labels{"type": string(t)},
		}, asFloat(m.piiScrubbed[t].Load)))
	}
	return m
}

const metricPrefix = "vartio_proxy_"

func asFloat(load func() int64) func() float64 {
	return func() float64 { return float64(load()) }
}

func (m *Metrics) counter(name, help string, value *atomic.Int64) {
	m.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: metricPrefix + name, Help: help}, asFloat(value.Load)))
}

func (m *Metrics) gauge(name, help string, load func() int64) {
	m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: metricPrefix + name, Help: help}, asFloat(load)))
}

func (m *Metrics) histogram(name, help string) prometheus.Histogram {
	h := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    metricPrefix + name,
		Help:    help,
		Buckets: []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30},
	})
	m.registry.MustRegister(h)
	return h
}

// observeSince records the time since start.
func observeSince(h prometheus.Histogram, start time.Time) {
	h.Observe(time.Since(start).Seconds())
}

// handler serves the metrics to Prometheus, reporting its own problems to log.
func (m *Metrics) handler(log *slog.Logger) http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelError)})
}

func (m *Metrics) AddPII(t engine.PIIType, n int) {
	if n <= 0 {
		return
	}
	if ctr, ok := m.piiScrubbed[t]; ok {
		ctr.Add(int64(n))
	}
}

func (m *Metrics) PIICount(t engine.PIIType) int64 {
	if ctr, ok := m.piiScrubbed[t]; ok {
		return ctr.Load()
	}
	return 0
}

func (m *Metrics) TotalPIIScrubbed() int64 {
	var sum int64
	for _, ctr := range m.piiScrubbed {
		sum += ctr.Load()
	}
	return sum
}
