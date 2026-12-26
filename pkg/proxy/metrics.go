package proxy

import (
	"fmt"
	"io"
	"sync/atomic"

	"github.com/justcompile/vartio/pkg/engine"
)

// Metrics tracks lock-free atomic counters for proxy traffic, dropped bloat, and scrubbed PII.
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
	piiScrubbed      map[engine.PIIType]*atomic.Int64
}

func NewMetrics() *Metrics {
	types := engine.AllPIITypes()
	m := &Metrics{
		piiScrubbed: make(map[engine.PIIType]*atomic.Int64, len(types)),
	}
	for _, t := range types {
		m.piiScrubbed[t] = &atomic.Int64{}
	}
	return m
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

// WritePrometheus renders metrics in standard Prometheus text exposition format.
func (m *Metrics) WritePrometheus(w io.Writer) {
	fmt.Fprintf(w, "# HELP vartio_proxy_events_received_total Total log events ingested by the proxy.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_events_received_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_events_received_total %d\n", m.EventsReceived.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_events_forwarded_total Total log events forwarded upstream after filtering.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_events_forwarded_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_events_forwarded_total %d\n", m.EventsForwarded.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_events_dropped_total Total noisy log events dropped by policy.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_events_dropped_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_events_dropped_total %d\n", m.EventsDropped.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_events_failed_total Total log events the upstream did not accept. Clients may resend them, unless the upstream rejected them individually.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_events_failed_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_events_failed_total %d\n", m.EventsFailed.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_bytes_received_total Raw uncompressed payload bytes received.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_bytes_received_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_bytes_received_total %d\n", m.BytesReceived.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_bytes_forwarded_total Uncompressed payload bytes forwarded upstream.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_bytes_forwarded_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_bytes_forwarded_total %d\n", m.BytesForwarded.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_bytes_saved_total Uncompressed payload bytes saved before upstream ingestion.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_bytes_saved_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_bytes_saved_total %d\n", m.BytesSaved.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_upstream_requests_total Total upstream HTTP forwarding attempts.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_upstream_requests_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_upstream_requests_total %d\n", m.UpstreamRequests.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_upstream_errors_total Total upstream HTTP forwarding failures.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_upstream_errors_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_upstream_errors_total %d\n", m.UpstreamErrors.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_requests_refused_total Requests refused because too much data was in progress. Clients should resend them.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_requests_refused_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_requests_refused_total %d\n", m.RequestsRefused.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_crashes_total Requests that failed because of a bug in the proxy.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_crashes_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_crashes_total %d\n", m.Crashes.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_pii_scrubbed_total Total PII and secret tokens hashed or redacted.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_pii_scrubbed_total counter\n")
	for _, t := range engine.AllPIITypes() {
		fmt.Fprintf(w, "vartio_proxy_pii_scrubbed_total{type=%q} %d\n", string(t), m.PIICount(t))
	}
}
