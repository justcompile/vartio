package proxy

import (
	"fmt"
	"io"
	"slices"
	"sync/atomic"
	"time"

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

	PolicyReloads        atomic.Int64
	PolicyReloadFailures atomic.Int64
	PolicyOutdated       atomic.Int64 // 1 while the policy file can't be used

	Processing   histogram
	UpstreamTime histogram

	piiScrubbed map[engine.PIIType]*atomic.Int64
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

// bucketLimits are the upper bounds of the histogram buckets, in seconds.
var bucketLimits = [...]float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// histogram counts durations by size.
type histogram struct {
	buckets [len(bucketLimits) + 1]atomic.Int64 // The last one is for anything longer
	nanos   atomic.Int64
}

func (h *histogram) since(start time.Time) {
	d := time.Since(start)
	i, _ := slices.BinarySearch(bucketLimits[:], d.Seconds())
	h.buckets[i].Add(1)
	h.nanos.Add(int64(d))
}

func (h *histogram) write(w io.Writer, name, help string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", name, help, name)
	total := int64(0)
	for i, limit := range bucketLimits {
		total += h.buckets[i].Load()
		fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", name, limit, total)
	}
	total += h.buckets[len(bucketLimits)].Load()
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %g\n%s_count %d\n", name, total, name, time.Duration(h.nanos.Load()).Seconds(), name, total)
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

	fmt.Fprintf(w, "# HELP vartio_proxy_policy_reloads_total Times a changed policy file was put into effect.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_policy_reloads_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_policy_reloads_total %d\n", m.PolicyReloads.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_policy_reload_failures_total Times a changed policy file couldn't be used.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_policy_reload_failures_total counter\n")
	fmt.Fprintf(w, "vartio_proxy_policy_reload_failures_total %d\n", m.PolicyReloadFailures.Load())

	fmt.Fprintf(w, "# HELP vartio_proxy_policy_outdated 1 while the policy file can't be used and an earlier policy is in effect.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_policy_outdated gauge\n")
	fmt.Fprintf(w, "vartio_proxy_policy_outdated %d\n", m.PolicyOutdated.Load())

	m.Processing.write(w, "vartio_proxy_processing_seconds", "Time to decode, filter and scrub a batch, not counting any wait for a free CPU.")
	m.UpstreamTime.write(w, "vartio_proxy_upstream_seconds", "Time the upstream took to answer each try at sending a batch, or to fail.")

	fmt.Fprintf(w, "# HELP vartio_proxy_pii_scrubbed_total Total PII and secret tokens hashed or redacted.\n")
	fmt.Fprintf(w, "# TYPE vartio_proxy_pii_scrubbed_total counter\n")
	for _, t := range engine.AllPIITypes() {
		fmt.Fprintf(w, "vartio_proxy_pii_scrubbed_total{type=%q} %d\n", string(t), m.PIICount(t))
	}
}
