package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/prometheus/client_golang/prometheus/testutil/promlint"
)

// logBuffer collects a proxy's log.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func logTo(t *testing.T, s *Server, format string) *logBuffer {
	t.Helper()
	out := &logBuffer{}
	var err error
	if s.log, err = newEvents(format, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUpstreamOutageIsLoggedWithoutFlooding(t *testing.T) {
	out := &logBuffer{}
	e, err := newEvents("json", out)
	if err != nil {
		t.Fatal(err)
	}
	last := func() map[string]any {
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		var got map[string]any
		if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil {
			t.Fatalf("not JSON: %v", err)
		}
		return got
	}
	count := func() int { return strings.Count(out.String(), "\n") }

	e.upstreamWorked()
	if count() != 0 {
		t.Error("logged a recovery without a failure")
	}
	for range 100 {
		e.upstreamFailed(errors.New("refused"))
		e.upstreamWorked() // Some batches getting through in between isn't a recovery
	}
	if got := last(); count() != 1 || got["msg"] != "upstream is failing" || got["error"] != "refused" || got["level"] != "ERROR" {
		t.Errorf("after 100 failures: %d lines, last %v", count(), got)
	}
	e.upstream.lastLog = time.Now().Add(-repeatLogsEvery)
	e.upstreamFailed(errors.New("refused"))
	if got := last(); count() != 2 || got["msg"] != "upstream is still failing" || got["failed_batches"] != 101.0 {
		t.Errorf("a minute later: %d lines, last %v", count(), got)
	}
	e.upstream.lastFailure = time.Now().Add(-recoveredAfter)
	e.upstreamWorked()
	e.upstreamWorked()
	if got := last(); count() != 3 || got["msg"] != "upstream has recovered" || got["failed_batches"] != 101.0 {
		t.Errorf("after recovering: %d lines, last %v", count(), got)
	}

	for range 50 {
		e.repeated("full", 2)
	}
	e.repeats["full"].last = time.Now().Add(-repeatLogsEvery)
	e.repeated("full", 2)
	if got := last(); count() != 5 || got["count"] != 100.0 {
		t.Errorf("repeated warning: %d lines, last %v", count(), got)
	}
	if _, err := newEvents("xml", out); err == nil {
		t.Error("accepted an unknown format")
	}
}

func TestProxyLogNeverQuotesLogs(t *testing.T) {
	s, url := newTestProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"bad: anna@nordic.fi"}}`))
	})
	out := logTo(t, s, "text")
	post(t, url, strings.NewReader(`{"message":"mail anna@nordic.fi"}`))
	post(t, url, strings.NewReader(`anna@nordic.fi`))
	s.policy.Store(&activePolicy{})
	post(t, url, strings.NewReader(`{"message":"mail anna@nordic.fi"}`))
	got := out.String()
	for _, want := range []string{"upstream rejected some logs", "not valid logs", "crash"} {
		if !strings.Contains(got, want) {
			t.Errorf("log doesn't mention %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "anna") {
		t.Errorf("log quotes a log:\n%s", got)
	}
}

func TestPolicyIsReloaded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	masking := engine.DefaultPolicy()
	if err := engine.SavePolicy(path, masking); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Options{DryRun: true, PolicyPath: path})
	if err != nil {
		t.Fatal(err)
	}
	out := logTo(t, s, "text")
	s.reloadInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.reload(ctx, s.watched[0]) }()
	defer func() { cancel(); <-done }()

	masks := func() bool {
		b, err := s.processBody([]byte(`{"message":"mail anna@nordic.fi"}`), "application/json")
		if err != nil {
			t.Fatal(err)
		}
		return !strings.Contains(string(b.payload), "anna")
	}
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	original, _ := os.ReadFile(path)

	// Each of these must leave the running policy alone
	for i, bad := range []string{
		"version: [",
		"version: \"1\"\nunknown: true\n",
		"version: \"1\"\n",                   // Valid, but masks nothing
		string(original[:len(original)*3/4]), // Cut short
	} {
		write([]byte(bad))
		want := int64(i + 1)
		waitFor(t, "the bad policy to be refused", func() bool { return s.metrics.PolicyReloadFailures.Load() == want })
		if !masks() || s.metrics.PolicyOutdated.Load() != 1 {
			t.Errorf("bad policy %d took effect", i)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the missing file to be noticed", func() bool { return s.metrics.PolicyReloadFailures.Load() == 5 })
	time.Sleep(50 * time.Millisecond)
	if n := s.metrics.PolicyReloadFailures.Load(); n != 5 || strings.Count(out.String(), "can't use") != 5 {
		t.Errorf("%d failures, want each problem reported once:\n%s", n, out)
	}

	write(original)
	waitFor(t, "the original file to be accepted", func() bool { return s.metrics.PolicyOutdated.Load() == 0 })
	if n := s.metrics.PolicyReloads.Load(); n != 0 {
		t.Errorf("reloaded an unchanged policy %d times", n)
	}

	for i, r := range masking.PIIRules {
		if r.Type == engine.PIIEmail {
			masking.PIIRules[i].Action = "allow"
		}
	}
	if err := engine.SavePolicy(path, masking); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the new policy", func() bool { return s.metrics.PolicyReloads.Load() == 1 })
	waitFor(t, "the change to be logged", func() bool { return strings.Contains(out.String(), "now using the changed policy file") })
	if masks() {
		t.Error("the new policy isn't in effect")
	}
}

func TestReadinessFailsBeforeShutdown(t *testing.T) {
	addr, metrics := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	out := &logBuffer{}
	s, err := NewServer(Options{DryRun: true, ListenHTTP: addr, ListenGRPC: "0", MetricsAddr: metrics, ShutdownDelay: 500 * time.Millisecond, LogOutput: out})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- s.Run(ctx) }()
	get := func(url string) int {
		resp, err := http.Get("http://" + url)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	waitFor(t, "the proxy to be ready", func() bool { return get(metrics+"/readyz") == 200 && get(addr+"/readyz") == 200 })
	stop()
	waitFor(t, "readiness to fail", func() bool { return get(metrics+"/readyz") == 503 })
	if get(addr+"/readyz") != 503 || get(metrics+"/healthz") != 200 {
		t.Error("want /readyz to fail on both ports and /healthz to pass")
	}
	if resp := post(t, "http://"+addr, strings.NewReader(`{"message":"a"}`)); resp.StatusCode != 200 {
		t.Errorf("request during the delay got %d", resp.StatusCode)
	}
	if err := <-stopped; err != nil {
		t.Error(err)
	}
	for _, want := range []string{"proxy started", "shutting down", "proxy stopped", "received=1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log doesn't mention %q:\n%s", want, out)
		}
	}
}

func TestTimingMetrics(t *testing.T) {
	s, url := newTestProxy(t, func(http.ResponseWriter, *http.Request) { time.Sleep(30 * time.Millisecond) })
	post(t, url, strings.NewReader(`{"message":"a"}`))
	rec := httptest.NewRecorder()
	s.newMetricsMux().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`vartio_proxy_upstream_seconds_bucket{le="0.025"} 0`,
		`vartio_proxy_upstream_seconds_bucket{le="30"} 1`,
		`vartio_proxy_upstream_seconds_bucket{le="+Inf"} 1`,
		"vartio_proxy_upstream_seconds_count 1",
		"vartio_proxy_processing_seconds_count 1",
		"vartio_proxy_policy_outdated 0",
	} {
		if !strings.Contains(rec.Body.String(), want+"\n") {
			t.Errorf("metrics don't have %q", want)
		}
	}
	if !strings.Contains(rec.Body.String(), "\ngo_build_info{") || !strings.Contains(rec.Body.String(), "\ngo_memstats_") {
		t.Error("metrics don't cover the program itself")
	}
}

func TestMetricsFollowPrometheusConventions(t *testing.T) {
	s, err := NewServer(Options{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	families, err := s.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	problems, err := promlint.NewWithMetricFamilies(families).Lint()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		if strings.HasPrefix(p.Metric, metricPrefix) {
			t.Errorf("%s: %s", p.Metric, p.Text)
		}
	}
}
