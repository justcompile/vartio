package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const (
	repeatLogsEvery = time.Minute      // How often a problem that keeps happening is logged again
	recoveredAfter  = 10 * time.Second // How long the upstream must go without a failure to count as recovered
)

// events writes the proxy's own log. It never includes anything from the logs passing through, and it logs a problem
// that keeps happening once a minute instead of once per request.
type events struct {
	*slog.Logger

	mu       sync.Mutex
	repeats  map[string]*repeat
	upstream outage
}

type repeat struct {
	last  time.Time
	count int64 // Since last
}

// outage tracks a run of failed batches.
type outage struct {
	since, lastFailure, lastLog time.Time // Zero since means the upstream is fine
	failed                      int
}

func newEvents(format string, out io.Writer) (*events, error) {
	var h slog.Handler
	switch format {
	case "", "text":
		h = slog.NewTextHandler(out, nil)
	case "json":
		h = slog.NewJSONHandler(out, nil)
	default:
		return nil, fmt.Errorf("unknown log format %q (use text or json)", format)
	}
	return &events{Logger: slog.New(h), repeats: map[string]*repeat{}}, nil
}

// repeated warns about something that may happen on every request. count is how much of it there was this time, and the
// log shows the total since the last one.
func (e *events) repeated(msg string, count int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.repeats[msg]
	if r == nil {
		r = &repeat{}
		e.repeats[msg] = r
	}
	r.count += count
	if now := time.Now(); now.Sub(r.last) >= repeatLogsEvery {
		e.Warn(msg, "count", r.count)
		r.last, r.count = now, 0
	}
}

func (e *events) upstreamFailed(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now, o := time.Now(), &e.upstream
	o.failed++
	o.lastFailure = now
	switch {
	case o.since.IsZero():
		o.since, o.lastLog = now, now
		e.Error("upstream is failing", "error", err)
	case now.Sub(o.lastLog) >= repeatLogsEvery:
		o.lastLog = now
		e.Error("upstream is still failing", "error", err, "failed_batches", o.failed, "for", now.Sub(o.since).Round(time.Second).String())
	}
}

func (e *events) upstreamWorked() {
	e.mu.Lock()
	defer e.mu.Unlock()
	o := &e.upstream
	if o.since.IsZero() || time.Since(o.lastFailure) < recoveredAfter {
		return
	}
	e.Info("upstream has recovered", "failed_batches", o.failed, "after", time.Since(o.since).Round(time.Second).String())
	*o = outage{}
}

// newServer returns an HTTP server that reports its own problems to the proxy's log.
func (e *events) newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(e.Handler(), slog.LevelWarn),
	}
}
