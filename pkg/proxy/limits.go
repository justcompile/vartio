package proxy

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/justcompile/vartio/pkg/ingest"
)

const (
	// DefaultMaxInFlightMB limits the log data being received, processed, or waiting for the upstream.
	DefaultMaxInFlightMB = 64

	// requestReadTimeout is how long a client may take to send a request, so that stalled ones don't pile up.
	requestReadTimeout = 30 * time.Second

	// idleTimeout is longer than OpenTelemetry clients keep idle connections, so that they are the ones to close them.
	idleTimeout = 2 * time.Minute
)

var (
	errBusy    = errors.New("vartio proxy is at its limit of data in progress; try again shortly")
	errCrashed = errors.New("vartio proxy couldn't process this request because of an internal error")
)

// budget is the number of bytes that requests in progress may hold between them.
type budget struct {
	max  int64
	used atomic.Int64
}

func (b *budget) take(n int64) bool {
	if b.used.Add(n) > b.max {
		b.used.Add(-n)
		return false
	}
	return true
}

// share is the part of a budget that one request holds.
type share struct {
	budget *budget
	held   int64
}

// grow adds n bytes to the share, or returns errBusy if the budget has no room.
func (s *share) grow(n int) error {
	if !s.budget.take(int64(n)) {
		return errBusy
	}
	s.held += int64(n)
	return nil
}

func (s *share) release() {
	s.budget.used.Add(-s.held)
	s.held = 0
}

// process runs f when a CPU is free for it. A decoded batch takes several times the memory of its raw bytes, so
// decoding more of them at once than there are CPUs would cost memory and gain nothing.
func (s *Server) process(ctx context.Context, f func() (batch, error)) (batch, error) {
	select {
	case s.cpus <- struct{}{}:
	case <-ctx.Done():
		return batch{}, ctx.Err()
	}
	defer func() { <-s.cpus }()
	defer observeSince(s.metrics.Processing, time.Now())
	return f()
}

// crashed records a panic in one request, so that it doesn't take the others down with it. The panic's text is only
// shown if it comes from Go itself, as any other could quote a log.
func (s *Server) crashed(reason any) {
	s.metrics.Crashes.Add(1)
	text := fmt.Sprintf("%T", reason)
	if err, ok := reason.(runtime.Error); ok {
		text = err.Error()
	}
	s.log.Error("request failed with a crash; please report it", "crash", text, "stack", string(debug.Stack()))
}

func maxInFlightBytes(mb int) (int64, error) {
	if mb == 0 {
		mb = DefaultMaxInFlightMB
	}
	limit := int64(mb) << 20
	if limit < ingest.MaxBodyBytes {
		return 0, fmt.Errorf("--max-in-flight-mb must be at least %d, the largest request the proxy accepts", ingest.MaxBodyBytes>>20)
	}
	return limit, nil
}
