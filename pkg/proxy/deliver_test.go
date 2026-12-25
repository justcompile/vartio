package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func otlpRequest(messages ...string) *collectorlogspb.ExportLogsServiceRequest {
	var recs []*logspb.LogRecord
	for _, m := range messages {
		recs = append(recs, &logspb.LogRecord{Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: m}}})
	}
	return &collectorlogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}}}}}
}

// newTestProxy returns a proxy whose upstream is handler, plus its ingest URL.
func newTestProxy(t *testing.T, handler http.HandlerFunc) (*Server, string) {
	t.Helper()
	up := httptest.NewServer(handler)
	t.Cleanup(up.Close)
	s, err := NewServer(Options{UpstreamURL: up.URL})
	if err != nil {
		t.Fatal(err)
	}
	in := httptest.NewServer(s.newIngestMux())
	t.Cleanup(in.Close)
	return s, in.URL + "/v1/logs"
}

func post(t *testing.T, url string, body io.Reader) *http.Response {
	t.Helper()
	resp, err := http.Post(url, "application/x-ndjson", body)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

func TestUpstreamFailuresTellClientsWhetherToRetry(t *testing.T) {
	for _, c := range []struct {
		upstream int
		wantHTTP int
		wantGRPC codes.Code
		attempts int64
	}{
		{500, 502, codes.Unavailable, 3},
		{503, 503, codes.Unavailable, 3},
		{429, 429, codes.Unavailable, 3},
		{400, 400, codes.InvalidArgument, 1},
		{401, 401, codes.Unauthenticated, 1},
		{403, 403, codes.PermissionDenied, 1},
	} {
		t.Run(fmt.Sprint(c.upstream), func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int64
			s, url := newTestProxy(t, func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(c.upstream)
			})

			resp := post(t, url, strings.NewReader("{\"message\":\"a\"}\n{\"message\":\"GET /healthz 200\"}\n"))
			if resp.StatusCode != c.wantHTTP || hits.Load() != c.attempts {
				t.Errorf("HTTP: status=%d attempts=%d, want %d and %d", resp.StatusCode, hits.Load(), c.wantHTTP, c.attempts)
			}
			if resp.Header.Get("Retry-After") != "7" {
				t.Error("Retry-After was not passed on")
			}

			_, err := (&grpcProxyService{srv: s}).Export(context.Background(), otlpRequest("a"))
			if status.Code(err) != c.wantGRPC {
				t.Errorf("gRPC: %v, want code %s", err, c.wantGRPC)
			}

			m := s.metrics
			if m.EventsReceived.Load() != 3 || m.EventsDropped.Load() != 1 || m.EventsFailed.Load() != 2 ||
				m.EventsForwarded.Load() != 0 || m.BytesForwarded.Load() != 0 || m.UpstreamErrors.Load() != 2 {
				t.Errorf("received=%d dropped=%d failed=%d forwarded=%d bytes=%d errors=%d",
					m.EventsReceived.Load(), m.EventsDropped.Load(), m.EventsFailed.Load(),
					m.EventsForwarded.Load(), m.BytesForwarded.Load(), m.UpstreamErrors.Load())
			}
		})
	}
}

func TestUnreachableUpstreamIsRetryable(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	s, err := NewServer(Options{UpstreamURL: down.URL})
	if err != nil {
		t.Fatal(err)
	}
	svc := &grpcProxyService{srv: s}
	if _, err := svc.Export(context.Background(), otlpRequest("a")); status.Code(err) != codes.Unavailable {
		t.Errorf("got %v, want Unavailable", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.Export(ctx, otlpRequest("a")); status.Code(err) != codes.Canceled {
		t.Errorf("got %v, want Canceled", err)
	}
}

func TestBriefUpstreamOutageLosesNothing(t *testing.T) {
	var hits atomic.Int64
	s, url := newTestProxy(t, func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	if resp := post(t, url, strings.NewReader(`{"message":"a"}`)); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if m := s.metrics; m.EventsForwarded.Load() != 1 || m.EventsFailed.Load() != 0 || m.UpstreamErrors.Load() != 0 {
		t.Errorf("forwarded=%d failed=%d errors=%d", m.EventsForwarded.Load(), m.EventsFailed.Load(), m.UpstreamErrors.Load())
	}
}

func TestOversizedBodyIsRefusedNotTruncated(t *testing.T) {
	var hits atomic.Int64
	s, url := newTestProxy(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	// Lines of 32 bytes divide 10 MiB exactly, so a truncated body would still be valid NDJSON.
	line := []byte(`{"message":"0123456789abcdefg"}` + "\n")
	if len(line) != 32 {
		t.Fatalf("line is %d bytes", len(line))
	}
	resp := post(t, url, bytes.NewReader(bytes.Repeat(line, (11<<20)/len(line))))
	if resp.StatusCode != http.StatusRequestEntityTooLarge || hits.Load() != 0 || s.metrics.EventsReceived.Load() != 0 {
		t.Errorf("status=%d upstream hits=%d events=%d, want 413 and nothing processed",
			resp.StatusCode, hits.Load(), s.metrics.EventsReceived.Load())
	}
}
