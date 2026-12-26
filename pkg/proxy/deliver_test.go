package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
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

// exportGRPC sends req to s with the real gRPC client.
func exportGRPC(t *testing.T, s *Server, req *collectorlogspb.ExportLogsServiceRequest, opts ...grpc.CallOption) (*collectorlogspb.ExportLogsServiceResponse, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := s.newGRPCServer()
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return collectorlogspb.NewLogsServiceClient(conn).Export(context.Background(), req, opts...)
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

			_, err := exportGRPC(t, s, otlpRequest("a"))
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
	if _, err := exportGRPC(t, s, otlpRequest("a")); status.Code(err) != codes.Unavailable {
		t.Errorf("got %v, want Unavailable", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := grpcError(ctx, context.Canceled); status.Code(err) != codes.Canceled {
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

func TestRedirectsAreNotFollowed(t *testing.T) {
	var followed, hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Add(1) }))
	defer target.Close()
	for _, code := range []int{301, 302, 307, 308} {
		hits.Store(0)
		s, url := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, target.URL+"/login?next=private", code)
		})
		resp, err := http.Post(url, "application/x-ndjson", strings.NewReader(`{"message":"hi"}`))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "--upstream") || strings.Contains(string(body), "private") {
			t.Errorf("HTTP %d: client got %d %q", code, resp.StatusCode, body)
		}
		if _, err := exportGRPC(t, s, otlpRequest("hi")); status.Code(err) != codes.Unavailable {
			t.Errorf("HTTP %d: gRPC client got %v", code, err)
		}
		if hits.Load() != 2 || s.metrics.EventsFailed.Load() != 2 || s.metrics.EventsForwarded.Load() != 0 {
			t.Errorf("HTTP %d: %d tries, %d failed, %d forwarded", code, hits.Load(), s.metrics.EventsFailed.Load(), s.metrics.EventsForwarded.Load())
		}
	}
	if followed.Load() != 0 {
		t.Error("followed a redirect")
	}
}

func TestLogsRejectedByTheUpstreamAreReported(t *testing.T) {
	answer := &collectorlogspb.ExportLogsServiceResponse{PartialSuccess: &collectorlogspb.ExportLogsPartialSuccess{RejectedLogRecords: 2, ErrorMessage: "too old"}}
	s, url := newTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		ct := r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", ct)
		var b []byte
		if isProtobuf(ct) {
			b, _ = proto.Marshal(answer)
		} else {
			b, _ = protojson.Marshal(answer)
		}
		_, _ = w.Write(b)
	})
	req := otlpRequest("a", "b", "c")

	resp, err := exportGRPC(t, s, proto.Clone(req).(*collectorlogspb.ExportLogsServiceRequest))
	if err != nil || !proto.Equal(resp, answer) {
		t.Errorf("gRPC client got %v, %v", resp, err)
	}
	for ct, codec := range map[string]struct {
		marshal   func(proto.Message) ([]byte, error)
		unmarshal func([]byte, proto.Message) error
	}{
		"application/x-protobuf": {proto.Marshal, proto.Unmarshal},
		"application/json":       {protojson.Marshal, protojson.Unmarshal},
	} {
		body, _ := codec.marshal(req)
		resp, err := http.Post(url, ct, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var got collectorlogspb.ExportLogsServiceResponse
		if err := codec.unmarshal(raw, &got); err != nil || resp.StatusCode != 200 || !proto.Equal(&got, answer) {
			t.Errorf("%s client got %d %q", ct, resp.StatusCode, raw)
		}
	}
	if f, ok := s.metrics.EventsFailed.Load(), s.metrics.EventsForwarded.Load(); f != 6 || ok != 3 {
		t.Errorf("counted %d failed and %d forwarded, want 6 and 3", f, ok)
	}
}

func TestOtherUpstreamAnswersAreNotRejections(t *testing.T) {
	for _, body := range []string{"", "ok", "{}", `{"partialSuccess":{}}`, `{"partialSuccess":{"rejectedLogRecords":"0"}}`, `[1]`, `{"partialSuccess":5}`, "<html>"} {
		if p := partialSuccess("application/json", []byte(body)); p != nil {
			t.Errorf("%q: got %v", body, p)
		}
	}
	if p := partialSuccess("application/x-protobuf", []byte("\xff\xff")); p != nil {
		t.Errorf("invalid protobuf: got %v", p)
	}
}

func TestErrorsDoNotShowTheUpstreamAddress(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	up.Close()
	s, err := NewServer(Options{UpstreamURL: up.URL + "/v1/logs?key=not-a-real-key"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.forwardHTTP(context.Background(), []byte("{}"), "application/json")
	if err == nil || strings.Contains(err.Error(), "not-a-real-key") {
		t.Errorf("got %v", err)
	}
	for _, bad := range []string{"localhost:4318/not-a-real-key", "/not-a-real-key", "ftp://x/not-a-real-key", "http://a b/not-a-real-key", "http://"} {
		if _, err := NewServer(Options{UpstreamURL: bad}); err == nil || strings.Contains(err.Error(), "not-a-real-key") {
			t.Errorf("%s: got %v", bad, err)
		}
	}
}

func TestTracesAndMetricsAreRefused(t *testing.T) {
	s, url := newTestProxy(t, func(http.ResponseWriter, *http.Request) { t.Error("forwarded") })
	for _, path := range []string{"/v1/traces", "/v1/metrics"} {
		resp := post(t, strings.TrimSuffix(url, "/v1/logs")+path, strings.NewReader(`{"resourceSpans":[]}`))
		if resp.StatusCode != http.StatusNotFound || s.metrics.EventsReceived.Load() != 0 {
			t.Errorf("%s: got %d", path, resp.StatusCode)
		}
	}
}

func TestShutdownWaitsForRequestsInProgress(t *testing.T) {
	for _, c := range []struct {
		grace    time.Duration
		finishes bool
	}{{10 * time.Second, true}, {50 * time.Millisecond, false}} {
		started, release := make(chan struct{}, 2), make(chan struct{})
		up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // Or a disconnect goes unnoticed
			started <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		httpAddr, grpcAddr := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
		s, err := NewServer(Options{UpstreamURL: up.URL, ListenHTTP: httpAddr, ListenGRPC: grpcAddr, ShutdownTimeout: c.grace})
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		stopped := make(chan error, 1)
		go func() { stopped <- s.Run(ctx) }()

		results := make(chan error, 2)
		go func() {
			conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err == nil {
				_, err = collectorlogspb.NewLogsServiceClient(conn).Export(context.Background(), otlpRequest("hi"), grpc.WaitForReady(true))
				_ = conn.Close()
			}
			results <- err
		}()
		<-started // The HTTP listener is opened first, so it's ready too
		go func() {
			resp, err := http.Post("http://"+httpAddr, "application/json", strings.NewReader(`{"message":"hi"}`))
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != 200 {
					err = fmt.Errorf("HTTP %d", resp.StatusCode)
				}
			}
			results <- err
		}()
		<-started

		stop()
		if c.finishes {
			select {
			case <-stopped:
				t.Error("stopped before the requests finished")
			case <-time.After(200 * time.Millisecond):
			}
			close(release)
		}
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("didn't stop")
		}
		for range 2 {
			if err := <-results; (err == nil) != c.finishes {
				t.Errorf("grace %s: request ended with %v", c.grace, err)
			}
		}
		up.Close()
	}
}
