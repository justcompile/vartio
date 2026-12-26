package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcgzip "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write(data)
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestFullProxyTellsClientsToRetry(t *testing.T) {
	release := make(chan struct{})
	s, url := newTestProxy(t, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-release
	})
	s.inFlight.max = 10 << 20
	big := []byte(`{"level":"error","message":"` + strings.Repeat("order placed ", 6<<20/13) + `"}`)
	send := func(body []byte, encoding string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		req.Header.Set("Content-Encoding", encoding)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Retry-After")
	}

	first := make(chan int, 1)
	go func() { code, _ := send(big, ""); first <- code }()
	waitFor(t, "the first request", func() bool { return s.metrics.UpstreamRequests.Load() == 1 })

	// The gzipped one is tiny as sent, so this checks that its real size counts
	for _, body := range []struct {
		data     []byte
		encoding string
	}{{big, ""}, {gzipped(t, big), "gzip"}} {
		if code, after := send(body.data, body.encoding); code != http.StatusServiceUnavailable || after == "" {
			t.Errorf("encoding %q: got %d, Retry-After %q", body.encoding, code, after)
		}
	}
	for _, opts := range [][]grpc.CallOption{nil, {grpc.UseCompressor(grpcgzip.Name)}} {
		if _, err := exportGRPC(t, s, otlpRequest(string(big)), opts...); status.Code(err) != codes.Unavailable {
			t.Errorf("gRPC, %d options: got %v", len(opts), err)
		}
	}
	if n := s.metrics.RequestsRefused.Load(); n != 4 {
		t.Errorf("counted %d refused requests, want 4", n)
	}

	close(release)
	if code := <-first; code != http.StatusOK {
		t.Errorf("first request got %d", code)
	}
	waitFor(t, "the space to be freed", func() bool { return s.inFlight.used.Load() == 0 })
	if code, _ := send(big, ""); code != http.StatusOK {
		t.Errorf("after space was freed: got %d", code)
	}
}

func TestInFlightLimitMustFitOneRequest(t *testing.T) {
	for mb, ok := range map[int]bool{0: true, 10: true, 9: false, -1: false} {
		if _, err := NewServer(Options{DryRun: true, MaxInFlightMB: mb}); (err == nil) != ok {
			t.Errorf("%d MiB: got %v", mb, err)
		}
	}
}

// grpcConn returns a function that sends a raw gRPC request body, which the real client wouldn't let a test do.
func grpcConn(t *testing.T, s *Server) func(path string, body io.Reader) (codes.Code, error) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = s.newGRPCServer()
	srv.Start()
	t.Cleanup(srv.Close)
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: &protocols}, Timeout: 10 * time.Second}
	return func(path string, body io.Reader) (codes.Code, error) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, body)
		req.Header.Set("Content-Type", "application/grpc")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return 0, err
		}
		var code codes.Code
		return code, code.UnmarshalJSON([]byte(resp.Trailer.Get("Grpc-Status")))
	}
}

func grpcFrame(compressed byte, msg []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{compressed}, uint32(len(msg))), msg...)
}

func TestStalledClientsAreCutOff(t *testing.T) {
	s, url := newTestProxy(t, func(http.ResponseWriter, *http.Request) {})
	s.readTimeout = 100 * time.Millisecond

	conn, err := net.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(url, "http://"), "/v1/logs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn) // Returns once the proxy closes the connection
	if err != nil || !strings.HasPrefix(string(got), "HTTP/1.1 503") {
		t.Errorf("HTTP: got %q, %v", got, err)
	}

	body, stalled := io.Pipe()
	defer func() { _ = stalled.Close() }()
	go func() { _, _ = stalled.Write(grpcFrame(0, make([]byte, 100))[:20]) }()
	if code, err := grpcConn(t, s)(collectorlogspb.LogsService_Export_FullMethodName, body); err != nil || code != codes.Unavailable {
		t.Errorf("gRPC: got %v, %v", code, err)
	}
	if n := s.inFlight.used.Load(); n != 0 {
		t.Errorf("%d bytes still counted", n)
	}
}

// The time limit is for receiving a request. Forwarding it may take longer.
func TestSlowUpstreamIsNotAStalledClient(t *testing.T) {
	s, url := newTestProxy(t, func(http.ResponseWriter, *http.Request) { time.Sleep(400 * time.Millisecond) })
	s.readTimeout = 100 * time.Millisecond
	if resp := post(t, url, strings.NewReader(`{"message":"a"}`)); resp.StatusCode != http.StatusOK {
		t.Errorf("HTTP: got %d", resp.StatusCode)
	}
	if _, err := exportGRPC(t, s, otlpRequest("a")); err != nil {
		t.Errorf("gRPC: got %v", err)
	}
}

func TestUpstreamConnectionsAreReused(t *testing.T) {
	var opened atomic.Int64
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(5 * time.Millisecond) }))
	up.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			opened.Add(1)
		}
	}
	up.Start()
	defer up.Close()
	s, err := NewServer(Options{UpstreamURL: up.URL})
	if err != nil {
		t.Fatal(err)
	}
	const workers, rounds = 20, 20
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range rounds {
				if _, err := s.forwardHTTP(context.Background(), []byte("{}"), "application/json"); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if n := opened.Load(); n > 2*workers {
		t.Errorf("opened %d connections for %d requests from %d workers", n, workers*rounds, workers)
	}
}

func TestCrashOnlyFailsItsOwnRequest(t *testing.T) {
	s, url := newTestProxy(t, func(http.ResponseWriter, *http.Request) { t.Error("forwarded") })
	s.policy.Store(&activePolicy{}) // Makes processing crash
	for i := range int64(3) {
		if resp := post(t, url, strings.NewReader(`{"message":"a"}`)); resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("HTTP: got %d", resp.StatusCode)
		}
		if _, err := exportGRPC(t, s, otlpRequest("a")); status.Code(err) != codes.Internal {
			t.Errorf("gRPC: got %v", err)
		}
		if n := s.metrics.Crashes.Load(); n != 2*(i+1) {
			t.Errorf("counted %d crashes, want %d", n, 2*(i+1))
		}
	}
	if len(s.cpus) != 0 || s.inFlight.used.Load() != 0 {
		t.Errorf("crashes left %d slots and %d bytes taken", len(s.cpus), s.inFlight.used.Load())
	}
}

func TestGRPCProtocol(t *testing.T) {
	var got atomic.Pointer[[]byte]
	s, _ := newTestProxy(t, func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got.Store(&body)
	})
	if _, err := exportGRPC(t, s, otlpRequest("mail anna@nordic.fi"), grpc.UseCompressor(grpcgzip.Name)); err != nil {
		t.Fatal(err)
	}
	var req collectorlogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(*got.Load(), &req); err != nil {
		t.Fatal(err)
	}
	if text := req.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Body.GetStringValue(); !strings.HasPrefix(text, "mail ") || strings.Contains(text, "anna") {
		t.Errorf("upstream got %q", text)
	}

	msg, _ := proto.Marshal(otlpRequest("a"))
	const export = collectorlogspb.LogsService_Export_FullMethodName
	send := grpcConn(t, s)
	for name, c := range map[string]struct {
		path string
		body []byte
		want codes.Code
	}{
		"valid":               {export, grpcFrame(0, msg), codes.OK},
		"no logs":             {export, grpcFrame(0, nil), codes.OK},
		"traces":              {"/opentelemetry.proto.collector.trace.v1.TraceService/Export", grpcFrame(0, msg), codes.Unimplemented},
		"not protobuf":        {export, grpcFrame(0, []byte("\xff\xff")), codes.InvalidArgument},
		"cut short":           {export, grpcFrame(0, msg)[:7], codes.InvalidArgument},
		"no message":          {export, nil, codes.InvalidArgument},
		"unknown compression": {export, grpcFrame(1, msg), codes.Unimplemented},
		"too large":           {export, []byte("\x00\x7f\xff\xff\xff"), codes.ResourceExhausted},
	} {
		if code, err := send(c.path, bytes.NewReader(c.body)); err != nil || code != c.want {
			t.Errorf("%s: got %v, %v; want %v", name, code, err, c.want)
		}
	}
	if n := s.inFlight.used.Load(); n != 0 {
		t.Errorf("%d bytes still counted", n)
	}
}
