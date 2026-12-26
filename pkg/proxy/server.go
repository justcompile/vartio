package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/justcompile/vartio/pkg/ingest"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// DefaultShutdownTimeout fits inside the 30 seconds that Kubernetes gives a pod to stop.
const DefaultShutdownTimeout = 25 * time.Second

type Options struct {
	ListenHTTP      string            // e.g. "127.0.0.1:4318"
	ListenGRPC      string            // e.g. "127.0.0.1:4317" ("" to disable)
	MetricsAddr     string            // e.g. "127.0.0.1:9090" ("" to disable)
	PolicyPath      string            // Optional YAML GatewayPolicy path; uses DefaultGatewayPolicy if empty
	UpstreamURL     string            // Upstream HTTP endpoint (e.g. https://otlp.eu01.nr-data.net/v1/logs)
	Headers         map[string]string // Extra HTTP headers sent upstream (e.g. DD-API-KEY, Authorization)
	GzipUpstream    bool              // Compress forwarded upstream payloads with gzip
	DryRun          bool              // Process & scrub traffic locally without forwarding upstream
	HashKey         []byte            // Secret for "hash" PII actions; random per process if empty
	UpstreamTimeout time.Duration     // HTTP timeout per upstream request (default 10s)
	MaxInFlightMB   int               // Log data that requests in progress may hold, in MiB (default 64)
	ShutdownTimeout time.Duration     // How long requests in progress may take to finish on shutdown (default 25s)
}

type Server struct {
	opts       Options
	rules      *engine.RuleEngine
	metrics    *Metrics
	uncovered  []engine.PIIType // PII types the policy has no rule for
	httpClient *http.Client

	inFlight    budget
	cpus        chan struct{} // Holds one entry per batch being processed
	readTimeout time.Duration
}

// NewServer validates Options, loads or defaults the GatewayPolicy, and prepares the proxy server.
func NewServer(opts Options) (*Server, error) {
	if strings.TrimSpace(opts.ListenHTTP) == "" {
		opts.ListenHTTP = "127.0.0.1:4318"
	}
	if !opts.DryRun && strings.TrimSpace(opts.UpstreamURL) == "" {
		return nil, errors.New("--upstream URL is required (or pass --dry-run to test locally without forwarding)")
	}
	if !opts.DryRun {
		if _, err := upstreamHost(opts.UpstreamURL); err != nil {
			return nil, err
		}
	}
	maxInFlight, err := maxInFlightBytes(opts.MaxInFlightMB)
	if err != nil {
		return nil, err
	}
	if opts.UpstreamTimeout <= 0 {
		opts.UpstreamTimeout = 10 * time.Second
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = DefaultShutdownTimeout
	}

	var policy engine.Policy
	if strings.TrimSpace(opts.PolicyPath) != "" {
		loaded, err := engine.LoadPolicy(opts.PolicyPath)
		if err != nil {
			return nil, err
		}
		policy = loaded
	} else {
		policy = engine.DefaultPolicy()
	}

	rules, err := engine.CompileRuleEngine(policy)
	if err != nil {
		return nil, fmt.Errorf("compile policy rules: %w", err)
	}

	if len(opts.HashKey) > 0 {
		if err := engine.SetHashKey(opts.HashKey); err != nil {
			return nil, err
		}
	}

	return &Server{
		opts:       opts,
		rules:      rules,
		uncovered:  policy.UncoveredPIITypes(),
		metrics:    NewMetrics(),
		httpClient: newUpstreamClient(opts.UpstreamTimeout),

		inFlight:    budget{max: maxInFlight},
		cpus:        make(chan struct{}, runtime.GOMAXPROCS(0)),
		readTimeout: requestReadTimeout,
	}, nil
}

// upstreamHost checks an upstream address and returns its scheme and host. The rest may hold an API key, so it's left
// out of messages.
func upstreamHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return "", errors.New("--upstream must be a full address, such as https://collector.example.com:4318/v1/logs")
	}
	return u.Scheme + "://" + u.Host, nil
}

func (s *Server) Metrics() *Metrics {
	return s.metrics
}

// Run starts the HTTP, optional gRPC, and optional /metrics listeners and blocks until ctx is canceled or SIGINT/SIGTERM arrives.
func (s *Server) Run(ctx context.Context) error {
	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	httpLn, err := net.Listen("tcp", s.opts.ListenHTTP)
	if err != nil {
		return fmt.Errorf("listen HTTP on %s: %w", s.opts.ListenHTTP, err)
	}

	httpSrv := &http.Server{
		Handler:           s.newIngestMux(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       idleTimeout,
	}

	errCh := make(chan error, 3)
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var grpcSrv *http.Server
	if addr := strings.TrimSpace(s.opts.ListenGRPC); addr != "" && addr != "0" {
		grpcLn, err := net.Listen("tcp", addr)
		if err != nil {
			_ = httpLn.Close()
			return fmt.Errorf("listen gRPC on %s: %w", addr, err)
		}
		grpcSrv = s.newGRPCServer()
		go func() {
			if err := grpcSrv.Serve(grpcLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	var metricsSrv *http.Server
	if addr := strings.TrimSpace(s.opts.MetricsAddr); addr != "" && addr != "0" {
		metricsLn, err := net.Listen("tcp", addr)
		if err != nil {
			if grpcSrv != nil {
				_ = grpcSrv.Close()
			}
			_ = httpLn.Close()
			return fmt.Errorf("listen metrics on %s: %w", addr, err)
		}
		metricsSrv = &http.Server{
			Handler:           s.newMetricsMux(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := metricsSrv.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	mode := "dry-run mode (no upstream forwarding)"
	if !s.opts.DryRun {
		host, _ := upstreamHost(s.opts.UpstreamURL)
		mode = "forwarding -> " + host
	}
	fmt.Fprintf(os.Stderr, "vartio proxy started (%s)\n  OTLP/HTTP: http://%s/v1/logs\n", mode, httpLn.Addr().String())
	if grpcSrv != nil {
		fmt.Fprintf(os.Stderr, "  OTLP/gRPC: grpc://%s\n", s.opts.ListenGRPC)
	}
	if len(s.uncovered) > 0 {
		fmt.Fprintf(os.Stderr, "  warning: the policy has no rule for %v, so they pass through unmasked (add a rule, or action: allow to accept this)\n", s.uncovered)
	}
	if len(s.opts.HashKey) == 0 {
		fmt.Fprintln(os.Stderr, "  warning: no hash key set; hashed PII won't match across restarts or replicas (see --hash-key-file)")
	}
	if metricsSrv != nil {
		fmt.Fprintf(os.Stderr, "  Metrics:   http://%s/metrics\n", s.opts.MetricsAddr)
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	stopSignals() // A second Ctrl-C stops the proxy at once
	if !s.drain(httpSrv, grpcSrv) {
		fmt.Fprintf(os.Stderr, "warning: some requests didn't finish within %s and were cut off; clients should resend them\n", s.opts.ShutdownTimeout)
	}
	if metricsSrv != nil {
		_ = metricsSrv.Close()
	}

	s.printShutdownSummary()
	return nil
}

// drain stops taking new requests and waits for those in progress. It reports whether they all finished in time.
func (s *Server) drain(servers ...*http.Server) bool {
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.ShutdownTimeout)
	defer cancel()

	var wg sync.WaitGroup
	var cutOff atomic.Bool
	for _, srv := range servers {
		if srv == nil {
			continue
		}
		wg.Go(func() {
			if err := srv.Shutdown(ctx); err != nil {
				cutOff.Store(true)
				_ = srv.Close()
			}
		})
	}
	wg.Wait()
	return !cutOff.Load()
}

func (s *Server) printShutdownSummary() {
	rxEv := s.metrics.EventsReceived.Load()
	dropEv := s.metrics.EventsDropped.Load()
	fwdEv := s.metrics.EventsForwarded.Load()
	rxB := s.metrics.BytesReceived.Load()
	savedB := s.metrics.BytesSaved.Load()
	pct := 0.0
	if rxB > 0 {
		pct = (float64(savedB) / float64(rxB)) * 100
	}
	fmt.Fprintf(os.Stderr, "\nvartio proxy stopped: received=%d forwarded=%d dropped=%d failed=%d bytes_saved=%d (%.1f%%) pii_scrubbed=%d\n",
		rxEv, fwdEv, dropEv, s.metrics.EventsFailed.Load(), savedB, pct, s.metrics.TotalPIIScrubbed())
}

func (s *Server) newMetricsMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		s.metrics.WritePrometheus(w)
		fmt.Fprintf(w, "# HELP vartio_proxy_in_flight_bytes Log data held by requests in progress.\n# TYPE vartio_proxy_in_flight_bytes gauge\nvartio_proxy_in_flight_bytes %d\n", s.inFlight.used.Load())
		fmt.Fprintf(w, "# HELP vartio_proxy_in_flight_limit_bytes Requests are refused above this much data in progress.\n# TYPE vartio_proxy_in_flight_limit_bytes gauge\nvartio_proxy_in_flight_limit_bytes %d\n", s.inFlight.max)
	})
	return mux
}

func (s *Server) newIngestMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/v1/logs", s.handleIngestHTTP)
	for _, path := range []string{"/v1/traces", "/v1/metrics"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "vartio proxy only accepts logs; send traces and metrics straight to their own endpoint", http.StatusNotFound)
		})
	}
	mux.HandleFunc("/", s.handleIngestHTTP)
	return mux
}

func (s *Server) handleIngestHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer func() {
		if reason := recover(); reason != nil {
			s.crashed(reason)
			http.Error(w, errCrashed.Error(), http.StatusInternalServerError)
		}
	}()
	sh := &share{budget: &s.inFlight}
	defer sh.release()

	body, err := s.readBody(w, r, sh)
	if err != nil {
		return
	}
	s.metrics.BytesReceived.Add(int64(len(body)))

	b, err := s.process(r.Context(), func() (batch, error) { return s.processBody(body, r.Header.Get("Content-Type")) })
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	partial, err := s.deliver(r.Context(), b)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	resp := &collectorlogspb.ExportLogsServiceResponse{PartialSuccess: partial}

	if isProtobuf(r.Header.Get("Content-Type")) {
		respBytes, _ := proto.Marshal(resp)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
		return
	}
	respBytes := []byte(`{"partialSuccess":{}}`)
	if partial != nil {
		respBytes, _ = protojson.Marshal(resp)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

// readBody reads a request's body, counting it towards sh. If that fails, it answers the request itself.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, sh *share) ([]byte, error) {
	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	body, err := ingest.ReadBody(w, r, sh.grow)
	switch {
	case err == nil:
		_ = conn.SetReadDeadline(time.Time{}) // Forwarding may take longer, and a deadline would cut it off
	case errors.Is(err, errBusy):
		s.metrics.RequestsRefused.Add(1)
		w.Header().Set("Retry-After", "1")
		http.Error(w, errBusy.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, os.ErrDeadlineExceeded):
		// Not 408, which OpenTelemetry clients don't retry
		http.Error(w, fmt.Sprintf("request took longer than %s to arrive", s.readTimeout), http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), ingest.StatusCode(err))
	}
	return body, err
}

func isProtobuf(contentType string) bool {
	ct := strings.ToLower(contentType)
	return strings.Contains(ct, "application/x-protobuf") || strings.Contains(ct, "application/protobuf")
}

// processBody filters and scrubs an OTLP protobuf, OTLP JSON, JSON array, or NDJSON body, keeping its format.
func (s *Server) processBody(body []byte, contentType string) (batch, error) {
	b := batch{received: len(body)}
	var err error

	if isProtobuf(contentType) {
		var req collectorlogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			return b, fmt.Errorf("invalid OTLP protobuf: %w", err)
		}
		b.contentType = "application/x-protobuf"
		if b.kept, b.dropped = ProcessOTLPRequest(&req, s.rules, s.metrics); b.kept > 0 {
			b.payload, err = proto.Marshal(&req)
		}
		return b, err
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"resourceLogs"`)) {
		var req collectorlogspb.ExportLogsServiceRequest
		unmarshalOpts := protojson.UnmarshalOptions{DiscardUnknown: true}
		if err := unmarshalOpts.Unmarshal(trimmed, &req); err == nil && len(req.GetResourceLogs()) > 0 {
			b.contentType = "application/json"
			if b.kept, b.dropped = ProcessOTLPRequest(&req, s.rules, s.metrics); b.kept > 0 {
				b.payload, err = protojson.Marshal(&req)
				return b, err
			}
			return b, nil
		}
	}

	b.contentType = "application/x-ndjson"
	if len(trimmed) > 0 && trimmed[0] == '[' {
		b.contentType = "application/json"
	}
	b.payload, b.kept, b.dropped, err = ProcessJSONBatch(body, s.rules, s.metrics)
	return b, err
}
