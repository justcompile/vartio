package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/justcompile/vartio/pkg/ingest"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	_ "google.golang.org/grpc/encoding/gzip" // Enable transparent gzip on OTLP/gRPC
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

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
}

type Server struct {
	opts       Options
	rules      *engine.RuleEngine
	metrics    *Metrics
	uncovered  []engine.PIIType // PII types the policy has no rule for
	httpClient *http.Client
}

type grpcProxyService struct {
	collectorlogspb.UnimplementedLogsServiceServer
	srv *Server
}

func (g *grpcProxyService) Export(ctx context.Context, req *collectorlogspb.ExportLogsServiceRequest) (*collectorlogspb.ExportLogsServiceResponse, error) {
	rawIn := proto.Size(req)
	kept, dropped := ProcessOTLPRequest(req, g.srv.rules, g.srv.metrics)
	g.srv.metrics.BytesReceived.Add(int64(rawIn))

	b := batch{received: rawIn, contentType: "application/x-protobuf", kept: kept, dropped: dropped}
	if kept > 0 {
		var err error
		if b.payload, err = proto.Marshal(req); err != nil {
			return nil, status.Errorf(codes.Internal, "marshal scrubbed OTLP request: %v", err)
		}
	}
	if err := g.srv.deliver(ctx, b); err != nil {
		return nil, grpcError(ctx, err)
	}
	return &collectorlogspb.ExportLogsServiceResponse{}, nil
}

// NewServer validates Options, loads or defaults the GatewayPolicy, and prepares the proxy server.
func NewServer(opts Options) (*Server, error) {
	if strings.TrimSpace(opts.ListenHTTP) == "" {
		opts.ListenHTTP = "127.0.0.1:4318"
	}
	if !opts.DryRun && strings.TrimSpace(opts.UpstreamURL) == "" {
		return nil, errors.New("--upstream URL is required (or pass --dry-run to test locally without forwarding)")
	}
	if opts.UpstreamTimeout <= 0 {
		opts.UpstreamTimeout = 10 * time.Second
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
		opts:      opts,
		rules:     rules,
		uncovered: policy.UncoveredPIITypes(),
		metrics:   NewMetrics(),
		httpClient: &http.Client{
			Timeout: opts.UpstreamTimeout,
		},
	}, nil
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
	}

	errCh := make(chan error, 3)
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var grpcSrv *grpc.Server
	if addr := strings.TrimSpace(s.opts.ListenGRPC); addr != "" && addr != "0" {
		grpcLn, err := net.Listen("tcp", addr)
		if err != nil {
			_ = httpLn.Close()
			return fmt.Errorf("listen gRPC on %s: %w", addr, err)
		}
		grpcSrv = grpc.NewServer(grpc.MaxRecvMsgSize(ingest.MaxBodyBytes))
		collectorlogspb.RegisterLogsServiceServer(grpcSrv, &grpcProxyService{srv: s})
		go func() {
			if err := grpcSrv.Serve(grpcLn); err != nil {
				errCh <- err
			}
		}()
	}

	var metricsSrv *http.Server
	if addr := strings.TrimSpace(s.opts.MetricsAddr); addr != "" && addr != "0" {
		metricsLn, err := net.Listen("tcp", addr)
		if err != nil {
			if grpcSrv != nil {
				grpcSrv.Stop()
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

	mode := fmt.Sprintf("forwarding -> %s", s.opts.UpstreamURL)
	if s.opts.DryRun {
		mode = "dry-run mode (no upstream forwarding)"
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

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutdownCtx)
	}
	if grpcSrv != nil {
		done := make(chan struct{})
		go func() {
			grpcSrv.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-shutdownCtx.Done():
			grpcSrv.Stop()
		}
	}

	s.printShutdownSummary()
	return nil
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
	mux.HandleFunc("/", s.handleIngestHTTP)
	return mux
}

func (s *Server) handleIngestHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := ingest.ReadBody(w, r)
	if err != nil {
		http.Error(w, err.Error(), ingest.StatusCode(err))
		return
	}
	s.metrics.BytesReceived.Add(int64(len(body)))

	b, err := s.processBody(body, r.Header.Get("Content-Type"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.deliver(r.Context(), b); err != nil {
		writeHTTPError(w, err)
		return
	}

	if isProtobuf(r.Header.Get("Content-Type")) {
		respBytes, _ := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{})
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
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
