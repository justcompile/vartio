package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	_ "google.golang.org/grpc/encoding/gzip" // Enable transparent gzip on OTLP/gRPC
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
	httpClient *http.Client
}

type grpcProxyService struct {
	collectorlogspb.UnimplementedLogsServiceServer
	srv *Server
}

func (g *grpcProxyService) Export(ctx context.Context, req *collectorlogspb.ExportLogsServiceRequest) (*collectorlogspb.ExportLogsServiceResponse, error) {
	rawIn := proto.Size(req)
	kept, dropped := ProcessOTLPRequest(req, g.srv.rules, g.srv.metrics)
	total := int64(kept + dropped)

	g.srv.metrics.EventsReceived.Add(total)
	g.srv.metrics.EventsForwarded.Add(int64(kept))
	g.srv.metrics.EventsDropped.Add(int64(dropped))
	g.srv.metrics.BytesReceived.Add(int64(rawIn))

	if kept == 0 {
		g.srv.metrics.BytesSaved.Add(int64(rawIn))
		return &collectorlogspb.ExportLogsServiceResponse{}, nil
	}

	outBytes, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal scrubbed OTLP request: %w", err)
	}
	saved := int64(rawIn) - int64(len(outBytes))
	if saved > 0 {
		g.srv.metrics.BytesSaved.Add(saved)
	}
	g.srv.metrics.BytesForwarded.Add(int64(len(outBytes)))

	if !g.srv.opts.DryRun {
		if err := g.srv.forwardHTTP(ctx, outBytes, "application/x-protobuf"); err != nil {
			return nil, err
		}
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
		opts:    opts,
		rules:   rules,
		metrics: NewMetrics(),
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
		grpcSrv = grpc.NewServer(grpc.MaxRecvMsgSize(10 << 20))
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
	fmt.Fprintf(os.Stderr, "\nvartio proxy stopped: received=%d forwarded=%d dropped=%d bytes_saved=%d (%.1f%%) pii_scrubbed=%d\n",
		rxEv, fwdEv, dropEv, savedB, pct, s.metrics.TotalPIIScrubbed())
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
	defer r.Body.Close()

	body, err := readBoundedBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	rawIn := int64(len(body))
	s.metrics.BytesReceived.Add(rawIn)

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	isProto := strings.Contains(ct, "application/x-protobuf") || strings.Contains(ct, "application/protobuf")

	if isProto {
		var req collectorlogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			http.Error(w, "invalid OTLP protobuf: "+err.Error(), http.StatusBadRequest)
			return
		}
		kept, dropped := ProcessOTLPRequest(&req, s.rules, s.metrics)
		s.metrics.EventsReceived.Add(int64(kept + dropped))
		s.metrics.EventsForwarded.Add(int64(kept))
		s.metrics.EventsDropped.Add(int64(dropped))

		if kept > 0 {
			outBytes, err := proto.Marshal(&req)
			if err != nil {
				http.Error(w, "marshal OTLP protobuf: "+err.Error(), http.StatusInternalServerError)
				return
			}
			if saved := rawIn - int64(len(outBytes)); saved > 0 {
				s.metrics.BytesSaved.Add(saved)
			}
			s.metrics.BytesForwarded.Add(int64(len(outBytes)))
			if !s.opts.DryRun {
				if err := s.forwardHTTP(r.Context(), outBytes, "application/x-protobuf"); err != nil {
					http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
					return
				}
			}
		} else {
			s.metrics.BytesSaved.Add(rawIn)
		}

		respBytes, _ := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{})
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
		return
	}

	// Check if JSON body is an OTLP/HTTP JSON ExportLogsServiceRequest
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"resourceLogs"`)) {
		var req collectorlogspb.ExportLogsServiceRequest
		unmarshalOpts := protojson.UnmarshalOptions{DiscardUnknown: true}
		if err := unmarshalOpts.Unmarshal(trimmed, &req); err == nil && len(req.GetResourceLogs()) > 0 {
			kept, dropped := ProcessOTLPRequest(&req, s.rules, s.metrics)
			s.metrics.EventsReceived.Add(int64(kept + dropped))
			s.metrics.EventsForwarded.Add(int64(kept))
			s.metrics.EventsDropped.Add(int64(dropped))

			if kept > 0 {
				outBytes, err := protojson.Marshal(&req)
				if err != nil {
					http.Error(w, "marshal OTLP JSON: "+err.Error(), http.StatusInternalServerError)
					return
				}
				if saved := rawIn - int64(len(outBytes)); saved > 0 {
					s.metrics.BytesSaved.Add(saved)
				}
				s.metrics.BytesForwarded.Add(int64(len(outBytes)))
				if !s.opts.DryRun {
					if err := s.forwardHTTP(r.Context(), outBytes, "application/json"); err != nil {
						http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
						return
					}
				}
			} else {
				s.metrics.BytesSaved.Add(rawIn)
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
			return
		}
	}

	// Generic JSON array or NDJSON stream
	outBytes, kept, dropped, err := ProcessJSONBatch(body, s.rules, s.metrics)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.metrics.EventsReceived.Add(int64(kept + dropped))
	s.metrics.EventsForwarded.Add(int64(kept))
	s.metrics.EventsDropped.Add(int64(dropped))

	if kept > 0 && len(outBytes) > 0 {
		if saved := rawIn - int64(len(outBytes)); saved > 0 {
			s.metrics.BytesSaved.Add(saved)
		}
		s.metrics.BytesForwarded.Add(int64(len(outBytes)))
		outCT := "application/x-ndjson"
		if len(trimmed) > 0 && trimmed[0] == '[' {
			outCT = "application/json"
		}
		if !s.opts.DryRun {
			if err := s.forwardHTTP(r.Context(), outBytes, outCT); err != nil {
				http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
				return
			}
		}
	} else {
		s.metrics.BytesSaved.Add(rawIn)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
}

func (s *Server) forwardHTTP(ctx context.Context, payload []byte, contentType string) error {
	sendBody := payload
	compressed := false
	if s.opts.GzipUpstream && len(payload) >= 512 {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(payload); err == nil && gz.Close() == nil {
			sendBody = gzBuf.Bytes()
			compressed = true
		}
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*150) * time.Millisecond):
			}
		}

		s.metrics.UpstreamRequests.Add(1)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.opts.UpstreamURL, bytes.NewReader(sendBody))
		if err != nil {
			s.metrics.UpstreamErrors.Add(1)
			return err
		}
		req.Header.Set("Content-Type", contentType)
		if compressed {
			req.Header.Set("Content-Encoding", "gzip")
		}
		for k, v := range s.opts.Headers {
			req.Header.Set(k, v)
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
		// Retry only transient 429 / 5xx status codes
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			break
		}
	}

	s.metrics.UpstreamErrors.Add(1)
	return lastErr
}

func readBoundedBody(r *http.Request) ([]byte, error) {
	const maxBytes = 10 << 20 // 10 MiB
	var reader io.Reader = io.LimitReader(r.Body, maxBytes)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body: %w", err)
		}
		defer gz.Close()
		reader = io.LimitReader(gz, maxBytes)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	return data, nil
}
