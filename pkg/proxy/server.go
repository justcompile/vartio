package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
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
	LogFormat       string            // "text" (default) or "json"
	LogOutput       io.Writer         // Where the proxy writes its own log (default stderr)
	ShutdownDelay   time.Duration     // How long to keep taking requests after /readyz starts to fail (default 0)
	ShutdownTimeout time.Duration     // How long requests in progress may take to finish on shutdown (default 25s)

	// How clients connect. These don't apply to MetricsAddr.
	TLSCertFile      string // Certificate for incoming connections, with any intermediate ones ("" for no TLS)
	TLSKeyFile       string // Its private key
	ClientCAFile     string // Authorities that must have signed clients' certificates ("" to not ask for one)
	ClientTokensFile string // Tokens that clients may use, one per line
	ClientTokens     string // The same, used if ClientTokensFile is empty ("" to not ask for one)
}

type Server struct {
	opts       Options
	log        *events
	metrics    *Metrics
	httpClient *http.Client

	policy   atomic.Pointer[activePolicy]
	tls      atomic.Pointer[tls.Config]   // nil if TLS is off
	tokens   atomic.Pointer[clientTokens] // nil if clients don't need one
	stopping atomic.Bool

	watched        []watchedFiles
	reloadInterval time.Duration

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

	if opts.LogOutput == nil {
		opts.LogOutput = os.Stderr
	}
	log, err := newEvents(opts.LogFormat, opts.LogOutput)
	if err != nil {
		return nil, err
	}

	if len(opts.HashKey) > 0 {
		if err := engine.SetHashKey(opts.HashKey); err != nil {
			return nil, err
		}
	}

	s := &Server{
		opts:       opts,
		log:        log,
		metrics:    NewMetrics(),
		httpClient: newUpstreamClient(opts.UpstreamTimeout),

		reloadInterval: reloadInterval,

		inFlight:    budget{max: maxInFlight},
		cpus:        make(chan struct{}, runtime.GOMAXPROCS(0)),
		readTimeout: requestReadTimeout,
	}
	if err := s.loadFiles(); err != nil {
		return nil, err
	}
	log.tlsErrors = &s.metrics.TLSErrors
	s.metrics.gauge("in_flight_bytes", "Log data held by requests in progress.", s.inFlight.used.Load)
	s.metrics.gauge("in_flight_limit_bytes", "Requests are refused above this much data in progress.", func() int64 { return s.inFlight.max })
	return s, nil
}

// loadFiles loads the policy and what's needed to check clients.
func (s *Server) loadFiles() error {
	m, o := s.metrics, &s.opts
	for _, path := range []*string{&o.PolicyPath, &o.TLSCertFile, &o.TLSKeyFile, &o.ClientCAFile, &o.ClientTokensFile} {
		*path = strings.TrimSpace(*path)
	}

	if o.PolicyPath == "" {
		active, err := compilePolicy(engine.DefaultPolicy())
		if err != nil {
			return err
		}
		s.policy.Store(active)
	} else if err := s.watch(watchedFiles{
		name: "policy", paths: []string{o.PolicyPath}, use: s.usePolicy,
		outdated: &m.PolicyOutdated, reloads: &m.PolicyReloads, failures: &m.PolicyReloadFailures,
	}); err != nil {
		return err
	}

	switch {
	case (o.TLSCertFile == "") != (o.TLSKeyFile == ""):
		return errors.New("--tls-cert-file and --tls-key-file must be used together")
	case o.ClientCAFile != "" && o.TLSCertFile == "":
		return errors.New("--client-ca-file needs --tls-cert-file and --tls-key-file, as client certificates are part of TLS")
	case o.TLSCertFile != "":
		paths := []string{o.TLSCertFile, o.TLSKeyFile}
		if o.ClientCAFile != "" {
			paths = append(paths, o.ClientCAFile)
		}
		if err := s.watch(watchedFiles{name: "TLS certificate", paths: paths, use: s.useTLS, outdated: &m.TLSOutdated}); err != nil {
			return err
		}
		m.gauge("tls_certificate_expiry_timestamp_seconds", "When the certificate for incoming connections expires. Only there if TLS is on.", m.certExpiry.Load)
	}

	useTokens := func(files [][]byte) error {
		tokens, err := parseClientTokens(files[0])
		if err == nil {
			s.tokens.Store(&tokens)
		}
		return err
	}
	if o.ClientTokensFile != "" {
		return s.watch(watchedFiles{name: "client tokens", paths: []string{o.ClientTokensFile}, use: useTokens, outdated: &m.TokensOutdated})
	}
	if o.ClientTokens != "" {
		if err := useTokens([][]byte{[]byte(o.ClientTokens)}); err != nil {
			return fmt.Errorf("VARTIO_CLIENT_TOKENS: %w", err)
		}
	}
	return nil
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

	httpSrv := s.log.newServer(s.newIngestMux())
	httpSrv.TLSConfig = s.tlsConfig("h2", "http/1.1")

	errCh := make(chan error, 3)
	go func() {
		if err := serve(httpSrv, httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
			if err := serve(grpcSrv, grpcLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
		metricsSrv = s.log.newServer(s.newMetricsMux())
		go func() {
			if err := metricsSrv.Serve(metricsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	s.logStart(httpLn.Addr().String())
	for _, w := range s.watched {
		go s.reload(ctx, w)
	}

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	stopSignals() // A second Ctrl-C stops the proxy at once
	s.stopping.Store(true)
	s.log.Info("proxy is shutting down", "delay", s.opts.ShutdownDelay.String(), "timeout", s.opts.ShutdownTimeout.String())
	time.Sleep(s.opts.ShutdownDelay)
	if !s.drain(httpSrv, grpcSrv) {
		s.log.Warn("some requests didn't finish in time and were cut off; clients should resend them")
	}
	if metricsSrv != nil {
		_ = metricsSrv.Close()
	}
	s.logStop()
	return nil
}

func (s *Server) logStart(httpAddr string) {
	attrs := []any{"http", httpAddr, "grpc", s.opts.ListenGRPC, "metrics", s.opts.MetricsAddr}
	if s.opts.DryRun {
		attrs = append(attrs, "dry_run", true)
	} else {
		host, _ := upstreamHost(s.opts.UpstreamURL)
		attrs = append(attrs, "upstream", host)
	}
	policy := s.opts.PolicyPath
	if policy == "" {
		policy = "default"
	}
	s.log.Info("proxy started", append(attrs, "policy", policy, "max_in_flight_bytes", s.inFlight.max,
		"tls", s.tls.Load() != nil, "client_auth", s.accessMethod())...)
	s.warnAboutAccess()

	if missing := s.policy.Load().uncovered; len(missing) > 0 {
		s.log.Warn("the policy has no rule for some personal data, so it passes through unmasked; add a rule, or action: allow to accept this", "types", missing)
	}
	if len(s.opts.HashKey) == 0 {
		s.log.Warn("no hash key is set, so hashed values won't match across restarts or replicas; see --hash-key-file")
	}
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

func (s *Server) logStop() {
	m := s.metrics
	s.log.Info("proxy stopped", "received", m.EventsReceived.Load(), "forwarded", m.EventsForwarded.Load(),
		"dropped", m.EventsDropped.Load(), "failed", m.EventsFailed.Load(),
		"bytes_received", m.BytesReceived.Load(), "bytes_saved", m.BytesSaved.Load(), "pii_scrubbed", m.TotalPIIScrubbed())
}

// addProbes adds /healthz, which says that the proxy is running, and /readyz, which says that it should get traffic. The
// upstream doesn't affect either: restarting the proxy, or sending its traffic nowhere, wouldn't bring the upstream back.
func (s *Server) addProbes(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.stopping.Load() {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
}

func (s *Server) newMetricsMux() http.Handler {
	mux := http.NewServeMux()
	s.addProbes(mux)
	mux.Handle("/metrics", s.metrics.handler(s.log.Logger))
	return mux
}

func (s *Server) newIngestMux() http.Handler {
	mux := http.NewServeMux()
	s.addProbes(mux)
	ingest := s.requireToken(s.handleIngestHTTP)
	mux.HandleFunc("/v1/logs", ingest)
	for _, path := range []string{"/v1/traces", "/v1/metrics"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "vartio proxy only accepts logs; send traces and metrics straight to their own endpoint", http.StatusNotFound)
		})
	}
	mux.HandleFunc("/", ingest)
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
		s.log.repeated(msgInvalid, 1)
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

const (
	msgFull    = "proxy is full, so clients were told to retry; the upstream may be slow, or --max-in-flight-mb too low"
	msgStalled = "clients took too long to send a request and were cut off"
	msgInvalid = "clients sent requests that are too large or not valid logs"
)

func (s *Server) refused() {
	s.metrics.RequestsRefused.Add(1)
	s.log.repeated(msgFull, 1)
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
		s.refused()
		w.Header().Set("Retry-After", "1")
		http.Error(w, errBusy.Error(), http.StatusServiceUnavailable)
	case errors.Is(err, os.ErrDeadlineExceeded):
		s.log.repeated(msgStalled, 1)
		// Not 408, which OpenTelemetry clients don't retry
		http.Error(w, fmt.Sprintf("request took longer than %s to arrive", s.readTimeout), http.StatusServiceUnavailable)
	default:
		if r.Context().Err() == nil {
			s.log.repeated(msgInvalid, 1)
		}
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
	rules := s.policy.Load().rules
	b := batch{received: len(body)}
	var err error

	if isProtobuf(contentType) {
		var req collectorlogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			return b, fmt.Errorf("invalid OTLP protobuf: %w", err)
		}
		b.contentType = "application/x-protobuf"
		if b.kept, b.dropped = ProcessOTLPRequest(&req, rules, s.metrics); b.kept > 0 {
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
			if b.kept, b.dropped = ProcessOTLPRequest(&req, rules, s.metrics); b.kept > 0 {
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
	b.payload, b.kept, b.dropped, err = ProcessJSONBatch(body, rules, s.metrics)
	return b, err
}
