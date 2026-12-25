package cli

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/grpc"
	_ "google.golang.org/grpc/encoding/gzip" // Enable transparent gzip decompression on OTLP/gRPC
	"google.golang.org/protobuf/proto"
)

type TapOptions struct {
	Port             int
	GRPCPort         int
	Duration         time.Duration
	Provider         string
	Cloud            string
	RatePerGB        float64
	EgressRatePerGB  float64
	EgressRateSet    bool
	ExportConfigPath string
	Format           string
	FailOnPII        bool
}

type otlpGRPCLogsServer struct {
	collectorlogspb.UnimplementedLogsServiceServer
	mu  *sync.Mutex
	agg *AuditAggregator
}

func (s *otlpGRPCLogsServer) Export(_ context.Context, req *collectorlogspb.ExportLogsServiceRequest) (*collectorlogspb.ExportLogsServiceResponse, error) {
	events := extractOTLPLogEvents(req)
	s.mu.Lock()
	for _, ev := range events {
		s.agg.Add(ev)
	}
	s.mu.Unlock()
	return &collectorlogspb.ExportLogsServiceResponse{}, nil
}

// Tap starts local-only passive OTLP/HTTP (127.0.0.1:<Port>) and optional OTLP/gRPC (127.0.0.1:<GRPCPort>)
// listeners for the configured duration (or until Ctrl+C), then renders an AuditReport.
func Tap(ctx context.Context, opts TapOptions) error {
	if opts.Port <= 0 {
		opts.Port = 4318
	}
	if opts.Duration <= 0 {
		opts.Duration = 5 * time.Minute
	}
	auditOpts := AuditOptions{
		Provider:         opts.Provider,
		Cloud:            opts.Cloud,
		RatePerGB:        opts.RatePerGB,
		EgressRatePerGB:  opts.EgressRatePerGB,
		EgressRateSet:    opts.EgressRateSet,
		SampleDuration:   opts.Duration,
		ExportConfigPath: opts.ExportConfigPath,
		Format:           opts.Format,
		FailOnPII:        opts.FailOnPII,
	}
	if _, _, _, err := ResolvePricing(auditOpts); err != nil {
		return err
	}

	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	ctx, cancelTimeout := context.WithTimeout(ctx, opts.Duration)
	defer cancelTimeout()

	var mu sync.Mutex
	agg := NewAuditAggregator(auditOpts)

	handler := newTapHandler(&mu, agg)
	httpAddr := fmt.Sprintf("127.0.0.1:%d", opts.Port)
	httpLn, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen HTTP on %s: %w", httpAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var grpcSrv *grpc.Server
	var grpcAddr string
	if opts.GRPCPort > 0 {
		grpcAddr = fmt.Sprintf("127.0.0.1:%d", opts.GRPCPort)
		grpcLn, err := net.Listen("tcp", grpcAddr)
		if err != nil {
			_ = httpLn.Close()
			return fmt.Errorf("listen gRPC on %s: %w", grpcAddr, err)
		}
		grpcSrv = grpc.NewServer(grpc.MaxRecvMsgSize(10 << 20))
		collectorlogspb.RegisterLogsServiceServer(grpcSrv, &otlpGRPCLogsServer{
			mu:  &mu,
			agg: agg,
		})
		go func() {
			if err := grpcSrv.Serve(grpcLn); err != nil {
				errCh <- err
			}
		}()
	}

	start := time.Now()
	if grpcSrv != nil {
		fmt.Fprintf(os.Stderr, "Listening for OTLP logs on http://%s/v1/logs and grpc://%s for %s (Ctrl+C to stop early)...\n",
			httpAddr, grpcAddr, opts.Duration)
	} else {
		fmt.Fprintf(os.Stderr, "Listening for OTLP/HTTP logs (Protobuf & JSON) on http://%s/v1/logs for %s (Ctrl+C to stop early)...\n",
			httpAddr, opts.Duration)
	}

	select {
	case err := <-errCh:
		if err != nil {
			if grpcSrv != nil {
				grpcSrv.Stop()
			}
			_ = httpSrv.Close()
			return err
		}
	case <-ctx.Done():
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelShutdown()
	_ = httpSrv.Shutdown(shutdownCtx)
	if grpcSrv != nil {
		stopped := make(chan struct{})
		go func() {
			grpcSrv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-shutdownCtx.Done():
			grpcSrv.Stop()
		}
	}

	elapsed := time.Since(start)
	if elapsed < time.Second {
		elapsed = time.Second
	}

	mu.Lock()
	agg.opts.SampleDuration = elapsed.Round(time.Second)
	report := agg.Report()
	mu.Unlock()

	auditOpts.SampleDuration = elapsed.Round(time.Second)
	return finishAuditReport(report, auditOpts)
}

func newTapHandler(mu *sync.Mutex, agg *AuditAggregator) http.Handler {
	mux := http.NewServeMux()
	ingest := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()

		body, err := readTapBody(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		isProto := isProtobufContentType(r.Header.Get("Content-Type"))
		var events []map[string]any
		if isProto {
			events, err = parseOTLPProtobuf(body)
		} else {
			events, err = parseTapPayload(body)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		mu.Lock()
		for _, ev := range events {
			agg.Add(ev)
		}
		mu.Unlock()

		if isProto {
			respBytes, err := proto.Marshal(&collectorlogspb.ExportLogsServiceResponse{})
			if err != nil {
				http.Error(w, "failed to encode protobuf response", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(respBytes)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
	}

	mux.HandleFunc("/v1/logs", ingest)
	mux.HandleFunc("/", ingest)
	return mux
}

func readTapBody(r *http.Request) ([]byte, error) {
	const maxBodyBytes = 10 << 20 // 10 MiB
	var reader io.Reader = io.LimitReader(r.Body, maxBodyBytes)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body: %w", err)
		}
		defer gz.Close()
		reader = io.LimitReader(gz, maxBodyBytes)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read body: %w", err)
	}
	return body, nil
}

func isProtobufContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "application/x-protobuf") || strings.Contains(ct, "application/protobuf")
}

func parseOTLPProtobuf(body []byte) ([]map[string]any, error) {
	var req collectorlogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("invalid OTLP protobuf payload: %w", err)
	}
	return extractOTLPLogEvents(&req), nil
}

func extractOTLPLogEvents(req *collectorlogspb.ExportLogsServiceRequest) []map[string]any {
	var out []map[string]any
	for _, rl := range req.GetResourceLogs() {
		service := ""
		resourceAttrs := make(map[string]any)
		for _, attr := range rl.GetResource().GetAttributes() {
			if val, ok := anyValueToGo(attr.GetValue()); ok {
				if attr.GetKey() == "service.name" {
					service = fmt.Sprint(val)
				} else {
					resourceAttrs[attr.GetKey()] = val
				}
			}
		}

		for _, sl := range rl.GetScopeLogs() {
			for _, lr := range sl.GetLogRecords() {
				ev := make(map[string]any, len(resourceAttrs)+len(lr.GetAttributes())+4)
				for k, v := range resourceAttrs {
					ev[k] = v
				}
				if service != "" {
					ev["service"] = service
				}
				if lr.GetTimeUnixNano() > 0 {
					ev["timestamp"] = time.Unix(0, int64(lr.GetTimeUnixNano())).UTC().Format(time.RFC3339Nano)
				}
				if level := engine.OTLPLevel(lr.GetSeverityText(), int32(lr.GetSeverityNumber())); level != "" {
					ev["level"] = level
				}
				if msg, ok := anyValueToGo(lr.GetBody()); ok {
					ev["message"] = msg
				}
				for _, attr := range lr.GetAttributes() {
					if val, ok := anyValueToGo(attr.GetValue()); ok {
						ev[attr.GetKey()] = val
					}
				}
				out = append(out, ev)
			}
		}
	}
	return out
}

func anyValueToGo(v *commonpb.AnyValue) (any, bool) {
	if v == nil {
		return nil, false
	}
	switch val := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		return val.StringValue, true
	case *commonpb.AnyValue_IntValue:
		return val.IntValue, true
	case *commonpb.AnyValue_DoubleValue:
		return val.DoubleValue, true
	case *commonpb.AnyValue_BoolValue:
		return val.BoolValue, true
	case *commonpb.AnyValue_ArrayValue:
		arr := make([]any, 0, len(val.ArrayValue.GetValues()))
		for _, elem := range val.ArrayValue.GetValues() {
			if converted, ok := anyValueToGo(elem); ok {
				arr = append(arr, converted)
			}
		}
		return arr, true
	case *commonpb.AnyValue_KvlistValue:
		m := make(map[string]any, len(val.KvlistValue.GetValues()))
		for _, kv := range val.KvlistValue.GetValues() {
			if converted, ok := anyValueToGo(kv.GetValue()); ok {
				m[kv.GetKey()] = converted
			}
		}
		return m, true
	default:
		return nil, false
	}
}

type otlpLogsRequest struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []otlpAttr `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				TimeUnixNano   string       `json:"timeUnixNano"`
				SeverityNumber otlpSeverity `json:"severityNumber"`
				SeverityText   string       `json:"severityText"`
				Body           otlpValue    `json:"body"`
				Attributes     []otlpAttr   `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

// otlpSeverity accepts both encodings protobuf JSON allows for enums: the number or the enum name.
type otlpSeverity int32

func (s *otlpSeverity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err == nil {
		*s = otlpSeverity(logspb.SeverityNumber_value[name])
		return nil
	}
	var n int32
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*s = otlpSeverity(n)
	return nil
}

type otlpAttr struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

type otlpValue struct {
	StringValue *string  `json:"stringValue"`
	IntValue    *string  `json:"intValue"`
	DoubleValue *float64 `json:"doubleValue"`
	BoolValue   *bool    `json:"boolValue"`
}

func (v otlpValue) toAny() (any, bool) {
	switch {
	case v.StringValue != nil:
		return *v.StringValue, true
	case v.IntValue != nil:
		return *v.IntValue, true
	case v.DoubleValue != nil:
		return *v.DoubleValue, true
	case v.BoolValue != nil:
		return *v.BoolValue, true
	default:
		return nil, false
	}
}

func parseTapPayload(body []byte) ([]map[string]any, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}

	// 1. Try OTLP/HTTP JSON (ExportLogsServiceRequest)
	var otlpReq otlpLogsRequest
	if err := json.Unmarshal(trimmed, &otlpReq); err == nil && len(otlpReq.ResourceLogs) > 0 {
		var out []map[string]any
		for _, rl := range otlpReq.ResourceLogs {
			service := ""
			resourceAttrs := make(map[string]any)
			for _, attr := range rl.Resource.Attributes {
				if val, ok := attr.Value.toAny(); ok {
					if attr.Key == "service.name" {
						service = fmt.Sprint(val)
					} else {
						resourceAttrs[attr.Key] = val
					}
				}
			}

			for _, sl := range rl.ScopeLogs {
				for _, lr := range sl.LogRecords {
					ev := make(map[string]any, len(resourceAttrs)+len(lr.Attributes)+3)
					for k, v := range resourceAttrs {
						ev[k] = v
					}
					if service != "" {
						ev["service"] = service
					}
					if level := engine.OTLPLevel(lr.SeverityText, int32(lr.SeverityNumber)); level != "" {
						ev["level"] = level
					}
					if msg, ok := lr.Body.toAny(); ok {
						ev["message"] = msg
					}
					for _, attr := range lr.Attributes {
						if val, ok := attr.Value.toAny(); ok {
							ev[attr.Key] = val
						}
					}
					out = append(out, ev)
				}
			}
		}
		return out, nil
	}

	// 2. Fallback: JSON array
	if trimmed[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, fmt.Errorf("invalid JSON array: %w", err)
		}
		return arr, nil
	}

	// 3. Fallback: single JSON object or NDJSON
	var lines []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			return nil, fmt.Errorf("invalid JSON/NDJSON payload: %w", err)
		}
		lines = append(lines, obj)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}
