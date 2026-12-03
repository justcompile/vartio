package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type TapOptions struct {
	Port             int
	Duration         time.Duration
	RatePerGB        float64
	ExportConfigPath string
}

// Tap starts a local-only passive OTLP/HTTP JSON listener on 127.0.0.1:<Port>
// for the configured duration (or until Ctrl+C), then renders an AuditReport.
func Tap(ctx context.Context, opts TapOptions) error {
	if opts.Port <= 0 {
		opts.Port = 4318
	}
	if opts.Duration <= 0 {
		opts.Duration = 5 * time.Minute
	}
	if opts.RatePerGB <= 0 {
		opts.RatePerGB = defaultRatePerGB
	}

	ctx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	ctx, cancelTimeout := context.WithTimeout(ctx, opts.Duration)
	defer cancelTimeout()

	var mu sync.Mutex
	agg := NewAuditAggregator(AuditOptions{
		RatePerGB:      opts.RatePerGB,
		SampleDuration: opts.Duration,
	})

	handler := newTapHandler(&mu, agg)
	addr := fmt.Sprintf("127.0.0.1:%d", opts.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	start := time.Now()
	fmt.Fprintf(os.Stderr, "Listening for OTLP/HTTP JSON logs on http://%s/v1/logs for %s (Ctrl+C to stop early)...\n", addr, opts.Duration)

	select {
	case err := <-errCh:
		if err != nil {
			return err
		}
	case <-ctx.Done():
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelShutdown()
	_ = srv.Shutdown(shutdownCtx)

	elapsed := time.Since(start)
	if elapsed < time.Second {
		elapsed = time.Second
	}

	mu.Lock()
	agg.opts.SampleDuration = elapsed.Round(time.Second)
	report := agg.Report()
	mu.Unlock()

	return finishAuditReport(report, opts.ExportConfigPath)
}

func newTapHandler(mu *sync.Mutex, agg *AuditAggregator) http.Handler {
	mux := http.NewServeMux()
	ingest := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()

		body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20)) // 10 MiB max per request
		if err != nil {
			http.Error(w, "failed to read body", http.StatusBadRequest)
			return
		}

		events, err := parseTapPayload(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		mu.Lock()
		for _, ev := range events {
			agg.Add(ev)
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partialSuccess":{}}`))
	}

	mux.HandleFunc("/v1/logs", ingest)
	mux.HandleFunc("/", ingest)
	return mux
}

type otlpLogsRequest struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []otlpAttr `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				TimeUnixNano string     `json:"timeUnixNano"`
				SeverityText string     `json:"severityText"`
				Body         otlpValue  `json:"body"`
				Attributes   []otlpAttr `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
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
					if lr.SeverityText != "" {
						ev["level"] = lr.SeverityText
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
