package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestExportedPolicyRoundtripInEngine(t *testing.T) {
	policyFile := filepath.Join(t.TempDir(), "policy.yaml")
	err := engine.SavePolicy(policyFile, engine.Policy{
		Version: "1",
		DropPatterns: []engine.DropPatternRule{
			{Template: "Cache miss for <*> in region <*>", Class: "debug_log", Action: "drop"},
		},
		PIIRules: []engine.PIIRedactRule{
			{Type: engine.PIIHetu, Action: "redact", Services: []string{"kyc"}},
			{Type: engine.PIIEmail, Action: "hash", Services: []string{"kyc"}},
		},
	})
	if err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	loaded, err := engine.LoadPolicy(policyFile)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	rules := engine.NewRuleEngine(loaded)
	if !rules.ShouldDrop("debug_log", "Cache miss for key=user_999 in region eu-central") {
		t.Fatal("expected Drain wildcard drop rule to match unseen dynamic cache-miss message")
	}
	if rules.ShouldDrop("", "Verified HETU 131052-308T") {
		t.Fatal("expected non-noise KYC message not to be dropped")
	}
	if got := rules.ActionForPII("kyc", engine.PIIHetu); got != "redact" {
		t.Fatalf("ActionForPII(kyc, hetu) = %q, want 'redact'", got)
	}
	if got := rules.ActionForPII("kyc", engine.PIIEmail); got != "hash" {
		t.Fatalf("ActionForPII(kyc, email) = %q, want 'hash'", got)
	}
}

type capturedUpstreamReq struct {
	contentType string
	apiKey      string
	body        []byte
}

func TestProxyEndToEndOTLPAndNDJSON(t *testing.T) {
	var mu sync.Mutex
	var upstreamReqs []capturedUpstreamReq

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			defer gz.Close()
			reader = gz
		}
		raw, err := io.ReadAll(reader)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		upstreamReqs = append(upstreamReqs, capturedUpstreamReq{
			contentType: r.Header.Get("Content-Type"),
			apiKey:      r.Header.Get("DD-API-KEY"),
			body:        raw,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	httpPort := freePort(t)
	grpcPort := freePort(t)
	metricsPort := freePort(t)

	srv, err := NewServer(Options{
		ListenHTTP:   fmt.Sprintf("127.0.0.1:%d", httpPort),
		ListenGRPC:   fmt.Sprintf("127.0.0.1:%d", grpcPort),
		MetricsAddr:  fmt.Sprintf("127.0.0.1:%d", metricsPort),
		UpstreamURL:  upstream.URL + "/v1/logs",
		Headers:      map[string]string{"DD-API-KEY": "secret-eu-key"},
		GzipUpstream: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Run(ctx)
	}()

	proxyHTTPURL := fmt.Sprintf("http://127.0.0.1:%d/v1/logs", httpPort)
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", metricsPort)

	// Wait for proxy listeners to come online
	for i := 0; i < 30; i++ {
		resp, err := http.Get(healthURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. Send OTLP/HTTP Protobuf batch (1 noisy /healthz + 1 PII-bearing record with TraceId)
	traceID := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	pbBatch := &collectorlogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "kyc-api"}}},
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						LogRecords: []*logspb.LogRecord{
							{
								SeverityText: "INFO",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "GET /healthz 200 OK"}},
							},
							{
								SeverityText: "INFO",
								TraceId:      traceID,
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "Verified FI HETU 131052-308T and SE 19811218-9876"}},
								Attributes: []*commonpb.KeyValue{
									{Key: "client_ip", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "84.249.10.20"}}},
								},
							},
						},
					},
				},
			},
		},
	}
	pbRaw, err := proto.Marshal(pbBatch)
	if err != nil {
		t.Fatal(err)
	}
	reqHTTP, _ := http.NewRequest(http.MethodPost, proxyHTTPURL, bytes.NewReader(pbRaw))
	reqHTTP.Header.Set("Content-Type", "application/x-protobuf")
	respHTTP, err := http.DefaultClient.Do(reqHTTP)
	if err != nil {
		t.Fatalf("POST OTLP/HTTP failed: %v", err)
	}
	respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from OTLP/HTTP, got %d", respHTTP.StatusCode)
	}

	// 2. Send OTLP/gRPC batch (1 DEBUG noise + 1 FI IBAN record)
	conn, err := grpc.NewClient(
		fmt.Sprintf("127.0.0.1:%d", grpcPort),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("gRPC client: %v", err)
	}
	defer conn.Close()
	grpcClient := collectorlogspb.NewLogsServiceClient(conn)

	_, err = grpcClient.Export(ctx, &collectorlogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "payments"}}},
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						LogRecords: []*logspb.LogRecord{
							{
								SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_DEBUG,
								Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "debug state dump"}},
							},
							{
								SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
								Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "Payout sent to FI2112345600000785"}},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("gRPC Export failed: %v", err)
	}

	// 3. Send NDJSON batch (1 /readyz noise + 1 email record)
	ndjson := "{\"service\":\"edge\",\"message\":\"GET /readyz 200 OK\"}\n{\"service\":\"billing\",\"message\":\"Invoice sent to user@nordic.fi\"}\n"
	respND, err := http.Post(proxyHTTPURL, "application/x-ndjson", strings.NewReader(ndjson))
	if err != nil {
		t.Fatalf("POST NDJSON failed: %v", err)
	}
	respND.Body.Close()
	if respND.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from NDJSON, got %d", respND.StatusCode)
	}

	// 4. Scrape Prometheus /metrics endpoint
	metricsResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort))
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	metricsBytes, _ := io.ReadAll(metricsResp.Body)
	metricsResp.Body.Close()
	metricsText := string(metricsBytes)

	for _, wantMetric := range []string{
		"vartio_proxy_events_received_total 6",
		"vartio_proxy_events_forwarded_total 3",
		"vartio_proxy_events_dropped_total 3",
		`vartio_proxy_pii_scrubbed_total{type="hetu"} 1`,
		`vartio_proxy_pii_scrubbed_total{type="se_personnummer"} 1`,
		`vartio_proxy_pii_scrubbed_total{type="iban"} 1`,
		`vartio_proxy_pii_scrubbed_total{type="email"} 1`,
	} {
		if !strings.Contains(metricsText, wantMetric) {
			t.Fatalf("expected metric %q in:\n%s", wantMetric, metricsText)
		}
	}

	// 5. Inspect forwarded upstream payloads to verify 100% OTLP fidelity + zero raw PII leakage
	mu.Lock()
	defer mu.Unlock()
	if len(upstreamReqs) != 3 {
		t.Fatalf("expected 3 upstream forwarded batches, got %d", len(upstreamReqs))
	}
	if upstreamReqs[0].apiKey != "secret-eu-key" {
		t.Fatalf("expected DD-API-KEY header to be forwarded, got %q", upstreamReqs[0].apiKey)
	}

	var fwdProto collectorlogspb.ExportLogsServiceRequest
	if err := proto.Unmarshal(upstreamReqs[0].body, &fwdProto); err != nil {
		t.Fatalf("unmarshal forwarded OTLP protobuf: %v", err)
	}
	recs := fwdProto.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()
	if len(recs) != 1 {
		t.Fatalf("expected 1 kept OTLP LogRecord, got %d", len(recs))
	}
	if !bytes.Equal(recs[0].GetTraceId(), traceID) {
		t.Fatalf("expected OTLP TraceId to be preserved intact, got %x", recs[0].GetTraceId())
	}
	fwdBody := recs[0].GetBody().GetStringValue()
	if strings.Contains(fwdBody, "131052-308T") || strings.Contains(fwdBody, "19811218-9876") {
		t.Fatalf("raw PII leaked in forwarded OTLP body: %q", fwdBody)
	}
	if !strings.Contains(fwdBody, "[REDACTED_HETU]") || !strings.Contains(fwdBody, "[REDACTED_SE_PNR]") {
		t.Fatalf("expected redaction markers in forwarded OTLP body, got %q", fwdBody)
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("proxy shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not shut down within 5s")
	}
}

func TestErrorBySeverityNumberIsNeverDropped(t *testing.T) {
	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	record := func(text string, num logspb.SeverityNumber) *collectorlogspb.ExportLogsServiceRequest {
		return &collectorlogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
				SeverityText:   text,
				SeverityNumber: num,
				Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{
					StringValue: "probe /healthz failed: connection refused",
				}},
			}}}},
		}}}
	}
	for _, c := range []struct {
		text string
		num  logspb.SeverityNumber
		kept int
	}{
		{"", logspb.SeverityNumber_SEVERITY_NUMBER_ERROR, 1},
		{"", logspb.SeverityNumber_SEVERITY_NUMBER_FATAL4, 1},
		{"SEVERE", logspb.SeverityNumber_SEVERITY_NUMBER_ERROR2, 1},
		{"", logspb.SeverityNumber_SEVERITY_NUMBER_INFO, 0},
		{"", logspb.SeverityNumber_SEVERITY_NUMBER_DEBUG, 0},
	} {
		if kept, _ := ProcessOTLPRequest(record(c.text, c.num), rules, NewMetrics()); kept != c.kept {
			t.Errorf("text=%q number=%s: kept=%d, want %d", c.text, c.num, kept, c.kept)
		}
	}
}

func TestOTLPScrubsScopeNumbersAndBytes(t *testing.T) {
	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) *commonpb.AnyValue {
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
	}
	num := func(n int64) *commonpb.AnyValue {
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: n}}
	}
	binary := []byte{0xff, 0xfe, 0x00}
	req := &collectorlogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{ScopeLogs: []*logspb.ScopeLogs{{
		Scope: &commonpb.InstrumentationScope{Name: "lib", Attributes: []*commonpb.KeyValue{{Key: "owner", Value: str("anna@nordic.fi")}}},
		LogRecords: []*logspb.LogRecord{
			{
				Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte("paid FI2112345600000785")}},
				Attributes: []*commonpb.KeyValue{
					{Key: "card", Value: num(4111111111111111)},
					{Key: "order_id", Value: num(1234567890123456789)},
				},
			},
			{Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: binary}}},
		},
	}}}}}

	metrics := NewMetrics()
	if kept, _ := ProcessOTLPRequest(req, rules, metrics); kept != 2 {
		t.Fatalf("kept=%d, want 2", kept)
	}
	scope := req.ResourceLogs[0].ScopeLogs[0]
	if got := scope.Scope.Attributes[0].Value.GetStringValue(); !strings.HasPrefix(got, "[HASH:") {
		t.Errorf("scope attribute not scrubbed: %q", got)
	}
	rec := scope.LogRecords[0]
	if got := string(rec.Body.GetBytesValue()); got != "paid [REDACTED_IBAN]" {
		t.Errorf("bytes body not scrubbed: %q", got)
	}
	if got := rec.Attributes[0].Value.GetStringValue(); got != "[REDACTED_CARD]" {
		t.Errorf("numeric card not scrubbed: %v", rec.Attributes[0])
	}
	if got := rec.Attributes[1].Value.GetIntValue(); got != 1234567890123456789 {
		t.Errorf("ordinary integer changed: %v", rec.Attributes[1])
	}
	if got := scope.LogRecords[1].Body.GetBytesValue(); !bytes.Equal(got, binary) {
		t.Errorf("binary body changed: %x", got)
	}
	if metrics.TotalPIIScrubbed() != 3 {
		t.Errorf("scrubbed count = %d, want 3", metrics.TotalPIIScrubbed())
	}
}

func TestJSONScrubsNumericPIIAndKeepsLargeIntegers(t *testing.T) {
	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	const event = `{"card":4111111111111111,"items":[{"pnr":198112189876}],"order_id":1234567890123456789}`
	const want = `{"card":"[REDACTED_CARD]","items":[{"pnr":"[REDACTED_SE_PNR]"}],"order_id":1234567890123456789}`
	for in, wantOut := range map[string]string{event: want, "[" + event + "]": "[" + want + "]"} {
		out, _, _, err := ProcessJSONBatch([]byte(in), rules, NewMetrics())
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(out)); got != wantOut {
			t.Errorf("got  %s\nwant %s", got, wantOut)
		}
	}
}

func TestSecretFieldsAreRedacted(t *testing.T) {
	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	const in = `{"db":{"password":"hunter2","port":5432},"headers":{"Authorization":["Basic dXNlcjpwYXNz"]},"message":"GET /x?api_key=abc123","secret":{"name":"db"}}`
	const want = `{"db":{"password":"[REDACTED_SECRET]","port":5432},"headers":{"Authorization":"[REDACTED_SECRET]"},"message":"GET /x?api_key=[REDACTED_SECRET]","secret":{"name":"db"}}`
	metrics := NewMetrics()
	out, _, _, err := ProcessJSONBatch([]byte(in), rules, metrics)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if n := metrics.PIICount(engine.PIISecret); n != 3 {
		t.Errorf("counted %d secrets, want 3", n)
	}

	str := func(s string) *commonpb.AnyValue {
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
	}
	req := otlpRequest("ok")
	rec := req.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	rec.Attributes = []*commonpb.KeyValue{
		{Key: "http.request.header.authorization", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{
			ArrayValue: &commonpb.ArrayValue{Values: []*commonpb.AnyValue{str("Bearer abc123def")}}}}},
		{Key: "db", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{
			KvlistValue: &commonpb.KeyValueList{Values: []*commonpb.KeyValue{{Key: "password", Value: str("hunter2")}}}}}},
	}
	ProcessOTLPRequest(req, rules, NewMetrics())
	if s := rec.String(); strings.Contains(s, "abc123def") || strings.Contains(s, "hunter2") {
		t.Errorf("OTLP attributes leak secrets: %s", s)
	}
}

func TestCardFieldsWithUnusualLengthsAreRedacted(t *testing.T) {
	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	const in = `{"card":4000123456789012343,"ean":"4123456789011","pan":"4123456789011","trace_id":4000123456789012343}`
	const want = `{"card":"[REDACTED_CREDIT_CARD]","ean":"4123456789011","pan":"[REDACTED_CREDIT_CARD]","trace_id":4000123456789012343}`
	out, _, _, err := ProcessJSONBatch([]byte(in), rules, NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Container logs often arrive over OTLP with no severity at all, only a level in the text.
func TestErrorInBodyTextIsNeverDropped(t *testing.T) {
	rules, err := engine.CompileRuleEngine(engine.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", engine.OversizedPayloadBytes+1)
	for _, c := range []struct {
		severity, body string
		kept           int
	}{
		{"", "2026-01-02 10:00:00 ERROR 1 --- [app] " + big, 1},
		{"SEVERE", big, 1},
		{"", "2026-01-02 10:00:00 INFO 1 --- [app] " + big, 0},
		{"INFO", big, 0},
		{"", `"GET /health HTTP/1.1" 503`, 1},
		{"", `"GET /health HTTP/1.1" 200`, 0},
	} {
		req := &collectorlogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
				SeverityText: c.severity,
				Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: c.body}},
			}}}},
		}}}
		if kept, _ := ProcessOTLPRequest(req, rules, NewMetrics()); kept != c.kept {
			t.Errorf("severity %q, body %.45q: kept=%d, want %d", c.severity, c.body, kept, c.kept)
		}
	}
}

func TestInternalIPMaskingIsOptIn(t *testing.T) {
	const in = `{"client_ip":"10.0.0.1","message":"10.0.0.2 to 81.2.69.142","ua_version":"24.1.2.80"}`
	masked := engine.DefaultPolicy()
	for i := range masked.PIIRules {
		if masked.PIIRules[i].Type == engine.PIIInternalIP || masked.PIIRules[i].Type == engine.PIIIPv4 {
			masked.PIIRules[i].Action = "redact"
		}
	}
	for name, c := range map[string]struct {
		policy   engine.Policy
		want     string
		scrubbed int
	}{
		"default": {engine.DefaultPolicy(), `{"client_ip":"10.0.0.1","message":"10.0.0.2 to ` + engine.HashPII("81.2.69.142") + `","ua_version":"24.1.2.80"}`, 1},
		"masked":  {masked, `{"client_ip":"[REDACTED_INTERNAL_IP]","message":"[REDACTED_INTERNAL_IP] to [REDACTED_IPV4]","ua_version":"24.1.2.80"}`, 3},
	} {
		rules, err := engine.CompileRuleEngine(c.policy)
		if err != nil {
			t.Fatal(err)
		}
		metrics := NewMetrics()
		out, _, _, err := ProcessJSONBatch([]byte(in), rules, metrics)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("%s: got  %s\nwant %s", name, got, c.want)
		}
		if got := metrics.TotalPIIScrubbed(); int(got) != c.scrubbed {
			t.Errorf("%s: scrubbed %d, want %d", name, got, c.scrubbed)
		}
	}
}

func TestServiceRulesApplyToKubernetesNames(t *testing.T) {
	policy := engine.Policy{Version: "1", PIIRules: []engine.PIIRedactRule{
		{Type: engine.PIIEmail, Action: "allow", Services: []string{"mailer"}},
		{Type: engine.PIIEmail, Action: "redact"},
	}}
	rules, err := engine.CompileRuleEngine(policy)
	if err != nil {
		t.Fatal(err)
	}
	for service, want := range map[string]string{"mailer": "to anna@nordic.fi", "other": "to [REDACTED_EMAIL]"} {
		out, _, _, err := ProcessJSONBatch([]byte(`{"_msg":"to anna@nordic.fi","kubernetes.container_name":"`+service+`"}`), rules, NewMetrics())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(out), `"_msg":"`+want+`"`) {
			t.Errorf("JSON from %s: %s", service, out)
		}

		str := func(s string) *commonpb.AnyValue {
			return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
		}
		req := &collectorlogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
			Resource:  &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{Key: "k8s.container.name", Value: str(service)}}},
			ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{Body: str("to anna@nordic.fi")}}}},
		}}}
		ProcessOTLPRequest(req, rules, NewMetrics())
		if got := req.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Body.GetStringValue(); got != want {
			t.Errorf("OTLP from %s: %q, want %q", service, got, want)
		}
	}
}
