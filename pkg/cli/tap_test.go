package cli

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestTapHandlerOTLPAndNDJSON(t *testing.T) {
	var mu sync.Mutex
	agg := NewAuditAggregator(AuditOptions{
		RatePerGB:      2.50,
		SampleDuration: 5 * time.Minute,
	})
	handler := newTapHandler(&mu, agg)

	t.Run("OTLP JSON /v1/logs", func(t *testing.T) {
		otlpBody := `{
			"resourceLogs": [{
				"resource": {
					"attributes": [
						{"key": "service.name", "value": {"stringValue": "checkout-api"}}
					]
				},
				"scopeLogs": [{
					"logRecords": [
						{
							"severityText": "INFO",
							"body": {"stringValue": "User mikko@example.fi verified HETU 131052-308T"},
							"attributes": [{"key": "client_ip", "value": {"stringValue": "81.2.69.142"}}]
						},
						{
							"severityText": "DEBUG",
							"body": {"stringValue": "Cache miss key=abc"}
						}
					]
				}]
			}]
		}`

		req := httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewBufferString(otlpBody))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("NDJSON fallback", func(t *testing.T) {
		ndjson := "{\"service\":\"edge\",\"message\":\"GET /healthz 200 OK\"}\n{\"service\":\"auth\",\"message\":\"ok\"}\n"
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(ndjson))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
	})

	mu.Lock()
	report := agg.Report()
	mu.Unlock()

	if report.TotalEvents != 4 {
		t.Fatalf("expected 4 total events, got %d", report.TotalEvents)
	}
	if report.BloatEvents != 2 {
		t.Fatalf("expected 2 bloat events (DEBUG + /healthz), got %d", report.BloatEvents)
	}
	if len(report.Findings) != 3 {
		t.Fatalf("expected 3 PII findings (email, hetu, client_ip), got %d (%+v)", len(report.Findings), report.Findings)
	}
}

func TestTapHandlerOTLPProtobufAndGzip(t *testing.T) {
	var mu sync.Mutex
	agg := NewAuditAggregator(AuditOptions{
		RatePerGB:      2.50,
		SampleDuration: 5 * time.Minute,
	})
	handler := newTapHandler(&mu, agg)

	pbReq := &collectorlogspb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						{Key: "service.name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "payments-pb"}}},
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						LogRecords: []*logspb.LogRecord{
							{
								TimeUnixNano: uint64(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).UnixNano()),
								SeverityText: "INFO",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "Company 0112038-9 paid"}},
								Attributes: []*commonpb.KeyValue{
									{Key: "email", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "billing@example.fi"}}},
								},
							},
							{
								SeverityText: "DEBUG",
								Body:         &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "GET /readyz 200 OK"}},
							},
						},
					},
				},
			},
		},
	}

	rawProto, err := proto.Marshal(pbReq)
	if err != nil {
		t.Fatalf("marshal proto: %v", err)
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawProto); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/logs", &gzBuf)
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "gzip")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/x-protobuf" {
		t.Fatalf("expected application/x-protobuf response, got %q", ct)
	}
	var resp collectorlogspb.ExportLogsServiceResponse
	if err := proto.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal protobuf response: %v", err)
	}

	mu.Lock()
	report := agg.Report()
	mu.Unlock()

	if report.TotalEvents != 2 {
		t.Fatalf("expected 2 events, got %d", report.TotalEvents)
	}
	if report.BloatEvents != 1 {
		t.Fatalf("expected 1 bloat event, got %d", report.BloatEvents)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("expected 2 findings (ytunnus, email), got %d (%+v)", len(report.Findings), report.Findings)
	}
}

func TestTapUsesSeverityNumberWhenTextIsMissing(t *testing.T) {
	const tmpl = `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"severityNumber":%s,"body":{"stringValue":"probe /healthz failed"}}]}]}]}`
	for num, want := range map[string]string{
		`17`:                      "ERROR",
		`"SEVERITY_NUMBER_ERROR"`: "ERROR",
		`5`:                       "DEBUG",
	} {
		body := []byte(fmt.Sprintf(tmpl, num))
		jsonEvents, err := parseTapPayload(body)
		if err != nil {
			t.Fatalf("parseTapPayload(%s): %v", num, err)
		}
		var req collectorlogspb.ExportLogsServiceRequest
		if err := protojson.Unmarshal(body, &req); err != nil {
			t.Fatal(err)
		}
		for path, events := range map[string][]map[string]any{"json": jsonEvents, "protobuf": extractOTLPLogEvents(&req)} {
			if len(events) != 1 || events[0]["level"] != want {
				t.Errorf("%s severityNumber=%s: got %v, want level %s", path, num, events, want)
				continue
			}
			if keep := engine.AuditLogEvent(events[0]).Keep; keep != (want == "ERROR") {
				t.Errorf("%s severityNumber=%s: keep=%v", path, num, keep)
			}
		}
	}
}

func TestTapSeesNestedNumericAndScopePII(t *testing.T) {
	body := `{"resourceLogs":[{"scopeLogs":[{
		"scope":{"attributes":[{"key":"owner","value":{"stringValue":"anna@nordic.fi"}}]},
		"logRecords":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","body":{"stringValue":"ok"},"attributes":[
			{"key":"card","value":{"intValue":4111111111111111}},
			{"key":"payload","value":{"kvlistValue":{"values":[{"key":"to","value":{"stringValue":"FI2112345600000785"}}]}}}
		]}]}]}]}`
	events, err := parseTapPayload([]byte(body))
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%v err=%v", events, err)
	}
	counts := engine.AuditLogEvent(events[0]).PIICounts
	for _, want := range []engine.PIIType{engine.PIIEmail, engine.PIICreditCard, engine.PIIIBAN} {
		if counts[want] != 1 {
			t.Errorf("%s: found %d, want 1 (all: %v)", want, counts[want], counts)
		}
	}
}

func TestTapAcceptsLongLinesAndRefusesOversizedBodies(t *testing.T) {
	var mu sync.Mutex
	handler := newTapHandler(&mu, NewAuditAggregator(AuditOptions{}))
	for size, want := range map[int]int{100 << 10: http.StatusOK, 11 << 20: http.StatusRequestEntityTooLarge} {
		body := append([]byte(`{"message":"`), bytes.Repeat([]byte("a"), size)...)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/logs", bytes.NewReader(append(body, `"}`...))))
		if rec.Code != want {
			t.Errorf("%d byte line: status %d, want %d (%s)", size, rec.Code, want, strings.TrimSpace(rec.Body.String()))
		}
	}
}
