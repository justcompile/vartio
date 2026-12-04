package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/justcompile/vartio/pkg/engine"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
)

// ProcessOTLPRequest filters noisy LogRecords and scrubs PII in-place on an ExportLogsServiceRequest,
// preserving full OTLP metadata (Resource, Scope, TraceId, SpanId, Timestamps, typed Attributes).
func ProcessOTLPRequest(req *collectorlogspb.ExportLogsServiceRequest, rules *engine.RuleEngine, metrics *Metrics) (kept int, dropped int) {
	keptResources := make([]*logspb.ResourceLogs, 0, len(req.GetResourceLogs()))

	for _, rl := range req.GetResourceLogs() {
		service := extractOTLPService(rl)
		actionFn := func(t engine.PIIType) string {
			return rules.ActionForPII(service, t)
		}

		for _, attr := range rl.GetResource().GetAttributes() {
			scrubOTLPKeyValue(attr, actionFn, metrics)
		}

		keptScopes := make([]*logspb.ScopeLogs, 0, len(rl.GetScopeLogs()))
		for _, sl := range rl.GetScopeLogs() {
			keptRecords := make([]*logspb.LogRecord, 0, len(sl.GetLogRecords()))
			for _, lr := range sl.GetLogRecords() {
				if processOTLPLogRecord(lr, rules, actionFn, metrics) {
					kept++
					keptRecords = append(keptRecords, lr)
				} else {
					dropped++
				}
			}
			if len(keptRecords) > 0 {
				sl.LogRecords = keptRecords
				keptScopes = append(keptScopes, sl)
			}
		}

		if len(keptScopes) > 0 {
			rl.ScopeLogs = keptScopes
			keptResources = append(keptResources, rl)
		}
	}

	req.ResourceLogs = keptResources
	return kept, dropped
}

func extractOTLPService(rl *logspb.ResourceLogs) string {
	for _, attr := range rl.GetResource().GetAttributes() {
		if attr.GetKey() == "service.name" {
			if s := attr.GetValue().GetStringValue(); s != "" {
				return s
			}
		}
	}
	return "unknown"
}

func processOTLPLogRecord(
	lr *logspb.LogRecord,
	rules *engine.RuleEngine,
	actionFn func(engine.PIIType) string,
	metrics *Metrics,
) bool {
	noiseReason := ""
	sevText := strings.ToUpper(strings.TrimSpace(lr.GetSeverityText()))
	sevNum := lr.GetSeverityNumber()
	if sevText == "DEBUG" || sevText == "TRACE" ||
		(sevNum >= logspb.SeverityNumber_SEVERITY_NUMBER_TRACE && sevNum <= logspb.SeverityNumber_SEVERITY_NUMBER_DEBUG4) {
		noiseReason = "debug_log"
	}

	bodyMsg := lr.GetBody().GetStringValue()
	if len(bodyMsg) > engine.OversizedPayloadBytes && noiseReason == "" {
		noiseReason = "oversized_payload"
	}

	bodyReason := scrubOTLPAnyValue(lr.GetBody(), actionFn, metrics)
	if noiseReason == "" && bodyReason != "" {
		noiseReason = bodyReason
	}

	for _, attr := range lr.GetAttributes() {
		attrReason := scrubOTLPKeyValue(attr, actionFn, metrics)
		if noiseReason == "" && attrReason != "" {
			noiseReason = attrReason
		}
	}

	return !rules.ShouldDrop(noiseReason, bodyMsg)
}

func scrubOTLPKeyValue(kv *commonpb.KeyValue, actionFn func(engine.PIIType) string, metrics *Metrics) string {
	if kv == nil || kv.GetValue() == nil {
		return ""
	}
	key := kv.GetKey()
	if engine.IsSafeKey(key) {
		return ""
	}

	rawStr := anyValueAsString(kv.GetValue())
	if piiType, ok := engine.ClassifySensitiveKey(key, rawStr); ok {
		action := actionFn(piiType)
		switch action {
		case "", "allow", "none":
			return ""
		case "hash":
			metrics.AddPII(piiType, 1)
			kv.Value = &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: engine.HashPII(rawStr)}}
			return ""
		default:
			metrics.AddPII(piiType, 1)
			kv.Value = &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "[REDACTED_" + strings.ToUpper(string(piiType)) + "]"}}
			return ""
		}
	}

	return scrubOTLPAnyValue(kv.GetValue(), actionFn, metrics)
}

func scrubOTLPAnyValue(v *commonpb.AnyValue, actionFn func(engine.PIIType) string, metrics *Metrics) string {
	if v == nil {
		return ""
	}
	switch val := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		scrubbed, noiseReason, counts := engine.ScrubText(val.StringValue, actionFn)
		val.StringValue = scrubbed
		for t, cnt := range counts {
			metrics.AddPII(t, cnt)
		}
		return noiseReason
	case *commonpb.AnyValue_ArrayValue:
		firstNoise := ""
		for _, elem := range val.ArrayValue.GetValues() {
			if nr := scrubOTLPAnyValue(elem, actionFn, metrics); firstNoise == "" && nr != "" {
				firstNoise = nr
			}
		}
		return firstNoise
	case *commonpb.AnyValue_KvlistValue:
		firstNoise := ""
		for _, kv := range val.KvlistValue.GetValues() {
			if nr := scrubOTLPKeyValue(kv, actionFn, metrics); firstNoise == "" && nr != "" {
				firstNoise = nr
			}
		}
		return firstNoise
	default:
		return ""
	}
}

func anyValueAsString(v *commonpb.AnyValue) string {
	switch val := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		return val.StringValue
	case *commonpb.AnyValue_IntValue:
		return fmt.Sprintf("%d", val.IntValue)
	case *commonpb.AnyValue_DoubleValue:
		return fmt.Sprintf("%v", val.DoubleValue)
	case *commonpb.AnyValue_BoolValue:
		return fmt.Sprintf("%t", val.BoolValue)
	default:
		return ""
	}
}

// ProcessJSONBatch filters and scrubs either a JSON array of log objects or an NDJSON payload.
func ProcessJSONBatch(body []byte, rules *engine.RuleEngine, metrics *Metrics) ([]byte, int, int, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, 0, 0, nil
	}

	if trimmed[0] == '[' {
		var events []map[string]any
		if err := json.Unmarshal(trimmed, &events); err != nil {
			return nil, 0, 0, fmt.Errorf("invalid JSON array: %w", err)
		}
		keptEvents := make([]map[string]any, 0, len(events))
		dropped := 0
		for _, ev := range events {
			if scrubbed, ok := processJSONMapEvent(ev, rules, metrics); ok {
				keptEvents = append(keptEvents, scrubbed)
			} else {
				dropped++
			}
		}
		if len(keptEvents) == 0 {
			return nil, 0, dropped, nil
		}
		out, err := json.Marshal(keptEvents)
		return out, len(keptEvents), dropped, err
	}

	var outBuf bytes.Buffer
	enc := json.NewEncoder(&outBuf)
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 64*1024), 10<<20)
	kept := 0
	dropped := 0

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, 0, 0, fmt.Errorf("invalid NDJSON line: %w", err)
		}
		if scrubbed, ok := processJSONMapEvent(ev, rules, metrics); ok {
			if err := enc.Encode(scrubbed); err != nil {
				return nil, 0, 0, err
			}
			kept++
		} else {
			dropped++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, 0, 0, err
	}
	if kept == 0 {
		return nil, 0, dropped, nil
	}
	return outBuf.Bytes(), kept, dropped, nil
}

func processJSONMapEvent(ev map[string]any, rules *engine.RuleEngine, metrics *Metrics) (map[string]any, bool) {
	service := "unknown"
	for _, k := range []string{"service", "service_name", "app", "application"} {
		if s, ok := ev[k].(string); ok && s != "" {
			service = s
			break
		}
	}

	actionFn := func(t engine.PIIType) string {
		return rules.ActionForPII(service, t)
	}

	noiseReason := ""
	for k, v := range ev {
		low := strings.ToLower(k)
		if low == "level" || low == "severity" || low == "log_level" || low == "loglevel" {
			if s, ok := v.(string); ok {
				u := strings.ToUpper(strings.TrimSpace(s))
				if u == "DEBUG" || u == "TRACE" {
					noiseReason = "debug_log"
				}
			}
		}
	}

	rawMsg := ""
	for _, k := range []string{"message", "msg", "log"} {
		if s, ok := ev[k].(string); ok && s != "" {
			rawMsg = s
			break
		}
	}

	scrubbed, fieldNoise := scrubJSONMap(ev, actionFn, metrics)
	if noiseReason == "" && fieldNoise != "" {
		noiseReason = fieldNoise
	}

	if rules.ShouldDrop(noiseReason, rawMsg) {
		return nil, false
	}
	return scrubbed, true
}

func scrubJSONMap(fields map[string]any, actionFn func(engine.PIIType) string, metrics *Metrics) (map[string]any, string) {
	out := make(map[string]any, len(fields))
	firstNoise := ""

	for k, v := range fields {
		if engine.IsSafeKey(k) {
			out[k] = v
			continue
		}

		strVal := fmt.Sprint(v)
		if piiType, ok := engine.ClassifySensitiveKey(k, strVal); ok {
			action := actionFn(piiType)
			switch action {
			case "", "allow", "none":
				out[k] = v
			case "hash":
				metrics.AddPII(piiType, 1)
				out[k] = engine.HashPII(strVal)
			default:
				metrics.AddPII(piiType, 1)
				out[k] = "[REDACTED_" + strings.ToUpper(string(piiType)) + "]"
			}
			continue
		}

		cleanedVal, nr := scrubJSONValue(v, actionFn, metrics)
		if firstNoise == "" && nr != "" {
			firstNoise = nr
		}
		out[k] = cleanedVal
	}
	return out, firstNoise
}

func scrubJSONValue(v any, actionFn func(engine.PIIType) string, metrics *Metrics) (any, string) {
	switch val := v.(type) {
	case string:
		if len(val) > engine.OversizedPayloadBytes {
			scrubbed, _, counts := engine.ScrubText(val, actionFn)
			for t, cnt := range counts {
				metrics.AddPII(t, cnt)
			}
			return scrubbed, "oversized_payload"
		}
		scrubbed, nr, counts := engine.ScrubText(val, actionFn)
		for t, cnt := range counts {
			metrics.AddPII(t, cnt)
		}
		return scrubbed, nr
	case map[string]any:
		return scrubJSONMap(val, actionFn, metrics)
	case []any:
		out := make([]any, len(val))
		firstNoise := ""
		for i, elem := range val {
			cleaned, nr := scrubJSONValue(elem, actionFn, metrics)
			if firstNoise == "" && nr != "" {
				firstNoise = nr
			}
			out[i] = cleaned
		}
		return out, firstNoise
	default:
		return v, ""
	}
}
