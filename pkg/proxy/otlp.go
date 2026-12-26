package proxy

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/justcompile/vartio/pkg/ingest"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

// ProcessOTLPRequest filters noisy LogRecords and scrubs PII in-place on an ExportLogsServiceRequest,
// preserving full OTLP metadata (Resource, Scope, TraceId, SpanId, Timestamps, typed Attributes).
func ProcessOTLPRequest(req *collectorlogspb.ExportLogsServiceRequest, rules *engine.RuleEngine, metrics *Metrics) (kept int, dropped int) {
	keptResources := make([]*logspb.ResourceLogs, 0, len(req.GetResourceLogs()))

	for _, rl := range req.GetResourceLogs() {
		service, env := extractOTLPResourceMeta(rl)
		resCtx := engine.EvalContext{Service: service, Env: env}
		resActionFn := func(t engine.PIIType) string {
			return rules.ActionForPIIContext(resCtx, t)
		}

		for _, attr := range rl.GetResource().GetAttributes() {
			scrubOTLPKeyValue(attr, resActionFn, metrics)
		}

		keptScopes := make([]*logspb.ScopeLogs, 0, len(rl.GetScopeLogs()))
		for _, sl := range rl.GetScopeLogs() {
			for _, attr := range sl.GetScope().GetAttributes() {
				scrubOTLPKeyValue(attr, resActionFn, metrics)
			}
			keptRecords := make([]*logspb.LogRecord, 0, len(sl.GetLogRecords()))
			for _, lr := range sl.GetLogRecords() {
				if processOTLPLogRecord(lr, service, env, rules, metrics) {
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

func extractOTLPResourceMeta(rl *logspb.ResourceLogs) (service string, env string) {
	service = "unknown"
	for _, attr := range rl.GetResource().GetAttributes() {
		switch attr.GetKey() {
		case "service.name":
			if s := attr.GetValue().GetStringValue(); s != "" {
				service = s
			}
		case "deployment.environment", "deployment.environment.name", "env", "environment":
			if s := attr.GetValue().GetStringValue(); s != "" {
				env = s
			}
		}
	}
	if service == "unknown" {
		// Collectors often set only k8s.deployment.name or k8s.container.name
		attrs := make(map[string]any, len(rl.GetResource().GetAttributes()))
		for _, attr := range rl.GetResource().GetAttributes() {
			attrs[attr.GetKey()] = anyValueToNative(attr.GetValue())
		}
		service = engine.ExtractService(attrs)
	}
	return service, env
}

func processOTLPLogRecord(
	lr *logspb.LogRecord,
	service string,
	env string,
	rules *engine.RuleEngine,
	metrics *Metrics,
) bool {
	evalCtx := buildOTLPEvalContext(lr, service, env)

	actionFn := func(t engine.PIIType) string {
		return rules.ActionForPIIContext(evalCtx, t)
	}

	bodyReason := scrubOTLPAnyValue(lr.GetBody(), actionFn, metrics)
	if evalCtx.Class == "" && bodyReason != "" {
		evalCtx.Class = bodyReason
	}

	for _, attr := range lr.GetAttributes() {
		attrReason := scrubOTLPKeyValue(attr, actionFn, metrics)
		if evalCtx.Class == "" && attrReason != "" {
			evalCtx.Class = attrReason
		}
	}

	return !rules.ShouldDropContext(evalCtx)
}

func buildOTLPEvalContext(lr *logspb.LogRecord, service, env string) engine.EvalContext {
	sevNum := lr.GetSeverityNumber()
	sevText := engine.OTLPLevel(lr.GetSeverityText(), int32(sevNum))

	noiseClass := ""
	if sevText == "DEBUG" || sevText == "TRACE" ||
		(sevNum >= logspb.SeverityNumber_SEVERITY_NUMBER_TRACE && sevNum <= logspb.SeverityNumber_SEVERITY_NUMBER_DEBUG4) {
		noiseClass = "debug_log"
	}

	bodyMsg := lr.GetBody().GetStringValue()
	recBytes := proto.Size(lr)
	if (len(bodyMsg) > engine.OversizedPayloadBytes || recBytes > engine.OversizedPayloadBytes) && noiseClass == "" {
		noiseClass = "oversized_payload"
	}

	var traceHex string
	if tid := lr.GetTraceId(); len(tid) > 0 && !isAllZeroBytes(tid) {
		traceHex = hex.EncodeToString(tid)
	}

	var fields map[string]any
	if attrs := lr.GetAttributes(); len(attrs) > 0 {
		fields = make(map[string]any, len(attrs))
	}

	ctx := engine.EvalContext{
		Service: service,
		Env:     env,
		Level:   sevText,
		Message: bodyMsg,
		Class:   noiseClass,
		TraceID: traceHex,
		Bytes:   recBytes,
		Fields:  fields,
	}

	for _, attr := range lr.GetAttributes() {
		k := attr.GetKey()
		goVal := anyValueToNative(attr.GetValue())
		if fields != nil {
			fields[k] = goVal
		}
		switch strings.ToLower(k) {
		case "status_code", "statuscode", "http.status_code", "http.response.status_code", "status":
			if code, ok := anyToInt(goVal); ok {
				ctx.StatusCode = code
			}
		case "latency_ms", "latencyms", "duration_ms", "http.server.duration":
			if ms, ok := anyToFloat(goVal); ok {
				ctx.LatencyMs = ms
			}
		case "error", "err", "exception.message", "exception.type":
			if goVal != nil && ctx.Error == "" {
				ctx.Error = fmt.Sprint(goVal)
			}
		case "env", "environment", "deployment.environment":
			if s, ok := goVal.(string); ok && ctx.Env == "" {
				ctx.Env = s
			}
		}
	}

	return ctx
}

func isAllZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func anyValueToNative(v *commonpb.AnyValue) any {
	if v == nil {
		return nil
	}
	switch val := v.Value.(type) {
	case *commonpb.AnyValue_StringValue:
		return val.StringValue
	case *commonpb.AnyValue_IntValue:
		return val.IntValue
	case *commonpb.AnyValue_DoubleValue:
		return val.DoubleValue
	case *commonpb.AnyValue_BoolValue:
		return val.BoolValue
	default:
		return nil
	}
}

func anyToInt(v any) (int, bool) {
	switch val := v.(type) {
	case int64:
		return int(val), true
	case int:
		return val, true
	case float64:
		return int(val), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(val))
		return n, err == nil
	default:
		return 0, false
	}
}

func anyToFloat(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case int64:
		return float64(val), true
	case int:
		return float64(val), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func scrubOTLPKeyValue(kv *commonpb.KeyValue, actionFn func(engine.PIIType) string, metrics *Metrics) string {
	if kv == nil || kv.GetValue() == nil {
		return ""
	}
	key := kv.GetKey()
	rawStr := anyValueAsString(kv.GetValue())
	if engine.IsSafeField(key, rawStr) {
		return ""
	}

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
	case *commonpb.AnyValue_IntValue, *commonpb.AnyValue_DoubleValue:
		if scrubbed, counts, found := engine.ScrubNumber(anyValueToNative(v), actionFn); found {
			v.Value = &commonpb.AnyValue_StringValue{StringValue: scrubbed}
			for t, cnt := range counts {
				metrics.AddPII(t, cnt)
			}
		}
		return ""
	case *commonpb.AnyValue_BytesValue:
		if !utf8.Valid(val.BytesValue) {
			return ""
		}
		scrubbed, noiseReason, counts := engine.ScrubText(string(val.BytesValue), actionFn)
		val.BytesValue = []byte(scrubbed)
		for t, cnt := range counts {
			metrics.AddPII(t, cnt)
		}
		return noiseReason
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
		return engine.ValueText(val.DoubleValue)
	case *commonpb.AnyValue_BoolValue:
		return fmt.Sprintf("%t", val.BoolValue)
	case *commonpb.AnyValue_BytesValue:
		return string(val.BytesValue)
	case *commonpb.AnyValue_ArrayValue: // e.g. http.request.header.authorization
		parts := make([]string, 0, len(val.ArrayValue.GetValues()))
		for _, elem := range val.ArrayValue.GetValues() {
			parts = append(parts, anyValueAsString(elem))
		}
		return strings.Join(parts, ",")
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
		events, err := engine.DecodeEvents(trimmed)
		if err != nil {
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
	scanner.Buffer(make([]byte, 64*1024), ingest.MaxBodyBytes+1)
	kept := 0
	dropped := 0

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		ev, err := engine.DecodeEvent(line)
		if err != nil {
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
	evalCtx := engine.BuildEvalContext(ev, "")
	if evalCtx.Level == "DEBUG" || evalCtx.Level == "TRACE" {
		evalCtx.Class = "debug_log"
	} else if evalCtx.Bytes > engine.OversizedPayloadBytes {
		evalCtx.Class = "oversized_payload"
	}

	actionFn := func(t engine.PIIType) string {
		return rules.ActionForPIIContext(evalCtx, t)
	}

	scrubbed, fieldNoise := scrubJSONMap(ev, actionFn, metrics)
	if evalCtx.Class == "" && fieldNoise != "" {
		evalCtx.Class = fieldNoise
	}

	if rules.ShouldDropContext(evalCtx) {
		return nil, false
	}
	return scrubbed, true
}

func scrubJSONMap(fields map[string]any, actionFn func(engine.PIIType) string, metrics *Metrics) (map[string]any, string) {
	out := make(map[string]any, len(fields))
	firstNoise := ""

	for k, v := range fields {
		strVal := engine.ValueText(v)
		if engine.IsSafeField(k, strVal) {
			out[k] = v
			continue
		}

		_, isMap := v.(map[string]any)
		if piiType, ok := engine.ClassifySensitiveKey(k, strVal); ok && !(isMap && engine.IsSecretKey(k)) {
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
		scrubbed, counts, found := engine.ScrubNumber(v, actionFn)
		if !found {
			return v, ""
		}
		for t, cnt := range counts {
			metrics.AddPII(t, cnt)
		}
		return scrubbed, ""
	}
}
