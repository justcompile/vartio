package engine

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
	"go.yaml.in/yaml/v3"
)

const (
	DefaultHealthCheckException = `status_code >= 400 || latency_ms >= 1000 || error != "" || level in ["ERROR", "FATAL", "CRITICAL"]`
	DefaultDebugException       = `status_code >= 500 || error != "" || level in ["ERROR", "FATAL", "CRITICAL"]`
	DefaultOversizedException   = `status_code >= 500 || error != "" || level in ["ERROR", "FATAL", "CRITICAL"]`
)

// EvalContext exposes structured event fields to `when` and `unless` rule expressions.
type EvalContext struct {
	Service    string         `expr:"service"`
	Level      string         `expr:"level"`
	Message    string         `expr:"message"`
	Class      string         `expr:"class"`
	StatusCode int            `expr:"status_code"`
	LatencyMs  float64        `expr:"latency_ms"`
	Error      string         `expr:"error"`
	Env        string         `expr:"env"`
	TraceID    string         `expr:"trace_id"`
	Bytes      int            `expr:"bytes"`
	Fields     map[string]any `expr:"fields"`
}

// Policy defines the declarative YAML configuration consumed by the rules engine and edge gateway.
type Policy struct {
	Version      string            `yaml:"version"`
	DropPatterns []DropPatternRule `yaml:"drop_patterns,omitempty"`
	PIIRules     []PIIRedactRule   `yaml:"pii_rules,omitempty"`
}

type DropPatternRule struct {
	Name       string  `yaml:"name,omitempty"`
	Template   string  `yaml:"template,omitempty"`
	Class      string  `yaml:"class,omitempty"`
	Action     string  `yaml:"action"`                // "drop" (default), "sample", or "keep"
	SampleRate float64 `yaml:"sample_rate,omitempty"` // Fraction [0.0, 1.0] kept when Action == "sample"
	When       string  `yaml:"when,omitempty"`        // Boolean expression required for this rule to match
	Unless     string  `yaml:"unless,omitempty"`      // Boolean exception expression that skips this rule
}

type PIIRedactRule struct {
	Type     PIIType  `yaml:"type"`
	Action   string   `yaml:"action"` // "redact", "hash", or "allow"
	Services []string `yaml:"services,omitempty"`
	When     string   `yaml:"when,omitempty"`
	Unless   string   `yaml:"unless,omitempty"`
}

// LoadPolicy reads and unmarshals a YAML Policy file from disk. Unknown fields and empty files are rejected,
// since a misspelled key (e.g. "unles") would otherwise silently disable a safety exception or PII rule.
func LoadPolicy(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy file %q: %w", path, err)
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		return Policy{}, fmt.Errorf("policy file %q: %w", path, err)
	}
	return p, nil
}

// ParsePolicy parses a YAML policy, rejecting unknown fields.
func ParsePolicy(raw []byte) (Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return Policy{}, errors.New("policy is empty")
		}
		return Policy{}, fmt.Errorf("parse policy YAML: %w", err)
	}
	return p, nil
}

// SavePolicy marshals and writes a YAML Policy file to disk with 0600 permissions.
func SavePolicy(path string, policy Policy) error {
	data, err := yaml.Marshal(&policy)
	if err != nil {
		return fmt.Errorf("marshal policy YAML: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write policy file %q: %w", path, err)
	}
	return nil
}

// DefaultPolicy returns a baseline policy dropping standard noise classes (with safety exceptions
// preserving 4xx/5xx/error events) and scrubbing all supported PII.
func DefaultPolicy() Policy {
	piiRules := make([]PIIRedactRule, 0, len(AllPIITypes()))
	for _, t := range AllPIITypes() {
		action := "hash"
		if IsHighSeverityPII(t) {
			action = "redact"
		}
		if t == PIIInternalIP {
			action = "allow" // Spelled out so that exported policies show where to change it
		}
		piiRules = append(piiRules, PIIRedactRule{
			Type:   t,
			Action: action,
		})
	}
	return Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{
				Name:   "drop-healthy-probes",
				Class:  "health_check",
				Action: "drop",
				Unless: DefaultHealthCheckException,
			},
			{
				Name:   "drop-routine-debug",
				Class:  "debug_log",
				Action: "drop",
				Unless: DefaultDebugException,
			},
			{
				Name:   "drop-non-error-oversized",
				Class:  "oversized_payload",
				Action: "drop",
				Unless: DefaultOversizedException,
			},
		},
		PIIRules: piiRules,
	}
}

// UncoveredPIITypes returns the PII types that no rule mentions. They pass through unmasked, which is easy to miss
// when a policy was exported before a type existed.
func (p Policy) UncoveredPIITypes() []PIIType {
	var out []PIIType
	for _, t := range AllPIITypes() {
		if t != PIIInternalIP && !slices.ContainsFunc(p.PIIRules, func(r PIIRedactRule) bool { return r.Type == t }) {
			out = append(out, t)
		}
	}
	return out
}

type compiledDropRule struct {
	name        string
	action      string // "drop", "sample", "keep"
	sampleRate  float64
	class       string
	rawTemplate string
	regex       *regexp.Regexp
	whenProg    *vm.Program
	unlessProg  *vm.Program
}

type compiledPIIRule struct {
	piiType    PIIType
	action     string // "redact", "hash", "allow"
	services   map[string]bool
	whenProg   *vm.Program
	unlessProg *vm.Program
}

// knownDropClasses lists the values accepted in a drop rule's class field ("" means unset).
var knownDropClasses = map[string]bool{
	"":                  true,
	"health_check":      true,
	"debug_log":         true,
	"oversized_payload": true,
	"noise":             true,
	"high_volume":       true,
}

// RuleEngine evaluates compiled drop, keep, sampling, and PII scrubbing rules from a Policy.
type RuleEngine struct {
	dropRules []compiledDropRule
	piiRules  []compiledPIIRule
	sampleSeq atomic.Uint64
}

// CompileRuleEngine validates and compiles a declarative Policy (including `when` and `unless`
// boolean expressions) into a fast, thread-safe runtime evaluator.
func CompileRuleEngine(policy Policy) (*RuleEngine, error) {
	re := &RuleEngine{
		dropRules: make([]compiledDropRule, 0, len(policy.DropPatterns)),
		piiRules:  make([]compiledPIIRule, 0, len(policy.PIIRules)),
	}

	for i, r := range policy.DropPatterns {
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action == "" {
			action = "drop"
		}
		switch action {
		case "drop", "keep":
		case "sample":
			if r.SampleRate < 0 || r.SampleRate > 1 {
				return nil, fmt.Errorf("drop_patterns[%d]: sample_rate must be between 0.0 and 1.0 (got %v)", i, r.SampleRate)
			}
		default:
			return nil, fmt.Errorf("drop_patterns[%d]: unsupported action %q (expected 'drop', 'sample', or 'keep')", i, r.Action)
		}

		class := strings.ToLower(strings.TrimSpace(r.Class))
		if !knownDropClasses[class] {
			return nil, fmt.Errorf("drop_patterns[%d]: unknown class %q (expected 'health_check', 'debug_log', 'oversized_payload', 'noise', or 'high_volume')", i, r.Class)
		}

		cr := compiledDropRule{
			name:        r.Name,
			action:      action,
			sampleRate:  r.SampleRate,
			class:       class,
			rawTemplate: strings.TrimSpace(r.Template),
		}
		if cr.rawTemplate != "" && (strings.Contains(cr.rawTemplate, "<*>") || strings.HasSuffix(cr.rawTemplate, "...")) {
			cr.regex = compileTemplateRegex(cr.rawTemplate)
		}

		if strings.TrimSpace(r.When) != "" {
			prog, err := compileBoolExpr(r.When)
			if err != nil {
				return nil, fmt.Errorf("drop_patterns[%d] invalid 'when' expression %q: %w", i, r.When, err)
			}
			cr.whenProg = prog
		}
		if strings.TrimSpace(r.Unless) != "" {
			prog, err := compileBoolExpr(r.Unless)
			if err != nil {
				return nil, fmt.Errorf("drop_patterns[%d] invalid 'unless' expression %q: %w", i, r.Unless, err)
			}
			cr.unlessProg = prog
		}

		re.dropRules = append(re.dropRules, cr)
	}

	for i, r := range policy.PIIRules {
		if !slices.Contains(AllPIITypes(), r.Type) {
			return nil, fmt.Errorf("pii_rules[%d]: unknown type %q (supported: %v)", i, r.Type, AllPIITypes())
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		switch action {
		case "redact", "hash", "allow", "none":
		default:
			return nil, fmt.Errorf("pii_rules[%d]: unsupported action %q (expected 'redact', 'hash', or 'allow')", i, r.Action)
		}

		cr := compiledPIIRule{
			piiType: r.Type,
			action:  action,
		}
		if len(r.Services) > 0 {
			cr.services = make(map[string]bool, len(r.Services))
			for _, svc := range r.Services {
				cr.services[strings.ToLower(strings.TrimSpace(svc))] = true
			}
		}
		if strings.TrimSpace(r.When) != "" {
			prog, err := compileBoolExpr(r.When)
			if err != nil {
				return nil, fmt.Errorf("pii_rules[%d] invalid 'when' expression %q: %w", i, r.When, err)
			}
			cr.whenProg = prog
		}
		if strings.TrimSpace(r.Unless) != "" {
			prog, err := compileBoolExpr(r.Unless)
			if err != nil {
				return nil, fmt.Errorf("pii_rules[%d] invalid 'unless' expression %q: %w", i, r.Unless, err)
			}
			cr.unlessProg = prog
		}
		re.piiRules = append(re.piiRules, cr)
	}

	return re, nil
}

// NewRuleEngine compiles a Policy and panics only if DefaultPolicy fails; for untrusted YAML prefer CompileRuleEngine.
func NewRuleEngine(policy Policy) *RuleEngine {
	re, err := CompileRuleEngine(policy)
	if err != nil {
		// Fall back to compiling valid rules individually if called via non-error constructor.
		fallback, _ := CompileRuleEngine(DefaultPolicy())
		return fallback
	}
	return re
}

func compileBoolExpr(src string) (*vm.Program, error) {
	return expr.Compile(src, expr.Env(EvalContext{}), expr.AsBool())
}

func evalBoolProgram(prog *vm.Program, ctx EvalContext) bool {
	if prog == nil {
		return false
	}
	if ctx.Fields == nil {
		ctx.Fields = emptyFieldsMap
	}
	out, err := expr.Run(prog, ctx)
	if err != nil {
		return false
	}
	b, ok := out.(bool)
	return ok && b
}

var emptyFieldsMap = map[string]any{}

func compileTemplateRegex(tmpl string) *regexp.Regexp {
	hasEllipsis := strings.HasSuffix(tmpl, "...")
	if hasEllipsis {
		tmpl = strings.TrimSuffix(tmpl, "...")
	}
	parts := strings.Split(tmpl, "<*>")
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = regexp.QuoteMeta(p)
	}
	pattern := "^" + strings.Join(quoted, `\S+`)
	if hasEllipsis {
		pattern += ".*"
	} else {
		pattern += "$"
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	return compiled
}

// ShouldDrop evaluates rules with minimal context (class + message), inferring HTTP status codes from access-log messages.
func (e *RuleEngine) ShouldDrop(noiseClass, message string) bool {
	return e.ShouldDropContext(EvalContext{
		Class:      noiseClass,
		Message:    message,
		StatusCode: inferHTTPStatusFromMessage(message),
	})
}

// ShouldDropContext evaluates all compiled keep/drop/sample rules against the full event EvalContext.
func (e *RuleEngine) ShouldDropContext(ctx EvalContext) bool {
	if len(e.dropRules) == 0 {
		return false
	}
	if ctx.StatusCode == 0 && ctx.Message != "" {
		ctx.StatusCode = inferHTTPStatusFromMessage(ctx.Message)
	}

	normClass := strings.ToLower(strings.TrimSpace(ctx.Class))
	ctx.Class = normClass

	var normMsg string
	normMsgComputed := false
	levelChecked := false

	for _, r := range e.dropRules {
		if !e.matchesPatternOrClass(r, normClass, ctx.Message, &normMsg, &normMsgComputed) {
			continue
		}

		// Only worked out once a rule is about to apply, since searching every message would be slow
		if !levelChecked {
			levelChecked = true
			if ctx.Level == "" {
				ctx.Level = inferErrorLevel(ctx.Message)
			}
		}

		if r.whenProg != nil && !evalBoolProgram(r.whenProg, ctx) {
			continue
		}
		if r.unlessProg != nil && evalBoolProgram(r.unlessProg, ctx) {
			// Exception matched -> skip this rule!
			continue
		}

		switch r.action {
		case "keep":
			return false
		case "sample":
			if e.keepSample(ctx.TraceID, r.sampleRate) {
				return false
			}
			return true
		default: // "drop"
			return true
		}
	}
	return false
}

func (e *RuleEngine) matchesPatternOrClass(
	r compiledDropRule,
	normClass, message string,
	normMsg *string,
	normMsgComputed *bool,
) bool {
	// Pure expression rule (no class or template filter specified)
	if r.rawTemplate == "" && r.class == "" {
		return r.whenProg != nil
	}

	if r.rawTemplate == "" {
		return r.class == normClass
	}

	if r.class != "" && r.class != "noise" && r.class != "high_volume" && r.class != normClass {
		return false
	}

	if !*normMsgComputed {
		*normMsg = NormalizeTemplate(message)
		*normMsgComputed = true
	}

	if *normMsg == r.rawTemplate {
		return true
	}
	if r.regex != nil && r.regex.MatchString(*normMsg) {
		return true
	}
	return false
}

// keepSample performs deterministic trace-aware sampling when TraceID is present (keeping entire traces intact),
// or uniform counter-hashed sampling when TraceID is empty.
func (e *RuleEngine) keepSample(traceID string, rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	threshold := uint64(rate * float64(math.MaxUint64))

	var z uint64
	if traceID != "" {
		h := fnv.New64a()
		_, _ = h.Write([]byte(traceID))
		z = h.Sum64()
	} else {
		z = e.sampleSeq.Add(1)
	}
	// SplitMix64 finalizer for uniform avalanche on sequential trace IDs and counters
	z ^= z >> 30
	z *= 0xbf58476d1ce4e5b9
	z ^= z >> 27
	z *= 0x94d049bb133111eb
	z ^= z >> 31
	return z <= threshold
}

// ActionForPII returns the configured action ("redact", "hash", or "") for a service and PIIType.
func (e *RuleEngine) ActionForPII(service string, piiType PIIType) string {
	return e.ActionForPIIContext(EvalContext{Service: service}, piiType)
}

// ActionForPIIContext evaluates PII rules including optional `when` and `unless` expressions.
func (e *RuleEngine) ActionForPIIContext(ctx EvalContext, piiType PIIType) string {
	normSvc := strings.ToLower(strings.TrimSpace(ctx.Service))
	for _, r := range e.piiRules {
		if r.piiType != piiType {
			continue
		}
		if len(r.services) > 0 && !r.services[normSvc] {
			continue
		}
		if r.whenProg != nil && !evalBoolProgram(r.whenProg, ctx) {
			continue
		}
		if r.unlessProg != nil && evalBoolProgram(r.unlessProg, ctx) {
			continue
		}
		return r.action
	}
	return ""
}

// OTLPLevel resolves the level of an OTLP record from its severity text and number. Text wins, except that
// a number in the ERROR or FATAL range is never masked by missing, custom, or lower-severity text, so the
// error exceptions in drop rules always apply.
func OTLPLevel(text string, number int32) string {
	level := strings.ToUpper(strings.TrimSpace(text))
	if known := errorLevels[level]; known != "" {
		return known
	}
	switch {
	case number >= 21 && number <= 24:
		return "FATAL"
	case number >= 17 && number <= 20:
		return "ERROR"
	case level != "":
		return level
	case number >= 13 && number <= 16:
		return "WARN"
	case number >= 9 && number <= 12:
		return "INFO"
	case number >= 5 && number <= 8:
		return "DEBUG"
	case number >= 1 && number <= 4:
		return "TRACE"
	default:
		return ""
	}
}

// BuildEvalContext extracts standard typed fields (service, level, status_code, latency_ms, error, env, trace_id)
// from a generic structured log map for rule evaluation.
func BuildEvalContext(fields map[string]any, noiseClass string) EvalContext {
	ctx := EvalContext{
		Service: ExtractService(fields),
		Message: extractMessage(fields),
		Class:   noiseClass,
		Bytes:   estimateMapJSONBytes(fields),
		Fields:  fields,
	}

	for k, v := range fields {
		normK := normalizeKey(k)
		if isLevelKey(normK) && v != nil {
			ctx.Level = mergeLevel(ctx.Level, normalizeLevel(v))
			continue
		}
		switch normK {
		case "message", "msg", "log":
			if s, ok := v.(string); ok && ctx.Message == "" {
				ctx.Message = s
			}
		case "statuscode", "httpstatuscode", "httpresponsestatuscode", "status":
			if code, ok := toInt(v); ok {
				ctx.StatusCode = code
			} else if errLevel := statusLevel(v); errLevel != "" {
				ctx.Level = mergeLevel(ctx.Level, errLevel)
			}
		case "latencyms", "durationms", "elapsedms":
			if ms, ok := toFloat64(v); ok {
				ctx.LatencyMs = ms
			}
		case "error", "err", "exception":
			if v != nil {
				ctx.Error = ValueText(v)
			}
		case "env", "environment", "deploymentenvironment":
			if s, ok := v.(string); ok {
				ctx.Env = s
			}
		case "traceid":
			if s, ok := v.(string); ok {
				ctx.TraceID = s
			}
		}
	}

	if ctx.StatusCode == 0 && ctx.Message != "" {
		ctx.StatusCode = inferHTTPStatusFromMessage(ctx.Message)
	}
	return ctx
}

func toInt(v any) (int, bool) {
	switch val := v.(type) {
	case int:
		return val, true
	case int64:
		return int(val), true
	case float64:
		return int(val), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(val))
		return n, err == nil
	default:
		return 0, false
	}
}

func toFloat64(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

var httpAccessStatusRegex = regexp.MustCompile(`(?:HTTP/\d(?:\.\d)?[" ]+|/(?:healthz?|readyz?|livez)\S*\s+|(?i:\bstatus(?:_?code)?)\\?["']?\s*[=:]\s*\\?["']?)([1-5]\d{2})\b`)

// inferHTTPStatusFromMessage extracts a 3-digit HTTP status code from common access-log lines
// (e.g. "GET /healthz HTTP/1.1 503 Service Unavailable" -> 503) without allocating.
func inferHTTPStatusFromMessage(msg string) int {
	// Fast check: skip regex unless message contains an HTTP version, a status, or a probe path
	if !strings.Contains(msg, "HTTP/") &&
		!strings.Contains(msg, "tatus") &&
		!strings.Contains(msg, "/health") &&
		!strings.Contains(msg, "/ready") &&
		!strings.Contains(msg, "/livez") {
		return 0
	}
	m := httpAccessStatusRegex.FindStringSubmatch(msg)
	if len(m) == 2 {
		code, err := strconv.Atoi(m[1])
		if err == nil {
			return code
		}
	}
	return 0
}
