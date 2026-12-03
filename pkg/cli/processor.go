package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/cloudflare/ahocorasick"
)

type PIIType string

const (
	PIIEmail   PIIType = "email"
	PIIIPv4    PIIType = "ipv4"
	PIIJWT     PIIType = "jwt"
	PIIHetu    PIIType = "hetu"
	PIIYTunnus PIIType = "ytunnus"
)

type EventResult struct {
	Keep        bool
	Bytes       int
	Service     string
	NoiseReason string
	Template    string
	PIICounts   map[PIIType]int
	Cleaned     map[string]any
}

const (
	TrigHealthz = iota
	TrigReady
	TrigReadyz
	TrigLivez
	TrigDebugBracket
	TrigTraceBracket
	TrigEmailAt
	TrigJWT
	TrigDot
	TrigHetuSepStart
)

var (
	// Dictionary of fast byte-triggers for single-pass scanning
	acDict = [][]byte{
		[]byte("/healthz"), // 0: TrigHealthz
		[]byte("/ready"),   // 1: TrigReady
		[]byte("/readyz"),  // 2: TrigReadyz
		[]byte("/livez"),   // 3: TrigLivez
		[]byte("[DEBUG]"),  // 4: TrigDebugBracket
		[]byte("[TRACE]"),  // 5: TrigTraceBracket
		[]byte("@"),        // 6: TrigEmailAt
		[]byte("eyJ"),      // 7: TrigJWT
		[]byte("."),        // 8: TrigDot (IPv4 / email / JWT)
		// 9+: Finnish HETU century markers (-, +, A..F, Y..U) and Y-tunnus (-)
		[]byte("-"), []byte("+"),
		[]byte("A"), []byte("B"), []byte("C"), []byte("D"), []byte("E"), []byte("F"),
		[]byte("Y"), []byte("X"), []byte("W"), []byte("V"), []byte("U"),
	}
	acMatcher = ahocorasick.NewMatcher(acDict)

	// Compiled regexes (only invoked when Aho-Corasick triggers hit)
	emailRegex   = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	jwtRegex     = regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+`)
	ipv4Regex    = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	hetuRegex    = regexp.MustCompile(`\b\d{6}[-+ABCDEFYXWVU]\d{3}[0-9A-FHJ-NPR-Y]\b`)
	ytunnusRegex = regexp.MustCompile(`\b\d{7}-\d\b`)

	// Template normalization regexes
	uuidRegex   = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	isoTSRegex  = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	numRegex    = regexp.MustCompile(`\b\d+\b`)
	spacesRegex = regexp.MustCompile(`\s+`)

	// O(1) Key classification maps
	sensitiveKeys = map[string]PIIType{
		"email":      PIIEmail,
		"useremail":  PIIEmail,
		"ip":         PIIIPv4,
		"clientip":   PIIIPv4,
		"remoteip":   PIIIPv4,
		"hetu":       PIIHetu,
		"ssn":        PIIHetu,
		"ytunnus":    PIIYTunnus,
		"businessid": PIIYTunnus,
		"token":      PIIJWT,
	}
	safeKeys = map[string]bool{
		"statuscode": true, "latencyms": true, "service": true, "timestamp": true,
	}

	// Official Finnish HETU modulo-31 lookup table
	hetuCheckChars = "0123456789ABCDEFHJKLMNPRSTUVWXY"
)

// isValidFinnishHetu verifies the official modulo-31 check digit so random IDs aren't flagged.
func isValidFinnishHetu(candidate []byte) bool {
	if len(candidate) != 11 {
		return false
	}
	// Combine DDMMYY (indices 0..5) + individual number (indices 7..9) into a 9-digit integer
	numStr := string(candidate[0:6]) + string(candidate[7:10])
	num, err := strconv.Atoi(numStr)
	if err != nil {
		return false
	}
	expectedChar := hetuCheckChars[num%31]
	return candidate[10] == expectedChar
}

// isValidFinnishYTunnus verifies the weighted modulo-11 check digit for Finnish Business IDs (NNNNNNN-C).
func isValidFinnishYTunnus(candidate []byte) bool {
	if len(candidate) != 9 || candidate[7] != '-' {
		return false
	}
	weights := [7]int{7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i := 0; i < 7; i++ {
		d := int(candidate[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		sum += d * weights[i]
	}
	rem := sum % 11
	if rem == 1 {
		return false
	}
	expected := 0
	if rem > 1 {
		expected = 11 - rem
	}
	actual := int(candidate[8] - '0')
	return actual == expected
}

// hashPII produces a deterministic short SHA-256 hash so engineers can still correlate logs safely.
func hashPII(val string) string {
	sum := sha256.Sum256([]byte(val))
	return "[HASH:" + hex.EncodeToString(sum[:6]) + "]"
}

func normalizeKey(k string) string {
	k = strings.ToLower(k)
	k = strings.ReplaceAll(k, "_", "")
	return strings.ReplaceAll(k, "-", "")
}

// ProcessLogEvent inspects a structured log map. Returns (keepEvent, scrubbedEvent).
func ProcessLogEvent(fields map[string]any) (bool, map[string]any) {
	res := InspectLogEvent(fields)
	if !res.Keep {
		return false, nil
	}
	return true, res.Cleaned
}

// InspectLogEvent analyzes a structured log map for noise, templates, and PII, returning full audit metadata.
func InspectLogEvent(fields map[string]any) EventResult {
	rawBytes, _ := json.Marshal(fields)
	res := EventResult{
		Keep:      true,
		Bytes:     len(rawBytes),
		Service:   extractService(fields),
		PIICounts: make(map[PIIType]int),
	}

	// Check explicit log level field for DEBUG/TRACE bloat
	for k, v := range fields {
		normK := normalizeKey(k)
		if normK == "level" || normK == "severity" || normK == "loglevel" {
			if lvl, ok := v.(string); ok {
				upper := strings.ToUpper(strings.TrimSpace(lvl))
				if upper == "DEBUG" || upper == "TRACE" {
					res.Keep = false
					res.NoiseReason = "debug_log"
				}
			}
		}
	}

	cleaned := inspectMap(fields, &res)
	if res.Keep {
		res.Cleaned = cleaned
	}
	res.Template = extractTemplate(fields)
	return res
}

func inspectMap(fields map[string]any, res *EventResult) map[string]any {
	out := make(map[string]any, len(fields))

	for k, v := range fields {
		normK := normalizeKey(k)

		// Stage 1A: Known safe metadata keys -> skip completely
		if safeKeys[normK] {
			out[k] = v
			continue
		}

		// Stage 1B: Known sensitive keys -> hash immediately (0 regexes needed)
		if piiType, ok := sensitiveKeys[normK]; ok {
			res.PIICounts[piiType]++
			out[k] = hashPII(fmt.Sprint(v))
			continue
		}

		out[k] = inspectValue(v, res)
	}

	return out
}

func inspectValue(v any, res *EventResult) any {
	switch val := v.(type) {
	case string:
		return inspectString(val, res)
	case map[string]any:
		return inspectMap(val, res)
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = inspectValue(elem, res)
		}
		return out
	default:
		return v
	}
}

func inspectString(s string, res *EventResult) string {
	// Stage 2: Unstructured/free-text field -> Single-pass Aho-Corasick scan
	raw := []byte(s)
	hits := acMatcher.Match(raw)
	if len(hits) == 0 {
		// Fast exit: 90%+ of clean log messages stop here in nanoseconds
		return s
	}

	checkedEmail := false
	checkedJWT := false
	checkedIPv4 := false
	checkedHetu := false

	// Stage 3: Targeted actions only for matched triggers
	for _, id := range hits {
		switch {
		case id == TrigHealthz || id == TrigReady || id == TrigReadyz || id == TrigLivez:
			res.Keep = false
			if res.NoiseReason == "" {
				res.NoiseReason = "health_check"
			}

		case id == TrigDebugBracket || id == TrigTraceBracket:
			res.Keep = false
			if res.NoiseReason == "" {
				res.NoiseReason = "debug_log"
			}

		case id == TrigEmailAt && !checkedEmail:
			checkedEmail = true
			raw = emailRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.PIICounts[PIIEmail]++
				return []byte(hashPII(string(m)))
			})

		case id == TrigJWT && !checkedJWT:
			checkedJWT = true
			raw = jwtRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.PIICounts[PIIJWT]++
				return []byte("[REDACTED_JWT]")
			})

		case id == TrigDot && !checkedIPv4:
			checkedIPv4 = true
			raw = ipv4Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.PIICounts[PIIIPv4]++
				return []byte(hashPII(string(m)))
			})

		case id >= TrigHetuSepStart && !checkedHetu:
			checkedHetu = true
			raw = hetuRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				if isValidFinnishHetu(m) {
					res.PIICounts[PIIHetu]++
					return []byte("[REDACTED_HETU]")
				}
				return m // False positive (e.g. a date/order code), keep intact
			})
			raw = ytunnusRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				if isValidFinnishYTunnus(m) {
					res.PIICounts[PIIYTunnus]++
					return []byte("[REDACTED_YTUNNUS]")
				}
				return m
			})
		}
	}

	return string(raw)
}

func extractService(fields map[string]any) string {
	for _, key := range []string{"service", "service_name", "app", "application"} {
		if v, ok := fields[key].(string); ok && v != "" {
			return v
		}
	}
	return "unknown"
}

func extractTemplate(fields map[string]any) string {
	for _, key := range []string{"message", "msg", "log"} {
		if msg, ok := fields[key].(string); ok && msg != "" {
			return normalizeTemplate(msg)
		}
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "fields:" + strings.Join(keys, ",")
}

func normalizeTemplate(msg string) string {
	t := isoTSRegex.ReplaceAllString(msg, "<TS>")
	t = uuidRegex.ReplaceAllString(t, "<UUID>")
	t = emailRegex.ReplaceAllString(t, "<EMAIL>")
	t = jwtRegex.ReplaceAllString(t, "<JWT>")
	t = ipv4Regex.ReplaceAllString(t, "<IP>")
	t = hetuRegex.ReplaceAllString(t, "<HETU>")
	t = ytunnusRegex.ReplaceAllString(t, "<YTUNNUS>")
	t = numRegex.ReplaceAllString(t, "<NUM>")
	t = spacesRegex.ReplaceAllString(strings.TrimSpace(t), " ")
	if len(t) > 72 {
		return t[:69] + "..."
	}
	return t
}
