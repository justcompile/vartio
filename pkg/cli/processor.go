package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/cloudflare/ahocorasick"
)

type PIIType string

const (
	PIIEmail           PIIType = "email"
	PIIIPv4            PIIType = "ipv4"
	PIIIPv6            PIIType = "ipv6"
	PIIJWT             PIIType = "jwt"
	PIIHetu            PIIType = "hetu"
	PIIYTunnus         PIIType = "ytunnus"
	PIISEPersonnummer  PIIType = "se_personnummer"
	PIINOFodselsnummer PIIType = "no_fodselsnummer"
	PIIIBAN            PIIType = "iban"
	PIICreditCard      PIIType = "credit_card"
)

const oversizedPayloadBytes = 8192

type EventResult struct {
	Keep        bool
	Bytes       int
	Service     string
	NoiseReason string
	Template    string
	PIICounts   map[PIIType]int
	Cleaned     map[string]any
}

func (r *EventResult) addPII(t PIIType) {
	if r.PIICounts == nil {
		r.PIICounts = make(map[PIIType]int, 2)
	}
	r.PIICounts[t]++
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
	TrigColon
	TrigIBANStart
	TrigIBANEnd = TrigIBANStart + 5 // FI, SE, NO, DK, EE, DE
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
		[]byte("."),        // 8: TrigDot (IPv4)
		[]byte(":"),        // 9: TrigColon (IPv6)
		// 10..15: Nordic & EU IBAN prefixes
		[]byte("FI"), []byte("SE"), []byte("NO"), []byte("DK"), []byte("EE"), []byte("DE"),
		// 16+: Finnish HETU century markers (-, +, A..F, Y..U), Y-tunnus (-), and Swedish Personnummer (-, +)
		[]byte("-"), []byte("+"),
		[]byte("A"), []byte("B"), []byte("C"), []byte("D"), []byte("E"), []byte("F"),
		[]byte("Y"), []byte("X"), []byte("W"), []byte("V"), []byte("U"),
	}
	acMatcher = ahocorasick.NewMatcher(acDict)

	// Compiled regexes (only invoked when Aho-Corasick or digit-count triggers hit)
	emailRegex          = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	jwtRegex            = regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+`)
	ipv4Regex           = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	ipv6Regex           = regexp.MustCompile(`(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F:.]{1,15}|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F:.]{1,15}|[0-9a-fA-F]{1,4}::`)
	hetuRegex           = regexp.MustCompile(`\b\d{6}[-+ABCDEFYXWVU]\d{3}[0-9A-FHJ-NPR-Y]\b`)
	ytunnusRegex        = regexp.MustCompile(`\b\d{7}-\d\b`)
	sePersonnummerRegex = regexp.MustCompile(`\b(?:19|20)?\d{6}[-+]\d{4}\b`)
	noFodselsRegex      = regexp.MustCompile(`\b\d{11}\b`)
	ibanRegex           = regexp.MustCompile(`\b(?:FI|SE|NO|DK|EE|DE)\d{2}(?:\s?[0-9A-Z]{4}){2,5}(?:\s?[0-9A-Z]{1,3})?\b`)
	cardRegex           = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)

	// Template normalization regexes
	uuidRegex   = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	isoTSRegex  = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)
	numRegex    = regexp.MustCompile(`\b\d+\b`)
	spacesRegex = regexp.MustCompile(`\s+`)

	// Expected compact IBAN lengths per ISO 13616 country code
	ibanCountryLengths = map[string]int{
		"FI": 18,
		"SE": 24,
		"NO": 15,
		"DK": 18,
		"EE": 20,
		"DE": 22,
	}

	// O(1) Key classification maps
	sensitiveKeys = map[string]PIIType{
		"email":          PIIEmail,
		"useremail":      PIIEmail,
		"ip":             PIIIPv4,
		"clientip":       PIIIPv4,
		"remoteip":       PIIIPv4,
		"ipv6":           PIIIPv6,
		"clientipv6":     PIIIPv6,
		"hetu":           PIIHetu,
		"ssn":            PIIHetu,
		"personnummer":   PIISEPersonnummer,
		"fodselsnummer":  PIINOFodselsnummer,
		"ytunnus":        PIIYTunnus,
		"businessid":     PIIYTunnus,
		"iban":           PIIIBAN,
		"cardnumber":     PIICreditCard,
		"creditcard":     PIICreditCard,
		"token":          PIIJWT,
	}
	safeKeys = map[string]bool{
		"statuscode": true, "latencyms": true, "service": true, "timestamp": true,
	}

	// Official Finnish HETU modulo-31 lookup table
	hetuCheckChars = "0123456789ABCDEFHJKLMNPRSTUVWXY"
)

// isValidFinnishHetu verifies DD/MM calendar bounds and the official modulo-31 check digit.
func isValidFinnishHetu(candidate []byte) bool {
	if len(candidate) != 11 {
		return false
	}
	day := twoDigits(candidate[0], candidate[1])
	month := twoDigits(candidate[2], candidate[3])
	if day < 1 || day > 31 || month < 1 || month > 12 {
		return false
	}
	num := 0
	for i := 0; i < 10; i++ {
		if i == 6 {
			continue
		}
		d := int(candidate[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		num = num*10 + d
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

// isValidSwedishPersonnummer validates Swedish 10- or 12-digit Personnummer / Samordningsnummer
// using calendar/coordination bounds and the Luhn check digit on YYMMDDNNNN.
func isValidSwedishPersonnummer(candidate []byte) bool {
	var compact [12]byte
	n := 0
	for _, b := range candidate {
		if b == '-' || b == '+' {
			continue
		}
		if b < '0' || b > '9' || n >= 12 {
			return false
		}
		compact[n] = b
		n++
	}
	var ten []byte
	switch n {
	case 10:
		ten = compact[:10]
	case 12:
		century := twoDigits(compact[0], compact[1])
		if century != 19 && century != 20 {
			return false
		}
		ten = compact[2:12]
	default:
		return false
	}

	month := twoDigits(ten[2], ten[3])
	day := twoDigits(ten[4], ten[5])
	validDay := (day >= 1 && day <= 31) || (day >= 61 && day <= 91) // 61..91 = Samordningsnummer
	if month < 1 || month > 12 || !validDay {
		return false
	}

	sum := 0
	for i := 0; i < 10; i++ {
		d := int(ten[i] - '0')
		if i%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// isValidNorwegianFodselsnummer validates 11-digit Norwegian Fødselsnummer and D-nummer
// using calendar/D-number bounds and both official modulo-11 check digits (k1, k2).
func isValidNorwegianFodselsnummer(candidate []byte) bool {
	if len(candidate) != 11 {
		return false
	}
	var d [11]int
	for i := 0; i < 11; i++ {
		v := int(candidate[i] - '0')
		if v < 0 || v > 9 {
			return false
		}
		d[i] = v
	}

	day := d[0]*10 + d[1]
	month := d[2]*10 + d[3]
	validDay := (day >= 1 && day <= 31) || (day >= 41 && day <= 71) // 41..71 = D-nummer
	if month < 1 || month > 12 || !validDay {
		return false
	}

	w1 := [9]int{3, 7, 6, 1, 8, 9, 4, 5, 2}
	sum1 := 0
	for i := 0; i < 9; i++ {
		sum1 += d[i] * w1[i]
	}
	rem1 := sum1 % 11
	k1 := 0
	if rem1 != 0 {
		k1 = 11 - rem1
	}
	if k1 == 10 || d[9] != k1 {
		return false
	}

	w2 := [10]int{5, 4, 3, 2, 7, 6, 5, 4, 3, 2}
	sum2 := 0
	for i := 0; i < 10; i++ {
		sum2 += d[i] * w2[i]
	}
	rem2 := sum2 % 11
	k2 := 0
	if rem2 != 0 {
		k2 = 11 - rem2
	}
	if k2 == 10 || d[10] != k2 {
		return false
	}
	return true
}

// isValidIBAN validates Nordic/EU IBANs (country-specific length + ISO 13616 mod-97).
func isValidIBAN(candidate []byte) bool {
	var compact [34]byte
	n := 0
	for _, b := range candidate {
		if b == ' ' {
			continue
		}
		if n >= len(compact) {
			return false
		}
		compact[n] = b
		n++
	}
	if n < 15 {
		return false
	}
	expectedLen, ok := ibanCountryLengths[string(compact[:2])]
	if !ok || n != expectedLen {
		return false
	}

	mod := 0
	// Process compact[4:n] followed by compact[0:4] without heap allocation
	for step := 0; step < 2; step++ {
		var part []byte
		if step == 0 {
			part = compact[4:n]
		} else {
			part = compact[0:4]
		}
		for _, b := range part {
			switch {
			case b >= '0' && b <= '9':
				mod = (mod*10 + int(b-'0')) % 97
			case b >= 'A' && b <= 'Z':
				val := int(b-'A') + 10
				mod = (mod*100 + val) % 97
			default:
				return false
			}
		}
	}
	return mod == 1
}

func isValidFinnishIBAN(candidate []byte) bool {
	return len(candidate) >= 2 && candidate[0] == 'F' && candidate[1] == 'I' && isValidIBAN(candidate)
}

func isValidIPv6Token(candidate []byte) bool {
	addr, err := netip.ParseAddr(string(candidate))
	if err != nil || !addr.Is6() || addr.IsLoopback() || addr.IsUnspecified() {
		return false
	}
	return true
}

// isValidLuhn checks whether digits in candidate (ignoring spaces/dashes) pass the Luhn algorithm.
func isValidLuhn(candidate []byte) bool {
	var digits [19]int
	n := 0
	for _, b := range candidate {
		if b >= '0' && b <= '9' {
			if n >= 19 {
				return false
			}
			digits[n] = int(b - '0')
			n++
		} else if b != ' ' && b != '-' {
			return false
		}
	}
	if n < 13 || n > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func twoDigits(a, b byte) int {
	if a < '0' || a > '9' || b < '0' || b > '9' {
		return -1
	}
	return int(a-'0')*10 + int(b-'0')
}

// hashPII produces a deterministic short SHA-256 hash so engineers can still correlate logs safely.
func hashPII(val string) string {
	sum := sha256.Sum256([]byte(val))
	var out [19]byte // "[HASH:" (6) + 12 hex chars + "]" (1)
	copy(out[:6], "[HASH:")
	hex.Encode(out[6:18], sum[:6])
	out[18] = ']'
	return string(out[:])
}

func normalizeKey(k string) string {
	clean := true
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c >= 'A' && c <= 'Z') || c == '_' || c == '-' {
			clean = false
			break
		}
	}
	if clean {
		return k
	}
	var buf [64]byte
	if len(k) <= len(buf) {
		n := 0
		for i := 0; i < len(k); i++ {
			c := k[i]
			if c == '_' || c == '-' {
				continue
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[n] = c
			n++
		}
		return string(buf[:n])
	}
	k = strings.ToLower(k)
	k = strings.ReplaceAll(k, "_", "")
	return strings.ReplaceAll(k, "-", "")
}

// ProcessLogEvent inspects a structured log map. Returns (keepEvent, scrubbedEvent).
func ProcessLogEvent(fields map[string]any) (bool, map[string]any) {
	res := inspectLogEvent(fields, true)
	if !res.Keep {
		return false, nil
	}
	return true, res.Cleaned
}

// InspectLogEvent analyzes a structured log map for noise, templates, and PII, returning full audit metadata.
func InspectLogEvent(fields map[string]any) EventResult {
	return inspectLogEvent(fields, true)
}

// auditLogEvent is the allocation-lean fast path used by AuditAggregator when scrubbed map copies aren't needed.
func auditLogEvent(fields map[string]any) EventResult {
	return inspectLogEvent(fields, false)
}

func inspectLogEvent(fields map[string]any, buildCleaned bool) EventResult {
	res := EventResult{
		Keep:    true,
		Bytes:   estimateMapJSONBytes(fields),
		Service: extractService(fields),
	}

	cleaned := inspectMap(fields, &res, true, buildCleaned)
	if res.Keep && res.Bytes > oversizedPayloadBytes {
		res.Keep = false
		res.NoiseReason = "oversized_payload"
	}
	if res.Keep && buildCleaned {
		res.Cleaned = cleaned
	}
	res.Template = extractTemplate(fields)
	return res
}

func inspectMap(fields map[string]any, res *EventResult, topLevel bool, buildCleaned bool) map[string]any {
	var out map[string]any
	if buildCleaned {
		out = make(map[string]any, len(fields))
	}

	for k, v := range fields {
		normK := normalizeKey(k)

		if topLevel && (normK == "level" || normK == "severity" || normK == "loglevel") {
			if lvl, ok := v.(string); ok {
				if strings.EqualFold(lvl, "DEBUG") || strings.EqualFold(lvl, "TRACE") ||
					strings.EqualFold(strings.TrimSpace(lvl), "DEBUG") || strings.EqualFold(strings.TrimSpace(lvl), "TRACE") {
					res.Keep = false
					if res.NoiseReason == "" {
						res.NoiseReason = "debug_log"
					}
				}
			}
		}

		// Stage 1A: Known safe metadata keys -> skip completely
		if safeKeys[normK] {
			if buildCleaned {
				out[k] = v
			}
			continue
		}

		// Stage 1B: Known sensitive keys -> classify & hash immediately
		if piiType, ok := sensitiveKeys[normK]; ok {
			strVal := fmtSprintFast(v)
			if piiType == PIIIPv4 && strings.ContainsRune(strVal, ':') && isValidIPv6Token([]byte(strVal)) {
				piiType = PIIIPv6
			}
			res.addPII(piiType)
			if buildCleaned {
				out[k] = hashPII(strVal)
			}
			continue
		}

		scrubbed := inspectValue(v, res, buildCleaned)
		if buildCleaned {
			out[k] = scrubbed
		}
	}

	return out
}

func inspectValue(v any, res *EventResult, buildCleaned bool) any {
	switch val := v.(type) {
	case string:
		return inspectString(val, res, buildCleaned)
	case map[string]any:
		return inspectMap(val, res, false, buildCleaned)
	case []any:
		var out []any
		if buildCleaned {
			out = make([]any, len(val))
		}
		for i, elem := range val {
			scrubbed := inspectValue(elem, res, buildCleaned)
			if buildCleaned {
				out[i] = scrubbed
			}
		}
		return out
	default:
		return v
	}
}

func inspectString(s string, res *EventResult, buildCleaned bool) string {
	digits := countDigitsString(s)

	// Fast path when Aho-Corasick triggers cannot hit? Run single-pass Aho-Corasick scan.
	raw := []byte(s)
	hits := acMatcher.Match(raw)
	if len(hits) == 0 {
		if digits >= 11 {
			raw = scanPureDigitPII(raw, digits, res)
			if buildCleaned {
				return string(raw)
			}
		}
		return s
	}

	checkedEmail := false
	checkedJWT := false
	checkedIPv4 := false
	checkedIPv6 := false
	checkedIBAN := false
	checkedNordicSep := false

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
				res.addPII(PIIEmail)
				return []byte(hashPII(string(m)))
			})

		case id == TrigJWT && !checkedJWT:
			checkedJWT = true
			raw = jwtRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.addPII(PIIJWT)
				return []byte("[REDACTED_JWT]")
			})

		case id == TrigDot && !checkedIPv4 && digits >= 4:
			checkedIPv4 = true
			raw = ipv4Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.addPII(PIIIPv4)
				return []byte(hashPII(string(m)))
			})

		case id == TrigColon && !checkedIPv6:
			checkedIPv6 = true
			// Valid IPv6 requires either "::" compression or 7 colons (skips timestamps in nanoseconds)
			if bytes.Contains(raw, []byte("::")) || bytes.Count(raw, []byte(":")) >= 7 {
				raw = ipv6Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidIPv6Token(m) {
						res.addPII(PIIIPv6)
						return []byte(hashPII(string(m)))
					}
					return m
				})
			}

		case id >= TrigIBANStart && id <= TrigIBANEnd && !checkedIBAN && digits >= 11:
			checkedIBAN = true
			raw = ibanRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				if isValidIBAN(m) {
					res.addPII(PIIIBAN)
					return []byte("[REDACTED_IBAN]")
				}
				return m
			})

		case id >= TrigHetuSepStart && !checkedNordicSep && digits >= 8:
			checkedNordicSep = true
			raw = hetuRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				if isValidFinnishHetu(m) {
					res.addPII(PIIHetu)
					return []byte("[REDACTED_HETU]")
				}
				return m
			})
			raw = ytunnusRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				if isValidFinnishYTunnus(m) {
					res.addPII(PIIYTunnus)
					return []byte("[REDACTED_YTUNNUS]")
				}
				return m
			})
			if digits >= 10 {
				raw = sePersonnummerRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidSwedishPersonnummer(m) {
						res.addPII(PIISEPersonnummer)
						return []byte("[REDACTED_SE_PNR]")
					}
					return m
				})
			}
		}
	}

	if digits >= 11 {
		raw = scanPureDigitPII(raw, digits, res)
	}

	if buildCleaned {
		return string(raw)
	}
	return s
}

func scanPureDigitPII(raw []byte, digits int, res *EventResult) []byte {
	if digits >= 11 {
		raw = noFodselsRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
			if isValidNorwegianFodselsnummer(m) {
				res.addPII(PIINOFodselsnummer)
				return []byte("[REDACTED_NO_FNR]")
			}
			return m
		})
	}
	if digits >= 13 {
		raw = cardRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
			if isValidLuhn(m) {
				res.addPII(PIICreditCard)
				return []byte("[REDACTED_CARD]")
			}
			return m
		})
	}
	return raw
}

func countDigitsString(s string) int {
	count := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			count++
		}
	}
	return count
}

func fmtSprintFast(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// estimateMapJSONBytes computes the serialized JSON byte length without reflection or heap allocation.
func estimateMapJSONBytes(m map[string]any) int {
	n := 2 // '{' and '}'
	first := true
	for k, v := range m {
		if !first {
			n++ // ','
		}
		first = false
		n += len(k) + 3 // `"key":`
		n += estimateValueJSONBytes(v)
	}
	return n
}

func estimateValueJSONBytes(v any) int {
	var numBuf [32]byte
	switch val := v.(type) {
	case string:
		return len(val) + 2
	case float64:
		return len(strconv.AppendFloat(numBuf[:0], val, 'f', -1, 64))
	case int:
		return len(strconv.AppendInt(numBuf[:0], int64(val), 10))
	case int64:
		return len(strconv.AppendInt(numBuf[:0], val, 10))
	case bool:
		if val {
			return 4
		}
		return 5
	case nil:
		return 4
	case map[string]any:
		return estimateMapJSONBytes(val)
	case []any:
		n := 2
		for i, elem := range val {
			if i > 0 {
				n++
			}
			n += estimateValueJSONBytes(elem)
		}
		return n
	default:
		return len(fmt.Sprint(val)) + 2
	}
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
			return normalizeTemplateTokens(msg)
		}
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "fields:" + strings.Join(keys, ",")
}

func normalizeTemplateTokens(msg string) string {
	var hasDigit, hasAt, hasDot, hasColon, hasSep, hasMultiSpace bool
	prevSpace := false
	for i := 0; i < len(msg); i++ {
		c := msg[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
			prevSpace = false
		case c == '@':
			hasAt = true
			prevSpace = false
		case c == '.':
			hasDot = true
			prevSpace = false
		case c == ':':
			hasColon = true
			prevSpace = false
		case c == '-' || c == '+':
			hasSep = true
			prevSpace = false
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if prevSpace || c != ' ' {
				hasMultiSpace = true
			}
			prevSpace = true
		default:
			prevSpace = false
		}
	}

	t := strings.TrimSpace(msg)
	if !hasDigit && !hasAt && !hasColon && !strings.Contains(t, "eyJ") {
		if hasMultiSpace {
			return spacesRegex.ReplaceAllString(t, " ")
		}
		return t
	}

	if hasDigit && hasSep && hasColon {
		t = isoTSRegex.ReplaceAllString(t, "<TS>")
	}
	if hasDigit && hasSep {
		t = uuidRegex.ReplaceAllString(t, "<UUID>")
	}
	if hasAt && hasDot {
		t = emailRegex.ReplaceAllString(t, "<EMAIL>")
	}
	if hasDot && strings.Contains(t, "eyJ") {
		t = jwtRegex.ReplaceAllString(t, "<JWT>")
	}
	if hasDigit && hasDot {
		t = ipv4Regex.ReplaceAllString(t, "<IP>")
	}
	if hasColon && (strings.Contains(t, "::") || strings.Count(t, ":") >= 7) {
		t = ipv6Regex.ReplaceAllString(t, "<IPV6>")
	}
	if hasDigit {
		t = ibanRegex.ReplaceAllString(t, "<IBAN>")
		if hasSep {
			t = hetuRegex.ReplaceAllString(t, "<HETU>")
			t = ytunnusRegex.ReplaceAllString(t, "<YTUNNUS>")
			t = sePersonnummerRegex.ReplaceAllString(t, "<SE_PNR>")
		}
		t = numRegex.ReplaceAllString(t, "<NUM>")
	}
	if hasMultiSpace {
		t = spacesRegex.ReplaceAllString(t, " ")
	}
	return t
}

func normalizeTemplate(msg string) string {
	t := normalizeTemplateTokens(msg)
	if len(t) > 72 {
		return t[:69] + "..."
	}
	return t
}
