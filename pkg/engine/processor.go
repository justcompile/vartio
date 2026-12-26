package engine

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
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
	PIISecret          PIIType = "secret"

	// PIIInternalIP covers private, loopback and other addresses that don't identify anyone on the internet. It's
	// allowed by default and never reported, but a policy can mask it.
	PIIInternalIP PIIType = "internal_ip"
)

// OversizedPayloadBytes is the byte threshold above which a single log event is flagged as bloat.
const OversizedPayloadBytes = 8192

// AllPIITypes returns the ordered list of all supported PII and secret types.
func AllPIITypes() []PIIType {
	return []PIIType{
		PIIEmail,
		PIIIPv4,
		PIIIPv6,
		PIIJWT,
		PIIHetu,
		PIIYTunnus,
		PIISEPersonnummer,
		PIINOFodselsnummer,
		PIIIBAN,
		PIICreditCard,
		PIISecret,
		PIIInternalIP,
	}
}

// IsHighSeverityPII reports whether a PII type represents a direct national/financial ID or auth secret
// that should default to redaction rather than hashing.
func IsHighSeverityPII(t PIIType) bool {
	switch t {
	case PIIHetu, PIIYTunnus, PIISEPersonnummer, PIINOFodselsnummer, PIIJWT, PIIIBAN, PIICreditCard, PIISecret:
		return true
	default:
		return false
	}
}

type EventResult struct {
	Keep        bool
	Bytes       int
	Service     string
	NoiseReason string
	Template    string
	PIICounts   map[PIIType]int
	Cleaned     map[string]any

	secrets secretKind // Secret patterns triggered by any string, so the template gets the same masking
}

func (r *EventResult) hashExternalIP(m []byte, t PIIType) []byte {
	if t == PIIInternalIP {
		return m
	}
	r.addPII(t)
	return []byte(HashPII(string(m)))
}

func (r *EventResult) addPII(t PIIType) {
	if r.PIICounts == nil {
		r.PIICounts = make(map[PIIType]int, 2)
	}
	r.PIICounts[t]++
}

const (
	TrigHealthz = iota
	TrigHealth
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
	TrigIBANEnd      = TrigIBANStart + 5     // FI, SE, NO, DK, EE, DE
	TrigHetuSepStart = TrigIBANEnd + 1       // Spelled out: a bare name would repeat the expression above
	TrigHetuSepEnd   = TrigHetuSepStart + 12 // -, +, A..F, Y..U
	TrigSecretStart  = TrigHetuSepEnd + 1    // secretTriggers, to the end of the dictionary
)

var (
	// Dictionary of fast byte-triggers for single-pass scanning
	acDict = [][]byte{
		[]byte("/healthz"), // TrigHealthz
		[]byte("/health"),  // TrigHealth
		[]byte("/ready"),   // TrigReady
		[]byte("/readyz"),  // TrigReadyz
		[]byte("/livez"),   // TrigLivez
		[]byte("[DEBUG]"),  // TrigDebugBracket
		[]byte("[TRACE]"),  // TrigTraceBracket
		[]byte("@"),        // TrigEmailAt
		[]byte("eyJ"),      // TrigJWT
		[]byte("."),        // TrigDot (IPv4)
		[]byte(":"),        // TrigColon (IPv6)
		// TrigIBANStart..TrigIBANEnd: Nordic & EU IBAN prefixes
		[]byte("FI"), []byte("SE"), []byte("NO"), []byte("DK"), []byte("EE"), []byte("DE"),
		// TrigHetuSepStart..TrigHetuSepEnd: Finnish HETU century markers (-, +, A..F, Y..U), Y-tunnus (-), and Swedish Personnummer (-, +)
		[]byte("-"), []byte("+"),
		[]byte("A"), []byte("B"), []byte("C"), []byte("D"), []byte("E"), []byte("F"),
		[]byte("Y"), []byte("X"), []byte("W"), []byte("V"), []byte("U"),
	}
	// Shared across goroutines: always use MatchThreadSafe, as Match mutates the matcher and can miss PII when raced.
	acMatcher = ahocorasick.NewMatcher(append(acDict, stringsToBytes(secretTriggers)...))

	// Compiled regexes (only invoked when Aho-Corasick or digit-count triggers hit)
	emailRegex   = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	jwtRegex     = regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+`)
	hetuRegex    = regexp.MustCompile(`\b\d{6}[-+ABCDEFYXWVU]\d{3}[0-9A-FHJ-NPR-Y]\b`)
	ytunnusRegex = regexp.MustCompile(`\b\d{7}-\d\b`)
	// One branch per country length: a looser pattern swallows a following word ("... 7466 SEK") and then fails validation.
	ibanRegex = regexp.MustCompile(`\b(?:NO\d{2}(?:\s?\d{4}){2}\s?\d{3}|(?:FI|DK)\d{2}(?:\s?\d{4}){3}\s?\d{2}|EE\d{2}(?:\s?\d{4}){4}|DE\d{2}(?:\s?\d{4}){4}\s?\d{2}|SE\d{2}(?:\s?\d{4}){5})\b`)

	// Confirms a probe trigger is a whole path segment. "/ready" and "/health" are also ordinary words, so they
	// must be the entire path, give or take a usual prefix or suffix: "/orders/ready", "/ready-for-pickup" and
	// "/products/health" are business traffic, not probes.
	probePathRegex = regexp.MustCompile(`/(?:healthz|readyz|livez)(?:[^A-Za-z0-9_-]|$)` +
		`|(?:^|[\s"'=(\[])(?:[a-z]+://[^\s/]+|[^\s"'=/]*[.:][^\s"'=/]*)?(?:/ready|(?:/api(?:/v\d+)?|/actuator)?/health(?:/(?:live|ready|liveness|readiness|startup))?)/?(?:[^A-Za-z0-9_/%.-]|\.?(?:\s|$))`)

	// Template normalization regexes
	uuidRegex  = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	isoTSRegex = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b`)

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
		"email":         PIIEmail,
		"useremail":     PIIEmail,
		"ip":            PIIIPv4,
		"clientip":      PIIIPv4,
		"remoteip":      PIIIPv4,
		"ipv6":          PIIIPv6,
		"clientipv6":    PIIIPv6,
		"hetu":          PIIHetu,
		"ssn":           PIIHetu,
		"personnummer":  PIISEPersonnummer,
		"fodselsnummer": PIINOFodselsnummer,
		"ytunnus":       PIIYTunnus,
		"businessid":    PIIYTunnus,
		"iban":          PIIIBAN,
		"cardnumber":    PIICreditCard,
		"creditcard":    PIICreditCard,
		"token":         PIIJWT,
	}
	safeKeys = map[string]bool{
		"statuscode": true, "latencyms": true, "service": true, "timestamp": true,
	}

	// Non-ICANN suffixes seen in Linux systemd units, container refs, and stack traces (e.g. getty@tty1.service)
	nonEmailSuffixes = map[string]bool{
		"service": true, "socket": true, "timer": true, "target": true, "slice": true,
		"scope": true, "mount": true, "automount": true, "path": true, "swap": true,
		"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true,
		"js": true, "ts": true, "jsx": true, "tsx": true, "go": true, "py": true,
		"jar": true, "class": true, "yaml": true, "yml": true, "json": true, "xml": true,
		"log": true, "gz": true, "tar": true, "lock": true, "local": true, "internal": true,
	}

	// Official Finnish HETU modulo-31 lookup table
	hetuCheckChars = "0123456789ABCDEFHJKLMNPRSTUVWXY"
)

func stringsToBytes(in []string) [][]byte {
	out := make([][]byte, len(in))
	for i, s := range in {
		out[i] = []byte(s)
	}
	return out
}

func isValidEmailCandidate(candidate []byte) bool {
	lastDot := bytes.LastIndexByte(candidate, '.')
	if lastDot <= 0 || lastDot >= len(candidate)-1 {
		return false
	}
	tld := strings.ToLower(string(candidate[lastDot+1:]))
	return !nonEmailSuffixes[tld]
}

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

func isValidIPv6Token(candidate []byte) bool {
	addr, err := netip.ParseAddr(string(candidate))
	if err != nil || !addr.Is6() || addr.IsLoopback() || addr.IsUnspecified() {
		return false
	}
	return true
}

func twoDigits(a, b byte) int {
	if a < '0' || a > '9' || b < '0' || b > '9' {
		return -1
	}
	return int(a-'0')*10 + int(b-'0')
}

// NormalizeTemplate returns the normalized structural log template (up to 72 chars) for matching against policy rules.
func NormalizeTemplate(msg string) string {
	return normalizeTemplate(msg)
}

// IsSafeField reports whether a field needs no scrubbing: known safe metadata (e.g. service, timestamp, status_code),
// a version number, or a size or duration.
func IsSafeField(k, val string) bool {
	normK := normalizeKey(k)
	return safeKeys[normK] || isVersionField(normK, val) || isMeasureField(normK, val)
}

// ClassifySensitiveKey checks if key is a known sensitive field (e.g. email, client_ip, hetu) and returns its PIIType.
func ClassifySensitiveKey(k, val string) (PIIType, bool) {
	normK := normalizeKey(k)
	piiType, ok := sensitiveKeys[normK]
	if !ok {
		if isUnusualCardField(normK, val) {
			return PIICreditCard, true
		}
		return classifySecretField(normK, val)
	}
	return classifyIPField(piiType, val), true
}

// ScrubText scans s for noise triggers and PII, applying actionFor(PIIType) ("redact", "hash", or "" to skip).
// If actionFor is nil, default actions ("hash" for email/IP, "redact" for IDs/cards/IBANs/JWTs) are used.
func ScrubText(s string, actionFor func(PIIType) string) (scrubbed string, noiseReason string, piiCounts map[PIIType]int) {
	var res EventResult
	res.Keep = true
	if actionFor == nil {
		out := inspectString(s, &res, true)
		return out, res.NoiseReason, res.PIICounts
	}
	out := inspectStringWithAction(s, &res, actionFor)
	return out, res.NoiseReason, res.PIICounts
}

func applyPIIReplacement(val []byte, piiType PIIType, redactedLabel string, actionFor func(PIIType) string, res *EventResult) []byte {
	action := actionFor(piiType)
	switch action {
	case "", "allow", "none":
		return val
	case "hash":
		res.addPII(piiType)
		return []byte(HashPII(string(val)))
	default: // "redact"
		res.addPII(piiType)
		return []byte(redactedLabel)
	}
}

func inspectStringWithAction(s string, res *EventResult, actionFor func(PIIType) string) string {
	digits := countDigitsString(s)
	raw := []byte(s)
	hits := acMatcher.MatchThreadSafe(raw)

	if len(hits) == 0 {
		if digits >= 11 {
			raw = scanPureDigitPIIWithAction(raw, numberShapes(raw), res, actionFor)
			return string(raw)
		}
		return s
	}

	if kinds := secretKinds(hits, raw); kinds != 0 && !slices.Contains([]string{"", "allow", "none"}, actionFor(PIISecret)) {
		raw = scrubSecrets(raw, kinds, func(m []byte) []byte {
			return applyPIIReplacement(m, PIISecret, redactedSecret, actionFor, res)
		})
	}

	var shapes shape
	if digits > 0 {
		shapes = numberShapes(raw)
	}

	var checkedEmail, checkedJWT, checkedIPv4, checkedIPv6, checkedIBAN, checkedNordicSep, checkedProbe bool
	for _, id := range hits {
		before := raw
		switch {
		case id >= TrigHealthz && id <= TrigLivez:
			if checkedProbe || !probePathRegex.MatchString(s) {
				continue
			}
			checkedProbe = true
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
			if actionFor(PIIEmail) != "" && actionFor(PIIEmail) != "allow" {
				raw = emailRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if !isValidEmailCandidate(m) {
						return m
					}
					return applyPIIReplacement(m, PIIEmail, "[REDACTED_EMAIL]", actionFor, res)
				})
			}
		case id == TrigJWT && !checkedJWT:
			checkedJWT = true
			if actionFor(PIIJWT) != "" && actionFor(PIIJWT) != "allow" {
				raw = jwtRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					return applyPIIReplacement(m, PIIJWT, "[REDACTED_JWT]", actionFor, res)
				})
			}
		case id == TrigDot && !checkedIPv4:
			checkedIPv4 = true
			if shapes&shapeIPv4 == 0 {
				continue
			}
			raw = replaceIPv4(raw, func(m []byte, t PIIType) []byte {
				return applyPIIReplacement(m, t, "[REDACTED_"+strings.ToUpper(string(t))+"]", actionFor, res)
			})
		case id == TrigColon && !checkedIPv6:
			checkedIPv6 = true
			if mayHoldIPv6(raw) {
				raw = replaceIPv6(raw, func(m []byte, t PIIType) []byte {
					return applyPIIReplacement(m, t, "[REDACTED_"+strings.ToUpper(string(t))+"]", actionFor, res)
				})
			}
		case id >= TrigIBANStart && id <= TrigIBANEnd && !checkedIBAN:
			checkedIBAN = true
			if shapes&shapeIBAN == 0 {
				continue
			}
			if actionFor(PIIIBAN) != "" && actionFor(PIIIBAN) != "allow" {
				raw = ibanRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidIBAN(m) {
						return applyPIIReplacement(m, PIIIBAN, "[REDACTED_IBAN]", actionFor, res)
					}
					return m
				})
			}
		case id >= TrigHetuSepStart && id <= TrigHetuSepEnd && !checkedNordicSep:
			checkedNordicSep = true
			if shapes&shapeHetu != 0 && actionFor(PIIHetu) != "" && actionFor(PIIHetu) != "allow" {
				raw = hetuRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishHetu(m) {
						return applyPIIReplacement(m, PIIHetu, "[REDACTED_HETU]", actionFor, res)
					}
					return m
				})
			}
			shapes = shapes.refresh(before, raw)
			before = raw
			if shapes&shapeYTunnus != 0 && actionFor(PIIYTunnus) != "" && actionFor(PIIYTunnus) != "allow" {
				raw = ytunnusRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishYTunnus(m) {
						return applyPIIReplacement(m, PIIYTunnus, "[REDACTED_YTUNNUS]", actionFor, res)
					}
					return m
				})
			}
			shapes = shapes.refresh(before, raw)
			before = raw
			if shapes&shapeDashedPNR != 0 && actionFor(PIISEPersonnummer) != "" && actionFor(PIISEPersonnummer) != "allow" {
				raw = replaceNationalIDs(raw, sePersonnummerRegex, isValidSwedishPersonnummer, func(m []byte) []byte {
					return applyPIIReplacement(m, PIISEPersonnummer, "[REDACTED_SE_PNR]", actionFor, res)
				})
			}
		}
		if digits > 0 {
			shapes = shapes.refresh(before, raw)
		}
	}

	if digits >= 11 {
		raw = scanPureDigitPIIWithAction(raw, shapes, res, actionFor)
	}
	return string(raw)
}

func scanPureDigitPIIWithAction(raw []byte, shapes shape, res *EventResult, actionFor func(PIIType) string) []byte {
	before := raw
	if shapes&shapeRun11 != 0 && actionFor(PIINOFodselsnummer) != "" && actionFor(PIINOFodselsnummer) != "allow" {
		raw = replaceNationalIDs(raw, noFodselsRegex, isValidNorwegianFodselsnummer, func(m []byte) []byte {
			return applyPIIReplacement(m, PIINOFodselsnummer, "[REDACTED_NO_FNR]", actionFor, res)
		})
	}
	shapes = shapes.refresh(before, raw)
	before = raw
	if shapes&shapeRun12 != 0 && actionFor(PIISEPersonnummer) != "" && actionFor(PIISEPersonnummer) != "allow" {
		raw = replaceNationalIDs(raw, sePersonnummer12Regex, isValidSwedishPersonnummer, func(m []byte) []byte {
			return applyPIIReplacement(m, PIISEPersonnummer, "[REDACTED_SE_PNR]", actionFor, res)
		})
	}
	shapes = shapes.refresh(before, raw)
	if shapes&shapeCard != 0 && actionFor(PIICreditCard) != "" && actionFor(PIICreditCard) != "allow" {
		raw = replaceCards(raw, func(m []byte) []byte {
			return applyPIIReplacement(m, PIICreditCard, "[REDACTED_CARD]", actionFor, res)
		})
	}
	return raw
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

// AuditLogEvent is the allocation-lean fast path used when scrubbed map copies aren't needed.
func AuditLogEvent(fields map[string]any) EventResult {
	return inspectLogEvent(fields, false)
}

func inspectLogEvent(fields map[string]any, buildCleaned bool) EventResult {
	res := EventResult{
		Keep:    true,
		Bytes:   estimateMapJSONBytes(fields),
		Service: ExtractService(fields),
	}

	cleaned := inspectMap(fields, &res, true, buildCleaned)
	if res.Keep && res.Bytes > OversizedPayloadBytes {
		res.Keep = false
		res.NoiseReason = "oversized_payload"
	}

	// Built-in safety exception: never classify failing probes (4xx/5xx), explicit error fields,
	// or ERROR/FATAL/CRITICAL events as droppable bloat during audit scanning.
	if !res.Keep && isProtectedErrorEvent(fields, res.NoiseReason) {
		res.Keep = true
		res.NoiseReason = ""
	}

	if res.Keep && buildCleaned {
		res.Cleaned = cleaned
	}
	res.Template = extractTemplate(fields, res.secrets)
	return res
}

func isProtectedErrorEvent(fields map[string]any, noiseReason string) bool {
	var statusCode int
	var level string
	var hasErr bool
	message := extractMessage(fields)

	for k, v := range fields {
		normK := normalizeKey(k)
		if isLevelKey(normK) && v != nil {
			level = mergeLevel(level, normalizeLevel(v))
			continue
		}
		switch normK {
		case "statuscode", "httpstatuscode", "httpresponsestatuscode", "status":
			if code, ok := toInt(v); ok {
				statusCode = code
			} else if errLevel := statusLevel(v); errLevel != "" {
				level = mergeLevel(level, errLevel)
			}
		case "error", "err", "exception":
			if v != nil && ValueText(v) != "" {
				hasErr = true
			}
		case "message", "msg", "log":
			if s, ok := v.(string); ok && message == "" {
				message = s
			}
		}
	}

	if hasErr {
		return true
	}
	if statusCode == 0 {
		statusCode = inferHTTPStatusFromMessage(message)
	}
	if level == "" {
		level = inferErrorLevel(message)
	}
	if level == "ERROR" || level == "FATAL" || level == "CRITICAL" {
		return true
	}
	if noiseReason == "health_check" && statusCode >= 400 {
		return true
	}
	if statusCode >= 500 {
		return true
	}
	return false
}

func inspectMap(fields map[string]any, res *EventResult, topLevel bool, buildCleaned bool) map[string]any {
	var out map[string]any
	if buildCleaned {
		out = make(map[string]any, len(fields))
	}

	for k, v := range fields {
		normK := normalizeKey(k)

		if topLevel && isLevelKey(normK) {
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

		if safeKeys[normK] || isPlainNumberField(normK, v) {
			if buildCleaned {
				out[k] = v
			}
			continue
		}

		if piiType, ok := sensitiveKeys[normK]; ok {
			strVal := ValueText(v)
			piiType = classifyIPField(piiType, strVal)
			if piiType == PIIInternalIP {
				if buildCleaned {
					out[k] = v
				}
				continue
			}
			res.addPII(piiType)
			if buildCleaned {
				out[k] = HashPII(strVal)
			}
			continue
		}

		if isCardKey(normK) && isUnusualCardField(normK, ValueText(v)) {
			res.addPII(PIICreditCard)
			if buildCleaned {
				out[k] = "[REDACTED_CREDIT_CARD]"
			}
			continue
		}

		if isSecretKey(normK) {
			// An object is searched field by field instead: {"secret": {"name": ..., "value": ...}}
			if _, isMap := v.(map[string]any); !isMap {
				if piiType, ok := classifySecretField(normK, ValueText(v)); ok {
					res.addPII(piiType)
					if buildCleaned {
						out[k] = "[REDACTED_" + strings.ToUpper(string(piiType)) + "]"
					}
					continue
				}
			}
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
		scrubbed, counts, found := ScrubNumber(v, nil)
		if !found {
			return v
		}
		for t, n := range counts {
			for range n {
				res.addPII(t)
			}
		}
		return scrubbed
	}
}

func inspectString(s string, res *EventResult, buildCleaned bool) string {
	digits := countDigitsString(s)

	raw := []byte(s)
	hits := acMatcher.MatchThreadSafe(raw)
	if len(hits) == 0 {
		if digits >= 11 {
			raw = scanPureDigitPII(raw, numberShapes(raw), res)
			if buildCleaned {
				return string(raw)
			}
		}
		return s
	}

	if kinds := secretKinds(hits, raw); kinds != 0 {
		res.secrets |= kinds
		raw = scrubSecrets(raw, kinds, func([]byte) []byte {
			res.addPII(PIISecret)
			return []byte(redactedSecret)
		})
	}

	var shapes shape
	if digits > 0 {
		shapes = numberShapes(raw)
	}

	var checkedEmail, checkedJWT, checkedIPv4, checkedIPv6, checkedIBAN, checkedNordicSep, checkedProbe bool

	for _, id := range hits {
		before := raw
		switch {
		case id >= TrigHealthz && id <= TrigLivez:
			if checkedProbe || !probePathRegex.MatchString(s) {
				continue
			}
			checkedProbe = true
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
				if !isValidEmailCandidate(m) {
					return m
				}
				res.addPII(PIIEmail)
				return []byte(HashPII(string(m)))
			})

		case id == TrigJWT && !checkedJWT:
			checkedJWT = true
			raw = jwtRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.addPII(PIIJWT)
				return []byte("[REDACTED_JWT]")
			})

		case id == TrigDot && !checkedIPv4:
			checkedIPv4 = true
			if shapes&shapeIPv4 == 0 {
				continue
			}
			raw = replaceIPv4(raw, res.hashExternalIP)

		case id == TrigColon && !checkedIPv6:
			checkedIPv6 = true
			if mayHoldIPv6(raw) {
				raw = replaceIPv6(raw, res.hashExternalIP)
			}

		case id >= TrigIBANStart && id <= TrigIBANEnd && !checkedIBAN:
			checkedIBAN = true
			if shapes&shapeIBAN == 0 {
				continue
			}
			raw = ibanRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
				if isValidIBAN(m) {
					res.addPII(PIIIBAN)
					return []byte("[REDACTED_IBAN]")
				}
				return m
			})

		case id >= TrigHetuSepStart && id <= TrigHetuSepEnd && !checkedNordicSep:
			checkedNordicSep = true
			if shapes&shapeHetu != 0 {
				raw = hetuRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishHetu(m) {
						res.addPII(PIIHetu)
						return []byte("[REDACTED_HETU]")
					}
					return m
				})
			}
			shapes = shapes.refresh(before, raw)
			before = raw
			if shapes&shapeYTunnus != 0 {
				raw = ytunnusRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishYTunnus(m) {
						res.addPII(PIIYTunnus)
						return []byte("[REDACTED_YTUNNUS]")
					}
					return m
				})
			}
			shapes = shapes.refresh(before, raw)
			before = raw
			if shapes&shapeDashedPNR != 0 {
				raw = replaceNationalIDs(raw, sePersonnummerRegex, isValidSwedishPersonnummer, func([]byte) []byte {
					res.addPII(PIISEPersonnummer)
					return []byte("[REDACTED_SE_PNR]")
				})
			}
		}
		if digits > 0 {
			shapes = shapes.refresh(before, raw)
		}
	}

	if digits >= 11 {
		raw = scanPureDigitPII(raw, shapes, res)
	}

	if buildCleaned {
		return string(raw)
	}
	return s
}

func scanPureDigitPII(raw []byte, shapes shape, res *EventResult) []byte {
	before := raw
	if shapes&shapeRun11 != 0 {
		raw = replaceNationalIDs(raw, noFodselsRegex, isValidNorwegianFodselsnummer, func([]byte) []byte {
			res.addPII(PIINOFodselsnummer)
			return []byte("[REDACTED_NO_FNR]")
		})
	}
	shapes = shapes.refresh(before, raw)
	before = raw
	if shapes&shapeRun12 != 0 {
		raw = replaceNationalIDs(raw, sePersonnummer12Regex, isValidSwedishPersonnummer, func([]byte) []byte {
			res.addPII(PIISEPersonnummer)
			return []byte("[REDACTED_SE_PNR]")
		})
	}
	shapes = shapes.refresh(before, raw)
	if shapes&shapeCard != 0 {
		raw = replaceCards(raw, func([]byte) []byte {
			res.addPII(PIICreditCard)
			return []byte("[REDACTED_CARD]")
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

func estimateMapJSONBytes(m map[string]any) int {
	n := 2
	first := true
	for k, v := range m {
		if !first {
			n++
		}
		first = false
		n += len(k) + 3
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

func extractTemplate(fields map[string]any, secrets secretKind) string {
	if msg := extractMessage(fields); msg != "" {
		return normalizeTemplateTokens(msg, secrets)
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "fields:" + strings.Join(keys, ",")
}

// normalizeTemplateTokens replaces the variable parts of a message. secrets must include every pattern the
// message triggers; extra ones only cost time.
func normalizeTemplateTokens(msg string, secrets secretKind) string {
	if secrets != 0 {
		msg = string(scrubSecrets([]byte(msg), secrets, func([]byte) []byte { return []byte("<SECRET>") }))
	}
	var hasAt, hasDot, hasColon, hasMultiSpace bool
	hasDigit := false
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
			return collapseSpaces(t)
		}
		return t
	}

	var shapes shape
	if hasDigit {
		shapes = numberShapes(t)
	}
	replace := func(re *regexp.Regexp, placeholder string) {
		before := t
		t = re.ReplaceAllString(t, placeholder)
		if hasDigit && t != before {
			shapes = numberShapes(t)
		}
	}
	if shapes&shapeISODate != 0 && hasColon {
		replace(isoTSRegex, "<TS>")
	}
	if hasDigit && strings.Count(t, "-") >= 4 {
		replace(uuidRegex, "<UUID>")
	}
	if hasAt && hasDot {
		replace(emailRegex, "<EMAIL>")
	}
	if hasDot && strings.Contains(t, "eyJ") {
		replace(jwtRegex, "<JWT>")
	}
	if shapes&shapeIPv4 != 0 {
		replace(ipv4Regex, "<IP>")
	}
	if hasColon && mayHoldIPv6(t) {
		replace(ipv6Regex, "<IPV6>")
	}
	if shapes&shapeIBAN != 0 {
		replace(ibanRegex, "<IBAN>")
	}
	if shapes&shapeHetu != 0 {
		replace(hetuRegex, "<HETU>")
	}
	if shapes&shapeYTunnus != 0 {
		replace(ytunnusRegex, "<YTUNNUS>")
	}
	if shapes&shapeDashedPNR != 0 {
		replace(sePersonnummerRegex, "<SE_PNR>")
	}
	if hasDigit {
		t = replaceNumbers(t)
	}
	if hasMultiSpace {
		t = collapseSpaces(t)
	}
	return t
}

func normalizeTemplate(msg string) string {
	// Only the start of the result is kept, so the start of a long message is enough. The cut is made at a space, to
	// keep tokens whole. The full message is used if so little is left that the cut could show, or if there may be a
	// secret, as one that is cut short might not be recognised.
	const enough = 2048
	if len(msg) > enough {
		if cut := strings.LastIndexByte(msg[:enough], ' '); cut > 0 {
			start := []byte(msg[:cut])
			if secretKinds(acMatcher.MatchThreadSafe(start), start) == 0 {
				if t := normalizeTemplateTokens(msg[:cut], 0); len(t) >= 256 {
					return t[:69] + "..."
				}
			}
		}
	}
	raw := []byte(msg)
	t := normalizeTemplateTokens(msg, secretKinds(acMatcher.MatchThreadSafe(raw), raw))
	if len(t) > 72 {
		return t[:69] + "..."
	}
	return t
}
