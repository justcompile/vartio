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
	TrigIBANEnd      = TrigIBANStart + 5     // FI, SE, NO, DK, EE, DE
	TrigHetuSepStart = TrigIBANEnd + 1       // Spelled out: a bare name would repeat the expression above
	TrigHetuSepEnd   = TrigHetuSepStart + 12 // -, +, A..F, Y..U
	TrigSecretStart  = TrigHetuSepEnd + 1    // secretTriggers, to the end of the dictionary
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
	// Shared across goroutines: always use MatchThreadSafe, as Match mutates the matcher and can miss PII when raced.
	acMatcher = ahocorasick.NewMatcher(append(acDict, stringsToBytes(secretTriggers)...))

	// Compiled regexes (only invoked when Aho-Corasick or digit-count triggers hit)
	emailRegex            = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	jwtRegex              = regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+`)
	ipv4Regex             = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	ipv6Regex             = regexp.MustCompile(`(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F:.]*[0-9a-fA-F]|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F:.]*[0-9a-fA-F]|[0-9a-fA-F]{1,4}::`)
	hetuRegex             = regexp.MustCompile(`\b\d{6}[-+ABCDEFYXWVU]\d{3}[0-9A-FHJ-NPR-Y]\b`)
	ytunnusRegex          = regexp.MustCompile(`\b\d{7}-\d\b`)
	sePersonnummerRegex   = regexp.MustCompile(`\b(?:19|20)?\d{6}[-+]\d{4}\b`)
	noFodselsRegex        = regexp.MustCompile(`\b\d{11}\b`)
	sePersonnummer12Regex = regexp.MustCompile(`\b(?:19|20)\d{10}\b`)
	// One branch per country length: a looser pattern swallows a following word ("... 7466 SEK") and then fails validation.
	ibanRegex = regexp.MustCompile(`\b(?:NO\d{2}(?:\s?\d{4}){2}\s?\d{3}|(?:FI|DK)\d{2}(?:\s?\d{4}){3}\s?\d{2}|EE\d{2}(?:\s?\d{4}){4}|DE\d{2}(?:\s?\d{4}){4}\s?\d{2}|SE\d{2}(?:\s?\d{4}){5})\b`)
	cardRegex = regexp.MustCompile(`\b(?:\d{13,19}|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{5})\b`)

	// Confirms a probe trigger is a whole path segment. "/ready" is also an ordinary word, so it must be the
	// entire path: "/orders/ready" and "/ready-for-pickup" are business traffic, not probes.
	probePathRegex = regexp.MustCompile(`/(?:healthz|readyz|livez)(?:[^A-Za-z0-9_-]|$)` +
		`|(?:^|[\s"'=(\[])(?:[a-z]+://[^\s/]+|[^\s"'=/]*[.:][^\s"'=/]*)?/ready/?(?:[^A-Za-z0-9_/%.-]|\.?(?:\s|$))`)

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
	validDay := (day >= 1 && day <= 31) || (day >= 61 && day <= 91)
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
	validDay := (day >= 1 && day <= 31) || (day >= 41 && day <= 71)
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

// isValidLuhn checks whether digits in candidate represent a valid payment card IIN/MII prefix
// and pass the ISO/IEC 7812 Luhn check-digit algorithm (preventing epoch timestamps and IDs from false-positiving).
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

	// Verify major industry identifier / IIN prefix:
	// 4 = Visa, 51..55 = Mastercard, 2221..2720 = Mastercard 2-series,
	// 34/37 = Amex, 30/36/38 = Diners, 35 = JCB, 60/62/64/65 = Discover/UnionPay
	switch digits[0] {
	case 4:
	case 5:
		if digits[1] < 1 || digits[1] > 5 {
			return false
		}
	case 2:
		iin4 := digits[0]*1000 + digits[1]*100 + digits[2]*10 + digits[3]
		if iin4 < 2221 || iin4 > 2720 {
			return false
		}
	case 3:
		d2 := digits[0]*10 + digits[1]
		if d2 != 30 && d2 != 34 && d2 != 35 && d2 != 36 && d2 != 37 && d2 != 38 {
			return false
		}
	case 6:
		d2 := digits[0]*10 + digits[1]
		if d2 != 60 && d2 != 62 && d2 != 64 && d2 != 65 {
			return false
		}
	default:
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

// NormalizeTemplate returns the normalized structural log template (up to 72 chars) for matching against policy rules.
func NormalizeTemplate(msg string) string {
	return normalizeTemplate(msg)
}

// IsSafeKey reports whether key is a known safe metadata field (e.g. service, timestamp, status_code).
func IsSafeKey(k string) bool {
	return safeKeys[normalizeKey(k)]
}

// ClassifySensitiveKey checks if key is a known sensitive field (e.g. email, client_ip, hetu) and returns its PIIType.
func ClassifySensitiveKey(k, val string) (PIIType, bool) {
	normK := normalizeKey(k)
	piiType, ok := sensitiveKeys[normK]
	if !ok {
		return classifySecretField(normK, val)
	}
	if piiType == PIIIPv4 && strings.ContainsRune(val, ':') && isValidIPv6Token([]byte(val)) {
		piiType = PIIIPv6
	}
	return piiType, true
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
			raw = scanPureDigitPIIWithAction(raw, digits, res, actionFor)
			return string(raw)
		}
		return s
	}

	if kinds := secretKinds(hits, raw); kinds != 0 && !slices.Contains([]string{"", "allow", "none"}, actionFor(PIISecret)) {
		raw = scrubSecrets(raw, kinds, func(m []byte) []byte {
			return applyPIIReplacement(m, PIISecret, redactedSecret, actionFor, res)
		})
	}

	var checkedEmail, checkedJWT, checkedIPv4, checkedIPv6, checkedIBAN, checkedNordicSep, checkedProbe bool
	for _, id := range hits {
		switch {
		case id == TrigHealthz || id == TrigReady || id == TrigReadyz || id == TrigLivez:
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
		case id == TrigDot && !checkedIPv4 && digits >= 4:
			checkedIPv4 = true
			if actionFor(PIIIPv4) != "" && actionFor(PIIIPv4) != "allow" {
				raw = ipv4Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
					return applyPIIReplacement(m, PIIIPv4, "[REDACTED_IPV4]", actionFor, res)
				})
			}
		case id == TrigColon && !checkedIPv6:
			checkedIPv6 = true
			if actionFor(PIIIPv6) != "" && actionFor(PIIIPv6) != "allow" &&
				(bytes.Contains(raw, []byte("::")) || bytes.Count(raw, []byte(":")) >= 7) {
				raw = ipv6Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidIPv6Token(m) {
						return applyPIIReplacement(m, PIIIPv6, "[REDACTED_IPV6]", actionFor, res)
					}
					return m
				})
			}
		case id >= TrigIBANStart && id <= TrigIBANEnd && !checkedIBAN && digits >= 11:
			checkedIBAN = true
			if actionFor(PIIIBAN) != "" && actionFor(PIIIBAN) != "allow" {
				raw = ibanRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidIBAN(m) {
						return applyPIIReplacement(m, PIIIBAN, "[REDACTED_IBAN]", actionFor, res)
					}
					return m
				})
			}
		case id >= TrigHetuSepStart && id <= TrigHetuSepEnd && !checkedNordicSep && digits >= 8:
			checkedNordicSep = true
			if actionFor(PIIHetu) != "" && actionFor(PIIHetu) != "allow" {
				raw = hetuRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishHetu(m) {
						return applyPIIReplacement(m, PIIHetu, "[REDACTED_HETU]", actionFor, res)
					}
					return m
				})
			}
			if actionFor(PIIYTunnus) != "" && actionFor(PIIYTunnus) != "allow" {
				raw = ytunnusRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishYTunnus(m) {
						return applyPIIReplacement(m, PIIYTunnus, "[REDACTED_YTUNNUS]", actionFor, res)
					}
					return m
				})
			}
			if digits >= 10 && actionFor(PIISEPersonnummer) != "" && actionFor(PIISEPersonnummer) != "allow" {
				raw = sePersonnummerRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidSwedishPersonnummer(m) {
						return applyPIIReplacement(m, PIISEPersonnummer, "[REDACTED_SE_PNR]", actionFor, res)
					}
					return m
				})
			}
		}
	}

	if digits >= 11 {
		raw = scanPureDigitPIIWithAction(raw, digits, res, actionFor)
	}
	return string(raw)
}

func scanPureDigitPIIWithAction(raw []byte, digits int, res *EventResult, actionFor func(PIIType) string) []byte {
	if digits >= 11 && actionFor(PIINOFodselsnummer) != "" && actionFor(PIINOFodselsnummer) != "allow" {
		raw = noFodselsRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
			if isValidNorwegianFodselsnummer(m) {
				return applyPIIReplacement(m, PIINOFodselsnummer, "[REDACTED_NO_FNR]", actionFor, res)
			}
			return m
		})
	}
	if digits >= 12 && actionFor(PIISEPersonnummer) != "" && actionFor(PIISEPersonnummer) != "allow" {
		raw = sePersonnummer12Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
			if isValidSwedishPersonnummer(m) {
				return applyPIIReplacement(m, PIISEPersonnummer, "[REDACTED_SE_PNR]", actionFor, res)
			}
			return m
		})
	}
	if digits >= 13 && actionFor(PIICreditCard) != "" && actionFor(PIICreditCard) != "allow" {
		raw = cardRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
			if isValidLuhn(m) {
				return applyPIIReplacement(m, PIICreditCard, "[REDACTED_CARD]", actionFor, res)
			}
			return m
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
		Service: extractService(fields),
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

	for k, v := range fields {
		switch normalizeKey(k) {
		case "statuscode", "httpstatuscode", "httpresponsestatuscode", "status":
			if code, ok := toInt(v); ok {
				statusCode = code
			}
		case "level", "severity", "loglevel":
			if s, ok := v.(string); ok {
				level = strings.ToUpper(strings.TrimSpace(s))
			}
		case "error", "err", "exception":
			if v != nil && ValueText(v) != "" {
				hasErr = true
			}
		case "message", "msg", "log":
			if s, ok := v.(string); ok && statusCode == 0 {
				statusCode = inferHTTPStatusFromMessage(s)
			}
		}
	}

	if hasErr {
		return true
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

		if safeKeys[normK] {
			if buildCleaned {
				out[k] = v
			}
			continue
		}

		if piiType, ok := sensitiveKeys[normK]; ok {
			strVal := ValueText(v)
			if piiType == PIIIPv4 && strings.ContainsRune(strVal, ':') && isValidIPv6Token([]byte(strVal)) {
				piiType = PIIIPv6
			}
			res.addPII(piiType)
			if buildCleaned {
				out[k] = HashPII(strVal)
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
			raw = scanPureDigitPII(raw, digits, res)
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

	var checkedEmail, checkedJWT, checkedIPv4, checkedIPv6, checkedIBAN, checkedNordicSep, checkedProbe bool

	for _, id := range hits {
		switch {
		case id == TrigHealthz || id == TrigReady || id == TrigReadyz || id == TrigLivez:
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

		case id == TrigDot && !checkedIPv4 && digits >= 4:
			checkedIPv4 = true
			raw = ipv4Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
				res.addPII(PIIIPv4)
				return []byte(HashPII(string(m)))
			})

		case id == TrigColon && !checkedIPv6:
			checkedIPv6 = true
			if bytes.Contains(raw, []byte("::")) || bytes.Count(raw, []byte(":")) >= 7 {
				raw = ipv6Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidIPv6Token(m) {
						res.addPII(PIIIPv6)
						return []byte(HashPII(string(m)))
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

		case id >= TrigHetuSepStart && id <= TrigHetuSepEnd && !checkedNordicSep && digits >= 8:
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
	if digits >= 12 {
		raw = sePersonnummer12Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
			if isValidSwedishPersonnummer(m) {
				res.addPII(PIISEPersonnummer)
				return []byte("[REDACTED_SE_PNR]")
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

func extractService(fields map[string]any) string {
	for _, key := range []string{"service", "service_name", "app", "application"} {
		if v, ok := fields[key].(string); ok && v != "" {
			return v
		}
	}
	return "unknown"
}

func extractTemplate(fields map[string]any, secrets secretKind) string {
	for _, key := range []string{"message", "msg", "log"} {
		if msg, ok := fields[key].(string); ok && msg != "" {
			return normalizeTemplateTokens(msg, secrets)
		}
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
	var hasAt, hasDot, hasColon, hasSep, hasMultiSpace bool
	digits := 0
	prevSpace := false
	for i := 0; i < len(msg); i++ {
		c := msg[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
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

	hasDigit := digits > 0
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
		// Not gated on hasSep: the century marker is a letter for anyone born from 2000 (e.g. 131052A308T).
		if digits >= 9 {
			t = hetuRegex.ReplaceAllString(t, "<HETU>")
		}
		if hasSep {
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
	raw := []byte(msg)
	t := normalizeTemplateTokens(msg, secretKinds(acMatcher.MatchThreadSafe(raw), raw))
	if len(t) > 72 {
		return t[:69] + "..."
	}
	return t
}
