package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"

	"github.com/cloudflare/ahocorasick"
)

const (
	TrigHealthz = iota
	TrigEmailAt
	TrigJWT
	TrigHetuSepMinus
	TrigHetuSepPlus
	TrigHetuSepA
)

var (
	// Dictionary of fast byte-triggers for single-pass scanning
	acDict = [][]byte{
		[]byte("/healthz"), // 0: TrigHealthz
		[]byte("@"),        // 1: TrigEmailAt
		[]byte("eyJ"),      // 2: TrigJWT
		[]byte("-"),        // 3: TrigHetuSepMinus
		[]byte("+"),        // 4: TrigHetuSepPlus
		[]byte("A"),        // 5: TrigHetuSepA (2000s century marker; modern HETUs also use B-F, Y-U)
	}
	acMatcher = ahocorasick.NewMatcher(acDict)

	// Compiled regexes (only invoked when Aho-Corasick triggers hit)
	emailRegex = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	jwtRegex   = regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]+\.eyJ[a-zA-Z0-9_\-]+\.[a-zA-Z0-9_\-]+`)
	// Finnish HETU format: DDMMYY + century char (-, +, A..F, Y..U) + 3 digits + check char
	hetuRegex = regexp.MustCompile(`\b\d{6}[-+ABCDEFYXWVU]\d{3}[0-9A-FHJ-NPR-Y]\b`)

	// O(1) Key classification maps
	sensitiveKeys = map[string]bool{
		"email": true, "useremail": true, "ip": true,
		"clientip": true, "hetu": true, "ssn": true, "token": true,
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
func ProcessLogEvent(fields map[string]string) (bool, map[string]string) {
	out := make(map[string]string, len(fields))

	for k, v := range fields {
		normK := normalizeKey(k)

		// Stage 1A: Known safe metadata keys -> skip completely
		if safeKeys[normK] {
			out[k] = v
			continue
		}

		// Stage 1B: Known sensitive keys -> hash immediately (0 regexes needed)
		if sensitiveKeys[normK] {
			out[k] = hashPII(v)
			continue
		}

		// Stage 2: Unstructured/free-text field -> Single-pass Aho-Corasick scan
		raw := []byte(v)
		hits := acMatcher.Match(raw)
		if len(hits) == 0 {
			// Fast exit: 90%+ of clean log messages stop here in nanoseconds
			out[k] = v
			continue
		}

		// Stage 3: Targeted actions only for matched triggers
		for _, id := range hits {
			switch id {
			case TrigHealthz:
				// Noise filter: drop health check noise immediately
				return false, nil

			case TrigEmailAt:
				raw = emailRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					return []byte(hashPII(string(m)))
				})

			case TrigJWT:
				raw = jwtRegex.ReplaceAll(raw, []byte("[REDACTED_JWT]"))

			case TrigHetuSepMinus, TrigHetuSepPlus, TrigHetuSepA:
				raw = hetuRegex.ReplaceAllFunc(raw, func(m []byte) []byte {
					if isValidFinnishHetu(m) {
						return []byte("[REDACTED_HETU]")
					}
					return m // False positive (e.g. a date/order code), keep intact
				})
			}
		}
		out[k] = string(raw)
	}

	return true, out
}
