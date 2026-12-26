package engine

import (
	"bytes"
	"regexp"
	"strings"
	"time"
)

var (
	sePersonnummerRegex   = regexp.MustCompile(`\b(?:19|20)?\d{6}[-+]\d{4}\b`)
	noFodselsRegex        = regexp.MustCompile(`\b\d{11}\b`)
	sePersonnummer12Regex = regexp.MustCompile(`\b(?:19|20)\d{10}\b`)

	// Text just before a number that shows it's a size or an item, not a person. "/users/" and the like must not match.
	notAnIDBeforeRegex = regexp.MustCompile(
		`(?i)(?:(?:^|[^a-z])(?:size|bytes|free|used|avail|offset|length|capacity|elapsed|duration)[\\"']*\s*[=:]\s*[\\"']*` +
			`|/(?:itm|items?|products?|articles?|listings?|offers?|sku|dp)/)$`)

	// Text just after a number that shows it's a quantity or a web page
	notAnIDAfterRegex = regexp.MustCompile(`^(?:\s?(?:bytes?|[KMGT]i?B|B|ns|us|µs|ms)\b|\.html?\b)`)
)

var measureSuffixes = []string{"bytes", "size", "offset", "durationns", "durationms", "elapsedms", "latencyns", "nanos", "micros"}

// idContextWindow is how many bytes on each side of a number are searched for signs that it isn't a personal ID.
const idContextWindow = 24

// oldestLikelyAge bounds birth years: check digits alone let one in ten or more random numbers through.
const oldestLikelyAge = 120

// replaceNationalIDs replaces each match of re that passes valid, and that its surroundings don't rule out, with the
// result of mask.
func replaceNationalIDs(raw []byte, re *regexp.Regexp, valid func([]byte) bool, mask func([]byte) []byte) []byte {
	var out []byte
	last := 0
	for _, loc := range re.FindAllIndex(raw, -1) {
		start, end := loc[0], loc[1]
		if !valid(raw[start:end]) || isOtherNumber(raw, start, end) {
			continue
		}
		out = append(out, raw[last:start]...)
		out = append(out, mask(raw[start:end])...)
		last = end
	}
	if last == 0 {
		return raw
	}
	return append(out, raw[last:]...)
}

// isOtherNumber reports whether the text around raw[start:end] shows that it isn't a personal ID.
func isOtherNumber(raw []byte, start, end int) bool {
	digitAt := func(i int) bool { return i >= 0 && i < len(raw) && isDigit(raw[i]) }
	if start > 0 {
		switch raw[start-1] {
		case '.':
			if digitAt(start - 2) {
				return true // Decimals
			}
		case '+':
			// A phone number, unless the plus is a space in a URL ("q=ola+05019010092")
			if start == 1 || !isAlphanumeric(raw[start-2]) {
				return true
			}
		}
	}
	if end < len(raw) && raw[end] == '.' && digitAt(end+1) {
		return true
	}
	// A dashed ID next to more dashes and digits is part of something longer. One without a dash may be a file name
	// such as 05019010092-2026.pdf, so it still counts.
	if bytes.ContainsAny(raw[start:end], "-+") {
		if start > 0 && raw[start-1] == '-' && digitAt(start-2) || end < len(raw) && raw[end] == '-' && digitAt(end+1) {
			return true
		}
	}
	return notAnIDBeforeRegex.Match(raw[max(0, start-idContextWindow):start]) ||
		notAnIDAfterRegex.Match(raw[end:min(len(raw), end+idContextWindow)])
}

func isAlphanumeric(b byte) bool {
	return isDigit(b) || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// isMeasureField reports whether a field holds a size or a duration, whose digits can pass any check by chance.
func isMeasureField(normK, val string) bool {
	return hasMeasureName(normK) && val != "" && strings.Trim(val, "0123456789") == ""
}

func hasMeasureName(normK string) bool {
	for _, suffix := range measureSuffixes {
		if strings.HasSuffix(normK, suffix) {
			return true
		}
	}
	return false
}

// isPossibleBirthDate reports whether the date exists and someone born on it could be alive.
func isPossibleBirthDate(year, month, day int) bool {
	// A device with its clock reset to 1970 must not stop recognising people
	thisYear := max(time.Now().Year(), 2026)
	if year > thisYear || year < thisYear-oldestLikelyAge {
		return false
	}
	date := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return int(date.Month()) == month && date.Day() == day
}

// isValidSwedishPersonnummer checks Swedish Personnummer (YYYYMMDD-NNNN, YYMMDD-NNNN, or 12-digit YYYYMMDDNNNN)
// using its birth date and the Luhn check digit on YYMMDDNNNN.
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
	century := 0
	switch n {
	case 10:
		ten = compact[:10]
	case 12:
		century = twoDigits(compact[0], compact[1])
		if century != 19 && century != 20 {
			return false
		}
		ten = compact[2:12]
	default:
		return false
	}

	var digits [10]int
	for i, b := range ten {
		digits[i] = int(b - '0')
	}
	if !passesLuhn(digits[:]) {
		return false
	}

	yy, month, day := twoDigits(ten[0], ten[1]), twoDigits(ten[2], ten[3]), twoDigits(ten[4], ten[5])
	if day > 60 {
		day -= 60 // Coordination number (samordningsnummer)
	}
	if century != 0 {
		return isPossibleBirthDate(century*100+yy, month, day)
	}
	return isPossibleBirthDate(1900+yy, month, day) || isPossibleBirthDate(2000+yy, month, day)
}

// isValidNorwegianFodselsnummer checks an 11-digit Norwegian ID (DDMMYYNNNCC) or D-number using its birth date and
// two modulo-11 check digits.
func isValidNorwegianFodselsnummer(candidate []byte) bool {
	if len(candidate) != 11 {
		return false
	}
	var d [11]int
	for i, b := range candidate {
		if !isDigit(b) {
			return false
		}
		d[i] = int(b - '0')
	}

	checkDigit := func(weights ...int) int {
		sum := 0
		for i, w := range weights {
			sum += d[i] * w
		}
		return (11 - sum%11) % 11 // 10 never matches a digit, as those numbers aren't issued
	}
	if checkDigit(3, 7, 6, 1, 8, 9, 4, 5, 2) != d[9] || checkDigit(5, 4, 3, 2, 7, 6, 5, 4, 3, 2) != d[10] {
		return false
	}

	day, month, yy, individual := d[0]*10+d[1], d[2]*10+d[3], d[4]*10+d[5], d[6]*100+d[7]*10+d[8]
	if day > 40 {
		day -= 40 // D-number
	}
	// The three digits after the date give the century
	switch {
	case individual <= 499, individual >= 900 && yy >= 40:
		return isPossibleBirthDate(1900+yy, month, day)
	case yy <= 39:
		return isPossibleBirthDate(2000+yy, month, day)
	default: // Born in the 1800s, or never issued
		return false
	}
}

// isPlainNumberField reports whether a field's name and value show it's a version, a size or a duration.
func isPlainNumberField(normK string, v any) bool {
	switch v.(type) {
	case map[string]any, []any, nil:
		return false
	}
	if !strings.HasSuffix(normK, "ver") && !strings.HasSuffix(normK, "version") && !hasMeasureName(normK) {
		return false // Skips formatting the value, for speed
	}
	val := ValueText(v)
	return isVersionField(normK, val) || isMeasureField(normK, val)
}
