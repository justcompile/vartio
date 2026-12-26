package engine

import (
	"bytes"
	"regexp"
	"slices"
)

// shape is a set of number layouts seen in a text. Each one is needed for a pattern to match, so a pattern whose
// layout is missing can be skipped. Regular expressions are slow at finding nothing, which is what they usually do.
type shape uint16

const (
	shapeIPv4      shape = 1 << iota // Four short numbers joined by dots
	shapeIBAN                        // A capital that ends a supported country code, then digits
	shapeHetu                        // Six digits, a century marker, a digit
	shapeYTunnus                     // Seven digits, a dash, a digit
	shapeDashedPNR                   // Six or eight digits, a dash or plus, a digit
	shapeRun11                       // Exactly 11 digits
	shapeRun12                       // Exactly 12 digits
	shapeCard                        // 13 to 19 digits, or four digits, a separator, a digit
	shapeISODate                     // Four digits, a dash, a digit
)

// numberShapes finds every number layout in raw in one pass. It may report a layout that a pattern then rejects, but
// never misses one that a pattern would accept.
func numberShapes[T string | []byte](raw T) shape {
	var found shape
	dotted := 0 // Length of the current chain of one to three digit numbers joined by single dots
	for i := 0; i < len(raw); {
		if !isDigit(raw[i]) {
			i++
			continue
		}
		start := i
		for i < len(raw) && isDigit(raw[i]) {
			i++
		}
		n := i - start

		if n > 3 {
			dotted = 0
		} else {
			if start < 2 || raw[start-1] != '.' || !isDigit(raw[start-2]) {
				dotted = 0
			}
			if dotted++; dotted >= 4 {
				found |= shapeIPv4
			}
		}
		if n >= 2 && start > 0 {
			switch raw[start-1] {
			case 'I', 'E', 'O', 'K': // FI, SE, DE, EE, NO, DK
				found |= shapeIBAN
			}
		}
		switch {
		case n == 11:
			found |= shapeRun11
		case n == 12:
			found |= shapeRun12
		case n >= 13 && n <= 19:
			found |= shapeCard
		}
		if i+1 >= len(raw) || !isDigit(raw[i+1]) {
			continue
		}
		next := raw[i]
		switch n {
		case 4:
			if next == ' ' || next == '-' {
				found |= shapeCard
			}
			if next == '-' {
				found |= shapeISODate
			}
		case 6:
			if next == '-' || next == '+' {
				found |= shapeHetu | shapeDashedPNR
			} else if next >= 'A' && next <= 'Y' {
				found |= shapeHetu
			}
		case 7:
			if next == '-' {
				found |= shapeYTunnus
			}
		case 8:
			if next == '-' || next == '+' {
				found |= shapeDashedPNR
			}
		}
	}
	return found
}

// refresh returns the layouts in after, given that s holds those in before. Masking one value can expose another: in
// "10.0.0.12a02:6b8::1" the first address only stands alone once the second is gone.
func (s shape) refresh(before, after []byte) shape {
	if bytes.Equal(before, after) {
		return s
	}
	return numberShapes(after)
}

func isHexDigit(b byte) bool {
	return isDigit(b) || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

// mayHoldIPv6 reports whether raw has a "::" next to something an address could contain, or eight groups of one to
// four hex digits.
func mayHoldIPv6[T string | []byte](raw T) bool {
	groups := 0 // Colons so far that each follow one to four hex digits, with nothing else in between
	hex := 0
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case c == ':':
			if i+1 < len(raw) && raw[i+1] == ':' {
				if hex > 0 || i+2 < len(raw) && (isHexDigit(raw[i+2]) || raw[i+2] == ':' || raw[i+2] == '.') {
					return true
				}
			}
			if hex == 0 {
				groups = 0
			} else if groups++; groups >= 7 {
				return true
			}
			hex = 0
		case isHexDigit(c):
			// A group longer than four digits can still end in one that counts, as the pattern may start inside it
			if hex++; hex > 4 {
				groups = 0
			}
		default:
			groups, hex = 0, 0
		}
	}
	return false
}

// keyValueAtStart is keyValueRegex for a key at the very start of the text.
var keyValueAtStart = regexp.MustCompile(`^(?:` + keyValueRegex.String() + `)`)

// findKeyValues returns what keyValueRegex.FindAllSubmatchIndex would. It tries the pattern only at keys that end in a
// secret word and are followed by "=" or ":", instead of at every character.
func findKeyValues(raw []byte) [][]int {
	var matches [][]int
	pos := 0       // The end of the last match
	longTries := 0 // How often the pattern had to look at all of the remaining text
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; i < pos || c != '=' && c != ':' {
			continue
		}
		end := i
		if raw[i] == '=' && end > pos && raw[end-1] == ':' {
			end-- // ":="
		}
		from := max(pos, end-longestKeyTail)
		key := bytes.TrimRight(raw[from:end], " \t\r\n\f\"'\\")
		if len(key) < 3 && from > pos {
			return keyValueRegex.FindAllSubmatchIndex(raw, -1) // Too much space to see past
		}
		if !slices.ContainsFunc(secretWordEndings, func(w []byte) bool {
			return len(key) >= len(w) && bytes.EqualFold(key[len(key)-len(w):], w)
		}) {
			continue
		}
		value := valueStart(raw, i)
		if !mayStartValue(raw, value) && !bytes.HasPrefix(raw[i:], []byte("=>")) {
			continue
		}
		start := from + len(key)
		for start > pos && isKeyChar(raw[start-1]) {
			start--
		}
		// Most values are short, and each try costs time in proportion to the text it is given. The result only stands if
		// the text didn't end too soon: before the value, before its closing quote, or in the middle of it.
		text := raw[start:min(len(raw), start+nearbyText)]
		m := keyValueAtStart.FindSubmatchIndex(text)
		if start+len(text) < len(raw) && (value >= start+len(text) ||
			raw[value] == '"' && (m == nil || m[6] < 0) || m != nil && m[1] == len(text)) {
			if longTries++; longTries > maxLongTries {
				return keyValueRegex.FindAllSubmatchIndex(raw, -1)
			}
			m = keyValueAtStart.FindSubmatchIndex(raw[start:])
		}
		if m != nil {
			for j := range m {
				if m[j] >= 0 {
					m[j] += start
				}
			}
			matches = append(matches, m)
			pos = m[1]
		}
	}
	return matches
}

// valueStart returns where the value begins after the separator at raw[sep].
func valueStart(raw []byte, sep int) int {
	i := sep + 1
	if i < len(raw) && (raw[sep] == '=' && raw[i] == '>' || raw[sep] == ':' && raw[i] == '=') {
		i++
	}
	for i < len(raw) && (raw[i] == ' ' || raw[i] >= '\t' && raw[i] <= '\r' && raw[i] != '\v') {
		i++
	}
	return i
}

// mayStartValue reports whether keyValueRegex could accept a value at raw[i]. It can't if the value is empty.
func mayStartValue(raw []byte, i int) bool {
	if i >= len(raw) {
		return false
	}
	switch raw[i] {
	case '&', ',', ';', ')', '}', ']', '=':
		return false
	case '"', '\'':
		return i+1 < len(raw) && raw[i+1] != raw[i]
	case '\\':
		for i < len(raw) && raw[i] == '\\' {
			i++
		}
		return i+1 < len(raw) && raw[i] == '"' && raw[i+1] != '"' && raw[i+1] != '\\'
	}
	return true
}

func isKeyChar(b byte) bool {
	return isAlphanumeric(b) || b == '_' || b == '.' || b == '-'
}

// longestKeyTail is how far before a separator findKeyValues looks for a key.
const longestKeyTail = 64

const (
	nearbyText   = 512 // How much text findKeyValues tries first
	maxLongTries = 8   // After this many tries on all the text, one search of the whole message is cheaper
)

// secretWordEndings are the last few letters of each entry in secretWords, which are enough to rule most text out.
var secretWordEndings = func() [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, w := range secretWords {
		if tail := w[len(w)-3:]; !seen[tail] {
			seen[tail] = true
			out = append(out, []byte(tail))
		}
	}
	return out
}()

// collapseSpaces replaces each run of whitespace with one space.
func collapseSpaces(s string) string {
	out := make([]byte, 0, len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r', '\f':
			if !inSpace {
				out = append(out, ' ')
			}
			inSpace = true
		default:
			out = append(out, s[i])
			inSpace = false
		}
	}
	return string(out)
}

// replaceNumbers replaces each number that stands as a word of its own with "<NUM>".
func replaceNumbers(s string) string {
	isWord := func(b byte) bool { return isAlphanumeric(b) || b == '_' }
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if !isWord(s[i]) {
			out = append(out, s[i])
			i++
			continue
		}
		start, digits := i, true
		for i < len(s) && isWord(s[i]) {
			digits = digits && isDigit(s[i])
			i++
		}
		if digits {
			out = append(out, "<NUM>"...)
		} else {
			out = append(out, s[start:i]...)
		}
	}
	return string(out)
}
