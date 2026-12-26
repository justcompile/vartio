package engine

import (
	"regexp"
	"strings"
)

var (
	cardRegex = regexp.MustCompile(`\b(?:\d{13,19}|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{5})\b`)

	// cardContextRegex matches text that ends by introducing a card number, such as "card=" or "PAN: ".
	cardContextRegex = regexp.MustCompile(`(?:(?i:card|kort|karte|visa|v[ -]?pay|(?:^|[^a-z])pan)|[a-z]Pan)[^0-9]{0,16}$`)
)

// cardContextWindow is how many bytes before a number are searched for cardContextRegex.
const cardContextWindow = 32

type cardMatch int

const (
	notCard     cardMatch = iota
	unusualCard           // A length the network allows but rarely uses, which is far more often an ID or a barcode
	usualCard
)

// classifyCard checks a number's prefix, length and Luhn check digit. One in ten numbers passes Luhn by chance,
// so the prefix and length are what keep other long numbers out.
func classifyCard(candidate []byte) cardMatch {
	var digits [19]int
	n := 0
	for _, b := range candidate {
		if b >= '0' && b <= '9' {
			if n >= len(digits) {
				return notCard
			}
			digits[n] = int(b - '0')
			n++
		} else if b != ' ' && b != '-' {
			return notCard
		}
	}
	if n < 13 || !passesLuhn(digits[:n]) {
		return notCard
	}

	prefix := digits[0]*1000 + digits[1]*100 + digits[2]*10 + digits[3]
	in := func(low, high int) bool { return prefix >= low && prefix <= high }
	usual := false
	switch {
	case in(4000, 4999): // Visa. 13 digits is a legacy length, and only V PAY uses 19.
		usual = n == 16
	case in(5100, 5599), in(2221, 2720): // Mastercard
		if n != 16 {
			return notCard
		}
		usual = true
	case in(3400, 3499), in(3700, 3799): // Amex
		if n != 15 {
			return notCard
		}
		usual = true
	case in(3000, 3099), in(3600, 3699), in(3800, 3899): // Diners
		usual = n == 14
	case in(6200, 6299): // UnionPay, where 19 digits is common
		usual = n >= 16
	case in(3500, 3599), in(6000, 6099), in(6400, 6599): // JCB, Discover, RuPay
		usual = n == 16
	default:
		return notCard
	}
	if usual {
		return usualCard
	}
	return unusualCard
}

func passesLuhn(digits []int) bool {
	sum := 0
	for i, d := range digits {
		if (len(digits)-i)%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// replaceCards replaces each card number in raw with the result of mask.
func replaceCards(raw []byte, mask func([]byte) []byte) []byte {
	var out []byte
	last := 0
	for _, loc := range cardRegex.FindAllIndex(raw, -1) {
		start, end := loc[0], loc[1]
		if start >= 2 && raw[start-1] == '.' && raw[start-2] >= '0' && raw[start-2] <= '9' {
			continue // The decimals of a number like 0.4111111111111111
		}
		match := classifyCard(raw[start:end])
		if match == notCard ||
			match == unusualCard && !cardContextRegex.Match(raw[max(0, start-cardContextWindow):start]) {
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

// isUnusualCardField reports whether a field named after a card holds a card number of an unusual length. Usual
// lengths are found in any field, so they don't need this.
func isUnusualCardField(normK, val string) bool {
	return isCardKey(normK) && classifyCard([]byte(val)) == unusualCard
}

func isCardKey(normK string) bool {
	return strings.HasSuffix(normK, "pan") && !strings.HasSuffix(normK, "span") || strings.Contains(normK, "card") || strings.Contains(normK, "kort") ||
		strings.Contains(normK, "karte") || strings.Contains(normK, "visa") || strings.Contains(normK, "vpay")
}
