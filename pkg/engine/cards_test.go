package engine

import (
	"strings"
	"testing"
)

// Every number here passes the Luhn check, so only the prefix, length and context can tell them apart.
func TestCardNumbersInText(t *testing.T) {
	for _, c := range []struct {
		text string
		card string // "" when nothing may be masked
	}{
		{"paid with 4111111111111111 ok", "4111111111111111"},
		{"paid with 4111 1111 1111 1111 123", "4111 1111 1111 1111"},
		{"order-4111111111111111", "4111111111111111"},
		{"total is 5.4111 1111 1111 1111", ""},
		{"ref 5555555555554444", "5555555555554444"},
		{"ref 2223003122003222", "2223003122003222"},
		{"ref 3782-822463-10005", "3782-822463-10005"},
		{"ref 30123456789019", "30123456789019"},
		{"ref 3530123456789018", "3530123456789018"},
		{"ref 6011123456789019", "6011123456789019"},
		{"ref 6212345678901234569", "6212345678901234569"},

		// Unusual lengths need a card word just before them
		{"card=4123456789011", "4123456789011"},
		{`{"primaryPan":"4123456789011"}`, "4123456789011"},
		{`{"primary_pan":"4123456789011"}`, "4123456789011"},
		{"V PAY 4000123456789012343 declined", "4000123456789012343"},
		{"Kortnummer: 4000123456789012343", "4000123456789012343"},
		{"ean 4123456789011 scanned", ""},
		{"span=4123456789011", ""},
		{"company 4123456789011", ""},
		{"dd.trace_id=4000123456789012343", ""},
		{"Receiving block blk_-4000123456789012343 src", ""},
		{"card accepted for order in warehouse, ean 4123456789011", ""},

		// Lengths the network doesn't have
		{"card 412345678901234561", "412345678901234561"},
		{"card 5112345678901234562", ""},

		{"score=0.4111111111111111", ""},
	} {
		want := c.text
		if c.card != "" {
			want = strings.Replace(c.text, c.card, "[REDACTED_CARD]", 1)
		}
		if got, _, _ := ScrubText(c.text, redactAll); got != want {
			t.Errorf("proxy: %q became %q, want %q", c.text, got, want)
		}
		audited := AuditLogEvent(map[string]any{"message": c.text}).PIICounts[PIICreditCard]
		if (audited == 1) != (c.card != "") {
			t.Errorf("audit: %q has %d cards", c.text, audited)
		}
	}
}

func TestCardFieldsAllowUnusualLengths(t *testing.T) {
	for _, c := range []struct {
		json string
		want bool
	}{
		{`{"card":4000123456789012343}`, true},
		{`{"pan":"4123456789011"}`, true},
		{`{"payment":{"cardNo":"4123456789011"}}`, true},
		{`{"primaryPan":"4123456789011"}`, true},
		{`{"ean":"4123456789011"}`, false},
		{`{"timespan":4123456789011}`, false},
		{`{"trace_id":4000123456789012343}`, false},
		{`{"card":"visa"}`, false},
		{`{"card_id":1234567890123456789}`, false},
	} {
		ev, err := DecodeEvent([]byte(c.json))
		if err != nil {
			t.Fatal(err)
		}
		if got := AuditLogEvent(ev).PIICounts[PIICreditCard] == 1; got != c.want {
			t.Errorf("audit of %s found a card: %v, want %v", c.json, got, c.want)
		}
		if got := InspectLogEvent(ev).PIICounts[PIICreditCard] == 1; got != c.want {
			t.Errorf("inspection of %s found a card: %v, want %v", c.json, got, c.want)
		}
	}
}
