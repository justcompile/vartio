package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func redactAll(PIIType) string { return "redact" }

func TestIBANIsDetectedWhateverFollowsIt(t *testing.T) {
	ibans := []string{
		"FI2112345600000785", "FI21 1234 5600 0007 85",
		"SE4550000000058398257466", "SE45 5000 0000 0583 9825 7466",
		"EE382200221020145685", "EE38 2200 2210 2014 5685",
		"NO9386011117947", "NO93 8601 1117 947",
		"DK5000400440116243", "DK50 0040 0440 1162 43",
		"DE89370400440532013000", "DE89 3704 0044 0532 0130 00",
	}
	for _, iban := range ibans {
		for _, suffix := range []string{"", " EUR", " SEK 100", " PAID", " 250 EUR", ", ok", " 1234"} {
			got, _, _ := ScrubText("paid "+iban+suffix, redactAll)
			if want := "paid [REDACTED_IBAN]" + suffix; got != want {
				t.Errorf("ScrubText(%q) = %q, want %q", "paid "+iban+suffix, got, want)
			}
			if n := AuditLogEvent(map[string]any{"message": "paid " + iban + suffix}).PIICounts[PIIIBAN]; n != 1 {
				t.Errorf("audit of %q found %d IBANs, want 1", iban+suffix, n)
			}
		}
	}
}

func TestSwedishPersonnummerWithoutSeparator(t *testing.T) {
	got, _, counts := ScrubText("pnr 198112189876 ok", redactAll)
	if got != "pnr [REDACTED_SE_PNR] ok" || counts[PIISEPersonnummer] != 1 {
		t.Errorf("got %q %v", got, counts)
	}
	for _, s := range []string{
		"198112189875",     // wrong check digit
		"198113189876",     // month 13
		"181112189876",     // century 18
		"1981121898760",    // 13 digits
		"20260101123456",   // YYYYMMDDHHMMSS
		"id_198112189876x", // inside a longer token
	} {
		if got, _, _ := ScrubText(s, redactAll); got != s {
			t.Errorf("false positive: %q became %q", s, got)
		}
	}
}

func TestNumericPII(t *testing.T) {
	cases := []struct {
		json string
		want PIIType // "" when the number must be left alone
	}{
		{`4111111111111111`, PIICreditCard},
		{`6212345678901234569`, PIICreditCard}, // 19 digits, beyond float64 precision
		{`198112189876`, PIISEPersonnummer},
		{`5019010092`, PIINOFodselsnummer}, // 05019010092 without its leading zero
		{`1767225600`, ""},                 // epoch seconds
		{`1767225600123`, ""},              // epoch milliseconds
		{`1767225600123456789`, ""},        // epoch nanoseconds
		{`4111111111111112`, ""},           // fails Luhn
		{`-4111111111111111`, ""},
		{`42`, ""},
		{`3.14159265358979`, ""},
	}
	for _, c := range cases {
		ev, err := DecodeEvent([]byte(`{"value":` + c.json + `}`))
		if err != nil {
			t.Fatal(err)
		}
		_, counts, found := ScrubNumber(ev["value"], redactAll)
		if found != (c.want != "") || (found && counts[c.want] != 1) {
			t.Errorf("ScrubNumber(%s): found=%v counts=%v, want %q", c.json, found, counts, c.want)
		}
		audited := AuditLogEvent(ev).PIICounts
		if len(audited) > 0 != (c.want != "") {
			t.Errorf("audit of %s = %v, want %q", c.json, audited, c.want)
		}
	}
	if _, _, found := ScrubNumber(float64(4111111111111111), func(PIIType) string { return "allow" }); found {
		t.Error("a number whose type is allowed must be left alone")
	}
}

func TestDecodeEventKeepsNumbersExactAndUsable(t *testing.T) {
	const in = `{"big":1234567890123456789,"huge":123456789012345678901234567890,"nested":[{"id":9007199254740993}],"pi":3.5,"small":7}`
	ev, err := DecodeEvent([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != in {
		t.Errorf("round trip changed the event:\n got %s\nwant %s", out, in)
	}

	rules, err := CompileRuleEngine(Policy{DropPatterns: []DropPatternRule{
		{When: `fields["small"] == 7 && fields["pi"] > 3 && fields["big"] == 1234567890123456789`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !rules.ShouldDropContext(BuildEvalContext(ev, "")) {
		t.Error("policy expressions can no longer compare decoded numbers")
	}
	for _, bad := range []string{`{"a":1} {"b":2}`, `{"a":1}x`, `{"a":`} {
		if _, err := DecodeEvent([]byte(bad)); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

// Templates are printed in reports and written to exported policies, so they must never carry PII.
func TestTemplatesNeverContainPII(t *testing.T) {
	for _, pii := range []string{
		"131052-308T", "131052A308T", "131052Y308T", "0112038-9", "19811218-9876", "198112189876",
		"FI2112345600000785", "SE45 5000 0000 0583 9825 7466", "05019010092", "4111 1111 1111 1111",
		"anna@nordic.fi", "84.249.12.45", "2001:db8::1", "eyJhbGciOi.eyJzdWIi.SflKxwRJ",
	} {
		if tmpl := AuditLogEvent(map[string]any{"message": "lookup " + pii + " EUR done"}).Template; strings.Contains(tmpl, pii) {
			t.Errorf("template exposes PII: %q", tmpl)
		}
	}
}

func TestHashPIIIsKeyed(t *testing.T) {
	original := *hashKey.Load()
	t.Cleanup(func() { hashKey.Store(&original) })

	const ip = "84.249.12.45"

	if err := SetHashKey([]byte("first-secret-key-000")); err != nil {
		t.Fatal(err)
	}
	a := HashPII(ip)
	if a != HashPII(ip) || !strings.HasPrefix(a, "[HASH:") || len(a) != 19 {
		t.Fatalf("hash is unstable or malformed: %q", a)
	}
	if err := SetHashKey([]byte("second-secret-key-00")); err != nil {
		t.Fatal(err)
	}
	if HashPII(ip) == a {
		t.Fatal("hash does not depend on the key")
	}
	if err := SetHashKey([]byte("short")); err == nil {
		t.Fatal("expected a short key to be rejected")
	}
	if len(original) != 32 || strings.Trim(string(original), "\x00") == "" {
		t.Fatal("default key is not random")
	}
}

func TestNumberAndStringHashToTheSameToken(t *testing.T) {
	ev, err := DecodeEvent([]byte(`{"n":4111111111111111}`))
	if err != nil {
		t.Fatal(err)
	}
	if HashPII(ValueText(ev["n"])) != HashPII("4111111111111111") || ValueText(float64(4111111111111111)) != "4111111111111111" {
		t.Error("numeric and string forms hash differently")
	}
}
