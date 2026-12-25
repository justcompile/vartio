package engine

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestIsValidFinnishHetu(t *testing.T) {
	tests := []struct {
		name      string
		candidate string
		want      bool
	}{
		{name: "valid classic hetu", candidate: "131052-308T", want: true},
		{name: "valid modern century marker B", candidate: "131052B308T", want: true},
		{name: "invalid checksum", candidate: "123456-999X", want: false},
		{name: "too short", candidate: "131052-308", want: false},
		{name: "non-numeric date", candidate: "ABCDEF-308T", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isValidFinnishHetu([]byte(tc.candidate)); got != tc.want {
				t.Fatalf("isValidFinnishHetu(%q) = %v, want %v", tc.candidate, got, tc.want)
			}
		})
	}
}

func TestIsValidFinnishYTunnus(t *testing.T) {
	tests := []struct {
		candidate string
		want      bool
	}{
		{"0112038-9", true},
		{"1234567-1", true},
		{"1234567-0", false},
		{"123456-7", false},
	}

	for _, tc := range tests {
		if got := isValidFinnishYTunnus([]byte(tc.candidate)); got != tc.want {
			t.Fatalf("isValidFinnishYTunnus(%q) = %v, want %v", tc.candidate, got, tc.want)
		}
	}
}

func TestNordicIDValidators(t *testing.T) {
	if !isValidSwedishPersonnummer([]byte("811218-9876")) || !isValidSwedishPersonnummer([]byte("19811218-9876")) {
		t.Fatal("expected valid Swedish Personnummer to pass")
	}
	if isValidSwedishPersonnummer([]byte("811218-9877")) || isValidSwedishPersonnummer([]byte("811318-9873")) {
		t.Fatal("expected invalid Swedish Personnummer checksum/month to fail")
	}

	if !isValidNorwegianFodselsnummer([]byte("15078550020")) {
		t.Fatal("expected valid Norwegian Fødselsnummer to pass")
	}
	if isValidNorwegianFodselsnummer([]byte("15078550021")) || isValidNorwegianFodselsnummer([]byte("99078550020")) {
		t.Fatal("expected invalid Norwegian Fødselsnummer checksum/day to fail")
	}
}

func TestProcessAndInspectLogEvent(t *testing.T) {
	t.Run("drops healthz and debug noise", func(t *testing.T) {
		keep, cleaned := ProcessLogEvent(map[string]any{
			"service":     "edge-proxy",
			"status_code": 200,
			"message":     "GET /healthz HTTP/1.1 200 OK",
		})
		if keep || cleaned != nil {
			t.Fatalf("expected healthz event to be dropped, got keep=%v cleaned=%v", keep, cleaned)
		}

		res := InspectLogEvent(map[string]any{
			"service": "cache-worker",
			"level":   "DEBUG",
			"message": "Cache miss key=user_12345",
		})
		if res.Keep || res.NoiseReason != "debug_log" {
			t.Fatalf("expected debug_log noise, got keep=%v reason=%q", res.Keep, res.NoiseReason)
		}
	})

	t.Run("scrubs sensitive keys, emails, JWTs, Y-tunnus, and valid HETUs while preserving non-HETU IDs", func(t *testing.T) {
		event := map[string]any{
			"service":    "onboarding-api",
			"latency_ms": float64(14),
			"client_ip":  "192.168.1.45",
			"message":    "User mikko@example.fi (Y-tunnus 0112038-9) verified with HETU 131052-308T, modern 131052B308T, and order 123456-999X",
			"auth": map[string]any{
				"note": "Issued token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			},
		}

		res := InspectLogEvent(event)
		if !res.Keep {
			t.Fatal("expected event to be kept")
		}
		if res.PIICounts[PIIYTunnus] != 1 {
			t.Fatalf("expected 1 Y-tunnus detection, got %d", res.PIICounts[PIIYTunnus])
		}

		cleaned := res.Cleaned
		if cleaned["service"] != "onboarding-api" || cleaned["latency_ms"] != float64(14) {
			t.Fatalf("expected safe keys intact, got %+v", cleaned)
		}
		ipStr, _ := cleaned["client_ip"].(string)
		if !strings.HasPrefix(ipStr, "[HASH:") {
			t.Fatalf("expected client_ip to be hashed, got %v", cleaned["client_ip"])
		}

		msg := cleaned["message"].(string)
		if strings.Contains(msg, "mikko@example.fi") || strings.Contains(msg, "131052-308T") || strings.Contains(msg, "0112038-9") {
			t.Fatalf("expected email, HETU, and Y-tunnus to be scrubbed, got %q", msg)
		}
		if !strings.Contains(msg, "123456-999X") {
			t.Fatalf("expected non-HETU order code intact, got %q", msg)
		}

		authMap := cleaned["auth"].(map[string]any)
		if authMap["note"] != "Issued token [REDACTED_JWT]" {
			t.Fatalf("expected nested JWT to be redacted, got %v", authMap["note"])
		}
	})

	t.Run("detects IBANs, Luhn credit card, IPv6, SE/NO IDs, and oversized payload", func(t *testing.T) {
		ev := map[string]any{
			"service":   "nordic-kyc",
			"timestamp": "2026-12-04T19:55:00+02:00",
			"client_ip": "2001:db8:85a3::8a2e:370:7334",
			"message": "SE user 19811218-9876 (IBAN SE45 5000 0000 0583 9825 7466), " +
				"NO user 15078550020 (IBAN NO93 8601 1117 947), FI21 1234 5600 0007 85, card 4111111111111111 " +
				"from 2a00:1450:400f:80d::200e at 2026-12-04T19:55:01+02:00",
		}
		res := InspectLogEvent(ev)
		if !res.Keep {
			t.Fatal("expected normal-sized event to be kept")
		}
		if res.PIICounts[PIIIPv6] != 2 || res.PIICounts[PIISEPersonnummer] != 1 ||
			res.PIICounts[PIINOFodselsnummer] != 1 || res.PIICounts[PIIIBAN] != 3 || res.PIICounts[PIICreditCard] != 1 {
			t.Fatalf("unexpected PII counts: %+v", res.PIICounts)
		}

		bigRes := InspectLogEvent(map[string]any{
			"service": "dump",
			"message": strings.Repeat("x", OversizedPayloadBytes+100),
		})
		if bigRes.Keep || bigRes.NoiseReason != "oversized_payload" {
			t.Fatalf("expected oversized_payload noise, got keep=%v reason=%q", bigRes.Keep, bigRes.NoiseReason)
		}
	})
}

func TestDrainAndRuleEngineRoundtrip(t *testing.T) {
	dt := NewDrainTree()
	for _, msg := range []string{
		"Cache miss for key=user_alice in region eu-north",
		"Cache miss for key=user_bob in region eu-west",
	} {
		dt.Add(NormalizeTemplate(msg), 96, true, "debug_log")
	}
	if len(dt.Clusters()) != 1 {
		t.Fatalf("expected 1 Drain cluster, got %d", len(dt.Clusters()))
	}

	pol := Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{Template: dt.Clusters()[0].TemplateString(), Class: "debug_log", Action: "drop"},
		},
		PIIRules: []PIIRedactRule{
			{Type: PIIHetu, Action: "redact", Services: []string{"kyc"}},
		},
	}
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := SavePolicy(path, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}
	loaded, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	rules := NewRuleEngine(loaded)
	if !rules.ShouldDrop("debug_log", "Cache miss for key=user_charlie in region eu-central") {
		t.Fatal("expected Drain wildcard drop rule to match unseen cache-miss log")
	}
	if rules.ActionForPII("kyc", PIIHetu) != "redact" || rules.ActionForPII("other", PIIHetu) != "" {
		t.Fatal("unexpected service-scoped PII rule evaluation")
	}
}

func BenchmarkAuditLogEventClean(b *testing.B) {
	ev := map[string]any{
		"service":     "checkout",
		"status_code": 200,
		"latency_ms":  12,
		"message":     "Order processed successfully",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		AuditLogEvent(ev)
	}
}

func BenchmarkInspectLogEventClean(b *testing.B) {
	ev := map[string]any{
		"service":     "checkout",
		"status_code": 200,
		"latency_ms":  12,
		"message":     "Order processed successfully",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		InspectLogEvent(ev)
	}
}

func BenchmarkInspectLogEventPII(b *testing.B) {
	ev := map[string]any{
		"service":   "onboarding",
		"client_ip": "192.168.1.45",
		"message":   "User mikko@example.fi verified HETU 131052-308T and IBAN FI2112345600000785",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		InspectLogEvent(ev)
	}
}

// Run with -race: the proxy scrubs from many goroutines through one shared matcher.
func TestScrubbingIsSafeForConcurrentUse(t *testing.T) {
	const msg = "user anna@nordic.fi paid FI2112345600000785"
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				_, _, counts := ScrubText(msg, nil)
				if counts[PIIEmail] != 1 || counts[PIIIBAN] != 1 {
					t.Errorf("ScrubText missed PII under concurrency: %v", counts)
					return
				}
				out, _, _ := ScrubText(msg, func(PIIType) string { return "redact" })
				if out != "user [REDACTED_EMAIL] paid [REDACTED_IBAN]" {
					t.Errorf("ScrubText leaked PII under concurrency: %q", out)
					return
				}
			}
		}()
	}
	wg.Wait()
}
