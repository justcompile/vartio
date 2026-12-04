package cli

import (
	"strings"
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

func TestProcessLogEvent(t *testing.T) {
	t.Run("drops healthz noise", func(t *testing.T) {
		keep, cleaned := ProcessLogEvent(map[string]any{
			"service":     "edge-proxy",
			"status_code": 200,
			"message":     "GET /healthz HTTP/1.1 200 OK",
		})
		if keep || cleaned != nil {
			t.Fatalf("expected healthz event to be dropped, got keep=%v cleaned=%v", keep, cleaned)
		}
	})

	t.Run("scrubs sensitive keys, emails, JWTs, and valid HETUs while preserving non-HETU IDs", func(t *testing.T) {
		event := map[string]any{
			"service":    "onboarding-api",
			"latency_ms": float64(14),
			"client_ip":  "192.168.1.45",
			"message":    "User mikko@example.fi verified with HETU 131052-308T, modern 131052B308T, and order 123456-999X",
			"auth": map[string]any{
				"note": "Issued token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			},
		}

		keep, cleaned := ProcessLogEvent(event)
		if !keep {
			t.Fatal("expected event to be kept")
		}

		if cleaned["service"] != "onboarding-api" {
			t.Fatalf("expected safe key 'service' to remain intact, got %v", cleaned["service"])
		}
		if cleaned["latency_ms"] != float64(14) {
			t.Fatalf("expected numeric safe key to remain intact, got %v", cleaned["latency_ms"])
		}

		ipStr, ok := cleaned["client_ip"].(string)
		if !ok || !strings.HasPrefix(ipStr, "[HASH:") {
			t.Fatalf("expected client_ip to be hashed, got %v", cleaned["client_ip"])
		}

		msg, ok := cleaned["message"].(string)
		if !ok {
			t.Fatalf("expected message to be string, got %T", cleaned["message"])
		}
		if strings.Contains(msg, "mikko@example.fi") {
			t.Fatalf("expected email to be hashed, got %q", msg)
		}
		if strings.Contains(msg, "131052-308T") || strings.Contains(msg, "131052B308T") {
			t.Fatalf("expected valid HETUs to be redacted, got %q", msg)
		}
		if !strings.Contains(msg, "[REDACTED_HETU]") {
			t.Fatalf("expected [REDACTED_HETU] marker, got %q", msg)
		}
		if !strings.Contains(msg, "123456-999X") {
			t.Fatalf("expected non-HETU order code to remain intact, got %q", msg)
		}

		authMap, ok := cleaned["auth"].(map[string]any)
		if !ok {
			t.Fatalf("expected nested map, got %T", cleaned["auth"])
		}
		if authMap["note"] != "Issued token [REDACTED_JWT]" {
			t.Fatalf("expected nested JWT to be redacted, got %v", authMap["note"])
		}
	})

	t.Run("detects Finnish IBAN, Luhn credit card, and oversized payload", func(t *testing.T) {
		ev := map[string]any{
			"service": "billing",
			"message": "Paid via FI21 1234 5600 0007 85 and card 4111111111111111",
		}
		res := InspectLogEvent(ev)
		if !res.Keep {
			t.Fatal("expected normal-sized billing event to be kept")
		}
		if res.PIICounts[PIIIBAN] != 1 {
			t.Fatalf("expected 1 IBAN detection, got %d", res.PIICounts[PIIIBAN])
		}
		if res.PIICounts[PIICreditCard] != 1 {
			t.Fatalf("expected 1 credit card detection, got %d", res.PIICounts[PIICreditCard])
		}

		bigEv := map[string]any{
			"service": "dump",
			"message": strings.Repeat("x", oversizedPayloadBytes+100),
		}
		bigRes := InspectLogEvent(bigEv)
		if bigRes.Keep || bigRes.NoiseReason != "oversized_payload" {
			t.Fatalf("expected oversized_payload noise, got keep=%v reason=%q", bigRes.Keep, bigRes.NoiseReason)
		}
	})

	t.Run("detects IPv6, Swedish Personnummer, Norwegian Fodselsnummer, and Swedish/Norwegian IBANs without timestamp false positives", func(t *testing.T) {
		ev := map[string]any{
			"service":   "nordic-kyc",
			"timestamp": "2026-12-04T19:55:00+02:00",
			"client_ip": "2001:db8:85a3::8a2e:370:7334",
			"message": "SE user 19811218-9876 (IBAN SE45 5000 0000 0583 9825 7466) and " +
				"NO user 15078550020 (IBAN NO93 8601 1117 947) connected from 2a00:1450:400f:80d::200e at 2026-12-04T19:55:01+02:00",
		}
		res := InspectLogEvent(ev)
		if !res.Keep {
			t.Fatal("expected nordic-kyc event to be kept")
		}
		if res.PIICounts[PIIIPv6] != 2 {
			t.Fatalf("expected 2 IPv6 detections (1 client_ip + 1 message), got %d", res.PIICounts[PIIIPv6])
		}
		if res.PIICounts[PIISEPersonnummer] != 1 {
			t.Fatalf("expected 1 Swedish Personnummer detection, got %d", res.PIICounts[PIISEPersonnummer])
		}
		if res.PIICounts[PIINOFodselsnummer] != 1 {
			t.Fatalf("expected 1 Norwegian Fødselsnummer detection, got %d", res.PIICounts[PIINOFodselsnummer])
		}
		if res.PIICounts[PIIIBAN] != 2 {
			t.Fatalf("expected 2 Nordic IBAN detections (SE + NO), got %d", res.PIICounts[PIIIBAN])
		}

		cleanedMsg := res.Cleaned["message"].(string)
		for _, secret := range []string{"19811218-9876", "15078550020", "SE45", "NO93", "2a00:1450"} {
			if strings.Contains(cleanedMsg, secret) {
				t.Fatalf("expected %q to be scrubbed from message, got %q", secret, cleanedMsg)
			}
		}
		if !strings.Contains(cleanedMsg, "2026-12-04T19:55:01+02:00") {
			t.Fatalf("expected ISO timestamp to remain intact (not misclassified as IPv6), got %q", cleanedMsg)
		}
	})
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

func BenchmarkAuditLogEventClean(b *testing.B) {
	ev := map[string]any{
		"service":     "checkout",
		"status_code": 200,
		"latency_ms":  12,
		"message":     "Order processed successfully",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		auditLogEvent(ev)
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
