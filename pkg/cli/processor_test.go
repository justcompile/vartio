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
}
