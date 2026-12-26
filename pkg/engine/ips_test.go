package engine

import (
	"strings"
	"testing"
)

func TestIPAddressesInText(t *testing.T) {
	for _, c := range []struct {
		text string
		ip   string // "" when nothing is an address
		kind PIIType
	}{
		{"client 81.2.69.142 connected", "81.2.69.142", PIIIPv4},
		{"remoteIP=81.2.69.142", "81.2.69.142", PIIIPv4},
		{`{"x-forwarded-for":"81.2.69.142"}`, "81.2.69.142", PIIIPv4},
		{"connect host/81.2.69.142:9092", "81.2.69.142", PIIIPv4},
		{"server=81.2.69.142", "81.2.69.142", PIIIPv4},
		{"driver: 81.2.69.142", "81.2.69.142", PIIIPv4},
		{"Edge 81.2.69.142 down", "81.2.69.142", PIIIPv4},
		{"IP 81.2.69.142.443 > x: Flags [S]", "81.2.69.142", PIIIPv4},
		{"from 81.2.69.142.", "81.2.69.142", PIIIPv4},
		{`"Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36" 81.2.69.142`, "81.2.69.142", PIIIPv4},
		{"peer 2a02:6b8::feed:0ff", "2a02:6b8::feed:0ff", PIIIPv6},

		{`INFO: 10.1.2.3:5000 - "GET / HTTP/1.1" 200`, "10.1.2.3", PIIInternalIP},
		{"node 172.16.4.5", "172.16.4.5", PIIInternalIP},
		{"node 172.32.4.5", "172.32.4.5", PIIIPv4}, // Just outside the private block
		{"node 192.168.1.45", "192.168.1.45", PIIInternalIP},
		{"on 127.0.0.1", "127.0.0.1", PIIInternalIP},
		{"metadata 169.254.169.254", "169.254.169.254", PIIInternalIP},
		{"pod 100.64.3.4", "100.64.3.4", PIIInternalIP},
		{"peer fd12:3456::1", "fd12:3456::1", PIIInternalIP},
		{"peer fe80::1ff:fe23:4567:890a", "fe80::1ff:fe23:4567:890a", PIIInternalIP},

		{"Chrome/120.0.6099.71 Safari/537.36", "", ""},
		{"Chrome/120.0.60.71 Safari/537.36", "", ""},
		{"YaBrowser/24.1.2.80 Yowser/2.5", "", ""},
		{"browser YaBrowser=24.1.2.80", "", ""},
		{`"Chromium";v="120.0.60.71"`, "", ""},
		{"uaFullVersion=24.1.2.80", "", ""},
		{`{\"browser_version\":\"24.1.2.80\"}`, "", ""},
		{"kernel version 5.4.0.42", "", ""},
		{"FBAV/42.0.0.44.115", "", ""},
		{"app 442.0.0.44.115", "", ""},
		{"UnknownBrowser/120.0.0.0", "", ""},
		{"oid 1.3.6.1.4.1.9", "", ""},
	} {
		label := "[REDACTED_" + strings.ToUpper(string(c.kind)) + "]"
		want := c.text
		if c.ip != "" {
			want = strings.Replace(c.text, c.ip, label, 1)
		}
		if got, _, _ := ScrubText(c.text, redactAll); got != want {
			t.Errorf("proxy: %q became %q, want %q", c.text, got, want)
		}

		counts := AuditLogEvent(map[string]any{"message": c.text}).PIICounts
		if c.kind == PIIIPv4 || c.kind == PIIIPv6 {
			if counts[c.kind] != 1 {
				t.Errorf("audit: %q found %v, want one %s", c.text, counts, c.kind)
			}
		} else if len(counts) != 0 {
			t.Errorf("audit: %q found %v, want nothing", c.text, counts)
		}
	}
}

func TestIPAddressFields(t *testing.T) {
	for _, c := range []struct {
		key, val string
		want     PIIType // "" when the audit must report nothing
	}{
		{"client_ip", "81.2.69.142", PIIIPv4},
		{"client_ip", "81.2.69.142:5000", PIIIPv4},
		{"client_ip", "10.0.0.1, 81.2.69.142", PIIIPv4},
		{"client_ip", "2a02:6b8::feed:0ff", PIIIPv6},
		{"client_ip", "10.0.0.1", ""},
		{"client_ip", "10.0.0.1:5000", ""},
		{"client_ip", "::ffff:10.0.0.1", ""},
		{"browser_version", "24.1.2.80", ""},
		{"browser_version", "seen from 81.2.69.142", PIIIPv4},
		{"server", "81.2.69.142", PIIIPv4},
	} {
		counts := AuditLogEvent(map[string]any{c.key: c.val}).PIICounts
		if c.want == "" && len(counts) != 0 || c.want != "" && counts[c.want] != 1 {
			t.Errorf("%s=%q found %v, want %q", c.key, c.val, counts, c.want)
		}
	}
}

func TestInternalIPsAreAllowedByDefault(t *testing.T) {
	old := Policy{Version: "1", PIIRules: []PIIRedactRule{{Type: PIIIPv4, Action: "hash"}}}
	for _, missing := range old.UncoveredPIITypes() {
		if missing == PIIInternalIP {
			t.Error("a policy without an internal_ip rule must not be warned about")
		}
	}
	for name, p := range map[string]Policy{"default": DefaultPolicy(), "older": old} {
		if got := NewRuleEngine(p).ActionForPII("svc", PIIInternalIP); got != "" && got != "allow" {
			t.Errorf("%s policy: internal_ip action %q", name, got)
		}
	}
}
