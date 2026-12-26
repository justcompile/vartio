package engine

import (
	"slices"
	"strings"
	"testing"
)

// Fake tokens are assembled at run time so that secret scanners don't flag this file.
var (
	fakeAWS    = "AKIA" + strings.Repeat("Q7", 8)
	fakeGitHub = "ghp_" + strings.Repeat("a1B2", 9)
	fakeSlack  = "xoxb-" + "123456789012-abcdefABCDEF"
	fakeStripe = "sk_live_" + strings.Repeat("x9", 12)
	fakeLLM    = "sk-ant-api03-" + strings.Repeat("Zz9", 10)
	fakePEM    = "-----BEGIN RSA " + pemLabel + "\nnot-a-real-key\nabc123\n-----END RSA " + pemLabel
	pemLabel   = "PRIVATE" + " KEY-----"
	fakeJWT    = "eyJhbGciOi.eyJzdWIi.SflKxwRJ"
)

const mark = "[REDACTED_SECRET]"

func TestSecretsInText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"login password=hunter2 ok", "login password=" + mark + " ok"},
		{"login Password = hunter ok", "login Password = " + mark + " ok"},
		{"DB_PASSWORD=correcthorse", "DB_PASSWORD=" + mark},
		{"password: Summer2026!", "password: " + mark},
		{`password: "two words"`, `password: "` + mark + `"`},
		{`{"user":"a","password":"hun\"ter2","x":1}`, `{"user":"a","password":"` + mark + `","x":1}`},
		{`body={\"clientSecret\":\"abc def\",\"x\":1}`, `body={\"clientSecret\":\"` + mark + `\",\"x\":1}`},
		{`{"password"=>"hunter"}`, `{"password"=>"` + mark + `"}`},
		{"pwd='let me in'", "pwd='" + mark + "'"},
		{"GET /x?api_key=abc123&page=2", "GET /x?api_key=" + mark + "&page=2"},
		{"X-Api-Key: abc123def", "X-Api-Key: " + mark},
		{"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7", "AWS_SECRET_ACCESS_KEY=" + mark},
		{"AccountKey=abc123==;Endpoint=x", "AccountKey=" + mark + ";Endpoint=x"},
		{"github_token=opaquevalue", "github_token=" + mark},
		{"Authorization: Bearer abc123def456", "Authorization: Bearer " + mark},
		{"Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic " + mark},
		{"authorization=abc123def", "authorization=" + mark},
		{"sent bearer abc123def456 upstream", "sent bearer " + mark + " upstream"},
		{"Cookie: sid=abc; theme=dark", "Cookie: " + mark},
		{"Set-Cookie: sid=abc; HttpOnly status=200", "Set-Cookie: " + mark + " status=200"},
		{"dial postgres://app:hunter2@db.nordic.fi:5432/x", "dial postgres://app:" + mark + "@db.nordic.fi:5432/x"},
		{"redis://:hunter2@cache:6379", "redis://:" + mark + "@cache:6379"},
		{"using " + fakeAWS + " now", "using " + mark + " now"},
		{"push " + fakeGitHub, "push " + mark},
		{"slack " + fakeSlack, "slack " + mark},
		{"charge " + fakeStripe, "charge " + mark},
		{"llm " + fakeLLM, "llm " + mark},
		{"key: " + fakePEM + " end", "key: " + mark + " end"},
		{"cut off " + fakePEM[:50], "cut off " + mark},
		{"password=anna@nordic.fi", "password=" + mark},
	} {
		got, _, counts := ScrubText(c.in, redactAll)
		if got != c.want || counts[PIISecret] != 1 || len(counts) != 1 {
			t.Errorf("ScrubText(%q)\n got %q %v\nwant %q", c.in, got, counts, c.want)
		}
		res := AuditLogEvent(map[string]any{"message": c.in})
		if res.PIICounts[PIISecret] != 1 {
			t.Errorf("audit of %q found %v, want 1 secret", c.in, res.PIICounts)
		}
		if again, _, n := ScrubText(got, redactAll); again != got || n[PIISecret] != 0 {
			t.Errorf("already masked text changed: %q became %q", got, again)
		}
	}
}

func TestTextThatOnlyLooksSecret(t *testing.T) {
	for _, in := range []string{
		"Failed password for root from host port 22",
		"invalid password: account locked",
		"password: incorrect",
		"token: expired",
		"password=****", "password=[REDACTED]", "password=<redacted>", "password=${DB_PASSWORD}", "password=null", `password=""`,
		"max_token=4096", "token=5", "next_page_token=abc123", "prompt tokens=1200",
		"PWD=/srv/app", "hiding token=Token{41a8fa ActivityRecord{3b2 u0 a.b/.C t9}}",
		"Authorization: denied", "authorization=required",
		"basic authentication enabled", "Basic understanding", "bearer authentication failed",
		`WWW-Authenticate: Bearer realm="api"`,
		"https://shop.fi:8080/x", "https://shop.fi/@anna", "git@github.com:x/y",
		"task-runner disk-usage risk-score", "asked for a cookie: yes",
		"primary_key=42", "cache key=session_12", "secretary=anna", "passwordless login",
	} {
		if got, _, counts := ScrubText(in, redactAll); counts[PIISecret] != 0 {
			t.Errorf("false positive: %q became %q", in, got)
		}
	}
}

func TestJWTKeepsItsOwnType(t *testing.T) {
	for _, in := range []string{"Authorization: Bearer " + fakeJWT, "access_token=" + fakeJWT} {
		got, _, counts := ScrubText(in, redactAll)
		if strings.Contains(got, fakeJWT) || counts[PIIJWT] != 1 || counts[PIISecret] != 0 {
			t.Errorf("%q became %q %v", in, got, counts)
		}
	}
}

func TestSecretFieldNames(t *testing.T) {
	for _, c := range []struct {
		key  string
		val  any
		want PIIType
	}{
		{"password", "hunter2", PIISecret},
		{"userPassword", "letmein", PIISecret},
		{"password", float64(123456), PIISecret},
		{"X-Api-Key", "abc", PIISecret},
		{"client_secret", "abc", PIISecret},
		{"github_token", "abc", PIISecret},
		{"http.request.header.authorization", []any{"Basic dXNlcjpwYXNz"}, PIISecret},
		{"authorization", "Bearer " + fakeJWT, PIIJWT},
		{"access_token", fakeJWT, PIIJWT},
		{"cookie", "sid=abc", PIISecret},
		{"authorization", "denied", ""},
		{"password", "", ""},
		{"password", nil, ""},
		{"password", "***", ""},
		{"has_password", true, ""},
		{"max_token", float64(4096), ""},
		{"next_page_token", "abc123", ""},
		{"pwd", "/srv/app", ""},
		{"password_reset", "sent", ""},
		{"public_key", "abc", ""},
	} {
		counts := AuditLogEvent(map[string]any{c.key: c.val}).PIICounts
		if c.want == "" && len(counts) != 0 || c.want != "" && (counts[c.want] != 1 || len(counts) != 1) {
			t.Errorf("%s=%v: found %v, want %q", c.key, c.val, counts, c.want)
		}
	}

	nested := AuditLogEvent(map[string]any{"secret": map[string]any{"name": "db", "password": "hunter2"}})
	if nested.PIICounts[PIISecret] != 1 {
		t.Errorf("nested object: %v", nested.PIICounts)
	}
}

// A word the triggers miss would never reach the regexes, so every spelling must hit one.
func TestEverySecretWordHasATrigger(t *testing.T) {
	for _, word := range append(slices.Clone(secretWords), "authorization", "cookie") {
		parts := strings.Split(word, "-")
		title := make([]string, len(parts))
		for i, p := range parts {
			title[i] = strings.ToUpper(p[:1]) + p[1:]
		}
		camel := parts[0] + strings.Join(title[1:], "")
		for _, key := range []string{
			strings.Join(parts, ""), strings.Join(parts, "_"), strings.Join(parts, "-"), camel,
			strings.Join(title, ""), strings.Join(title, "-"),
			strings.ToUpper(strings.Join(parts, "")), strings.ToUpper(strings.Join(parts, "_")), strings.ToUpper(strings.Join(parts, "-")),
		} {
			text := key + "=sid=abc123"
			if got, _, _ := ScrubText(text, redactAll); !strings.HasSuffix(got, mark) {
				t.Errorf("%q was not masked: %q", text, got)
			}
			if !IsSecretKey(key) {
				t.Errorf("field name %q is not recognised", key)
			}
		}
	}
}

func TestSecretPolicyActions(t *testing.T) {
	const in = "password=hunter2"
	if got, _, n := ScrubText(in, func(PIIType) string { return "allow" }); got != in || len(n) != 0 {
		t.Errorf("allow: %q %v", got, n)
	}
	if got, _, _ := ScrubText(in, func(PIIType) string { return "hash" }); got != "password="+HashPII("hunter2") {
		t.Errorf("hash: %q", got)
	}
}

func TestTemplatesNeverContainSecrets(t *testing.T) {
	for _, msg := range []string{"login password=hunter ok", "Authorization: Basic dXNlcjpwYXNz", "push " + fakeGitHub, "dial redis://:hunter@cache"} {
		audited := AuditLogEvent(map[string]any{"message": msg}).Template
		if !strings.Contains(audited, "<SECRET>") || strings.Contains(audited, "hunter") {
			t.Errorf("template exposes a secret: %q", audited)
		}
		// The proxy recomputes templates to match exported drop rules, so both must agree.
		if matched := NormalizeTemplate(msg); matched != audited {
			t.Errorf("proxy template %q differs from audit template %q", matched, audited)
		}
	}
}

func TestUncoveredPIITypes(t *testing.T) {
	if got := DefaultPolicy().UncoveredPIITypes(); len(got) != 0 {
		t.Errorf("default policy leaves %v uncovered", got)
	}
	old := DefaultPolicy()
	old.PIIRules = slices.DeleteFunc(old.PIIRules, func(r PIIRedactRule) bool { return r.Type == PIISecret })
	if got := old.UncoveredPIITypes(); !slices.Equal(got, []PIIType{PIISecret}) {
		t.Errorf("got %v, want [secret]", got)
	}
}

func TestTriggerNumbersMatchTheDictionary(t *testing.T) {
	for id, want := range map[int]string{
		TrigHealthz: "/healthz", TrigColon: ":", TrigIBANStart: "FI", TrigIBANEnd: "DE", TrigHetuSepStart: "-", TrigHetuSepEnd: "U",
	} {
		if got := string(acDict[id]); got != want {
			t.Errorf("trigger %d is %q, want %q", id, got, want)
		}
	}
	if len(acDict) != TrigSecretStart {
		t.Errorf("secret triggers start at %d, but the dictionary before them has %d entries", TrigSecretStart, len(acDict))
	}
	if msg := []byte("User ABCDEF UVWXY 131052-308T DE"); secretKinds(acMatcher.MatchThreadSafe(msg), msg) != 0 {
		t.Error("ordinary text triggers the secret patterns")
	}
}
