package engine

import (
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// randomText joins fragments that are close to what the patterns look for.
func randomText(r *rand.Rand) string {
	fragments := []string{
		"131052-308T", "131052A308T", "811218-9876", "19811218+9876", "0112038-9", "15078512323", "198112189876",
		"4111111111111111", "4111 1111 1111 1111", "3782-822463-10005", "FI21 1234 5600 0007 85", "SE4550000000058398257466",
		"NO93 8601 1117 947", "81.2.69.142", "1.2.3", ".4", "2a02:6b8::feed:0ff", "2001:db8:1:2:3:4:5:6", "::1", "a::", "::",
		"1:2:3:4:5:6:7", "12345", "2026-12-26T10:00:00Z", "password", "Token", "api_key", "secret", "=", ":", ":=", "=>", "\\\"",
		"\"", "'", " ", "  ", "\t", "\n", "\f", "-", "+", ".", "_", "x", "E", "é", "7", "42", strings.Repeat(" ", 70),
	}
	var b strings.Builder
	for range 1 + r.Intn(7) {
		f := fragments[r.Intn(len(fragments))]
		if r.Intn(4) == 0 {
			f = f[r.Intn(len(f)):]
		}
		b.WriteString(f)
	}
	return b.String()
}

// A quick check may let through text that a pattern rejects, but must never rule out text that it matches.
func TestQuickChecksNeverRuleOutAMatch(t *testing.T) {
	number, spaces := regexp.MustCompile(`\b\d+\b`), regexp.MustCompile(`\s+`)
	matched := map[*regexp.Regexp]int{}
	r := rand.New(rand.NewSource(1))
	for range 10_000 {
		s := randomText(r)
		shapes := numberShapes(s)
		for _, c := range []struct {
			re     *regexp.Regexp
			passes bool
		}{
			{ipv4Regex, shapes&shapeIPv4 != 0},
			{ibanRegex, shapes&shapeIBAN != 0},
			{hetuRegex, shapes&shapeHetu != 0},
			{ytunnusRegex, shapes&shapeYTunnus != 0},
			{sePersonnummerRegex, shapes&shapeDashedPNR != 0},
			{noFodselsRegex, shapes&shapeRun11 != 0},
			{sePersonnummer12Regex, shapes&shapeRun12 != 0},
			{cardRegex, shapes&shapeCard != 0},
			{isoTSRegex, shapes&shapeISODate != 0},
			{ipv6Regex, mayHoldIPv6(s)},
		} {
			if c.passes && matched[c.re] > 200 {
				continue
			}
			if c.re.MatchString(s) {
				matched[c.re]++
				if !c.passes {
					t.Fatalf("%q matches %s but was ruled out", s, c.re)
				}
			}
		}
		if got, want := replaceNumbers(s), number.ReplaceAllString(s, "<NUM>"); got != want {
			t.Fatalf("replaceNumbers(%q) = %q, want %q", s, got, want)
		}
		if got, want := collapseSpaces(s), spaces.ReplaceAllString(s, " "); got != want {
			t.Fatalf("collapseSpaces(%q) = %q, want %q", s, got, want)
		}
	}
	if len(matched) != 10 {
		t.Errorf("only %d of 10 patterns were exercised", len(matched))
	}
}

func TestFindKeyValuesMatchesThePattern(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	fragments := []string{
		"password", "PassWord", "db.token", "api_key", "api-key", "x-secret", "monkey", "pwd", "=", ":", ":=", "=>", "= ", ": ",
		" ", "\"", "\\\"", "'", "\\", "&", ",", ";", "}", "\n", "hunter2", "a b", "é", "_", "-", "7",
		strings.Repeat(" ", 70),
	}
	long := []string{strings.Repeat("z", 600), strings.Repeat("y ", 300), strings.Repeat(" ", 600)}
	check := func(raw []byte) int {
		got, want := findKeyValues(raw), keyValueRegex.FindAllSubmatchIndex(raw, -1)
		if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
			t.Fatalf("%q: got %v, want %v", raw, got, want)
		}
		return len(want)
	}
	check([]byte(strings.Repeat("token="+strings.Repeat("z", 600)+" ", 2*maxLongTries)))

	found := 0
	for range 10_000 {
		var b strings.Builder
		for range 1 + r.Intn(12) {
			if r.Intn(40) == 0 {
				b.WriteString(long[r.Intn(len(long))])
			}
			b.WriteString(fragments[r.Intn(len(fragments))])
		}
		found += check([]byte(b.String()))
	}
	if found < 1_000 {
		t.Errorf("only %d matches were exercised", found)
	}
}

func TestMaskingOneValueExposesAnother(t *testing.T) {
	for in, hidden := range map[string]string{
		"src: 187.141.143.1802a02:6b8::feed:0ff": "187.141.143.180",
		"id 2001:db8:1:2:3:4:5:1234811218-9876":  "811218-9876",
		"41111111111111112a02:6b8::feed:0ff":     "4111111111111111",
	} {
		out, _, _ := ScrubText(in, func(PIIType) string { return "redact" })
		if strings.Contains(out, hidden) {
			t.Errorf("proxy: %q still shows %s: %q", in, hidden, out)
		}
		if res := AuditLogEvent(map[string]any{"message": in}); len(res.PIICounts) != 2 {
			t.Errorf("audit: %q found %v, want two types", in, res.PIICounts)
		}
	}
}

func TestLongMessageTemplates(t *testing.T) {
	long := `login password: "` + strings.Repeat("correct horse ", 300) + `"`
	if got := NormalizeTemplate(long); strings.Contains(got, "horse") {
		t.Errorf("template shows part of a long secret: %q", got)
	}
	plain := "user 42 from 10.1.2.3 " + strings.Repeat("did a thing ", 500)
	if got, want := NormalizeTemplate(plain), normalizeTemplateTokens(plain, 0)[:69]+"..."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
