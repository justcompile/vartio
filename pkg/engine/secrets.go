package engine

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
)

const redactedSecret = "[REDACTED_SECRET]"

// secretKind is a set of secret patterns. Each trigger names only the patterns it can lead to, because running
// all of them on every message that says "token" is slow.
type secretKind uint8

const (
	kindKeyValue secretKind = 1 << iota
	kindAuth
	kindCookie
	kindKnownFormat
	kindPEM
	kindURL
)

type secretTriggerGroup struct {
	kind  secretKind
	words []string
}

// secretTriggers are the byte sequences that make a string worth checking for secrets. Words lose their first
// letter so that one entry covers both "password" and "Password".
var secretTriggers, secretTriggerKinds = buildSecretTriggers([]secretTriggerGroup{
	{kindKeyValue, []string{
		"assw", "ASSW", "assphrase", "ASSPHRASE", "pwd", "Pwd", "PWD", "ecret", "ECRET", "oken", "OKEN",
		"pikey", "piKey", "pi_key", "pi-key", "pi-Key", "PIKEY", "PI_KEY", "PI-KEY",
		"sskey", "ssKey", "ss_key", "ss-key", "ss-Key", "SSKEY", "SS_KEY", "SS-KEY", // access key
		"tekey", "teKey", "te_key", "te-key", "te-Key", "TEKEY", "TE_KEY", "TE-KEY", // private key
		"ngkey", "ngKey", "ng_key", "ng-key", "ng-Key", "NGKEY", "NG_KEY", "NG-KEY", // signing key
		"onkey", "onKey", "on_key", "on-key", "on-Key", "ONKEY", "ON_KEY", "ON-KEY", // encryption key
		"thkey", "thKey", "th_key", "th-key", "th-Key", "THKEY", "TH_KEY", "TH-KEY", // auth key
		"ntkey", "ntKey", "nt_key", "nt-key", "nt-Key", "NTKEY", "NT_KEY", "NT-KEY", // account key
	}},
	{kindAuth, []string{"uthorization", "UTHORIZATION", "earer ", "EARER ", "asic ", "ASIC "}},
	{kindCookie, []string{"ookie", "OOKIE"}},
	{kindKnownFormat, []string{
		"AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox",
		"k_live_", "k_test_", "whsec_", "AIza", "npm_", "sk-", "SG.", "hf_",
	}},
	{kindPEM, []string{"PRIVATE KEY-----"}},
})

func buildSecretTriggers(groups []secretTriggerGroup) (triggers []string, kinds []secretKind) {
	for _, g := range groups {
		for _, w := range g.words {
			triggers = append(triggers, w)
			kinds = append(kinds, g.kind)
		}
	}
	return triggers, kinds
}

// secretWords are the key endings that name a secret, with "-" where a separator is optional.
var secretWords = []string{
	"password", "passwd", "passphrase", "pwd", "secret", "token",
	"api-key", "secret-key", "access-key", "private-key", "signing-key", "encryption-key", "auth-key", "account-key",
}

// nonSecretTokens are keys ending in "token" that hold cursors or counts instead of credentials.
var nonSecretTokens = []string{"pagetoken", "nexttoken", "synctoken", "continuationtoken", "maxtoken"}

var (
	pemRegex = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`)

	knownTokenRegex = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}\b|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|` +
		`glpat-[A-Za-z0-9_-]{20,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{20,}|` +
		`AIza[A-Za-z0-9_-]{35}|npm_[A-Za-z0-9]{36}|sk-(?:[a-z]+[0-9]*-)+[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|` +
		`SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{30,})`)

	// The password in scheme://user:password@host.
	urlPasswordRegex = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@"']*:([^\s/@"']+)@`)

	authHeaderRegex = regexp.MustCompile(`(?i)authorization\\*["']?\s*[:=]\s*\\*["']?((?:bearer|basic|token|apikey|api-key|negotiate|ntlm)\s+)?([^\s"',;\\]+)`)
	authSchemeRegex = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9+/_.~=-]{6,})`)
	cookieRegex     = regexp.MustCompile(`(?i)cookie\\*["']?\s*[:=]\s*\\*["']?([^\s;="'\\]+=[^\s;"'\\]*(?:;\s*[^\s;="'\\]+(?:=[^\s;"'\\]*)?)*)`)

	// Groups: 1 key, 2 separator, then the value: 3 "quoted", 4 \"escaped\", 5 'quoted', 6 bare.
	keyValueRegex = regexp.MustCompile(`(?i)([a-z0-9_.-]*(?:` + strings.ReplaceAll(strings.Join(secretWords, "|"), "-", "[_-]?") +
		`))\\*["']?(\s*(?:=>|:=|[:=])\s*)(?:"((?:[^"\\]|\\.)+)|\\+"([^"\\]+)|'([^']+)|([^\s"'&,;)}\]\\=][^\s"'&,;)}\]\\]*))`)
)

// IsSecretKey reports whether a field name says that its value is a credential.
func IsSecretKey(k string) bool {
	return isSecretKey(normalizeKey(k))
}

func isSecretKey(normK string) bool {
	if len(normK) < 3 {
		return false
	}
	// This runs for every field of every event, so look at the last letter before comparing words.
	switch normK[len(normK)-1] {
	case 'd':
		return hasAnySuffix(normK, "password", "passwd", "pwd")
	case 'e':
		return hasAnySuffix(normK, "passphrase", "cookie")
	case 't':
		return strings.HasSuffix(normK, "secret")
	case 'y':
		return hasAnySuffix(normK, "apikey", "secretkey", "accesskey", "privatekey", "signingkey", "encryptionkey", "authkey", "accountkey")
	case 'n':
		return strings.HasSuffix(normK, "authorization") ||
			strings.HasSuffix(normK, "token") && !hasAnySuffix(normK, nonSecretTokens...)
	}
	return false
}

func hasAnySuffix(s string, suffixes ...string) bool {
	return slices.ContainsFunc(suffixes, func(suffix string) bool { return strings.HasSuffix(s, suffix) })
}

// classifySecretField returns the type to report for a field whose name marks it as a secret. It returns false
// when the value isn't actually one: already masked, a status such as "denied", or a count.
func classifySecretField(normK, val string) (PIIType, bool) {
	if !isSecretKey(normK) || isNotASecret(val) {
		return "", false
	}
	val = strings.Trim(val, "[] ")
	scheme, credential, hasScheme := strings.Cut(val, " ")
	switch {
	case strings.HasSuffix(normK, "authorization"):
		if !hasScheme && !looksRandom(val) {
			return "", false
		}
	case strings.HasSuffix(normK, "cookie"):
		if !strings.Contains(val, "=") && !looksRandom(val) {
			return "", false
		}
	case !plausibleValue(normK, val):
		return "", false
	}
	if isJWT(val) || hasScheme && strings.EqualFold(scheme, "bearer") && isJWT(credential) {
		return PIIJWT, true
	}
	return PIISecret, true
}

// plausibleValue filters out values that a secret-sounding key commonly holds without being secret.
func plausibleValue(normK, val string) bool {
	switch {
	case strings.HasSuffix(normK, "pwd"):
		return !strings.HasPrefix(val, "/") // PWD=/srv/app is a working directory
	case strings.HasSuffix(normK, "token"):
		if strings.ContainsAny(val, "{(") {
			return false // token=Token{41a8...} is a printed object
		}
		return len(val) >= 8 || strings.Trim(val, "0123456789") != "" // token=5 is a count
	}
	return true
}

// isNotASecret reports whether a value is a placeholder, already masked, or a plain status word.
func isNotASecret(val string) bool {
	v := strings.ToLower(strings.Trim(val, `[]"' `))
	if strings.HasPrefix(v, "redacted") || strings.HasPrefix(v, "hash:") || strings.HasPrefix(v, "${") ||
		strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	if strings.Trim(v, "*x•.#-") == "" {
		return true
	}
	switch v {
	case "null", "nil", "none", "undefined", "true", "false", "yes", "no", "masked", "hidden", "filtered", "removed",
		"empty", "unset", "missing", "invalid", "required", "expired", "bearer", "basic", "%s", "%v", "%q":
		return true
	}
	return false
}

// looksRandom separates credentials from prose: words have no digits and no capitals after a lowercase letter.
func looksRandom(v string) bool {
	if len(v) < 6 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			return true
		}
		if i > 0 && v[i] >= 'A' && v[i] <= 'Z' && v[i-1] >= 'a' && v[i-1] <= 'z' {
			return true
		}
	}
	return false
}

func isJWT(v string) bool {
	loc := jwtRegex.FindStringIndex(v)
	return loc != nil && loc[0] == 0 && loc[1] == len(v)
}

func isBasicCredential(v string) bool {
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
	return err == nil && bytes.IndexByte(decoded, ':') >= 0
}

// secretKinds returns the secret patterns worth running, given the trigger hits. Zero means none.
func secretKinds(hits []int, raw []byte) secretKind {
	var kinds secretKind
	for _, id := range hits {
		if id >= TrigSecretStart {
			kinds |= secretTriggerKinds[id-TrigSecretStart]
		} else if id == TrigEmailAt && bytes.Contains(raw, []byte("://")) {
			kinds |= kindURL
		}
	}
	return kinds
}

// scrubSecrets replaces each secret in free text with mask(secret). It must run before the other detectors:
// in postgres://app:hunter2@db.example.fi, "hunter2@db.example.fi" would otherwise be taken for an email.
// JWTs are left for the JWT detector, so they keep their own type and policy rule.
func scrubSecrets(raw []byte, kinds secretKind, mask func([]byte) []byte) []byte {
	replace := func(kind secretKind, find func([]byte) [][]int, pick func(groups [][]byte) int) {
		if kinds&kind == 0 {
			return
		}
		raw = replaceGroup(find(raw), raw, func(groups [][]byte) int {
			g := pick(groups)
			if g >= 0 && (isNotASecret(string(groups[g])) || isJWT(string(groups[g]))) {
				return -1
			}
			return g
		}, mask)
	}
	whole := func([][]byte) int { return 0 }
	all := func(re *regexp.Regexp) func([]byte) [][]int {
		return func(raw []byte) [][]int { return re.FindAllSubmatchIndex(raw, -1) }
	}

	replace(kindPEM, all(pemRegex), whole)
	replace(kindKnownFormat, all(knownTokenRegex), whole)
	replace(kindURL, all(urlPasswordRegex), func([][]byte) int { return 1 })
	replace(kindAuth, all(authHeaderRegex), func(g [][]byte) int {
		if looksRandom(string(g[2])) {
			return 2
		}
		return -1
	})
	replace(kindAuth, all(authSchemeRegex), func(g [][]byte) int {
		if v := string(g[2]); isBasicCredential(v) || len(g[1]) == len("bearer") && looksRandom(v) {
			return 2
		}
		return -1
	})
	replace(kindCookie, all(cookieRegex), func([][]byte) int { return 1 })
	replace(kindKeyValue, findKeyValues, func(g [][]byte) int {
		value := 3
		for value < 6 && g[value] == nil {
			value++
		}
		normK, v := normalizeKey(string(g[1])), string(g[value])
		if !isSecretKey(normK) || !plausibleValue(normK, v) {
			return -1
		}
		// "password: hunter2" and "invalid password: account locked" look alike, so an unquoted value after
		// a colon and a space must look random.
		sep := string(g[2])
		if value == 6 && strings.Contains(sep, ":") && strings.TrimRight(sep, " \t") != sep && !looksRandom(v) {
			return -1
		}
		return value
	})
	return raw
}

// replaceGroup replaces the submatch chosen by pick (0 for the whole match, negative to skip) in every match.
func replaceGroup(matches [][]int, raw []byte, pick func(groups [][]byte) int, mask func([]byte) []byte) []byte {
	var out []byte
	last := 0
	for _, loc := range matches {
		groups := make([][]byte, len(loc)/2)
		for i := range groups {
			if loc[2*i] >= 0 {
				groups[i] = raw[loc[2*i]:loc[2*i+1]]
			}
		}
		g := pick(groups)
		if g < 0 {
			continue
		}
		out = append(out, raw[last:loc[2*g]]...)
		out = append(out, mask(groups[g])...)
		last = loc[2*g+1]
	}
	if last == 0 {
		return raw
	}
	return append(out, raw[last:]...)
}
