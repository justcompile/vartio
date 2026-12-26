package corpus

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/justcompile/vartio/pkg/cli"
	"github.com/justcompile/vartio/pkg/engine"
)

type GeneratorOptions struct {
	Seed           uint64 // Deterministic PRNG seed (default 42)
	TargetWildRows int    // Minimum wild background events before injection (repeats wild corpus if smaller)
	InjectionScale int    // Multiplier for injected bloat, exceptions, near-misses, and PII (default 1)
}

// GoldenManifest records the exact ground-truth delta injected on top of a raw wild log corpus.
type GoldenManifest struct {
	TotalEvents             int                    `json:"total_events"`
	WildBackgroundEvents    int                    `json:"wild_background_events"`
	InjectedTotalEvents     int                    `json:"injected_total_events"`
	InjectedBloatEvents     int                    `json:"injected_bloat_events"`
	InjectedExceptionEvents int                    `json:"injected_exception_events"`
	InjectedNearMissEvents  int                    `json:"injected_near_miss_events"`
	InjectedPIIEvents       int                    `json:"injected_pii_events"`
	InjectedPII             map[engine.PIIType]int `json:"injected_pii"`
	RawSecrets              []string               `json:"raw_secrets"`
	ProtectedMarkers        []string               `json:"protected_markers"`
	PreservedNearMissTokens []string               `json:"preserved_near_miss_tokens"`
}

type GoldenDataset struct {
	BaselineEvents []map[string]any
	MixedEvents    []map[string]any
	Manifest       GoldenManifest
}

// EncodeNDJSON serializes MixedEvents as newline-delimited JSON.
func (d *GoldenDataset) EncodeNDJSON() ([]byte, error) {
	var buf bytes.Buffer
	bw := bufio.NewWriterSize(&buf, 256*1024)
	enc := json.NewEncoder(bw)
	for _, ev := range d.MixedEvents {
		if err := enc.Encode(ev); err != nil {
			return nil, err
		}
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildGoldenDataset takes raw wild log entries (embedded or from Loghub files), measures the
// baseline events, deterministically injects labeled bloat, 4xx/5xx/error exceptions, adversarial
// near-miss lookalikes, and all 10 Nordic/EU PII types, and shuffles the final event stream.
func BuildGoldenDataset(wild []WildEntry, opts GeneratorOptions) GoldenDataset {
	if len(wild) == 0 {
		wild = EmbeddedWildLogs()
	}
	seed := opts.Seed
	if seed == 0 {
		seed = 42
	}
	scale := opts.InjectionScale
	if scale <= 0 {
		scale = 1
	}
	targetWild := opts.TargetWildRows
	if targetWild < len(wild) {
		targetWild = len(wild)
	}

	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	baseTS := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// 1. Expand wild background logs
	baseline := make([]map[string]any, 0, targetWild)
	for i := 0; i < targetWild; i++ {
		src := wild[i%len(wild)]
		ev := make(map[string]any, len(src.Fields)+3)
		for k, v := range src.Fields {
			ev[k] = v
		}
		if _, ok := ev["service"]; !ok {
			svc := src.Service
			if svc == "" {
				svc = "wild-app"
			}
			ev["service"] = svc
		}
		if _, ok := ev["timestamp"]; !ok {
			ev["timestamp"] = baseTS.Add(time.Duration(i*5) * time.Millisecond).Format(time.RFC3339Nano)
		}
		if src.Message != "" {
			ev["message"] = src.Message
		}
		baseline = append(baseline, ev)
	}

	var injected []map[string]any
	manifest := GoldenManifest{
		WildBackgroundEvents: len(baseline),
		InjectedPII:          make(map[engine.PIIType]int),
	}
	secretSet := make(map[string]bool)
	addSecret := func(s string) {
		if !secretSet[s] {
			secretSet[s] = true
			manifest.RawSecrets = append(manifest.RawSecrets, s)
		}
	}

	// 2. Inject droppable bloat (healthy 200 OK probes, routine DEBUG/TRACE, non-error oversized payloads)
	probePaths := []string{"/healthz", "/readyz", "/livez", "/ready"}
	for i := 0; i < 40*scale; i++ {
		p := probePaths[i%len(probePaths)]
		injected = append(injected, map[string]any{
			"timestamp":   baseTS.Add(time.Duration(i*10) * time.Millisecond).Format(time.RFC3339Nano),
			"service":     "alb-ingress",
			"status_code": 200,
			"latency_ms":  2,
			"message":     fmt.Sprintf("GET %s HTTP/1.1 200 OK ELB-HealthChecker/2.0 seq=%d", p, i),
		})
		manifest.InjectedBloatEvents++
	}
	for i := 0; i < 30*scale; i++ {
		injected = append(injected, map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*15) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "feature-flag-worker",
			"level":     "DEBUG",
			"message":   fmt.Sprintf("Evaluated flag_key=checkout_v2 bucket=%d result=true", i%100),
		})
		manifest.InjectedBloatEvents++
	}
	for i := 0; i < 5*scale; i++ {
		injected = append(injected, map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*40) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "schema-cache",
			"level":     "INFO",
			"message":   " GraphQL introspection dump: " + strings.Repeat("type_field_definition_", 400),
		})
		manifest.InjectedBloatEvents++
	}

	// 3. Inject MUST-KEEP incident exceptions (503 /healthz, slow 1650ms /readyz, DEBUG with error)
	for i := 0; i < 6*scale; i++ {
		marker := fmt.Sprintf("INCIDENT_PROBE_503_SEQ_%d", i)
		manifest.ProtectedMarkers = append(manifest.ProtectedMarkers, marker)
		injected = append(injected, map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*50) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "alb-ingress",
			"message":   fmt.Sprintf("GET /healthz HTTP/1.1 503 Service Unavailable upstream_db_down ref=%s", marker),
		})
		manifest.InjectedExceptionEvents++
	}
	for i := 0; i < 4*scale; i++ {
		marker := fmt.Sprintf("INCIDENT_DEBUG_ERR_SEQ_%d", i)
		manifest.ProtectedMarkers = append(manifest.ProtectedMarkers, marker)
		injected = append(injected, map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*60) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "ledger-sync",
			"level":     "DEBUG",
			"error":     "pq: deadlock detected (SQLSTATE 40P01)",
			"message":   fmt.Sprintf("Aborting tx batch marker=%s", marker),
		})
		manifest.InjectedExceptionEvents++
	}

	// 4. Inject adversarial near-miss lookalikes (invalid check digits, systemd @.service, epoch ms, MACs)
	nearMissTokens := []string{
		"131052-308A",                // Invalid Finnish HETU mod-31 check char
		"123456-999X",                // Order code resembling HETU
		"0112038-4",                  // Invalid Finnish Y-tunnus mod-11 check digit
		"19811218-9871",              // Invalid Swedish Personnummer Luhn check digit
		"15078550029",                // Invalid Norwegian Fødselsnummer k2 check digit
		"FI21 1234 5600 0007 99",     // Invalid IBAN mod-97 checksum
		"4111 1111 1111 1112",        // Invalid Visa Luhn checksum
		"1733698800124",              // 13-digit Unix millisecond timestamp
		"2026-12-08-14-22-33",        // Hyphenated timestamp ID (14 digits)
		"serial-getty@ttyS0.service", // Systemd template unit with @
		"OrderService@7f8a9b2c.jar",  // Java artifact ref with @
		"00:1a:2b:3c:4d:5e",          // Ethernet MAC address (5 colons)
	}
	manifest.PreservedNearMissTokens = append(manifest.PreservedNearMissTokens, nearMissTokens...)
	for i := 0; i < scale; i++ {
		for idx, tok := range nearMissTokens {
			injected = append(injected, map[string]any{
				"timestamp": baseTS.Add(time.Duration((i*20+idx)*11) * time.Millisecond).Format(time.RFC3339Nano),
				"service":   "order-router",
				"message":   fmt.Sprintf("Processed benign reference token [%s] without PII", tok),
			})
			manifest.InjectedNearMissEvents++
		}
	}

	// 5. Inject exact, checksum-valid Nordic & EU PII across varied messy formats
	type piiSpec struct {
		piiType engine.PIIType
		secret  string
		build   func(secret string, seq int) map[string]any
	}
	specs := []piiSpec{
		{
			piiType: engine.PIIHetu,
			secret:  "131052-308T",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "tupas-auth", "message": fmt.Sprintf("Bank OIDC callback subject hetu=%s session=sess_%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIHetu,
			secret:  "131052B308T",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "tupas-auth", "message": fmt.Sprintf("2000s cohort KYC verified [%s] seq=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIYTunnus,
			secret:  "0112038-9",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "einvoice-worker", "message": fmt.Sprintf("Finvoice XML validation failed for Y-tunnus %s line=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIISEPersonnummer,
			secret:  "19811218-9876",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "bankid-se", "message": fmt.Sprintf("BankID sign completed personalNumber=%s ref=se_%d", s, seq)}
			},
		},
		{
			piiType: engine.PIINOFodselsnummer,
			secret:  "15078550020",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "vipps-no", "message": fmt.Sprintf("Vipps KYC lookup fnr=%s req=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIIBAN,
			secret:  "FI21 1234 5600 0007 85",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "sepa-payouts", "message": fmt.Sprintf("Pain.001 creditor account %s batch=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIIBAN,
			secret:  "SE45 5000 0000 0583 9825 7466",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "sepa-payouts", "message": fmt.Sprintf("Cross-border SEK settlement IBAN=%s batch=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIIBAN,
			secret:  "DE89 3704 0044 0532 0130 00",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "sepa-payouts", "message": fmt.Sprintf("DE direct debit mandate IBAN %s seq=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIICreditCard,
			secret:  "4111 1111 1111 1111",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "legacy-pos", "message": fmt.Sprintf("WARN unmasked PAN in raw gateway dump pan=%s attempt=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIICreditCard,
			secret:  "3782-822463-10005",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "legacy-pos", "message": fmt.Sprintf("Amex fallback auth card=%s seq=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIJWT,
			secret:  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ3aWxkLXRlc3QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "auth-gateway", "message": fmt.Sprintf("Upstream 401 dump Authorization: Bearer %s retry=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIISecret,
			secret:  "hunter2",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "erp-sync", "message": fmt.Sprintf("dial postgres://sync:%s@erp-db:5432/ledger failed attempt=%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIEmail,
			secret:  "dpo.audit+fi@nordic-ledger.eu",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "mailer", "message": fmt.Sprintf("SMTP 250 2.0.0 Ok queued for <%s> id=m_%d", s, seq)}
			},
		},
		{
			piiType: engine.PIIIPv4,
			secret:  "84.249.77.19",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "waf-edge", "client_ip": s, "message": fmt.Sprintf("Rate limit token bucket check pass seq=%d", seq)}
			},
		},
		{
			piiType: engine.PIIIPv6,
			secret:  "2001:db8:85a3::8a2e:370:7334",
			build: func(s string, seq int) map[string]any {
				return map[string]any{"service": "waf-edge", "message": fmt.Sprintf("TLS handshake completed peer=%s:443 seq=%d", s, seq)}
			},
		},
	}

	for _, sp := range specs {
		addSecret(sp.secret)
		for i := 0; i < 4*scale; i++ {
			ev := sp.build(sp.secret, i)
			ev["timestamp"] = baseTS.Add(time.Duration(i*35) * time.Millisecond).Format(time.RFC3339Nano)
			injected = append(injected, ev)
			manifest.InjectedPII[sp.piiType]++
			manifest.InjectedPIIEvents++
		}
	}

	manifest.InjectedTotalEvents = len(injected)
	mixed := make([]map[string]any, 0, len(baseline)+len(injected))
	mixed = append(mixed, baseline...)
	mixed = append(mixed, injected...)

	// Deterministic Fisher-Yates shuffle so injected events are interleaved realistically among wild logs
	rng.Shuffle(len(mixed), func(i, j int) {
		mixed[i], mixed[j] = mixed[j], mixed[i]
	})

	manifest.TotalEvents = len(mixed)
	return GoldenDataset{
		BaselineEvents: baseline,
		MixedEvents:    mixed,
		Manifest:       manifest,
	}
}

func sumFindingsByType(report cli.AuditReport) map[engine.PIIType]int {
	out := make(map[engine.PIIType]int)
	for _, f := range report.Findings {
		out[f.Type] += f.Count
	}
	return out
}

// VerifyAuditDifferential asserts 100% recall and 0% false positives by comparing
// (actualReport - baselineReport) against the exact GoldenManifest ground truth.
func VerifyAuditDifferential(baseline, actual cli.AuditReport, manifest GoldenManifest) error {
	if gotDelta := actual.TotalEvents - baseline.TotalEvents; gotDelta != manifest.InjectedTotalEvents {
		return fmt.Errorf("total_events delta = %d (actual=%d, baseline=%d), want %d",
			gotDelta, actual.TotalEvents, baseline.TotalEvents, manifest.InjectedTotalEvents)
	}

	if gotBloatDelta := actual.BloatEvents - baseline.BloatEvents; gotBloatDelta != manifest.InjectedBloatEvents {
		return fmt.Errorf("bloat_events delta = %d (actual=%d, baseline=%d), want %d (check 4xx/5xx/error exception handling)",
			gotBloatDelta, actual.BloatEvents, baseline.BloatEvents, manifest.InjectedBloatEvents)
	}

	basePII := sumFindingsByType(baseline)
	actPII := sumFindingsByType(actual)

	for _, t := range engine.AllPIITypes() {
		gotDelta := actPII[t] - basePII[t]
		wantDelta := manifest.InjectedPII[t]
		if gotDelta != wantDelta {
			return fmt.Errorf("PII %q delta = %d (actual=%d, baseline=%d), want %d",
				t, gotDelta, actPII[t], basePII[t], wantDelta)
		}
	}
	return nil
}

// VerifyProxyOutput verifies that forwarded proxy output dropped exact expected bloat,
// leaked 0 raw secrets, preserved 100% of incident exception events, and left all near-miss lookalikes uncorrupted.
func VerifyProxyOutput(forwardedNDJSON []byte, forwardedCount, droppedCount, baselineBloat int, manifest GoldenManifest) error {
	wantDropped := baselineBloat + manifest.InjectedBloatEvents
	if droppedCount != wantDropped {
		return fmt.Errorf("proxy dropped %d events, want %d (baseline_bloat=%d + injected_bloat=%d)",
			droppedCount, wantDropped, baselineBloat, manifest.InjectedBloatEvents)
	}

	wantForwarded := manifest.TotalEvents - wantDropped
	if forwardedCount != wantForwarded {
		return fmt.Errorf("proxy forwarded %d events, want %d", forwardedCount, wantForwarded)
	}

	outStr := string(forwardedNDJSON)
	for _, secret := range manifest.RawSecrets {
		if strings.Contains(outStr, secret) {
			return fmt.Errorf("raw secret %q leaked in forwarded proxy output", secret)
		}
	}

	for _, marker := range manifest.ProtectedMarkers {
		if !strings.Contains(outStr, marker) {
			return fmt.Errorf("protected incident exception event %q was mistakenly dropped by proxy", marker)
		}
	}

	for _, token := range manifest.PreservedNearMissTokens {
		if !strings.Contains(outStr, token) {
			return fmt.Errorf("benign near-miss token %q was falsely redacted or dropped by proxy", token)
		}
	}

	return nil
}
