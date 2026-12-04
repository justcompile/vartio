package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type DemoOptions struct {
	AuditOptions
	WriteSamplePath string
	Scale           int // Multiplier for event volume (default 1 = ~6,205 events; e.g. 10 = ~62,050 events)
}

// Demo runs an instant in-memory audit on a realistic multi-service Finnish fintech/SaaS
// telemetry dataset (scaled to a 5-second high-throughput production burst) to showcase
// volume projections, Drain clustering, and Nordic PII/GDPR detection.
func Demo(opts DemoOptions) error {
	if _, _, _, err := ResolvePricing(opts.AuditOptions); err != nil {
		return err
	}
	if opts.SampleDuration <= 0 {
		// Representing a 5-second burst from a busy multi-service production cluster
		opts.SampleDuration = 5 * time.Second
	}
	scale := opts.Scale
	if scale <= 0 {
		scale = 1
	}

	var outFile *os.File
	var bufWriter *bufio.Writer
	var enc *json.Encoder
	if opts.WriteSamplePath != "" {
		f, err := os.Create(opts.WriteSamplePath)
		if err != nil {
			return fmt.Errorf("create sample file %q: %w", opts.WriteSamplePath, err)
		}
		defer f.Close()
		outFile = f
		bufWriter = bufio.NewWriterSize(outFile, 256*1024)
		enc = json.NewEncoder(bufWriter)
	}

	agg := NewAuditAggregator(opts.AuditOptions)
	emit := func(ev map[string]any) error {
		agg.Add(ev)
		if enc != nil {
			if err := enc.Encode(ev); err != nil {
				return fmt.Errorf("write sample event: %w", err)
			}
		}
		return nil
	}

	baseTS := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	regions := []string{"eu-north-1a", "eu-north-1b", "eu-central-1a"}

	// 1. High-volume Kubernetes / ALB health checks (~1,800 * scale events)
	for i := 0; i < 1800*scale; i++ {
		ts := baseTS.Add(time.Duration(i*2) * time.Millisecond).Format(time.RFC3339Nano)
		if err := emit(map[string]any{
			"timestamp":   ts,
			"service":     "edge-ingress",
			"status_code": 200,
			"latency_ms":  1,
			"message":     fmt.Sprintf("GET /healthz HTTP/1.1 200 OK kube-probe/1.31 pod=edge-ingress-%d", i%12),
		}); err != nil {
			return err
		}
	}

	// 2. Verbose DEBUG cache-miss logs (~1,100 * scale events) -> Drain clusters dynamic keys & regions
	for i := 0; i < 1100*scale; i++ {
		ts := baseTS.Add(time.Duration(i*3) * time.Millisecond).Format(time.RFC3339Nano)
		if err := emit(map[string]any{
			"timestamp": ts,
			"service":   "pricing-engine",
			"level":     "DEBUG",
			"message":   fmt.Sprintf("Cache miss for key=session_%x in region %s", 10000+i, regions[i%len(regions)]),
		}); err != nil {
			return err
		}
	}

	// 3. Verbose TRACE Kafka heartbeat poll noise (~700 * scale events)
	for i := 0; i < 700*scale; i++ {
		ts := baseTS.Add(time.Duration(i*5) * time.Millisecond).Format(time.RFC3339Nano)
		if err := emit(map[string]any{
			"timestamp": ts,
			"service":   "ledger-consumer",
			"level":     "TRACE",
			"message":   fmt.Sprintf("[TRACE] Kafka consumer heartbeat poll partition=%d offset=%d", i%8, 900000+i),
		}); err != nil {
			return err
		}
	}

	// 4. Clean production business events (~2,400 * scale events)
	for i := 0; i < 2400*scale; i++ {
		ts := baseTS.Add(time.Duration(i*2) * time.Millisecond).Format(time.RFC3339Nano)
		if err := emit(map[string]any{
			"timestamp":   ts,
			"service":     "payments-core",
			"status_code": 200,
			"latency_ms":  14 + (i % 9),
			"message":     fmt.Sprintf("SEPA instant transfer settled tx_id=tx_%d amount_cents=%d", 500000+i, 1500+(i%5000)),
		}); err != nil {
			return err
		}
	}

	// 5. Realistic EU / Nordic GDPR & secrets leaks across microservices
	// 5a. Unmasked IPv4 addresses in auth-api (140 * scale occurrences)
	for i := 0; i < 140*scale; i++ {
		if err := emit(map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*20) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "auth-api",
			"client_ip": fmt.Sprintf("84.249.%d.%d", (i%20)+10, (i%200)+1),
			"message":   "OIDC token refresh completed",
		}); err != nil {
			return err
		}
	}

	// 5b. Plain-text customer emails + Finnish Business IDs (Y-tunnus) in billing-worker (48 * scale occurrences)
	for i := 0; i < 48*scale; i++ {
		if err := emit(map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*50) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "billing-worker",
			"message":   fmt.Sprintf("Dispatched e-invoice to finance+%d@nordiccorp.fi for Y-tunnus 0112038-9", i),
		}); err != nil {
			return err
		}
	}

	// 5c. Valid Finnish HETUs + SEPA FI IBANs in kyc-onboarding (12 * scale occurrences)
	validHetus := []string{"131052-308T", "131052B308T"}
	for i := 0; i < 12*scale; i++ {
		if err := emit(map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*200) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "kyc-onboarding",
			"message":   fmt.Sprintf("Strong tupas verification matched HETU %s payout IBAN FI21 1234 5600 0007 85", validHetus[i%len(validHetus)]),
		}); err != nil {
			return err
		}
	}

	// 5d. Unredacted JWT bearer tokens in gateway-debug (5 * scale occurrences)
	for i := 0; i < 5*scale; i++ {
		if err := emit(map[string]any{
			"timestamp": baseTS.Add(time.Duration(i*500) * time.Millisecond).Format(time.RFC3339Nano),
			"service":   "edge-ingress",
			"message":   "Upstream retry header Authorization=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaS11c2VyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		}); err != nil {
			return err
		}
	}

	if bufWriter != nil {
		if err := bufWriter.Flush(); err != nil {
			return fmt.Errorf("flush sample file: %w", err)
		}
	}
	if opts.WriteSamplePath != "" && opts.Format != "json" {
		fmt.Fprintf(os.Stderr, "Wrote synthetic NDJSON sample logs to %s\n\n", opts.WriteSamplePath)
	}

	return finishAuditReport(agg.Report(), opts.AuditOptions)
}
