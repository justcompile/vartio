package cli

import (
	"sort"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
)

type PIIType = engine.PIIType

const (
	defaultRatePerGB = 2.50
	bytesPerGB       = 1024 * 1024 * 1024
	thirtyDays       = 30 * 24 * time.Hour
)

type AuditOptions struct {
	Provider         string  // Optional vendor preset: datadog, splunk, dynatrace, elastic, cloudwatch, grafana, newrelic
	Cloud            string  // Optional cloud egress preset: aws, aws-nat, gcp, azure, none
	RatePerGB        float64 // Vendor ingestion+indexing EUR/GB (0 = use provider preset or default 2.50)
	EgressRatePerGB  float64 // Optional cloud egress EUR/GB
	EgressRateSet    bool    // True when --egress-rate was explicitly passed on CLI
	SampleDuration   time.Duration
	ExportConfigPath string
	Format           string // "table" (default) or "json"
	FailOnPII        bool   // Return non-zero error if PII/secrets findings are detected
}

type PatternStat struct {
	Template        string  `json:"template"`
	Count           int     `json:"count"`
	Bytes           int64   `json:"bytes"`
	IsNoise         bool    `json:"is_noise"`
	NoiseReason     string  `json:"noise_reason,omitempty"`
	PercentOfVolume float64 `json:"percent_of_volume"`
	MonthlyGB       float64 `json:"monthly_gb"`
}

type PIIFinding struct {
	Type    PIIType `json:"type"`
	Service string  `json:"service"`
	Count   int     `json:"count"`
}

type AuditReport struct {
	TotalEvents          int           `json:"total_events"`
	TotalBytes           int64         `json:"total_bytes"`
	BloatEvents          int           `json:"bloat_events"`
	BloatBytes           int64         `json:"bloat_bytes"`
	BloatPercent         float64       `json:"bloat_percent"`
	SampleDuration       time.Duration `json:"sample_duration_ns"`
	Extrapolated         bool          `json:"extrapolated"`
	Provider             string        `json:"provider,omitempty"`
	RatePerGB            float64       `json:"rate_per_gb_eur"`
	EgressRatePerGB      float64       `json:"egress_rate_per_gb_eur,omitempty"`
	MonthlyGB            float64       `json:"monthly_gb"`
	BloatMonthlyGB       float64       `json:"bloat_monthly_gb"`
	MonthlySpendEUR      float64       `json:"monthly_spend_eur"`
	MonthlyEgressEUR     float64       `json:"monthly_egress_eur,omitempty"`
	MonthlyTotalSpendEUR float64       `json:"monthly_total_spend_eur"`
	IngestionSavingsEUR  float64       `json:"ingestion_savings_eur"`
	EgressSavingsEUR     float64       `json:"egress_savings_eur,omitempty"`
	PotentialSavingsEUR  float64       `json:"potential_savings_eur"`
	AnnualSavingsEUR     float64       `json:"annual_savings_eur"`
	TopNoisyPatterns     []PatternStat `json:"top_noisy_patterns"`
	Findings             []PIIFinding  `json:"findings"`
}

type findingKey struct {
	piiType PIIType
	service string
}

// AuditAggregator incrementally inspects streamed log events and produces an AuditReport.
type AuditAggregator struct {
	opts       AuditOptions
	rate       float64
	egressRate float64
	report     AuditReport
	drain      *engine.DrainTree
	findings   map[findingKey]int
	minTS      time.Time
	maxTS      time.Time
	hasMinMax  bool
}

// NewAuditAggregator creates a streaming aggregator with the given options.
func NewAuditAggregator(opts AuditOptions) *AuditAggregator {
	rate, egressRate, providerLabel, err := ResolvePricing(opts)
	if err != nil {
		// Callers validating CLI input check ResolvePricing upfront; fall back safely if called programmatically.
		rate = defaultRatePerGB
	}
	return &AuditAggregator{
		opts:       opts,
		rate:       rate,
		egressRate: egressRate,
		report: AuditReport{
			Provider:        providerLabel,
			RatePerGB:       rate,
			EgressRatePerGB: egressRate,
		},
		drain:    engine.NewDrainTree(),
		findings: make(map[findingKey]int),
	}
}

// Add inspects a single structured log event and updates the aggregated metrics.
func (a *AuditAggregator) Add(ev map[string]any) {
	res := engine.AuditLogEvent(ev)
	evBytes := int64(res.Bytes)
	a.report.TotalEvents++
	a.report.TotalBytes += evBytes

	if !res.Keep {
		a.report.BloatEvents++
		a.report.BloatBytes += evBytes
	}

	a.drain.Add(res.Template, evBytes, !res.Keep, res.NoiseReason)

	for piiType, cnt := range res.PIICounts {
		if cnt > 0 {
			a.findings[findingKey{piiType: piiType, service: res.Service}] += cnt
		}
	}

	if ts, ok := parseEventTimestamp(ev); ok {
		if !a.hasMinMax {
			a.minTS, a.maxTS = ts, ts
			a.hasMinMax = true
		} else {
			if ts.Before(a.minTS) {
				a.minTS = ts
			}
			if ts.After(a.maxTS) {
				a.maxTS = ts
			}
		}
	}
}

// Report finalizes volume extrapolation, sorted patterns, and sorted PII findings.
func (a *AuditAggregator) Report() AuditReport {
	report := a.report

	if report.TotalBytes > 0 {
		report.BloatPercent = (float64(report.BloatBytes) / float64(report.TotalBytes)) * 100
	}

	duration := a.opts.SampleDuration
	if duration <= 0 && a.hasMinMax && a.maxTS.After(a.minTS) {
		duration = a.maxTS.Sub(a.minTS)
	}
	report.SampleDuration = duration

	scale := 1.0
	if duration > 0 {
		report.Extrapolated = true
		scale = float64(thirtyDays) / float64(duration)
	}

	report.MonthlyGB = (float64(report.TotalBytes) * scale) / bytesPerGB
	report.BloatMonthlyGB = (float64(report.BloatBytes) * scale) / bytesPerGB
	report.MonthlySpendEUR = report.MonthlyGB * a.rate
	report.MonthlyEgressEUR = report.MonthlyGB * a.egressRate
	report.MonthlyTotalSpendEUR = report.MonthlySpendEUR + report.MonthlyEgressEUR
	report.IngestionSavingsEUR = report.BloatMonthlyGB * a.rate
	report.EgressSavingsEUR = report.BloatMonthlyGB * a.egressRate
	report.PotentialSavingsEUR = report.IngestionSavingsEUR + report.EgressSavingsEUR
	report.AnnualSavingsEUR = report.PotentialSavingsEUR * 12

	noisyList := make([]PatternStat, 0)
	clusters := a.drain.Clusters()
	allList := make([]PatternStat, 0, len(clusters))
	for _, cl := range clusters {
		stat := PatternStat{
			Template:    cl.TemplateString(),
			Count:       cl.Count,
			Bytes:       cl.Bytes,
			IsNoise:     cl.IsNoise,
			NoiseReason: cl.Reason,
		}
		if report.TotalBytes > 0 {
			stat.PercentOfVolume = (float64(stat.Bytes) / float64(report.TotalBytes)) * 100
		}
		stat.MonthlyGB = (float64(stat.Bytes) * scale) / bytesPerGB
		allList = append(allList, stat)
		if stat.IsNoise {
			noisyList = append(noisyList, stat)
		}
	}

	sortPatterns := func(list []PatternStat) {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Bytes != list[j].Bytes {
				return list[i].Bytes > list[j].Bytes
			}
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Template < list[j].Template
		})
	}

	if len(noisyList) > 0 {
		sortPatterns(noisyList)
		if len(noisyList) > 5 {
			noisyList = noisyList[:5]
		}
		report.TopNoisyPatterns = noisyList
	} else {
		sortPatterns(allList)
		if len(allList) > 5 {
			allList = allList[:5]
		}
		report.TopNoisyPatterns = allList
	}

	report.Findings = make([]PIIFinding, 0, len(a.findings))
	for fk, cnt := range a.findings {
		report.Findings = append(report.Findings, PIIFinding{
			Type:    fk.piiType,
			Service: fk.service,
			Count:   cnt,
		})
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Count != report.Findings[j].Count {
			return report.Findings[i].Count > report.Findings[j].Count
		}
		if report.Findings[i].Type != report.Findings[j].Type {
			return report.Findings[i].Type < report.Findings[j].Type
		}
		return report.Findings[i].Service < report.Findings[j].Service
	})

	return report
}

// BuildAuditReport processes all events and aggregates volume, noise patterns, cost savings, and PII findings.
func BuildAuditReport(events []map[string]any, opts AuditOptions) AuditReport {
	agg := NewAuditAggregator(opts)
	for _, ev := range events {
		agg.Add(ev)
	}
	return agg.Report()
}

func parseEventTimestamp(ev map[string]any) (time.Time, bool) {
	for _, key := range []string{"timestamp", "_time", "ts", "time", "@timestamp"} {
		s, ok := ev[key].(string)
		if !ok || s == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}
