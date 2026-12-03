package cli

import (
	"sort"
	"time"
)

const (
	defaultRatePerGB = 2.50
	bytesPerGB       = 1024 * 1024 * 1024
	thirtyDays       = 30 * 24 * time.Hour
)

type AuditOptions struct {
	RatePerGB        float64
	SampleDuration   time.Duration
	ExportConfigPath string
}

type PatternStat struct {
	Template        string
	Count           int
	Bytes           int64
	IsNoise         bool
	NoiseReason     string
	PercentOfVolume float64
	MonthlyGB       float64
}

type PIIFinding struct {
	Type    PIIType
	Service string
	Count   int
}

type AuditReport struct {
	TotalEvents         int
	TotalBytes          int64
	BloatEvents         int
	BloatBytes          int64
	BloatPercent        float64
	SampleDuration      time.Duration
	Extrapolated        bool
	RatePerGB           float64
	MonthlyGB           float64
	BloatMonthlyGB      float64
	MonthlySpendEUR     float64
	PotentialSavingsEUR float64
	AnnualSavingsEUR    float64
	TopNoisyPatterns    []PatternStat
	Findings            []PIIFinding
}

type patternKey struct {
	template string
	isNoise  bool
	reason   string
}

type findingKey struct {
	piiType PIIType
	service string
}

// AuditAggregator incrementally inspects streamed log events and produces an AuditReport.
type AuditAggregator struct {
	opts      AuditOptions
	rate      float64
	report    AuditReport
	patterns  map[patternKey]*PatternStat
	findings  map[findingKey]int
	minTS     time.Time
	maxTS     time.Time
	hasMinMax bool
}

// NewAuditAggregator creates a streaming aggregator with the given options.
func NewAuditAggregator(opts AuditOptions) *AuditAggregator {
	rate := opts.RatePerGB
	if rate <= 0 {
		rate = defaultRatePerGB
	}
	return &AuditAggregator{
		opts:     opts,
		rate:     rate,
		report:   AuditReport{RatePerGB: rate},
		patterns: make(map[patternKey]*PatternStat),
		findings: make(map[findingKey]int),
	}
}

// Add inspects a single structured log event and updates the aggregated metrics.
func (a *AuditAggregator) Add(ev map[string]any) {
	res := InspectLogEvent(ev)
	evBytes := int64(res.Bytes)
	a.report.TotalEvents++
	a.report.TotalBytes += evBytes

	if !res.Keep {
		a.report.BloatEvents++
		a.report.BloatBytes += evBytes
	}

	pk := patternKey{
		template: res.Template,
		isNoise:  !res.Keep,
		reason:   res.NoiseReason,
	}
	ps, ok := a.patterns[pk]
	if !ok {
		ps = &PatternStat{
			Template:    res.Template,
			IsNoise:     !res.Keep,
			NoiseReason: res.NoiseReason,
		}
		a.patterns[pk] = ps
	}
	ps.Count++
	ps.Bytes += evBytes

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
	report.PotentialSavingsEUR = report.BloatMonthlyGB * a.rate
	report.AnnualSavingsEUR = report.PotentialSavingsEUR * 12

	noisyList := make([]PatternStat, 0)
	allList := make([]PatternStat, 0, len(a.patterns))
	for _, ps := range a.patterns {
		stat := *ps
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
	for _, key := range []string{"timestamp", "ts", "time", "@timestamp"} {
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
