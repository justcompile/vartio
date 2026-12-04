package cli

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
	"charm.land/lipgloss/v2/table"
)

func RenderAuditReport(report AuditReport) {
	var (
		purple    = lipgloss.Color("99")
		cyan      = lipgloss.Color("86")
		green     = lipgloss.Color("42")
		amber     = lipgloss.Color("214")
		red       = lipgloss.Color("196")
		gray      = lipgloss.Color("245")
		lightGray = lipgloss.Color("250")

		titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(purple)
		sectionStyle = lipgloss.NewStyle().Bold(true).Foreground(cyan).MarginTop(1)
		mutedStyle   = lipgloss.NewStyle().Foreground(gray)
		savingsStyle = lipgloss.NewStyle().Bold(true).Foreground(green)
		warnStyle    = lipgloss.NewStyle().Foreground(amber)
		critStyle    = lipgloss.NewStyle().Bold(true).Foreground(red)
		headerStyle  = lipgloss.NewStyle().Foreground(purple).Bold(true).Padding(0, 1)
		cellStyle    = lipgloss.NewStyle().Padding(0, 1).Foreground(lightGray)
	)

	scope := "raw sample (pass --duration for 30-day projection)"
	if report.Extrapolated {
		scope = fmt.Sprintf("%s sample -> extrapolated to 30 days", report.SampleDuration)
	}

	lipgloss.Println(titleStyle.Render(fmt.Sprintf("vartio Telemetry & GDPR Audit Report (%s)", scope)))
	lipgloss.Println(mutedStyle.Render(strings.Repeat("─", 74)))

	lipgloss.Println(sectionStyle.Render("VOLUME & COST ESTIMATE"))
	if report.Provider != "" {
		lipgloss.Printf("  Pricing Profile:       %s\n", report.Provider)
	}
	lipgloss.Printf("  Events Scanned:        %d (%s)\n", report.TotalEvents, formatBytes(report.TotalBytes))
	if report.Extrapolated {
		lipgloss.Printf("  Est. Monthly Volume:   %s / month\n", formatGB(report.MonthlyGB))
		lipgloss.Printf("  Est. Ingestion Spend:  €%.2f / month (at €%.2f/GB)\n", report.MonthlySpendEUR, report.RatePerGB)
		if report.EgressRatePerGB > 0 {
			lipgloss.Printf("  Est. Cloud Egress:     €%.2f / month (at €%.3f/GB)\n", report.MonthlyEgressEUR, report.EgressRatePerGB)
			lipgloss.Printf("  Est. Total Spend:      €%.2f / month\n", report.MonthlyTotalSpendEUR)
		}
		lipgloss.Printf("  Identifiable Bloat:    %.1f%% (%d events, %s / month)\n",
			report.BloatPercent, report.BloatEvents, formatGB(report.BloatMonthlyGB))
		lipgloss.Println(savingsStyle.Render(fmt.Sprintf("  Potential Savings:     €%.2f / month (€%.2f / year)",
			report.PotentialSavingsEUR, report.AnnualSavingsEUR)))
		if report.EgressRatePerGB > 0 {
			lipgloss.Println(mutedStyle.Render(fmt.Sprintf("                         └─ €%.2f ingest + €%.2f cloud egress / month",
				report.IngestionSavingsEUR, report.EgressSavingsEUR)))
		}
	} else {
		lipgloss.Printf("  Identifiable Bloat:    %.1f%% (%d events, %s)\n",
			report.BloatPercent, report.BloatEvents, formatBytes(report.BloatBytes))
		if report.EgressRatePerGB > 0 {
			lipgloss.Println(mutedStyle.Render(fmt.Sprintf("  Rates Configured:      €%.2f/GB ingest + €%.3f/GB egress (pass --duration e.g. 5m to estimate € savings)",
				report.RatePerGB, report.EgressRatePerGB)))
		} else {
			lipgloss.Println(mutedStyle.Render(fmt.Sprintf("  Rate Configured:       €%.2f/GB (pass --duration e.g. 5m to estimate monthly € savings)",
				report.RatePerGB)))
		}
	}

	lipgloss.Println(sectionStyle.Render("TOP NOISY PATTERNS (Safe to sample/drop)"))
	if len(report.TopNoisyPatterns) == 0 {
		lipgloss.Println(mutedStyle.Render("  No noisy patterns detected."))
	} else {
		rows := make([][]string, 0, len(report.TopNoisyPatterns))
		for i, p := range report.TopNoisyPatterns {
			vol := formatBytes(p.Bytes)
			if report.Extrapolated {
				vol = formatGB(p.MonthlyGB) + "/mo"
			}
			kind := p.NoiseReason
			if kind == "" {
				kind = "high_volume"
			}
			rows = append(rows, []string{
				fmt.Sprintf("%d", i+1),
				p.Template,
				kind,
				fmt.Sprintf("%d", p.Count),
				fmt.Sprintf("%s (%.1f%%)", vol, p.PercentOfVolume),
			})
		}

		t := table.New().
			Border(lipgloss.NormalBorder()).
			BorderStyle(lipgloss.NewStyle().Foreground(purple)).
			StyleFunc(func(row, col int) lipgloss.Style {
				if row == table.HeaderRow {
					return headerStyle
				}
				return cellStyle
			}).
			Headers("#", "PATTERN", "CLASS", "COUNT", "VOLUME").
			Rows(rows...)
		lipgloss.Println(t)
	}

	lipgloss.Println(sectionStyle.Render("EU / GDPR COMPLIANCE RISKS DETECTED"))
	if len(report.Findings) == 0 {
		lipgloss.Println(savingsStyle.Render("  No unmasked PII or secrets detected."))
	} else {
		for _, f := range report.Findings {
			line := fmt.Sprintf("  %s: %d occurrences (service: %s)", piiLabel(f.Type), f.Count, f.Service)
			if isHighSeverityPII(f.Type) {
				lipgloss.Println(critStyle.Render("  [HIGH] " + strings.TrimSpace(line)))
			} else {
				lipgloss.Println(warnStyle.Render("  [WARN] " + strings.TrimSpace(line)))
			}
		}
	}

	lipgloss.Println()
	lipgloss.Println(mutedStyle.Render("Tip: All analysis ran 100% locally in memory. Pass --provider, --cloud, --egress-rate, or --rate to refine cost projections."))
}

func isHighSeverityPII(t PIIType) bool {
	switch t {
	case PIIHetu, PIIYTunnus, PIISEPersonnummer, PIINOFodselsnummer, PIIJWT, PIIIBAN, PIICreditCard:
		return true
	default:
		return false
	}
}

func piiLabel(t PIIType) string {
	switch t {
	case PIIHetu:
		return "Valid Finnish HETU (Personal ID)"
	case PIIYTunnus:
		return "Valid Finnish Y-tunnus (Business ID)"
	case PIISEPersonnummer:
		return "Valid Swedish Personnummer (Personal ID)"
	case PIINOFodselsnummer:
		return "Valid Norwegian Fødselsnummer (Personal ID)"
	case PIIEmail:
		return "Plain-text Email addresses"
	case PIIIPv4:
		return "Unmasked IPv4 addresses"
	case PIIIPv6:
		return "Unmasked IPv6 addresses"
	case PIIJWT:
		return "Unredacted JWT tokens"
	case PIIIBAN:
		return "Valid Nordic/EU IBANs"
	case PIICreditCard:
		return "Credit card numbers"
	default:
		return string(t)
	}
}

func formatBytes(b int64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.2f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.2f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatGB(gb float64) string {
	if gb >= 1024 {
		return fmt.Sprintf("%.2f TB", gb/1024)
	}
	return fmt.Sprintf("%.2f GB", gb)
}
