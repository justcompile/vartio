package cmd

import (
	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Analyze exported JSON or NDJSON log files locally",
	RunE: func(cmd *cobra.Command, args []string) error {
		opts := cli.AuditOptions{
			RatePerGB:        viper.GetFloat64("rate"),
			SampleDuration:   viper.GetDuration("duration"),
			ExportConfigPath: viper.GetString("export-config"),
			Format:           viper.GetString("format"),
			FailOnPII:        viper.GetBool("fail-on-pii"),
		}
		logsFile := viper.GetString("file")
		return cli.AnalyzeWithOptions(logsFile, opts)
	},
}

func init() {
	rootCmd.AddCommand(analyzeCmd)
	analyzeCmd.Flags().String("file", "", "Path to exported JSON/NDJSON(.gz) logs, or '-' for stdin")
	analyzeCmd.Flags().Float64("rate", 2.50, "Ingestion cost per GB in EUR")
	analyzeCmd.Flags().Duration("duration", 0, "Sample duration for 30-day extrapolation (e.g. 5m, 1h)")
	analyzeCmd.Flags().String("export-config", "", "Write a YAML gateway policy file from audit findings")
	analyzeCmd.Flags().String("format", "table", "Output format: 'table' or 'json'")
	analyzeCmd.Flags().Bool("fail-on-pii", false, "Exit with non-zero status if unmasked PII or secrets are detected")
}
