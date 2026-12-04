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
		opts := readCommonAuditOptions(cmd)
		logsFile := viper.GetString("file")
		return cli.AnalyzeWithOptions(logsFile, opts)
	},
}

func init() {
	rootCmd.AddCommand(analyzeCmd)
	analyzeCmd.Flags().String("file", "", "Path to exported JSON/NDJSON(.gz) logs, or '-' for stdin")
	analyzeCmd.Flags().Duration("duration", 0, "Sample duration for 30-day extrapolation (e.g. 5m, 1h)")
	addCommonAuditFlags(analyzeCmd)
}
