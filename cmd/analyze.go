package cmd

import (
	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var analyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Starts the server",
	RunE: func(cmd *cobra.Command, args []string) error {
		// We get the configuration value from Viper, not from the flag directly.
		logsFile := viper.GetString("file")
		return cli.Analyze(logsFile)
	},
}

func init() {
	rootCmd.AddCommand(analyzeCmd)
	analyzeCmd.Flags().String("file", "", "Path to exported JSON/NDJSON logs")
}
