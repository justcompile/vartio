package cmd

import (
	"time"

	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var tapCmd = &cobra.Command{
	Use:   "tap",
	Short: "Passively listen for local OTLP/HTTP (Protobuf & JSON) logs and audit them",
	RunE: func(cmd *cobra.Command, args []string) error {
		opts := cli.TapOptions{
			Port:             viper.GetInt("otlp-port"),
			Duration:         viper.GetDuration("duration"),
			RatePerGB:        viper.GetFloat64("rate"),
			ExportConfigPath: viper.GetString("export-config"),
		}
		return cli.Tap(cmd.Context(), opts)
	},
}

func init() {
	rootCmd.AddCommand(tapCmd)
	tapCmd.Flags().Int("otlp-port", 4318, "Local port to listen for OTLP/HTTP logs (/v1/logs)")
	tapCmd.Flags().Duration("duration", 5*time.Minute, "Duration to tap logs before rendering report")
	tapCmd.Flags().Float64("rate", 2.50, "Ingestion cost per GB in EUR")
	tapCmd.Flags().String("export-config", "", "Write a YAML gateway policy file from audit findings")
}
