package cmd

import (
	"time"

	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var tapCmd = &cobra.Command{
	Use:   "tap",
	Short: "Passively listen for local OTLP/HTTP and OTLP/gRPC logs and audit them",
	RunE: func(cmd *cobra.Command, args []string) error {
		opts := cli.TapOptions{
			Port:             viper.GetInt("otlp-port"),
			GRPCPort:         viper.GetInt("grpc-port"),
			Duration:         viper.GetDuration("duration"),
			RatePerGB:        viper.GetFloat64("rate"),
			ExportConfigPath: viper.GetString("export-config"),
			Format:           viper.GetString("format"),
			FailOnPII:        viper.GetBool("fail-on-pii"),
		}
		return cli.Tap(cmd.Context(), opts)
	},
}

func init() {
	rootCmd.AddCommand(tapCmd)
	tapCmd.Flags().Int("otlp-port", 4318, "Local port to listen for OTLP/HTTP logs (/v1/logs)")
	tapCmd.Flags().Int("grpc-port", 4317, "Local port to listen for OTLP/gRPC logs (set 0 to disable)")
	tapCmd.Flags().Duration("duration", 5*time.Minute, "Duration to tap logs before rendering report")
	tapCmd.Flags().Float64("rate", 2.50, "Ingestion cost per GB in EUR")
	tapCmd.Flags().String("export-config", "", "Write a YAML gateway policy file from audit findings")
	tapCmd.Flags().String("format", "table", "Output format: 'table' or 'json'")
	tapCmd.Flags().Bool("fail-on-pii", false, "Exit with non-zero status if unmasked PII or secrets are detected")
}
