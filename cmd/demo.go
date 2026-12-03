package cmd

import (
	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var demoCmd = &cobra.Command{
	Use:   "demo",
	Short: "Run an instant audit on a realistic synthetic Finnish fintech/SaaS telemetry sample",
	RunE: func(cmd *cobra.Command, args []string) error {
		opts := cli.DemoOptions{
			AuditOptions: cli.AuditOptions{
				RatePerGB:        viper.GetFloat64("rate"),
				SampleDuration:   viper.GetDuration("duration"),
				ExportConfigPath: viper.GetString("export-config"),
				Format:           viper.GetString("format"),
				FailOnPII:        viper.GetBool("fail-on-pii"),
			},
			WriteSamplePath: viper.GetString("write-sample"),
		}
		return cli.Demo(opts)
	},
}

func init() {
	rootCmd.AddCommand(demoCmd)
	demoCmd.Flags().Float64("rate", 2.50, "Ingestion cost per GB in EUR")
	demoCmd.Flags().Duration("duration", 0, "Override sample window duration (defaults to 5s burst)")
	demoCmd.Flags().String("export-config", "", "Write a YAML gateway policy file from audit findings")
	demoCmd.Flags().String("format", "table", "Output format: 'table' or 'json'")
	demoCmd.Flags().Bool("fail-on-pii", false, "Exit with non-zero status if unmasked PII or secrets are detected")
	demoCmd.Flags().String("write-sample", "", "Optionally save the generated synthetic NDJSON dataset to a file")
}
