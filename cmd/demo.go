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
			AuditOptions:    readCommonAuditOptions(cmd),
			WriteSamplePath: viper.GetString("write-sample"),
			Scale:           viper.GetInt("scale"),
		}
		return cli.Demo(opts)
	},
}

func init() {
	rootCmd.AddCommand(demoCmd)
	demoCmd.Flags().Duration("duration", 0, "Override sample window duration (defaults to 5s burst)")
	demoCmd.Flags().String("write-sample", "", "Optionally save the generated synthetic NDJSON dataset to a file")
	demoCmd.Flags().Int("scale", 1, "Dataset volume multiplier (1 = ~6.2k events, 10 = ~62k events)")
	addCommonAuditFlags(demoCmd)
}
