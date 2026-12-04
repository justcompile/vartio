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
		auditOpts := readCommonAuditOptions(cmd)
		opts := cli.TapOptions{
			Port:             viper.GetInt("otlp-port"),
			GRPCPort:         viper.GetInt("grpc-port"),
			Duration:         auditOpts.SampleDuration,
			Provider:         auditOpts.Provider,
			Cloud:            auditOpts.Cloud,
			RatePerGB:        auditOpts.RatePerGB,
			EgressRatePerGB:  auditOpts.EgressRatePerGB,
			EgressRateSet:    auditOpts.EgressRateSet,
			ExportConfigPath: auditOpts.ExportConfigPath,
			Format:           auditOpts.Format,
			FailOnPII:        auditOpts.FailOnPII,
		}
		return cli.Tap(cmd.Context(), opts)
	},
}

func init() {
	rootCmd.AddCommand(tapCmd)
	tapCmd.Flags().Int("otlp-port", 4318, "Local port to listen for OTLP/HTTP logs (/v1/logs)")
	tapCmd.Flags().Int("grpc-port", 4317, "Local port to listen for OTLP/gRPC logs (set 0 to disable)")
	tapCmd.Flags().Duration("duration", 5*time.Minute, "Duration to tap logs before rendering report")
	addCommonAuditFlags(tapCmd)
}
