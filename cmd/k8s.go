package cmd

import (
	"time"

	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var k8sCmd = &cobra.Command{
	Use:   "k8s",
	Short: "Passively stream Kubernetes pod logs in read-only mode and audit them",
	RunE: func(cmd *cobra.Command, args []string) error {
		auditOpts := readCommonAuditOptions(cmd)
		opts := cli.K8sOptions{
			Namespace:        viper.GetString("namespace"),
			LabelSelector:    viper.GetString("selector"),
			Kubeconfig:       viper.GetString("kubeconfig"),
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
		return cli.K8s(cmd.Context(), opts)
	},
}

func init() {
	rootCmd.AddCommand(k8sCmd)
	k8sCmd.Flags().StringP("namespace", "n", "", "Kubernetes namespace to stream (defaults to kubeconfig context namespace or 'default')")
	k8sCmd.Flags().StringP("selector", "l", "", "Optional Kubernetes label selector (e.g. app=checkout)")
	k8sCmd.Flags().String("kubeconfig", "", "Path to kubeconfig file (defaults to standard KUBECONFIG / ~/.kube/config)")
	k8sCmd.Flags().Duration("duration", 5*time.Minute, "Duration to stream logs before rendering report")
	addCommonAuditFlags(k8sCmd)
}
