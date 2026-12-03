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
		opts := cli.K8sOptions{
			Namespace:        viper.GetString("namespace"),
			LabelSelector:    viper.GetString("selector"),
			Kubeconfig:       viper.GetString("kubeconfig"),
			Duration:         viper.GetDuration("duration"),
			RatePerGB:        viper.GetFloat64("rate"),
			ExportConfigPath: viper.GetString("export-config"),
			Format:           viper.GetString("format"),
			FailOnPII:        viper.GetBool("fail-on-pii"),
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
	k8sCmd.Flags().Float64("rate", 2.50, "Ingestion cost per GB in EUR")
	k8sCmd.Flags().String("export-config", "", "Write a YAML gateway policy file from audit findings")
	k8sCmd.Flags().String("format", "table", "Output format: 'table' or 'json'")
	k8sCmd.Flags().Bool("fail-on-pii", false, "Exit with non-zero status if unmasked PII or secrets are detected")
}
