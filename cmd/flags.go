package cmd

import (
	"github.com/justcompile/vartio/pkg/cli"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func addCommonAuditFlags(cmd *cobra.Command) {
	cmd.Flags().String("provider", "", "Preset vendor pricing profile ("+cli.SupportedProvidersList()+")")
	cmd.Flags().String("cloud", "", "Preset cloud egress profile ("+cli.SupportedCloudsList()+")")
	cmd.Flags().Float64("rate", 2.50, "Vendor ingestion+indexing cost per GB in EUR (overrides --provider rate)")
	cmd.Flags().Float64("egress-rate", 0, "Cloud network egress cost per GB in EUR (overrides --provider / --cloud egress)")
	cmd.Flags().String("export-config", "", "Write a YAML gateway policy file from audit findings")
	cmd.Flags().String("format", "table", "Output format: 'table' or 'json'")
	cmd.Flags().Bool("fail-on-pii", false, "Exit with non-zero status if unmasked PII or secrets are detected")
}

func readCommonAuditOptions(cmd *cobra.Command) cli.AuditOptions {
	provider := viper.GetString("provider")
	cloud := viper.GetString("cloud")

	var rate float64
	if cmd.Flags().Changed("rate") || (viper.IsSet("rate") && provider == "") {
		rate = viper.GetFloat64("rate")
	}

	egressSet := cmd.Flags().Changed("egress-rate")
	var egressRate float64
	if egressSet {
		egressRate = viper.GetFloat64("egress-rate")
	} else if viper.GetFloat64("egress-rate") > 0 {
		egressRate = viper.GetFloat64("egress-rate")
		egressSet = true
	}

	return cli.AuditOptions{
		Provider:         provider,
		Cloud:            cloud,
		RatePerGB:        rate,
		EgressRatePerGB:  egressRate,
		EgressRateSet:    egressSet,
		SampleDuration:   viper.GetDuration("duration"),
		ExportConfigPath: viper.GetString("export-config"),
		Format:           viper.GetString("format"),
		FailOnPII:        viper.GetBool("fail-on-pii"),
	}
}
