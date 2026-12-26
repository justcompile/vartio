package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate a YAML gateway policy file and compile all 'when'/'unless' rule expressions",
	RunE: func(cmd *cobra.Command, args []string) error {
		policyPath := viper.GetString("policy")
		if policyPath == "" {
			return errors.New("policy path is required (use --policy / -p)")
		}
		pol, err := engine.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		if _, err := engine.CompileRuleEngine(pol); err != nil {
			return err
		}
		fmt.Printf("Policy %s is valid (%d drop/sample/keep rule(s), %d PII rule(s))\n",
			policyPath, len(pol.DropPatterns), len(pol.PIIRules))
		if missing := pol.UncoveredPIITypes(); len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "warning: no rule for %v, so they pass through unmasked (add a rule, or action: allow to accept this)\n", missing)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(validateCmd)
	validateCmd.Flags().StringP("policy", "p", "", "Path to YAML gateway policy file to validate")
}
