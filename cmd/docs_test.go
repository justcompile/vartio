package cmd

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/justcompile/vartio/pkg/engine"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var update = flag.Bool("update", false, "rewrite the generated pages in docs/")

const docsDir = "../docs/content"

func TestCommandReferenceIsCurrent(t *testing.T) {
	path := filepath.Join(docsDir, "docs/reference/commands.md")
	want := commandReference()
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s is out of date; run: go test ./cmd ./pkg/proxy -run ReferenceIsCurrent -update", path)
	}
}

// commandReference describes every command and flag in Markdown.
func commandReference() string {
	var b strings.Builder
	b.WriteString("---\ntitle: Commands\nweight: 1\ndescription: Every command and flag\ngenerated: true\n---\n\n" +
		"<!-- Generated from the code by cmd/docs_test.go. Don't edit it by hand. -->\n\n" +
		"Flags can also be set with the variable shown, or in a [config file](settings.md).\n")
	for _, c := range rootCmd.Commands() {
		if !c.IsAvailableCommand() || c.Name() == "completion" || c.Name() == "help" {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n%s.\n\n| Flag | Meaning |\n|---|---|\n", c.CommandPath(), c.Short)
		c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) { writeFlag(&b, f) })
	}
	b.WriteString("\n## Flags for every command\n\n| Flag | Meaning |\n|---|---|\n")
	rootCmd.PersistentFlags().VisitAll(func(f *pflag.Flag) { writeFlag(&b, f) })
	return b.String()
}

// Flags that are read before or without viper, so they have no variable
var flagsWithoutVariable = map[string]bool{"config": true, "header": true}

func writeFlag(b *strings.Builder, f *pflag.Flag) {
	if f.Name == "help" || f.Name == "version" {
		return
	}
	name := "`--" + f.Name + "`"
	if f.Shorthand != "" {
		name = "`-" + f.Shorthand + "`, " + name
	}
	// The details share a cell, as separate columns leave no room for the text on a phone
	var details []string
	if !flagsWithoutVariable[f.Name] {
		details = append(details, "Variable: `VARTIO_"+strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))+"`")
	}
	if f.DefValue != "" && f.DefValue != "[]" {
		details = append(details, "Default: `"+f.DefValue+"`")
	}
	text := strings.ReplaceAll(f.Usage, "|", `\|`)
	if len(details) > 0 {
		text += "<br>" + strings.Join(details, ". ")
	}
	fmt.Fprintf(b, "| %s | %s |\n", name, text)
}

// codeBlocks returns the code blocks in one language from the README and every docs page, by file and position.
func codeBlocks(t *testing.T, lang string) map[string]string {
	t.Helper()
	files := []string{"../README.md"}
	err := filepath.WalkDir(docsDir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, ".md") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fence := regexp.MustCompile("(?ms)^```" + lang + "\n(.*?)^```$")
	out := map[string]string{}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range fence.FindAllSubmatch(raw, -1) {
			out[fmt.Sprintf("%s, %s block %d", path, lang, i+1)] = string(m[1])
		}
	}
	return out
}

func TestDocsPoliciesAreValid(t *testing.T) {
	checked := 0
	for name, block := range codeBlocks(t, "yaml") {
		if !strings.Contains(block, "pii_rules:") && !strings.Contains(block, "drop_patterns:") {
			continue
		}
		checked++
		policy, err := engine.ParsePolicy([]byte(block))
		if err == nil {
			_, err = engine.CompileRuleEngine(policy)
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if checked == 0 {
		t.Error("found no policies to check")
	}
}

func TestDocsCommandsExist(t *testing.T) {
	call := regexp.MustCompile(`(?:^|[\s;|])(?:\S*/)?vartio(?::\S+(?: >\}\})?)? ([a-z0-9]+)([^|;#\n]*)`)
	flagName := regexp.MustCompile(`(?:^|\s)(--?)([a-z][a-z-]*)`)
	checked := 0
	for name, block := range codeBlocks(t, "bash") {
		block = strings.ReplaceAll(block, "\\\n", " ")
		block = strings.ReplaceAll(block, "{{< version >}}", "latest")
		for _, m := range call.FindAllStringSubmatch(block, -1) {
			var c *cobra.Command
			for _, sub := range rootCmd.Commands() {
				if sub.Name() == m[1] {
					c = sub
				}
			}
			if c == nil {
				t.Errorf("%s: no such command: vartio %s", name, m[1])
				continue
			}
			checked++
			for _, f := range flagName.FindAllStringSubmatch(m[2], -1) {
				if f[1] == "--" && c.Flags().Lookup(f[2]) == nil && rootCmd.PersistentFlags().Lookup(f[2]) == nil ||
					f[1] == "-" && c.Flags().ShorthandLookup(f[2][:1]) == nil {
					t.Errorf("%s: vartio %s has no flag %s%s", name, m[1], f[1], f[2])
				}
			}
		}
	}
	if checked < 10 {
		t.Errorf("only found %d commands to check", checked)
	}
}
