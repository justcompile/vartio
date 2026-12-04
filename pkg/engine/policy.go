package engine

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Policy defines the declarative YAML configuration consumed by the rules engine and edge gateway.
type Policy struct {
	Version      string            `yaml:"version"`
	DropPatterns []DropPatternRule `yaml:"drop_patterns,omitempty"`
	PIIRules     []PIIRedactRule   `yaml:"pii_rules,omitempty"`
}

type DropPatternRule struct {
	Template string `yaml:"template"`
	Class    string `yaml:"class"`
	Action   string `yaml:"action"`
}

type PIIRedactRule struct {
	Type     PIIType  `yaml:"type"`
	Action   string   `yaml:"action"`
	Services []string `yaml:"services,omitempty"`
}

// LoadPolicy reads and unmarshals a YAML Policy file from disk.
func LoadPolicy(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy file %q: %w", path, err)
	}
	var p Policy
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy YAML %q: %w", path, err)
	}
	return p, nil
}

// SavePolicy marshals and writes a YAML Policy file to disk with 0600 permissions.
func SavePolicy(path string, policy Policy) error {
	data, err := yaml.Marshal(&policy)
	if err != nil {
		return fmt.Errorf("marshal policy YAML: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write policy file %q: %w", path, err)
	}
	return nil
}

// DefaultPolicy returns a baseline policy dropping standard noise classes and scrubbing all supported PII.
func DefaultPolicy() Policy {
	piiRules := make([]PIIRedactRule, 0, len(AllPIITypes()))
	for _, t := range AllPIITypes() {
		action := "hash"
		if IsHighSeverityPII(t) {
			action = "redact"
		}
		piiRules = append(piiRules, PIIRedactRule{
			Type:   t,
			Action: action,
		})
	}
	return Policy{
		Version: "1",
		DropPatterns: []DropPatternRule{
			{Class: "health_check", Action: "drop"},
			{Class: "debug_log", Action: "drop"},
			{Class: "oversized_payload", Action: "drop"},
		},
		PIIRules: piiRules,
	}
}

type compiledDropRule struct {
	class       string
	rawTemplate string
	regex       *regexp.Regexp
}

type compiledPIIRule struct {
	piiType  PIIType
	action   string // "redact", "hash", "allow"
	services map[string]bool
}

// RuleEngine evaluates compiled drop and PII scrubbing rules from a Policy.
type RuleEngine struct {
	dropRules []compiledDropRule
	piiRules  []compiledPIIRule
}

// NewRuleEngine compiles a declarative Policy into a fast, thread-safe runtime evaluator.
func NewRuleEngine(policy Policy) *RuleEngine {
	re := &RuleEngine{
		dropRules: make([]compiledDropRule, 0, len(policy.DropPatterns)),
		piiRules:  make([]compiledPIIRule, 0, len(policy.PIIRules)),
	}

	for _, r := range policy.DropPatterns {
		if !strings.EqualFold(r.Action, "drop") && r.Action != "" {
			continue
		}
		cr := compiledDropRule{
			class:       strings.ToLower(strings.TrimSpace(r.Class)),
			rawTemplate: strings.TrimSpace(r.Template),
		}
		if cr.rawTemplate != "" && (strings.Contains(cr.rawTemplate, "<*>") || strings.HasSuffix(cr.rawTemplate, "...")) {
			cr.regex = compileTemplateRegex(cr.rawTemplate)
		}
		re.dropRules = append(re.dropRules, cr)
	}

	for _, r := range policy.PIIRules {
		cr := compiledPIIRule{
			piiType: r.Type,
			action:  strings.ToLower(strings.TrimSpace(r.Action)),
		}
		if len(r.Services) > 0 {
			cr.services = make(map[string]bool, len(r.Services))
			for _, svc := range r.Services {
				cr.services[strings.ToLower(strings.TrimSpace(svc))] = true
			}
		}
		re.piiRules = append(re.piiRules, cr)
	}

	return re
}

func compileTemplateRegex(tmpl string) *regexp.Regexp {
	hasEllipsis := strings.HasSuffix(tmpl, "...")
	if hasEllipsis {
		tmpl = strings.TrimSuffix(tmpl, "...")
	}
	parts := strings.Split(tmpl, "<*>")
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = regexp.QuoteMeta(p)
	}
	expr := "^" + strings.Join(quoted, `\S+`)
	if hasEllipsis {
		expr += ".*"
	} else {
		expr += "$"
	}
	compiled, err := regexp.Compile(expr)
	if err != nil {
		return nil
	}
	return compiled
}

// ShouldDrop reports whether an event with the given noiseClass and message matches any drop rule.
func (e *RuleEngine) ShouldDrop(noiseClass, message string) bool {
	if len(e.dropRules) == 0 {
		return false
	}
	normClass := strings.ToLower(strings.TrimSpace(noiseClass))
	var normMsg string
	normMsgComputed := false

	for _, r := range e.dropRules {
		if r.rawTemplate == "" {
			if r.class != "" && r.class == normClass {
				return true
			}
			continue
		}

		if r.class != "" && r.class != "noise" && r.class != "high_volume" && r.class != normClass {
			continue
		}

		if !normMsgComputed {
			normMsg = NormalizeTemplate(message)
			normMsgComputed = true
		}

		if normMsg == r.rawTemplate {
			return true
		}
		if r.regex != nil && r.regex.MatchString(normMsg) {
			return true
		}
	}
	return false
}

// ActionForPII returns the configured action ("redact", "hash", or "") for a service and PIIType.
func (e *RuleEngine) ActionForPII(service string, piiType PIIType) string {
	normSvc := strings.ToLower(strings.TrimSpace(service))
	for _, r := range e.piiRules {
		if r.piiType != piiType {
			continue
		}
		if len(r.services) == 0 || r.services[normSvc] {
			return r.action
		}
	}
	return ""
}
