package proxy

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
)

// policyCheckInterval is how often the policy file is read. Reading it works everywhere, including for Kubernetes
// ConfigMaps, which are updated by swapping links that file watchers tend to miss.
const policyCheckInterval = 5 * time.Second

// activePolicy is the policy in use. It's replaced as a whole, so every batch sees one policy from start to end.
type activePolicy struct {
	rules     *engine.RuleEngine
	uncovered []engine.PIIType // PII types it has no rule for
}

func compilePolicy(p engine.Policy) (*activePolicy, error) {
	rules, err := engine.CompileRuleEngine(p)
	if err != nil {
		return nil, fmt.Errorf("compile policy rules: %w", err)
	}
	return &activePolicy{rules: rules, uncovered: p.UncoveredPIITypes()}, nil
}

type policyFile [sha256.Size]byte

// readPolicyFile returns the file and a fingerprint of it, which is zero if it can't be read.
func readPolicyFile(path string) ([]byte, policyFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, policyFile{}, fmt.Errorf("read policy file: %w", err)
	}
	return raw, sha256.Sum256(raw), nil
}

// watchPolicy puts changes to the policy file into effect until ctx ends. If the new policy can't be used, the current
// one stays.
func (s *Server) watchPolicy(ctx context.Context) {
	inUse := s.policyFile
	seen, handled := inUse, inUse
	tick := time.NewTicker(s.policyInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		raw, file, err := readPolicyFile(s.opts.PolicyPath)
		if file != seen {
			seen = file // It may still be being written, so wait until it's the same twice
			continue
		}
		if file == handled {
			continue
		}
		handled = file
		msg := "policy file is back to the policy in use"
		if file != inUse {
			if err == nil {
				err = s.replacePolicy(raw)
			}
			if err != nil {
				s.metrics.PolicyReloadFailures.Add(1)
				s.metrics.PolicyOutdated.Store(1)
				s.log.Error("can't use the changed policy; keeping the current one", "file", s.opts.PolicyPath, "error", err)
				continue
			}
			inUse = file
			msg = "changed policy is now in use"
			s.metrics.PolicyReloads.Add(1)
		}
		s.metrics.PolicyOutdated.Store(0)
		s.log.Info(msg, "file", s.opts.PolicyPath)
	}
}

// replacePolicy switches to the policy in raw. It refuses one that no longer covers a PII type, because a file that was
// cut short is often still valid and would let personal data through.
func (s *Server) replacePolicy(raw []byte) error {
	p, err := engine.ParsePolicy(raw)
	if err != nil {
		return err
	}
	next, err := compilePolicy(p)
	if err != nil {
		return err
	}
	current := s.policy.Load()
	for _, t := range next.uncovered {
		if !slices.Contains(current.uncovered, t) {
			return fmt.Errorf("it has no rule for %s, which is masked now (use action: allow to stop masking it)", t)
		}
	}
	s.policy.Store(next)
	return nil
}
