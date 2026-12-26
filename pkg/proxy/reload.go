package proxy

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
)

// reloadInterval is how often files are checked for changes. Reading them works everywhere, including for Kubernetes
// ConfigMaps and Secrets, which are updated by swapping links that file watchers tend to miss.
const reloadInterval = 5 * time.Second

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

type fingerprint [sha256.Size]byte

// readFiles returns the files and one fingerprint for all of them, which is zero if any can't be read.
func readFiles(paths []string) ([][]byte, fingerprint, error) {
	files := make([][]byte, len(paths))
	sums := make([]byte, 0, len(paths)*sha256.Size)
	for i, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fingerprint{}, err
		}
		sum := sha256.Sum256(raw)
		files[i], sums = raw, append(sums, sum[:]...)
	}
	return files, sha256.Sum256(sums), nil
}

// watchedFiles are files that belong together and take effect without a restart when they change.
type watchedFiles struct {
	name     string // What they hold, for messages
	paths    []string
	use      func(files [][]byte) error // Puts them into effect, or changes nothing and says why it can't
	inUse    fingerprint
	outdated *atomic.Int64 // Set to 1 while the files can't be used

	reloads, failures *atomic.Int64 // Optional
}

// watch loads the files now, and again whenever they change once Run has started.
func (s *Server) watch(w watchedFiles) error {
	files, print, err := readFiles(w.paths)
	if err != nil {
		return fmt.Errorf("read %s file: %w", w.name, err)
	}
	if err := w.use(files); err != nil {
		return fmt.Errorf("%s file %q: %w", w.name, strings.Join(w.paths, ", "), err)
	}
	w.inUse = print
	s.watched = append(s.watched, w)
	return nil
}

// reload puts changes to the files into effect until ctx ends. If the changed ones can't be used, the current ones stay.
func (s *Server) reload(ctx context.Context, w watchedFiles) {
	seen, handled := w.inUse, w.inUse
	paths := strings.Join(w.paths, ", ")
	tick := time.NewTicker(s.reloadInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		files, print, err := readFiles(w.paths)
		if print != seen {
			seen = print // They may still be being written, so wait until they're the same twice
			continue
		}
		if print == handled {
			continue
		}
		handled = print
		msg := w.name + " file is back to the one in use"
		if print != w.inUse {
			if err == nil {
				err = w.use(files)
			}
			if err != nil {
				if w.failures != nil {
					w.failures.Add(1)
				}
				w.outdated.Store(1)
				s.log.Error("can't use the changed "+w.name+" file; keeping the current one", "file", paths, "error", err)
				continue
			}
			w.inUse = print
			msg = "now using the changed " + w.name + " file"
			if w.reloads != nil {
				w.reloads.Add(1)
			}
		}
		w.outdated.Store(0)
		s.log.Info(msg, "file", paths)
	}
}

// usePolicy switches to the policy in a file. It refuses one that no longer covers a PII type, because a file that was
// cut short is often still valid and would let personal data through.
func (s *Server) usePolicy(files [][]byte) error {
	p, err := engine.ParsePolicy(files[0])
	if err != nil {
		return err
	}
	next, err := compilePolicy(p)
	if err != nil {
		return err
	}
	if current := s.policy.Load(); current != nil {
		for _, t := range next.uncovered {
			if !slices.Contains(current.uncovered, t) {
				return fmt.Errorf("it has no rule for %s, which is masked now (use action: allow to stop masking it)", t)
			}
		}
	}
	s.policy.Store(next)
	return nil
}
