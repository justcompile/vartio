package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	memoryLimit = 1 << 30 // What the docs say to allow
	minCycles   = 8       // Fewer than this can't tell a leak from noise
)

// finalChecks looks at the whole run, once every event is accounted for.
func (r *run) finalChecks() {
	m, err := r.steady.scrape()
	if err != nil {
		r.problem("can't read the steady proxy's metrics: %v", err)
		return
	}
	get := func(name string) float64 { return m["vartio_proxy_"+name] }
	if in, out := get("events_received_total"), get("events_forwarded_total")+get("events_dropped_total")+get("events_failed_total"); in != out {
		r.problem("the steady proxy counted %.0f events in, but %.0f forwarded, dropped or failed", in, out)
	}
	for _, name := range []string{"crashes_total", "auth_failures_total", "in_flight_bytes", "policy_outdated", "tls_outdated", "client_tokens_outdated"} {
		if v := get(name); v != 0 {
			r.problem("the steady proxy's %s is %.0f at the end, not 0", name, v)
		}
	}
	if r.peakRSS > memoryLimit {
		r.problem("the steady proxy used %.0f MB of memory, more than the 1 GB the docs allow for", r.peakRSS/1e6)
	}
	for mode, n := range r.phaseRequests() {
		if n == 0 {
			r.problem("no request reached the upstream while it was %s, so that tested nothing", mode)
		}
	}
	r.checkForLeaks()
}

// phaseRequests says how many requests each kind of upstream problem affected, for those that were tried.
func (r *run) phaseRequests() map[string]int64 {
	out := map[string]int64{}
	for phase, mode := range map[string]behaviour{
		"upstream is down": down, "upstream is slow": slow, "upstream never answers": hanging, "upstream fails at random": flaky, "upstream is overloaded": overloaded,
		"upstream rejects some logs": picky, "upstream refuses some batches": refusing,
	} {
		if r.phases[phase] > 0 {
			out[strings.TrimPrefix(phase, "upstream ")] = r.upstream.requests[mode].Load()
		}
	}
	return out
}

// checkForLeaks compares early cycles with late ones, leaving out the first two, when caches and pools are filling up.
func (r *run) checkForLeaks() {
	if len(r.cycles) < minCycles {
		return
	}
	settled := r.cycles[2:]
	third := len(settled) / 3
	for _, c := range []struct {
		name  string
		value func(sample) float64
		slack float64 // Growth that means nothing, on top of 15%
	}{
		{"heap bytes", func(s sample) float64 { return s.heap }, 15e6},
		{"bytes of memory", func(s sample) float64 { return s.rss }, 40e6},
		{"goroutines", func(s sample) float64 { return s.goroutines }, 20},
		{"open files", func(s sample) float64 { return s.files }, 20},
	} {
		early, late := median(settled[:third], c.value), median(settled[len(settled)-third:], c.value)
		if late > early*1.15+c.slack {
			r.problem("%s grew from %.0f to %.0f, which looks like a leak", c.name, early, late)
		}
	}
}

func median(samples []sample, value func(sample) float64) float64 {
	var v []float64
	for _, s := range samples {
		v = append(v, value(s))
	}
	slices.Sort(v)
	return v[len(v)/2]
}

// report writes report.md and samples.csv, and says whether the run went well.
func (r *run) report() bool {
	t := r.events
	sent := t.sent()
	t.mu.Lock()
	arrived, refused, duplicates := t.arrived.count(sent), t.refused.count(sent), t.duplicates
	t.mu.Unlock()
	var noise int64
	for id := range sent {
		if isNoise(id) {
			noise++
		}
	}

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if len(r.problems) == 0 {
		line("## The long test passed\n")
	} else {
		line("## The long test found problems\n")
		for _, p := range r.problems {
			line("- %s", p)
		}
		line("")
	}
	line("It ran for %s.\n", r.elapsed())
	line("| Log events | |\n|---|---:|")
	line("| Sent | %d |", sent)
	line("| Noise, for the proxy to drop | %d |", noise)
	line("| Arrived, masked | %d |", arrived)
	line("| Refused by the upstream on purpose | %d |", refused)
	line("| Missing | %d |", t.missing(sent))
	line("| Arrived more than once | %d |", duplicates)
	line("\nSome arrive more than once because a client can't know whether they got through before a connection broke.\n")
	line("| What happened | Times |\n|---|---:|")
	for _, p := range r.allPhases(nil) {
		if n := r.phases[p.name]; n > 0 {
			line("| %s | %d |", p.name, n)
		}
	}
	line("\nThe proxy that ran the whole time peaked at %.0f MB of memory. These were taken after each round, once it had settled:\n", r.peakRSS/1e6)
	line("| After | Memory (MB) | Heap (MB) | Goroutines | Open files |\n|---|---:|---:|---:|---:|")
	rows := [][]string{{"seconds", "rss_bytes", "heap_bytes", "goroutines", "open_files"}}
	for _, s := range r.cycles {
		after := s.at.Sub(r.started).Round(time.Second)
		line("| %s | %.0f | %.0f | %.0f | %.0f |", after, s.rss/1e6, s.heap/1e6, s.goroutines, s.files)
		num := func(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) }
		rows = append(rows, []string{num(after.Seconds()), num(s.rss), num(s.heap), num(s.goroutines), num(s.files)})
	}
	if len(r.cycles) < minCycles {
		line("\nThis run was too short to check for leaks, which takes at least %d rounds.", minCycles)
	}

	check(os.WriteFile(filepath.Join(r.dir, "report.md"), []byte(b.String()), 0o644))
	f := must(os.Create(filepath.Join(r.dir, "samples.csv")))
	check(csv.NewWriter(f).WriteAll(rows))
	check(f.Close())
	fmt.Println("\n" + b.String())
	return len(r.problems) == 0
}
