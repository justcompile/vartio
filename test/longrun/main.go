// Command longrun tests the proxy for hours with a real OpenTelemetry Collector in front of it, while things go wrong.
//
// Every log event has a number, so at the end each one must have arrived at the upstream, or have been refused by it.
// Nothing may arrive unmasked, noise must be dropped, and the proxy's use of memory and connections must stay level.
//
//	go build -o /tmp/vartio . && go run ./test/longrun --vartio /tmp/vartio --collector /path/to/otelcol-contrib --duration 5m
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

type run struct {
	dir      string
	port     int
	started  time.Time
	events   *tracker
	upstream *upstream
	pki      *pki
	token    token

	steady    *proxy // Runs from start to end, so that leaks show
	restarted *proxy
	collector *process

	mu       sync.Mutex
	problems []string
	cycles   []sample // One per cycle, once things have settled
	peakRSS  float64  // Written by watchMemory, so only read it once that has ended
	phases   map[string]int
}

// problem records something that must not happen. Only the first few are kept, as one cause can have many effects.
func (r *run) problem(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	msg := fmt.Sprintf(format, args...)
	if len(r.problems) < 30 {
		r.problems = append(r.problems, msg)
		fmt.Printf("%s  PROBLEM: %s\n", r.elapsed(), msg)
	}
}

func (r *run) failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.problems) > 0
}

func (r *run) elapsed() string { return time.Since(r.started).Round(time.Second).String() }

func main() {
	vartio := flag.String("vartio", "", "vartio binary to test")
	collector := flag.String("collector", "", "OpenTelemetry Collector binary (contrib)")
	duration := flag.Duration("duration", 5*time.Minute, "how long to send logs")
	phase := flag.Duration("phase", 0, "how long each problem lasts, at least (default: 5s to 1m, depending on --duration)")
	rate := flag.Int("rate", 2000, "log events per second")
	port := flag.Int("port", 24700, "first of the 30 local ports to use")
	dir := flag.String("dir", "", "folder for logs and the report (default: a temporary one)")
	flag.Parse()
	if *vartio == "" || *collector == "" || *duration <= 0 || *rate < batchSize {
		flag.Usage()
		os.Exit(2)
	}
	if *phase == 0 {
		*phase = min(max(*duration/130, 5*time.Second), time.Minute) // Enough rounds to check for leaks from an hour up
	}
	if *dir == "" {
		*dir = must(os.MkdirTemp("", "vartio-longrun"))
	}
	*dir = must(filepath.Abs(*dir))
	check(os.MkdirAll(*dir, 0o755))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ok := start(*dir, *vartio, *collector, *port).test(ctx, *duration, *phase, *rate)
	fmt.Println("logs and report are in", *dir)
	if !ok {
		os.Exit(1)
	}
}

func start(dir, vartio, collector string, port int) *run {
	r := &run{dir: dir, started: time.Now(), events: &tracker{}, phases: map[string]int{}, port: port}
	r.pki = newPKI(dir)
	r.token.init(dir)
	r.upstream = newUpstream(r)
	check(os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(policy("hash")), 0o600))
	r.steady = newProxy(r, "steady", vartio, port+10)
	r.restarted = newProxy(r, "restarted", vartio, port+20)
	r.steady.start()
	r.restarted.start()
	r.collector = startCollector(r, collector)
	return r
}

func (r *run) test(ctx context.Context, duration, phaseLength time.Duration, rate int) bool {
	fmt.Printf("sending %d events/s for %s; each problem lasts %s\n", rate, duration, phaseLength)
	deadline := time.Now().Add(duration)
	loadCtx, stopLoad := context.WithCancel(ctx)
	load := newLoad(r)
	load.start(loadCtx, rate)
	watchCtx, stopWatch := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() { defer close(watched); r.watchMemory(watchCtx) }()

	for ctx.Err() == nil && time.Now().Before(deadline) && !r.failed() {
		for _, p := range r.allPhases(load) {
			if ctx.Err() != nil || r.failed() || !time.Now().Before(deadline) {
				break
			}
			r.phase(ctx, p, phaseLength)
		}
		r.settle(ctx)
	}

	stopLoad()
	if ctx.Err() != nil {
		r.problem("the test was stopped early")
	} else {
		load.wait(3 * time.Minute)
		r.settle(ctx)
	}
	stopWatch()
	<-watched
	if ctx.Err() == nil {
		r.finalChecks()
	}
	r.collector.stop(syscall.SIGTERM)
	r.restarted.stop(syscall.SIGTERM)
	r.steady.stop(syscall.SIGTERM)
	return r.report()
}

func (r *run) phase(ctx context.Context, p phase, length time.Duration) {
	fmt.Printf("%s  %s\n", r.elapsed(), p.name)
	r.phases[p.name]++
	began := time.Now()
	p.run(ctx)
	sleep(ctx, length-time.Since(began))
	r.upstream.behave(healthy)
}

// settle waits until everything sent so far is accounted for, while the load goes on, then takes a sample.
func (r *run) settle(ctx context.Context) {
	r.upstream.behave(healthy)
	upTo := r.events.sent()
	deadline := time.Now().Add(3 * time.Minute)
	for r.events.missing(upTo) > 0 {
		if ctx.Err() != nil {
			return
		}
		if time.Now().After(deadline) {
			r.problem("%d of %d log events are missing, such as %s", r.events.missing(upTo), upTo, r.events.examples(upTo))
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	s, err := r.steady.sample()
	if err != nil {
		r.problem("can't read the steady proxy's metrics: %v", err)
		return
	}
	r.cycles = append(r.cycles, s)
	fmt.Printf("%s  all %d events accounted for; memory %.0f MB, heap %.0f MB, %.0f goroutines, %.0f open files\n",
		r.elapsed(), upTo, s.rss/1e6, s.heap/1e6, s.goroutines, s.files)
}

func (r *run) watchMemory(ctx context.Context) {
	for ctx.Err() == nil {
		if s, err := r.steady.sample(); err == nil {
			r.peakRSS = max(r.peakRSS, s.rss)
		}
		sleep(ctx, 2*time.Second)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func must[T any](v T, err error) T {
	check(err)
	return v
}

// check stops the test if it can't be set up. Problems with the proxy are recorded with run.problem instead.
func check(err error) {
	if err != nil {
		_, file, line, _ := runtime.Caller(1)
		if strings.HasSuffix(file, "main.go") {
			_, file, line, _ = runtime.Caller(2)
		}
		fmt.Fprintf(os.Stderr, "%s:%d: %v\n", filepath.Base(file), line, err)
		killAll()
		os.Exit(1)
	}
}
