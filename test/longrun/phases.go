package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/justcompile/vartio/pkg/engine"
	"go.yaml.in/yaml/v3"
)

// phase is something that goes wrong, or changes, while logs keep coming.
type phase struct {
	name string
	run  func(context.Context)
}

func (r *run) allPhases(l *load) []phase {
	upstreamIs := func(b behaviour) func(context.Context) {
		return func(context.Context) { r.upstream.behave(b) }
	}
	return []phase{
		{"nothing wrong", func(context.Context) {}},
		{"upstream is down", upstreamIs(down)},
		{"proxy restarts", func(ctx context.Context) { r.restart(ctx, syscall.SIGTERM) }},
		{"upstream is slow", upstreamIs(slow)},
		{"certificate is renewed", r.renewCertificate},
		{"upstream is overloaded", upstreamIs(overloaded)},
		{"upstream fails at random", upstreamIs(flaky)},
		{"proxy is killed", func(ctx context.Context) { r.restart(ctx, syscall.SIGKILL) }},
		{"more logs than fit at once", func(context.Context) { r.overload(l) }},
		{"upstream rejects some logs", upstreamIs(picky)},
		{"token is replaced", r.replaceToken},
		{"upstream never answers", upstreamIs(hanging)},
		{"policy changes", r.changePolicy},
		{"upstream refuses some batches", upstreamIs(refusing)},
	}
}

func (r *run) restart(ctx context.Context, sig syscall.Signal) {
	r.restarted.stop(sig)
	sleep(ctx, 2*time.Second)
	r.restarted.start()
}

const reloadLimit = 30 * time.Second

func (r *run) renewCertificate(context.Context) {
	expires := float64(r.pki.renew().Unix())
	for _, p := range []*proxy{r.steady, r.restarted} {
		if !waitUntil(reloadLimit, func() bool {
			m, _ := p.scrape()
			return m["vartio_proxy_tls_certificate_expiry_timestamp_seconds"] == expires && m["vartio_proxy_tls_outdated"] == 0
		}) {
			r.problem("the %s proxy didn't use the renewed certificate within %s", p.name, reloadLimit)
		}
	}
}

// replaceToken follows the steps in the docs, which must not lose any logs.
func (r *run) replaceToken(ctx context.Context) {
	old, next := r.token.current(), newToken()
	r.changeTokens(old + "\n" + next)
	r.token.use(next)
	sleep(ctx, 3*time.Second) // For the Collector to notice
	r.changeTokens(next)
}

func (r *run) changeTokens(tokens string) {
	const done = "now using the changed client tokens file"
	proxies := []*proxy{r.steady, r.restarted}
	var before []int
	for _, p := range proxies {
		before = append(before, p.logged(done))
	}
	replaceFile(r.token.proxyFile, tokens)
	for i, p := range proxies {
		if !waitUntil(reloadLimit, func() bool { return p.logged(done) > before[i] }) {
			r.problem("the %s proxy didn't use the changed tokens within %s", p.name, reloadLimit)
		}
	}
}

// policy is the default one, with email addresses hashed or redacted.
func policy(emailAction string) string {
	p := engine.DefaultPolicy()
	for i := range p.PIIRules {
		if p.PIIRules[i].Type == engine.PIIEmail {
			p.PIIRules[i].Action = emailAction
		}
	}
	return string(must(yaml.Marshal(p)))
}

// changePolicy tries one that would unmask data, which must not take effect, and then a good one.
func (r *run) changePolicy(context.Context) {
	file := filepath.Join(r.dir, "policy.yaml")
	current := string(must(os.ReadFile(file)))
	next := policy("redact")
	if current == next {
		next = policy("hash")
	}
	outdated := func(want float64) func() bool {
		return func() bool {
			m, err := r.steady.scrape()
			return err == nil && m["vartio_proxy_policy_outdated"] == want
		}
	}
	replaceFile(file, current[:strings.Index(current, "pii_rules:")])
	if !waitUntil(reloadLimit, outdated(1)) {
		r.problem("the proxy didn't notice a policy that stops masking")
	}
	replaceFile(file, next)
	if !waitUntil(reloadLimit, outdated(0)) {
		r.problem("the proxy didn't use the changed policy within %s", reloadLimit)
	}
}

func (r *run) overload(l *load) {
	before, _ := r.steady.scrape()
	l.burst()
	after, err := r.steady.scrape()
	const refused = "vartio_proxy_requests_refused_total"
	if err == nil && after[refused] == before[refused] {
		r.problem("the burst wasn't big enough for the proxy to refuse anything, so it tested nothing")
	}
}
