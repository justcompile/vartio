package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	upstreamKey = "example-upstream-key"
)

func (r *run) address(i int) string { return "127.0.0.1:" + strconv.Itoa(r.port+i) }

// collectorAddrs are where the Collector listens. What arrives at the first goes on to the steady proxy over gRPC, and at
// the second to the restarted proxy over HTTP.
func (r *run) collectorAddrs() []string { return []string{r.address(1), r.address(2)} }

var (
	childrenMu sync.Mutex
	children   []*os.Process
)

// killAll stops every program that was started, for when the test can't go on.
func killAll() {
	childrenMu.Lock()
	defer childrenMu.Unlock()
	for _, p := range children {
		_ = p.Kill()
	}
}

// process is a program that must run until it's told to stop.
type process struct {
	r        *run
	name     string
	cmd      *exec.Cmd
	stopping atomic.Bool
	exited   chan error
}

func (r *run) startProcess(name, path string, env []string, args ...string) *process {
	log := must(os.OpenFile(filepath.Join(r.dir, name+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644))
	p := &process{r: r, name: name, cmd: exec.Command(path, args...), exited: make(chan error, 1)}
	p.cmd.Env = append(os.Environ(), env...)
	p.cmd.Stdout, p.cmd.Stderr = log, log
	check(p.cmd.Start())
	childrenMu.Lock()
	children = append(children, p.cmd.Process)
	childrenMu.Unlock()
	go func() {
		err := p.cmd.Wait()
		_ = log.Close()
		if !p.stopping.Load() {
			r.problem("%s stopped by itself: %v", name, err)
		}
		p.exited <- err
	}()
	return p
}

// stop sends a signal and waits for the program to end.
func (p *process) stop(sig syscall.Signal) {
	p.stopping.Store(true)
	_ = p.cmd.Process.Signal(sig)
	select {
	case err := <-p.exited:
		if sig != syscall.SIGKILL && err != nil && p.name != "collector" {
			p.r.problem("%s didn't shut down cleanly: %v", p.name, err)
		}
	case <-time.After(40 * time.Second):
		p.r.problem("%s didn't stop within 40s", p.name)
		_ = p.cmd.Process.Kill()
		<-p.exited
	}
}

type proxy struct {
	*process
	r                         *run
	name, path                string
	http, grpc, metrics, logs string
}

func newProxy(r *run, name, path string, port int) *proxy {
	addr := func(i int) string { return "127.0.0.1:" + strconv.Itoa(port+i) }
	return &proxy{r: r, name: name, path: path, http: addr(0), grpc: addr(1), metrics: addr(2), logs: filepath.Join(r.dir, name+".log")}
}

func (p *proxy) start() {
	file := func(name string) string { return filepath.Join(p.r.dir, name) }
	p.process = p.r.startProcess(p.name, p.path, []string{"VARTIO_HEADERS=Api-Key=" + upstreamKey}, "proxy",
		"--upstream", p.r.upstream.url, "--policy", file("policy.yaml"), "--log-format", "json",
		"--listen-http", p.http, "--listen-grpc", p.grpc, "--metrics-addr", p.metrics,
		"--tls-cert-file", file("tls.crt"), "--tls-key-file", file("tls.key"), "--client-tokens-file", file("tokens"))
	if !waitUntil(20*time.Second, func() bool {
		resp, err := http.Get("http://" + p.metrics + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil && resp.StatusCode == http.StatusOK
	}) {
		p.r.problem("the %s proxy didn't start; see %s", p.name, p.logs)
	}
}

// logged counts the lines in the proxy's log that contain text.
func (p *proxy) logged(text string) int {
	raw, _ := os.ReadFile(p.logs)
	return bytes.Count(raw, []byte(text))
}

// scrape returns the proxy's metrics by series.
func (p *proxy) scrape() (map[string]float64, error) {
	resp, err := http.Get("http://" + p.metrics + "/metrics")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := map[string]float64{}
	lines := bufio.NewScanner(resp.Body)
	for lines.Scan() {
		if series, value, ok := strings.Cut(lines.Text(), " "); ok && series != "#" {
			out[series], _ = strconv.ParseFloat(value, 64)
		}
	}
	return out, lines.Err()
}

// sample is what the proxy uses at one moment.
type sample struct {
	at                           time.Time
	rss, heap, goroutines, files float64
}

func (p *proxy) sample() (sample, error) {
	m, err := p.scrape()
	return sample{time.Now(), m["process_resident_memory_bytes"], m["go_memstats_heap_inuse_bytes"], m["go_goroutines"], m["process_open_fds"]}, err
}

func startCollector(r *run, path string) *process {
	exporter := func(name, endpoint string) string {
		return fmt.Sprintf(`
  %s:
    endpoint: %s
    timeout: 30s
    auth: {authenticator: bearertokenauth}
    tls: {ca_file: %s}
    retry_on_failure: {initial_interval: 500ms, max_interval: 5s, max_elapsed_time: 0s}
    sending_queue:
      sizer: items
      queue_size: 1000000
      block_on_overflow: true
      batch: {flush_timeout: 200ms, min_size: 500, max_size: 2000}`, name, endpoint, filepath.Join(r.dir, "ca.crt"))
	}
	config := fmt.Sprintf(`receivers:
  otlp/1: {protocols: {grpc: {endpoint: %s}}}
  otlp/2: {protocols: {grpc: {endpoint: %s}}}
extensions:
  bearertokenauth: {filename: %s}
exporters:%s%s
service:
  extensions: [bearertokenauth]
  telemetry: {metrics: {level: none}}
  pipelines:
    logs/1: {receivers: [otlp/1], exporters: [otlp_grpc]}
    logs/2: {receivers: [otlp/2], exporters: [otlp_http]}
`, r.address(1), r.address(2), r.token.clientFile, exporter("otlp_grpc", r.steady.grpc), exporter("otlp_http", "https://"+r.restarted.http))
	file := filepath.Join(r.dir, "collector.yaml")
	check(os.WriteFile(file, []byte(config), 0o600))
	p := r.startProcess("collector", path, nil, "--config", file)
	for _, addr := range r.collectorAddrs() {
		if !waitUntil(30*time.Second, func() bool {
			conn, err := net.Dial("tcp", addr)
			if err == nil {
				_ = conn.Close()
			}
			return err == nil
		}) {
			r.problem("the Collector didn't start; see collector.log")
		}
	}
	return p
}

func waitUntil(limit time.Duration, ok func() bool) bool {
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return ok()
}

// token is the secret that clients send. The proxies and the Collector read it from files.
type token struct {
	value                 atomic.Pointer[string]
	proxyFile, clientFile string
}

func (t *token) init(dir string) {
	t.proxyFile, t.clientFile = filepath.Join(dir, "tokens"), filepath.Join(dir, "client-token")
	first := newToken()
	replaceFile(t.proxyFile, first)
	t.use(first)
}

func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (t *token) current() string { return *t.value.Load() }

func (t *token) use(value string) {
	replaceFile(t.clientFile, value)
	t.value.Store(&value)
}

// replaceFile changes a file in one step, so that nobody reads half of it.
func replaceFile(path, content string) {
	check(os.WriteFile(path+".new", []byte(content), 0o600))
	check(os.Rename(path+".new", path))
}

// pki issues the proxies' certificates.
type pki struct {
	dir     string
	key     *ecdsa.PrivateKey
	ca      *x509.Certificate
	pool    *x509.CertPool
	renewed int64
}

func newPKI(dir string) *pki {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "long test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 7), KeyUsage: x509.KeyUsageCertSign,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))
	p := &pki{dir: dir, key: key, ca: must(x509.ParseCertificate(der)), pool: x509.NewCertPool()}
	p.pool.AddCert(p.ca)
	replaceFile(filepath.Join(dir, "ca.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	p.renew()
	return p
}

// renew replaces the proxies' certificate and returns when the new one expires, which tells it from the others.
func (p *pki) renew() time.Time {
	p.renewed++
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	expires := time.Now().Add(24*time.Hour + time.Duration(p.renewed)*time.Minute).Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1 + p.renewed), Subject: pkix.Name{CommonName: "vartio"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, p.ca, key.Public(), p.key))
	replaceFile(filepath.Join(p.dir, "tls.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	replaceFile(filepath.Join(p.dir, "tls.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})))
	return expires
}
