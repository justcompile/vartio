package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	batchSize = 100
	idField   = "longrun_id"
	password  = "example-password-longrun"
)

// Personal data that every ordinary event holds. None of it may reach the upstream.
var personalData = []string{"@nordic.fi", "131052-308T", "FI2112345600000785", "84.23.17.9", password}

// isNoise says whether the policy drops an event. Its number decides what an event holds.
func isNoise(id int64) bool { return id%10 < 3 }

func content(id int64) (level, message string) {
	switch id % 10 {
	case 0, 1:
		return "INFO", "GET /healthz HTTP/1.1 200 OK kube-probe/1.30"
	case 2:
		return "DEBUG", "cache miss for session in region eu-north"
	case 3: // Noise, except that it's an error, so it must be kept
		return "ERROR", "GET /healthz HTTP/1.1 503 upstream database is down"
	}
	return "INFO", fmt.Sprintf("order placed by anna.%d@nordic.fi, HETU 131052-308T, paid from FI2112345600000785 at 84.23.17.9", id)
}

// tracker knows which events were sent and what became of them.
type tracker struct {
	next atomic.Int64

	mu         sync.Mutex
	arrived    bits
	refused    bits // The upstream said that it will never take them
	checked    int64
	duplicates int64
}

type bits []uint64

func (b bits) has(i int64) bool { return i>>6 < int64(len(b)) && b[i>>6]&(1<<(i&63)) != 0 }

func (b *bits) set(i int64) {
	for int64(len(*b)) <= i>>6 {
		*b = append(*b, 0)
	}
	(*b)[i>>6] |= 1 << (i & 63)
}

func (b bits) count(upTo int64) (n int64) {
	for i := range upTo {
		if b.has(i) {
			n++
		}
	}
	return n
}

// take reserves the numbers for a batch and returns the first.
func (t *tracker) take(n int64) int64 { return t.next.Add(n) - n }

func (t *tracker) sent() int64 { return t.next.Load() }

func (t *tracker) arrive(ids []int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range ids {
		if t.arrived.has(id) {
			t.duplicates++
		}
		t.arrived.set(id)
	}
}

func (t *tracker) refuse(ids []int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range ids {
		t.refused.set(id)
	}
}

func (t *tracker) lost(id int64) bool {
	return !isNoise(id) && !t.arrived.has(id) && !t.refused.has(id)
}

// missing counts the events below upTo that should have arrived by now.
func (t *tracker) missing(upTo int64) (n int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := t.checked; id < upTo; id++ {
		if t.lost(id) {
			n++
		} else if n == 0 {
			t.checked = id + 1
		}
	}
	return n
}

func (t *tracker) examples(upTo int64) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for id := t.checked; id < upTo && len(out) < 5; id++ {
		if t.lost(id) {
			out = append(out, fmt.Sprintf("%d (sent by %s)", id, route(id)))
		}
	}
	return strings.Join(out, ", ")
}

// Batches take turns between three ways into the proxies.
const (
	viaGRPC   = iota // Collector, then gRPC to the steady proxy
	viaHTTP          // Collector, then OTLP over HTTP to the restarted proxy
	viaNDJSON        // Straight to either proxy as NDJSON
	routes
)

func route(id int64) string {
	return []string{"the Collector over gRPC", "the Collector over HTTP", "a client as NDJSON"}[id/batchSize%routes]
}

type load struct {
	r       *run
	workers sync.WaitGroup
	direct  *http.Client
	otlp    [2]collectorlogspb.LogsServiceClient
}

func newLoad(r *run) *load {
	l := &load{r: r, direct: r.pki.client(32)}
	for i, addr := range r.collectorAddrs() {
		conn := must(grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials())))
		l.otlp[i] = collectorlogspb.NewLogsServiceClient(conn)
	}
	return l
}

// start sends batches at a steady rate. If a route is stuck, its batches wait, and the rate drops instead of piling up.
func (l *load) start(ctx context.Context, rate int) {
	var queues [routes]chan int64
	for i := range queues {
		queues[i] = make(chan int64)
		for range 16 {
			l.workers.Go(func() {
				for first := range queues[i] {
					l.send(i, first)
				}
			})
		}
	}
	l.workers.Go(func() {
		defer func() {
			for _, q := range queues {
				close(q)
			}
		}()
		tick := time.NewTicker(time.Second * batchSize / time.Duration(rate))
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				first := l.r.events.take(batchSize)
				queues[first/batchSize%routes] <- first
			}
		}
	})
}

// send keeps trying until the batch is accepted or refused for good, as a well-behaved client does.
func (l *load) send(route int, first int64) {
	if route == viaNDJSON {
		to := l.r.steady
		if first/batchSize/routes%2 == 1 {
			to = l.r.restarted
		}
		l.sendNDJSON(l.direct, to, ndjson(first, batchSize, 0))
		return
	}
	req := otlp(first, batchSize)
	for wait := 100 * time.Millisecond; ; wait = min(2*wait, 2*time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		_, err := l.otlp[route].Export(ctx, req)
		cancel()
		if err == nil {
			return
		}
		time.Sleep(wait)
	}
}

func (l *load) sendNDJSON(c *http.Client, to *proxy, body []byte) {
	for wait := 100 * time.Millisecond; ; wait = min(2*wait, 2*time.Second) {
		req := must(http.NewRequest(http.MethodPost, "https://"+to.http+"/v1/logs", bytes.NewReader(body)))
		req.Header.Set("Content-Type", "application/x-ndjson")
		req.Header.Set("Authorization", "Bearer "+l.r.token.current())
		resp, err := c.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch code := resp.StatusCode; {
			case code == http.StatusOK || code == http.StatusBadRequest: // The upstream records what it refuses with a 400
				return
			case code < 500 && code != http.StatusTooManyRequests:
				l.r.problem("the %s proxy answered a client with %d, which makes it give up", to.name, code)
				return
			}
		}
		time.Sleep(wait + rand.N(wait))
	}
}

// wait returns once every batch has been taken, or records a problem if that takes too long.
func (l *load) wait(limit time.Duration) {
	done := make(chan struct{})
	go func() { l.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		l.r.problem("clients still can't deliver their logs %s after the last problem", limit)
	}
}

// burst sends far more than the proxy may hold at once, so it has to tell clients to retry.
func (l *load) burst() {
	const clients, events, padding = 40, 1500, 5000
	c := l.r.pki.client(clients)
	defer c.CloseIdleConnections()
	var wg sync.WaitGroup
	for range clients {
		wg.Go(func() { l.sendNDJSON(c, l.r.steady, ndjson(l.r.events.take(events), events, padding)) })
	}
	wg.Wait()
}

func ndjson(first, n int64, padding int) []byte {
	var b bytes.Buffer
	pad := strings.Repeat("lorem ipsum ", padding/12)
	for id := first; id < first+n; id++ {
		level, message := content(id)
		fmt.Fprintf(&b, `{"service":"checkout","level":%q,"message":%q,"password":%q,%q:%d,"note":%q}`+"\n", level, message, password, idField, id, pad)
	}
	return b.Bytes()
}

func otlp(first, n int64) *collectorlogspb.ExportLogsServiceRequest {
	str := func(s string) *commonpb.AnyValue {
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
	}
	records := make([]*logspb.LogRecord, 0, n)
	for id := first; id < first+n; id++ {
		level, message := content(id)
		records = append(records, &logspb.LogRecord{
			TimeUnixNano: uint64(time.Now().UnixNano()), SeverityText: level, Body: str(message),
			Attributes: []*commonpb.KeyValue{
				{Key: "password", Value: str(password)},
				{Key: idField, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: id}}},
			},
		})
	}
	return &collectorlogspb.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource:  &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{Key: "service.name", Value: str("checkout")}}},
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: records}},
	}}}
}

func (p *pki) client(conns int) *http.Client {
	return &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: p.pool}, MaxIdleConnsPerHost: conns, IdleConnTimeout: 30 * time.Second,
	}}
}
