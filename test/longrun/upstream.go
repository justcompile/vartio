package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

type behaviour int32

const (
	healthy    behaviour = iota
	down                 // Closes every connection
	slow                 // Takes two seconds
	hanging              // Never answers
	overloaded           // Tells everyone to try again later
	flaky                // Fails a third of requests, in several ways
	picky                // Rejects a tenth of the events in each OTLP batch
	refusing             // Refuses every other batch for good
	behaviours
)

// upstream stands in for a log vendor. It notes which events arrive, and checks that they're masked.
type upstream struct {
	r        *run
	url      string
	mode     atomic.Int32
	requests [behaviours]atomic.Int64
	rejected atomic.Int64
}

func newUpstream(r *run) *upstream {
	u := &upstream{r: r}
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	u.url = "http://" + ln.Addr().String() + "/v1/logs"
	go func() { check(http.Serve(ln, u)) }()
	return u
}

func (u *upstream) behave(b behaviour) { u.mode.Store(int32(b)) }

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mode := behaviour(u.mode.Load())
	u.requests[mode].Add(1)
	if r.Header.Get("Api-Key") != upstreamKey {
		u.r.problem("a request reached the upstream without the API key")
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return // The proxy was stopped, or gave up waiting
	}
	body := raw
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err == nil {
			body, err = io.ReadAll(gz)
		}
		if err != nil {
			u.r.problem("the upstream got damaged data: %v", err)
			http.Error(w, "damaged", http.StatusInternalServerError)
			return
		}
	}
	for _, data := range personalData {
		if bytes.Contains(body, []byte(data)) {
			u.r.problem("%q arrived unmasked", data)
		}
	}
	isOTLP := r.Header.Get("Content-Type") == "application/x-protobuf"
	ids, err := readIDs(body, isOTLP)
	if err != nil {
		u.r.problem("the upstream got logs that it can't read: %v", err)
	}
	for _, id := range ids {
		if isNoise(id) {
			u.r.problem("event %d arrived, but the policy drops it", id)
		}
	}

	resp := &collectorlogspb.ExportLogsServiceResponse{}
	switch mode {
	case down:
		hangUp(w)
		return
	case hanging:
		<-r.Context().Done()
		return
	case overloaded:
		if rand.N(2) == 0 {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
		} else {
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
		return
	case slow:
		u.r.events.arrive(ids)
		time.Sleep(2 * time.Second)
		ids = nil
	case flaky:
		switch rand.N(15) {
		case 0:
			hangUp(w)
			return
		case 1: // The proxy can't know that these arrived, so it sends them again
			u.r.events.arrive(ids)
			hangUp(w)
			return
		case 2:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		case 3:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		case 4:
			http.Error(w, "broken", http.StatusInternalServerError)
			return
		}
	case refusing:
		if rand.N(2) == 0 {
			u.r.events.refuse(ids)
			http.Error(w, "refused", http.StatusBadRequest)
			return
		}
	case picky:
		if n := len(ids) / 10; isOTLP && n > 0 {
			u.r.events.refuse(ids[:n])
			u.rejected.Add(int64(n))
			ids = ids[n:]
			resp.PartialSuccess = &collectorlogspb.ExportLogsPartialSuccess{RejectedLogRecords: int64(n), ErrorMessage: "too old"}
		}
	}
	u.r.events.arrive(ids)
	if isOTLP {
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(must(proto.Marshal(resp)))
	}
}

// hangUp closes the connection without an answer.
func hangUp(w http.ResponseWriter) {
	if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
		_ = conn.Close()
	}
}

func readIDs(body []byte, isOTLP bool) (ids []int64, err error) {
	if isOTLP {
		var req collectorlogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		for _, rl := range req.GetResourceLogs() {
			for _, sl := range rl.GetScopeLogs() {
				for _, lr := range sl.GetLogRecords() {
					for _, attr := range lr.GetAttributes() {
						if attr.GetKey() == idField {
							ids = append(ids, attr.GetValue().GetIntValue())
						}
					}
				}
			}
		}
		return ids, nil
	}
	lines := bufio.NewReader(bytes.NewReader(body))
	for {
		line, err := lines.ReadString('\n')
		if line = strings.TrimSpace(line); line != "" {
			var event struct {
				ID *int64 `json:"longrun_id"`
			}
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				return ids, err
			}
			if event.ID != nil {
				ids = append(ids, *event.ID)
			}
		}
		if err != nil {
			return ids, nil
		}
	}
}
