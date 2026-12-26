package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// batch is one processed request, ready to forward.
type batch struct {
	received    int // Size of the request before filtering, in bytes
	payload     []byte
	contentType string
	kept        int
	dropped     int
}

// deliver forwards a batch and records its outcome. Events count as forwarded only once the upstream accepts them.
// If the upstream took the batch but refused some events, or sent a warning, that is returned to pass on to the client.
func (s *Server) deliver(ctx context.Context, b batch) (*collectorlogspb.ExportLogsPartialSuccess, error) {
	s.metrics.EventsReceived.Add(int64(b.kept + b.dropped))
	s.metrics.EventsDropped.Add(int64(b.dropped))

	size := len(b.payload)
	var partial *collectorlogspb.ExportLogsPartialSuccess
	if b.kept > 0 && !s.opts.DryRun {
		payload := b.payload
		b.payload = nil // Only the compressed copy needs to stay in memory while the upstream answers
		var err error
		if partial, err = s.forwardHTTP(ctx, payload, b.contentType); err != nil {
			s.metrics.UpstreamErrors.Add(1)
			s.metrics.EventsFailed.Add(int64(b.kept))
			if ctx.Err() == nil { // Otherwise the client gave up, which says nothing about the upstream
				s.log.upstreamFailed(err)
			}
			return nil, err
		}
		s.log.upstreamWorked()
	}

	rejected := int64(0)
	if partial != nil {
		rejected = min(max(partial.RejectedLogRecords, 0), int64(b.kept))
		partial.RejectedLogRecords = rejected
	}
	s.metrics.EventsFailed.Add(rejected)
	if rejected > 0 {
		s.log.repeated("upstream rejected some logs; the reason was passed on to the client", rejected)
	}
	s.metrics.EventsForwarded.Add(int64(b.kept) - rejected)
	s.metrics.BytesForwarded.Add(int64(size))
	if saved := b.received - size; saved > 0 {
		s.metrics.BytesSaved.Add(int64(saved))
	}
	return partial, nil
}

// upstreamError is a non-2xx response from the upstream.
type upstreamError struct {
	status     int
	retryAfter string
	redirect   string // Host that a 3xx response points to
}

func (e *upstreamError) Error() string {
	if e.redirected() {
		return fmt.Sprintf("upstream returned HTTP %d, a redirect to %q; set --upstream to the final address", e.status, e.redirect)
	}
	return fmt.Sprintf("upstream returned HTTP %d", e.status)
}

func (e *upstreamError) redirected() bool {
	return e.status >= 300 && e.status < 400
}

// permanent reports whether sending the same request again would fail the same way.
func (e *upstreamError) permanent() bool {
	return e.status >= 400 && e.status < 500 &&
		e.status != http.StatusTooManyRequests && e.status != http.StatusRequestTimeout
}

// writeHTTPError maps a forwarding error to a response OTLP clients act on correctly: they retry
// 429/502/503/504 and give up on anything else.
func writeHTTPError(w http.ResponseWriter, err error) {
	code := http.StatusBadGateway
	var ue *upstreamError
	if errors.As(err, &ue) {
		if ue.permanent() || ue.status == http.StatusTooManyRequests || ue.status == http.StatusServiceUnavailable {
			code = ue.status
		}
		if ue.retryAfter != "" {
			w.Header().Set("Retry-After", ue.retryAfter)
		}
	}
	http.Error(w, "upstream error: "+err.Error(), code)
}

// grpcError is writeHTTPError for gRPC. A plain error would become codes.Unknown, which OTLP clients never
// retry, so a brief upstream outage would lose logs.
func grpcError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	code := codes.Unavailable
	var ue *upstreamError
	if errors.As(err, &ue) && ue.permanent() {
		switch ue.status {
		case http.StatusUnauthorized:
			code = codes.Unauthenticated
		case http.StatusForbidden:
			code = codes.PermissionDenied
		default:
			code = codes.InvalidArgument
		}
	}
	return status.Error(code, err.Error())
}

const maxIdleUpstreamConns = 256

// newUpstreamClient returns a client that doesn't follow redirects. Following one would turn the POST into a GET without
// the logs, take any 200 for success, and send the API key headers to the new address.
func newUpstreamClient(timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The default keeps two idle connections, so under load nearly every batch would open a new one
	transport.MaxIdleConns = maxIdleUpstreamConns
	transport.MaxIdleConnsPerHost = maxIdleUpstreamConns
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// withoutURL drops the address from an HTTP client error, as it may hold an API key and the error goes to clients.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// maxUpstreamResponse is how much of a response is read. OTLP responses are far smaller.
const maxUpstreamResponse = 64 << 10

// partialSuccess returns what an OTLP upstream said about a batch it accepted, or nil if it had nothing to report.
func partialSuccess(contentType string, body []byte) *collectorlogspb.ExportLogsPartialSuccess {
	var resp collectorlogspb.ExportLogsServiceResponse
	var err error
	if isProtobuf(contentType) {
		err = proto.Unmarshal(body, &resp)
	} else {
		err = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(body, &resp)
	}
	p := resp.GetPartialSuccess()
	if err != nil || p.GetRejectedLogRecords() == 0 && p.GetErrorMessage() == "" {
		return nil // Upstreams that don't speak OTLP answer in their own way
	}
	return p
}

// gzipWriters saves allocating most of a megabyte for every batch.
var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

func (s *Server) forwardHTTP(ctx context.Context, payload []byte, contentType string) (*collectorlogspb.ExportLogsPartialSuccess, error) {
	sendBody := payload
	compressed := false
	if s.opts.GzipUpstream && len(payload) >= 512 {
		var gzBuf bytes.Buffer
		gz := gzipWriters.Get().(*gzip.Writer)
		gz.Reset(&gzBuf)
		if _, err := gz.Write(payload); err == nil && gz.Close() == nil {
			sendBody = gzBuf.Bytes()
			compressed = true
		}
		gzipWriters.Put(gz)
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt*150) * time.Millisecond):
			}
		}

		s.metrics.UpstreamRequests.Add(1)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.opts.UpstreamURL, bytes.NewReader(sendBody))
		if err != nil {
			return nil, withoutURL(err)
		}
		req.Header.Set("Content-Type", contentType)
		if compressed {
			req.Header.Set("Content-Encoding", "gzip")
		}
		for k, v := range s.opts.Headers {
			req.Header.Set(k, v)
		}

		start := time.Now()
		resp, err := s.httpClient.Do(req)
		if err != nil {
			observeSince(s.metrics.UpstreamTime, start)
			lastErr = withoutURL(err)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResponse))
		_ = resp.Body.Close()
		observeSince(s.metrics.UpstreamTime, start)

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return partialSuccess(resp.Header.Get("Content-Type"), body), nil
		}
		ue := &upstreamError{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
		if loc, err := resp.Location(); err == nil {
			ue.redirect = loc.Host
		}
		if ue.permanent() || ue.redirected() {
			return nil, ue
		}
		lastErr = ue
	}
	return nil, lastErr
}
