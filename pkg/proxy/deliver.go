package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
func (s *Server) deliver(ctx context.Context, b batch) error {
	s.metrics.EventsReceived.Add(int64(b.kept + b.dropped))
	s.metrics.EventsDropped.Add(int64(b.dropped))

	if b.kept > 0 && !s.opts.DryRun {
		if err := s.forwardHTTP(ctx, b.payload, b.contentType); err != nil {
			s.metrics.UpstreamErrors.Add(1)
			s.metrics.EventsFailed.Add(int64(b.kept))
			return err
		}
	}

	s.metrics.EventsForwarded.Add(int64(b.kept))
	s.metrics.BytesForwarded.Add(int64(len(b.payload)))
	if saved := b.received - len(b.payload); saved > 0 {
		s.metrics.BytesSaved.Add(int64(saved))
	}
	return nil
}

// upstreamError is a non-2xx response from the upstream.
type upstreamError struct {
	status     int
	retryAfter string
}

func (e *upstreamError) Error() string {
	return fmt.Sprintf("upstream returned HTTP %d", e.status)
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

func (s *Server) forwardHTTP(ctx context.Context, payload []byte, contentType string) error {
	sendBody := payload
	compressed := false
	if s.opts.GzipUpstream && len(payload) >= 512 {
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write(payload); err == nil && gz.Close() == nil {
			sendBody = gzBuf.Bytes()
			compressed = true
		}
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*150) * time.Millisecond):
			}
		}

		s.metrics.UpstreamRequests.Add(1)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.opts.UpstreamURL, bytes.NewReader(sendBody))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", contentType)
		if compressed {
			req.Header.Set("Content-Encoding", "gzip")
		}
		for k, v := range s.opts.Headers {
			req.Header.Set(k, v)
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		ue := &upstreamError{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After")}
		if ue.permanent() {
			return ue
		}
		lastErr = ue
	}
	return lastErr
}
