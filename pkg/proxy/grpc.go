package proxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/justcompile/vartio/pkg/ingest"
	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The proxy answers the one gRPC call it offers itself, on Go's HTTP/2 server. The gRPC library reads and decodes a whole
// message before any other code runs, so under load it could use far more memory than the proxy's limit allows.
// The protocol is described at https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md.

const grpcFrameHeader = 5 // One byte that says whether the message is compressed, then its length in four

func (s *Server) newGRPCServer() *http.Server {
	var protocols http.Protocols
	srv := s.log.newServer(http.HandlerFunc(s.handleGRPC))
	srv.TLSConfig = s.tlsConfig("h2")
	protocols.SetHTTP2(srv.TLSConfig != nil)
	protocols.SetUnencryptedHTTP2(srv.TLSConfig == nil)
	srv.Protocols = &protocols
	srv.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: time.Minute, // Notice clients that have gone away
		PingTimeout:     20 * time.Second,
	}
	return srv
}

func (s *Server) handleGRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
		http.Error(w, "this address only takes gRPC", http.StatusUnsupportedMediaType)
		return
	}
	defer func() {
		if reason := recover(); reason != nil {
			s.crashed(reason)
			writeGRPC(w, nil, status.Error(codes.Internal, errCrashed.Error()))
		}
	}()
	if !s.authorized(r) {
		writeGRPC(w, nil, status.Error(codes.Unauthenticated, errUnauthorized.Error()))
		return
	}
	if r.URL.Path != collectorlogspb.LogsService_Export_FullMethodName {
		writeGRPC(w, nil, status.Errorf(codes.Unimplemented, "vartio proxy only accepts logs, not %s", r.URL.Path))
		return
	}
	resp, err := s.export(w, r)
	writeGRPC(w, resp, err)
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) (*collectorlogspb.ExportLogsServiceResponse, error) {
	sh := &share{budget: &s.inFlight}
	defer sh.release()

	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Now().Add(s.readTimeout))
	msg, err := readGRPCMessage(r, sh.grow)
	if err != nil {
		return nil, s.grpcReadError(r, err)
	}
	_ = conn.SetReadDeadline(time.Time{}) // Forwarding may take longer, and a deadline would cut it off
	s.metrics.BytesReceived.Add(int64(len(msg)))

	b, err := s.process(r.Context(), func() (batch, error) { return s.processBody(msg, "application/x-protobuf") })
	if err != nil {
		if r.Context().Err() != nil {
			return nil, status.FromContextError(r.Context().Err()).Err()
		}
		s.log.repeated(msgInvalid, 1)
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	partial, err := s.deliver(r.Context(), b)
	if err != nil {
		return nil, grpcError(r.Context(), err)
	}
	return &collectorlogspb.ExportLogsServiceResponse{PartialSuccess: partial}, nil
}

// readGRPCMessage reads the single message of a request, calling grow with the size of each piece.
func readGRPCMessage(r *http.Request, grow func(int) error) ([]byte, error) {
	var header [grpcFrameHeader]byte
	if _, err := io.ReadFull(r.Body, header[:]); err != nil {
		return nil, err
	}
	size := int64(binary.BigEndian.Uint32(header[1:]))
	if size > ingest.MaxBodyBytes {
		return nil, ingest.ErrBodyTooLarge
	}
	compressed := header[0] == 1
	if encoding := r.Header.Get("Grpc-Encoding"); compressed && encoding != "gzip" {
		return nil, status.Errorf(codes.Unimplemented, "compression %q is not supported; use gzip", encoding)
	}
	msg, err := ingest.ReadAll(io.LimitReader(r.Body, size), compressed, grow)
	if err == nil && !compressed && int64(len(msg)) < size {
		err = io.ErrUnexpectedEOF
	}
	return msg, err
}

// grpcReadError says why a request couldn't be read, with a code that makes clients retry if that could help.
func (s *Server) grpcReadError(r *http.Request, err error) error {
	switch _, isStatus := status.FromError(err); {
	case isStatus:
		return err
	case errors.Is(err, errBusy):
		s.refused()
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, os.ErrDeadlineExceeded):
		s.log.repeated(msgStalled, 1)
		return status.Error(codes.Unavailable, fmt.Sprintf("request took longer than %s to arrive", s.readTimeout))
	case errors.Is(err, ingest.ErrBodyTooLarge):
		s.log.repeated(msgInvalid, 1)
		return status.Error(codes.ResourceExhausted, err.Error())
	case r.Context().Err() != nil:
		return status.FromContextError(r.Context().Err()).Err()
	}
	s.log.repeated(msgInvalid, 1)
	return status.Errorf(codes.InvalidArgument, "read request: %v", err)
}

// writeGRPC answers a request. The status goes in the trailers, after the message.
func writeGRPC(w http.ResponseWriter, resp *collectorlogspb.ExportLogsServiceResponse, err error) {
	var frame []byte
	if err == nil {
		msg, _ := proto.Marshal(resp)
		frame = append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...)
	}
	h := w.Header()
	h.Set("Content-Type", "application/grpc")
	h.Set("Grpc-Accept-Encoding", "gzip")
	h.Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(frame)

	st := status.Convert(err)
	h.Set("Grpc-Status", strconv.Itoa(int(st.Code())))
	if st.Message() != "" {
		h.Set("Grpc-Message", url.PathEscape(st.Message()))
	}
}
