// Package ingest holds the request handling shared by the tap and proxy HTTP listeners.
package ingest

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// MaxBodyBytes caps a request body, both as sent and after decompression.
const MaxBodyBytes = 10 << 20

// ErrBodyTooLarge reports a body over MaxBodyBytes. Such a body is refused whole: processing the part that
// fits would lose the rest while telling the client that everything arrived.
var ErrBodyTooLarge = fmt.Errorf("request body exceeds %d MiB; send smaller batches", MaxBodyBytes>>20)

// ReadBody reads a request body, decompressing gzip.
func ReadBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	var reader io.Reader = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body: %w", err)
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	}
	data, err := io.ReadAll(io.LimitReader(reader, MaxBodyBytes+1))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) || len(data) > MaxBodyBytes {
		return nil, ErrBodyTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	return data, nil
}

// StatusCode returns the HTTP status for an error from ReadBody.
func StatusCode(err error) int {
	if errors.Is(err, ErrBodyTooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}
