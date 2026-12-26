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

// meteredReader reports how much is read, and stops with the error that grow returns, if any.
type meteredReader struct {
	io.Reader
	grow func(n int) error
}

func (m meteredReader) Read(p []byte) (int, error) {
	n, err := m.Reader.Read(p)
	if n > 0 {
		if growErr := m.grow(n); growErr != nil {
			return 0, growErr
		}
	}
	return n, err
}

// ReadBody reads a request body, decompressing gzip. If grow isn't nil, it's called with the size of each piece read, and
// can stop the reading by returning an error.
func ReadBody(w http.ResponseWriter, r *http.Request, grow func(n int) error) ([]byte, error) {
	compressed := strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip")
	return ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes), compressed, grow)
}

// ReadAll is ReadBody for a body, gzipped or not, that comes from reader.
func ReadAll(reader io.Reader, gzipped bool, grow func(n int) error) ([]byte, error) {
	if gzipped {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return nil, fmt.Errorf("invalid gzip body: %w", err)
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	}
	if grow != nil {
		reader = meteredReader{reader, grow}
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
