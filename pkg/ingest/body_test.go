package ingest

import (
	"bytes"
	"compress/gzip"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"
)

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadBodyLimits(t *testing.T) {
	atLimit := bytes.Repeat([]byte("a"), MaxBodyBytes)
	overLimit := append(bytes.Clone(atLimit), 'a')
	random := make([]byte, MaxBodyBytes+1024) // incompressible, so over the limit even while gzipped
	rand.New(rand.NewSource(1)).Read(random)

	for _, c := range []struct {
		name     string
		body     []byte
		encoding string
		want     int // 0 = accepted
		wantLen  int
	}{
		{"small", []byte("hello"), "", 0, 5},
		{"at limit", atLimit, "", 0, MaxBodyBytes},
		{"one byte over", overLimit, "", http.StatusRequestEntityTooLarge, 0},
		{"gzip at limit", gzipped(t, atLimit), "gzip", 0, MaxBodyBytes},
		{"gzip expands past limit", gzipped(t, overLimit), "gzip", http.StatusRequestEntityTooLarge, 0},
		{"gzip itself past limit", gzipped(t, random), "gzip", http.StatusRequestEntityTooLarge, 0},
		{"not gzip", []byte("hello"), "gzip", http.StatusBadRequest, 0},
		{"truncated gzip", gzipped(t, []byte("hello"))[:15], "gzip", http.StatusBadRequest, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(c.body))
			r.Header.Set("Content-Encoding", c.encoding)
			got, err := ReadBody(httptest.NewRecorder(), r, nil)
			switch {
			case c.want == 0 && (err != nil || len(got) != c.wantLen):
				t.Fatalf("got %d bytes, err=%v; want %d bytes", len(got), err, c.wantLen)
			case c.want != 0 && (err == nil || StatusCode(err) != c.want):
				t.Fatalf("err=%v, want status %d", err, c.want)
			}
		})
	}
}
