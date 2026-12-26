package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	collectorlogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	tokenA = "example-token-aaaaaaaa"
	tokenB = "example-token-bbbbbbbb"
)

// authority signs certificates for tests.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthority(t *testing.T, name string) authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return authority{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue returns a certificate for 127.0.0.1 and its key, both in PEM format.
func (a authority) issue(t *testing.T, name string, usage x509.ExtKeyUsage, expires time.Time) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, k.Public(), a.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func (a authority) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.cert)
	return p
}

func writeFiles(t *testing.T, files map[string][]byte) {
	t.Helper()
	for path, data := range files {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// startAccessProxy runs a dry-run proxy with opts on both listeners and returns its log and their addresses.
func startAccessProxy(t *testing.T, opts Options) (s *Server, out *logBuffer, httpAddr, grpcAddr string) {
	t.Helper()
	out = &logBuffer{}
	opts.DryRun, opts.LogOutput = true, out
	s, err := NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := s.log.newServer(s.newIngestMux())
	httpSrv.TLSConfig = s.tlsConfig("h2", "http/1.1")
	var addrs []string
	for _, srv := range []*http.Server{httpSrv, s.newGRPCServer()} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = serve(srv, ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		addrs = append(addrs, ln.Addr().String())
	}
	return s, out, addrs[0], addrs[1]
}

func httpClient(t *testing.T, config *tls.Config, http2 bool) *http.Client {
	tr := &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: http2}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

// send posts one event and returns the status and protocol, or an error if there was no answer.
func send(c *http.Client, url, authorization string) (int, string, error) {
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"message":"hello"}`))
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Proto, nil
}

func sendGRPC(t *testing.T, addr string, creds credentials.TransportCredentials, authorization string) codes.Code {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if authorization != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization)
	}
	_, err = collectorlogspb.NewLogsServiceClient(conn).Export(ctx, otlpRequest("hello"))
	return status.Code(err)
}

func TestClientTokens(t *testing.T) {
	s, out, httpAddr, grpcAddr := startAccessProxy(t, Options{ClientTokens: "# checkout\n" + tokenA + "\n\n" + tokenB + "\r\n"})
	c := httpClient(t, nil, false)

	refused := int64(0)
	for _, tc := range []struct {
		authorization string
		ok            bool
	}{
		{"Bearer " + tokenA, true},
		{"bearer " + tokenB, true},
		{"", false},
		{"Bearer", false},
		{"Bearer ", false},
		{"Bearer " + tokenA[:len(tokenA)-1], false},
		{"Bearer " + tokenA + "x", false},
		{"Bearer # checkout", false},
		{"Basic " + tokenA, false},
		{tokenA, false},
	} {
		wantHTTP, wantGRPC := http.StatusOK, codes.OK
		if !tc.ok {
			wantHTTP, wantGRPC = http.StatusUnauthorized, codes.Unauthenticated
			refused += 3
		}
		for _, path := range []string{"/v1/logs", "/"} {
			if got, _, err := send(c, "http://"+httpAddr+path, tc.authorization); err != nil || got != wantHTTP {
				t.Errorf("HTTP %s with %q: got %d, %v; want %d", path, tc.authorization, got, err, wantHTTP)
			}
		}
		if got := sendGRPC(t, grpcAddr, insecure.NewCredentials(), tc.authorization); got != wantGRPC {
			t.Errorf("gRPC with %q: got %s, want %s", tc.authorization, got, wantGRPC)
		}
	}
	if got := s.metrics.AuthFailures.Load(); got != refused {
		t.Errorf("counted %d refusals, want %d", got, refused)
	}
	if got := s.metrics.EventsReceived.Load(); got != 6 {
		t.Errorf("took %d events, want only the 6 with a valid token", got)
	}
	if log := out.String(); strings.Count(log, msgUnauthorized) != 1 || strings.Contains(log, "example-token") {
		t.Errorf("want one warning, without a token in it, got:\n%s", log)
	}

	for _, path := range []string{"/healthz", "/readyz"} {
		resp, err := c.Get("http://" + httpAddr + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("%s needs a token: %v, %v", path, resp, err)
		}
	}
}

func TestRefusedRequestsAreNotRead(t *testing.T) {
	s, _, httpAddr, _ := startAccessProxy(t, Options{ClientTokens: tokenA})
	conn, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The body never arrives, so an answer shows that the proxy didn't wait for it
	_, _ = io.WriteString(conn, "POST /v1/logs HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	answer := make([]byte, 12)
	if _, err := io.ReadFull(conn, answer); err != nil || string(answer) != "HTTP/1.1 401" {
		t.Errorf("got %q, %v", answer, err)
	}
	if used := s.inFlight.used.Load(); used != 0 {
		t.Errorf("a refused request holds %d bytes", used)
	}
}

func TestBadClientTokensAreRefused(t *testing.T) {
	for name, tokens := range map[string]string{
		"none":     "# nothing\n\n",
		"short":    tokenA + "\nhunter2",
		"scheme":   "Bearer " + tokenA,
		"two":      tokenA + " " + tokenB,
		"nonASCII": tokenA + "é",
	} {
		_, err := NewServer(Options{DryRun: true, ClientTokens: tokens})
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "example-token") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error shows a token: %v", name, err)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := NewServer(Options{DryRun: true, ClientTokensFile: missing, ClientTokens: tokenA}); err == nil {
		t.Error("started without the tokens file")
	}
}

func TestTLSAndClientCertificates(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, caFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	serverCA, clientCA, otherCA := newAuthority(t, "server CA"), newAuthority(t, "client CA"), newAuthority(t, "client CA")
	soon := time.Now().Add(time.Hour)
	cert, key := serverCA.issue(t, "proxy", x509.ExtKeyUsageServerAuth, soon)
	writeFiles(t, map[string][]byte{certFile: cert, keyFile: key, caFile: clientCA.pem})

	clientCert := func(a authority, usage x509.ExtKeyUsage, expires time.Time) []tls.Certificate {
		pair, err := tls.X509KeyPair(a.issue(t, "client", usage, expires))
		if err != nil {
			t.Fatal(err)
		}
		return []tls.Certificate{pair}
	}
	clients := map[string]struct {
		certs []tls.Certificate
		ok    bool
	}{
		"trusted":      {clientCert(clientCA, x509.ExtKeyUsageClientAuth, soon), true},
		"none":         {nil, false},
		"other signer": {clientCert(otherCA, x509.ExtKeyUsageClientAuth, soon), false},
		"expired":      {clientCert(clientCA, x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Hour)), false},
		"for servers":  {clientCert(clientCA, x509.ExtKeyUsageServerAuth, soon), false},
	}

	for _, mutual := range []bool{false, true} {
		opts := Options{TLSCertFile: certFile, TLSKeyFile: keyFile}
		if mutual {
			opts.ClientCAFile = caFile
		}
		s, out, httpAddr, grpcAddr := startAccessProxy(t, opts)
		for name, client := range clients {
			ok := client.ok || !mutual
			// Always offers its certificate, even if the server's hints say that it won't be accepted
			config := &tls.Config{RootCAs: serverCA.pool(), GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if len(client.certs) == 0 {
					return &tls.Certificate{}, nil
				}
				return &client.certs[0], nil
			}}
			for _, http2 := range []bool{false, true} {
				got, proto, err := send(httpClient(t, config.Clone(), http2), "https://"+httpAddr+"/v1/logs", "")
				if ok && (err != nil || got != http.StatusOK || (proto == "HTTP/2.0") != http2) {
					t.Errorf("mutual %v, %s, HTTP/2 %v: got %d over %s, %v", mutual, name, http2, got, proto, err)
				}
				if !ok && err == nil {
					t.Errorf("mutual %v, %s, HTTP/2 %v: got an answer, %d", mutual, name, http2, got)
				}
			}
			want := codes.OK
			if !ok {
				want = codes.Unavailable // Which clients retry, so logs wait for the certificate to be fixed
			}
			if got := sendGRPC(t, grpcAddr, credentials.NewTLS(config.Clone()), ""); got != want {
				t.Errorf("mutual %v, %s, gRPC: got %s, want %s", mutual, name, got, want)
			}
		}

		// Without TLS, nothing gets in
		if got, _, err := send(httpClient(t, nil, false), "http://"+httpAddr+"/v1/logs", ""); err == nil && got != http.StatusBadRequest {
			t.Errorf("plain HTTP: got %d", got)
		}
		if got := sendGRPC(t, grpcAddr, insecure.NewCredentials(), ""); got != codes.Unavailable {
			t.Errorf("plain gRPC: got %s", got)
		}
		old := &tls.Config{RootCAs: serverCA.pool(), MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10}
		if _, _, err := send(httpClient(t, old, false), "https://"+httpAddr+"/v1/logs", ""); err == nil {
			t.Error("accepted TLS 1.1")
		}

		waitFor(t, "failed connections to be counted", func() bool { return s.metrics.TLSErrors.Load() > 0 })
		if n := strings.Count(out.String(), "clients failed to connect over TLS"); n != 1 {
			t.Errorf("logged %d warnings about TLS, want 1:\n%s", n, out)
		}
	}
}

func TestResumedSessionsNeedATrustedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, caFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	oldCA, newCA := newAuthority(t, "old CA"), newAuthority(t, "new CA")
	cert, key := oldCA.issue(t, "proxy", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	writeFiles(t, map[string][]byte{certFile: cert, keyFile: key, caFile: oldCA.pem})
	s, _, httpAddr, _ := startAccessProxy(t, Options{TLSCertFile: certFile, TLSKeyFile: keyFile, ClientCAFile: caFile})

	pair, err := tls.X509KeyPair(oldCA.issue(t, "client", x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		if err := s.useTLS([][]byte{cert, key, oldCA.pem}); err != nil {
			t.Fatal(err)
		}
		// Not checking the server's certificate makes the client offer its earlier session whatever has changed
		config := &tls.Config{InsecureSkipVerify: true, MaxVersion: version, Certificates: []tls.Certificate{pair}, ClientSessionCache: tls.NewLRUClientSessionCache(8)}
		url := "https://" + httpAddr + "/"
		for range 2 {
			if got, _, err := send(httpClient(t, config, false), url, ""); got != http.StatusOK {
				t.Fatal(got, err)
			}
		}
		if err := s.useTLS([][]byte{cert, key, newCA.pem}); err != nil {
			t.Fatal(err)
		}
		if got, _, err := send(httpClient(t, config, false), url, ""); err == nil {
			t.Errorf("%s: a session from before the change still works: %d", tls.VersionName(version), got)
		}
	}
}

func TestPortChecksAreNotTLSErrors(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	cert, key := newAuthority(t, "CA").issue(t, "proxy", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	writeFiles(t, map[string][]byte{certFile: cert, keyFile: key})
	s, out, httpAddr, _ := startAccessProxy(t, Options{TLSCertFile: certFile, TLSKeyFile: keyFile})
	conn, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	time.Sleep(50 * time.Millisecond)
	if out.String() != "" || s.metrics.TLSErrors.Load() != 0 {
		t.Errorf("counted %d errors and logged %q", s.metrics.TLSErrors.Load(), out)
	}
}

func TestTLSOptionsMustFitTogether(t *testing.T) {
	dir := t.TempDir()
	ca := newAuthority(t, "CA")
	path := func(name string) string { return filepath.Join(dir, name) }
	cert, key := ca.issue(t, "proxy", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	_, otherKey := ca.issue(t, "other", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	writeFiles(t, map[string][]byte{path("crt"): cert, path("key"): key, path("other"): otherKey, path("junk"): []byte("junk")})
	for name, opts := range map[string]Options{
		"no key":        {TLSCertFile: path("crt")},
		"no cert":       {TLSKeyFile: path("key")},
		"only a CA":     {ClientCAFile: path("crt")},
		"wrong key":     {TLSCertFile: path("crt"), TLSKeyFile: path("other")},
		"missing file":  {TLSCertFile: path("crt"), TLSKeyFile: path("missing")},
		"CA isn't PEM":  {TLSCertFile: path("crt"), TLSKeyFile: path("key"), ClientCAFile: path("junk")},
		"key in the CA": {TLSCertFile: path("crt"), TLSKeyFile: path("key"), ClientCAFile: path("key")},
	} {
		opts.DryRun = true
		if _, err := NewServer(opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCertificatesAndTokensAreReloaded(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, caFile, tokensFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt"), filepath.Join(dir, "tokens")
	oldCA, newCA := newAuthority(t, "old CA"), newAuthority(t, "new CA")
	soon, later := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	cert, key := oldCA.issue(t, "proxy", x509.ExtKeyUsageServerAuth, soon)
	writeFiles(t, map[string][]byte{certFile: cert, keyFile: key, caFile: oldCA.pem, tokensFile: []byte(tokenA)})

	s, out, httpAddr, grpcAddr := startAccessProxy(t, Options{TLSCertFile: certFile, TLSKeyFile: keyFile, ClientCAFile: caFile, ClientTokensFile: tokensFile})
	s.reloadInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	for _, w := range s.watched {
		go func() { s.reload(ctx, w); done <- struct{}{} }()
	}
	defer func() {
		cancel()
		for range s.watched {
			<-done
		}
	}()

	client := func(a authority) *tls.Config {
		pair, err := tls.X509KeyPair(a.issue(t, "client", x509.ExtKeyUsageClientAuth, later))
		if err != nil {
			t.Fatal(err)
		}
		// The cache lets sessions be resumed, which must not get around the check of the client's certificate
		return &tls.Config{RootCAs: a.pool(), Certificates: []tls.Certificate{pair}, ClientSessionCache: tls.NewLRUClientSessionCache(8)}
	}
	works := func(config *tls.Config, token string) bool {
		got, _, err := send(httpClient(t, config, true), "https://"+httpAddr+"/v1/logs", "Bearer "+token)
		viaGRPC := sendGRPC(t, grpcAddr, credentials.NewTLS(config.Clone()), "Bearer "+token)
		if (err == nil && got == http.StatusOK) != (viaGRPC == codes.OK) {
			t.Errorf("HTTP says %d, %v but gRPC says %s", got, err, viaGRPC)
		}
		return viaGRPC == codes.OK
	}
	oldClient, newClient := client(oldCA), client(newCA)
	if !works(oldClient, tokenA) || works(oldClient, tokenB) {
		t.Fatal("wrong clients at the start")
	}
	open := httpClient(t, oldClient.Clone(), true) // Stays connected throughout
	if got, _, err := send(open, "https://"+httpAddr+"/", "Bearer "+tokenA); got != http.StatusOK {
		t.Fatal(got, err)
	}

	// Tokens apply to the next request, including on connections that are already open
	writeFiles(t, map[string][]byte{tokensFile: []byte(tokenB)})
	waitFor(t, "the new token", func() bool { return strings.Contains(out.String(), "now using the changed client tokens file") })
	if works(oldClient, tokenA) || !works(oldClient, tokenB) {
		t.Error("the old token still works, or the new one doesn't")
	}
	if got, _, _ := send(open, "https://"+httpAddr+"/", "Bearer "+tokenA); got != http.StatusUnauthorized {
		t.Errorf("an open connection can still use the old token: %d", got)
	}

	// An emptied file must not open the proxy to everyone, or shut everyone out
	writeFiles(t, map[string][]byte{tokensFile: nil})
	waitFor(t, "the empty file to be refused", func() bool { return s.metrics.TokensOutdated.Load() == 1 })
	if works(oldClient, "") || !works(oldClient, tokenB) {
		t.Error("an empty tokens file changed who gets in")
	}

	// A certificate without its new key can't be used yet
	newCert, newKey := newCA.issue(t, "proxy", x509.ExtKeyUsageServerAuth, later)
	writeFiles(t, map[string][]byte{certFile: newCert})
	waitFor(t, "half a renewal to be refused", func() bool { return s.metrics.TLSOutdated.Load() == 1 })
	if !works(oldClient, tokenB) {
		t.Error("half a renewal broke TLS")
	}
	writeFiles(t, map[string][]byte{keyFile: newKey, caFile: newCA.pem})
	waitFor(t, "the renewal", func() bool { return s.metrics.TLSOutdated.Load() == 0 && s.metrics.certExpiry.Load() == later.Unix() })
	oldClient.RootCAs = newCA.pool() // So that only the client's own certificate is in question
	waitFor(t, "the new authority", func() bool { return works(newClient, tokenB) })
	if works(oldClient, tokenB) {
		t.Error("a client of the old authority can still connect")
	}
	if got, _, err := send(open, "https://"+httpAddr+"/", "Bearer "+tokenB); got != http.StatusOK {
		t.Errorf("the renewal broke an open connection: %d, %v", got, err)
	}
	if strings.Contains(out.String(), "example-token") || strings.Contains(out.String(), "PRIVATE") {
		t.Errorf("the log shows a secret:\n%s", out)
	}
}

func TestWarnsAboutOpenAccess(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	ca := newAuthority(t, "CA")
	cert, key := ca.issue(t, "proxy", x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	writeFiles(t, map[string][]byte{certFile: cert, keyFile: key})
	const open, plain = "anyone who can reach", "aren't encrypted"
	for _, tc := range []struct {
		opts Options
		want []string
	}{
		{Options{ListenHTTP: "127.0.0.1:4318", ListenGRPC: "localhost:4317"}, nil},
		{Options{ListenHTTP: "[::1]:4318", ListenGRPC: "0"}, nil},
		{Options{ListenHTTP: "0.0.0.0:4318"}, []string{open, plain}},
		{Options{ListenHTTP: "127.0.0.1:4318", ListenGRPC: ":4317"}, []string{open, plain}},
		{Options{ListenHTTP: "vartio.internal:4318"}, []string{open, plain}},
		{Options{ListenHTTP: ":4318", ClientTokens: tokenA}, []string{plain}},
		{Options{ListenHTTP: ":4318", TLSCertFile: certFile, TLSKeyFile: keyFile}, []string{open}},
		{Options{ListenHTTP: ":4318", TLSCertFile: certFile, TLSKeyFile: keyFile, ClientTokens: tokenA}, nil},
		{Options{ListenHTTP: ":4318", TLSCertFile: certFile, TLSKeyFile: keyFile, ClientCAFile: certFile}, nil},
	} {
		var out bytes.Buffer
		tc.opts.DryRun, tc.opts.LogOutput = true, &out
		s, err := NewServer(tc.opts)
		if err != nil {
			t.Fatal(err)
		}
		s.warnAboutAccess()
		for _, warning := range []string{open, plain} {
			want := false
			for _, w := range tc.want {
				want = want || w == warning
			}
			if strings.Contains(out.String(), warning) != want {
				t.Errorf("%s, %s: want %q %v, got %q", tc.opts.ListenHTTP, tc.opts.ListenGRPC, warning, want, out.String())
			}
		}
	}
}
