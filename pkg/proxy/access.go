package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const minTokenLength = 16

// clientTokens holds the tokens that clients may use. Keeping hashes means that how long a lookup takes says nothing
// about how close a guess was.
type clientTokens map[[sha256.Size]byte]struct{}

// parseClientTokens reads one token per line, skipping blank lines and # comments. Errors give the line instead of the
// text, as that may be a token.
func parseClientTokens(raw []byte) (clientTokens, error) {
	tokens := clientTokens{}
	for i, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		switch {
		case len(line) == 0 || line[0] == '#':
			continue
		case bytes.ContainsFunc(line, func(r rune) bool { return r <= ' ' || r > '~' }):
			return nil, fmt.Errorf(`client token on line %d has a space or an unusual character (give only the token, without "Bearer")`, i+1)
		case len(line) < minTokenLength:
			return nil, fmt.Errorf("client token on line %d is too short (use at least %d characters)", i+1, minTokenLength)
		}
		tokens[sha256.Sum256(line)] = struct{}{}
	}
	if len(tokens) == 0 {
		return nil, errors.New("there are no client tokens")
	}
	return tokens, nil
}

const msgUnauthorized = "clients sent no token, or a wrong one, and were refused"

// authorized reports whether a request may send logs, and counts it if not.
func (s *Server) authorized(r *http.Request) bool {
	tokens := s.tokens.Load()
	if tokens == nil {
		return true
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(scheme, "Bearer") {
		if _, ok := (*tokens)[sha256.Sum256([]byte(strings.TrimSpace(token)))]; ok {
			return true
		}
	}
	s.metrics.AuthFailures.Add(1)
	s.log.repeated(msgUnauthorized, 1)
	return false
}

// requireToken refuses requests without a valid token before reading their body.
func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, errUnauthorized.Error(), http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

var errUnauthorized = errors.New("a valid client token is required")

// useTLS puts a certificate, its key and optionally the authorities for client certificates into effect for new
// connections. With authorities, clients can't connect without a certificate that one of them signed.
func (s *Server) useTLS(files [][]byte) error {
	cert, err := tls.X509KeyPair(files[0], files[1])
	if err != nil {
		return err
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if len(files) > 2 {
		config.ClientCAs = x509.NewCertPool()
		if !config.ClientCAs.AppendCertsFromPEM(files[2]) {
			return errors.New("the client CA file has no certificates")
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	s.metrics.certExpiry.Store(cert.Leaf.NotAfter.Unix())
	s.tls.Store(config)
	return nil
}

// tlsConfig returns the settings for a listener, or nil if TLS is off. Each connection uses the latest certificate.
func (s *Server) tlsConfig(protocols ...string) *tls.Config {
	if s.tls.Load() == nil {
		return nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: protocols,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			config := s.tls.Load().Clone()
			config.NextProtos = protocols
			return config, nil
		},
	}
}

// serve answers connections on ln, over TLS if srv is set up for it.
func serve(srv *http.Server, ln net.Listener) error {
	if srv.TLSConfig != nil {
		return srv.ServeTLS(ln, "", "")
	}
	return srv.Serve(ln)
}

// accessMethod says how clients are checked, for the log.
func (s *Server) accessMethod() string {
	var methods []string
	if config := s.tls.Load(); config != nil && config.ClientCAs != nil {
		methods = append(methods, "certificates")
	}
	if s.tokens.Load() != nil {
		methods = append(methods, "tokens")
	}
	if len(methods) == 0 {
		return "none"
	}
	return strings.Join(methods, "+")
}

// warnAboutAccess points out what other machines could do or see. A proxy that only listens on this one is fine as it is.
func (s *Server) warnAboutAccess() {
	if config := s.tls.Load(); config != nil {
		if leaf := config.Certificates[0].Leaf; time.Now().After(leaf.NotAfter) {
			s.log.Warn("the TLS certificate has expired, so clients will refuse to connect", "expired", leaf.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if isLocal(s.opts.ListenHTTP) && isLocal(s.opts.ListenGRPC) {
		return
	}
	encrypted, checked := s.tls.Load() != nil, s.accessMethod() != "none"
	switch {
	case !checked && !encrypted:
		s.log.Warn("incoming logs aren't encrypted, and anyone who can reach the proxy can send logs through it; see --tls-cert-file and --client-tokens-file")
	case !checked:
		s.log.Warn("anyone who can reach the proxy can send logs through it; see --client-tokens-file and --client-ca-file")
	case !encrypted:
		s.log.Warn("incoming logs and client tokens aren't encrypted; see --tls-cert-file")
	}
}

// isLocal reports whether an address can only be reached from this machine, or is turned off.
func isLocal(addr string) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == "0" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}
