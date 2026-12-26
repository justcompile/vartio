package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/justcompile/vartio/pkg/proxy"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var proxyHeaders []string

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Run the inline OTLP/JSON edge gateway to drop log bloat and scrub EU/Nordic PII in flight",
	RunE: func(cmd *cobra.Command, args []string) error {
		hdrs, err := loadHeaders(proxyHeaders, viper.GetString("headers-file"), os.Getenv("VARTIO_HEADERS"))
		if err != nil {
			return err
		}

		hashKey, err := loadHashKey(viper.GetString("hash-key-file"), os.Getenv("VARTIO_HASH_KEY"))
		if err != nil {
			return err
		}

		// Set but empty is probably a mistake, such as an empty Kubernetes secret, and would let anyone in
		clientTokens, set := os.LookupEnv("VARTIO_CLIENT_TOKENS")
		if set && strings.TrimSpace(clientTokens) == "" && viper.GetString("client-tokens-file") == "" {
			return errors.New("VARTIO_CLIENT_TOKENS is set but has no tokens; unset it to accept logs from anyone")
		}

		opts := proxy.Options{
			ListenHTTP:      viper.GetString("listen-http"),
			ListenGRPC:      viper.GetString("listen-grpc"),
			MetricsAddr:     viper.GetString("metrics-addr"),
			PolicyPath:      viper.GetString("policy"),
			UpstreamURL:     viper.GetString("upstream"),
			Headers:         hdrs,
			GzipUpstream:    viper.GetBool("gzip-upstream"),
			DryRun:          viper.GetBool("dry-run"),
			HashKey:         hashKey,
			UpstreamTimeout: viper.GetDuration("upstream-timeout"),
			MaxInFlightMB:   viper.GetInt("max-in-flight-mb"),
			LogFormat:       viper.GetString("log-format"),
			ShutdownDelay:   viper.GetDuration("shutdown-delay"),
			ShutdownTimeout: viper.GetDuration("shutdown-timeout"),

			TLSCertFile:      viper.GetString("tls-cert-file"),
			TLSKeyFile:       viper.GetString("tls-key-file"),
			ClientCAFile:     viper.GetString("client-ca-file"),
			ClientTokensFile: viper.GetString("client-tokens-file"),
			ClientTokens:     clientTokens,
		}

		srv, err := proxy.NewServer(opts)
		if err != nil {
			return err
		}
		return srv.Run(cmd.Context())
	},
}

func init() {
	rootCmd.AddCommand(proxyCmd)
	proxyCmd.Flags().StringP("policy", "p", "", "Path to YAML gateway policy file (from --export-config; reloaded when it changes; uses default rules if omitted)")
	proxyCmd.Flags().StringP("upstream", "u", "", "Upstream HTTP log intake URL (e.g. http://otel-collector:4318/v1/logs)")
	proxyCmd.Flags().StringArrayVarP(&proxyHeaders, "header", "H", nil, "Extra upstream HTTP header in 'Key=Value' format (repeatable; other users can see command lines, so use --headers-file for API keys)")
	proxyCmd.Flags().String("headers-file", "", "File holding upstream HTTP headers, one 'Key=Value' per line (or set VARTIO_HEADERS)")
	proxyCmd.Flags().String("listen-http", "127.0.0.1:4318", "Address to listen for OTLP/HTTP and JSON/NDJSON logs")
	proxyCmd.Flags().String("listen-grpc", "127.0.0.1:4317", "Address to listen for OTLP/gRPC logs (set '0' to disable)")
	proxyCmd.Flags().String("metrics-addr", "127.0.0.1:9090", "Address to serve Prometheus /metrics, /healthz and /readyz (set '0' to disable)")
	proxyCmd.Flags().Bool("gzip-upstream", true, "Gzip-compress upstream HTTP payloads >= 512 bytes")
	proxyCmd.Flags().Bool("dry-run", false, "Filter and scrub traffic locally without forwarding to an upstream URL")
	proxyCmd.Flags().String("hash-key-file", "", "File holding the secret key for hashed PII (or set VARTIO_HASH_KEY; random per run if neither is set)")
	proxyCmd.Flags().Duration("upstream-timeout", 10*time.Second, "Timeout per upstream HTTP forwarding request")
	proxyCmd.Flags().Int("max-in-flight-mb", proxy.DefaultMaxInFlightMB, "Log data that requests in progress may hold, in MiB; clients are told to retry above it")
	proxyCmd.Flags().String("log-format", "text", "Format of the proxy's own log: 'text' or 'json'")
	proxyCmd.Flags().Duration("shutdown-delay", 0, "How long to keep taking requests after /readyz starts to fail on shutdown")
	proxyCmd.Flags().String("tls-cert-file", "", "Certificate for incoming HTTP and gRPC connections, in PEM format; turns on TLS (reloaded when it changes)")
	proxyCmd.Flags().String("tls-key-file", "", "Private key of --tls-cert-file")
	proxyCmd.Flags().String("client-ca-file", "", "Only accept clients with a certificate signed by an authority in this PEM file (needs --tls-cert-file; reloaded when it changes)")
	proxyCmd.Flags().String("client-tokens-file", "", "Only accept clients that send a token from this file, one per line, as 'Authorization: Bearer <token>' (reloaded when it changes; or set VARTIO_CLIENT_TOKENS)")
	proxyCmd.Flags().Duration("shutdown-timeout", proxy.DefaultShutdownTimeout, "How long requests in progress may take to finish on shutdown")
}

// loadHashKey reads the PII hash key from a file or, failing that, the environment value. There is no flag for
// the key itself because command lines are visible to other users. A nil key means none was configured.
func loadHashKey(path, envKey string) ([]byte, error) {
	if path == "" {
		if envKey == "" {
			return nil, nil
		}
		return []byte(envKey), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read hash key: %w", err)
	}
	key := bytes.TrimSpace(raw)
	if len(key) == 0 {
		return nil, fmt.Errorf("hash key file %q is empty", path)
	}
	return key, nil
}

// loadHeaders merges upstream headers from the environment, a file with one per line, and --header flags. Later ones win.
func loadHeaders(flags []string, path, env string) (map[string]string, error) {
	out := map[string]string{}
	if err := addHeaders(out, "VARTIO_HEADERS line", strings.Split(env, "\n")); err != nil {
		return nil, err
	}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read headers file: %w", err)
		}
		fromFile := map[string]string{}
		if err := addHeaders(fromFile, "headers file line", strings.Split(string(raw), "\n")); err != nil {
			return nil, err
		}
		if len(fromFile) == 0 {
			return nil, fmt.Errorf("headers file %q has no headers", path)
		}
		maps.Copy(out, fromFile)
	}
	if err := addHeaders(out, "--header", flags); err != nil {
		return nil, err
	}
	return out, nil
}

// addHeaders parses "Key=Value" or "Key: Value" entries into out, skipping blank ones and # comments. Errors give the
// position instead of the text, as that may be an API key.
func addHeaders(out map[string]string, source string, entries []string) error {
	for i, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" || entry[0] == '#' {
			continue
		}
		sep := strings.IndexAny(entry, "=:")
		if sep < 0 || strings.TrimSpace(entry[:sep]) == "" {
			return fmt.Errorf("invalid %s %d (expected 'Key=Value' or 'Key: Value')", source, i+1)
		}
		out[http.CanonicalHeaderKey(strings.TrimSpace(entry[:sep]))] = strings.TrimSpace(entry[sep+1:])
	}
	return nil
}
