package cmd

import (
	"bytes"
	"fmt"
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
		hdrs, err := parseHeaderFlags(proxyHeaders)
		if err != nil {
			return err
		}

		hashKey, err := loadHashKey(viper.GetString("hash-key-file"), os.Getenv("VARTIO_HASH_KEY"))
		if err != nil {
			return err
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
	proxyCmd.Flags().StringP("policy", "p", "", "Path to YAML gateway policy file (from --export-config; uses default rules if omitted)")
	proxyCmd.Flags().StringP("upstream", "u", "", "Upstream HTTP log intake URL (e.g. http://otel-collector:4318/v1/logs)")
	proxyCmd.Flags().StringArrayVarP(&proxyHeaders, "header", "H", nil, "Extra upstream HTTP header in 'Key=Value' format (repeatable)")
	proxyCmd.Flags().String("listen-http", "127.0.0.1:4318", "Address to listen for OTLP/HTTP and JSON/NDJSON logs")
	proxyCmd.Flags().String("listen-grpc", "127.0.0.1:4317", "Address to listen for OTLP/gRPC logs (set '0' to disable)")
	proxyCmd.Flags().String("metrics-addr", "127.0.0.1:9090", "Address to serve Prometheus /metrics and /healthz (set '0' to disable)")
	proxyCmd.Flags().Bool("gzip-upstream", true, "Gzip-compress upstream HTTP payloads >= 512 bytes")
	proxyCmd.Flags().Bool("dry-run", false, "Filter and scrub traffic locally without forwarding to an upstream URL")
	proxyCmd.Flags().String("hash-key-file", "", "File holding the secret key for hashed PII (or set VARTIO_HASH_KEY; random per run if neither is set)")
	proxyCmd.Flags().Duration("upstream-timeout", 10*time.Second, "Timeout per upstream HTTP forwarding request")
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

func parseHeaderFlags(raw []string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(raw))
	for _, entry := range raw {
		sep := strings.IndexAny(entry, "=:")
		if sep <= 0 {
			return nil, fmt.Errorf("invalid --header %q (expected 'Key=Value' or 'Key: Value')", entry)
		}
		k := strings.TrimSpace(entry[:sep])
		v := strings.TrimSpace(entry[sep+1:])
		if k == "" {
			return nil, fmt.Errorf("invalid --header %q: empty header name", entry)
		}
		out[k] = v
	}
	return out, nil
}
