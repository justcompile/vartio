---
title: Commands
weight: 1
description: Every command and flag
generated: true
---

<!-- Generated from the code by cmd/docs_test.go. Don't edit it by hand. -->

Flags can also be set with the variable shown, or in a [config file](settings.md).

## vartio analyze

Analyze exported JSON or NDJSON log files locally.

| Flag | Meaning |
|---|---|
| `--cloud` | Preset cloud egress profile (aws, aws-nat, gcp, azure, none)<br>Variable: `VARTIO_CLOUD` |
| `--duration` | Sample duration for 30-day extrapolation (e.g. 5m, 1h)<br>Variable: `VARTIO_DURATION`. Default: `0s` |
| `--egress-rate` | Cloud network egress cost per GB in EUR (overrides --provider / --cloud egress)<br>Variable: `VARTIO_EGRESS_RATE`. Default: `0` |
| `--export-config` | Write a YAML gateway policy file from audit findings<br>Variable: `VARTIO_EXPORT_CONFIG` |
| `--fail-on-pii` | Exit with non-zero status if unmasked PII or secrets are detected<br>Variable: `VARTIO_FAIL_ON_PII`. Default: `false` |
| `--file` | Path to exported JSON/NDJSON(.gz) logs, or '-' for stdin<br>Variable: `VARTIO_FILE` |
| `--format` | Output format: 'table' or 'json'<br>Variable: `VARTIO_FORMAT`. Default: `table` |
| `--provider` | Preset vendor pricing profile (datadog, splunk, dynatrace, elastic, cloudwatch, grafana, newrelic)<br>Variable: `VARTIO_PROVIDER` |
| `--rate` | Vendor ingestion+indexing cost per GB in EUR (overrides --provider rate)<br>Variable: `VARTIO_RATE`. Default: `2.5` |

## vartio demo

Run an instant audit on a realistic synthetic Finnish fintech/SaaS telemetry sample.

| Flag | Meaning |
|---|---|
| `--cloud` | Preset cloud egress profile (aws, aws-nat, gcp, azure, none)<br>Variable: `VARTIO_CLOUD` |
| `--duration` | Override sample window duration (defaults to 5s burst)<br>Variable: `VARTIO_DURATION`. Default: `0s` |
| `--egress-rate` | Cloud network egress cost per GB in EUR (overrides --provider / --cloud egress)<br>Variable: `VARTIO_EGRESS_RATE`. Default: `0` |
| `--export-config` | Write a YAML gateway policy file from audit findings<br>Variable: `VARTIO_EXPORT_CONFIG` |
| `--fail-on-pii` | Exit with non-zero status if unmasked PII or secrets are detected<br>Variable: `VARTIO_FAIL_ON_PII`. Default: `false` |
| `--format` | Output format: 'table' or 'json'<br>Variable: `VARTIO_FORMAT`. Default: `table` |
| `--provider` | Preset vendor pricing profile (datadog, splunk, dynatrace, elastic, cloudwatch, grafana, newrelic)<br>Variable: `VARTIO_PROVIDER` |
| `--rate` | Vendor ingestion+indexing cost per GB in EUR (overrides --provider rate)<br>Variable: `VARTIO_RATE`. Default: `2.5` |
| `--scale` | Dataset volume multiplier (1 = ~6.2k events, 10 = ~62k events)<br>Variable: `VARTIO_SCALE`. Default: `1` |
| `--write-sample` | Optionally save the generated synthetic NDJSON dataset to a file<br>Variable: `VARTIO_WRITE_SAMPLE` |

## vartio k8s

Passively stream Kubernetes pod logs in read-only mode and audit them.

| Flag | Meaning |
|---|---|
| `--cloud` | Preset cloud egress profile (aws, aws-nat, gcp, azure, none)<br>Variable: `VARTIO_CLOUD` |
| `--duration` | Duration to stream logs before rendering report<br>Variable: `VARTIO_DURATION`. Default: `5m0s` |
| `--egress-rate` | Cloud network egress cost per GB in EUR (overrides --provider / --cloud egress)<br>Variable: `VARTIO_EGRESS_RATE`. Default: `0` |
| `--export-config` | Write a YAML gateway policy file from audit findings<br>Variable: `VARTIO_EXPORT_CONFIG` |
| `--fail-on-pii` | Exit with non-zero status if unmasked PII or secrets are detected<br>Variable: `VARTIO_FAIL_ON_PII`. Default: `false` |
| `--format` | Output format: 'table' or 'json'<br>Variable: `VARTIO_FORMAT`. Default: `table` |
| `--kubeconfig` | Path to kubeconfig file (defaults to standard KUBECONFIG / ~/.kube/config)<br>Variable: `VARTIO_KUBECONFIG` |
| `-n`, `--namespace` | Kubernetes namespace to stream (defaults to kubeconfig context namespace or 'default')<br>Variable: `VARTIO_NAMESPACE` |
| `--provider` | Preset vendor pricing profile (datadog, splunk, dynatrace, elastic, cloudwatch, grafana, newrelic)<br>Variable: `VARTIO_PROVIDER` |
| `--rate` | Vendor ingestion+indexing cost per GB in EUR (overrides --provider rate)<br>Variable: `VARTIO_RATE`. Default: `2.5` |
| `-l`, `--selector` | Optional Kubernetes label selector (e.g. app=checkout)<br>Variable: `VARTIO_SELECTOR` |

## vartio proxy

Run the inline OTLP/JSON edge gateway to drop log bloat and scrub EU/Nordic PII in flight.

| Flag | Meaning |
|---|---|
| `--client-ca-file` | Only accept clients with a certificate signed by an authority in this PEM file (needs --tls-cert-file; reloaded when it changes)<br>Variable: `VARTIO_CLIENT_CA_FILE` |
| `--client-tokens-file` | Only accept clients that send a token from this file, one per line, as 'Authorization: Bearer <token>' (reloaded when it changes; or set VARTIO_CLIENT_TOKENS)<br>Variable: `VARTIO_CLIENT_TOKENS_FILE` |
| `--dry-run` | Filter and scrub traffic locally without forwarding to an upstream URL<br>Variable: `VARTIO_DRY_RUN`. Default: `false` |
| `--gzip-upstream` | Gzip-compress upstream HTTP payloads >= 512 bytes<br>Variable: `VARTIO_GZIP_UPSTREAM`. Default: `true` |
| `--hash-key-file` | File holding the secret key for hashed PII (or set VARTIO_HASH_KEY; random per run if neither is set)<br>Variable: `VARTIO_HASH_KEY_FILE` |
| `-H`, `--header` | Extra upstream HTTP header in 'Key=Value' format (repeatable; other users can see command lines, so use --headers-file for API keys) |
| `--headers-file` | File holding upstream HTTP headers, one 'Key=Value' per line (or set VARTIO_HEADERS)<br>Variable: `VARTIO_HEADERS_FILE` |
| `--listen-grpc` | Address to listen for OTLP/gRPC logs (set '0' to disable)<br>Variable: `VARTIO_LISTEN_GRPC`. Default: `127.0.0.1:4317` |
| `--listen-http` | Address to listen for OTLP/HTTP and JSON/NDJSON logs<br>Variable: `VARTIO_LISTEN_HTTP`. Default: `127.0.0.1:4318` |
| `--log-format` | Format of the proxy's own log: 'text' or 'json'<br>Variable: `VARTIO_LOG_FORMAT`. Default: `text` |
| `--max-in-flight-mb` | Log data that requests in progress may hold, in MiB; clients are told to retry above it<br>Variable: `VARTIO_MAX_IN_FLIGHT_MB`. Default: `64` |
| `--metrics-addr` | Address to serve Prometheus /metrics, /healthz and /readyz (set '0' to disable)<br>Variable: `VARTIO_METRICS_ADDR`. Default: `127.0.0.1:9090` |
| `-p`, `--policy` | Path to YAML gateway policy file (from --export-config; reloaded when it changes; uses default rules if omitted)<br>Variable: `VARTIO_POLICY` |
| `--shutdown-delay` | How long to keep taking requests after /readyz starts to fail on shutdown<br>Variable: `VARTIO_SHUTDOWN_DELAY`. Default: `0s` |
| `--shutdown-timeout` | How long requests in progress may take to finish on shutdown<br>Variable: `VARTIO_SHUTDOWN_TIMEOUT`. Default: `25s` |
| `--tls-cert-file` | Certificate for incoming HTTP and gRPC connections, in PEM format; turns on TLS (reloaded when it changes)<br>Variable: `VARTIO_TLS_CERT_FILE` |
| `--tls-key-file` | Private key of --tls-cert-file<br>Variable: `VARTIO_TLS_KEY_FILE` |
| `-u`, `--upstream` | Upstream HTTP log intake URL (e.g. http://otel-collector:4318/v1/logs)<br>Variable: `VARTIO_UPSTREAM` |
| `--upstream-timeout` | Timeout per upstream HTTP forwarding request<br>Variable: `VARTIO_UPSTREAM_TIMEOUT`. Default: `10s` |

## vartio tap

Passively listen for local OTLP/HTTP and OTLP/gRPC logs and audit them.

| Flag | Meaning |
|---|---|
| `--cloud` | Preset cloud egress profile (aws, aws-nat, gcp, azure, none)<br>Variable: `VARTIO_CLOUD` |
| `--duration` | Duration to tap logs before rendering report<br>Variable: `VARTIO_DURATION`. Default: `5m0s` |
| `--egress-rate` | Cloud network egress cost per GB in EUR (overrides --provider / --cloud egress)<br>Variable: `VARTIO_EGRESS_RATE`. Default: `0` |
| `--export-config` | Write a YAML gateway policy file from audit findings<br>Variable: `VARTIO_EXPORT_CONFIG` |
| `--fail-on-pii` | Exit with non-zero status if unmasked PII or secrets are detected<br>Variable: `VARTIO_FAIL_ON_PII`. Default: `false` |
| `--format` | Output format: 'table' or 'json'<br>Variable: `VARTIO_FORMAT`. Default: `table` |
| `--grpc-port` | Local port to listen for OTLP/gRPC logs (set 0 to disable)<br>Variable: `VARTIO_GRPC_PORT`. Default: `4317` |
| `--otlp-port` | Local port to listen for OTLP/HTTP logs (/v1/logs)<br>Variable: `VARTIO_OTLP_PORT`. Default: `4318` |
| `--provider` | Preset vendor pricing profile (datadog, splunk, dynatrace, elastic, cloudwatch, grafana, newrelic)<br>Variable: `VARTIO_PROVIDER` |
| `--rate` | Vendor ingestion+indexing cost per GB in EUR (overrides --provider rate)<br>Variable: `VARTIO_RATE`. Default: `2.5` |

## vartio validate

Validate a YAML gateway policy file and compile all 'when'/'unless' rule expressions.

| Flag | Meaning |
|---|---|
| `-p`, `--policy` | Path to YAML gateway policy file to validate<br>Variable: `VARTIO_POLICY` |

## Flags for every command

| Flag | Meaning |
|---|---|
| `--config` | config file (default locations: ., $HOME/.vartio/) |
