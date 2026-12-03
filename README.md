# vartio

**Local-only telemetry log auditor for cost savings and EU/Nordic PII detection.**

`vartio` is a single-binary, read-only Go CLI that inspects your logs locally in memory—never sending telemetry or customer data over the network—to surface:

- **Log bloat & cost savings:** Identifies repetitive health checks (`/healthz`, `/ready`, `/readyz`, `/livez`) and `DEBUG`/`TRACE` noise, normalizes log templates, and extrapolates 30-day ingestion spend and potential savings.
- **EU / Nordic GDPR & secrets risks:** Detects unmasked IPv4 addresses, plain-text emails, JWT tokens, **Finnish Personal Identity Codes (`HETU` / *Henkilötunnus*)** with modulo-31 checksum verification, and **Finnish Business IDs (`Y-tunnus`)** with weighted modulo-11 verification.
- **Exportable policy:** Generates a ready-to-use YAML policy (`--export-config`) from detected drop patterns and PII rules.

---

## Privacy & Security Model

- **100% local processing:** All parsing, Aho-Corasick scanning, checksum validation, and aggregation happen in memory on your machine.
- **Zero telemetry / zero egress:** `analyze` and `tap` make no outbound network calls (`tap` binds only to `127.0.0.1`). `k8s` uses your existing local kubeconfig in read-only mode to list pods and stream pod logs.

---

## Installation

```bash
go build -o vartio .
```

Or run directly with `go run`:

```bash
go run . analyze --file logs.json --duration 5m
```

---

## Usage

### 1. Analyze an exported JSON or NDJSON log file

```bash
vartio analyze --file logs.json --duration 5m --rate 2.50
```

Flags:
- `--file` — Path to exported JSON array or NDJSON/JSONL log file
- `--duration` — Sample window represented by the file for 30-day extrapolation (e.g. `5m`, `1h`); if omitted, `vartio` infers the span from event timestamps when available
- `--rate` — Ingestion cost per GB in EUR (default `2.50`)
- `--export-config` — Optional path to write a YAML gateway policy file (e.g. `vartio-policy.yaml`)

### 2. Passively tap local OTLP/HTTP logs

Listen locally on `127.0.0.1:4318` (`/v1/logs` for OTLP/HTTP Protobuf or JSON with optional gzip, or `/` for JSON/NDJSON) for a sampling window (or press `Ctrl+C` early to render the report immediately):

```bash
vartio tap --otlp-port 4318 --duration 5m --rate 2.50
```

Flags:
- `--otlp-port` — Local port to listen on (default `4318`)
- `--duration` — Sampling duration (default `5m`)
- `--rate` — Ingestion cost per GB in EUR (default `2.50`)
- `--export-config` — Optional path to write a YAML gateway policy file

### 3. Stream Kubernetes pod logs in read-only mode

Stream logs from running pods in a namespace using your local kubeconfig without installing anything into the cluster:

```bash
vartio k8s --namespace staging --duration 5m --rate 2.50
```

Flags:
- `-n, --namespace` — Kubernetes namespace to stream (defaults to kubeconfig context namespace or `default`)
- `-l, --selector` — Optional Kubernetes label selector (e.g. `app=checkout`)
- `--kubeconfig` — Optional path to kubeconfig (defaults to `KUBECONFIG` / `~/.kube/config`)
- `--duration` — Sampling duration (default `5m`)
- `--rate` — Ingestion cost per GB in EUR (default `2.50`)
- `--export-config` — Optional path to write a YAML gateway policy file

---

## Development & Testing

```bash
go test -v ./...
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
