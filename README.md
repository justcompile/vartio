# vartio

**Local-only telemetry log auditor for cost savings and EU/Nordic PII detection.**

`vartio` is a single-binary, read-only Go CLI that inspects your logs locally in memory—never sending telemetry or customer data over the network—to surface:

- **Log bloat & cost savings:** Identifies repetitive health checks (`/health`, `/healthz`, `/ready`, `/readyz`, `/livez`) and `DEBUG`/`TRACE` noise, normalizes log templates, and extrapolates 30-day ingestion spend and potential savings.
- **EU / Nordic GDPR & secrets risks:** Detects unmasked IPv4 & IPv6 addresses, plain-text emails, credit cards (Luhn), JWT tokens, passwords, API keys and other credentials, Nordic/EU IBANs (`FI`, `SE`, `NO`, `DK`, `EE`, `DE` with ISO 13616 mod-97), **Finnish Personal Identity Codes (`HETU` / *Henkilötunnus*)** (mod-31), **Finnish Business IDs (`Y-tunnus`)** (weighted mod-11), **Swedish *Personnummer*** (Luhn), and **Norwegian *Fødselsnummer*** (dual mod-11).
- **Exportable policy & inline edge gateway:** Generates a ready-to-use YAML policy (`--export-config`) with drop rules from detected noise and PII rules for every supported type, and enforces it in flight with `vartio proxy` (OTLP/HTTP, OTLP/gRPC, JSON/NDJSON, and Prometheus `/metrics`).

---

## Privacy & Security Model

- **100% local audit processing:** All parsing, Aho-Corasick scanning, checksum validation, and aggregation happen in memory on your machine.
- **Zero telemetry / zero unintended egress:** `analyze`, `demo`, and `tap` make no outbound network calls (`tap` binds only to `127.0.0.1`), and `k8s` uses your existing local kubeconfig in read-only mode. Only `vartio proxy` forwards scrubbed logs to the explicit `--upstream` endpoint you configure.

---

## Installation

### Quick Install (macOS & Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/justcompile/vartio/main/install.sh | sh
```

The script checks the download against the release's published SHA-256 checksums and stops if they don't match. Set `VERSION` to install a specific release, or `INSTALL_DIR` to change the location (default `/usr/local/bin`). Pre-releases such as `v1.0.0-rc` are only installed when named in `VERSION`.

Run `vartio --version` to see which version you have.

Releases after v0.0.2 are also signed. To check that an archive was built by this repository's release workflow, download it from the [releases page](https://github.com/justcompile/vartio/releases) and run this with the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify <archive>.tar.gz --repo justcompile/vartio --signer-workflow justcompile/vartio/.github/workflows/release.yml
```

### Container Image

Releases after v0.1.1 are also published as an image for Intel and ARM, holding the same binary as the release archives:

```bash
docker run --rm --user "$(id -u)" -p 4317:4317 -p 4318:4318 -p 9090:9090 \
  -v "$PWD/vartio-policy.yaml:/etc/vartio/policy.yaml:ro" \
  -e VARTIO_HEADERS="Api-Key=YOUR_KEY" \
  ghcr.io/justcompile/vartio:latest proxy \
  --policy /etc/vartio/policy.yaml \
  --upstream https://otlp.eu01.nr-data.net/v1/logs
```

`--user` lets the container read a policy file that only you can read, as `--export-config` creates it. In production, use a version such as `0.2.0` instead of `latest`.

The image has no shell, runs as a non-root user, and works with a read-only filesystem. Inside it, the proxy listens on all addresses instead of only `127.0.0.1`. On Kubernetes, these settings pass the `restricted` Pod Security Standard:

```yaml
containers:
  - name: vartio
    image: ghcr.io/justcompile/vartio:0.2.0
    args: [proxy, --policy=/etc/vartio/policy.yaml, --upstream=https://collector.example.com/v1/logs, --log-format=json, --shutdown-delay=5s, --shutdown-timeout=20s]
    envFrom:
      - secretRef: {name: vartio} # Holds VARTIO_HEADERS and VARTIO_HASH_KEY
    readinessProbe:
      httpGet: {path: /readyz, port: 9090}
    livenessProbe:
      httpGet: {path: /healthz, port: 9090}
    resources:
      limits: {memory: 1Gi}
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
    volumeMounts:
      - {name: policy, mountPath: /etc/vartio}
volumes:
  - name: policy
    configMap: {name: vartio-policy}
```

Mount the ConfigMap as a folder, as above. With `subPath`, Kubernetes never updates the file, so policy changes wouldn't be picked up.

To check that an image was built by this repository's release workflow:

```bash
gh attestation verify oci://ghcr.io/justcompile/vartio:0.2.0 --repo justcompile/vartio --signer-workflow justcompile/vartio/.github/workflows/release.yml
```

### Build from Source

```bash
go build -o vartio .
```

### Instant Demo (No Log Files Needed)

Try `vartio` immediately on a realistic multi-service Finnish fintech/SaaS dataset:

```bash
vartio demo
```

---

## Usage

### 1. Analyze an exported JSON or NDJSON log file (or stream from stdin)

```bash
vartio analyze --file logs.json --duration 5m --rate 2.50
# Stream compressed exports or stdin in constant memory:
vartio analyze --file prod-logs.jsonl.gz --duration 1h
zcat prod-logs.jsonl.gz | vartio analyze --file - --duration 1h
```

Flags:
- `--file` — Path to exported JSON array or NDJSON/JSONL file (plain or `.gz` gzipped), or `-` for `stdin`
- `--duration` — Sample window represented by the file for 30-day extrapolation (e.g. `5m`, `1h`); if omitted, `vartio` infers the span from event timestamps when available
- `--provider` — Preset vendor pricing + egress profile (`datadog`, `splunk`, `dynatrace`, `elastic`, `cloudwatch`, `grafana`, `newrelic`)
- `--cloud` — Preset cloud egress topology (`aws`, `aws-nat`, `gcp`, `azure`, `none`)
- `--rate` — Vendor ingestion + indexing cost per GB in EUR (default `2.50`; overrides `--provider` rate)
- `--egress-rate` — Cloud network egress cost per GB in EUR (overrides `--provider` / `--cloud` egress)
- `--format` — Output format: `table` (default) or `json`
- `--fail-on-pii` — Exit with a non-zero status code if unmasked PII or secrets are detected (ideal for CI/CD gates)
- `--export-config` — Optional path to write a YAML gateway policy file (e.g. `vartio-policy.yaml`)

#### Exports from VictoriaLogs and other tools

VictoriaLogs query results can be piped straight in:

```bash
curl -s http://localhost:9428/select/logsql/query -d 'query=_time:1h' | vartio analyze --file - --duration 1h
```

The message is read from `_msg`, `message`, `msg`, or `log`. The service comes from `service`, `service_name`, `app`, or `application`, and otherwise from the Kubernetes app label, deployment, or container name that collectors such as Fluent Bit, Vector, Filebeat, Datadog, and OpenTelemetry add. Rules for particular `services` use the same names.

### Preset Vendor & Cloud Egress Profiles (`--provider` & `--cloud`)

Pass `--provider <name>` and/or `--cloud <topology>` on `analyze`, `tap`, `k8s`, or `demo` to model both vendor observability charges and source-cloud network/NAT egress (with separate ingest vs. egress savings broken out in the report):

| `--provider` | Profile | Vendor Rate (€/GB) | Default Egress (€/GB) | Notes |
|---|---|---:|---:|---|
| `datadog` | Datadog (EU) | `€2.50` | `€0.09` | Blended ingest + 15d standard indexing + cloud egress |
| `splunk` | Splunk Cloud | `€3.00` | `€0.09` | Typical workload/ingest tier + cloud egress |
| `dynatrace` | Dynatrace Grail | `€1.85` | `€0.09` | Log Management & Analytics ingest + retention + cloud egress |
| `elastic` | Elastic Cloud | `€1.10` | `€0.09` | Managed hot/warm storage equivalent + cloud egress |
| `cloudwatch` | AWS CloudWatch (EU) | `€0.57` | `€0.00` | Standard log ingestion in `eu-north-1` / `eu-central-1` (intra-region) |
| `grafana` | Grafana Cloud Logs | `€0.50` | `€0.09` | Grafana Cloud Loki ingestion + cloud egress |
| `newrelic` | New Relic (EU) | `€0.35` | `€0.09` | Standard data ingest + cloud egress |

| `--cloud` | Egress Profile | Egress Rate (€/GB) | Notes |
|---|---|---:|---|
| `aws` | AWS Internet Egress | `€0.085` | Standard AWS EU internet data transfer out (~$0.09/GB) |
| `aws-nat` | AWS NAT Gateway + Egress | `€0.130` | Private subnet via AWS NAT Gateway ($0.045/GB) + internet egress ($0.09/GB) |
| `gcp` | GCP Internet Egress | `€0.110` | Google Cloud EU internet egress (~$0.12/GB) |
| `azure` | Azure Internet Egress | `€0.080` | Azure EU internet data transfer out (~$0.087/GB) |
| `none` | Zero Egress (PrivateLink / Same-VPC) | `€0.000` | Intra-VPC, PrivateLink, or self-hosted collector |

Examples:
```bash
vartio demo --provider datadog --cloud aws-nat
vartio analyze --file logs.json --duration 5m --rate 1.90 --egress-rate 0.12
vartio analyze --file logs.json --duration 5m --provider newrelic --cloud none
```

### 2. Passively tap local OTLP/HTTP & OTLP/gRPC logs

Listen locally on `127.0.0.1:4318` (OTLP/HTTP Protobuf, JSON, or NDJSON with optional gzip) and `127.0.0.1:4317` (OTLP/gRPC with optional gzip) for a sampling window (or press `Ctrl+C` early to render the report immediately):

```bash
vartio tap --otlp-port 4318 --grpc-port 4317 --duration 5m --provider datadog
```

Flags:
- `--otlp-port` — Local port to listen on for OTLP/HTTP (default `4318`)
- `--grpc-port` — Local port to listen on for OTLP/gRPC (default `4317`; set `0` to disable)
- `--duration` — Sampling duration (default `5m`)
- `--provider`, `--cloud`, `--rate`, `--egress-rate`, `--format`, `--fail-on-pii`, `--export-config` — Same as `analyze`

### 3. Stream Kubernetes pod logs in read-only mode

Stream logs from running pods in a namespace using your local kubeconfig without installing anything into the cluster:

```bash
vartio k8s --namespace staging --duration 5m --provider datadog --cloud aws-nat
```

Flags:
- `-n, --namespace` — Kubernetes namespace to stream (defaults to kubeconfig context namespace or `default`)
- `-l, --selector` — Optional Kubernetes label selector (e.g. `app=checkout`)
- `--kubeconfig` — Optional path to kubeconfig (defaults to `KUBECONFIG` / `~/.kube/config`)
- `--duration` — Sampling duration (default `5m`)
- `--provider`, `--cloud`, `--rate`, `--egress-rate`, `--format`, `--fail-on-pii`, `--export-config` — Same as `analyze`

### 4. Run the inline edge gateway (`vartio proxy`)

Enforce a `vartio-policy.yaml` file (generated via `--export-config`, or omit `--policy` to use default rules) inline in front of your OpenTelemetry Collector or observability vendor, dropping bloat and hashing/redacting EU/Nordic PII while preserving OTLP `TraceId`, `SpanId`, and `Resource` metadata:

```bash
# 1. Generate a policy from your sample logs
vartio analyze --file logs.json --export-config vartio-policy.yaml

# 2. Put your vendor's API key in a file that only you can read
(umask 077 && echo 'Api-Key=YOUR_KEY' > vartio-headers.txt)

# 3. Run the inline OTLP/HTTP (:4318) + OTLP/gRPC (:4317) edge proxy
vartio proxy \
  --policy vartio-policy.yaml \
  --upstream https://otlp.eu01.nr-data.net/v1/logs \
  --headers-file vartio-headers.txt \
  --listen-http 0.0.0.0:4318 \
  --listen-grpc 0.0.0.0:4317 \
  --metrics-addr 0.0.0.0:9090
```

Flags:
- `-p, --policy` — Path to YAML gateway policy file, reloaded when it changes (uses default noise + PII rules if omitted)
- `-u, --upstream` — Upstream HTTP log intake URL (required unless `--dry-run` is set)
- `--headers-file` — File holding upstream HTTP headers such as API keys, one `Key=Value` per line (or set `VARTIO_HEADERS`; see below)
- `-H, --header` — Repeatable `Key=Value` upstream HTTP header. Overrides the file. Other users on the machine can see command lines, so keep API keys out of it
- `--listen-http` — OTLP/HTTP & JSON/NDJSON listen address (default `127.0.0.1:4318`)
- `--listen-grpc` — OTLP/gRPC listen address (default `127.0.0.1:4317`; `0` to disable)
- `--metrics-addr` — Prometheus `/metrics`, `/healthz` & `/readyz` address (default `127.0.0.1:9090`; `0` to disable)
- `--gzip-upstream` — Gzip-compress upstream payloads >= 512 bytes (default `true`)
- `--hash-key-file` — File holding the secret key for `action: hash` (or set `VARTIO_HASH_KEY`; see below)
- `--upstream-timeout` — Time limit for each try at sending a batch upstream (default `10s`)
- `--max-in-flight-mb` — Log data that requests in progress may hold, in MiB; above it, clients are told to retry (default `64`; see below)
- `--log-format` — Format of the proxy's own log, on stderr: `text` (default) or `json`
- `--shutdown-delay` — How long to keep taking requests after `/readyz` starts to fail on shutdown (default `0s`; see below)
- `--shutdown-timeout` — How long requests in progress may take to finish on shutdown (default `25s`)
- `--dry-run` — Filter, scrub, and serve Prometheus metrics locally without forwarding upstream

#### Delivery and retries

The proxy tries each batch up to three times, then reports the failure to the client. It doesn't queue logs, so clients should have retries enabled (OpenTelemetry SDKs and the Collector do by default).

| Upstream result | OTLP/HTTP client sees | OTLP/gRPC client sees | Client retries? |
|---|---|---|---|
| Unreachable, timeout, or `5xx` | `502` (or `503`) | `UNAVAILABLE` | Yes |
| `429` | `429` with `Retry-After` | `UNAVAILABLE` | Yes |
| Redirect (`3xx`) | `502` | `UNAVAILABLE` | Yes |
| None, as the proxy is full or the request took over 30s to arrive | `503` | `UNAVAILABLE` | Yes |
| Accepted, but some logs rejected | `200` with `partialSuccess` | The same, in the response | No |
| None, as the proxy hit a bug (please report it) | `500` | `INTERNAL` | No |
| Other `4xx` (e.g. a bad API key) | The same `4xx` | `UNAUTHENTICATED`, `PERMISSION_DENIED`, or `INVALID_ARGUMENT` | No |

Bodies over 10 MiB, as sent or after decompression, are refused with `413` (`RESOURCE_EXHAUSTED` over gRPC). Events the upstream didn't accept are counted in `vartio_proxy_events_failed_total`, not as forwarded, so alert on that metric.

Redirects aren't followed, as that would lose the logs and could send your API key to another address. Set `--upstream` to the final address, including `https://`.

The proxy only takes logs. Traces and metrics sent to `/v1/traces` or `/v1/metrics` get a `404`, so point those exporters straight at your collector or vendor.

On `SIGTERM` or Ctrl-C, the proxy stops taking new requests and gives those in progress up to `--shutdown-timeout` to finish. The default fits the 30 seconds Kubernetes allows. A batch that needs all three tries can take longer; it's then cut off, and the client resends it.

#### Memory and overload

If the upstream slows down or clients send more than it can take, requests pile up in the proxy. Once they hold `--max-in-flight-mb` of log data between them, counted after decompression, new ones are told to retry until there's room. Watch `vartio_proxy_requests_refused_total` and `vartio_proxy_in_flight_bytes`: refusals now and then are fine, but steady ones mean the upstream can't keep up or the limit is too low.

Decoding a batch takes several times its size in memory, so the proxy decodes at most one per CPU at a time. Its memory use is therefore higher than the limit, and depends on the number of CPUs. In overload tests with 8 MB batches, it peaked at 310–560 MB with the default limit, on 2 to 14 CPUs, and at 190 MB with `--max-in-flight-mb 16` on 2 CPUs. Allow 1 GB for the default, or 512 MB with a limit of 16. The lowest limit is 10, the size of the largest request.

#### Health checks and shutdown

`/healthz` passes while the proxy is running, and `/readyz` until it starts to shut down. A failing upstream affects neither, as restarting the proxy or taking it out of service wouldn't help. Both are on the HTTP and metrics addresses.

Kubernetes keeps sending traffic to a pod for a few seconds after telling it to stop. `--shutdown-delay` covers that gap. Together with `--shutdown-timeout`, it must stay below the pod's `terminationGracePeriodSeconds` (30 by default):

```bash
vartio proxy --shutdown-delay 5s --shutdown-timeout 20s ...
```

#### Changing the policy

The proxy checks its policy file every five seconds, so a change takes effect in about ten, without a restart. This works with a Kubernetes ConfigMap, though Kubernetes itself can take a minute to update the file. Changes to other settings, headers, and the hash key need a restart.

If the changed file can't be used, the proxy logs why, sets `vartio_proxy_policy_outdated` to `1`, and keeps the current policy. That includes a policy with no rule for something the current one covers, because a file that was cut short could otherwise let personal data through. To stop masking something, give it `action: allow`.

#### Monitoring

The proxy's own log covers startup, shutdown, policy changes, and problems. One that keeps happening is logged once a minute, not once per request. It never quotes the logs passing through.

| Alert on | Meaning |
|---|---|
| `vartio_proxy_events_failed_total` rising | The upstream isn't accepting logs |
| `vartio_proxy_requests_refused_total` rising steadily | The proxy is full |
| `vartio_proxy_policy_outdated` is `1` | The policy file can't be used |
| `vartio_proxy_crashes_total` rising | A bug in the proxy; please report it |

`vartio_proxy_processing_seconds` and `vartio_proxy_upstream_seconds` are histograms that show where time goes.

The standard Go and process metrics are there too. `process_resident_memory_bytes` shows memory use, to compare with the container's limit, and `go_build_info` has the version.

#### API keys

`VARTIO_HEADERS` takes the same format as `--headers-file`, which suits a Kubernetes secret:

```bash
VARTIO_HEADERS='Api-Key=YOUR_KEY' vartio proxy --upstream ...
```

If a header is set more than once, `--header` wins over the file, and the file over the environment. If your vendor puts the key in the address itself, set `VARTIO_UPSTREAM` instead of `--upstream`. Only the scheme and host are ever printed.

#### Hashed PII and the hash key

`action: hash` replaces a value with a short HMAC-SHA256 token, so the same value always gets the same token and logs can still be correlated. The key must stay secret: IP addresses and national IDs have so few possible values that anyone holding the key can reverse the tokens. Under GDPR, hashed values are still pseudonymised personal data; use `action: redact` where you don't need correlation.

If no key is set, the proxy picks a random one each time it starts, so tokens won't match across restarts or replicas. To keep them stable, give every replica the same key (at least 16 bytes):

```bash
openssl rand -hex 32 > vartio-hash.key && chmod 600 vartio-hash.key
vartio proxy --hash-key-file vartio-hash.key --upstream ...
```

### 5. Policy Rules, Exceptions (`when` / `unless`), and Trace-Aware Sampling

Policies exported by `--export-config` automatically include safety exceptions so failing probes (`4xx`/`5xx`), high-latency spikes, and error logs are **never** silently dropped.

If an event has no level field, as with plain container logs, `vartio` looks for one in the message before dropping it: `ERROR` near the start, `level=error`, `"severity": "ERROR"`, or a stack trace. Other names for errors, such as `SEVERE` or `PANIC`, count as `ERROR`, `CRITICAL`, or `FATAL` in rule expressions. An event with a level field that isn't an error, such as `INFO`, is taken at its word.

They also mask every supported PII type for all services, including those not seen in the sample. To exempt a service, add an `action: allow` rule with `services: [...]` above the matching rule.

You can author rich boolean rules using `when` and `unless` expressions. Policies are validated at startup or via `vartio validate -p vartio-policy.yaml`; unknown fields, classes, and PII types are rejected, so a typo can't silently disable a rule:

```yaml
version: "1"
drop_patterns:
  # Explicit allowlist override (evaluated top-to-bottom)
  - name: keep-canary-and-vips
    action: keep
    when: 'service == "canary-api" || fields["vip"] == true'

  # Drop healthy probes, EXCEPT when failing or slow
  - name: drop-healthy-probes
    class: health_check
    action: drop
    unless: 'status_code >= 400 || latency_ms >= 1000 || error != ""'

  # Deterministically sample 5% of routine DEBUG logs by TraceID (keeps traces intact)
  - name: sample-routine-debug
    class: debug_log
    action: sample
    sample_rate: 0.05
    unless: 'status_code >= 500 || error != ""'

pii_rules:
  - type: hetu
    action: redact
  - type: email
    action: hash
    unless: 'env == "sandbox"'
```

#### Secrets

The `secret` type covers credentials, found in three ways:

- **Field names:** `password`, `client_secret`, `x-api-key`, `github_token`, `Authorization`, `Cookie`, and similar, including nested fields.
- **Text:** the same names as `key=value`, `key: value`, or embedded JSON, plus `Bearer`/`Basic` credentials and passwords in URLs such as `postgres://user:password@host`.
- **Known formats:** private keys, and AWS, GitHub, GitLab, Slack, Stripe, Google, npm, SendGrid, Hugging Face, OpenAI, and Anthropic keys.

Detection relies on names and formats, so treat it as a safety net. It can't recognise a secret with neither (`tried hunter2`), and skips an unquoted, letters-only value after a colon and a space (`password: letmein`), because messages like `password: incorrect` look the same. A private key split over several log lines is only masked on its first line.

Policies exported by v0.0.1 or earlier have no `secret` rule. The proxy and `vartio validate` warn about any type a policy doesn't cover; re-export the policy, or add:

```yaml
pii_rules:
  - type: secret
    action: redact
```

#### Card numbers

Long IDs can look like card numbers, so a number must have a known card prefix, a valid Luhn check digit, and the network's usual length (16 digits for Visa and Mastercard, for example). Rarer lengths, such as 19-digit V PAY and old 13-digit Visa numbers, only count when a card word like `card`, `pan`, `visa`, or `kort` names the field or comes just before the number.

About 3% of random 16-digit numbers still pass every check. They're masked, because a missed card is worse than a masked ID.

#### Swedish and Norwegian IDs

A *personnummer* or *fødselsnummer* must have valid check digits and a possible birth date: a real day, not in the future, and within the last 120 years. Coordination numbers and D-numbers count too.

Some long numbers pass by chance, so those that are clearly something else are skipped: sizes and durations (`15078512323 bytes`, `free=`), decimals, phone numbers starting with `+`, and item IDs in links such as `/itm/` or `-198112189876.html`. IDs in paths such as `/users/198112189876` are still masked.

#### IP addresses

Public addresses are reported and hashed as `ipv4` or `ipv6`. Internal ones, such as private (`10.x`, `192.168.x`), loopback, link-local, and Kubernetes pod addresses, rarely identify anyone, so they're left alone and not reported. If yours do, for example on an office network, mask them with a rule:

```yaml
pii_rules:
  - type: internal_ip
    action: hash
```

If the policy already has an `internal_ip` rule, as exported ones do, change its action instead: the first matching rule wins.

Browser and software versions such as `Chrome/120.0.6099.71` or `version=1.2.8.57` look like addresses and are skipped.

Up to v0.0.2, internal addresses were covered by the `ipv4` and `ipv6` rules. Policies from those versions now leave them unmasked unless you add the rule above.

Available expression variables: `service`, `level`, `message`, `class`, `status_code`, `latency_ms`, `error`, `env`, `trace_id`, `bytes`, and `fields["<key>"]`.

---

## Development & Testing

```bash
go test -v ./...
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
