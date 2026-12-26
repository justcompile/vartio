# vartio

**Local-only telemetry log auditor for cost savings and EU/Nordic PII detection.**

`vartio` is a single-binary, read-only Go CLI that inspects your logs locally in memory—never sending telemetry or customer data over the network—to surface:

- **Log bloat & cost savings:** Identifies repetitive health checks (`/health`, `/healthz`, `/ready`, `/readyz`, `/livez`) and `DEBUG`/`TRACE` noise, normalizes log templates, and extrapolates 30-day ingestion spend and potential savings.
- **EU / Nordic GDPR & secrets risks:** Detects unmasked IPv4 & IPv6 addresses, plain-text emails, credit cards (Luhn), JWT tokens, passwords, API keys and other credentials, Nordic/EU IBANs (`FI`, `SE`, `NO`, `DK`, `EE`, `DE` with ISO 13616 mod-97), **Finnish Personal Identity Codes (`HETU` / *Henkilötunnus*)** (mod-31), **Finnish Business IDs (`Y-tunnus`)** (weighted mod-11), **Swedish *Personnummer*** (Luhn), and **Norwegian *Fødselsnummer*** (dual mod-11).
- **Exportable policy & inline edge gateway:** Generates a ready-to-use YAML policy (`--export-config`) with drop rules from detected noise and PII rules for every supported type, and enforces it in flight with `vartio proxy` (OTLP/HTTP, OTLP/gRPC, JSON/NDJSON, and Prometheus `/metrics`).

**[Read the documentation](https://justcompile.github.io/vartio/docs/)**

---

## Install

On macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/justcompile/vartio/main/install.sh | sh
```

The script checks the download against the release's published checksums. You can also [check a release's signature](https://justcompile.github.io/vartio/docs/getting-started/#check-a-releases-signature), [use the container image](https://justcompile.github.io/vartio/docs/proxy/containers/), or build from source with `go build -o vartio .`

## Quick start

Try it on made-up logs from a Finnish fintech company:

```bash
vartio demo
```

Audit your own logs, from a file, live OpenTelemetry traffic, or Kubernetes pods:

```bash
vartio analyze --file logs.json --duration 1h
vartio tap --duration 5m
vartio k8s --namespace staging --duration 5m
```

Write a policy from what the audit found, and run the proxy with it:

```bash
vartio analyze --file logs.json --duration 1h --export-config vartio-policy.yaml
vartio proxy --policy vartio-policy.yaml --upstream https://collector.example.com/v1/logs
```

## Documentation

- [Get started](https://justcompile.github.io/vartio/docs/getting-started/)
- [Audit your logs](https://justcompile.github.io/vartio/docs/audit/), with [cost estimates](https://justcompile.github.io/vartio/docs/audit/costs/) for common vendors
- [Run the proxy](https://justcompile.github.io/vartio/docs/proxy/): [containers and Kubernetes](https://justcompile.github.io/vartio/docs/proxy/containers/), [TLS and authentication](https://justcompile.github.io/vartio/docs/proxy/security/), [delivery and retries](https://justcompile.github.io/vartio/docs/proxy/delivery/), [operations](https://justcompile.github.io/vartio/docs/proxy/operations/), and [API keys and hashing](https://justcompile.github.io/vartio/docs/proxy/keys/)
- [Write policies](https://justcompile.github.io/vartio/docs/policies/)
- [What gets detected](https://justcompile.github.io/vartio/docs/detection/), and its limits
- [Reference](https://justcompile.github.io/vartio/docs/reference/) for every command, setting, and metric

The pages are written in `docs/content` and published with each release.

## Privacy

Audits run entirely on your machine, in memory, and vartio has no telemetry. Only `vartio proxy` sends logs anywhere, and only to the `--upstream` address you give it. [More about privacy](https://justcompile.github.io/vartio/docs/privacy/).

## Development

```bash
go test ./...
```

The command and metrics pages are generated from the code. After changing a flag or metric, update them with:

```bash
go test ./cmd ./pkg/proxy -run ReferenceIsCurrent -update
```

Before a release, run the [Long Test](https://github.com/justcompile/vartio/actions/workflows/long-test.yml) workflow on GitHub. For up to five hours, it sends logs through the proxy from a real OpenTelemetry Collector while things go wrong, and checks that every log event is accounted for, nothing arrives unmasked, and memory stays level. To run a short one yourself, see [`test/longrun/main.go`](test/longrun/main.go).

To preview the site, install [Hugo](https://gohugo.io/installation/) and run `hugo server --source docs`.

## License

Apache License 2.0. See [LICENSE](LICENSE).
