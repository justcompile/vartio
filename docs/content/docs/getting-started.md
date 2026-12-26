---
title: Get started
weight: 1
description: Install vartio and run your first audit
---

## Install

On macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/justcompile/vartio/main/install.sh | sh
```

The script checks the download against the release's published SHA-256 checksums and stops if they don't match. Set `VERSION` to install a specific release, or `INSTALL_DIR` to change the location (default `/usr/local/bin`). Pre-releases such as `v1.0.0-rc` are only installed when named in `VERSION`.

Run `vartio --version` to see which version you have.

### Check a release's signature

Releases after v0.0.2 are also signed. To check that an archive was built by this repository's release workflow, download it from the [releases page](https://github.com/justcompile/vartio/releases) and run this with the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify <archive>.tar.gz --repo justcompile/vartio --signer-workflow justcompile/vartio/.github/workflows/release.yml
```

### Other ways to install

- **Container image:** see [Run the proxy in a container](proxy/containers.md).
- **From source:** clone the [repository](https://github.com/justcompile/vartio) and run `go build -o vartio .`

## Try the demo

The demo audits a made-up set of logs from a Finnish fintech company, so you can see a report without any logs of your own:

```bash
vartio demo
```

The report has three parts:

- **Volume and cost:** what the logs would cost over 30 days, and how much of that is noise.
- **Noisy patterns:** the messages that cost the most without telling you much.
- **Compliance risks:** the personal data and secrets found unmasked, and the service each came from.

## Audit your own logs

Export some logs as JSON, one event per line or as an array, and say how long a period they cover:

```bash
vartio analyze --file logs.json --duration 1h
```

vartio can also [listen to live OpenTelemetry traffic or read Kubernetes pods](audit/live.md).

## Fix what it found

Have the audit write a policy, then run the proxy with it. `--dry-run` counts what would be dropped and masked without sending anything on:

```bash
vartio analyze --file logs.json --duration 1h --export-config vartio-policy.yaml
vartio proxy --policy vartio-policy.yaml --dry-run
```

When you're happy with the policy, [set up the proxy](proxy/_index.md) for real.
