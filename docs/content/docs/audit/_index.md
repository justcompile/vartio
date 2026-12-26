---
title: Audit your logs
weight: 2
---

An audit reads a sample of your logs and reports what they cost, what's noise, and what personal data and secrets they contain. It only reads, and nothing leaves your machine.

- [Log files and exports](files.md)
- [Live traffic and Kubernetes](live.md)
- [Cost estimates](costs.md)

## Use the results

Every kind of audit takes these flags:

- `--format json` prints the report as JSON, for scripts.
- `--fail-on-pii` exits with an error if anything unmasked is found, so a CI job can fail.
- `--export-config vartio-policy.yaml` writes a [policy](../policies.md) for the [proxy](../proxy/_index.md) that drops the noise it found and masks personal data.
