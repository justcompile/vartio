---
title: Policies
weight: 4
description: Choose what to drop, sample, keep, hash, or redact
---

A policy is a YAML file that tells the [proxy](proxy/_index.md) what to drop and what to mask. The easiest start is one written by an audit:

```bash
vartio analyze --file logs.json --duration 1h --export-config vartio-policy.yaml
```

Check a policy after editing it. Unknown fields, classes, and types are rejected, so a typo can't silently turn a rule off:

```bash
vartio validate --policy vartio-policy.yaml
```

This example shows most of what a policy can do:

```yaml
version: "1"
drop_patterns:
  # Always keep these. Rules are tried from top to bottom
  - name: keep-canary-and-vips
    action: keep
    when: 'service == "canary-api" || fields["vip"] == true'

  # Drop health checks, unless they fail or are slow
  - name: drop-healthy-probes
    class: health_check
    action: drop
    unless: 'status_code >= 400 || latency_ms >= 1000 || error != ""'

  # Keep 5% of debug logs, chosen by trace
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

## Drop rules

Rules under `drop_patterns` are tried from top to bottom, and the first one that matches decides. An event that matches none is kept.

| Field | Meaning |
|---|---|
| `name` | A label for people. Optional |
| `class` | Matches events of one kind: `health_check`, `debug_log`, or `oversized_payload` (over 8 KB) |
| `template` | Matches messages with this pattern, as shown in the audit report. Exported policies use these |
| `when` | An expression that must be true for the rule to match |
| `unless` | An expression that stops the rule from matching |
| `action` | `drop` (the default), `keep`, or `sample` |
| `sample_rate` | With `sample`, the share of events to keep, from `0` to `1` |

A rule needs a `class`, a `template`, or a `when`; otherwise it matches nothing. Sampling goes by trace ID, so a trace's logs are kept or dropped together.

### Errors are kept

Exported policies and the default one automatically include safety exceptions so failing probes (`4xx`/`5xx`), high-latency spikes, and error logs are never dropped.

If an event has no level field, as with plain container logs, `vartio` looks for one in the message before dropping it: `ERROR` near the start, `level=error`, `"severity": "ERROR"`, or a stack trace. Other names for errors, such as `SEVERE` or `PANIC`, count as `ERROR`, `CRITICAL`, or `FATAL` in rule expressions. An event with a level field that isn't an error, such as `INFO`, is taken at its word. Rules you write yourself need their own `unless`, as in the example above.


## Masking rules

Rules under `pii_rules` say what to do with each [type of personal data](detection.md). For each type, the first rule that matches decides. A type with no matching rule isn't masked, so the proxy and `vartio validate` warn about any type a policy doesn't mention.

| Field | Meaning |
|---|---|
| `type` | The type to mask, such as `email` or `hetu` |
| `action` | `redact` replaces the value with a label, `hash` with a [token that stays the same for the same value](proxy/keys.md), and `allow` leaves it |
| `services` | Only match events from these services. Optional |
| `when`, `unless` | Expressions, as for drop rules |

Exported policies cover every type for all services, including those not seen in the sample. To exempt a service, add an `allow` rule above the one it should override:

```yaml
version: "1"
pii_rules:
  - type: email
    action: allow
    services: [newsletter]
  - type: email
    action: hash
```

## Expressions

`when` and `unless` use the [Expr language](https://expr-lang.org/docs/language-definition), with these variables:

| Variable | Meaning |
|---|---|
| `service` | The service that sent the event |
| `level` | The level, such as `INFO` or `ERROR` |
| `message` | The message |
| `class` | The kind of noise, as in drop rules, or empty |
| `status_code` | The HTTP status, or `0` if there is none |
| `latency_ms` | The duration in milliseconds, or `0` |
| `error` | The error text, or empty |
| `env` | The environment, such as `production` |
| `trace_id` | The trace ID, or empty |
| `bytes` | The size of the event |
| `fields["<key>"]` | Any other field |
