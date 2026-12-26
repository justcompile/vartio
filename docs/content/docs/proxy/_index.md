---
title: Run the proxy
weight: 3
description: Drop noise and mask personal data before logs leave your network
---

`vartio proxy` sits between your services and your OpenTelemetry Collector or log vendor. It applies a [policy](../policies.md) to every log event: noise is dropped, and personal data is hashed or redacted. OpenTelemetry trace IDs, span IDs, and resource details are kept.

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

Without `--policy`, the proxy uses a default one that drops health checks, debug messages, and events over 8 KB, except errors, and masks every supported type of personal data.

Then point your services' OTLP exporters at the proxy. It takes OTLP over HTTP (Protobuf or JSON) and gRPC, and plain JSON or NDJSON over HTTP.

> [!WARNING]
> With the addresses above, any machine that can reach the proxy can send logs through it, unencrypted. Unless you trust the whole network, [turn on TLS and authentication](security.md).

The proxy only takes logs. Traces and metrics sent to `/v1/traces` or `/v1/metrics` get a `404`, so point those exporters straight at your collector or vendor.

## Next steps

- [Run it in a container](containers.md), with Docker or on Kubernetes.
- [TLS and authentication](security.md): encrypt incoming logs, and choose who can send them.
- [Delivery and retries](delivery.md): what happens when the upstream fails.
- [Operations](operations.md): memory, health checks, monitoring, and changing the policy.
- [API keys and hashing](keys.md): keep credentials out of command lines, and keep hashes stable.
- [Command reference](../reference/commands.md#vartio-proxy): every flag.
