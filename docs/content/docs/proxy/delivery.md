---
title: Delivery and retries
weight: 3
description: What happens to logs when the upstream fails
---

The proxy tries each batch up to three times, then reports the failure to the client. It doesn't queue logs, so clients should have retries enabled (OpenTelemetry SDKs and the Collector do by default).

| Upstream result | OTLP/HTTP client sees | OTLP/gRPC client sees | Client retries? |
|---|---|---|---|
| Unreachable, timeout, or `5xx` | `502` (or `503`) | `UNAVAILABLE` | Yes |
| `429` | `429` with `Retry-After` | `UNAVAILABLE` | Yes |
| Redirect (`3xx`) | `502` | `UNAVAILABLE` | Yes |
| None, as the proxy is full or the request took over 30s to arrive | `503` | `UNAVAILABLE` | Yes |
| Accepted, but some logs rejected | `200` with `partialSuccess` | The same, in the response | No |
| None, as the proxy hit a bug (please report it) | `500` | `INTERNAL` | No |
| None, as the client's [token](security.md#tokens) was missing or wrong | `401` | `UNAUTHENTICATED` | No |
| Other `4xx` (e.g. a bad API key) | The same `4xx` | `UNAUTHENTICATED`, `PERMISSION_DENIED`, or `INVALID_ARGUMENT` | No |

Events the upstream didn't accept are counted in `vartio_proxy_events_failed_total`, not as forwarded, so alert on that metric.

## Size limit

Bodies over 10 MiB, as sent or after decompression, are refused with `413` (`RESOURCE_EXHAUSTED` over gRPC).

## Redirects

Redirects aren't followed, as that would lose the logs and could send your API key to another address. Set `--upstream` to the final address, including `https://`.

## Shutdown

On `SIGTERM` or Ctrl-C, the proxy stops taking new requests and gives those in progress up to `--shutdown-timeout` to finish. The default fits the 30 seconds Kubernetes allows. A batch that needs all three tries can take longer; it's then cut off, and the client resends it.
