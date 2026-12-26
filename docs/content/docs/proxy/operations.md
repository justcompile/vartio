---
title: Operations
weight: 4
description: Memory, health checks, policy changes, and monitoring
---

## Memory and overload

If the upstream slows down or clients send more than it can take, requests pile up in the proxy. Once they hold `--max-in-flight-mb` of log data between them, counted after decompression, new ones are told to retry until there's room. Watch `vartio_proxy_requests_refused_total` and `vartio_proxy_in_flight_bytes`: refusals now and then are fine, but steady ones mean the upstream can't keep up or the limit is too low.

Decoding a batch takes several times its size in memory, so the proxy decodes at most one per CPU at a time. Its memory use is therefore higher than the limit, and depends on the number of CPUs. In overload tests with 8 MB batches, it peaked at 310–560 MB with the default limit, on 2 to 14 CPUs, and at 190 MB with `--max-in-flight-mb 16` on 2 CPUs. Allow 1 GB for the default, or 512 MB with a limit of 16. The lowest limit is 10, the size of the largest request.

## Health checks and shutdown

`/healthz` passes while the proxy is running, and `/readyz` until it starts to shut down. A failing upstream affects neither, as restarting the proxy or taking it out of service wouldn't help. Both are on the HTTP and metrics addresses.

Kubernetes keeps sending traffic to a pod for a few seconds after telling it to stop. `--shutdown-delay` covers that gap. Together with `--shutdown-timeout`, it must stay below the pod's `terminationGracePeriodSeconds` (30 by default):

```bash
vartio proxy --shutdown-delay 5s --shutdown-timeout 20s ...
```

## Changing the policy

The proxy checks its policy file every five seconds, so a change takes effect in about ten, without a restart. This works with a Kubernetes ConfigMap, though Kubernetes itself can take a minute to update the file. [Certificates and client tokens](security.md#renewals) are reloaded the same way. Changes to other settings, headers, and the hash key need a restart.

If the changed file can't be used, the proxy logs why, sets `vartio_proxy_policy_outdated` to `1`, and keeps the current policy. That includes a policy with no rule for something the current one covers, because a file that was cut short could otherwise let personal data through. To stop masking something, give it `action: allow`.

## Monitoring

The proxy's own log covers startup, shutdown, policy changes, and problems. One that keeps happening is logged once a minute, not once per request. It never quotes the logs passing through.

| Alert on | Meaning |
|---|---|
| `vartio_proxy_events_failed_total` rising | The upstream isn't accepting logs |
| `vartio_proxy_requests_refused_total` rising steadily | The proxy is full |
| `vartio_proxy_policy_outdated` is `1` | The policy file can't be used |
| `vartio_proxy_tls_outdated` or `vartio_proxy_client_tokens_outdated` is `1` | Changed certificates or tokens can't be used |
| `vartio_proxy_tls_certificate_expiry_timestamp_seconds - time() < 7 * 86400` | The certificate expires within a week |
| `vartio_proxy_auth_failures_total` rising | Clients have a missing or wrong token, and are losing logs |
| `vartio_proxy_tls_errors_total` rising steadily | Clients can't connect over TLS |
| `vartio_proxy_crashes_total` rising | A bug in the proxy; please report it |

`vartio_proxy_processing_seconds` and `vartio_proxy_upstream_seconds` are histograms that show where time goes.

The standard Go and process metrics are there too. `process_resident_memory_bytes` shows memory use, to compare with the container's limit, and `go_build_info` has the version.

See the [metrics reference](../reference/metrics.md) for the full list.
