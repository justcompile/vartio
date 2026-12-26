---
title: Metrics
weight: 3
description: What the proxy reports to Prometheus
generated: true
---

<!-- Generated from the code by pkg/proxy/docs_test.go. Don't edit it by hand. -->

The proxy serves these at `/metrics` on its `--metrics-addr`, along with the standard Go and process metrics. See [Monitoring](../proxy/operations.md#monitoring) for the ones to alert on.

| Metric | Type | Meaning |
|---|---|---|
| `vartio_proxy_auth_failures_total` | counter | Requests refused because the client's token was missing or wrong. |
| `vartio_proxy_bytes_forwarded_total` | counter | Uncompressed payload bytes forwarded upstream. |
| `vartio_proxy_bytes_received_total` | counter | Raw uncompressed payload bytes received. |
| `vartio_proxy_bytes_saved_total` | counter | Uncompressed payload bytes saved before upstream ingestion. |
| `vartio_proxy_client_tokens_outdated` | gauge | 1 while a changed client tokens file can't be used and the earlier tokens are in effect. |
| `vartio_proxy_crashes_total` | counter | Requests that failed because of a bug in the proxy. |
| `vartio_proxy_events_dropped_total` | counter | Total noisy log events dropped by policy. |
| `vartio_proxy_events_failed_total` | counter | Total log events the upstream did not accept. Clients may resend them, unless the upstream rejected them individually. |
| `vartio_proxy_events_forwarded_total` | counter | Total log events forwarded upstream after filtering. |
| `vartio_proxy_events_received_total` | counter | Total log events ingested by the proxy. |
| `vartio_proxy_in_flight_bytes` | gauge | Log data held by requests in progress. |
| `vartio_proxy_in_flight_limit_bytes` | gauge | Requests are refused above this much data in progress. |
| `vartio_proxy_pii_scrubbed_total`, by `type` | counter | Total PII and secret tokens hashed or redacted. |
| `vartio_proxy_policy_outdated` | gauge | 1 while the policy file can't be used and an earlier policy is in effect. |
| `vartio_proxy_policy_reload_failures_total` | counter | Times a changed policy file couldn't be used. |
| `vartio_proxy_policy_reloads_total` | counter | Times a changed policy file was put into effect. |
| `vartio_proxy_processing_seconds` | histogram | Time to decode, filter and scrub a batch, not counting any wait for a free CPU. |
| `vartio_proxy_requests_refused_total` | counter | Requests refused because too much data was in progress. Clients should resend them. |
| `vartio_proxy_tls_certificate_expiry_timestamp_seconds` | gauge | When the certificate for incoming connections expires. Only there if TLS is on. |
| `vartio_proxy_tls_errors_total` | counter | Connections that failed because of TLS, such as a missing or expired client certificate. |
| `vartio_proxy_tls_outdated` | gauge | 1 while changed TLS files can't be used and the earlier ones are in effect. |
| `vartio_proxy_upstream_errors_total` | counter | Total upstream HTTP forwarding failures. |
| `vartio_proxy_upstream_requests_total` | counter | Total upstream HTTP forwarding attempts. |
| `vartio_proxy_upstream_seconds` | histogram | Time the upstream took to answer each try at sending a batch, or to fail. |
