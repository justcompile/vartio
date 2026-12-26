---
title: Privacy
weight: 6
description: What vartio does, and does not do, with your logs
---

- **Audits stay on your machine.** Reading, detection, and reporting all happen in memory. `analyze`, `demo`, and `tap` make no outbound connections, and `tap` only listens on `127.0.0.1`. `k8s` talks to your cluster with your own kubeconfig, and only reads.
- **No telemetry.** vartio never reports how you use it.
- **The proxy sends logs to one place:** the `--upstream` address you give it. It doesn't follow redirects, so your logs and API key can't be sent elsewhere.
- **The proxy's own log never quotes the logs passing through.** Neither do its metrics, which are only counts and timings.
- **Hashed values are still personal data under GDPR.** Use `redact` where you don't need to correlate them. See [API keys and hashing](proxy/keys.md#hashed-values-and-the-hash-key).

This site doesn't use cookies or analytics, and loads nothing from other sites. It's hosted by GitHub, which [logs visitors' IP addresses](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#data-collection) for security.
