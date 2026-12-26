---
title: vartio
description: Local log cost audits, and detection and masking of Nordic and EU personal data
layout: hextra-home
---

{{< hextra/hero-headline >}}
  Cheaper logs, without the personal data
{{< /hextra/hero-headline >}}

{{< hextra/hero-subtitle style="margin: 1.5rem 0" >}}
  vartio finds what your logs waste money on and what personal data they leak, all on your own machine. Then it runs as a proxy that fixes both before your logs leave your network.
{{< /hextra/hero-subtitle >}}

{{< hextra/hero-button text="Get started" link="docs/getting-started" style="margin-bottom: 3rem" >}}

{{< hextra/feature-grid >}}
  {{< hextra/feature-card link="docs/audit" title="Audit your logs" subtitle="See what health checks and debug messages cost you, from files, live OpenTelemetry traffic, or Kubernetes pods." >}}
  {{< hextra/feature-card link="docs/detection" title="Find personal data" subtitle="Finnish, Swedish, and Norwegian IDs, IBANs, cards, emails, passwords, and API keys, checked to avoid false alarms." >}}
  {{< hextra/feature-card link="docs/proxy" title="Run the proxy" subtitle="Drop noise and mask personal data in flight, in front of an OpenTelemetry Collector or your log vendor." >}}
  {{< hextra/feature-card link="docs/policies" title="Write policies" subtitle="Choose what to drop, sample, keep, hash, or redact. Errors are kept by default." >}}
  {{< hextra/feature-card link="docs/privacy" title="Keep it private" subtitle="Audits run in memory on your machine, with no telemetry." >}}
  {{< hextra/feature-card link="docs/reference" title="Look it up" subtitle="Every command, setting, and metric." >}}
{{< /hextra/feature-grid >}}
