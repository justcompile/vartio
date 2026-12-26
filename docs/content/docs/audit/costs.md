---
title: Cost estimates
weight: 3
description: How costs are worked out, and the price presets
---

vartio scales the sample up to 30 days and multiplies it by a price per GB. The default is €2.50. Use your own prices for a better estimate, or a preset as a starting point:

```bash
vartio demo --provider datadog --cloud aws-nat
vartio analyze --file logs.json --duration 5m --rate 1.90 --egress-rate 0.12
vartio analyze --file logs.json --duration 5m --provider newrelic --cloud none
```

`--rate` and `--egress-rate` win over the presets. The presets are approximate list prices, so check them against your contract.

## Vendor presets

| `--provider` | Profile | Vendor Rate (€/GB) | Default Egress (€/GB) | Notes |
|---|---|---:|---:|---|
| `datadog` | Datadog (EU) | `€2.50` | `€0.09` | Blended ingest + 15d standard indexing + cloud egress |
| `splunk` | Splunk Cloud | `€3.00` | `€0.09` | Typical workload/ingest tier + cloud egress |
| `dynatrace` | Dynatrace Grail | `€1.85` | `€0.09` | Log Management & Analytics ingest + retention + cloud egress |
| `elastic` | Elastic Cloud | `€1.10` | `€0.09` | Managed hot/warm storage equivalent + cloud egress |
| `cloudwatch` | AWS CloudWatch (EU) | `€0.57` | `€0.00` | Standard log ingestion in `eu-north-1` / `eu-central-1` (intra-region) |
| `grafana` | Grafana Cloud Logs | `€0.50` | `€0.09` | Grafana Cloud Loki ingestion + cloud egress |
| `newrelic` | New Relic (EU) | `€0.35` | `€0.09` | Standard data ingest + cloud egress |

## Cloud network presets

| `--cloud` | Egress Profile | Egress Rate (€/GB) | Notes |
|---|---|---:|---|
| `aws` | AWS Internet Egress | `€0.085` | Standard AWS EU internet data transfer out (~$0.09/GB) |
| `aws-nat` | AWS NAT Gateway + Egress | `€0.130` | Private subnet via AWS NAT Gateway ($0.045/GB) + internet egress ($0.09/GB) |
| `gcp` | GCP Internet Egress | `€0.110` | Google Cloud EU internet egress (~$0.12/GB) |
| `azure` | Azure Internet Egress | `€0.080` | Azure EU internet data transfer out (~$0.087/GB) |
| `none` | Zero Egress (PrivateLink / Same-VPC) | `€0.000` | Intra-VPC, PrivateLink, or self-hosted collector |
