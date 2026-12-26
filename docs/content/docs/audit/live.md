---
title: Live traffic and Kubernetes
weight: 2
description: Audit logs as they arrive from OpenTelemetry or Kubernetes
---

## OpenTelemetry traffic

`vartio tap` listens on `127.0.0.1` for logs sent over OTLP/HTTP (Protobuf or JSON) and OTLP/gRPC, then prints a report. It also takes JSON and NDJSON. Point an exporter at it for a while, or press Ctrl-C to get the report early:

```bash
vartio tap --otlp-port 4318 --grpc-port 4317 --duration 5m --provider datadog
```

The logs aren't passed on, so send it a copy of your traffic rather than the only one.

## Kubernetes pods

`vartio k8s` streams the logs of the running pods in a namespace with your own kubeconfig. It only reads, and installs nothing in the cluster:

```bash
vartio k8s --namespace staging --duration 5m --provider datadog --cloud aws-nat
```

Add `--selector app=checkout` to read only some of the pods.

See the [command reference](../reference/commands.md) for every flag.
