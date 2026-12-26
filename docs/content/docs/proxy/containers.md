---
title: Containers and Kubernetes
weight: 1
description: Run the proxy with Docker or on Kubernetes
---

## Docker

Releases after v0.1.1 are also published as an image for Intel and ARM, holding the same binary as the release archives:

```bash
docker run --rm --user "$(id -u)" -p 4317:4317 -p 4318:4318 -p 9090:9090 \
  -v "$PWD/vartio-policy.yaml:/etc/vartio/policy.yaml:ro" \
  -e VARTIO_HEADERS="Api-Key=YOUR_KEY" \
  ghcr.io/justcompile/vartio:{{< version >}} proxy \
  --policy /etc/vartio/policy.yaml \
  --upstream https://otlp.eu01.nr-data.net/v1/logs
```

`--user` lets the container read a policy file that only you can read, as `--export-config` creates it. In production, use a version number instead of `latest`.

The image has no shell, runs as a non-root user, and works with a read-only filesystem. Inside it, the proxy listens on all addresses instead of only `127.0.0.1`.

## Kubernetes

These settings pass the `restricted` Pod Security Standard:

```yaml
containers:
  - name: vartio
    image: ghcr.io/justcompile/vartio:{{< version >}}
    args: [proxy, --policy=/etc/vartio/policy.yaml, --upstream=https://collector.example.com/v1/logs, --log-format=json, --shutdown-delay=5s, --shutdown-timeout=20s]
    envFrom:
      - secretRef: {name: vartio} # Holds VARTIO_HEADERS, VARTIO_HASH_KEY and VARTIO_CLIENT_TOKENS
    readinessProbe:
      httpGet: {path: /readyz, port: 9090}
    livenessProbe:
      httpGet: {path: /healthz, port: 9090}
    resources:
      limits: {memory: 1Gi}
    securityContext:
      runAsNonRoot: true
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities: {drop: [ALL]}
      seccompProfile: {type: RuntimeDefault}
    volumeMounts:
      - {name: policy, mountPath: /etc/vartio}
volumes:
  - name: policy
    configMap: {name: vartio-policy}
```

Mount the ConfigMap as a folder, as above. With `subPath`, Kubernetes never updates the file, so policy changes wouldn't be picked up.

To encrypt incoming logs, mount a TLS secret, such as one that cert-manager keeps up to date, and add `--tls-cert-file=/etc/vartio-tls/tls.crt` and `--tls-key-file=/etc/vartio-tls/tls.key` to `args`:

```yaml
    volumeMounts:
      - {name: tls, mountPath: /etc/vartio-tls, readOnly: true}
volumes:
  - name: tls
    secret: {secretName: vartio-tls}
```

See [TLS and authentication](security.md) for how clients connect, and [Operations](operations.md) for how much memory to allow, and how the shutdown settings fit together.

## Check the image's signature

To check that an image was built by this repository's release workflow:

```bash
gh attestation verify oci://ghcr.io/justcompile/vartio:{{< version >}} --repo justcompile/vartio --signer-workflow justcompile/vartio/.github/workflows/release.yml
```
