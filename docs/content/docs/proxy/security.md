---
title: TLS and authentication
weight: 2
description: Encrypt incoming logs, and choose who can send them
---

By default, the proxy only listens on `127.0.0.1`, and takes logs from anyone who can reach it. If other machines send logs to it, turn on TLS so that nobody can read them on the way, and authentication so that only your own services can send them. The proxy warns at startup if it can be reached from other machines without both.

These settings apply to incoming logs over HTTP and gRPC. The connection to your upstream is encrypted when its address starts with `https://`.

## TLS

Give the proxy a certificate and its private key, both in PEM format:

```bash
vartio proxy --tls-cert-file tls.crt --tls-key-file tls.key --upstream https://collector.example.com/v1/logs
```

If an intermediate authority signed the certificate, add the intermediate certificate to the end of the same file. The proxy needs TLS 1.2 or later, and no longer takes unencrypted logs once this is on.

## Tokens

Clients prove who they are by sending a secret token with each request. Make one, and give it to the proxy in a file with one token per line:

```bash
(umask 077 && openssl rand -hex 32 > vartio-tokens.txt)
vartio proxy --client-tokens-file vartio-tokens.txt --tls-cert-file tls.crt --tls-key-file tls.key --upstream https://collector.example.com/v1/logs
```

`VARTIO_CLIENT_TOKENS` takes the same format, but changing it needs a restart. Tokens must have at least 16 characters, and lines starting with `#` are comments. Use tokens together with TLS, as anyone who can read the traffic could otherwise copy them.

### Replace a token

Clients whose token is refused get a `401`, and OpenTelemetry clients drop those logs instead of retrying. To replace a token without losing any:

1. Add the new token to the file, next to the old one.
2. Wait until the proxy logs that it's using the changed file.
3. Switch every client to the new token.
4. Remove the old token from the file.

## Client certificates

Instead of a token, or as well as one, clients can use a certificate signed by an authority that you choose:

```bash
vartio proxy --client-ca-file clients-ca.crt --tls-cert-file tls.crt --tls-key-file tls.key --upstream https://collector.example.com/v1/logs
```

Clients without a valid certificate can't connect at all. OpenTelemetry clients keep retrying for a while, so a short problem with certificates loses nothing. If tokens are on too, clients need both.

Health checks on the HTTP address need a certificate as well, so point them at the metrics address.

## Renewals

The proxy checks these files every five seconds, so renewed certificates and changed tokens take effect in about ten, without a restart. This works with cert-manager. If the changed files can't be used, for example because the key doesn't match the certificate, the proxy keeps the current ones, logs why, and sets `vartio_proxy_tls_outdated` or `vartio_proxy_client_tokens_outdated` to `1`.

Token changes apply to the next request. Certificate changes only apply to new connections, so to shut out a client whose authority you've removed, restart the proxy.

## Set up clients

OpenTelemetry SDKs can be set up with environment variables. Leave out the lines you don't need:

```bash
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=https://vartio.example.com:4318/v1/logs
export OTEL_EXPORTER_OTLP_LOGS_HEADERS="Authorization=Bearer%20YOUR_TOKEN"
export OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE=/etc/otel/ca.crt          # If a private authority signed the proxy's certificate
export OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE=/etc/otel/client.crt
export OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY=/etc/otel/client.key
```

For gRPC, use port `4317` and leave out `/v1/logs`.

In an OpenTelemetry Collector, `bearertokenauth` reads the token from a file and picks up changes to it:

```yaml
extensions:
  bearertokenauth:
    filename: /etc/otel/vartio-token

exporters:
  otlp_grpc:
    endpoint: vartio.example.com:4317
    auth:
      authenticator: bearertokenauth
    tls:
      ca_file: /etc/otel/ca.crt
      cert_file: /etc/otel/client.crt
      key_file: /etc/otel/client.key

service:
  extensions: [bearertokenauth]
  pipelines:
    logs:
      exporters: [otlp_grpc] # Along with your receivers and processors
```

Older Collectors call this exporter `otlp`.

## Health checks and metrics

The metrics address has no TLS or authentication, because Kubernetes and Prometheus need to reach it. It serves counts and timings, never anything from the logs. `/healthz` and `/readyz` never need a token.
