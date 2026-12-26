---
title: API keys and hashing
weight: 4
description: Keep credentials safe, and keep hashed values stable
---

## API keys

Give the proxy your vendor's API key in a file with `--headers-file`, one `Key=Value` per line, or in the environment. Other users on the machine can see command lines, so keep keys out of `--header`.

`VARTIO_HEADERS` takes the same format as `--headers-file`, which suits a Kubernetes secret:

```bash
VARTIO_HEADERS='Api-Key=YOUR_KEY' vartio proxy --upstream ...
```

If a header is set more than once, `--header` wins over the file, and the file over the environment. If your vendor puts the key in the address itself, set `VARTIO_UPSTREAM` instead of `--upstream`. Only the scheme and host are ever printed.

## Hashed values and the hash key

`action: hash` replaces a value with a short HMAC-SHA256 token, so the same value always gets the same token and logs can still be correlated. The key must stay secret: IP addresses and national IDs have so few possible values that anyone holding the key can reverse the tokens. Under GDPR, hashed values are still pseudonymised personal data; use `action: redact` where you don't need correlation.

If no key is set, the proxy picks a random one each time it starts, so tokens won't match across restarts or replicas. To keep them stable, give every replica the same key (at least 16 bytes):

```bash
openssl rand -hex 32 > vartio-hash.key && chmod 600 vartio-hash.key
vartio proxy --hash-key-file vartio-hash.key --upstream ...
```
