---
title: Settings
weight: 2
description: Environment variables and the config file
---

Every flag in the [command reference](commands.md) that lists a variable can be set in three ways. The first one found is used:

1. The flag, such as `--max-in-flight-mb 32`.
2. The environment variable, such as `VARTIO_MAX_IN_FLIGHT_MB=32`.
3. A config file, with flag names as keys:

```yaml
upstream: https://collector.example.com/v1/logs
policy: /etc/vartio/policy.yaml
max-in-flight-mb: 32
```

vartio looks for `config.yaml` in the current directory, then in `~/.vartio/`. Use `--config` for a file elsewhere.

Three secrets have no flag, as other users on the machine can see command lines:

| Variable | Meaning | As a file |
|---|---|---|
| `VARTIO_HEADERS` | Headers to send upstream, such as API keys, one `Key=Value` per line | `--headers-file` |
| `VARTIO_HASH_KEY` | The secret key for hashed values | `--hash-key-file` |
| `VARTIO_CLIENT_TOKENS` | Tokens that clients must send, one per line | `--client-tokens-file` |

If both are given, headers are combined and the file wins where they differ. For the other two, only the file is used.
