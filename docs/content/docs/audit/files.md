---
title: Log files and exports
weight: 1
description: Audit exported logs from a file or stdin
---

`vartio analyze` reads a JSON array or one JSON event per line, plain or gzipped, from a file or from stdin:

```bash
vartio analyze --file logs.json --duration 5m --rate 2.50
# Stream compressed exports or stdin in constant memory:
vartio analyze --file prod-logs.jsonl.gz --duration 1h
zcat prod-logs.jsonl.gz | vartio analyze --file - --duration 1h
```

`--duration` is how long a period the logs cover, which the cost estimate needs. If you leave it out, vartio works it out from the timestamps in the logs when it can.

See the [command reference](../reference/commands.md) for every flag.

## Exports from VictoriaLogs and other tools

VictoriaLogs query results can be piped straight in:

```bash
curl -s http://localhost:9428/select/logsql/query -d 'query=_time:1h' | vartio analyze --file - --duration 1h
```

The message is read from `_msg`, `message`, `msg`, or `log`. The service comes from `service`, `service_name`, `app`, or `application`, and otherwise from the Kubernetes app label, deployment, or container name that collectors such as Fluent Bit, Vector, Filebeat, Datadog, and OpenTelemetry add. Rules for particular `services` use the same names.
