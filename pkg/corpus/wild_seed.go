package corpus

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type WildEntry struct {
	Service string
	Message string
	Fields  map[string]any
}

// EmbeddedWildLogs provides a diverse, multi-ecosystem collection of real-world production log
// formats (Kubernetes, Envoy/NGINX, Linux/systemd, OpenStack, Spark/HDFS, PostgreSQL, Go/Java
// stack traces, fintech IDs, and ANSI output) free of synthetic PII.
func EmbeddedWildLogs() []WildEntry {
	return []WildEntry{
		// 1. Kubernetes kubelet / apiserver / coredns (klog & CRI)
		{Service: "kubelet", Message: `I1208 04:11:02.418921    1492 pleg.go:138] GenericPLEG: Relisting pod="staging/checkout-7d9f8b6c4-x92lm" uid="9f81c2d0-4a11-4b8e-9c10-71a0e8192b33"`},
		{Service: "kube-apiserver", Message: `I1208 04:11:03.112004       1 httplog.go:132] "HTTP" verb="LIST" URI="/apis/apps/v1/namespaces/staging/deployments" latency="3.84129ms" userAgent="kubectl/v1.31.2" resp=200`},
		{Service: "coredns", Message: `[INFO] plugin/kubernetes: pkg/kubecache synced 148 services and 312 endpoints in 14.2ms`},
		{Service: "containerd", Message: `time="2026-12-08T04:11:04.009182Z" level=info msg="PullImage sha256:9c7a54a9a43cca047013b82af109fe963fde787f63f9e016fdc3384500c2823d completed"`},

		// 2. Envoy / Istio & NGINX access logs (healthy non-probe routes)
		{Service: "envoy-edge", Message: `[2026-12-08T04:11:05.123Z] "POST /v2/orders/confirm HTTP/2" 200 - via_upstream - "-" 1428 512 18 17 "-" "Mozilla/5.0" "req-88f12a9c-0012-4c91-a81b-2291004abcde" "api.nordic.internal" "cluster.local:8443"`},
		{Service: "nginx-ingress", Message: `POST /graphql?op=GetAccountBalances HTTP/2.0 200 4819 "-" "okhttp/4.12.0" rt=0.024 uct="0.001" uht="0.023" urt="0.023"`},
		{Service: "envoy-edge", Message: `[2026-12-08T04:11:06.881Z] "GET /static/app.bundle.8f91a2c.js HTTP/2" 304 - "-" 0 0 1 1 "-" "Safari/605.1.15"`},

		// 3. Linux systemd / sshd / kernel syslog
		{Service: "systemd", Message: `Started serial-getty@ttyS0.service - Serial Getty on ttyS0.`},
		{Service: "systemd", Message: `Created slice user-1000.slice - User Slice of UID 1000 (unit user@1000.service).`},
		{Service: "kernel", Message: `[84912.441029] eth0: link up, 10000Mbps, full-duplex, lpa 0x05E1 mac 00:1a:2b:3c:4d:5e`},
		{Service: "CRON", Message: `pam_unix(cron:session): session closed for user logrotate(uid=0)`},

		// 4. OpenStack Nova / Neutron style logs
		{Service: "nova-compute", Message: `INFO nova.compute.manager [req-3f81a2b4-7c90-4e12-b891-001122334455 - - - - -] [instance: d9120a11-88c1-44f2-9102-abcdef012345] VM Resumed (Lifecycle Event)`},
		{Service: "nova-scheduler", Message: `INFO nova.filters [req-99182736-1111-2222-3333-444455556666] Filtering removed 0 hosts for 1 instance(s) in 2.41ms`},
		{Service: "neutron-l3", Message: `INFO neutron.agent.l3.agent [-] Finished synchronizing routers_updated queue batch_size=14 elapsed=0.118s`},

		// 5. Apache Spark / HDFS distributed storage logs
		{Service: "hdfs-datanode", Message: `INFO org.apache.hadoop.hdfs.server.datanode.DataNode: Receiving block BP-192837465-20261208:blk_1073741825_1001 src: /var/data/dn01 dest: /var/data/dn02`},
		{Service: "spark-executor", Message: `INFO Executor: Finished task 42.0 in stage 17.0 (TID 8912). 4912 bytes result sent to driver in 19 ms`},
		{Service: "spark-memory", Message: `INFO MemoryStore: Block broadcast_19_piece0 stored as bytes in memory (estimated size 198.4 KiB, free 3.4 GiB)`},

		// 6. PostgreSQL / pgbouncer database logs
		{Service: "postgres", Message: `2026-12-08 04:12:00.114 UTC [2819] LOG:  checkpoint complete: wrote 418 buffers (2.6%); 0 WAL file(s) added, 1 removed, 0 recycled; write=3.812 s, sync=0.019 s, total=3.844 s; lsn=0/4A0019F8`},
		{Service: "postgres", Message: `2026-12-08 04:12:01.002 UTC [9104] LOG:  duration: 18.442 ms  execute <unnamed>: SELECT id, currency, status FROM ledger_entries WHERE batch_ref = $1 LIMIT 100`},
		{Service: "pgbouncer", Message: `LOG C-0x55d8f1a20410: app_db/app_ro@unix:5432 login attempt: db=app_db user=app_ro tls=TLSv1.3/TLS_AES_256_GCM_SHA384`},

		// 7. Go multi-line panic / stack traces & structured slog
		{Service: "settlement-worker", Message: "WARN transient upstream timeout; backing off\ngoroutine 184 [running]:\ngithub.com/justcompile/ledger/internal/rpc.(*Client).Do(0x140002a4000, {0x104c8a120, 0x14000512070})\n\t/workspace/internal/rpc/client.go:142 +0x2b8"},
		{Service: "risk-scorer", Fields: map[string]any{"level": "INFO", "latency_ms": 8, "status_code": 200, "model_ver": "v2.14.0-rc1", "message": "Evaluated fraud features vector_dim=128 score=0.0142"}},

		// 8. Java / Kafka Spring Boot logs & stack traces
		{Service: "kafka-Connect", Message: "WARN [Producer clientId=connect-worker-2] Got error produce response with correlation id 44192 on topic-partition settlements-4, retrying (2 attempts left)\norg.apache.kafka.common.errors.NotLeaderOrFollowerException: For requests intended only for the leader"},
		{Service: "spring-orders", Message: `INFO  o.s.w.s.DispatcherServlet - Completed 201 CREATED in 31ms bean=OrderController@7f8a9b2c`},

		// 9. Fintech / SaaS IDs, git SHAs, Stripe-like refs, ANSI logs
		{Service: "webhook-dispatcher", Message: `Delivered event evt_3MtwBwLkdIwHu7ix28a3tqPa for payment_intent pi_3MtwBwLkdIwHu7ix00998877 commit=a94a8fe5ccb19ba61c4c0873d391e987982fbbd3`},
		{Service: "node-ssr", Message: "\x1b[32mINFO\x1b[0m Rendered route /fi/enterprise/pricing in 11.4ms (cache=HIT, build_id=20261208-0400)"},
	}
}

// LoadWildLogDir reads all .log, .txt, .json, and .ndjson/.jsonl files in dir (e.g. downloaded Loghub corpora)
// into WildEntry records for Golden Manifest injection and differential verification.
func LoadWildLogDir(dir string) ([]WildEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read wild log dir %q: %w", dir, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var out []WildEntry
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".log", ".txt", ".json", ".ndjson", ".jsonl":
		default:
			continue
		}

		svc := strings.TrimSuffix(name, filepath.Ext(name))
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}

		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 4<<20)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "{") {
				var m map[string]any
				if err := json.Unmarshal([]byte(line), &m); err == nil && m != nil {
					out = append(out, WildEntry{Service: svc, Fields: m})
					continue
				}
			}
			out = append(out, WildEntry{Service: svc, Message: line})
		}
		_ = f.Close()
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("scan %s: %w", name, err)
		}
	}
	return out, nil
}
