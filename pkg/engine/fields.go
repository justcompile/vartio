package engine

import "strings"

// messageKeys are the fields that hold an event's text, best first. "_msg" is VictoriaLogs' name for it.
var messageKeys = []string{"_msg", "message", "msg", "log"}

// extractMessage returns an event's text, or "" if it has none.
func extractMessage(fields map[string]any) string {
	for _, key := range messageKeys {
		if msg, ok := fields[key].(string); ok && msg != "" {
			return msg
		}
	}
	return ""
}

// serviceField is a place that log collectors put a workload's name.
type serviceField struct {
	flat string   // Joined with dots, as VictoriaLogs, Datadog and OpenTelemetry write it
	path []string // The same as nested objects, as Fluent Bit, Vector and Filebeat write it
}

// serviceFields lists them best first: a name chosen for the service, then Kubernetes labels, then containers.
var serviceFields = func() []serviceField {
	var out []serviceField
	for _, path := range [][]string{
		{"service"}, {"service_name"}, {"app"}, {"application"}, {"service", "name"},
		{"kubernetes", "pod_labels", "app.kubernetes.io/name"}, {"kubernetes", "pod_labels", "app"},
		{"kubernetes", "labels", "app.kubernetes.io/name"}, {"kubernetes", "labels", "app_kubernetes_io/name"},
		{"kubernetes", "labels", "app"},
		{"kube_app_name"}, {"kube_deployment"}, {"k8s", "deployment", "name"},
		{"kubernetes", "container_name"}, {"kubernetes", "container", "name"}, {"k8s", "container", "name"},
		{"kube_container_name"}, {"container_name"}, {"container", "name"}, {"container"}, {"job"},
		{"SYSLOG_IDENTIFIER"}, {"_SYSTEMD_UNIT"},
	} {
		out = append(out, serviceField{strings.Join(path, "."), path})
	}
	return out
}()

// ExtractService returns the name of the service an event came from, or "unknown".
func ExtractService(fields map[string]any) string {
	for _, f := range serviceFields {
		if v, ok := fields[f.flat].(string); ok && v != "" {
			return v
		}
		if len(f.path) == 1 {
			continue
		}
		var v any = fields
		for _, key := range f.path {
			m, ok := v.(map[string]any)
			if !ok {
				v = nil
				break
			}
			v = m[key]
		}
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return "unknown"
}

// statusLevel returns the error level in a "status" field, which Datadog uses for the level rather than an HTTP code.
func statusLevel(v any) string {
	if s, ok := v.(string); ok {
		if _, isCode := toInt(s); !isCode {
			return errorLevels[strings.ToUpper(strings.TrimSpace(s))]
		}
	}
	return ""
}

// DropExportMetadata removes the fields that VictoriaLogs adds to every event it returns. They repeat other fields
// and were never sent to it, so they'd be counted twice.
func DropExportMetadata(fields map[string]any) {
	if _, ok := fields["_stream_id"]; ok {
		delete(fields, "_stream_id")
		delete(fields, "_stream")
	}
}
