package engine

import (
	"regexp"
	"strings"
)

// errorLevels maps the names loggers use for errors to the three that the default drop rule exceptions check.
// "50" and "60" are the numeric error and fatal levels of the Node.js loggers pino and bunyan.
var errorLevels = map[string]string{
	"ERROR": "ERROR", "ERR": "ERROR", "SEVERE": "ERROR", "50": "ERROR",
	"CRITICAL": "CRITICAL", "CRIT": "CRITICAL",
	"FATAL": "FATAL", "PANIC": "FATAL", "ALERT": "FATAL", "EMERG": "FATAL", "EMERGENCY": "FATAL", "60": "FATAL",
}

var (
	// level=error, "severity": "ERROR", and the same inside escaped JSON
	levelKeyRegex = regexp.MustCompile(`(?i)\b(?:level|levelname|severity|lvl)\\?["']?\s*[=:]\s*\\?["']?([a-z]+|[56]0)\b`)

	// A level as a word of its own near the start of a line: "2026-01-02 10:00:00 ERROR ...", "[ERROR]", "ERROR:"
	levelWordRegex = regexp.MustCompile(`(?:^|[\s\[|(<"'])(TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|SEVERE|CRITICAL|CRIT|FATAL|PANIC|ALERT|EMERG|EMERGENCY)(?:[\s\]|)>"':,;]|$)`)

	// klog (Kubernetes): "E0102 10:00:00.000000 ..."
	klogErrorRegex = regexp.MustCompile(`^[EF]\d{4} \d{2}:\d{2}:\d{2}`)
)

// levelWordWindow is how much of a message is searched for a bare level word. Further in, it's likely prose.
const levelWordWindow = 200

func isLevelKey(normK string) bool {
	switch normK {
	case "level", "severity", "loglevel", "log.level", "levelname", "lvl", "severitytext":
		return true
	}
	return false
}

// normalizeLevel uppercases a level and maps other names for errors to ERROR, CRITICAL or FATAL.
func normalizeLevel(v any) string {
	level := strings.ToUpper(strings.TrimSpace(ValueText(v)))
	if known, ok := errorLevels[level]; ok {
		return known
	}
	return level
}

// mergeLevel picks between two level fields of one event: an error always wins, so none is hidden.
func mergeLevel(current, next string) string {
	if current == "" || errorLevels[next] != "" {
		return next
	}
	return current
}

// inferErrorLevel finds an error level in the text of an event that has no level field, as with plain container
// logs. It returns "" for anything else: it exists to stop errors being dropped, not to classify messages.
func inferErrorLevel(msg string) string {
	for _, m := range levelKeyRegex.FindAllStringSubmatch(msg, -1) {
		if level := errorLevels[strings.ToUpper(m[1])]; level != "" {
			return level
		}
	}
	if m := levelWordRegex.FindStringSubmatch(msg[:min(len(msg), levelWordWindow)]); m != nil {
		return errorLevels[m[1]] // The first level word is the message's own, so "INFO retrying after ERROR" isn't an error
	}
	if klogErrorRegex.MatchString(msg) || strings.HasPrefix(msg, "panic: ") ||
		strings.Contains(msg, "Traceback (most recent call last)") || strings.Contains(msg, "\n\tat ") {
		return "ERROR"
	}
	return ""
}
