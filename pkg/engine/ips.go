package engine

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	ipv4Regex = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	ipv6Regex = regexp.MustCompile(`(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F:.]*[0-9a-fA-F]|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F:.]*[0-9a-fA-F]|[0-9a-fA-F]{1,4}::`)

	// versionContextRegex matches text that ends by introducing a version number. Products are listed by name because
	// a word and a slash isn't enough: Java writes addresses as "host/203.0.113.9".
	versionContextRegex = regexp.MustCompile(
		`(?:(?i:version|(?:^|[^a-z])b?ver)[\\"']*\s*[=: /]\s*[\\"']*v?` + // version=, "browser_version": "
			`|;\s*v=[\\"']*` + // Client hints: "Chromium";v="120.0.6099.71"
			`|\b(?:Edge/|Java[/ ]|(?:Chrome|Chromium|HeadlessChrome|CriOS|Edg|EdgA|EdgiOS|EdgW|OPR|OPT|OPX|Opera|YaBrowser|Yowser` +
			`|YaApp_Android|YaSearchBrowser|Vivaldi|Brave|Whale|Firefox|FxiOS|Safari|SamsungBrowser|UCBrowser|MiuiBrowser` +
			`|HuaweiBrowser|DuckDuckGo|Electron|GSA|Instagram|FBAV)[\\"']*[/=][\\"']*))$`)

	dottedVersionRegex = regexp.MustCompile(`^v?\d+(?:\.\d+)+$`)

	// Address blocks that never identify a person on the internet, beyond those netip has methods for
	internalPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),     // "This network"
		netip.MustParsePrefix("100.64.0.0/10"), // Shared address space, used inside carriers and by Kubernetes
		netip.MustParsePrefix("240.0.0.0/4"),   // Reserved, and broadcast
	}
)

// versionContextWindow is how many bytes before an address are searched for versionContextRegex.
const versionContextWindow = 40

func isInternalAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range internalPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// replaceIPv4 replaces each IPv4 address in raw with the result of mask, which is told whether it's a PIIIPv4 or a
// PIIInternalIP. Version numbers and other dotted numbers are skipped.
func replaceIPv4(raw []byte, mask func(m []byte, t PIIType) []byte) []byte {
	var out []byte
	last := 0
	for _, loc := range ipv4Regex.FindAllIndex(raw, -1) {
		start, end := loc[0], loc[1]
		addr, err := netip.ParseAddr(string(raw[start:end]))
		if err != nil || isDottedNumber(raw, start, end) {
			continue
		}
		t := PIIIPv4
		if isInternalAddr(addr) {
			t = PIIInternalIP
		}
		out = append(out, raw[last:start]...)
		out = append(out, mask(raw[start:end], t)...)
		last = end
	}
	if last == 0 {
		return raw
	}
	return append(out, raw[last:]...)
}

// isDottedNumber reports whether the IPv4 lookalike at raw[start:end] is really a version or part of a longer number.
func isDottedNumber(raw []byte, start, end int) bool {
	if start >= 2 && raw[start-1] == '.' && isDigit(raw[start-2]) {
		return true // The tail of something longer, such as 442.0.0.44.115
	}
	// An OID such as 1.3.6.1.4.1 has six parts or more. Five can be an address and port, as tcpdump writes them.
	parts := 4
	for i := end; i+1 < len(raw) && raw[i] == '.' && isDigit(raw[i+1]); parts++ {
		for i++; i < len(raw) && isDigit(raw[i]); i++ {
		}
	}
	if parts >= 6 {
		return true
	}
	// Browsers now report versions as 120.0.0.0. As an address, that names a whole network.
	if strings.HasSuffix(string(raw[start:end]), ".0.0") {
		return true
	}
	return versionContextRegex.Match(raw[max(0, start-versionContextWindow):start])
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// replaceIPv6 is replaceIPv4 for IPv6 addresses.
func replaceIPv6(raw []byte, mask func(m []byte, t PIIType) []byte) []byte {
	return ipv6Regex.ReplaceAllFunc(raw, func(m []byte) []byte {
		if !isValidIPv6Token(m) {
			return m
		}
		return mask(m, ipType(string(m), PIIIPv6))
	})
}

// ipType returns PIIInternalIP if val is an internal address, with or without a port, and otherwise fallback.
func ipType(val string, fallback PIIType) PIIType {
	val = strings.TrimSpace(val)
	addr, err := netip.ParseAddr(val)
	if err != nil {
		withPort, err := netip.ParseAddrPort(val)
		if err != nil {
			return fallback
		}
		addr = withPort.Addr()
	}
	if isInternalAddr(addr) {
		return PIIInternalIP
	}
	return fallback
}

// classifyIPField returns the type of a field whose name says it holds an address.
func classifyIPField(piiType PIIType, val string) PIIType {
	if piiType != PIIIPv4 && piiType != PIIIPv6 {
		return piiType
	}
	if piiType == PIIIPv4 && strings.ContainsRune(val, ':') && isValidIPv6Token([]byte(val)) {
		piiType = PIIIPv6
	}
	return ipType(val, piiType)
}

// isVersionField reports whether a field named after a version holds only a version number, which may look like an
// IPv4 address.
func isVersionField(normK, val string) bool {
	return (strings.HasSuffix(normK, "version") || normK == "ver" || normK == "bver") && dottedVersionRegex.MatchString(val)
}
