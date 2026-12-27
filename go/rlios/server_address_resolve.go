package rlios

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	HeaderServerAddressResolveEnable    = "server-address-resolve-enable"
	HeaderServerAddressResolveDNSDomain = "server-address-resolve-dns-domain"
	HeaderServerAddressResolveDNSIP     = "server-address-resolve-dns-ip"

	DefaultServerAddressResolveDNSDomain = "https://dns.google/dns-query"
	DefaultServerAddressResolveDNSIP     = "8.8.8.8"

	defaultDoHPath           = "/dns-query"
	serverResolveHeadMaxByte = 16384
)

var knownDoHByIP = map[string]string{
	"77.88.8.8":       "https://common.dot.dns.yandex.net/dns-query",
	"77.88.8.1":       "https://common.dot.dns.yandex.net/dns-query",
	"8.8.8.8":         "https://dns.google/dns-query",
	"8.8.4.4":         "https://dns.google/dns-query",
	"1.1.1.1":         "https://cloudflare-dns.com/dns-query",
	"1.0.0.1":         "https://cloudflare-dns.com/dns-query",
	"9.9.9.9":         "https://dns.quad9.net/dns-query",
	"149.112.112.112": "https://dns.quad9.net/dns-query",
	"94.140.14.14":    "https://dns.adguard-dns.com/dns-query",
	"94.140.15.15":    "https://dns.adguard-dns.com/dns-query",
}

// ServerAddressResolveConfig holds validated INCY/Happ pre-tunnel bootstrap DoH resolution settings.
type ServerAddressResolveConfig struct {
	Enabled   bool   `json:"enabled,omitempty"`
	DNSDomain string `json:"dns_domain,omitempty"`
	DNSIP     string `json:"dns_ip,omitempty"`
}

// Active reports whether pre-tunnel bootstrap DoH resolution is enabled and has a usable DoH URL.
func (c ServerAddressResolveConfig) active() bool {
	return c.Enabled && c.effectiveDNSDomain() != ""
}

// EffectiveDNSDomain returns the normalized HTTPS DoH endpoint URL to query.
func (c ServerAddressResolveConfig) effectiveDNSDomain() string {
	if !c.Enabled {
		return ""
	}
	if domain := normalizeServerAddressResolveDNSDomain(c.DNSDomain); domain != "" {
		return domain
	}
	if ip := normalizeServerAddressResolveDNSIP(c.DNSIP); ip != "" {
		if known, ok := knownDoHByIP[ip]; ok {
			return known
		}
		if strings.Contains(ip, ":") {
			return "https://[" + ip + "]" + defaultDoHPath
		}
		return "https://" + ip + defaultDoHPath
	}
	return DefaultServerAddressResolveDNSDomain
}

// EffectiveDNSIP returns the normalized pinned IP literal (or DefaultServerAddressResolveDNSIP when using defaults).
func (c ServerAddressResolveConfig) effectiveDNSIP() string {
	if !c.Enabled {
		return ""
	}
	if ip := normalizeServerAddressResolveDNSIP(c.DNSIP); ip != "" {
		return ip
	}
	if normalizeServerAddressResolveDNSDomain(c.DNSDomain) == "" {
		return DefaultServerAddressResolveDNSIP
	}
	return ""
}

// Normalized returns a canonicalized copy (clearing fields when disabled).
func (c ServerAddressResolveConfig) normalized() ServerAddressResolveConfig {
	if !c.Enabled {
		return ServerAddressResolveConfig{}
	}
	return ServerAddressResolveConfig{
		Enabled:   true,
		DNSDomain: normalizeServerAddressResolveDNSDomain(c.DNSDomain),
		DNSIP:     normalizeServerAddressResolveDNSIP(c.DNSIP),
	}
}

// readServerAddressResolve reads the three bootstrap DoH headers from HTTP headers first,
// falling back to leading `#` / `//` body comment lines.
func readServerAddressResolve(headers map[string]string, body string) ServerAddressResolveConfig {
	fields := make(map[string]string, 3)
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != HeaderServerAddressResolveEnable &&
			lk != HeaderServerAddressResolveDNSDomain &&
			lk != HeaderServerAddressResolveDNSIP {
			continue
		}
		tv := strings.TrimSpace(v)
		if tv != "" {
			fields[lk] = tv
		}
	}
	if len(fields) < 3 && body != "" {
		head := body
		if len(head) > serverResolveHeadMaxByte {
			head = head[:serverResolveHeadMaxByte]
		}
		for _, rawLine := range strings.Split(head, "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			var comment string
			switch {
			case strings.HasPrefix(line, "//"):
				comment = strings.TrimSpace(line[2:])
			case strings.HasPrefix(line, "#"):
				comment = strings.TrimSpace(line[1:])
			default:
				return parseServerAddressResolve(fields)
			}
			key, val, ok := strings.Cut(comment, ":")
			if !ok {
				continue
			}
			lk := strings.ToLower(strings.TrimSpace(key))
			if lk != HeaderServerAddressResolveEnable &&
				lk != HeaderServerAddressResolveDNSDomain &&
				lk != HeaderServerAddressResolveDNSIP {
				continue
			}
			tv := strings.TrimSpace(val)
			if tv != "" {
				if _, exists := fields[lk]; !exists {
					fields[lk] = tv
				}
			}
		}
	}
	return parseServerAddressResolve(fields)
}

// parseServerAddressResolve validates a key/value map into a normalized ServerAddressResolveConfig.
func parseServerAddressResolve(fields map[string]string) ServerAddressResolveConfig {
	var rawEnable, rawDomain, rawIP string
	for k, v := range fields {
		lk := strings.ToLower(strings.TrimSpace(k))
		tv := strings.TrimSpace(v)
		if tv == "" {
			continue
		}
		switch lk {
		case HeaderServerAddressResolveEnable:
			rawEnable = tv
		case HeaderServerAddressResolveDNSDomain:
			rawDomain = tv
		case HeaderServerAddressResolveDNSIP:
			rawIP = tv
		}
	}
	enabled, ok := parseServerAddressResolveEnable(rawEnable)
	if !ok || !enabled {
		return ServerAddressResolveConfig{}
	}
	return ServerAddressResolveConfig{
		Enabled:   true,
		DNSDomain: normalizeServerAddressResolveDNSDomain(rawDomain),
		DNSIP:     normalizeServerAddressResolveDNSIP(rawIP),
	}
}

// parseServerAddressResolveEnable parses `"1"`/`"true"` -> true, `"0"`/`"false"` -> false.
func parseServerAddressResolveEnable(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true":
		return true, true
	case "0", "false":
		return false, true
	default:
		return false, false
	}
}

func hasControlOrWhitespace(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// normalizeServerAddressResolveDNSDomain validates and normalizes an HTTPS DoH endpoint URL.
// Bare hostnames are normalized to `https://<host>/dns-query`. Rejects non-HTTPS, userinfo,
// fragments, whitespace/control chars, and invalid hosts.
func normalizeServerAddressResolveDNSDomain(raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" || hasControlOrWhitespace(text) {
		return ""
	}
	candidate := text
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	if len(candidate) < 8 || !strings.EqualFold(candidate[:8], "https://") {
		return ""
	}
	u, err := url.Parse(candidate)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return ""
	}
	if u.User != nil || u.Fragment != "" {
		return ""
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return ""
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
	}
	if !isValidBootstrapHost(host) {
		return ""
	}
	u.Scheme = "https"
	if u.Path == "" || u.Path == "/" {
		u.Path = defaultDoHPath
	}
	return u.String()
}

func isValidBootstrapHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return !strings.Contains(host, "%")
	}
	if len(host) > 253 {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" {
		return false
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// normalizeServerAddressResolveDNSIP validates and normalizes a canonical IPv4 or IPv6 literal.
// Rejects zone IDs, hostnames, and octal/hex/leading-zero IPv4 literals.
func normalizeServerAddressResolveDNSIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlOrWhitespace(trimmed) {
		return ""
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") && len(trimmed) > 2 {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if strings.Contains(trimmed, "%") {
		return ""
	}
	if isCanonicalIPv4(trimmed) {
		return trimmed
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ""
	}
	return addr.String()
}

func isCanonicalIPv4(text string) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 3 {
			return false
		}
		if len(part) > 1 && part[0] == '0' {
			return false
		}
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n > 255 {
			return false
		}
	}
	return true
}

func isIPAddressLiteral(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = h[1 : len(h)-1]
	}
	if h == "" {
		return false
	}
	return net.ParseIP(h) != nil
}
