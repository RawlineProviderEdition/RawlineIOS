package rlios

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	HeaderAutorouting       = "autorouting"
	MaxAutoroutingBytes     = 2 * 1024 * 1024
	MaxAutoroutingRedirects = 5
)

type autoroutingAction string

const (
	autoroutingAdd   autoroutingAction = "add"
	autoroutingOnAdd autoroutingAction = "onadd"
	autoroutingOff   autoroutingAction = "off"
)

type autoroutingDirective struct {
	Action    autoroutingAction
	RemoteURL string
}

var (
	autoroutingLinkRe    = regexp.MustCompile(`(?i)^(?:incy|happ)://autorouting/(add|onadd|off)(?:(?:/|\?url=)(.*))?$`)
	remoteRoutingLinkRe  = regexp.MustCompile(`(?i)^(?:incy|happ)://routing/(add|onadd)(?:/|\?url=)((?:https://|https%3a%2f%2f).*)$`)
	autoroutingLineRe    = regexp.MustCompile(`(?im)^\s*(?:incy|happ)://autorouting/\S+`)
	remoteRoutingLineRe  = regexp.MustCompile(`(?im)^\s*(?:incy|happ)://routing/(?:add|onadd)(?:/|\?url=)(?:https://|https%3a%2f%2f)\S+`)
	autoroutingCommentRe = regexp.MustCompile(`(?im)^\s*#\s*autorouting\s*:\s*(\S+)`)
	cgnatPrefix          = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix      = netip.MustParsePrefix("198.18.0.0/15")
	fakeIPv4Prefix       = benchmarkPrefix
	fakeIPv6Prefix       = netip.MustParsePrefix("fc00::/18")
	nat64Prefix          = netip.MustParsePrefix("64:ff9b::/96")
	docIPv4Prefixes      = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	docIPv6Prefix = netip.MustParsePrefix("2001:db8::/32")
	reservedV4    = netip.MustParsePrefix("240.0.0.0/4")
)

// parseAutoroutingHeader performs case-insensitive lookup of the autorouting HTTP header.
func parseAutoroutingHeader(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, HeaderAutorouting) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// IsAutoroutingLink reports whether text is an incy/happ autorouting or remote HTTPS routing link.
func IsAutoroutingLink(text string) bool {
	trimmed := strings.TrimSpace(text)
	return autoroutingLinkRe.MatchString(trimmed) || remoteRoutingLinkRe.MatchString(trimmed)
}

// RedactURLForLog redacts path, query, and fragment tokens so remote autorouting secrets never leak.
func RedactURLForLog(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "[redacted-url]"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && port != "443" {
		host += ":" + port
	}
	return scheme + "://" + host + "/[redacted]"
}

// isPublicIP reports whether addr is a globally routable public IP (blocking loopback, RFC1918,
// link-local, CGNAT, IPv6 ULA, multicast, unspecified, documentation, and reserved ranges).
func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return false
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchmarkPrefix.Contains(addr) || reservedV4.Contains(addr) {
			return false
		}
		for _, p := range docIPv4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		// 0.0.0.0/8 ("this host on this network")
		if addr.As4()[0] == 0 {
			return false
		}
		return true
	}
	if docIPv6Prefix.Contains(addr) {
		return false
	}
	// Carrier DNS64/NAT64 (64:ff9b::/96): validate the embedded IPv4 address.
	if nat64Prefix.Contains(addr) {
		b := addr.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return isPublicIP(v4)
	}
	return true
}

// isFakeIP reports whether addr falls within standard VPN/proxy TUN FakeIP ranges
// (RFC 2544 198.18.0.0/15 or sing-box/Clash IPv6 FakeIP fc00::/18).
func isFakeIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return fakeIPv4Prefix.Contains(addr) || fakeIPv6Prefix.Contains(addr)
}

// hasActiveVPNInterface reports whether the device currently has an active VPN tunnel
// interface (UP non-loopback utun/tun/ppp/wg interface with a non-link-local IP address),
// matching Android IncyAutoroutingFetcher's hasActiveVpnTransport().
func hasActiveVPNInterface() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		isVPN := strings.HasPrefix(name, "utun") ||
			strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "ipsec") ||
			strings.HasPrefix(name, "ppp") ||
			strings.HasPrefix(name, "wg")
		if !isVPN {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			// Ignore Apple's idle background utun interfaces that only have link-local fe80:: addresses.
			if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsLoopback() || addr.IsUnspecified() {
				continue
			}
			return true
		}
	}
	return false
}

// selectAutoroutingDialIPs filters DNS results for an HTTPS autorouting domain hostname.
// When skipDNSCheck is true (active VPN tunnel), all resolved IPs are allowed so FakeIP
// and tunnel-routed DNS work (matching Android's skipDnsCheck). Otherwise globally public
// IPs are preferred (ignoring individual non-public records in dual-stack responses), and
// VPN FakeIP answers (198.18.0.0/15, fc00::/18) are permitted when no public IP is returned.
func selectAutoroutingDialIPs(ips []netip.Addr, skipDNSCheck bool) ([]netip.Addr, error) {
	if len(ips) == 0 {
		return nil, errors.New("no IP addresses resolved")
	}
	if skipDNSCheck {
		return ips, nil
	}
	var publicIPs []netip.Addr
	for _, ip := range ips {
		if isPublicIP(ip) {
			publicIPs = append(publicIPs, ip)
		}
	}
	if len(publicIPs) > 0 {
		return publicIPs, nil
	}
	var fakeIPs []netip.Addr
	for _, ip := range ips {
		if isFakeIP(ip) {
			fakeIPs = append(fakeIPs, ip)
		}
	}
	if len(fakeIPs) > 0 {
		return fakeIPs, nil
	}
	return nil, errors.New("blocked non-public DNS resolution")
}

// validateRemoteHTTPSURL enforces strict HTTPS syntax, forbids credentials/localhost/control chars,
// and blocks literal non-public IP destinations.
func validateRemoteHTTPSURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("remote URL is empty")
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return nil, errors.New("remote URL contains illegal characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid remote URL syntax")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		scheme := strings.ToLower(u.Scheme)
		if scheme == "" {
			scheme = "none"
		}
		return nil, fmt.Errorf("only HTTPS URLs are permitted (got %s)", scheme)
	}
	if u.User != nil {
		return nil, errors.New("remote HTTPS URL must not embed credentials")
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return nil, errors.New("remote HTTPS URL is missing a host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return nil, errors.New("localhost destinations are not permitted")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicIP(ip) {
			return nil, fmt.Errorf("blocked non-public destination for %s", RedactURLForLog(trimmed))
		}
	}
	return u, nil
}

// parseautoroutingDirective parses an incy/happ autorouting directive or remote HTTPS routing link
// without mis-splitting nested raw or percent-encoded HTTPS URLs.
func parseautoroutingDirective(text string) (*autoroutingDirective, error) {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) > 8192 {
		return nil, errors.New("INCY autorouting directive is too long")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "https://") {
		u, err := validateRemoteHTTPSURL(trimmed)
		if err != nil {
			return nil, err
		}
		return &autoroutingDirective{Action: autoroutingOnAdd, RemoteURL: u.String()}, nil
	}
	m := autoroutingLinkRe.FindStringSubmatch(trimmed)
	if m == nil {
		m = remoteRoutingLinkRe.FindStringSubmatch(trimmed)
	}
	if m == nil {
		return nil, errors.New("invalid INCY autorouting directive")
	}
	action := autoroutingAction(strings.ToLower(m[1]))
	if action == autoroutingOff {
		return &autoroutingDirective{Action: autoroutingOff}, nil
	}
	if action != autoroutingAdd && action != autoroutingOnAdd {
		return nil, errors.New("unsupported INCY autorouting action")
	}
	rawTarget := strings.TrimSpace(m[2])
	if rawTarget == "" {
		return nil, errors.New("INCY autorouting URL is missing")
	}
	lower := strings.ToLower(rawTarget)
	if strings.HasPrefix(lower, "https%3a%2f%2f") || strings.HasPrefix(lower, "http%3a%2f%2f") {
		if decoded, err := url.QueryUnescape(strings.ReplaceAll(rawTarget, "+", "%2B")); err == nil {
			rawTarget = strings.TrimSpace(decoded)
		}
	}
	u, err := validateRemoteHTTPSURL(rawTarget)
	if err != nil {
		return nil, err
	}
	return &autoroutingDirective{Action: action, RemoteURL: u.String()}, nil
}

// findAutoroutingValue looks for the autorouting header first, then inline autorouting / remote
// HTTPS routing lines in the subscription body (decoding base64 bodies if needed).
func findAutoroutingValue(headers map[string]string, body string) string {
	if v := parseAutoroutingHeader(headers); v != "" {
		return v
	}
	decodedBody := body
	if text := strings.TrimSpace(body); !strings.Contains(text, "://") && !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		if decoded, ok := decodeBase64(strings.Join(strings.Fields(text), "")); ok && strings.Contains(decoded, "://") {
			decodedBody = decoded
		}
	}
	if m := autoroutingLineRe.FindString(decodedBody); m != "" {
		return strings.TrimSpace(m)
	}
	if m := remoteRoutingLineRe.FindString(decodedBody); m != "" {
		return strings.TrimSpace(m)
	}
	if m := autoroutingCommentRe.FindStringSubmatch(decodedBody); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// safeHTTPSClient builds an HTTP client that enforces HTTPS-only, validates every redirect hop,
// blocks literal non-public IP destinations unconditionally, and checks resolved DNS IPs
// (allowing FakeIP/tunnel-routed DNS when skipDNSCheck is true for active VPNs, matching Android).
func safeHTTPSClient(timeout time.Duration, forceHTTP11 bool, skipDNSCheck bool) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if !isPublicIP(ip) {
					return nil, errors.New("blocked non-public IP destination")
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			targetIPs, err := selectAutoroutingDialIPs(ips, skipDNSCheck)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range targetIPs {
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		},
	}
	if forceHTTP11 {
		transport.ForceAttemptHTTP2 = false
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= MaxAutoroutingRedirects {
				return errors.New("too many redirects")
			}
			if _, err := validateRemoteHTTPSURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}
}

// fetchRemoteAutoroutingWithClient downloads and validates a remote INCY autorouting JSON document.
func fetchRemoteAutoroutingWithClient(rawURL, userAgent string, client *http.Client) (*ProviderRoute, string, error) {
	if _, err := validateRemoteHTTPSURL(rawURL); err != nil {
		return nil, "", err
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", errors.New("invalid autorouting request")
	}
	if ua := strings.TrimSpace(userAgent); ua != "" && !strings.ContainsAny(ua, "\r\n") {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.8, */*;q=0.5")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("autorouting fetch failed for %s: %s", RedactURLForLog(rawURL), SanitizeErrorMessage(err.Error(), rawURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("autorouting HTTP %d for %s", resp.StatusCode, RedactURLForLog(rawURL))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxAutoroutingBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("autorouting read failed for %s", RedactURLForLog(rawURL))
	}
	if len(body) > MaxAutoroutingBytes {
		return nil, "", fmt.Errorf("autorouting response exceeds %d bytes", MaxAutoroutingBytes)
	}
	route, err := ParseProviderRoute(string(body))
	if err != nil {
		return nil, "", fmt.Errorf("autorouting invalid profile: %w", err)
	}
	if route == nil {
		return nil, "", errors.New("autorouting returned empty profile")
	}
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return route, finalURL, nil
}

// fetchIncyAutorouting fetches a remote INCY autorouting JSON document strictly over HTTPS,
// retrying once over HTTP/1.1 if HTTP/2 fails.
func fetchIncyAutorouting(rawURL, userAgent string, timeoutSeconds int) (*ProviderRoute, string, error) {
	if timeoutSeconds < 5 || timeoutSeconds > 120 {
		timeoutSeconds = 30
	}
	timeout := time.Duration(timeoutSeconds) * time.Second
	skipDNSCheck := hasActiveVPNInterface()
	route, finalURL, err := fetchRemoteAutoroutingWithClient(rawURL, userAgent, safeHTTPSClient(timeout, false, skipDNSCheck))
	if err == nil {
		return route, finalURL, nil
	}
	// Retry once over HTTP/1.1 when HTTP/2 is disrupted by middleboxes.
	if strings.Contains(err.Error(), "autorouting fetch failed") {
		if route2, finalURL2, err2 := fetchRemoteAutoroutingWithClient(rawURL, userAgent, safeHTTPSClient(timeout, true, skipDNSCheck)); err2 == nil {
			return route2, finalURL2, nil
		}
	}
	return nil, "", err
}

// ResolvedSubscriptionRoute is the JSON response of ResolveSubscriptionRoute.
type ResolvedSubscriptionRoute struct {
	Status   string         `json:"status"`
	Provider string         `json:"provider,omitempty"`
	Route    *ProviderRoute `json:"route,omitempty"`
	Error    string         `json:"error,omitempty"`
}

// ResolveSubscriptionRoute resolves either an INCY autorouting directive (header or inline body)
// or a standard inline Happ/INCY routing header/body into a validated ProviderRoute JSON envelope.
func ResolveSubscriptionRoute(headersJSON, body, userAgent string, timeoutSeconds int, managed bool) string {
	var rawHeaders map[string]string
	_ = json.Unmarshal([]byte(headersJSON), &rawHeaders)
	headers := map[string]string{}
	for k, v := range rawHeaders {
		headers[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	marshal := func(r ResolvedSubscriptionRoute) string {
		b, _ := json.Marshal(r)
		return string(b)
	}

	if directiveText := findAutoroutingValue(headers, body); directiveText != "" {
		directive, err := parseautoroutingDirective(directiveText)
		if err != nil {
			return marshal(ResolvedSubscriptionRoute{
				Status:   "error",
				Provider: "Incy",
				Error:    SanitizeErrorMessage(err.Error(), ""),
			})
		}
		if directive.Action == autoroutingOff {
			if managed {
				return marshal(ResolvedSubscriptionRoute{
					Status:   "error",
					Provider: "Incy",
					Error:    "disabling provider routing is not allowed in managed mode",
				})
			}
			return marshal(ResolvedSubscriptionRoute{Status: "off", Provider: "Incy"})
		}
		route, _, err := fetchIncyAutorouting(directive.RemoteURL, userAgent, timeoutSeconds)
		if err != nil {
			return marshal(ResolvedSubscriptionRoute{
				Status:   "error",
				Provider: "Incy",
				Error:    SanitizeErrorMessage(err.Error(), directive.RemoteURL),
			})
		}
		return marshal(ResolvedSubscriptionRoute{
			Status:   "route",
			Provider: "Incy",
			Route:    route,
		})
	}

	routingHeader := headers["routing"]
	val := ProviderRouteValue(routingHeader, body)
	if strings.TrimSpace(val) == "" {
		return marshal(ResolvedSubscriptionRoute{Status: "none"})
	}
	if strings.EqualFold(strings.TrimSpace(val), "off") || strings.Contains(strings.ToLower(val), "://routing/off") {
		if managed {
			return marshal(ResolvedSubscriptionRoute{
				Status: "error",
				Error:  "disabling provider routing is not allowed in managed mode",
			})
		}
		return marshal(ResolvedSubscriptionRoute{Status: "off"})
	}
	route, err := ParseProviderRoute(val)
	if err != nil {
		return marshal(ResolvedSubscriptionRoute{
			Status: "error",
			Error:  SanitizeErrorMessage(err.Error(), ""),
		})
	}
	if route == nil {
		return marshal(ResolvedSubscriptionRoute{Status: "none"})
	}
	provider := "Happ"
	if strings.Contains(strings.ToLower(val), "incy://") {
		provider = "Incy"
	}
	return marshal(ResolvedSubscriptionRoute{
		Status:   "route",
		Provider: provider,
		Route:    route,
	})
}
