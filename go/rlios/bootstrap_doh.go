package rlios

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	bootstrapDNSTypeA    uint16 = 1
	bootstrapDNSTypeAAAA uint16 = 28

	bootstrapDoHConnectTimeout = 5 * time.Second
	bootstrapDoHTotalTimeout   = 8 * time.Second
	bootstrapDoHMaxRespBytes   = 64 * 1024
	bootstrapDoHMinTTLSeconds  = 15
	bootstrapDoHMaxTTLSeconds  = 300
	bootstrapDoHMaxCacheItems  = 256
)

type bootstrapDoHCacheKey struct {
	dohURL        string
	pinnedIP      string
	domain        string
	strategy      string
	ipv6Enabled   bool
	ifaceName     string
	hasGlobalIPv6 bool
}

type bootstrapDoHCacheEntry struct {
	ip        string
	expiresAt time.Time
}

// bootstrapDoHResolver resolves proxy server hostnames over RFC 8484 DNS-over-HTTPS
// before sing-box/Xray start, bypassing OS DNS and active VPN tunnels.
type bootstrapDoHResolver struct {
	mu                  sync.RWMutex
	cache               map[bootstrapDoHCacheKey]bootstrapDoHCacheEntry
	now                 func() time.Time
	hasGlobalIPv6Fn     func(ifaceName string) bool
	probeIfaceFn        func() string
	customHTTPTransport func(dohURL, pinnedIP, ifaceName string) http.RoundTripper
}

func newBootstrapDoHResolver() *bootstrapDoHResolver {
	return &bootstrapDoHResolver{
		cache:           map[bootstrapDoHCacheKey]bootstrapDoHCacheEntry{},
		now:             time.Now,
		hasGlobalIPv6Fn: interfaceHasGlobalUnicastIPv6,
		probeIfaceFn:    currentProbeInterface,
	}
}

var defaultbootstrapDoHResolver = newBootstrapDoHResolver()

// isGlobalUnicastIPv6 reports whether ip is a routable global unicast IPv6 address
// (excluding IPv4-mapped, loopback, unspecified, multicast, link-local fe80::/10,
// unique-local fc00::/7, and documentation 2001:db8::/32).
func isGlobalUnicastIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip.To16())
	if !ok || !addr.Is6() || addr.Is4In6() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsPrivate() {
		return false
	}
	raw := addr.As16()
	// Exclude 2001:db8::/32 (RFC 3849 documentation prefix).
	if raw[0] == 0x20 && raw[1] == 0x01 && raw[2] == 0x0d && raw[3] == 0xb8 {
		return false
	}
	return addr.IsGlobalUnicast()
}

// queryTypesForStrategy orders DNS query types according to strategy, IPv6 setting,
// and physical link global IPv6 availability. Prefers IPv4 A unless the physical link
// actually has a global unicast IPv6 address.
func queryTypesForStrategy(strategy string, ipv6Enabled bool, hasGlobalIPv6 bool) []uint16 {
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "ipv4_only":
		return []uint16{bootstrapDNSTypeA}
	case "ipv6_only":
		if ipv6Enabled {
			return []uint16{bootstrapDNSTypeAAAA}
		}
		return []uint16{bootstrapDNSTypeA}
	case "prefer_ipv6":
		if ipv6Enabled && hasGlobalIPv6 {
			return []uint16{bootstrapDNSTypeAAAA, bootstrapDNSTypeA}
		}
		if ipv6Enabled {
			return []uint16{bootstrapDNSTypeA, bootstrapDNSTypeAAAA}
		}
		return []uint16{bootstrapDNSTypeA}
	default:
		if ipv6Enabled && hasGlobalIPv6 {
			return []uint16{bootstrapDNSTypeA, bootstrapDNSTypeAAAA}
		}
		return []uint16{bootstrapDNSTypeA}
	}
}

// Resolve resolves domain to a canonical IP literal using the configured DoH endpoint and optional pinned IP.
// Literal IPs and failures return ("", false) so callers gracefully keep the original address.
func (r *bootstrapDoHResolver) resolve(
	ctx context.Context,
	cfg ServerAddressResolveConfig,
	domain string,
	strategy string,
	ipv6Enabled bool,
) (string, bool) {
	if !cfg.active() {
		return "", false
	}
	host := strings.TrimSpace(domain)
	if host == "" || isIPAddressLiteral(host) {
		return "", false
	}
	dohURL := cfg.effectiveDNSDomain()
	if dohURL == "" {
		return "", false
	}
	pinnedIP := cfg.effectiveDNSIP()
	ifaceName := ""
	if r.probeIfaceFn != nil {
		ifaceName = r.probeIfaceFn()
	}
	hasGlobalIPv6 := false
	if ipv6Enabled && r.hasGlobalIPv6Fn != nil {
		hasGlobalIPv6 = r.hasGlobalIPv6Fn(ifaceName)
	}
	key := bootstrapDoHCacheKey{
		dohURL:        dohURL,
		pinnedIP:      pinnedIP,
		domain:        strings.ToLower(host),
		strategy:      strings.ToLower(strings.TrimSpace(strategy)),
		ipv6Enabled:   ipv6Enabled,
		ifaceName:     ifaceName,
		hasGlobalIPv6: hasGlobalIPv6,
	}
	now := r.now()
	r.mu.RLock()
	if entry, ok := r.cache[key]; ok && now.Before(entry.expiresAt) {
		r.mu.RUnlock()
		return entry.ip, true
	}
	r.mu.RUnlock()

	qtypes := queryTypesForStrategy(strategy, ipv6Enabled, hasGlobalIPv6)
	client := r.newHTTPClient(dohURL, pinnedIP, ifaceName)
	for _, qt := range qtypes {
		ip, ttl, ok := r.queryOne(ctx, client, dohURL, host, qt)
		if !ok {
			continue
		}
		clampedTTL := max(uint32(bootstrapDoHMinTTLSeconds), min(ttl, uint32(bootstrapDoHMaxTTLSeconds)))
		r.mu.Lock()
		if len(r.cache) >= bootstrapDoHMaxCacheItems {
			for k, v := range r.cache {
				if !now.Before(v.expiresAt) {
					delete(r.cache, k)
				}
			}
			if len(r.cache) >= bootstrapDoHMaxCacheItems {
				r.cache = map[bootstrapDoHCacheKey]bootstrapDoHCacheEntry{}
			}
		}
		r.cache[key] = bootstrapDoHCacheEntry{
			ip:        ip,
			expiresAt: now.Add(time.Duration(clampedTTL) * time.Second),
		}
		r.mu.Unlock()
		return ip, true
	}
	return "", false
}

func (r *bootstrapDoHResolver) newHTTPClient(dohURL, pinnedIP, ifaceName string) *http.Client {
	var rt http.RoundTripper
	if r.customHTTPTransport != nil {
		rt = r.customHTTPTransport(dohURL, pinnedIP, ifaceName)
	} else {
		u, _ := url.Parse(dohURL)
		sniHost := ""
		port := "443"
		if u != nil {
			sniHost = u.Hostname()
			if p := u.Port(); p != "" {
				port = p
			}
		}
		dialer := &net.Dialer{
			Timeout: bootstrapDoHConnectTimeout,
			Control: bootstrapDialControl(ifaceName),
		}
		tr := &http.Transport{
			Proxy:                 nil,
			TLSHandshakeTimeout:   bootstrapDoHConnectTimeout,
			ResponseHeaderTimeout: bootstrapDoHTotalTimeout,
			DisableKeepAlives:     true,
			TLSClientConfig: &tls.Config{
				ServerName: sniHost,
				MinVersion: tls.VersionTLS12,
			},
		}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if pinnedIP != "" {
				target := net.JoinHostPort(pinnedIP, port)
				dialNet := "tcp4"
				if strings.Contains(pinnedIP, ":") {
					dialNet = "tcp6"
				}
				return dialer.DialContext(ctx, dialNet, target)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		rt = tr
	}
	return &http.Client{
		Transport: rt,
		Timeout:   bootstrapDoHTotalTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (r *bootstrapDoHResolver) queryOne(
	ctx context.Context,
	client *http.Client,
	dohURL string,
	domain string,
	qtype uint16,
) (string, uint32, bool) {
	wireQuery, err := encodeDNSQuery(domain, qtype)
	if err != nil {
		return "", 0, false
	}
	reqCtx, cancel := context.WithTimeout(ctx, bootstrapDoHTotalTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, dohURL, bytes.NewReader(wireQuery))
	if err != nil {
		return "", 0, false
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, bootstrapDoHMaxRespBytes+1))
	if err != nil || len(body) == 0 || len(body) > bootstrapDoHMaxRespBytes {
		return "", 0, false
	}
	return decodeDNSResponse(body, qtype)
}

// encodeDNSQuery encodes a standard RFC 1035 DNS query packet (ID=0, RD=1, QDCOUNT=1).
func encodeDNSQuery(domain string, qtype uint16) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if trimmed == "" || len(trimmed) > 253 {
		return nil, errors.New("invalid DNS domain")
	}
	labels := strings.Split(trimmed, ".")
	buf := make([]byte, 0, 12+len(trimmed)+2+4)
	// Header: ID=0x0000, Flags=0x0100 (RD=1), QDCOUNT=1, AN/NS/AR=0.
	buf = append(buf, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label length: %d", len(label))
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, 1) // IN class
	return buf, nil
}

// decodeDNSResponse extracts the first matching A or AAAA answer IP and TTL from an RFC 1035 message.
func decodeDNSResponse(wire []byte, qtype uint16) (string, uint32, bool) {
	if len(wire) < 12 {
		return "", 0, false
	}
	flags := binary.BigEndian.Uint16(wire[2:4])
	if flags&0x8000 == 0 {
		// Not a response (QR == 0).
		return "", 0, false
	}
	if flags&0x000f != 0 {
		// Non-zero RCODE (NXDOMAIN, SERVFAIL, etc.).
		return "", 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	if anCount == 0 {
		return "", 0, false
	}
	offset := 12
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(wire, offset)
		if !ok || next+4 > len(wire) {
			return "", 0, false
		}
		offset = next + 4
	}
	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(wire, offset)
		if !ok || next+10 > len(wire) {
			return "", 0, false
		}
		rrType := binary.BigEndian.Uint16(wire[next : next+2])
		rrClass := binary.BigEndian.Uint16(wire[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(wire[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(wire) {
			return "", 0, false
		}
		offset = rdataEnd
		if rrClass != 1 || rrType != qtype {
			continue
		}
		switch qtype {
		case bootstrapDNSTypeA:
			if rdLen == 4 {
				addr, ok := netip.AddrFromSlice(wire[rdataStart:rdataEnd])
				if ok && addr.Is4() {
					return addr.String(), ttl, true
				}
			}
		case bootstrapDNSTypeAAAA:
			if rdLen == 16 {
				addr, ok := netip.AddrFromSlice(wire[rdataStart:rdataEnd])
				if ok && addr.Is6() && !addr.Is4In6() {
					return addr.String(), ttl, true
				}
			}
		}
	}
	return "", 0, false
}

func skipDNSName(wire []byte, offset int) (int, bool) {
	if offset < 0 || offset >= len(wire) {
		return 0, false
	}
	pos := offset
	jumps := 0
	for {
		if pos >= len(wire) {
			return 0, false
		}
		length := int(wire[pos])
		if length == 0 {
			return pos + 1, true
		}
		if length&0xc0 == 0xc0 {
			if pos+1 >= len(wire) {
				return 0, false
			}
			// A compression pointer ends the name at pos+2 in the current section.
			return pos + 2, true
		}
		if length&0xc0 != 0 {
			return 0, false
		}
		pos += 1 + length
		jumps++
		if jumps > 128 || pos > len(wire) {
			return 0, false
		}
	}
}
