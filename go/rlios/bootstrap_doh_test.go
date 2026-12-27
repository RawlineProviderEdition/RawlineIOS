package rlios

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerAddressResolveParsing(t *testing.T) {
	cfg := readServerAddressResolve(
		map[string]string{
			"Server-Address-Resolve-Enable":     "1",
			"Server-Address-Resolve-Dns-Domain": "https://common.dot.dns.yandex.net/dns-query",
			"Server-Address-Resolve-Dns-Ip":     "77.88.8.8",
		},
		"#server-address-resolve-enable: 0\n#server-address-resolve-dns-ip: 1.1.1.1\n",
	)
	if !cfg.active() {
		t.Fatalf("expected active config from HTTP headers")
	}
	if cfg.effectiveDNSDomain() != "https://common.dot.dns.yandex.net/dns-query" {
		t.Fatalf("EffectiveDNSDomain = %q", cfg.effectiveDNSDomain())
	}
	if cfg.effectiveDNSIP() != "77.88.8.8" {
		t.Fatalf("EffectiveDNSIP = %q", cfg.effectiveDNSIP())
	}

	// Body comment fallback with defaults when only enable=1 is set.
	defaultsCfg := readServerAddressResolve(nil, "//server-address-resolve-enable: 1\nvless://x")
	if !defaultsCfg.active() || defaultsCfg.effectiveDNSDomain() != DefaultServerAddressResolveDNSDomain || defaultsCfg.effectiveDNSIP() != DefaultServerAddressResolveDNSIP {
		t.Fatalf("unexpected defaults config: %+v", defaultsCfg)
	}

	// Known DoH inferred from IP when dns-domain is omitted.
	yandexOnly := readServerAddressResolve(map[string]string{
		"server-address-resolve-enable": "1",
		"server-address-resolve-dns-ip": "77.88.8.8",
	}, "")
	if yandexOnly.effectiveDNSDomain() != "https://common.dot.dns.yandex.net/dns-query" {
		t.Fatalf("expected known Yandex DoH URL, got %q", yandexOnly.effectiveDNSDomain())
	}

	// Disabled header clears everything.
	off := readServerAddressResolve(map[string]string{
		"server-address-resolve-enable":     "0",
		"server-address-resolve-dns-domain": "https://dns.google/dns-query",
		"server-address-resolve-dns-ip":     "8.8.8.8",
	}, "")
	if off.active() || off.Enabled || off.DNSDomain != "" || off.DNSIP != "" {
		t.Fatalf("expected disabled config to clear all fields: %+v", off)
	}

	// Validation rejects HTTP, userinfo, octal IPv4, zone IDs.
	if got := normalizeServerAddressResolveDNSDomain("http://dns.google/dns-query"); got != "" {
		t.Fatalf("expected http DoH URL rejected, got %q", got)
	}
	if got := normalizeServerAddressResolveDNSDomain("https://u:p@dns.google/dns-query"); got != "" {
		t.Fatalf("expected userinfo DoH URL rejected, got %q", got)
	}
	if got := normalizeServerAddressResolveDNSIP("010.0.0.1"); got != "" {
		t.Fatalf("expected leading-zero IPv4 rejected, got %q", got)
	}
	if got := normalizeServerAddressResolveDNSIP("fe80::1%en0"); got != "" {
		t.Fatalf("expected IPv6 zone ID rejected, got %q", got)
	}
	if got := normalizeServerAddressResolveDNSIP("[2001:4860:4860::8888]"); got != "2001:4860:4860::8888" {
		t.Fatalf("expected bracketed IPv6 normalized, got %q", got)
	}
}

func buildTestDNSResponse(qwire []byte, qtype uint16, rdata []byte, ttl uint32, rcode uint16, withCNAME bool) []byte {
	resp := make([]byte, len(qwire))
	copy(resp, qwire)
	// QR=1, RD=1, RA=1 + rcode.
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|(rcode&0x0f))
	anCount := uint16(1)
	if withCNAME {
		anCount = 2
	}
	binary.BigEndian.PutUint16(resp[6:8], anCount)
	if withCNAME {
		// Compressed name pointer 0xC00C, TYPE=CNAME(5), CLASS=IN(1), TTL=60, RDATA=0xC00C.
		resp = append(resp, 0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xc0, 0x0c)
	}
	// Compressed pointer 0xC00C, TYPE=qtype, CLASS=IN(1), TTL, RDLENGTH, RDATA.
	resp = append(resp, 0xc0, 0x0c)
	resp = binary.BigEndian.AppendUint16(resp, qtype)
	resp = binary.BigEndian.AppendUint16(resp, 1)
	resp = binary.BigEndian.AppendUint32(resp, ttl)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
	resp = append(resp, rdata...)
	return resp
}

func TestBootstrapDNSWireCodec(t *testing.T) {
	qA, err := encodeDNSQuery("vpn.example.com", bootstrapDNSTypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery A: %v", err)
	}
	respA := buildTestDNSResponse(qA, bootstrapDNSTypeA, net.IPv4(203, 0, 113, 10).To4(), 120, 0, true)
	ip, ttl, ok := decodeDNSResponse(respA, bootstrapDNSTypeA)
	if !ok || ip != "203.0.113.10" || ttl != 120 {
		t.Fatalf("decodeDNSResponse A got ip=%q ttl=%d ok=%v", ip, ttl, ok)
	}

	qAAAA, err := encodeDNSQuery("vpn.example.com", bootstrapDNSTypeAAAA)
	if err != nil {
		t.Fatalf("encodeDNSQuery AAAA: %v", err)
	}
	v6 := net.ParseIP("2001:4860:4860::8888").To16()
	respAAAA := buildTestDNSResponse(qAAAA, bootstrapDNSTypeAAAA, v6, 90, 0, false)
	ip6, ttl6, ok6 := decodeDNSResponse(respAAAA, bootstrapDNSTypeAAAA)
	if !ok6 || ip6 != "2001:4860:4860::8888" || ttl6 != 90 {
		t.Fatalf("decodeDNSResponse AAAA got ip=%q ttl=%d ok=%v", ip6, ttl6, ok6)
	}

	nxResp := buildTestDNSResponse(qA, bootstrapDNSTypeA, net.IPv4(1, 2, 3, 4).To4(), 60, 3, false)
	if _, _, ok := decodeDNSResponse(nxResp, bootstrapDNSTypeA); ok {
		t.Fatalf("expected NXDOMAIN response to be rejected")
	}
}

func TestBootstrapIPv6AndQueryOrder(t *testing.T) {
	if !isGlobalUnicastIPv6(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatalf("expected global unicast IPv6 accepted")
	}
	for _, s := range []string{"1.1.1.1", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "2001:db8::1", "ff02::1"} {
		if isGlobalUnicastIPv6(net.ParseIP(s)) {
			t.Fatalf("expected %s rejected by isGlobalUnicastIPv6", s)
		}
	}

	// Default strategy prefers IPv4 A only when link has no global unicast IPv6.
	if got := queryTypesForStrategy("", true, false); len(got) != 1 || got[0] != bootstrapDNSTypeA {
		t.Fatalf("expected [A] without global IPv6, got %v", got)
	}
	if got := queryTypesForStrategy("", true, true); len(got) != 2 || got[0] != bootstrapDNSTypeA || got[1] != bootstrapDNSTypeAAAA {
		t.Fatalf("expected [A, AAAA] with global IPv6, got %v", got)
	}
	if got := queryTypesForStrategy("prefer_ipv6", true, true); len(got) != 2 || got[0] != bootstrapDNSTypeAAAA || got[1] != bootstrapDNSTypeA {
		t.Fatalf("expected [AAAA, A] for prefer_ipv6 with global IPv6, got %v", got)
	}
}

func TestBootstrapDoHResolverRoundTripAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		q, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := buildTestDNSResponse(q, bootstrapDNSTypeA, net.IPv4(198, 51, 100, 42).To4(), 60, 0, false)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	now := time.Now()
	resolver := newBootstrapDoHResolver()
	resolver.now = func() time.Time { return now }
	resolver.hasGlobalIPv6Fn = func(string) bool { return false }
	resolver.probeIfaceFn = func() string { return "en0" }
	resolver.customHTTPTransport = func(_, _, _ string) http.RoundTripper {
		return srv.Client().Transport
	}

	cfg := ServerAddressResolveConfig{
		Enabled:   true,
		DNSDomain: srv.URL + "/dns-query",
		DNSIP:     "127.0.0.1",
	}

	// Literal IP must be skipped without hitting DoH server.
	if ip, ok := resolver.resolve(context.Background(), cfg, "198.51.100.1", "", true); ok || ip != "" {
		t.Fatalf("expected literal IP to be skipped")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 DoH hits for literal IP, got %d", hits.Load())
	}

	// First hostname resolution hits DoH server; second hits TTL cache.
	ip1, ok1 := resolver.resolve(context.Background(), cfg, "node.example.com", "", true)
	ip2, ok2 := resolver.resolve(context.Background(), cfg, "node.example.com", "", true)
	if !ok1 || !ok2 || ip1 != "198.51.100.42" || ip2 != "198.51.100.42" {
		t.Fatalf("unexpected resolve results: %q/%v, %q/%v", ip1, ok1, ip2, ok2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 DoH hit due to TTL cache, got %d", hits.Load())
	}

	// Advance clock past TTL -> refreshes.
	now = now.Add(61 * time.Second)
	if ip3, ok3 := resolver.resolve(context.Background(), cfg, "node.example.com", "", true); !ok3 || ip3 != "198.51.100.42" {
		t.Fatalf("expected cache refresh to succeed, got %q/%v", ip3, ok3)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 DoH hits after TTL expiry, got %d", hits.Load())
	}
}

func TestServerAddressPatcherInvariants(t *testing.T) {
	resolve := func(host string) (string, bool) {
		switch host {
		case "edge.example.com":
			return "203.0.113.7", true
		case "dl.example.com":
			return "203.0.113.8", true
		default:
			return "", false
		}
	}

	// 1. Sing-box outbound with empty SNI and empty WS Host -> backfills both with original hostname and clones without mutating original.
	orig := Profile{
		Name: "Edge",
		Type: "vless",
		Outbound: map[string]any{
			"type":        "vless",
			"server":      "edge.example.com",
			"server_port": 443,
			"tls":         map[string]any{"enabled": true},
			"transport":   map[string]any{"type": "ws", "path": "/ws"},
		},
	}
	patched := patchProfileServerAddresses(orig, resolve)
	if orig.Outbound["server"] != "edge.example.com" {
		t.Fatalf("original profile was mutated!")
	}
	if patched.Outbound["server"] != "203.0.113.7" {
		t.Fatalf("expected patched server IP, got %v", patched.Outbound["server"])
	}
	if patched.Outbound["tls"].(map[string]any)["server_name"] != "edge.example.com" {
		t.Fatalf("expected empty tls.server_name backfilled with original hostname")
	}
	if patched.Outbound["transport"].(map[string]any)["headers"].(map[string]any)["Host"] != "edge.example.com" {
		t.Fatalf("expected empty ws Host header backfilled with original hostname")
	}

	// 2. Explicit SNI and explicit Host must be preserved untouched.
	explicit := Profile{
		Name: "CDN",
		Type: "vless",
		Outbound: map[string]any{
			"type":        "vless",
			"server":      "edge.example.com",
			"server_port": 443,
			"tls":         map[string]any{"enabled": true, "server_name": "custom-sni.example.net"},
			"transport":   map[string]any{"type": "httpupgrade", "host": "custom-host.example.net"},
		},
	}
	patchedExplicit := patchProfileServerAddresses(explicit, resolve)
	if patchedExplicit.Outbound["server"] != "203.0.113.7" {
		t.Fatalf("expected patched server IP")
	}
	if patchedExplicit.Outbound["tls"].(map[string]any)["server_name"] != "custom-sni.example.net" {
		t.Fatalf("explicit SNI was overwritten")
	}
	if patchedExplicit.Outbound["transport"].(map[string]any)["host"] != "custom-host.example.net" {
		t.Fatalf("explicit transport host was overwritten")
	}

	// 3. Xray outbound with XHTTP downloadSettings + Reality empty serverName.
	xrayProf := Profile{
		Name: "Xray",
		Type: "vless",
		Xray: map[string]any{
			"protocol": "vless",
			"settings": map[string]any{
				"vnext": []any{map[string]any{"address": "edge.example.com", "port": 443}},
			},
			"streamSettings": map[string]any{
				"security": "reality",
				"network":  "xhttp",
				"xhttpSettings": map[string]any{
					"extra": map[string]any{
						"downloadSettings": map[string]any{
							"address":  "dl.example.com",
							"security": "tls",
							"network":  "xhttp",
						},
					},
				},
			},
		},
	}
	patchedXray := patchProfileServerAddresses(xrayProf, resolve)
	vnext := patchedXray.Xray["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	if vnext["address"] != "203.0.113.7" {
		t.Fatalf("expected Xray vnext address patched, got %v", vnext["address"])
	}
	stream := patchedXray.Xray["streamSettings"].(map[string]any)
	if stream["realitySettings"].(map[string]any)["serverName"] != "edge.example.com" {
		t.Fatalf("expected empty Reality serverName backfilled")
	}
	if stream["xhttpSettings"].(map[string]any)["host"] != "edge.example.com" {
		t.Fatalf("expected empty xhttp host backfilled")
	}
	dl := stream["xhttpSettings"].(map[string]any)["extra"].(map[string]any)["downloadSettings"].(map[string]any)
	if dl["address"] != "203.0.113.8" || dl["tlsSettings"].(map[string]any)["serverName"] != "dl.example.com" {
		t.Fatalf("expected downloadSettings patched with preserved SNI: %+v", dl)
	}

	// 4. Native carrier and resolution failure fall back gracefully.
	carrierProf := Profile{
		Name:     "Carrier",
		Type:     "aivpn",
		Carrier:  map[string]any{"server": "edge.example.com"},
		Outbound: map[string]any{"type": "socks", "server": "edge.example.com"},
	}
	patchedCarrier := patchProfileServerAddresses(carrierProf, resolve)
	if patchedCarrier.Outbound["server"] != "edge.example.com" {
		t.Fatalf("native carrier profile must not be patched")
	}

	unresolved := Profile{
		Name:     "Unresolved",
		Type:     "vless",
		Outbound: map[string]any{"type": "vless", "server": "unknown.example.com"},
	}
	patchedUnresolved := patchProfileServerAddresses(unresolved, resolve)
	if patchedUnresolved.Outbound["server"] != "unknown.example.com" {
		t.Fatalf("unresolved hostname must fall back to original hostname")
	}
}
