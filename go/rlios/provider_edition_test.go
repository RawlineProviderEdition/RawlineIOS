package rlios

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHideURLHeaderParsing(t *testing.T) {
	if !IsHideURLEnabled("1") || !IsHideURLEnabled("  1 \r\n") {
		t.Fatalf("expected hide-url 1 to enable managed mode")
	}
	for _, raw := range []string{"", "0", "true", "yes", "2", "10"} {
		if IsHideURLEnabled(raw) {
			t.Fatalf("expected hide-url %q to be rejected", raw)
		}
	}
	if !parseHideURLHeader(map[string]string{"Hide-Url": "1"}) {
		t.Fatalf("expected case-insensitive Hide-Url header match")
	}
	metaJSON := SubscriptionMetadata(`{"Hide-Url":"1"}`, "vless://uuid@example.com:443#Test")
	var info SubscriptionInfo
	if err := json.Unmarshal([]byte(metaJSON), &info); err != nil {
		t.Fatalf("unmarshal info: %v", err)
	}
	if !info.HideURL {
		t.Fatalf("expected HideURL true from HTTP header")
	}

	commentMetaJSON := SubscriptionMetadata(`{}`, "#hide-url: 1\nvless://uuid@example.com:443#Test")
	var commentInfo SubscriptionInfo
	if err := json.Unmarshal([]byte(commentMetaJSON), &commentInfo); err != nil {
		t.Fatalf("unmarshal comment info: %v", err)
	}
	if !commentInfo.HideURL {
		t.Fatalf("expected HideURL true from body comment fallback")
	}
}

func TestPolicyDigestAndErrorSanitization(t *testing.T) {
	d1 := PolicyDigest("INCY", `{"global_proxy":true}`)
	d2 := PolicyDigest("INCY", `{"global_proxy":true}`)
	d3 := PolicyDigest("Happ", `{"global_proxy":true}`)
	if len(d1) != 64 || d1 != d2 || d1 == d3 {
		t.Fatalf("unexpected PolicyDigest values: d1=%q d2=%q d3=%q", d1, d2, d3)
	}

	managedURL := "https://secret.provider.example/sub/token123?k=secret"
	sanitized := SanitizeErrorMessage("GET https://secret.provider.example/sub/token123?k=secret failed on secret.provider.example", managedURL)
	if strings.Contains(sanitized, "secret.provider.example") || strings.Contains(sanitized, "token123") {
		t.Fatalf("managed URL leaked in sanitized error: %q", sanitized)
	}
}

func TestIncyAutoroutingValidationAndSSRF(t *testing.T) {
	if got := parseAutoroutingHeader(map[string]string{"AutoRouting": "https://cdn.example.com/route.json"}); got != "https://cdn.example.com/route.json" {
		t.Fatalf("parseAutoroutingHeader = %q", got)
	}
	if !IsAutoroutingLink("incy://autorouting/onadd/https://cdn.example.com/route.json") {
		t.Fatalf("expected IsAutoroutingLink true")
	}
	if redacted := RedactURLForLog("https://cdn.example.com/secret/path?token=abc"); strings.Contains(redacted, "token=abc") || strings.Contains(redacted, "secret") {
		t.Fatalf("RedactURLForLog leaked secret: %q", redacted)
	}

	publicCases := []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"}
	for _, ip := range publicCases {
		addr := netip.MustParseAddr(ip)
		if !isPublicIP(addr) {
			t.Fatalf("expected %s to be public", ip)
		}
	}
	privateCases := []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "::1", "fc00::1", "fe80::1", "2001:db8::1"}
	for _, ip := range privateCases {
		addr := netip.MustParseAddr(ip)
		if isPublicIP(addr) {
			t.Fatalf("expected %s to be non-public", ip)
		}
	}

	if _, err := validateRemoteHTTPSURL("http://cdn.example.com/route.json"); err == nil {
		t.Fatalf("expected http:// to be rejected")
	}
	if _, err := validateRemoteHTTPSURL("https://user:pass@cdn.example.com/route.json"); err == nil {
		t.Fatalf("expected userinfo URL to be rejected")
	}
	if _, err := validateRemoteHTTPSURL("https://127.0.0.1/route.json"); err == nil {
		t.Fatalf("expected loopback IP URL to be rejected")
	}
	if _, err := validateRemoteHTTPSURL("https://cdn.example.com/route.json"); err != nil {
		t.Fatalf("expected valid https URL to pass: %v", err)
	}
}

func TestIncyAutoroutingFetchAndSizeCap(t *testing.T) {
	validJSON := `{"Name":"Provider Route","GlobalProxy":"true","DirectSites":["geosite:category-ru"],"ProxySites":["geosite:google"]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(validJSON))
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("a", MaxAutoroutingBytes+64)))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := srv.Client()
	tr := client.Transport.(*http.Transport).Clone()
	dialer := &net.Dialer{}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	client.Transport = tr

	route, _, err := fetchRemoteAutoroutingWithClient("https://cdn.example.com/ok", "Happ/3.0 RWPE-7XLESLA56TXZ44HQ92", client)
	if err != nil {
		t.Fatalf("fetchRemoteAutoroutingWithClient ok failed: %v", err)
	}
	if route == nil || !route.GlobalProxy || len(route.Rules) == 0 {
		t.Fatalf("unexpected parsed route: %+v", route)
	}

	if _, _, err := fetchRemoteAutoroutingWithClient("https://cdn.example.com/large", "Happ/3.0 RWPE-7XLESLA56TXZ44HQ92", client); err == nil {
		t.Fatalf("expected oversized response to fail")
	}
	if _, _, err := fetchRemoteAutoroutingWithClient("https://cdn.example.com/err", "Happ/3.0 RWPE-7XLESLA56TXZ44HQ92", client); err == nil {
		t.Fatalf("expected HTTP 500 response to fail")
	}
}

func TestExtractAndDecodeServerDescription(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("Fast Frankfurt 10Gbps"))
	clean, desc := extractServerDescription("DE Frankfurt?serverDescription=" + encoded)
	if clean != "DE Frankfurt" || desc != "Fast Frankfurt 10Gbps" {
		t.Fatalf("raw extract got clean=%q desc=%q", clean, desc)
	}

	urlSafeUnpadded := base64.RawURLEncoding.EncodeToString([]byte("Streaming & Gaming"))
	clean2, desc2 := extractServerDescription("US Node%3FserverDescription%3D" + urlSafeUnpadded)
	if clean2 != "US Node" || desc2 != "Streaming & Gaming" {
		t.Fatalf("encoded extract got clean=%q desc=%q", clean2, desc2)
	}

	if bad := DecodeServerDescription("%%%not-base64!!!"); bad != "" {
		t.Fatalf("expected invalid base64 to return empty, got %q", bad)
	}
	if nonUTF8 := DecodeServerDescription(base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd})); nonUTF8 != "" {
		t.Fatalf("expected invalid UTF-8 to return empty, got %q", nonUTF8)
	}

	longText := strings.Repeat("x", MaxServerDescriptionLength+50)
	if got := SanitizeServerDescription(longText); len(got) != MaxServerDescriptionLength {
		t.Fatalf("expected length %d, got %d", MaxServerDescriptionLength, len(got))
	}

	link := "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?encryption=none&security=tls#NL%20Node%3FserverDescription%3D" + urlSafeUnpadded
	profile, err := ParseLink(link)
	if err != nil {
		t.Fatalf("ParseLink failed: %v", err)
	}
	if profile.Name != "NL Node" || profile.ServerDescription != "Streaming & Gaming" {
		t.Fatalf("ParseLink got name=%q desc=%q", profile.Name, profile.ServerDescription)
	}
}

func TestProviderGeoValidationCache(t *testing.T) {
	clearProviderGeoCache()
	dir := t.TempDir()
	file := filepath.Join(dir, "list.srs")

	emptyData := emptyRuleSet()
	if err := os.WriteFile(file, emptyData, 0o600); err != nil {
		t.Fatalf("write empty srs: %v", err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if !emptyGeoList(file, info) {
		t.Fatalf("expected emptyRuleSet marker to be detected as empty")
	}
	if !emptyGeoList(file, info) {
		t.Fatalf("expected cached emptyRuleSet marker to remain empty")
	}

	nonEmpty := append([]byte(nil), emptyData...)
	nonEmpty[len(nonEmpty)-1] ^= 0xff
	future := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(file, nonEmpty, 0o600); err != nil {
		t.Fatalf("write modified srs: %v", err)
	}
	if err := os.Chtimes(file, future, future); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	info2, err := os.Stat(file)
	if err != nil {
		t.Fatalf("stat2: %v", err)
	}
	if emptyGeoList(file, info2) {
		t.Fatalf("expected modified file with new mtime to invalidate cache")
	}
}

func TestManagedBuildConfigEnforcement(t *testing.T) {
	profile, err := ParseLink("vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?encryption=none&security=tls#Managed")
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	s := DefaultSettings()
	s.Managed = true
	s.LANShare = true
	s.Stats = true
	s.DashboardPath = "/tmp/dash"
	s.APISecret = "secret"
	s.BlockQUIC = false
	s.BypassLAN = false
	s.RouteProfile = &ProviderRoute{GlobalProxy: false}

	// Managed without ProviderRoute must fail closed.
	if _, err := BuildConfig(profile, s); err == nil {
		t.Fatalf("expected managed BuildConfig without ProviderRoute to fail closed")
	}

	// Managed with valid ProviderRoute succeeds with hardened settings enforced.
	s.ProviderRoute = &ProviderRoute{
		Name:        "Provider",
		GlobalProxy: true,
		Rules:       []RouteRule{{Action: "direct", DomainSuffix: []string{"example.ru"}}},
	}
	run, err := BuildConfig(profile, s)
	if err != nil {
		t.Fatalf("managed BuildConfig with ProviderRoute failed: %v", err)
	}
	if inbounds, ok := run.Core["inbounds"].([]any); ok {
		for _, item := range inbounds {
			if m, ok := item.(map[string]any); ok && m["tag"] == "lan-in" {
				t.Fatalf("expected LAN inbound to be disabled in managed mode")
			}
		}
	}
	if exp, ok := run.Core["experimental"].(map[string]any); ok {
		if _, hasAPI := exp["clash_api"]; hasAPI {
			t.Fatalf("expected clash_api/dashboard/stats to be disabled in managed mode")
		}
	}
}
