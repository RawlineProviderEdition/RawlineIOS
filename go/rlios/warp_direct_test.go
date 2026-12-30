package rlios

import (
	"net/netip"
	"testing"
)

func TestWarpDirectGoesPastTheTunnel(t *testing.T) {
	server := func(direct string, fake bool) string {
		settings := DefaultSettings()
		settings.DirectDNS = direct
		run := warpDirectRun(settings, fake, "en0")
		if run.Core["route"].(map[string]any)["default_interface"] != "en0" {
			t.Fatal("not on the physical network")
		}
		if outbounds := run.Core["outbounds"].([]any); len(outbounds) != 1 || outbounds[0].(map[string]any)["type"] != "direct" {
			t.Fatalf("outbounds %v", outbounds)
		}
		dns := run.Core["dns"].(map[string]any)["servers"].([]any)[0].(map[string]any)
		return str(dns["type"]) + " " + str(dns["server"])
	}
	for _, tc := range []struct {
		direct string
		fake   bool
		want   string
	}{
		{"local", false, "local "}, {"local", true, "udp 1.1.1.1"},
		{"https://192.0.2.1/dns-query", true, "https 192.0.2.1"}, {"tls://dns.example", true, "udp 1.1.1.1"},
	} {
		if got := server(tc.direct, tc.fake); got != tc.want {
			t.Fatalf("%s, fake %v: %q, want %q", tc.direct, tc.fake, got, tc.want)
		}
	}
	for address, want := range map[string]bool{"198.18.0.5": true, "::ffff:198.19.1.1": true, "2001:db8::4": true, "162.159.192.1": false} {
		if isFakeAddress(netip.MustParseAddr(address)) != want {
			t.Fatal(address)
		}
	}
}
