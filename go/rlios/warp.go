package rlios

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// WarpIdentity is what RawlineCore's WARP registration returns (mobile.WarpIdentity).
type WarpIdentity struct {
	IPv4, IPv6, PrivateKey, PeerPublicKey, Endpoint, Reserved string
	// AmneziaPackets: I1-I5 of the "amnezia" mode (RawlineCore's offline QUIC flight to www.cloudflare.com).
	AmneziaPackets []string
}

// WarpProfile turns a registered identity into a profile, as RawlineMobile's WarpHop.outbound
// does: named "WARP", MTU 1280, a WireGuard endpoint (keepalive 10 s, reserved bytes) or MASQUE
// over HTTP/3.
func WarpProfile(mode string, id WarpIdentity) (Profile, error) {
	if id.PrivateKey == "" || id.PeerPublicKey == "" || id.Endpoint == "" {
		return Profile{}, errors.New("incomplete WARP identity")
	}
	var addresses []string
	for _, a := range []string{id.IPv4, id.IPv6} {
		if a = strings.TrimSpace(a); a != "" {
			addresses = append(addresses, a)
		}
	}
	if len(addresses) == 0 {
		return Profile{}, errors.New("WARP gave no interface address")
	}
	q := url.Values{}
	q.Set("publickey", id.PeerPublicKey)
	q.Set("address", strings.Join(addresses, ","))
	q.Set("mtu", "1280")
	var link string
	switch mode {
	case "masque":
		q.Set("network", "h3")
		link = "masque://" + url.QueryEscape(id.PrivateKey) + "@" + warpHostPort(id.Endpoint, 443) + "?" + queryString(q) + "#WARP%20MASQUE"
	case "wireguard", "", "amnezia":
		if mode == "amnezia" {
			// WarpHop.outbound: Cloudflare expects the standard WireGuard headers (H1-H4 1..4), junk 4×40-70.
			if len(id.AmneziaPackets) == 0 || len(id.AmneziaPackets) > 5 {
				return Profile{}, errors.New("WARP AmneziaWG needs one to five QUIC packets")
			}
			for k, v := range map[string]string{"jc": "4", "jmin": "40", "jmax": "70", "h1": "1", "h2": "2", "h3": "3", "h4": "4"} {
				q.Set(k, v)
			}
			for i, packet := range id.AmneziaPackets {
				q.Set("i"+strconv.Itoa(i+1), packet)
			}
		}
		if id.Reserved != "" {
			q.Set("reserved", id.Reserved)
		}
		q.Set("keepalive", "10")
		name := "#WARP"
		if mode == "amnezia" {
			name = "#WARP%20AmneziaWG"
		}
		link = "wireguard://" + url.QueryEscape(id.PrivateKey) + "@" + warpHostPort(id.Endpoint, 2408) + "?" + queryString(q) + name
	default:
		return Profile{}, errors.New("unknown WARP mode " + mode)
	}
	return ParseLink(link)
}

// openedThroughServer is a MASQUE WARP that needs the server before it only to open its tunnel, in its link too.
func openedThroughServer(p Profile) (Profile, error) {
	return ParseLink(strings.Replace(p.Link, "?", "?detour_handshake_only=true&", 1))
}

func warpHostPort(endpoint string, defaultPort int) string {
	endpoint = strings.TrimSpace(endpoint)
	if host, port, err := net.SplitHostPort(endpoint); err == nil {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(strings.Trim(endpoint, "[]"), strconv.Itoa(defaultPort))
}

// WarpRegistration: how the app reaches Cloudflare's registration where it is blocked. Hosts holds one domain per line,
// tried in order; empty is the core's own list.
type WarpRegistration struct {
	Hosts          string `json:"hosts"`
	Fragment       bool   `json:"fragment"`
	RecordFragment bool   `json:"record_fragment"`
	FallbackDelay  string `json:"fallback_delay"`
}

// hosts trims the lines as the core and Rawline's page do: no scheme, no path, each once.
func (r WarpRegistration) hosts() (out []string) {
	seen := map[string]bool{}
	for _, line := range strings.Split(r.Hosts, "\n") {
		host := strings.ToLower(strings.TrimSpace(line))
		host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
		if end := strings.IndexAny(host, "/?#"); end >= 0 {
			host = host[:end]
		}
		if host != "" && !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

func isFakeAddress(address netip.Addr) bool {
	address = address.Unmap()
	return netip.MustParsePrefix(fakeIPv4).Contains(address) || netip.MustParsePrefix(fakeIPv6).Contains(address)
}

// warpDirectRun is a core with nothing but the direct outbound, on the physical network iface: past a running VPN. Names
// go to the system resolver, or with fake set to the user's own direct DNS by address, else to 1.1.1.1.
func warpDirectRun(settings Settings, fake bool, iface string) RunConfig {
	dns := map[string]any{"type": "local", "tag": tagDNSDirect}
	if fake {
		dns = map[string]any{"type": "udp", "tag": tagDNSDirect, "server": "1.1.1.1"}
		if own, err := dnsServer(tagDNSDirect, settings.DirectDNS, ""); err == nil && net.ParseIP(str(own["server"])) != nil {
			dns = own
		}
	}
	strategy := "prefer_ipv4"
	if !settings.IPv6 {
		strategy = "ipv4_only"
	}
	run := RunConfig{Core: map[string]any{
		"log":       map[string]any{"level": "warn"},
		"dns":       map[string]any{"servers": []any{dns}, "strategy": strategy},
		"outbounds": []any{map[string]any{"type": "direct", "tag": tagDirect}},
		"route":     map[string]any{"final": tagDirect, "default_domain_resolver": tagDNSDirect},
	}}
	bindProbeToInterface(&run, iface)
	return run
}
