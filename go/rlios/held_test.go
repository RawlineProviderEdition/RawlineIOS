package rlios

import (
	"encoding/json"
	"testing"
)

func TestHeldProfile(t *testing.T) {
	mrtt := func(password, transport string, workers int) Profile {
		return Profile{Name: "m", Type: "mrtt", Native: true, Supported: true, Carrier: map[string]any{"peer": "Host:443", "password": password,
			"device_id": "d", "turn_transport": transport, "workers": float64(workers), "teams": true}}
	}
	plus := func(password string, workers int) Profile {
		return Profile{Name: "w", Type: "wdttplus", Native: true, Supported: true, Carrier: map[string]any{"peer": "host:1", "password": password,
			"device_id": "d", "workers": float64(workers)}}
	}
	plain := Profile{Name: "p", Type: "trojan", Supported: true, Outbound: map[string]any{"type": "trojan", "server": "h", "server_port": 443.0, "password": "x"}}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	held := func(running []Profile, p Profile, ping bool) (Profile, string) {
		answer := HeldProfile(text(running), text(p), "secret", ping)
		var out Profile
		_ = json.Unmarshal([]byte(answer), &out)
		return out, answer
	}
	active := []Profile{mrtt("a", "udp", 36)}
	// The connected server itself, and its other settings beyond a ping, go through the tunnel.
	for _, c := range []struct {
		p    Profile
		ping bool
	}{{mrtt("a", "udp", 36), true}, {mrtt("a", "udp", 36), false}, {mrtt("a", "tcp", 9), false}} {
		if out, _ := held(active, c.p, c.ping); out.Type != "socks" || out.Outbound["username"] != sessionUser(active[0]) {
			t.Fatal(c.ping, out)
		}
	}
	// A ping of other settings is MRTT's own handshake, with the workers of the running session.
	if out, _ := held(active, mrtt("a", "tcp", 9), true); !pingsOnly(out) || out.Carrier["workers"] != 36.0 || out.Carrier["turn_transport"] != "tcp" {
		t.Fatal(out)
	}
	for _, p := range []Profile{mrtt("b", "udp", 36), plus("a", 9), plain} {
		if _, answer := held(active, p, true); answer != "" {
			t.Fatal(answer)
		}
	}
	// WDTT Plus takes the session over whatever the password is.
	if out, _ := held([]Profile{plain, plus("a", 18)}, plus("a", 9), true); out.Type != "socks" {
		t.Fatal(out)
	}
	if _, answer := held([]Profile{plus("a", 18)}, plus("b", 9), true); answer != Busy {
		t.Fatal(answer)
	}
	if answer := HeldProfile(text([]Profile{plus("a", 18)}), text(plus("a", 9)), "", true); answer != Busy {
		t.Fatal(answer)
	}
	// Groups: the held member through the tunnel, one that cannot be tested left out; a chain needs all its servers.
	group := Profile{Name: "g", Type: "urltest", Supported: true, Members: []Profile{plus("a", 9), plus("b", 9), plain}}
	if out, _ := held([]Profile{plus("a", 18)}, group, true); len(out.Members) != 2 || out.Members[0].Type != "socks" || out.Members[1].Type != "trojan" {
		t.Fatal(out)
	}
	if out, _ := held([]Profile{group}, group, true); out.Type != "socks" {
		t.Fatal(out)
	}
	chain := Profile{Name: "c", Type: "chain", Supported: true, Members: []Profile{plus("b", 9), plain}}
	if _, answer := held([]Profile{plus("a", 18)}, chain, true); answer != Busy {
		t.Fatal(answer)
	}
}

func TestTestInbound(t *testing.T) {
	native := func(kind string) Profile {
		return Profile{Name: kind, Type: kind, Native: true, Supported: true, Carrier: map[string]any{"peer": "h:1", "password": "p", "device_id": "d", "workers": 9.0, "teams": true}}
	}
	settings := DefaultSettings()
	settings.APISecret = "secret"
	settings.RouteServers = map[string]RouteServer{"S": {Profile: native("wdttplus")}}
	settings.RouteProfile = &ProviderRoute{GlobalProxy: true, Rules: []RouteRule{{Name: "a", Action: "proxy", Server: "S", Domain: []string{"a.com"}}}}
	warp := Profile{Name: "warp", Type: "masque", Supported: true, Endpoint: true, Outbound: map[string]any{"type": "masque", "private_key": "a"}}
	settings.Warp = &warp
	run, err := BuildConfig(native("mrtt"), settings)
	if err != nil {
		t.Fatal(err)
	}
	inbounds := run.Core["inbounds"].([]any)
	in := inbounds[len(inbounds)-1].(map[string]any)
	if in["tag"] != tagTestIn || in["listen"] != "127.0.0.1" || len(in["users"].([]any)) != 2 {
		t.Fatal(in)
	}
	rules := run.Core["route"].(map[string]any)["rules"].([]any)
	to := map[string]any{}
	for _, r := range rules[:2] {
		r := r.(map[string]any)
		to[r["auth_user"].([]string)[0]] = r["outbound"]
	}
	// The server itself, not the WARP behind it.
	if to[sessionUser(native("mrtt"))] != tagNoWarp || to[sessionUser(native("wdttplus"))] != RouteServerTag(0) || rules[2].(map[string]any)["action"] != "reject" {
		t.Fatal(rules[:3])
	}
	settings.APISecret = ""
	if run, err = BuildConfig(native("mrtt"), settings); err != nil || len(run.Core["inbounds"].([]any)) != 1 {
		t.Fatal(err, run.Core["inbounds"])
	}
}
