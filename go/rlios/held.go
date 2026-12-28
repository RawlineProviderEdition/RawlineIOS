package rlios

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
)

// A server of MRTT, qWDTT, WDTT Plus, CSQTT and the like keeps one session per device: a test of it from the app would
// take the session over from the running tunnel. Such a server is tested through the tunnel, which runs it already:
// the extension listens on loopback for the tests alone and sends them straight to that server, past the rules.

// TestPort is where the extension takes the app's tests.
const TestPort = 19192

const tagTestIn = "test-in"

// Busy is HeldProfile's answer for a server that cannot be tested while the tunnel is up.
const Busy = "busy"

// native are the native transports of a profile: its own, or those of its members.
func (p Profile) native() []Profile {
	if p.Carrier != nil {
		return []Profile{p}
	}
	var out []Profile
	for _, m := range p.Members {
		out = append(out, m.native()...)
	}
	return out
}

// sessionUser names what a profile connects to and signs in as, whatever else it sets: the login its tests use.
func sessionUser(p Profile) string {
	h := sha256.New()
	var add func(Profile)
	add = func(p Profile) {
		fmt.Fprintf(h, "%q", p.Type)
		if c := p.Carrier; c != nil {
			peer := strings.ToLower(str(c["peer"]))
			if host, _, err := net.SplitHostPort(peer); err == nil && p.Type == "mrtt" {
				peer = host
			}
			fmt.Fprintf(h, "%q", []string{peer, str(c["password"]), str(c["device_id"]), str(c["server"]), fmt.Sprint(c["server_port"]), str(c["username"])})
			fmt.Fprintf(h, "%q%q", fluxDocuments(c), fluxCarriers(c))
		} else if len(p.Members) == 0 {
			raw, _ := json.Marshal([]any{p.Outbound, p.Xray})
			h.Write(raw)
		}
		fmt.Fprintf(h, "%d", len(p.Members))
		for _, m := range p.Members {
			add(m)
		}
	}
	add(p)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// noteTest lets the tests of p in to its outbound tag, when it runs a native transport.
func (s *proxySet) noteTest(p Profile, tag string) {
	if len(p.native()) == 0 {
		return
	}
	if s.tests == nil {
		s.tests = map[string]string{}
	}
	if user := sessionUser(p); s.tests[user] == "" {
		s.tests[user] = tag
	}
}

// testInbound is the inbound of the tests and its rules, which come before all others.
func (s *proxySet) testInbound(secret string) (in any, rules []any) {
	if secret == "" || len(s.tests) == 0 {
		return nil, nil
	}
	var users []any
	for _, user := range sortedKeys(s.tests) {
		users = append(users, map[string]any{"username": user, "password": secret})
		rules = append(rules, map[string]any{"inbound": []string{tagTestIn}, "auth_user": []string{user}, "outbound": s.tests[user]})
	}
	rules = append(rules, map[string]any{"inbound": []string{tagTestIn}, "action": "reject"})
	return map[string]any{"type": "mixed", "tag": tagTestIn, "listen": "127.0.0.1", "listen_port": TestPort, "users": users}, rules
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// HeldProfile is what to test in place of profileJSON while the tunnel runs runningJSON (an array: the selected server
// and those of the rules): "" when the tunnel holds none of its sessions, the profile to test instead, or Busy.
// ping: only the delay is measured, which MRTT's client can do by a handshake without signing in, so that a profile
// with other settings has its own relays checked.
func HeldProfile(runningJSON, profileJSON, secret string, ping bool) string {
	var running []Profile
	if json.Unmarshal([]byte(runningJSON), &running) != nil {
		return ""
	}
	running = slices.DeleteFunc(running, func(p Profile) bool { return len(p.native()) == 0 })
	var p Profile
	if len(running) == 0 || json.Unmarshal([]byte(profileJSON), &p) != nil {
		return ""
	}
	out, held, ok := heldProfile(running, p, secret, ping)
	if !held {
		return ""
	}
	raw, err := json.Marshal(out)
	if !ok || err != nil {
		return Busy
	}
	return string(raw)
}

func heldProfile(running []Profile, p Profile, secret string, ping bool) (out Profile, held, ok bool) {
	for _, r := range running {
		for _, session := range r.native() {
			held = held || slices.ContainsFunc(p.native(), func(own Profile) bool { return sameSession(session, own) })
			if ping && p.Type == "mrtt" && sameSession(session, p) && !reflect.DeepEqual(session.Carrier, p.Carrier) {
				p.Carrier = copyMap(p.Carrier)
				p.Carrier[mrttPingOnly] = true
				// A server that shares its workers out counts them per device: the ping must not ask for another number.
				p.Carrier["workers"] = session.Carrier["workers"]
				return p, true, true
			}
		}
	}
	if !held {
		return p, false, true
	}
	user := sessionUser(p)
	if secret != "" && slices.ContainsFunc(running, func(r Profile) bool { return sessionUser(r) == user }) {
		out := map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": TestPort, "version": "5", "username": user, "password": secret}
		if p.TCPOnly {
			out["network"] = "tcp"
		}
		return Profile{Name: p.Name, Type: "socks", Supported: true, Outbound: out}, true, true
	}
	if len(p.Members) == 0 {
		return p, true, false
	}
	// A group or a chain: its held servers go through the tunnel, the others as they are.
	members := p.Members
	p.Members = nil
	for _, m := range members {
		m, _, ok := heldProfile(running, m, secret, ping && p.Type == "urltest")
		if ok {
			p.Members = append(p.Members, m)
		} else if p.Type != "urltest" {
			return p, true, false
		}
	}
	return p, true, len(p.Members) > 0
}

// mrttPingOnly marks an MRTT config of which only the handshake is measured (mrtt_ping_core.go).
const mrttPingOnly = "ping_only"

func pingsOnly(p Profile) bool {
	only, _ := p.Carrier[mrttPingOnly].(bool)
	return p.Type == "mrtt" && only
}

func sameSession(a, b Profile) bool {
	if a.Type != b.Type {
		return false
	}
	i, _ := json.Marshal(a)
	j, _ := json.Marshal(b)
	return SharesRemoteSession(string(i), string(j))
}
