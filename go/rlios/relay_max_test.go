package rlios

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// Links without calls, one of each kind that goes through a TURN relay.
func relayFixtures() map[string]string {
	return map[string]string{
		"qwdtt":    "qwdtt://config?peer=203.0.113.7:56000&pass=x",
		"wdttplus": "wdtt://connect?v=1&host=203.0.113.7&dtls=56000&wg=51820&local=9000&password=x",
		"csqtt":    "csqtt://" + encryptCsqtt("connect?v=2&host=203.0.113.7&peer=46000&password=abc"),
		"freeturn": "freeturn://" + base64.StdEncoding.EncodeToString([]byte(`{"v":1,"peer":"203.0.113.7:56000","provider":"vk"}`)),
		"mrtt":     mrttEncrypt("connect?v=2&host=203.0.113.7&peer=46000&password=pw1"),
	}
}

func setMaxDefaults(t *testing.T) {
	t.Helper()
	if err := SetRelayImportDefaults(`{"qwdtt":{"prefer_teams":"max"},"wdttplus":{"prefer_teams":"max"},"csqtt":{"prefer_teams":"max"},` +
		`"freeturn":{"prefer_teams":"max"},"mrtt":{"provider":"max"}}`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetRelayImportDefaults("") })
}

// The MAX account as the default of every TURN transport reaches what the transport is started with.
func TestMAXByDefault(t *testing.T) {
	account := &MAXAccount{Token: strings.Repeat("t", 40), Group: "-123456", DeviceID: "device-1"}
	for kind, link := range relayFixtures() {
		plain, err := ParseLink(link)
		if err != nil || plain.Type != kind || plain.Account != "teams" || !plain.AccountAssumed {
			t.Fatalf("%s without a choice: %v %q %q", kind, err, plain.Type, plain.Account)
		}
	}
	setMaxDefaults(t)
	for kind, link := range relayFixtures() {
		p, err := ParseLink(link)
		if err != nil || p.Account != "max" {
			t.Fatalf("%s: %v %q", kind, err, p.Account)
		}
		spec := CarrierSpec{Kind: p.Type, Account: p.Account, Config: p.Carrier}
		if err := bindAccount(&spec, Settings{MAXAccount: account}); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		turn, _ := spec.Config["turn_account"].(map[string]any)
		if turn["provider"] != "max" || turn["token"] != account.Token || turn["group_id"] != account.Group {
			t.Fatalf("%s is started with %v", kind, turn)
		}
		// Unlinked: an error, and nothing else in its place.
		p, _ = ParseLink(link)
		spec = CarrierSpec{Kind: p.Type, Account: p.Account, Config: p.Carrier}
		if err := bindAccount(&spec, Settings{}); err == nil || !strings.Contains(err.Error(), "MAX") || spec.Config["turn_account"] != nil {
			t.Fatalf("%s without the account: %v", kind, err)
		}
	}
	// What the link names goes first: its calls, or the guest links of its server.
	if p, err := ParseLink("qwdtt://config?peer=203.0.113.7:56000&pass=x&hashes=abcdefabcdefabcdef"); err != nil || p.Account != "" {
		t.Fatalf("a link with calls: %v %q", err, p.Account)
	}
	p, err := ParseLink("csqtt://" + encryptCsqtt("connect?v=2&host=203.0.113.9&peer=46000&password=abc&teams=x"))
	if err != nil || p.Account != "teams" || p.AccountAssumed {
		t.Fatalf("a link of guest calls: %v %q", err, p.Account)
	}
}

// A subscription's update leaves the servers on the account they run on, whatever the defaults are by then.
func TestUpdateKeepsAccount(t *testing.T) {
	before := map[string]Profile{}
	for kind, link := range relayFixtures() {
		before[kind], _ = ParseLink(link)
	}
	setMaxDefaults(t)
	for kind, link := range relayFixtures() {
		fresh, _ := ParseLink(link)
		if p := kept(t, fresh, before[kind]); p.Account != "teams" {
			t.Errorf("%s moved from teams to %q", kind, p.Account)
		}
		if p := kept(t, before[kind], fresh); p.Account != "max" {
			t.Errorf("%s moved from max to %q", kind, p.Account)
		}
	}
	// So does one whose link names another service by now.
	for _, was := range []string{"teams", "vk", "max"} {
		for _, now := range []string{"teams", "vk", "max"} {
			old, fresh := before["qwdtt"], before["qwdtt"]
			old.Account, old.AccountAssumed, fresh.Account, fresh.AccountAssumed = was, false, now, false
			if p := kept(t, fresh, old); p.Account != was {
				t.Errorf("the update moved %s to %s", was, p.Account)
			}
		}
	}
	named, _ := ParseLink(mrttEncrypt("connect?v=2&host=203.0.113.7&peer=46000&password=pw1&max=1"))
	if p := kept(t, named, before["mrtt"]); named.AccountAssumed || p.Account != "max" {
		t.Errorf("a link that names MAX: %v %q", named.AccountAssumed, p.Account)
	}
}

// prefer_max of the other Rawline apps, as JSON and in rawline://add.
func TestPreferMAX(t *testing.T) {
	for _, body := range []string{
		`{"type":"qwdtt","tag":"T","peer":"203.0.113.7:56000","password":"x",%}`,
		`{"type":"wdttplus","tag":"T","server":"203.0.113.7","server_port":56000,"password":"x",%}`,
		`{"type":"csqtt","tag":"T","server":"203.0.113.7","server_port":46000,"password":"x",%}`,
		`{"type":"freeturn","name":"T","server":"203.0.113.7","server_port":56000,"provider":"vk","links":"",%}`,
	} {
		for field, account := range map[string]string{`"prefer_max":true`: "max", `"prefer_teams":false,"prefer_max":true`: "max",
			`"prefer_teams":false,"prefer_max":false`: "vk", `"prefer_teams":true,"prefer_max":false`: "teams", `"prefer_max":false`: "teams"} {
			text := strings.Replace(body, "%", field, 1)
			if p := fromStoredText(t, text); p.Account != account {
				t.Errorf("%s: %q, not %q", text, p.Account, account)
			}
			list, err := ParseText(addLinkPrefixes[0] + base64.RawURLEncoding.EncodeToString([]byte(text)))
			if err != nil || len(list) != 1 || list[0].Account != account {
				b, _ := json.Marshal(list)
				t.Errorf("rawline://add of %s: %v %s", text, err, b)
			}
		}
	}
}

// "prov":"teams" in sa, as the other Rawline apps write it: VK Teams whatever the defaults are, and shared again so.
func TestMrttLinkNamesTeams(t *testing.T) {
	pin := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	base := "host=203.0.113.7&peer=46000&password=pw1"
	binding := jsonText(map[string]any{"provider": "vk", "peer": "203.0.113.7:46000", "url": "https://203.0.113.7:56002/api/turn-binding",
		"grant": mrttBindingGrant("vk", "pw1"), "workers": 30, "pin": pin, "server_selected": true})
	setMaxDefaults(t)
	for name, link := range map[string]string{
		"v2":             "connect?v=2&" + base + "&sa=" + url.QueryEscape(`{"prov":"teams"}`),
		"v2, its server": "connect?v=2&" + base + "&sa=" + url.QueryEscape(jsonText(map[string]any{"prov": "teams", "pin": pin, "server_selected": true})),
		"v3":             "connect?v=3&" + base + "&binding=" + url.QueryEscape(binding) + "&sa=" + url.QueryEscape(`{"prov":"teams"}`),
	} {
		p, err := ParseLink(mrttEncrypt(link))
		if err != nil || p.Account != "teams" || p.AccountAssumed || p.Carrier["binding"] != nil {
			t.Fatalf("%s: %v %q %v", name, err, p.Account, p.Carrier["binding"])
		}
		p.Name = "renamed"
		for _, shared := range []string{ShareLink(jsonText(p)), p.Link} {
			again, err := ParseLink(shared)
			if err != nil || again.Account != "teams" || again.AccountAssumed {
				t.Errorf("%s shared as %.20s: %v %q", name, shared, err, again.Account)
			}
		}
	}
	if p, _ := ParseLink(mrttEncrypt("connect?v=2&" + base)); p.Account != "max" || !p.AccountAssumed {
		t.Errorf("a link that names nothing: %q", p.Account)
	}
	if p, _ := ParseLink(mrttEncrypt("connect?v=3&" + base + "&binding=" + url.QueryEscape(binding))); p.Account != "" || p.Carrier["binding"] == nil {
		t.Errorf("a server's own account: %q", p.Account)
	}
}
