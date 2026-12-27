package rlios

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func fromStoredText(t *testing.T, text string) Profile {
	t.Helper()
	list, err := ParseText(addText(text))
	if err != nil || len(list) != 1 {
		t.Fatalf("%s: %v %v", text, list, err)
	}
	return list[0]
}

func wantCarrier(t *testing.T, p Profile, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if !reflect.DeepEqual(p.Carrier[k], v) {
			t.Errorf("%s %s = %#v, want %#v", p.Type, k, p.Carrier[k], v)
		}
	}
}

// What Rawline and RawlineMobile copy for a server of our own transports comes in with all its settings.
func TestStoredRelays(t *testing.T) {
	p := fromStoredText(t, `{"type":"mrtt","tag":"M","server":"203.0.113.7","server_port":46000,"password":"p&w +","provider":"max","server_access":"",`+
		`"binding":"","use_server":true,"workers":30,"client_port":9000,"diag_key":"dk","turn_transport":"tcp","srtp_mode":"wrap","custom_turn_ips":"192.0.2.1","device_id":"d1"}`)
	wantCarrier(t, p, map[string]any{"peer": "203.0.113.7:46000", "password": "p&w +", "workers": 30, "diag_key": "dk", "turn_transport": "tcp",
		"native_srtp": "wrap", "custom_turn_ips": "192.0.2.1", "device_id": "d1", "binding": nil})
	if p.Name != "M" || p.Account != "max" || !isAddLink(p.Link) {
		t.Errorf("%+v", p)
	}

	p = fromStoredText(t, `{"type":"qwdtt","tag":"Q","server":"2001:db8::1","server_port":56000,"password":"p+w","hashes":["abc","def"],"mode":"raw","raw_port":56013,`+
		`"direct_port":56012,"workers":27,"turn_tcp":false,"obfs":"video","go_dns":"google","device_id":"theirs","vk_anon_path":"legacy","captcha_mode":"wv",`+
		`"diag_key":"","custom_turn_ips":"","prefer_teams":false,"hash_source":"manual","auto_hash_count":3}`)
	wantCarrier(t, p, map[string]any{"peer": "[2001:db8::1]:56013", "password": "p+w", "mode": "raw", "workers": 27, "turn_tcp": false, "obfs": "video",
		"go_dns": "google", "device_id": "theirs", "vk_anon_path": "legacy", "captcha_mode": "wv", "diag_ports": "dtls=56000,raw=56013,direct=56012"})
	if p.Name != "Q" || p.Account != "" || len(p.Carrier["hashes"].([]string)) != 2 {
		t.Errorf("%+v", p)
	}
	for text, account := range map[string]string{`"prefer_teams":false`: "vk", `"prefer_teams":true`: "teams", `"workers":9`: "teams"} {
		if p := fromStoredText(t, `{"type":"qwdtt","peer":"203.0.113.7:56000","password":"x",`+text+`}`); p.Account != account {
			t.Errorf("%s: %q", text, p.Account)
		}
	}
	p = fromStoredText(t, `{"type":"wdttplus","legacy":true,"engine":"qwdtt","tag":"W","server":"203.0.113.7","server_port":56000,"password":"x","hashes":["abc"],"mode":"wg"}`)
	wantCarrier(t, p, map[string]any{"peer": "203.0.113.7:56000", "mode": "wg", "turn_tcp": false})
	if p.Type != "qwdtt" || p.Name != "W" {
		t.Errorf("%+v", p)
	}

	hash := strings.Repeat("a", 20)
	p = fromStoredText(t, `{"type":"csqtt","tag":"C","server":"203.0.113.7","server_port":46000,"password":"x+y","hashes":["`+hash+`","`+hash+`b"],"workers":18,"turn_tcp":true,`+
		`"obfs":"audio","vk_anon_path":"vkcalls","captcha_mode":"rjs","device_id":"d","hash_source":"manual","vk_access_token":"","turn_transport":"tcp_tls",`+
		`"srtp_mode":"dtls","fingerprint":"chrome","client_ids":"1","custom_turn_ips":"192.0.2.1","csqtt_version":"2.6.0","dpi_split":"light","prefer_teams":false}`)
	wantCarrier(t, p, map[string]any{"peer": "203.0.113.7:46000", "password": "x+y", "workers": 18, "obfs": "audio", "captcha_mode": "rjs", "device_id": "d",
		"turn_transport": "tcp_tls", "srtp_mode": "dtls", "fingerprint": "chrome", "client_ids": "1", "custom_turn_ips": "192.0.2.1",
		"csqtt_version": "2.6.0", "protocol_variant": "csqtt26", "dpi_split": "light", "hashes": []any{hash, hash + "b"}})
	if p.Name != "C" || p.Account != "" {
		t.Errorf("%+v", p)
	}

	p = fromStoredText(t, `{"type":"freeturn","name":"F","server":"203.0.113.7","server_port":56000,"provider":"vk","hash_source":"manual","prefer_teams":true,"links":"abc",`+
		`"threads":7,"streams_per_cred":3,"relay_transport":"udp","tunnel_mode":"tcp","bond":true,"obf_profile":"rtpopus","obf_key":"`+strings.Repeat("ab", 32)+`",`+
		`"obf_timing":5,"client_id":"c","dns_mode":"doh","dns_servers":"1.1.1.1","manual_captcha":false,"turn_host":"192.0.2.9","wg_config":""}`)
	core := p.Carrier["core"].(map[string]any)
	if turn := core["turn"].(map[string]any); p.Name != "F" || p.Account != "teams" || core["peer"] != "203.0.113.7:56000" || turn["n"] != 7 ||
		turn["transport"] != "udp" || turn["host"] != "192.0.2.9" || get(core, "proxy", "bond") != true || get(core, "obf", "timingMs") != 5 || get(core, "dns", "mode") != "doh" {
		t.Errorf("%+v", p)
	}

	p = fromStoredText(t, `{"type":"sstp","name":"S","server":"vpn.example.com","server_port":8443,"username":"u@d","password":"p:/#+ w","sni":"s.example","allow_insecure":true,"use_server_dns":true}`)
	wantCarrier(t, p, map[string]any{"server": "vpn.example.com", "server_port": 8443, "username": "u@d", "password": "p:/#+ w", "sni": "s.example",
		"allow_insecure": true, "use_server_dns": true})

	key := aivpnLink(t, map[string]any{"s": "vpn.example.com:443", "k": base64.StdEncoding.EncodeToString(make([]byte, 32)), "i": "10.0.0.2"})
	p = fromStoredText(t, `{"type":"aivpn","name":"A","key":"`+key+`","polymorphic":true,"adaptive_level":2,"dns":"1.1.1.1"}`)
	wantCarrier(t, p, map[string]any{"polymorphic": true, "adaptive_level": 2, "dns": []any{"1.1.1.1"}})
	if p.Name != "A" {
		t.Errorf("%+v", p)
	}

	p = fromStoredText(t, `{"type":"openflux","name":"O","secret":"0123456789abcdef","negotiate":true,"transports":[{"type":"direct","dial":"203.0.113.7:443"}]}`)
	wantCarrier(t, p, map[string]any{"secret": "0123456789abcdef", "negotiate": true, "name": nil, "type": nil})
	if p.Name != "O" {
		t.Errorf("%+v", p)
	}
	p = fromStoredText(t, `{"type":"openfluxkey","name":"K","transport":"yandex","doc_url":"https://docs.example/a","key_token":"k","mtu":1400}`)
	wantCarrier(t, p, map[string]any{"doc_url": "https://docs.example/a", "key_token": "k"})

	p = fromStoredText(t, `{"type":"cottendns","name":"D","domain":"a.example.com.,b.example.com","mkey":"k","encryption":2,"resolvers":["1.1.1.1"],"cotten":{"configPreset":"speed"},"options":{"MAX_UPLOAD_MTU":99}}`)
	wantCarrier(t, p, map[string]any{"domain": "a.example.com,b.example.com", "mkey": "k", "encryption": 2, "resolvers": []any{"1.1.1.1"}})
	if p.Name != "D" || get(p.Carrier, "options", "MAX_UPLOAD_MTU") != 99.0 || get(p.Carrier, "options", "CONFIG_PRESET") != "speed" {
		t.Errorf("%+v", p)
	}
	p = fromStoredText(t, `{"type":"soar","name":"R","domain":"s.example.com","pubkey":"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`"}`)
	wantCarrier(t, p, map[string]any{"domain": "s.example.com"})
	p = fromStoredText(t, `{"type":"slipstream","name":"L","domain":"s.example.com","authoritative":true,"resolvers":["1.1.1.1"],"backend":{"type":"socks","user":"u","password":"p"}}`)
	wantCarrier(t, p, map[string]any{"domain": "s.example.com", "authoritative": true, "resolvers": []any{"1.1.1.1:53"}})

	// The PC's DNSTT and MasterDNS come as the core's own outbounds.
	pub := strings.Repeat("ab", 32)
	p = fromStoredText(t, `{"type":"dnstt","name":"T","domain":"t.example.com","pubkey":"`+pub+`","resolvers":["1.1.1.1"],"backend":{"type":"socks"}}`)
	if p.Type != "dnstt" || p.Name != "T" || p.Outbound["public_key"] != pub || p.Outbound["pubkey"] != nil || p.Outbound["backend"] != nil || !p.Supported {
		t.Errorf("%+v", p)
	}
	p = fromStoredText(t, `{"type":"vaydns","name":"V","domain":"t.example.com","pubkey":"`+pub+`","record_type":"txt","backend":{"type":"socks"}}`)
	if p.Type != "dnstt" || p.Outbound["mode"] != "vaydns" || p.Outbound["record_type"] != "txt" {
		t.Errorf("%+v", p)
	}
	p = fromStoredText(t, `{"type":"masterdns","name":"X","domain":"a.example.com,b.example.com","mkey":"k","encryption":2,"resolvers":["1.1.1.1"]}`)
	if p.Type != "masterdns" || p.Outbound["encryption_key"] != "k" || p.Outbound["encryption_method"] != "chacha20" || !reflect.DeepEqual(p.Outbound["domain"], []string{"a.example.com", "b.example.com"}) {
		t.Errorf("%+v", p)
	}
}

// Whose TURN an MRTT server takes: the server's own, an account's or VK Teams'.
func TestStoredMrttAccess(t *testing.T) {
	pin := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	stored := func(fields map[string]any) string {
		o := map[string]any{"type": "mrtt", "tag": "a", "server": "203.0.113.5", "server_port": 46000, "password": "pw1"}
		for k, v := range fields {
			o[k] = v
		}
		return jsonText(o)
	}
	access := jsonText(map[string]any{"pin": pin, "server_selected": true})
	grant := func(provider string) map[string]any {
		return map[string]any{"provider": provider, "peer": "203.0.113.5:46000", "url": "https://203.0.113.5:56002/api/turn-binding",
			"grant": mrttBindingGrant(provider, "pw1"), "workers": 30, "pin": pin}
	}
	both := jsonText(map[string]any{"selected": "vk", "bindings": []any{grant("vk"), grant("max")}})
	for name, c := range map[string]struct {
		fields            map[string]any
		account, provider string
	}{
		"access":          {map[string]any{"provider": "vk", "server_access": access}, "", "vk"},
		"access, unsaid":  {map[string]any{"provider": "vk", "server_access": jsonText(map[string]any{"pin": pin}), "use_server": true, "binding": ""}, "", "vk"},
		"access, own":     {map[string]any{"provider": "max", "server_access": access, "use_server": false}, "max", ""},
		"access, teams":   {map[string]any{"provider": "teams", "server_access": access, "use_server": true}, "teams", ""},
		"binding":         {map[string]any{"provider": "max", "binding": both, "use_server": true}, "", "max"},
		"binding, own":    {map[string]any{"provider": "vk", "binding": both, "use_server": false}, "vk", ""},
		"binding, teams":  {map[string]any{"provider": "teams", "binding": both}, "teams", ""},
		"nothing named":   {nil, "teams", ""},
		"older name, max": {map[string]any{"transport": "max"}, "max", ""},
		"nothing from it": {map[string]any{"provider": "vk", "use_server": true}, "vk", ""},
	} {
		p := fromStoredText(t, stored(c.fields))
		got, _ := p.Carrier["binding"].(map[string]any)
		if p.Account != c.account || str(got["provider"]) != c.provider {
			t.Errorf("%s: account %q, binding %v", name, p.Account, got)
		}
	}
}

// Copied again, under a new name too, such a server is still the same one; a bad one does not hide its neighbours.
func TestStoredRelayGoesOut(t *testing.T) {
	was := fromStoredText(t, `{"type":"sstp","name":"old","server":"h.example","username":"u","password":"p","use_server_dns":true}`)
	was.Name = "new"
	text, _ := json.Marshal(was)
	if again := mustParse1(t, ShareLink(string(text))); again.Name != "new" || !sameServer(again, was) {
		t.Errorf("%+v", again)
	}
	list, err := ParseText(`[{"type":"mrtt","tag":"bad","server":"h"},{"type":"qwdtt","tag":"good","peer":"203.0.113.7:56000","password":"x"}]`)
	if err != nil || len(list) != 1 || list[0].Name != "good" || !isAddLink(list[0].Link) {
		t.Errorf("%+v %v", list, err)
	}
}

func mustParse1(t *testing.T, link string) Profile {
	t.Helper()
	list, err := ParseText(link)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	return list[0]
}
