package rlios

import (
	"reflect"
	"testing"
)

// The first hop is named inside proxySettings, whose own key Xray reads in any case too: lost, the server would be
// dialled past it.
func TestXrayHopInAnyCase(t *testing.T) {
	const entry = `,{"tag":"entry","protocol":"vless","settings":{"address":"b.example","port":443,"id":"u"}}]`
	for _, exit := range []string{
		`{"tag":"exit","protocol":"vless","settings":{"address":"a.example","port":443,"id":"u"},"ProxySettings":{"Tag":"entry"}}`,
		`{"tag":"exit","protocol":"vless","settings":{"address":"a.example","port":443,"id":"u"},"proxySettings":{"TAG":"entry"}}`,
		`{"tag":"exit","protocol":"vless","settings":{"address":"a.example","port":443,"id":"u"},"streamSettings":{"sockopt":{"DIALERPROXY":"entry"}}}`,
	} {
		for _, text := range []string{`{"outbounds":[` + exit + entry + `}`, `[` + exit + entry} {
			list, err := ParseText(text)
			if err != nil || len(list) != 1 || list[0].Type != "chain" || len(list[0].Members) != 2 ||
				get(list[0].Members[0].Xray, "settings", "address") != "b.example" {
				t.Error(text, jsonText(list), err)
			}
		}
	}
	// One saved before proxySettings was removed from Xray still goes through its hop, or not at all.
	flat := flatXray(map[string]any{"protocol": "vless", "settings": map[string]any{}, "ProxySettings": map[string]any{"Tag": "entry"}})
	if get(flat, "streamSettings", "sockopt", "dialerProxy") != "entry" {
		t.Error(jsonText(flat))
	}
}

func TestXrayBlocksInAnyCase(t *testing.T) {
	block := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	flat := flatXray(block("protocol", "vless",
		"Settings", block("VNext", []any{block("address", "a.example", "port", 443.0, "Users", []any{block("id", "u")})}),
		"Mux", block("Enabled", true, "Concurrency", 4.0),
		"StreamSettings", block("Network", "ws", "RealitySettings", block("Fingerprint", "ios"),
			"WsSettings", block("Headers", block("Host", "h.example")))))
	settings := flat["settings"].(map[string]any)
	if settings["vnext"] != nil || settings["address"] != "a.example" || settings["id"] != "u" || get(settings, "multiplex", "maxInnerConns") != 4 {
		t.Error(jsonText(settings))
	}
	if get(flat, "streamSettings", "realitySettings", "fingerprint") != "safari" || get(flat, "streamSettings", "wsSettings", "host") != "h.example" {
		t.Error(jsonText(flat))
	}
	// What was given stays as it was.
	in := block("protocol", "vless", "settings", block("servers", []any{block("Users", []any{})}), "mux", block("Enabled", true))
	before := jsonText(in)
	if xrayNames(in); jsonText(in) != before || !reflect.DeepEqual(xrayNames(in), xrayNames(xrayNames(in))) {
		t.Error(jsonText(in))
	}
}
