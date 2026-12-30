package rlios

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Xray reads its keys in any case: another server's dialer, interface or local address does not come in under another
// spelling, on its own, in a saved profile or in a whole config, XHTTP's download leg included.
func TestXrayKeysInAnyCase(t *testing.T) {
	const sockopt = `{"DialerProxy":"b","Interface":"eth0","DomainStrategy":"UseIP","mark":1}`
	const server = `{"protocol":"vless","SendThrough":"192.0.2.1","ProxySettings":{"tag":"b"},"settings":{"address":"a.example","port":443,"id":"u"},` +
		`"StreamSettings":{"Network":"xhttp","Sockopt":` + sockopt + `,"XhttpSettings":{"path":"/","headers":{"Extra":"kept"},` +
		`"DownloadSettings":{"SOCKOPT":` + sockopt + `},"Extra":{"downloadsettings":{"sockOpt":` + sockopt + `}}}}}`
	left := map[string]any{"mark": 1.0}
	want := map[string]any{"network": "xhttp", "sockopt": left, "xhttpSettings": map[string]any{"path": "/", "headers": map[string]any{"Extra": "kept"},
		"downloadSettings": map[string]any{"sockopt": left}, "extra": map[string]any{"downloadSettings": map[string]any{"sockopt": left}}}}
	for _, text := range []string{server, addText(server), `{"name":"x","type":"vless","supported":true,"xray":` + server + `}`} {
		list, err := ParseText(text)
		if err != nil || len(list) != 1 {
			t.Fatal(text, err)
		}
		if x := list[0].Xray; !reflect.DeepEqual(x["streamSettings"], want) || hasFold(x, "proxySettings", "sendThrough") {
			t.Error(jsonText(x))
		}
	}
	// In a config the dialer is another server of it: the two are read as a chain.
	list, err := ParseText(`{"outbounds":[` + strings.Replace(server, `{"protocol"`, `{"tag":"a","protocol"`, 1) +
		`,{"tag":"b","protocol":"vless","settings":{"address":"b.example","port":443,"id":"u"}}]}`)
	if err != nil || len(list) != 1 || len(list[0].Members) != 2 {
		t.Fatal(jsonText(list), err)
	}
	if text := jsonText(list); hasAny(strings.ToLower(text), "dialerproxy", "eth0", "192.0.2.1") {
		t.Error(text)
	}
}

func hasAny(text string, parts ...string) bool {
	for _, p := range parts {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// One key in several spellings stays one key, and what was given is not changed.
func TestNamedAs(t *testing.T) {
	const text = `{"protocol":"vless","Protocol":"freedom","streamsettings":{"sockopt":{"mark":1}},"streamSettings":{"network":"raw"}}`
	var in map[string]any
	if err := json.Unmarshal([]byte(text), &in); err != nil {
		t.Fatal(err)
	}
	before := jsonText(in)
	want := map[string]any{"protocol": "vless", "streamSettings": map[string]any{"network": "raw"}}
	if got := xrayNames(in); !reflect.DeepEqual(got, want) || jsonText(in) != before {
		t.Error(got, jsonText(in))
	}
}
