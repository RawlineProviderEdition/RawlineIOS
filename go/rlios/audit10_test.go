package rlios

import (
	"reflect"
	"strings"
	"testing"
)

// The core reads keys in any case, so what must not come in is not let in under another spelling.
func TestForeignKeysInAnyCase(t *testing.T) {
	const own = `{"type":"openconnect","server":"vpn.example","CSD":{"Wrapper_Path":"/tmp/x"},"hip":{"WRAPPER_PATH":"/tmp/x","wrapper_path":"/tmp/y"},` +
		`"Bind_Interface":"eth0","INET4_BIND_ADDRESS":"192.0.2.1"}`
	for _, text := range []string{own, addText(own), `{"name":"x","type":"openconnect","supported":true,"endpoint":true,"outbound":` + own + `}`} {
		list, err := ParseText(text)
		if err != nil || len(list) != 1 {
			t.Fatal(text, err)
		}
		if want := map[string]any{"type": "openconnect", "server": "vpn.example"}; !reflect.DeepEqual(list[0].Outbound, want) {
			t.Error(text, list[0].Outbound)
		}
	}
}

func TestOwnServersDialAlone(t *testing.T) {
	list, err := ParseText(`{"name":"x","type":"socks","supported":true,"outbound":{"type":"socks","server":"a.example","server_port":1,"Detour":"direct"}}`)
	if err != nil || len(list) != 1 || hasFold(list[0].Outbound, "detour") {
		t.Error(list, err)
	}
	list, err = ParseText(`{"name":"x","type":"vless","supported":true,"xray":{"protocol":"vless","settings":{},"proxySettings":{"tag":"a"},` +
		`"streamSettings":{"network":"raw","sockopt":{"dialerProxy":"b","Interface":"eth0","mark":1}}}}`)
	if err != nil || len(list) != 1 || list[0].Xray["proxySettings"] != nil ||
		!reflect.DeepEqual(get(list[0].Xray, "streamSettings", "sockopt"), map[string]any{"mark": 1.0}) {
		t.Error(list, err)
	}
	for _, text := range []string{
		`{"name":"x","type":"socks","supported":true,"carrier":{"a":1},"outbound":{"type":"direct"}}`,
		`{"name":"x","type":"vless","supported":true,"carrier":{"a":1},"xray":{"protocol":"freedom"}}`,
		`{"name":"x","type":"vless","supported":true,"config":{"outbounds":[]}}`,
		`{"name":"x","type":"vless","supported":true,"Config":{"outbounds":[]}}`,
	} {
		if list, err := ParseText(text); err == nil {
			t.Error(text, list)
		}
	}
}

func TestForeignFiles(t *testing.T) {
	for _, text := range []string{
		`{"type":"trojan","server":"a.example","server_port":443,"password":"p","tls":{"enabled":true,"Certificate_Path":"/x","client_key_path":["/x"],"ech":{"enabled":true,"config_path":"/x"}}}`,
		`{"type":"ssh","server":"a.example","server_port":22,"user":"u","private_key_path":"/x"}`,
		`{"type":"openvpn","server":"a.example","server_port":1194,"static_key_path":"/x","tls":{"crl_path":"/x","control_wrap":{"type":"tls-auth","key_path":"/x"}}}`,
		`{"type":"openconnect","server":"a.example","token":{"mode":"totp","secret_path":"/x"},"tls":{"certificate_authority_path":"/x","mca_key_path":"/x"}}`,
		`{"protocol":"vless","settings":{},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"a.example","masterKeyLog":"/x",` +
			`"certificates":[{"usage":"verify","certificateFile":"/x"},{"certificate":["pem"],"keyFile":"/x"}]}}}`,
	} {
		for _, whole := range []string{text, addText(text)} {
			list, err := ParseText(whole)
			if err != nil || len(list) != 1 || !list[0].Supported {
				t.Fatal(whole, list, err)
			}
			if left := jsonText([]any{list[0].Outbound, list[0].Xray}); strings.Contains(left, "/x") || !strings.Contains(list[0].Note, filesNote) {
				t.Error(left, list[0].Note)
			}
			if x := list[0].Xray; x != nil && !reflect.DeepEqual(get(x, "streamSettings", "tlsSettings", "certificates"), []any{map[string]any{"certificate": []any{"pem"}}}) {
				t.Error(x)
			}
		}
	}
	list, err := ParseText(`{"type":"trojan","server":"a.example","server_port":443,"password":"p","tls":{"enabled":true,"certificate":"pem","certificate_path":""}}`)
	if err != nil || list[0].Note != "" || get(list[0].Outbound, "tls", "certificate") != "pem" {
		t.Error(list, err)
	}
}

func TestDeepClash(t *testing.T) {
	for _, deep := range []string{strings.Repeat("[", 200000), strings.Repeat("{a: ", 200000), strings.Repeat("- ", 200000)} {
		if list, err := ParseText("proxies:\n  - " + deep); err == nil && len(list) > 0 && list[0].Supported {
			t.Error("a deep document passed")
		}
	}
}
