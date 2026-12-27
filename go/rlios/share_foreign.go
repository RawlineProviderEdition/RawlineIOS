package rlios

import (
	"maps"
	"slices"
	"strings"
)

// What an imported server must not bring: the core and Xray read a JSON key in any case, so it is looked for so too.

func foldIn(key string, keys []string) bool {
	return slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, key) })
}

func hasFold(m map[string]any, keys ...string) bool {
	for k, v := range m {
		if v != nil && foldIn(k, keys) {
			return true
		}
	}
	return false
}

func deleteFold(m map[string]any, keys ...string) {
	for k := range m {
		if foldIn(k, keys) {
			delete(m, k)
		}
	}
}

// namedAs is a copy of m with these keys written as here, whatever case they came in. Of several spellings of one key
// the one written so is kept.
func namedAs(m map[string]any, names ...string) map[string]any {
	out := make(map[string]any, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		name := k
		if i := slices.IndexFunc(names, func(n string) bool { return strings.EqualFold(n, k) }); i >= 0 {
			name = names[i]
		}
		if _, exact := m[name]; name == k || !exact {
			out[name] = m[k]
		}
	}
	return out
}

// xrayNames is an Xray outbound with its keys in the case this app looks for them in: Xray reads them in any, so a
// dialer, an interface or a mask would be there for Xray and not for us.
func xrayNames(out map[string]any) map[string]any {
	out = namedAs(out, "protocol", "tag", "settings", "streamSettings", "proxySettings", "sendThrough", "mux")
	namesAt(out, "proxySettings", "tag", "transportLayer")
	namesAt(out, "mux", "enabled", "concurrency", "xudpConcurrency", "maxConnections", "xudpProxyUDP443")
	if settings := namesAt(out, "settings", "vnext", "servers", "multiplex"); settings != nil {
		namesAt(settings, "multiplex", "concurrency", "xudpConcurrency", "maxInnerConns", "xudpMaxInnerConns")
		for _, k := range []string{"vnext", "servers"} {
			namesInList(settings, k, "users")
		}
	}
	if stream, ok := out["streamSettings"].(map[string]any); ok {
		out["streamSettings"] = xrayStreamNames(stream)
	}
	return out
}

// namesAt is namedAs for the block m[key], put back into m; nil when there is none.
func namesAt(m map[string]any, key string, names ...string) map[string]any {
	block, ok := m[key].(map[string]any)
	if !ok {
		return nil
	}
	block = namedAs(block, names...)
	m[key] = block
	return block
}

// namesInList is namesAt for each block of the list m[key], which it returns as it is in m now.
func namesInList(m map[string]any, key string, names ...string) []any {
	list, ok := m[key].([]any)
	if !ok {
		return nil
	}
	list = slices.Clone(list)
	for i, item := range list {
		if block, ok := item.(map[string]any); ok {
			list[i] = namedAs(block, names...)
		}
	}
	m[key] = list
	return list
}

func xrayStreamNames(stream map[string]any) map[string]any {
	stream = namedAs(stream, "network", "method", "security", "sockopt", "finalmask", "realitySettings", "tlsSettings",
		"xhttpSettings", "splithttpSettings", "wsSettings", "httpupgradeSettings", "xdnsResolvers", "xdnsResolverList")
	namesAt(stream, "sockopt", "dialerProxy", "domainStrategy", "interface")
	namesAt(stream, "realitySettings", "fingerprint")
	namesAt(stream, "tlsSettings", "alpn")
	namesAt(stream, "wsSettings", "host", "headers")
	namesAt(stream, "httpupgradeSettings", "host", "headers")
	if mask := namesAt(stream, "finalmask", "tcp", "udp"); mask != nil {
		for _, item := range namesInList(mask, "udp", "type", "settings") {
			if m, ok := item.(map[string]any); ok && m["type"] == "xdns" {
				namesAt(m, "settings", "domain", "domains", "resolver", "resolvers")
			}
		}
	}
	leg := func(at map[string]any) map[string]any {
		at = namedAs(at, "host", "headers", "extra", "downloadSettings", "sessionPlacement", "sessionKey", "sessionIDPlacement", "sessionIDKey",
			"noGRPCHeader", "noSSEHeader", "xPaddingObfsMode")
		if down, ok := at["downloadSettings"].(map[string]any); ok {
			at["downloadSettings"] = xrayStreamNames(down)
		}
		return at
	}
	for _, k := range []string{"xhttpSettings", "splithttpSettings"} {
		if xhttp, ok := stream[k].(map[string]any); ok {
			xhttp = leg(xhttp)
			if extra, ok := xhttp["extra"].(map[string]any); ok {
				xhttp["extra"] = leg(extra)
			}
			stream[k] = xhttp
		}
	}
	return stream
}

// withoutBinds drops an interface or a local address of the computer the server came from.
func withoutBinds(out map[string]any) {
	deleteFold(out, "bind_interface", "inet4_bind_address", "inet6_bind_address")
}

// foreignFiles are the keys that name a file: certificates, keys and secrets the core and Xray would read, and the
// file Xray would write a session's keys to.
var foreignFiles = []string{"certificate_path", "client_certificate_path", "client_key_path", "key_path", "config_path", "private_key_path",
	"static_key_path", "crl_path", "secret_path", "certificate_authority_path", "mca_certificate_path", "mca_key_path",
	"certificate_directory_path", "certificateFile", "keyFile", "masterKeyLog"}

// filesNote stands in the note of a server that came with such files; the app tells of it (ProfileStore.importText).
const filesNote = "file paths removed"

// withoutForeignFiles drops the files an imported server names: they are on the device it came from. The server stays.
func withoutForeignFiles(p Profile) Profile {
	found := false
	for _, part := range []*map[string]any{&p.Outbound, &p.Xray, &p.Carrier} {
		if *part == nil {
			continue
		}
		if rest, dropped := withoutFiles(*part); dropped {
			*part, found = rest.(map[string]any), true
		}
	}
	if len(p.Members) > 0 {
		p.Members = slices.Clone(p.Members)
		for i, m := range p.Members {
			p.Members[i] = withoutForeignFiles(m)
			found = found || strings.Contains(p.Members[i].Note, filesNote)
		}
	}
	if found && !strings.Contains(p.Note, filesNote) {
		p.Note = strings.TrimPrefix(p.Note+"; "+filesNote, "; ")
	}
	return p
}

// withoutFiles is v without the keys of foreignFiles at any depth, and whether a file was named. What held nothing else
// goes too. v itself stays as it was.
func withoutFiles(v any) (any, bool) {
	switch v := v.(type) {
	case map[string]any:
		out, found := make(map[string]any, len(v)), false
		for k, inner := range v {
			if foldIn(k, foreignFiles) {
				found = found || inner != nil && inner != ""
				continue
			}
			rest, dropped := withoutFiles(inner)
			if m, ok := rest.(map[string]any); dropped && ok && len(m) == 0 {
				found = true
				continue
			}
			out[k], found = rest, found || dropped
		}
		return out, found
	case []any:
		out, found := make([]any, 0, len(v)), false
		for _, inner := range v {
			rest, dropped := withoutFiles(inner)
			found = found || dropped
			// One of Xray's certificates without its file is no certificate, and Xray would refuse the whole server.
			if m, ok := rest.(map[string]any); dropped && ok && (len(m) == 0 || hasFold(inner.(map[string]any), "certificateFile", "keyFile") && !hasFold(m, "certificate")) {
				continue
			}
			out = append(out, rest)
		}
		return out, found
	}
	return v, false
}
