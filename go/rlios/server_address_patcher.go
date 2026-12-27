package rlios

import (
	"net"
	"strings"
)

var nonProxySingBoxTypes = map[string]bool{
	"direct":   true,
	"block":    true,
	"dns":      true,
	"selector": true,
	"urltest":  true,
}

var nonProxyXrayProtocols = map[string]bool{
	"freedom":   true,
	"blackhole": true,
	"loopback":  true,
	"dns":       true,
}

// PatchProfileServerAddresses returns a deep-cloned runtime copy of p with proxy server hostnames
// replaced by pre-resolved IP addresses. Explicit SNI/Host fields are preserved untouched; empty
// SNI/Host fields are backfilled with the original hostname before replacing the server address.
// Native carriers, literal IPs, and non-proxy outbounds are left untouched.
func PatchProfileServerAddresses(p Profile, resolve func(host string) (string, bool)) Profile {
	cloned := deepCloneProfile(p)
	if resolve == nil || cloned.Carrier != nil {
		return cloned
	}
	if cloned.Outbound != nil {
		patchSingBoxMap(cloned.Outbound, resolve)
	}
	if cloned.Xray != nil {
		patchXrayOutboundMap(cloned.Xray, resolve)
	}
	if cloned.Config != nil {
		for _, key := range []string{"outbounds", "endpoints"} {
			if list, ok := cloned.Config[key].([]any); ok {
				for _, item := range list {
					if m, ok := item.(map[string]any); ok {
						patchSingBoxMap(m, resolve)
					}
				}
			}
		}
	}
	for i := range cloned.Members {
		cloned.Members[i] = PatchProfileServerAddresses(cloned.Members[i], resolve)
	}
	return cloned
}

func deepCloneProfile(p Profile) Profile {
	out := p
	if p.Outbound != nil {
		out.Outbound = deepCloneMap(p.Outbound)
	}
	if p.Xray != nil {
		out.Xray = deepCloneMap(p.Xray)
	}
	if p.Config != nil {
		out.Config = deepCloneMap(p.Config)
	}
	if p.Carrier != nil {
		out.Carrier = deepCloneMap(p.Carrier)
	}
	if len(p.Members) > 0 {
		out.Members = make([]Profile, len(p.Members))
		for i := range p.Members {
			out.Members[i] = deepCloneProfile(p.Members[i])
		}
	}
	return out
}

func deepCloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = deepCloneValue(v)
	}
	return dst
}

func deepCloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCloneMap(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = deepCloneValue(x[i])
		}
		return out
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	default:
		return v
	}
}

func resolveValidIP(host string, resolve func(string) (string, bool)) (string, bool) {
	h := strings.TrimSpace(host)
	if h == "" || isIPAddressLiteral(h) {
		return "", false
	}
	ip, ok := resolve(h)
	if !ok {
		return "", false
	}
	normalized := NormalizeServerAddressResolveDNSIP(ip)
	if normalized == "" {
		return "", false
	}
	return normalized, true
}

func patchSingBoxMap(obj map[string]any, resolve func(string) (string, bool)) {
	typ, _ := obj["type"].(string)
	if nonProxySingBoxTypes[strings.ToLower(strings.TrimSpace(typ))] {
		return
	}
	if server, _ := obj["server"].(string); strings.TrimSpace(server) != "" {
		orig := strings.TrimSpace(server)
		if ip, ok := resolveValidIP(orig, resolve); ok {
			preserveSingBoxHostFields(obj, orig)
			obj["server"] = ip
		}
	}
	if peers, ok := obj["peers"].([]any); ok {
		for _, item := range peers {
			peer, ok := item.(map[string]any)
			if !ok {
				continue
			}
			addr, _ := peer["address"].(string)
			orig := strings.TrimSpace(addr)
			if ip, ok := resolveValidIP(orig, resolve); ok {
				peer["address"] = ip
			}
		}
	}
}

func preserveSingBoxHostFields(obj map[string]any, origHost string) {
	if tlsObj, ok := obj["tls"].(map[string]any); ok {
		if enabled, _ := tlsObj["enabled"].(bool); enabled {
			if sni, _ := tlsObj["server_name"].(string); strings.TrimSpace(sni) == "" {
				tlsObj["server_name"] = origHost
			}
		}
	}
	transport, ok := obj["transport"].(map[string]any)
	if !ok {
		return
	}
	tType, _ := transport["type"].(string)
	switch strings.ToLower(strings.TrimSpace(tType)) {
	case "ws":
		headers, ok := transport["headers"].(map[string]any)
		if !ok {
			headers = map[string]any{}
			transport["headers"] = headers
		}
		if !hasMapHostHeader(headers) {
			headers["Host"] = origHost
		}
	case "httpupgrade":
		if host, _ := transport["host"].(string); strings.TrimSpace(host) == "" {
			transport["host"] = origHost
		}
	case "http":
		existing := transport["host"]
		empty := false
		switch v := existing.(type) {
		case nil:
			empty = true
		case string:
			empty = strings.TrimSpace(v) == ""
		case []any:
			empty = len(v) == 0
		case []string:
			empty = len(v) == 0
		}
		if empty {
			transport["host"] = []any{origHost}
		}
	}
}

func patchXrayOutboundMap(obj map[string]any, resolve func(string) (string, bool)) {
	proto, _ := obj["protocol"].(string)
	if nonProxyXrayProtocols[strings.ToLower(strings.TrimSpace(proto))] {
		return
	}
	settings, ok := obj["settings"].(map[string]any)
	if !ok {
		return
	}
	changed := false
	firstOrigHost := ""

	if flatAddr, _ := settings["address"].(string); strings.TrimSpace(flatAddr) != "" {
		orig := strings.TrimSpace(flatAddr)
		if ip, ok := resolveValidIP(orig, resolve); ok {
			if firstOrigHost == "" {
				firstOrigHost = orig
			}
			settings["address"] = ip
			changed = true
		}
	}

	for _, listKey := range []string{"vnext", "servers"} {
		list, ok := settings[listKey].([]any)
		if !ok {
			continue
		}
		for _, item := range list {
			entry, ok := item.(map[string]any)
			if !ok {
				continue
			}
			addr, _ := entry["address"].(string)
			orig := strings.TrimSpace(addr)
			if ip, ok := resolveValidIP(orig, resolve); ok {
				if firstOrigHost == "" {
					firstOrigHost = orig
				}
				entry["address"] = ip
				changed = true
			}
		}
	}

	if peers, ok := settings["peers"].([]any); ok {
		for _, item := range peers {
			peer, ok := item.(map[string]any)
			if !ok {
				continue
			}
			endpoint, _ := peer["endpoint"].(string)
			host, port, err := net.SplitHostPort(strings.TrimSpace(endpoint))
			if err != nil {
				continue
			}
			if ip, ok := resolveValidIP(host, resolve); ok {
				peer["endpoint"] = net.JoinHostPort(ip, port)
				changed = true
			}
		}
	}

	stream, _ := obj["streamSettings"].(map[string]any)
	if changed && firstOrigHost != "" && stream != nil {
		preserveXrayStreamHostFields(stream, firstOrigHost)
	}

	if stream != nil {
		xhttp, _ := stream["xhttpSettings"].(map[string]any)
		if xhttp == nil {
			xhttp, _ = stream["splithttpSettings"].(map[string]any)
		}
		if extra, ok := xhttp["extra"].(map[string]any); ok {
			if dl, ok := extra["downloadSettings"].(map[string]any); ok {
				if dlAddr, _ := dl["address"].(string); strings.TrimSpace(dlAddr) != "" {
					orig := strings.TrimSpace(dlAddr)
					if ip, ok := resolveValidIP(orig, resolve); ok {
						preserveXrayStreamHostFields(dl, orig)
						dl["address"] = ip
					}
				}
			}
		}
	}
}

func preserveXrayStreamHostFields(stream map[string]any, origHost string) {
	sec, _ := stream["security"].(string)
	switch strings.ToLower(strings.TrimSpace(sec)) {
	case "tls":
		tlsObj, ok := stream["tlsSettings"].(map[string]any)
		if !ok {
			tlsObj = map[string]any{}
			stream["tlsSettings"] = tlsObj
		}
		if sni, _ := tlsObj["serverName"].(string); strings.TrimSpace(sni) == "" {
			tlsObj["serverName"] = origHost
		}
	case "reality":
		reality, ok := stream["realitySettings"].(map[string]any)
		if !ok {
			reality = map[string]any{}
			stream["realitySettings"] = reality
		}
		if sni, _ := reality["serverName"].(string); strings.TrimSpace(sni) == "" {
			reality["serverName"] = origHost
		}
	}

	network, _ := stream["network"].(string)
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "ws":
		ws, ok := stream["wsSettings"].(map[string]any)
		if !ok {
			ws = map[string]any{}
			stream["wsSettings"] = ws
		}
		headers, _ := ws["headers"].(map[string]any)
		if host, _ := ws["host"].(string); strings.TrimSpace(host) == "" && !hasMapHostHeader(headers) {
			ws["host"] = origHost
		}
	case "xhttp", "splithttp":
		key := "xhttpSettings"
		if _, hasSplit := stream["splithttpSettings"]; hasSplit {
			if _, hasX := stream["xhttpSettings"]; !hasX {
				key = "splithttpSettings"
			}
		}
		xhttp, ok := stream[key].(map[string]any)
		if !ok {
			xhttp = map[string]any{}
			stream[key] = xhttp
		}
		headers, _ := xhttp["headers"].(map[string]any)
		if host, _ := xhttp["host"].(string); strings.TrimSpace(host) == "" && !hasMapHostHeader(headers) {
			xhttp["host"] = origHost
		}
	case "httpupgrade":
		hu, ok := stream["httpupgradeSettings"].(map[string]any)
		if !ok {
			hu = map[string]any{}
			stream["httpupgradeSettings"] = hu
		}
		headers, _ := hu["headers"].(map[string]any)
		if host, _ := hu["host"].(string); strings.TrimSpace(host) == "" && !hasMapHostHeader(headers) {
			hu["host"] = origHost
		}
	}
}

func hasMapHostHeader(headers map[string]any) bool {
	if headers == nil {
		return false
	}
	for k, v := range headers {
		if !strings.EqualFold(k, "host") {
			continue
		}
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) != "" {
				return true
			}
		case []any:
			if len(x) > 0 {
				if s, ok := x[0].(string); ok && strings.TrimSpace(s) != "" {
					return true
				}
			}
		case []string:
			if len(x) > 0 && strings.TrimSpace(x[0]) != "" {
				return true
			}
		}
	}
	return false
}
