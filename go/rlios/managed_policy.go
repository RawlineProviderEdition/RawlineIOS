package rlios

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

const HeaderHideURL = "hide-url"

var redactURLPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+`)

// IsHideURLEnabled strictly accepts "1" (ignoring surrounding whitespace); rejects "0", "true", empty, etc.
func IsHideURLEnabled(raw string) bool {
	return strings.TrimSpace(raw) == "1"
}

// parseHideURLHeader checks hide-url case-insensitively in an HTTP header map.
func parseHideURLHeader(headers map[string]string) bool {
	for k, v := range headers {
		if strings.EqualFold(k, HeaderHideURL) {
			return IsHideURLEnabled(v)
		}
	}
	return false
}

// PolicyDigest returns a deterministic SHA-256 hex digest of the provider routing policy state.
func PolicyDigest(routingProvider, providerRouting string) string {
	h := sha256.New()
	h.Write([]byte(routingProvider))
	h.Write([]byte{0})
	h.Write([]byte(providerRouting))
	return hex.EncodeToString(h.Sum(nil))
}

// SanitizeErrorMessage strips raw URLs (and any explicit managed URL or its hostname) from error strings.
func SanitizeErrorMessage(text, managedURL string) string {
	out := text
	trimmed := strings.TrimSpace(managedURL)
	if trimmed != "" {
		out = strings.ReplaceAll(out, trimmed, "[redacted]")
		if u, err := url.Parse(trimmed); err == nil {
			if host := strings.TrimSpace(u.Hostname()); host != "" {
				out = strings.ReplaceAll(out, host, "[redacted-host]")
			}
		}
	}
	return redactURLPattern.ReplaceAllString(out, "[redacted-url]")
}
