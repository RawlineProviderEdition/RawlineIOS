package rlios

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// MaxServerDescriptionLength caps the display length of decoded Happ/Incy serverDescription text.
const MaxServerDescriptionLength = 200

var (
	rawServerDescRe      = regexp.MustCompile(`(?i)([?&])serverdescription=([^&]*)`)
	encodedQAmpRe        = regexp.MustCompile(`(?i)%3f(?:%26|&)`)
	trailingEncodedQRe   = regexp.MustCompile(`(?i)%3f$`)
	serverDescSpaceRunRe = regexp.MustCompile(`\s+`)
)

// ExtractServerDescription parses and strips client-specific `?serverDescription=<base64>`
// (and `&serverDescription=...` / percent-encoded variants) attached to server remarks or names.
func ExtractServerDescription(name string) (cleanName string, description string) {
	if name == "" {
		return name, ""
	}
	if !strings.Contains(strings.ToLower(name), "serverdescription") {
		return name, ""
	}

	result := rawServerDescRe.ReplaceAllStringFunc(name, func(match string) string {
		sub := rawServerDescRe.FindStringSubmatch(match)
		if len(sub) == 3 && description == "" {
			description = DecodeServerDescription(sub[2])
		}
		if len(sub) >= 2 && sub[1] == "?" {
			return "?"
		}
		return ""
	})
	result = strings.ReplaceAll(result, "?&", "?")
	result = strings.TrimSuffix(result, "?")

	result, encDesc := stripEncodedServerDescription(result)
	if description == "" && encDesc != "" {
		description = encDesc
	}
	result = encodedQAmpRe.ReplaceAllString(result, "%3F")
	result = trailingEncodedQRe.ReplaceAllString(result, "")
	return strings.TrimRight(result, " \t\r\n"), description
}

// stripEncodedServerDescription removes percent-encoded `%3F`/`%26` + `serverDescription` + `%3D`/`=`
// parameters without requiring lookahead regexes.
func stripEncodedServerDescription(input string) (string, string) {
	var out strings.Builder
	out.Grow(len(input))
	lower := strings.ToLower(input)
	desc := ""
	i := 0
	for i < len(input) {
		isQ := strings.HasPrefix(lower[i:], "%3f")
		isAmp := strings.HasPrefix(lower[i:], "%26")
		if (isQ || isAmp) && strings.HasPrefix(lower[i+3:], "serverdescription") {
			afterKey := i + 3 + len("serverdescription")
			valStart := -1
			if strings.HasPrefix(lower[afterKey:], "%3d") {
				valStart = afterKey + 3
			} else if afterKey < len(input) && input[afterKey] == '=' {
				valStart = afterKey + 1
			}
			if valStart >= 0 {
				valEnd := valStart
				for valEnd < len(input) {
					if input[valEnd] == '&' || strings.HasPrefix(lower[valEnd:], "%26") {
						break
					}
					valEnd++
				}
				if desc == "" {
					desc = DecodeServerDescription(input[valStart:valEnd])
				}
				if isQ {
					out.WriteString("%3F")
				}
				i = valEnd
				continue
			}
		}
		out.WriteByte(input[i])
		i++
	}
	return out.String(), desc
}

// SanitizeOutboundName strips any embedded serverDescription query parameter from a server name.
func SanitizeOutboundName(name string) string {
	clean, _ := ExtractServerDescription(name)
	return clean
}

// DecodeServerDescription decodes a Happ/Incy serverDescription value (Base64-encoded UTF-8,
// standard or URL-safe, padded or unpadded, optionally percent-encoded). Returns "" if malformed.
func DecodeServerDescription(rawValue string) string {
	candidate := strings.TrimSpace(rawValue)
	if candidate == "" {
		return ""
	}
	for range 2 {
		if !strings.ContainsRune(candidate, '%') {
			break
		}
		decoded, err := url.PathUnescape(candidate)
		if err != nil {
			break
		}
		decoded = strings.TrimSpace(decoded)
		if decoded == candidate {
			break
		}
		candidate = decoded
	}
	if candidate == "" {
		return ""
	}

	var compact strings.Builder
	compact.Grow(len(candidate))
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		switch c {
		case '\r', '\n', '\t':
			continue
		case ' ', '-':
			compact.WriteByte('+')
		case '_':
			compact.WriteByte('/')
		default:
			compact.WriteByte(c)
		}
	}
	unpadded := strings.TrimRight(compact.String(), "=")
	if unpadded == "" || len(unpadded)%4 == 1 {
		return ""
	}
	for i := 0; i < len(unpadded); i++ {
		c := unpadded[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
		if !ok {
			return ""
		}
	}
	padded := unpadded
	switch len(unpadded) % 4 {
	case 2:
		padded += "=="
	case 3:
		padded += "="
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(padded)
	if err != nil || len(decodedBytes) == 0 {
		return ""
	}
	if !utf8.Valid(decodedBytes) {
		return ""
	}
	return SanitizeServerDescription(string(decodedBytes))
}

// SanitizeServerDescription normalizes control characters and whitespace and enforces the length cap.
func SanitizeServerDescription(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	var cleaned strings.Builder
	cleaned.Grow(len(text))
	for _, r := range text {
		if r < ' ' || r == 0x7f {
			cleaned.WriteByte(' ')
		} else {
			cleaned.WriteRune(r)
		}
	}
	collapsed := strings.TrimSpace(serverDescSpaceRunRe.ReplaceAllString(cleaned.String(), " "))
	if collapsed == "" {
		return ""
	}
	runes := []rune(collapsed)
	if len(runes) > MaxServerDescriptionLength {
		return strings.TrimRight(string(runes[:MaxServerDescriptionLength]), " \t\r\n")
	}
	return collapsed
}

func extractServerDescriptionFromLink(rawLink string) string {
	if rawLink == "" || !strings.Contains(strings.ToLower(rawLink), "serverdescription") {
		return ""
	}
	if u, err := url.Parse(rawLink); err == nil {
		for k, vals := range u.Query() {
			if strings.EqualFold(k, "serverdescription") && len(vals) > 0 {
				if d := DecodeServerDescription(vals[0]); d != "" {
					return d
				}
			}
		}
	}
	_, d := ExtractServerDescription(rawLink)
	return d
}

func applyServerDescription(p *Profile) {
	if p == nil {
		return
	}
	clean, desc := ExtractServerDescription(p.Name)
	p.Name = clean
	if desc == "" && p.ServerDescription != "" {
		desc = SanitizeServerDescription(p.ServerDescription)
	}
	if desc == "" && p.Link != "" {
		desc = extractServerDescriptionFromLink(p.Link)
	}
	p.ServerDescription = desc
	for i := range p.Members {
		applyServerDescription(&p.Members[i])
	}
}
