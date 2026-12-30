package rlios

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// Links that carry their servers in themselves (mrttsub://, rawline://add/) can be a subscription's address: an update
// reads the link again, without the network (RawlineMobile's InlineSubscriptions).

const mrttSubScheme = "mrttsub://"

// mrttSubLimit is the longest link that is decrypted, as on the PC and Android.
const mrttSubLimit = 1 << 20

// The link with nothing before it that would make it a part of another scheme's name.
var mrttSubRe = regexp.MustCompile(`(?i)(^|[^\w.+-])(mrttsub://[A-Za-z0-9_+/=-]+)`)

// findMrttSubs lists the mrttsub:// links of a text, with or without words around them; none when it also holds other
// links: such a text is a plain import.
func findMrttSubs(text string) []string {
	var links []string
	for _, m := range mrttSubRe.FindAllStringSubmatch(text, -1) {
		if !slices.Contains(links, m[2]) {
			links = append(links, m[2])
		}
	}
	if links == nil || strings.Contains(mrttSubRe.ReplaceAllString(text, "$1"), "://") {
		return nil
	}
	return links
}

// parseMrttSub reads the subscription's name and its servers, each under the name it has there. Only valid mrtt://
// links enter; a link without one is damaged.
func parseMrttSub(link string) (string, []Profile, error) {
	damaged := errors.New("damaged MRTT subscription")
	if len(link) <= len(mrttSubScheme) || len(link) > mrttSubLimit || !strings.EqualFold(link[:len(mrttSubScheme)], mrttSubScheme) {
		return "", nil, damaged
	}
	plain, err := mrttDecrypt(link[len(mrttSubScheme):])
	if err != nil {
		return "", nil, damaged
	}
	var sub struct {
		V     int    `json:"v"`
		Name  string `json:"name"`
		Links []struct {
			Name string `json:"name"`
			Link string `json:"link"`
		} `json:"links"`
	}
	if json.Unmarshal([]byte(plain), &sub) != nil || sub.V != 1 {
		return "", nil, damaged
	}
	var list []Profile
	for _, item := range sub.Links {
		address := strings.TrimSpace(item.Link)
		if len(address) < 7 || !strings.EqualFold(address[:7], "mrtt://") {
			continue
		}
		p, err := ParseLink(address)
		if err != nil {
			continue
		}
		p.Name = firstNonEmpty(strings.TrimSpace(item.Name), p.Name)
		list = append(list, p)
	}
	if len(list) == 0 {
		return "", nil, damaged
	}
	name := []rune(strings.TrimSpace(sub.Name))
	return firstNonEmpty(string(name[:min(len(name), 100)]), "MRTT"), list, nil
}

// InlineSubscriptions is what a pasted text holds when it is mrttsub:// links alone: a JSON array of {"link","name"},
// the name empty for a damaged one. Empty for any other text.
func InlineSubscriptions(text string) string {
	type found struct {
		Link string `json:"link"`
		Name string `json:"name"`
	}
	var list []found
	for _, link := range findMrttSubs(text) {
		name, _, _ := parseMrttSub(link)
		list = append(list, found{link, name})
	}
	if list == nil {
		return ""
	}
	b, _ := json.Marshal(list)
	return string(b)
}

// IsInlineSubscription tells whether a subscription's address is such a link.
func IsInlineSubscription(address string) bool {
	address = strings.TrimSpace(address)
	if strings.ContainsAny(address, " \t\r\n") {
		return false
	}
	return len(address) > len(mrttSubScheme) && strings.EqualFold(address[:len(mrttSubScheme)], mrttSubScheme) || isAddLink(address)
}

// ReadsInlineSubscription tells whether the address is one whose servers can be read.
func ReadsInlineSubscription(address string) bool {
	if !IsInlineSubscription(address) {
		return false
	}
	list, err := ParseText(address)
	return err == nil && len(list) > 0
}

// singleLink: a string of a list may also be a whole document, which is read as before.
var singleLink = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^\r\n]+$`)

// linkList reads MRTT's list formats: an array, or one under "links" or "connections", where every item is a link or
// an object that holds one. Nil for any other JSON.
func linkList(raw any) []string {
	items, ok := raw.([]any)
	if doc, object := raw.(map[string]any); object {
		if items, ok = doc["links"].([]any); !ok {
			items, ok = doc["connections"].([]any)
		}
	}
	if !ok {
		return nil
	}
	var links []string
	for _, item := range items {
		link := ""
		switch v := item.(type) {
		case string:
			link = strings.TrimSpace(v)
		case map[string]any:
			if v["type"] != nil || v["protocol"] != nil {
				return nil
			}
			for _, key := range []string{"link", "uri", "url"} {
				if value, _ := v[key].(string); strings.Contains(value, "://") {
					link = strings.TrimSpace(value)
					break
				}
			}
		}
		if !singleLink.MatchString(link) {
			return nil
		}
		links = append(links, link)
	}
	return links
}

// errLinkList: the JSON is a list of links and none of them could be read.
type errLinkList struct{ error }
