package rlios

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func mrttFixture(host string) string {
	return mrttEncrypt("connect?v=2&name=Home&host=" + host + "&peer=56800&password=fixture&workers=9")
}

func mrttSubFixture(name string, links ...[2]string) string {
	items := []map[string]string{}
	for _, l := range links {
		items = append(items, map[string]string{"name": l[0], "link": l[1]})
	}
	b, _ := json.Marshal(map[string]any{"v": 1, "name": name, "links": items})
	return mrttSubScheme + mrttSeal(string(b))
}

func TestInlineSubscription(t *testing.T) {
	RegisterCarrier("mrtt", func() Carrier { return fakeCarrier{} })
	home, away := mrttFixture("203.0.113.10"), mrttFixture("203.0.113.11")
	sub := mrttSubFixture("Fixture", [2]string{"One", home}, [2]string{"", away})
	named := func(text string) string {
		var list []struct{ Link, Name string }
		_ = json.Unmarshal([]byte(InlineSubscriptions(text)), &list)
		if len(list) != 1 {
			return "?"
		}
		return list[0].Link + " " + list[0].Name
	}
	for _, text := range []string{sub, "MRTT подписка:\n" + sub + "\n", "MRTT подписка: " + sub, "`" + sub + "`", sub + "\n" + sub} {
		if got := named(text); got != sub+" Fixture" {
			t.Fatalf("%.30q: %.60s", text, got)
		}
		// Its own content too: an update reads the address itself.
		list, err := ParseText(text)
		if err != nil || len(list) != 2 || list[0].Name != "One" || list[1].Name != "Home" || list[0].Link != home || !list[0].Supported {
			t.Fatalf("%.30q: %v %d", text, err, len(list))
		}
	}
	single := mrttSubFixture(" ", [2]string{"One", home})
	if got := named(single); got != single+" MRTT" {
		t.Fatalf("no name: %.60s", got)
	}
	long := mrttSubFixture(strings.Repeat("я", 150), [2]string{"One", home})
	if got := named(long); got != long+" "+strings.Repeat("я", 100) {
		t.Fatal("a long name is not cut")
	}
	for _, text := range []string{sub + "\n" + home, home, "https://example.test/sub", "xmrttsub://AAAA", ""} {
		if got := InlineSubscriptions(text); got != "" {
			t.Fatalf("%.30q is no subscription: %.60s", text, got)
		}
	}
	// With other links around it is a plain import of all of them.
	if list, err := ParseText(sub + "\n" + mrttFixture("203.0.113.12")); err != nil || len(list) != 3 {
		t.Fatalf("mixed: %v %d", err, len(list))
	}
	huge := mrttSubFixture(strings.Repeat("a", mrttSubLimit), [2]string{"One", home})
	if _, _, err := parseMrttSub(huge); len(huge) <= mrttSubLimit || err == nil {
		t.Fatal("a link past the limit was read")
	}
	foreign := mrttSubFixture("Fixture", [2]string{"One", "vless://00000000-0000-0000-0000-000000000000@203.0.113.10:443"})
	for _, text := range []string{"mrttsub://broken", sub[:len(sub)-4], mrttSubFixture("Empty"), foreign,
		mrttSubScheme + mrttSeal(`{"v":2,"name":"New","links":[{"link":"`+home+`"}]}`)} {
		if got := named(text); got != text+" " {
			t.Fatalf("damaged %.30q: %.60s", text, got)
		}
		if ReadsInlineSubscription(text) || !IsInlineSubscription(text) {
			t.Fatalf("damaged %.30q reads", text)
		}
		if _, err := ParseText(text); err == nil || strings.Contains(err.Error(), text[len(mrttSubScheme):]) {
			t.Fatalf("damaged %.30q: %v", text, err)
		}
	}
}

func TestInlineAddress(t *testing.T) {
	add := addLinkPrefixes[0] + base64.RawURLEncoding.EncodeToString([]byte(
		`[{"type":"socks","tag":"A","server":"203.0.113.10","server_port":1080},{"type":"socks","tag":"B","server":"203.0.113.11","server_port":1080}]`))
	if !IsInlineSubscription(add) || !ReadsInlineSubscription(" "+add+"\n") {
		t.Fatal("a rawline://add link is an address too")
	}
	if list, err := ParseText(add); err != nil || len(list) != 2 {
		t.Fatalf("%v %d", err, len(list))
	}
	for _, text := range []string{"https://example.test/sub", "rawline://route/AAAA", add + " " + add, ""} {
		if IsInlineSubscription(text) {
			t.Fatalf("%.40q is no inline address", text)
		}
	}
}

func TestJSONLinkLists(t *testing.T) {
	RegisterCarrier("mrtt", func() Carrier { return fakeCarrier{} })
	home, away := mrttFixture("203.0.113.10"), mrttFixture("203.0.113.11")
	for _, text := range []string{
		`{"links":["` + home + `",{"name":"x","link":"` + away + `"}]}`,
		`{"connections":[{"uri":"` + home + `"},{"url":"` + away + `"}]}`,
		`["` + home + `","` + away + `"]`,
		addLinkPrefixes[0] + base64.RawURLEncoding.EncodeToString([]byte(`["`+home+`","`+away+`"]`)),
	} {
		list, err := ParseText(text)
		if err != nil || len(list) != 2 || list[0].Type != "mrtt" || list[1].Link != away {
			t.Fatalf("%.30q: %v %+v", text, err, list)
		}
	}
	// A server's own JSON with a url in it goes the way it went.
	list, err := ParseText(`[{"type":"socks","tag":"A","server":"203.0.113.10","server_port":1080,"url":"https://example.test"}]`)
	if err != nil || len(list) != 1 || list[0].Type != "socks" {
		t.Fatalf("%v %+v", err, list)
	}
	if list, err := ParseText(`["mrtt://broken"]`); err == nil {
		t.Fatalf("a list of broken links gave %+v", list)
	}
}
