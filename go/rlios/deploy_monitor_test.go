package rlios

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAdminMonitor(t *testing.T) {
	old, cut := false, false
	addresses := map[string]bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addresses[r.RemoteAddr] = true
		switch {
		case r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 32):
			w.WriteHeader(http.StatusUnauthorized)
		case cut:
			panic(http.ErrAbortHandler)
		case old:
			http.NotFound(w, r)
		case r.URL.Path == "/admin/monitoring":
			_, _ = w.Write([]byte(`{"cpu_percent":12.5,"cpu_cores":2,"load":"0.10","mem_total":2147483648}`))
		case r.URL.Path == "/admin/log":
			_, _ = w.Write([]byte(`{"lines":["first","second"]}`))
		}
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	sum := sha256.Sum256(srv.Certificate().Raw)
	// qWDTT's client: the same calls without SSH in between.
	s := newDeployServer("qwdtt")
	s["host"], s["adminPort"], s["installed"] = host, port, "true"
	s["adminToken"], s["adminPin"] = strings.Repeat("a", 32), "sha256/"+base64.StdEncoding.EncodeToString(sum[:])
	m := NewAdminMonitor(s.json())
	read := func(text string) map[string]any {
		t.Helper()
		out := map[string]any{}
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatal(text, err)
		}
		return out
	}
	if out := read(m.State()); out["rates"] != false || out["cpu_percent"] != 12.5 || out["load"] != "0.10" {
		t.Fatal("first answer", out)
	}
	if out := read(m.State()); out["rates"] != true {
		t.Fatal("second answer", out)
	}
	m.last = time.Now().Add(-2 * time.Minute)
	if out := read(m.State()); out["rates"] != false {
		t.Fatal("after a pause", out)
	}
	if lines, _ := read(m.Log())["lines"].([]any); len(lines) != 2 || lines[1] != "second" {
		t.Fatal("log", lines)
	}
	if len(addresses) != 1 {
		t.Fatal("connections", len(addresses))
	}
	cut = true
	if out := read(m.State()); out["error"] == nil || strings.Contains(out["error"].(string), "/admin/") {
		t.Fatal("cut", out)
	}
	cut = false
	if out := read(m.State()); out["error"] != nil {
		t.Fatal("no new connection after a failure", out)
	}
	old = true
	if out := read(m.State()); out["old"] != true || out["error"] != nil {
		t.Fatal("server before 2.7", out)
	}
	if out := read(m.Log()); out["old"] != true {
		t.Fatal("log of a server before 2.7", out)
	}
	m.Close()
	if out := read(m.State()); out["error"] == nil {
		t.Fatal("closed", out)
	}
}
