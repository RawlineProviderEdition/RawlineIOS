package rlios

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
			_, _ = w.Write([]byte(`{"lines":["first","second ` + strings.Repeat("a", 32) + `"]}`))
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
	if lines, _ := read(m.Log())["lines"].([]any); len(lines) != 2 || lines[1] != "second [скрыто]" {
		t.Fatal("log", lines)
	}
	if len(addresses) != 1 {
		t.Fatal("connections", len(addresses))
	}
	cut = true
	if out := read(m.State()); out["error"] == nil || strings.Contains(out["error"].(string), "/admin/") || out["refused"] != nil {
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

func TestAdminMonitorRefused(t *testing.T) {
	answers := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answers++
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad token"}`))
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	sum := sha256.Sum256(srv.Certificate().Raw)
	s := newDeployServer("qwdtt")
	s["host"], s["adminPort"], s["installed"], s["adminToken"] = host, port, "true", strings.Repeat("a", 32)
	for _, pin := range [][]byte{sum[:], make([]byte, 32)} {
		s["adminPin"] = "sha256/" + base64.StdEncoding.EncodeToString(pin)
		m := NewAdminMonitor(s.json())
		if out := m.State(); !strings.Contains(out, `"refused":true`) {
			t.Fatal(out)
		}
		m.Close()
	}
	if answers != 1 {
		t.Fatal("requests with a wrong pin", answers)
	}
	for err, lost := range map[error]bool{
		&net.OpError{Op: "dial", Err: errors.New("connection refused")}:                                                                       true,
		fmt.Errorf("ssh: handshake failed: %w", io.EOF):                                                                                       true,
		fmt.Errorf("ssh: handshake failed: %w", errors.New("ssh: unable to authenticate")):                                                    false,
		fmt.Errorf("ssh: handshake failed: %w", (&deployRun{s: deployServer{"hostKey": "SHA256:other"}}).hostKey("", nil, monitorHostKey(t))): false,
	} {
		if lostNetwork(err) != lost {
			t.Fatal(err, "lost:", !lost)
		}
	}
}

func monitorHostKey(t *testing.T) ssh.PublicKey {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A screen that is closed does not wait for a server that keeps silent, while it connects or while it answers.
func TestAdminMonitorCloses(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	came := make(chan net.Conn, 2)
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			came <- conn
		}
	}()
	ssh := newDeployServer("mrtt")
	ssh["host"], ssh["sshPort"], _ = net.SplitHostPort(silent.Addr().String())
	ssh["installed"], ssh["hostKey"], ssh["sshPassword"] = "true", "SHA256:x", "p"
	ssh["adminPin"] = "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	https := newDeployServer("qwdtt")
	https["host"], https["adminPort"], https["installed"], https["adminPin"] = ssh["host"], ssh["sshPort"], "true", ssh["adminPin"]
	for _, s := range []deployServer{ssh, https} {
		m, answer := NewAdminMonitor(s.json()), make(chan string, 1)
		go func() { answer <- m.State() }()
		select {
		case conn := <-came:
			defer conn.Close()
		case out := <-answer:
			t.Fatal(s["kind"], "did not connect", out)
		case <-time.After(10 * time.Second):
			t.Fatal(s["kind"], "did not connect")
		}
		closed := time.Now()
		m.Close()
		select {
		case out := <-answer:
			if !strings.Contains(out, `"closed":true`) || strings.Contains(out, "refused") || time.Since(closed) > 5*time.Second {
				t.Error(s["kind"], time.Since(closed), out)
			}
		case <-time.After(5 * time.Second):
			t.Error(s["kind"], "still waits")
		}
	}
}
