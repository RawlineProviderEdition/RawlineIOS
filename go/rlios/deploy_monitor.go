package rlios

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// AdminMonitor asks an MRTT 2.7 server how it is doing, again and again over one connection: every other admin
// call opens an SSH connection of its own, which is too much for one every few seconds.
type AdminMonitor struct {
	server string

	mu     sync.Mutex
	client *adminClient
	closed bool
	last   time.Time // the last answer to State
}

// The server counts its rates between two requests, and starts anew after a minute without one.
const adminRatesSpan = 55 * time.Second

func NewAdminMonitor(serverJSON string) *AdminMonitor { return &AdminMonitor{server: serverJSON} }

// State is the server's /admin/monitoring as JSON, with "rates" false while its speeds and processor load are not
// counted yet. {"old":true} is a server before 2.7, {"error":"..."} a request that failed; with "refused" the server
// was there and said no, and asking it again only adds failed logins for fail2ban to count.
func (m *AdminMonitor) State() string {
	out := m.get("/admin/monitoring")
	if out["error"] == nil && out["old"] == nil {
		now := time.Now()
		m.mu.Lock()
		out["rates"] = !m.last.IsZero() && now.Sub(m.last) < adminRatesSpan
		m.last = now
		m.mu.Unlock()
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// Log is the server's last log lines, {"lines":[...]} with the oldest first and without this server's passwords and
// keys, or as State. They name clients' addresses: nothing here goes to the app's own log.
func (m *AdminMonitor) Log() string {
	out := m.get("/admin/log")
	if rows, ok := out["lines"].([]any); ok {
		s, _ := parseDeployServer(m.server)
		r := &deployRun{s: s}
		lines := make([]string, 0, len(rows))
		for _, row := range rows {
			if line, ok := row.(string); ok {
				lines = append(lines, r.redact(line))
			}
		}
		out = map[string]any{"lines": lines}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// Close ends the connection; a request that is under way fails.
func (m *AdminMonitor) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	if m.client != nil {
		m.client.closer()
		m.client = nil
	}
}

func (m *AdminMonitor) get(path string) map[string]any {
	c, err := m.connected()
	if err != nil {
		return monitorError(err, !lostNetwork(err))
	}
	resp, err := c.send(path, nil)
	if err != nil {
		m.drop(c)
		var where *url.Error // it quotes the server's address
		if errors.As(err, &where) {
			err = where.Err
		}
		return monitorError(err, errors.Is(err, errAdminPin))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return map[string]any{"old": true}
	}
	out, err := adminAnswer(resp)
	if err != nil {
		return monitorError(err, resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden)
	}
	return out
}

func monitorError(err error, refused bool) map[string]any {
	out := map[string]any{"error": err.Error()}
	if refused {
		out["refused"] = true
	}
	return out
}

// lostNetwork is a connection that failed on the way. Everything else is an answer: a password or a key that was
// not accepted, another host key, settings that cannot be used.
func lostNetwork(err error) bool {
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func (m *AdminMonitor) connected() (*adminClient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("соединение закрыто")
	}
	if m.client == nil {
		c, err := newAdminClient(m.server)
		if err != nil {
			return nil, err
		}
		m.client = c
	}
	return m.client, nil
}

// drop forgets a connection that failed, so the next request opens a new one.
func (m *AdminMonitor) drop(c *adminClient) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client == c {
		c.closer()
		m.client = nil
	}
}
