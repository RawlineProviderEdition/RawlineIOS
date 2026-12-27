package rlios

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

const probeSOCKSStartupTimeout = 45 * time.Second

// waitProbeSOCKS waits until a native transport's authenticated loopback SOCKS5 bridge
// accepts connections (matching Android CarrierProcess.socksReady) before URLTest/IPTest
// dials through it. Transports such as olcRTC only bind their local SOCKS listener after
// the upstream WebRTC session is established.
func waitProbeSOCKS(ctx context.Context, port int, user, pass string, exited <-chan string, timeout time.Duration) error {
	if port <= 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = probeSOCKSStartupTimeout
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if probeSOCKSReady(port, user, pass) {
			return nil
		}
		select {
		case reason := <-exited:
			if reason == "" {
				reason = "transport exited before becoming ready"
			}
			return errors.New(reason)
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("transport startup timed out")
		case <-ticker.C:
		}
	}
}

// probeSOCKSReady performs a short RFC 1928 + RFC 1929 username/password handshake against
// the carrier's loopback SOCKS5 bridge to confirm it is listening and ready.
func probeSOCKSReady(port int, user, pass string) bool {
	if port <= 0 || len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
		return false
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return false
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return false
	}
	if greeting[0] != 0x05 || greeting[1] != 0x02 {
		return false
	}
	auth := make([]byte, 0, 3+len(user)+len(pass))
	auth = append(auth, 0x01, byte(len(user)))
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		return false
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false
	}
	return resp[0] == 0x01 && resp[1] == 0x00
}
