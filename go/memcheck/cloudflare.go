package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

// warpKey is a WARP device's key as Cloudflare's registration gives it.
func warpKey() string {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	return base64.StdEncoding.EncodeToString(must(x509.MarshalECPrivateKey(key)))
}

type quicConnKey struct{}

type datagramStream interface {
	SendDatagram(b []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
}

// cloudflare is the side of WARP's MASQUE that Cloudflare runs: it takes CONNECT by "cf-connect-ip" on port and hands the
// IP packets to sing-box's MASQUE server on upstream. With moves a tunnel that stays on the address it was opened from
// is ended, and the sample fails.
func cloudflare(dir string, port, upstream int, moves bool) {
	cert := must(tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")))
	config := &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400, MaxIdleTimeout: time.Minute, KeepAlivePeriod: 10 * time.Second}
	server := &http3.Server{
		Addr:            fmt.Sprintf("127.0.0.1:%d", port),
		EnableDatagrams: true,
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		QUICConfig:      config,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, quicConnKey{}, c)
		},
	}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Proto != "cf-connect-ip" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn := r.Context().Value(quicConnKey{}).(*quic.Conn)
		opened := conn.RemoteAddr().String()
		up, err := connectIP(conn.Context(), upstream, config)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cloudflare:", err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		down := w.(http3.HTTPStreamer).HTTPStream()
		if moves {
			go func() {
				for range 100 {
					time.Sleep(50 * time.Millisecond)
					if conn.RemoteAddr().String() != opened {
						return
					}
				}
				fmt.Fprintln(os.Stderr, "cloudflare: the tunnel stayed on the server's address")
				_ = conn.CloseWithError(0, "")
			}()
		}
		go func() { _, _ = io.Copy(io.Discard, up) }()
		go relayDatagrams(conn.Context(), down, up)
		relayDatagrams(conn.Context(), up, down)
	})
	go func() { fmt.Fprintln(os.Stderr, "cloudflare:", server.ListenAndServe()) }()
}

// relayDatagrams needs nothing but the packets: both sides put the same context ID before them.
func relayDatagrams(ctx context.Context, from, to datagramStream) {
	for {
		packet, err := from.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		var tooLarge *quic.DatagramTooLargeError
		if err = to.SendDatagram(packet); err != nil && !errors.As(err, &tooLarge) {
			return
		}
	}
}

func connectIP(ctx context.Context, port int, config *quic.Config) (*http3.RequestStream, error) {
	conn, err := quic.DialAddr(ctx, fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, ServerName: "a.test", NextProtos: []string{http3.NextProtoH3}}, config)
	if err != nil {
		return nil, err
	}
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	select {
	case <-client.ReceivedSettings():
	case <-conn.Context().Done():
		return nil, context.Cause(conn.Context())
	}
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	err = stream.SendRequestHeader(&http.Request{Method: http.MethodConnect, Proto: "connect-ip", Host: "a.test",
		URL:    &url.URL{Scheme: "https", Host: "a.test", Path: "/m"},
		Header: http.Header{http3.CapsuleProtocolHeader: {"?1"}, "Authorization": {"Basic dTpwdw=="}}})
	if err != nil {
		return nil, err
	}
	response, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the MASQUE server said %s", response.Status)
	}
	return stream, nil
}
