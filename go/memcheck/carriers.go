package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	cottenserver "RawlineCore/carriers/cottendns/server"
	"RawlineCore/carriers/qwdtt"
	soarlib "RawlineCore/carriers/soar"
	"RawlineCore/rlios"

	"github.com/sagernet/sing-box/transport/masterdns/masterdnstest"
	N "github.com/sagernet/sing/common/network"
)

// transportSaid is what the native transport has printed: it came up, and what follows may still tell why nothing comes.
var transportSaid = &lastLines{}

// startCarrier runs a native transport as the extension does: in its own process, behind a SOCKS bridge.
func startCarrier(spec rlios.CarrierSpec) error {
	if spec.Config["system_resolvers"] != nil {
		spec.Config["system_resolvers"] = spec.Config["resolvers"] // nothing of this leaves the computer
	}
	carrier, err := rlios.NewCarrier(spec.Kind)
	if err != nil {
		return err
	}
	said := &lastLines{}
	qwdtt.MemcheckOutput, transportSaid = said, said
	if err := carrier.Start(context.Background(), spec, func(line string) { fmt.Fprintln(said, line) }); err != nil {
		return fmt.Errorf("%s ended: %v\n%s", spec.Kind, err, said)
	}
	for range 450 {
		time.Sleep(100 * time.Millisecond)
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", spec.SOCKSPort)); err == nil {
			c.Close()
			return nil
		}
	}
	return fmt.Errorf("%s did not come up:\n%s", spec.Kind, said)
}

var soarKey = ed25519.NewKeyFromSeed([]byte("rawline memcheck, not a secret 1"))

var cottenKey = strings.Repeat("ab", 16)

func soarServer(port int) {
	pc := must(net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)))
	go func() {
		panic(soarlib.Serve(context.Background(), pc, soarlib.ServerConfig{Zone: "t.test", PrivateKey: soarKey, Dial: (&net.Dialer{}).DialContext}))
	}()
}

func dialHere(ctx context.Context, network, address string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
}

func cottenServer(port int) {
	server := must(cottenserver.New(context.Background(), cottenserver.Config{Domain: "c.test", Key: cottenKey, DialContext: dialHere,
		ExchangeDNS: func(context.Context, []byte) ([]byte, error) { return nil, io.EOF }, Allowed: func() bool { return true }}))
	pc := must(net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)))
	go func() {
		for {
			packet := make([]byte, 4096)
			n, from, err := pc.ReadFrom(packet)
			if err != nil {
				continue
			}
			go func() {
				if answer := server.HandleDNS(packet[:n]); answer != nil {
					_, _ = pc.WriteTo(answer, from)
				}
			}()
		}
	}()
}

// masterServer answers sing-box's own MasterDNS outbound.
func masterServer(port int) {
	server := must(masterdnstest.NewServer(masterdnstest.Options{Domain: "m.test", EncryptionMethod: "xor", EncryptionKey: cottenKey, Dialer: N.SystemDialer}))
	go server.ServePacket(must(net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))))
}

// tlsSite is the site whose handshake ShadowTLS shows.
func tlsSite(dir string, port int) {
	cert := must(tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")))
	l := must(tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{Certificates: []tls.Certificate{cert}}))
	go func() {
		for {
			if c, err := l.Accept(); err == nil {
				go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
			}
		}
	}()
}
