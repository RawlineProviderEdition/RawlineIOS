//go:build rlios_core && darwin

package rlios

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"time"

	"RawlineCore/mobile"
)

// RegisterWarpIdentity registers a new Cloudflare WARP device ("wireguard" or "masque") through RawlineCore and returns
// it as JSON for WarpProfileJSON: one registration serves every attempt to connect with it. optionsJSON is a
// WarpRegistration. The request goes only the chosen way: through serverJSON (a Profile), which runs here as in its ping,
// or with "" directly, past a running VPN. Blocks for 10 s and 10 s more for each host: call it off the main thread.
// StopWarpTest ends it at any point.
func RegisterWarpIdentity(tunnel, optionsJSON, serverJSON, settingsJSON string) (string, error) {
	test := warpTests.begin()
	var options WarpRegistration
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &options); err != nil {
			return "", err
		}
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &settings)
	}
	request := &mobile.WarpRegisterRequest{TunnelType: tunnel}
	defer context.AfterFunc(test.ctx, request.Cancel)()
	for _, host := range options.hosts() {
		request.AddAPIHost(host)
	}
	var run RunConfig
	tag := tagDirect
	if serverJSON == "" {
		// Fragments are for the user's own network: a server hides the handshake by itself.
		request.TLSFragment, request.TLSRecordFragment = options.Fragment, options.RecordFragment
		if options.Fragment {
			request.TLSFragmentFallbackDelay = options.FallbackDelay
		}
		run = warpDirectRun(settings, answersAreFake(), currentProbeInterface())
	} else {
		var server Profile
		if err := json.Unmarshal([]byte(serverJSON), &server); err != nil {
			return "", errors.New("server: " + err.Error())
		}
		built, skipped, err := buildProbeConfig([]Profile{server}, settings, true)
		if reason := skipped[0]; reason != "" {
			return "", errors.New(reason)
		}
		if err != nil {
			return "", err
		}
		run, tag = built, ProbeTag(0)
	}
	if err := run.AssignBridgePorts(freeLoopbackPort); err != nil {
		return "", err
	}
	core, err := json.Marshal(run.Core)
	if err != nil {
		return "", err
	}
	server := &mobile.TestRequest{CoreConfig: string(core)}
	if run.Xray != nil {
		xray, err := json.Marshal(run.Xray)
		if err != nil {
			return "", err
		}
		server.NeedXray, server.XrayConfig, server.XrayOutboundDNSStrategy = true, string(xray), run.XrayDNSStrategy
	}
	server.AddOutboundTag(tag)
	stop, err := startNativeProbes(test, run.Carriers)
	if err != nil {
		return "", err
	}
	defer stop()
	return warpIdentityJSON(mobile.WarpRegisterThrough(nil, server, request))
}

// answersAreFake: the system resolver asks a running tunnel that gives out fake addresses, of no use past it.
func answersAreFake() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", "api.cloudflareclient.com")
	return slices.ContainsFunc(addresses, isFakeAddress)
}

func warpIdentityJSON(identity *mobile.WarpIdentity, err error) (string, error) {
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(WarpIdentity{
		IPv4: identity.IPv4, IPv6: identity.IPv6, PrivateKey: identity.PrivateKey,
		PeerPublicKey: identity.PeerPublicKey, Endpoint: identity.Endpoint, Reserved: identity.Reserved,
	})
	return string(b), err
}

// QuicSignature is the JSON list of the first QUIC packets a browser would send to domain, in the form of AmneziaWG's I1
// to I5. Nothing is sent.
func QuicSignature(domain string) (string, error) {
	packets, err := quicSignature(domain)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(packets)
	return string(b), err
}

func quicSignature(domain string) (out []string, err error) {
	packets, err := mobile.GenQuicSignature(domain)
	if err != nil {
		return nil, err
	}
	for packets.HasNext() {
		out = append(out, packets.Next())
	}
	return out, nil
}

// WarpProfileJSON is a registered device as a profile: "wireguard", "amnezia" (the WireGuard device behind AmneziaWG's
// junk packets) or "masque". With handshakeOnly a server before a MASQUE one only opens its tunnel: the exit region stays
// that server's, the traffic goes directly.
func WarpProfileJSON(mode, identityJSON string, handshakeOnly bool) (string, error) {
	var id WarpIdentity
	if err := json.Unmarshal([]byte(identityJSON), &id); err != nil {
		return "", errors.New("WARP identity: " + err.Error())
	}
	if mode == "amnezia" {
		var err error
		if id.AmneziaPackets, err = quicSignature("www.cloudflare.com"); err != nil {
			return "", err
		}
	}
	p, err := WarpProfile(mode, id)
	if err == nil && mode == "masque" && handshakeOnly {
		p, err = openedThroughServer(p)
	}
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(p)
	return string(b), err
}
