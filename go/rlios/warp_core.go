//go:build rlios_core && darwin

package rlios

import (
	"encoding/json"
	"errors"

	"RawlineCore/mobile"
)

// RegisterWarpIdentity registers a new Cloudflare WARP device ("wireguard" or "masque") through RawlineCore and returns
// it as JSON for WarpProfileJSON: one registration serves every attempt to connect with it. optionsJSON is a
// WarpRegistration. Blocks for 10 s and 10 s more for each host: call it off the main thread.
func RegisterWarpIdentity(tunnel, optionsJSON string) (string, error) {
	request, err := warpRequest(tunnel, optionsJSON)
	if err != nil {
		return "", err
	}
	identity, err := mobile.WarpRegister(request)
	return warpIdentityJSON(identity, err)
}

// RegisterWarpIdentityThrough is RegisterWarpIdentity by way of a server (a Profile) that is not connected: Cloudflare may
// be closed where the server is not. The server runs here as in its ping; StopWarpTest ends the wait for its turn and
// its start.
func RegisterWarpIdentityThrough(tunnel, optionsJSON, serverJSON, settingsJSON string) (string, error) {
	request, err := warpRequest(tunnel, optionsJSON)
	if err != nil {
		return "", err
	}
	var server Profile
	if err := json.Unmarshal([]byte(serverJSON), &server); err != nil {
		return "", errors.New("server: " + err.Error())
	}
	settings := DefaultSettings()
	if settingsJSON != "" {
		_ = json.Unmarshal([]byte(settingsJSON), &settings)
	}
	run, skipped, err := buildProbeConfig([]Profile{server}, settings, true)
	if reason := skipped[0]; reason != "" {
		return "", errors.New(reason)
	}
	if err != nil {
		return "", err
	}
	if err := run.AssignBridgePorts(freeLoopbackPort); err != nil {
		return "", err
	}
	core, err := json.Marshal(run.Core)
	if err != nil {
		return "", err
	}
	test := &mobile.TestRequest{CoreConfig: string(core)}
	if run.Xray != nil {
		xray, err := json.Marshal(run.Xray)
		if err != nil {
			return "", err
		}
		test.NeedXray, test.XrayConfig, test.XrayOutboundDNSStrategy = true, string(xray), run.XrayDNSStrategy
	}
	test.AddOutboundTag(ProbeTag(0))
	stop, err := startNativeProbes(warpTests.begin(), run.Carriers)
	if err != nil {
		return "", err
	}
	defer stop()
	identity, err := mobile.WarpRegisterThrough(nil, test, request)
	return warpIdentityJSON(identity, err)
}

func warpRequest(tunnel, optionsJSON string) (*mobile.WarpRegisterRequest, error) {
	var options WarpRegistration
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &options); err != nil {
			return nil, err
		}
	}
	request := &mobile.WarpRegisterRequest{TunnelType: tunnel, TLSFragment: options.Fragment, TLSRecordFragment: options.RecordFragment}
	if options.Fragment {
		request.TLSFragmentFallbackDelay = options.FallbackDelay
	}
	for _, host := range options.hosts() {
		request.AddAPIHost(host)
	}
	return request, nil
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

// WarpProfileJSON is a registered device as a profile: "wireguard", "amnezia" (the WireGuard device behind AmneziaWG's
// junk packets) or "masque".
func WarpProfileJSON(mode, identityJSON string) (string, error) {
	var id WarpIdentity
	if err := json.Unmarshal([]byte(identityJSON), &id); err != nil {
		return "", errors.New("WARP identity: " + err.Error())
	}
	if mode == "amnezia" {
		packets, err := mobile.GenQuicSignature("www.cloudflare.com")
		if err != nil {
			return "", err
		}
		for packets.HasNext() {
			id.AmneziaPackets = append(id.AmneziaPackets, packets.Next())
		}
	}
	p, err := WarpProfile(mode, id)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(p)
	return string(b), err
}
