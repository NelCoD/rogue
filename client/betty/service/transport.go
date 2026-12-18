//go:build darwin || windows

package main

import (
	"context"
	"crypto/ed25519"
	"net/netip"

	"golang.org/x/crypto/ssh"
	"rogue.local/core"
	"rogue.local/sshtransport"
)

type relayAttempt func(context.Context, core.PacketDevice, func() error, core.Observer) error

func profileRelay(id *core.Identity) (relayAttempt, func(), error) {
	if err := id.Validate(); err != nil {
		return nil, nil, err
	}
	cfg, err := core.ClientTLS(id.ServerName, id.CA, id.Certificate, id.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	outside := netip.AddrPortFrom(id.Endpoint, id.Port)
	if id.SSH == nil {
		return (core.Gateway{Address: outside.String(), TLS: cfg}).Relay, func() {}, nil
	}
	p := id.SSH
	host, err := ssh.NewPublicKey(ed25519.PublicKey(p.HostKey))
	if err != nil {
		return nil, nil, err
	}
	key := ed25519.NewKeyFromSeed(p.Seed)
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	transport := sshtransport.Config{
		Server: outside, Gateway: netip.AddrPortFrom(id.Endpoint, p.GatewayPort),
		Target: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), p.GatewayPort),
		TLS:    cfg, User: p.User, HostKey: host, DeviceKey: signer, SeparateUDP: false,
	}
	return transport.Relay, func() { clear(key) }, nil
}
