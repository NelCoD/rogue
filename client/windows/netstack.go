package main

import (
	"errors"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Each routing path owns an independent stack. Only the packetDevice reader
// feeds it. There is no TCP listener or reflection port on a host interface.
type localStack struct {
	stack *stack.Stack
	link  *channel.Endpoint
}

func newLocalStack(onTCP func(*tcp.ForwarderRequest), onUDP func(*udp.ForwarderRequest) bool) (*localStack, error) {
	protocols := []stack.TransportProtocolFactory{tcp.NewProtocol}
	if onUDP != nil {
		protocols = append(protocols, udp.NewProtocol)
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: protocols,
	})
	link := channel.New(512, mtu, "")
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 256, onTCP).HandlePacket)
	if onUDP != nil {
		s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, onUDP).HandlePacket)
	}
	err := s.CreateNIC(1, link)
	if err == nil {
		err = s.SetPromiscuousMode(1, true)
	}
	if err == nil {
		err = s.SetSpoofing(1, true)
	}
	if err != nil {
		s.Close()
		s.Wait()
		link.Close()
		return nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	return &localStack{s, link}, nil
}

func (s *localStack) inject(p []byte) {
	// MakeWithData copies the TUN scratch buffer before it is reused.
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	s.link.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}
