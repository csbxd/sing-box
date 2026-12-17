//go:build with_tailscale

package tailscale

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (t *Endpoint) PreMatchFlow(string, netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (t *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return t.device.PortAddresses()
}

func (t *Endpoint) PortMTU() uint32 {
	return t.deviceOptions.MTU
}

func (t *Endpoint) UpstreamPort() any {
	return t.device
}

func (t *Endpoint) AttachReturn(path tun.Return) error {
	return t.device.AttachReturn(path)
}

func (t *Endpoint) DetachReturn(path tun.Return) error {
	return t.device.DetachReturn(path)
}

func (t *Endpoint) WritePackets(packets [][]byte) error {
	if t.onDemand {
		t.SetKeepIdleConnections(true)
	}
	return t.device.WritePackets(packets)
}

func (t *Endpoint) JudgeLocalFlow(network uint8, source, destination netip.AddrPort) tun.FlowAction {
	if t.deviceOptions.System && (destination.Addr() == tailscale.MagicDNS4 || destination.Addr() == tailscale.MagicDNS6) {
		if destination.Port() == 53 && t.device.IsLocalAddress(source.Addr()) {
			switch network {
			case uint8(header.UDPProtocolNumber):
				return tun.ActionHijackDNS
			case uint8(header.TCPProtocolNumber):
				return tun.ActionAccept
			}
		}
		return tun.ActionReject
	}
	if t.sshServerInstance != nil && network == uint8(header.TCPProtocolNumber) && destination.Port() == 22 && t.device.IsLocalAddress(destination.Addr()) {
		return tun.ActionAccept
	}
	return tun.ActionBypass
}

func (t *Endpoint) JudgeFlow(network uint8, source, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if action := t.JudgeLocalFlow(network, source, destination); action != tun.ActionBypass {
		return tun.FlowVerdict{Action: action}
	}
	if tailscale.UnmapVia(destination.Addr()) != destination.Addr() {
		if network == uint8(header.ICMPv6ProtocolNumber) {
			return tun.FlowVerdict{Action: tun.ActionFlow, Port: t.viaPing}
		}
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	if t.device.IsLocalAddress(destination.Addr()) {
		return adapter.JudgeHostFlow(t.ctx, t.network, t.logger, network, source, destination)
	}
	return adapter.JudgeFlow(t.router, adapter.InboundContext{Inbound: t.Tag(), InboundType: t.Type()}, network, source, destination, firstPacket)
}

func (t *Endpoint) metadata(source, destination M.Socksaddr) adapter.InboundContext {
	metadata := adapter.InboundContext{
		Inbound:     t.Tag(),
		InboundType: t.Type(),
		Source:      source,
		Destination: destination,
	}
	if t.device.IsLocalAddress(destination.Addr) {
		if destination.IsIPv4() {
			metadata.Destination.Addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		} else {
			metadata.Destination.Addr = netip.IPv6Loopback()
		}
	} else {
		metadata.Destination.Addr = tailscale.UnmapVia(destination.Addr)
	}
	if metadata.Destination != destination {
		metadata.OriginDestination = destination
	}
	return metadata
}

func (t *Endpoint) NewConnectionEx(_ context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if t.deviceOptions.System && tailscale.IsMagicDNS(destination.AddrPort()) {
		t.serveDNSConnection(conn, source, destination, onClose)
		return
	}
	if t.sshServerInstance != nil && destination.Port == 22 && t.device.IsLocalAddress(destination.Addr) {
		t.sshServerInstance.HandleConn(&bufio.AddrConn{Conn: conn, Source: source, Destination: destination})
		return
	}
	ctx := log.ContextWithNewID(t.ctx)
	metadata := t.metadata(source, destination)
	t.logger.InfoContext(ctx, "inbound connection from ", source)
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Endpoint) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx := log.ContextWithNewID(t.ctx)
	metadata := t.metadata(source, destination)
	if metadata.OriginDestination.IsValid() {
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), destination, metadata.Destination)
	}
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Endpoint) NewDNSPacket(payload []byte, source, destination M.Socksaddr, writer N.PacketWriter) {
	if t.deviceOptions.System && tailscale.IsMagicDNS(destination.AddrPort()) {
		t.serveDNSPacket(payload, source, destination, writer)
		return
	}
	ctx := log.ContextWithNewID(t.ctx)
	metadata := adapter.InboundContext{
		Inbound:     t.Tag(),
		InboundType: t.Type(),
		Network:     N.NetworkUDP,
		Source:      source,
		Destination: destination,
		Protocol:    C.ProtocolDNS,
	}
	t.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	t.router.HijackDNSPacket(ctx, payload, writer, metadata)
}
