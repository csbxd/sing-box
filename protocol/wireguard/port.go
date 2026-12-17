package wireguard

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (w *Endpoint) PreMatchFlow(string, netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (w *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return w.device.PortAddresses()
}

func (w *Endpoint) PortMTU() uint32 {
	return w.deviceOptions.MTU
}

func (w *Endpoint) UpstreamPort() any {
	return w.device
}

func (w *Endpoint) AttachReturn(path tun.Return) error {
	return w.device.AttachReturn(path)
}

func (w *Endpoint) DetachReturn(path tun.Return) error {
	return w.device.DetachReturn(path)
}

func (w *Endpoint) WritePackets(packets [][]byte) error {
	if err := w.resume(); err != nil {
		return err
	}
	return w.device.WritePackets(packets)
}

func (w *Endpoint) interceptPacket(packet []byte, fromSystem bool) bool {
	if fromSystem {
		return false
	}
	destination := tun.PacketDestination(packet)
	return !slices.ContainsFunc(w.deviceOptions.Configuration.Address, func(prefix netip.Prefix) bool {
		return prefix.Addr() == destination
	})
}

func (w *Endpoint) JudgeFlow(network uint8, source, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if w.device.IsLocalAddress(destination.Addr()) {
		if w.deviceOptions.System {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
		return adapter.JudgeHostFlow(w.ctx, w.network, w.logger, network, source, destination)
	}
	return adapter.JudgeFlow(w.router, adapter.InboundContext{Inbound: w.Tag(), InboundType: w.Type()}, network, source, destination, firstPacket)
}

func (w *Endpoint) metadata(source, destination M.Socksaddr) adapter.InboundContext {
	metadata := adapter.InboundContext{
		Inbound:     w.Tag(),
		InboundType: w.Type(),
		Source:      source,
		Destination: destination,
	}
	if w.device.IsLocalAddress(destination.Addr) {
		metadata.OriginDestination = destination
		if destination.IsIPv4() {
			metadata.Destination.Addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		} else {
			metadata.Destination.Addr = netip.IPv6Loopback()
		}
	}
	return metadata
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := w.metadata(source, destination)
	w.logger.InfoContext(ctx, "inbound connection from ", source)
	w.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	w.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	metadata := w.metadata(source, destination)
	if metadata.OriginDestination.IsValid() {
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), destination, metadata.Destination)
	}
	w.logger.InfoContext(ctx, "inbound packet connection from ", source)
	w.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	w.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewDNSPacket(payload []byte, source, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(w.ctx)
	metadata := adapter.InboundContext{
		Inbound:     w.Tag(),
		InboundType: w.Type(),
		Network:     N.NetworkUDP,
		Source:      source,
		Destination: destination,
		Protocol:    C.ProtocolDNS,
	}
	w.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	w.router.HijackDNSPacket(ctx, payload, writer, metadata)
}
