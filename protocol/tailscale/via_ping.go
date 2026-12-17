//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-tun/ping"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type viaPingPort struct {
	upstream     *ping.Port
	access       sync.Mutex
	requests     map[uint16]viaPingRequest
	returnAccess sync.Mutex
	returnPaths  []tun.Return
}

type viaPingRequest struct {
	source      netip.Addr
	destination netip.Addr
}

func newViaPingPort(ctx context.Context, logger logger.ContextLogger, controlFunc control.Func) *viaPingPort {
	port := &viaPingPort{
		upstream: ping.NewPort(ctx, logger, controlFunc, 0),
		requests: make(map[uint16]viaPingRequest),
	}
	_ = port.upstream.AttachReturn(port)
	return port
}

func (p *viaPingPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.IPv4Unspecified(), netip.IPv6Unspecified()
}

func (p *viaPingPort) PortMTU() uint32 {
	return 0
}

func (p *viaPingPort) AttachReturn(returnPath tun.Return) error {
	p.returnAccess.Lock()
	defer p.returnAccess.Unlock()
	if !slices.Contains(p.returnPaths, returnPath) {
		p.returnPaths = append(slices.Clip(p.returnPaths), returnPath)
	}
	return nil
}

func (p *viaPingPort) DetachReturn(returnPath tun.Return) error {
	p.returnAccess.Lock()
	defer p.returnAccess.Unlock()
	p.returnPaths = slices.DeleteFunc(slices.Clone(p.returnPaths), func(existing tun.Return) bool {
		return existing == returnPath
	})
	return nil
}

func (p *viaPingPort) WritePackets(packets [][]byte) error {
	requests := make([][]byte, 0, len(packets))
	for _, packet := range packets {
		ipHdr := header.IPv6(packet)
		if header.IPVersion(packet) != header.IPv6Version || !ipHdr.IsValid(len(packet)) ||
			ipHdr.TransportProtocol() != header.ICMPv6ProtocolNumber || ipHdr.PayloadLength() < header.ICMPv6EchoMinimumSize {
			continue
		}
		echo := header.ICMPv6(ipHdr.Payload())
		if echo.Type() != header.ICMPv6EchoRequest || echo.Code() != 0 {
			continue
		}
		destination := ipHdr.DestinationAddr()
		p.access.Lock()
		p.requests[echo.Ident()] = viaPingRequest{source: ipHdr.SourceAddr(), destination: destination}
		p.access.Unlock()
		request := make([]byte, header.IPv4MinimumSize+len(echo))
		requestHdr := header.IPv4(request)
		requestHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(request)),
			TTL:         ipHdr.HopLimit(),
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     netip.IPv4Unspecified(),
			DstAddr:     tailscale.UnmapVia(destination),
		})
		requestHdr.SetChecksum(^requestHdr.CalculateChecksum())
		requestEcho := header.ICMPv4(requestHdr.Payload())
		copy(requestEcho, echo)
		requestEcho.SetType(header.ICMPv4Echo)
		requestEcho.SetChecksum(header.ICMPv4Checksum(requestEcho, 0))
		requests = append(requests, request)
	}
	return p.upstream.WritePackets(requests)
}

func (p *viaPingPort) ReturnHeadroom() int {
	return 0
}

func (p *viaPingPort) ReturnPackets(packets [][]byte) [][]byte {
	for _, packet := range packets {
		ipHdr := header.IPv4(packet)
		if header.IPVersion(packet) != header.IPv4Version || !ipHdr.IsValid(len(packet)) ||
			ipHdr.TransportProtocol() != header.ICMPv4ProtocolNumber || int(ipHdr.PayloadLength()) < header.ICMPv4MinimumSize {
			continue
		}
		echo := header.ICMPv4(ipHdr.Payload())
		if echo.Type() != header.ICMPv4EchoReply || echo.Code() != 0 {
			continue
		}
		p.access.Lock()
		request, loaded := p.requests[echo.Ident()]
		p.access.Unlock()
		if !loaded || tailscale.UnmapVia(request.destination) != ipHdr.SourceAddr() {
			continue
		}
		p.returnReply(request, ipHdr.TTL(), echo)
	}
	return nil
}

func (p *viaPingPort) returnReply(request viaPingRequest, hopLimit uint8, echo header.ICMPv4) {
	p.returnAccess.Lock()
	returnPaths := p.returnPaths
	p.returnAccess.Unlock()
	for _, returnPath := range returnPaths {
		headroom := returnPath.ReturnHeadroom()
		buffer := make([]byte, headroom+header.IPv6MinimumSize+len(echo))
		replyHdr := header.IPv6(buffer[headroom:])
		replyHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(echo)),
			TransportProtocol: header.ICMPv6ProtocolNumber,
			HopLimit:          hopLimit,
			SrcAddr:           request.destination,
			DstAddr:           request.source,
		})
		replyEcho := header.ICMPv6(replyHdr.Payload())
		copy(replyEcho, echo)
		replyEcho.SetType(header.ICMPv6EchoReply)
		replyEcho.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: replyEcho,
			Src:    replyHdr.SourceAddressSlice(),
			Dst:    replyHdr.DestinationAddressSlice(),
		}))
		if len(returnPath.ReturnPackets([][]byte{buffer})) == 0 {
			return
		}
	}
}

func (p *viaPingPort) Close() error {
	return p.upstream.Close()
}
