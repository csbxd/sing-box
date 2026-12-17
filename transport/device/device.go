package device

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const InboundHeadroom = tun.MaxReturnHeadroom

type PacketWriter func(packetBuffers []*buf.Buffer) error

type Device interface {
	N.Dialer
	ListenTCP(local netip.AddrPort) (net.Listener, error)
	Start() error
	UpdateConfiguration(configuration Configuration) error
	WriteInboundBuffers(packetBuffers []*buf.Buffer) error
	WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error
	WritePackets(packets [][]byte) error
	PortAddresses() (netip.Addr, netip.Addr)
	IsLocalAddress(address netip.Addr) bool
	PortMTU() uint32
	AttachReturn(returnPath tun.Return) error
	DetachReturn(returnPath tun.Return) error
	UpstreamPort() any
	NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue
	Close() error
}

type Options struct {
	Context             context.Context
	Logger              logger.ContextLogger
	System              bool
	InterfaceRoute      bool
	Handler             tun.Handler
	UDPTimeout          time.Duration
	ICMPTimeout         time.Duration
	UDPMapping          tun.NATMapping
	UDPFiltering        tun.NATFiltering
	UDPNATMax           uint32
	InterfaceFinder     control.InterfaceFinder
	MemoryPressure      func() tun.MemoryPressure
	Name                string
	NamePrefix          string
	InterceptPacket     func(packet []byte, fromSystem bool) bool
	MTU                 uint32
	PacketFrontHeadroom int
	PacketRearHeadroom  int
	Route               func(packet []byte) *tun.OutboundQueue
	RouteByDestination  func(destination netip.Addr) *tun.OutboundQueue
	WriteOutbound       PacketWriter
	Configuration       Configuration
}

type Configuration struct {
	MTU       uint32
	Address   []netip.Prefix
	Routes    []netip.Prefix
	Gateway   []netip.Addr
	BlockIPv6 bool
}

func New(options Options) (Device, error) {
	var (
		device Device
		err    error
	)
	if options.System {
		device, err = newSystemStackDevice(options)
	} else {
		device, err = newStackDevice(options)
	}
	if err != nil {
		return nil, err
	}
	return device, nil
}

func ReplyNoRoute(device Device, packetBuffers []*buf.Buffer) error {
	if len(packetBuffers) == 0 {
		return nil
	}
	defer buf.ReleaseMulti(packetBuffers)
	inet4, inet6 := device.PortAddresses()
	var replies []*buf.Buffer
	for _, buffer := range packetBuffers {
		packet := buffer.Bytes()
		source := inet4
		if header.IPVersion(packet) == header.IPv6Version {
			source = inet6
		}
		if reply, ok := tun.BuildICMPError(packet, tun.ICMPErrorNoRoute, source, 0, InboundHeadroom); ok {
			replyBuffer := buf.As(reply)
			replyBuffer.Advance(InboundHeadroom)
			replies = append(replies, replyBuffer)
		}
	}
	return device.WriteInboundBuffers(replies)
}

func newStack(options Options, memoryTun *tun.MemoryTun) (*tun.Go, error) {
	return tun.NewGo(tun.StackOptions{
		Context:         options.Context,
		Tun:             memoryTun,
		TunOptions:      tun.Options{MTU: options.MTU},
		UDPTimeout:      options.UDPTimeout,
		ICMPTimeout:     options.ICMPTimeout,
		UDPMapping:      options.UDPMapping,
		UDPFiltering:    options.UDPFiltering,
		UDPNATMax:       options.UDPNATMax,
		Handler:         options.Handler,
		Logger:          options.Logger,
		InterfaceFinder: options.InterfaceFinder,
		MemoryPressure:  options.MemoryPressure,
	})
}

type baseDevice struct {
	writeOutbound PacketWriter
	returnState   atomic.Pointer[returnPathState]
}

func (d *baseDevice) processInboundBuffers(buffers []*buf.Buffer, write PacketWriter) error {
	if state := d.returnState.Load(); state != nil {
		buffers = state.returnBuffers(buffers)
	}
	if len(buffers) == 0 {
		return nil
	}
	return write(buffers)
}

func (d *baseDevice) AttachReturn(returnPath tun.Return) error {
	newState := &returnPathState{
		returnPath: returnPath,
		headroom:   returnPath.ReturnHeadroom(),
	}
	for {
		currentState := d.returnState.Load()
		if currentState != nil {
			if currentState.returnPath == returnPath {
				return nil
			}
			return E.New("return path already attached")
		}
		if d.returnState.CompareAndSwap(nil, newState) {
			return nil
		}
	}
}

func (d *baseDevice) DetachReturn(returnPath tun.Return) error {
	currentState := d.returnState.Load()
	if currentState != nil && currentState.returnPath == returnPath {
		d.returnState.CompareAndSwap(currentState, nil)
	}
	return nil
}

type returnPathState struct {
	returnPath tun.Return
	headroom   int
}

func (s *returnPathState) returnBuffers(buffers []*buf.Buffer) []*buf.Buffer {
	packets := common.Map(buffers, func(buffer *buf.Buffer) []byte {
		return buffer.From(-s.headroom)
	})
	unconsumed := s.returnPath.ReturnPackets(packets)
	if len(unconsumed) == len(buffers) {
		return buffers
	}
	pending := buffers[:0]
	for _, buffer := range buffers {
		if len(unconsumed) > 0 && unsafe.SliceData(buffer.From(-s.headroom)) == unsafe.SliceData(unconsumed[0]) {
			pending = append(pending, buffer)
			unconsumed = unconsumed[1:]
		} else {
			buffer.Release()
		}
	}
	return pending
}

func firstAddresses(addresses []netip.Prefix) (netip.Addr, netip.Addr) {
	var inet4Address netip.Addr
	var inet6Address netip.Addr
	for _, prefix := range addresses {
		if prefix.Addr().Is4() && !inet4Address.IsValid() {
			inet4Address = prefix.Addr()
		} else if prefix.Addr().Is6() && !inet6Address.IsValid() {
			inet6Address = prefix.Addr()
		}
	}
	return inet4Address, inet6Address
}

func splitPrefixes(prefixes []netip.Prefix) ([]netip.Prefix, []netip.Prefix) {
	var inet4Prefixes []netip.Prefix
	var inet6Prefixes []netip.Prefix
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			inet4Prefixes = append(inet4Prefixes, prefix)
		} else {
			inet6Prefixes = append(inet6Prefixes, prefix)
		}
	}
	return inet4Prefixes, inet6Prefixes
}
