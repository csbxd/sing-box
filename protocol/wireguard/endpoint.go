package wireguard

import (
	"cmp"
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	wg "github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx       context.Context
	router    adapter.Router
	dnsRouter adapter.DNSRouter
	logger    logger.ContextLogger
	network   adapter.NetworkManager

	deviceOptions device.Options
	engineOptions wg.Options[struct{}]
	peers         []peerOptions
	device        device.Device
	engine        *wg.Device[struct{}]
	transport     *udp.Transport
	dialer        N.Dialer
	detour        bool
	listenPort    uint16

	activity  device.Activity
	onDemand  bool
	hasDomain bool
	access    sync.Mutex
	started   atomic.Bool
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
	if options.Detour != "" && options.ListenPort != 0 {
		return nil, E.New("listen_port conflicts with detour")
	}
	privateKey, err := decodeKey(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	w := &Endpoint{
		Adapter:    endpoint.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
		router:     router,
		dnsRouter:  service.FromContext[adapter.DNSRouter](ctx),
		network:    service.FromContext[adapter.NetworkManager](ctx),
		logger:     logger,
		onDemand:   options.OnDemand,
		listenPort: options.ListenPort,
		detour:     options.Detour != "",
	}
	w.deviceOptions = device.Options{
		Logger:          logger,
		System:          options.System,
		Handler:         w,
		UDPTimeout:      cmp.Or(time.Duration(options.UDPTimeout), C.UDPTimeout),
		ICMPTimeout:     C.ICMPTimeout,
		UDPMapping:      tun.NATMapping(options.UDPMapping),
		UDPFiltering:    tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: w.network.InterfaceFinder(),
		InterceptPacket: w.interceptPacket,
		Name:            options.Name,
		NamePrefix:      "wg",
		MTU:             cmp.Or(options.MTU, 1408),
		Configuration:   device.Configuration{Address: options.Address},
	}
	w.engineOptions = wg.Options[struct{}]{
		Logger:     logger,
		PrivateKey: privateKey,
		MTU:        int(w.deviceOptions.MTU),
		Workers:    options.Workers,
	}
	err = w.configurePeers(options.Peers)
	if err != nil {
		return nil, err
	}
	w.dialer, err = dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   w.hasDomain,
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		w.ctx = scope.Context()
		w.deviceOptions.Context = w.ctx
		w.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(w.ctx)
		w.engineOptions.WriteInbound = func(_ *wg.Peer[struct{}], packets []*buf.Buffer) error {
			return w.device.WriteInboundBuffers(packets)
		}
		w.engineOptions.NewOutboundQueue = func(write func([]*buf.Buffer)) io.Closer {
			return w.device.NewOutboundQueue(write)
		}
		engine, err := wg.NewDevice(w.engineOptions)
		if err != nil {
			return err
		}
		w.engine = engine
		w.deviceOptions.PacketFrontHeadroom = engine.FrontHeadroom()
		w.deviceOptions.PacketRearHeadroom = engine.RearHeadroom()
		w.deviceOptions.WriteOutbound = func(packetBuffers []*buf.Buffer) error {
			return device.ReplyNoRoute(w.device, engine.WriteBuffers(packetBuffers))
		}
		w.deviceOptions.RouteByDestination = func(destination netip.Addr) *tun.OutboundQueue {
			outboundQueue, _ := engine.OutboundQueue(destination).(*tun.OutboundQueue)
			return outboundQueue
		}
		stack, err := device.New(w.deviceOptions)
		if err != nil {
			engine.Close()
			return E.Cause(err, "create tunnel device")
		}
		scope.Add(stack.Close)
		scope.Add(engine.Close)
		w.device = stack
		w.transport = w.newTransport()
		scope.Add(w.transport.Close)
		err = w.engine.SetPeers(common.Map(w.peers, func(peer peerOptions) wg.PeerOptions {
			peer.Endpoint = w.transport.Endpoint(peer.address, peer.reserved)
			return peer.PeerOptions
		}), nil)
		if err != nil {
			return err
		}
		w.logger.Debug("configured WireGuard (peers: ", len(w.peers), ", MTU: ", w.deviceOptions.MTU, ")")
		w.peers = nil
	case adapter.StartStateStart:
		if !w.hasDomain {
			return w.start(scope)
		}
	case adapter.StartStatePostStart:
		if w.hasDomain {
			return w.start(scope)
		}
	}
	return nil
}

func (w *Endpoint) start(scope *adapter.Scope) error {
	err := w.device.Start()
	if err != nil {
		return err
	}
	w.activity.Watch(scope, w.logger, func() { w.updateNetwork(w.ctx, false) })
	scope.Add(func() error {
		w.access.Lock()
		w.started.Store(false)
		w.access.Unlock()
		return nil
	})
	w.access.Lock()
	defer w.access.Unlock()
	if err = w.updateLocked(false); err != nil {
		return err
	}
	w.started.Store(true)
	return nil
}

func (w *Endpoint) updateLocked(rebind bool) error {
	active := w.transport.Bound()
	if w.activity.Suspended() {
		if active {
			w.transport.Unbind()
			w.engine.Suspend()
		}
		return nil
	}
	if active && !rebind {
		return nil
	}
	if active {
		w.logger.Debug("rebinding WireGuard transport")
	} else if w.started.Load() {
		w.logger.Debug("resuming WireGuard transport")
	}
	if _, err := w.transport.Bind(w.ctx, w.listenPort); err != nil {
		if active {
			w.engine.Suspend()
		}
		return err
	}
	if active {
		w.engine.Refresh()
	} else {
		w.engine.Start()
	}
	return nil
}

func (w *Endpoint) updateNetwork(ctx context.Context, rebind bool) {
	w.access.Lock()
	defer w.access.Unlock()
	if !w.started.Load() || ctx.Err() != nil {
		return
	}
	if err := w.updateLocked(rebind); err != nil {
		w.logger.Error(E.Cause(err, "update WireGuard network"))
	}
}

func (w *Endpoint) MultiplexEnabled() bool {
	return true
}

func (w *Endpoint) InterfaceUpdated(ctx context.Context) {
	go w.updateNetwork(ctx, true)
}

func (w *Endpoint) OnDemand() bool {
	return w.onDemand
}

func (w *Endpoint) SetKeepIdleConnections(keep bool) {
	w.activity.SetIdle(!keep)
	w.updateNetwork(w.ctx, false)
}

func (w *Endpoint) resume() error {
	if w.started.Load() && w.transport.Bound() && !w.activity.Suspended() {
		return nil
	}
	w.access.Lock()
	defer w.access.Unlock()
	if !w.started.Load() {
		return E.New("WireGuard is not ready yet")
	}
	w.activity.SetIdle(false)
	return w.updateLocked(false)
}

func (w *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := w.resume(); err != nil {
		return nil, err
	}
	return iponly.DialContext(ctx, w.dnsRouter, w.device, network, destination)
}

func (w *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := w.resume(); err != nil {
		return nil, netip.Addr{}, err
	}
	return iponly.ListenPacketWithDestination(ctx, w.logger, w.dnsRouter, w.device, destination)
}

func (w *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return iponly.ListenPacket(ctx, w, destination)
}

func (w *Endpoint) PreferredDomain(*adapter.InboundContext, string) bool {
	return false
}

func (w *Endpoint) PreferredAddress(_ *adapter.InboundContext, address netip.Addr) bool {
	return w.started.Load() && w.engine.Lookup(address) != nil
}
