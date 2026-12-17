//go:build with_tailscale

package tailscale

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ adapter.Inbound                 = (*TailcatInbound)(nil)
	_ adapter.InterfaceUpdateListener = (*TailcatInbound)(nil)
	_ adapter.Referrer                = (*TailcatInbound)(nil)
	_ tun.Handler                     = (*TailcatInbound)(nil)
)

func RegisterTailcatInbound(registry *inbound.Registry) {
	inbound.Register[option.TailcatInboundOptions](registry, C.TypeTailcat, NewTailcatInbound)
}

type TailcatInbound struct {
	inbound.Adapter
	*tailcatEndpoint
	router  adapter.Router
	detour  string
	users   map[netip.Addr]tailcatUser
	session atomic.Pointer[tailcat.Server]
}

type tailcatUser struct {
	publicKey key.NodePublic
	name      string
}

func NewTailcatInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TailcatInboundOptions) (adapter.Inbound, error) {
	endpoint, err := newTailcatEndpoint(ctx, logger, "server", options.PrivateKey, options.PreSharedKey, options.TailcatDERPOptions, options.DialerOptions)
	if err != nil {
		return nil, err
	}
	users := make(map[netip.Addr]tailcatUser, len(options.Users))
	for index, user := range options.Users {
		publicKey, err := identity.DecodeKey(user.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "parse users[", index, "].public_key")
		}
		users[identity.Address(publicKey)] = tailcatUser{publicKey, user.Name}
	}
	return &TailcatInbound{
		Adapter:         inbound.NewAdapter(C.TypeTailcat, tag),
		tailcatEndpoint: endpoint,
		router:          router,
		detour:          options.Detour,
		users:           users,
	}, nil
}

func (i *TailcatInbound) HasNodeKey(publicKey key.NodePublic) bool {
	user, loaded := i.users[identity.Address(publicKey)]
	return loaded && user.publicKey == publicKey || i.privateKey.Public() == publicKey
}

func (i *TailcatInbound) References() ([]string, []string) {
	if i.detour == "" {
		return nil, nil
	}
	return []string{i.detour}, nil
}

func (i *TailcatInbound) allow(publicKey key.NodePublic) bool {
	return len(i.users) == 0 || i.users[identity.Address(publicKey)].publicKey == publicKey
}

func (i *TailcatInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStatePostStart {
		return nil
	}
	err := i.derp.start(i.ctx, i.logger)
	if err != nil {
		return err
	}
	region, err := i.derp.resolve(scope.Context())
	if err != nil {
		return err
	}
	_, session, err := startTailcat(scope.Context(), i.tailcatEndpoint, scope, i, func(options tailcat.Options) (*tailcat.Server, error) {
		return tailcat.NewServer(options, region, i.allow)
	})
	if err != nil {
		return err
	}
	i.session.Store(session)
	device.WatchNetworkPause(scope, session.SetSuspended)
	return nil
}

func (i *TailcatInbound) InterfaceUpdated(ctx context.Context) {
	if session := i.session.Load(); session != nil {
		session.InterfaceUpdated()
	}
}

func (i *TailcatInbound) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if tailcat.Destination(i.address, destination.Addr()) != destination.Addr() {
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return adapter.JudgeFlow(i.router, adapter.InboundContext{
		Inbound:     i.Tag(),
		InboundType: i.Type(),
		User:        i.users[source.Addr()].name,
	}, network, source, destination, firstPacket)
}

func (i *TailcatInbound) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(i.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = i.Tag()
	metadata.InboundType = i.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.User = i.users[source.Addr].name
	metadata.Protocol = C.ProtocolDNS
	i.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	i.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (i *TailcatInbound) metadata(source, destination M.Socksaddr) adapter.InboundContext {
	metadata := adapter.InboundContext{
		Inbound:     i.Tag(),
		InboundType: i.Type(),
		User:        i.users[source.Addr].name,
		Source:      source,
		Destination: destination,
	}
	rewritten := tailcat.Destination(i.address, destination.Addr)
	if rewritten != destination.Addr {
		metadata.OriginDestination = destination
		metadata.Destination.Addr = rewritten
	}
	return metadata
}

func (i *TailcatInbound) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := i.metadata(source, destination)
	i.logger.InfoContext(ctx, "inbound connection from ", source)
	i.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	i.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (i *TailcatInbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := i.metadata(source, destination)
	if metadata.OriginDestination.IsValid() {
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
	}
	i.logger.InfoContext(ctx, "inbound packet connection from ", source)
	i.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	i.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
