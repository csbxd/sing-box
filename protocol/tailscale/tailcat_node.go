//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type tailcatEndpoint struct {
	ctx          context.Context
	logger       logger.ContextLogger
	dnsRouter    adapter.DNSRouter
	dialer       N.Dialer
	privateKey   key.NodePrivate
	presharedKey [32]byte
	derp         *tailcatDERP
	address      netip.Addr
}

func newTailcatEndpoint(ctx context.Context, logger logger.ContextLogger, mode, privateKey, presharedKey string, derpOptions option.TailcatDERPOptions, dialerOptions option.DialerOptions) (*tailcatEndpoint, error) {
	e := &tailcatEndpoint{
		ctx:       ctx,
		logger:    logger,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
	}
	var err error
	if mode == "client" && privateKey == "" {
		e.privateKey = key.NewNode()
	} else {
		e.privateKey, err = identity.DecodeKey(privateKey)
		if err != nil {
			return nil, E.Cause(err, "parse private_key")
		}
	}
	e.address = identity.Address(e.privateKey.Public())
	if presharedKey != "" {
		e.presharedKey, err = identity.DecodeKey(presharedKey)
		if err != nil {
			return nil, E.Cause(err, "parse pre_shared_key")
		}
	}
	e.derp, err = newTailcatDERP(derpOptions, mode)
	if err != nil {
		return nil, err
	}
	e.dialer, err = dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          dialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	return e, nil
}

type tailcatSession interface {
	Start(context.Context) error
	OutboundQueue(netip.Addr) *tun.OutboundQueue
	WriteBuffers([]*buf.Buffer) []*buf.Buffer
	Close() error
}

func startTailcat[T tailcatSession](ctx context.Context, e *tailcatEndpoint, scope *adapter.Scope, handler tun.Handler, create func(tailcat.Options) (T, error)) (device.Device, T, error) {
	var session T
	direct, err := dialer.NewDefault(e.ctx, option.DialerOptions{})
	if err != nil {
		return nil, session, err
	}
	environment := newEnvironment(e.ctx, e.logger, direct, e.dialer, e.dialer.(dialer.ResolveDialer).QueryOptions())
	var stack device.Device
	stack, err = device.New(device.Options{
		Context:             scope.Context(),
		Logger:              e.logger,
		Handler:             handler,
		UDPTimeout:          C.UDPTimeout,
		ICMPTimeout:         C.ICMPTimeout,
		InterfaceFinder:     environment.InterfaceFinder,
		MemoryPressure:      oomkiller.MemoryPressure(e.ctx),
		MTU:                 tailscale.DefaultMTU,
		PacketFrontHeadroom: tailscale.PacketFrontHeadroom,
		PacketRearHeadroom:  tailscale.PacketRearHeadroom,
		RouteByDestination:  func(addr netip.Addr) *tun.OutboundQueue { return session.OutboundQueue(addr) },
		WriteOutbound: func(packetBuffers []*buf.Buffer) error {
			return device.ReplyNoRoute(stack, session.WriteBuffers(packetBuffers))
		},
		Configuration: device.Configuration{Address: []netip.Prefix{netip.PrefixFrom(e.address, 128)}},
	})
	if err != nil {
		return nil, session, E.Cause(err, "create Tailcat device")
	}
	scope.Add(stack.Close)
	session, err = create(tailcat.Options{
		Context:          scope.Context(),
		Environment:      environment,
		PrivateKey:       e.privateKey,
		PresharedKey:     e.presharedKey,
		InboundHeadroom:  device.InboundHeadroom,
		WriteInbound:     stack.WriteInboundBuffers,
		NewOutboundQueue: stack.NewOutboundQueue,
	})
	if err != nil {
		return nil, session, err
	}
	scope.Add(session.Close)
	err = stack.Start()
	if err != nil {
		return nil, session, err
	}
	err = session.Start(ctx)
	if err != nil {
		return nil, session, err
	}
	return stack, session, nil
}
