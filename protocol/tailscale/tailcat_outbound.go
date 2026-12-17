//go:build with_tailscale

package tailscale

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ adapter.IPOnlyOutbound             = (*TailcatOutbound)(nil)
	_ adapter.IdleConnectionKeeper       = (*TailcatOutbound)(nil)
	_ adapter.OutboundWithMultiplex      = (*TailcatOutbound)(nil)
	_ adapter.InterfaceUpdateListener    = (*TailcatOutbound)(nil)
	_ dialer.PacketDialerWithDestination = (*TailcatOutbound)(nil)
)

func RegisterTailcatOutbound(registry *outbound.Registry) {
	outbound.Register[option.TailcatOutboundOptions](registry, C.TypeTailcat, NewTailcatOutbound)
}

type TailcatOutbound struct {
	outbound.Adapter
	*tailcatEndpoint
	serverPublicKey key.NodePublic
	serverDiscoKey  key.DiscoPublic
	nodeContext     context.Context
	access          sync.Mutex
	node            *tailcatClient
	opening         *tailcatOpening
	wake            chan struct{}
	active          int
	idle            bool
}

type tailcatClient struct {
	*tailcat.Client
	scope  *adapter.Scope
	dialer N.Dialer
}

type tailcatOpening struct {
	done chan struct{}
	err  error
}

func NewTailcatOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TailcatOutboundOptions) (adapter.Outbound, error) {
	endpoint, err := newTailcatEndpoint(ctx, logger, "client", options.PrivateKey, options.PreSharedKey, options.TailcatDERPOptions, options.DialerOptions)
	if err != nil {
		return nil, err
	}
	serverPublicKey, err := identity.DecodeKey(options.ServerPublicKey)
	if err != nil {
		return nil, E.Cause(err, "parse server_public_key")
	}
	serverDiscoKey, err := identity.DecodeKey(options.ServerDiscoKey)
	if err != nil {
		return nil, E.Cause(err, "parse server_disco_key")
	}
	return &TailcatOutbound{
		Adapter:         outbound.NewAdapterWithDialerOptions(C.TypeTailcat, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		tailcatEndpoint: endpoint,
		serverPublicKey: serverPublicKey,
		serverDiscoKey:  serverDiscoKey,
	}, nil
}

func (o *TailcatOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		o.nodeContext = scope.Context()
		scope.Add(o.close)
		device.WatchNetworkPause(scope, o.setNetworkPaused)
	case adapter.StartStatePostStart:
		return o.derp.start(o.ctx, o.logger)
	}
	return nil
}

func (o *TailcatOutbound) MultiplexEnabled() bool {
	return true
}

func (o *TailcatOutbound) connect(ctx context.Context) (*tailcatClient, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(o.nodeContext, cancel)
	defer stop()
	region, err := o.derp.resolve(ctx)
	if err != nil {
		return nil, err
	}
	scope := adapter.NewScope(o.nodeContext, o.logger)
	stack, client, err := startTailcat(ctx, o.tailcatEndpoint, scope, nil, func(options tailcat.Options) (*tailcat.Client, error) {
		return tailcat.NewClient(tailcat.ClientOptions{
			Options:         options,
			Region:          region,
			ServerPublicKey: o.serverPublicKey,
			ServerDiscoKey:  o.serverDiscoKey,
		})
	})
	if err != nil {
		scope.Close()
		return nil, E.Cause(err, "connect to Tailcat server")
	}
	return &tailcatClient{Client: client, scope: scope, dialer: tailcat.NewDialer(stack)}, nil
}

func (o *TailcatOutbound) acquire(ctx context.Context) (*tailcatClient, error) {
	for {
		o.access.Lock()
		if o.nodeContext.Err() != nil {
			o.access.Unlock()
			return nil, net.ErrClosed
		}
		if wake := o.wake; wake != nil {
			o.access.Unlock()
			select {
			case <-wake:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-o.nodeContext.Done():
				return nil, net.ErrClosed
			}
		}
		if node := o.node; node != nil {
			o.active++
			o.access.Unlock()
			node.Refresh()
			return node, nil
		}
		if opening := o.opening; opening != nil {
			o.access.Unlock()
			select {
			case <-opening.done:
				if opening.err != nil {
					return nil, opening.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		opening := &tailcatOpening{done: make(chan struct{})}
		o.opening = opening
		o.access.Unlock()

		node, err := o.connect(ctx)
		o.access.Lock()
		if err == nil {
			o.node = node
			if o.wake != nil {
				node.SetSuspended(true)
			}
		} else if ctx.Err() == nil {
			opening.err = err
		}
		o.opening = nil
		close(opening.done)
		o.access.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

func (o *TailcatOutbound) release(keepSession bool) {
	o.access.Lock()
	defer o.access.Unlock()
	o.active--
	if o.idle && !keepSession && o.active == 0 {
		o.closeNodeLocked()
	}
}

func (o *TailcatOutbound) closeNodeLocked() error {
	if o.node == nil {
		return nil
	}
	node := o.node
	o.node = nil
	return node.scope.Close()
}

func (o *TailcatOutbound) close() error {
	o.access.Lock()
	if pending := o.opening; pending != nil {
		o.access.Unlock()
		<-pending.done
		o.access.Lock()
	}
	defer o.access.Unlock()
	return o.closeNodeLocked()
}

func (o *TailcatOutbound) SetKeepIdleConnections(keep bool) {
	o.access.Lock()
	defer o.access.Unlock()
	o.idle = !keep
	if o.idle && o.active == 0 {
		o.closeNodeLocked()
	}
}

func (o *TailcatOutbound) CloseIdleConnections() {
	o.access.Lock()
	defer o.access.Unlock()
	if o.active == 0 {
		o.closeNodeLocked()
	}
}

func (o *TailcatOutbound) setNetworkPaused(paused bool) {
	o.access.Lock()
	defer o.access.Unlock()
	if (o.wake != nil) == paused {
		return
	}
	if paused {
		o.wake = make(chan struct{})
	} else {
		close(o.wake)
		o.wake = nil
	}
	if o.node != nil {
		o.node.SetSuspended(paused)
	}
}

func (o *TailcatOutbound) InterfaceUpdated(context.Context) {
	o.access.Lock()
	defer o.access.Unlock()
	if o.node != nil {
		o.node.InterfaceUpdated()
	}
}

func (o *TailcatOutbound) IPOnly(metadata *adapter.InboundContext) bool {
	return true
}

func (o *TailcatOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	return iponly.DialContext(ctx, o.dnsRouter, (*tailcatDialer)(o), network, destination)
}

func (o *TailcatOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return iponly.ListenPacketWithDestination(ctx, o.logger, o.dnsRouter, (*tailcatDialer)(o), destination)
}

func (o *TailcatOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return iponly.ListenPacket(ctx, o, destination)
}

type tailcatDialer TailcatOutbound

func (d *tailcatDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o := (*TailcatOutbound)(d)
	node, err := o.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := node.dialer.DialContext(ctx, network, destination)
	if err != nil {
		o.release(false)
		return nil, err
	}
	return &tailcatConn{Conn: conn, release: o.releaseFunc(ctx)}, nil
}

func (d *tailcatDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	o := (*TailcatOutbound)(d)
	node, err := o.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := node.dialer.ListenPacket(ctx, destination)
	if err != nil {
		o.release(false)
		return nil, err
	}
	return &tailcatPacketConn{NetPacketConn: bufio.NewPacketConn(conn), release: o.releaseFunc(ctx)}, nil
}

func (o *TailcatOutbound) releaseFunc(ctx context.Context) func() {
	keep := adapter.KeepSessionFromContext(ctx)
	return sync.OnceFunc(func() { o.release(keep) })
}

type tailcatConn struct {
	net.Conn
	release func()
}

func (c *tailcatConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *tailcatConn) ReaderReplaceable() bool { return true }
func (c *tailcatConn) WriterReplaceable() bool { return true }
func (c *tailcatConn) Upstream() any           { return c.Conn }

type tailcatPacketConn struct {
	N.NetPacketConn
	release func()
}

func (c *tailcatPacketConn) Close() error {
	err := c.NetPacketConn.Close()
	c.release()
	return err
}

func (c *tailcatPacketConn) ReaderReplaceable() bool { return true }
func (c *tailcatPacketConn) WriterReplaceable() bool { return true }
func (c *tailcatPacketConn) Upstream() any           { return c.NetPacketConn }
