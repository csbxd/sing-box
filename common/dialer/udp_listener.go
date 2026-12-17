package dialer

import (
	"cmp"
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (d *DefaultDialer) udpListenConfig() net.ListenConfig {
	config := d.udpListener
	if d.autoDetectBindFunc != nil && d.networkManager.AutoRedirectOutputMark() == 0 {
		config.Control = control.Append(config.Control, d.autoDetectBindFunc)
	}
	return config
}

func (d *DefaultDialer) UDPListenConfig(options tun.UDPEgressOptions) (net.ListenConfig, *tun.UDPEgressOptions) {
	config := d.udpListenConfig()
	if d.autoDetectBindFunc == nil {
		return config, nil
	}
	network := d.networkManager
	options.Control = d.udpListener.Control
	options.InterfaceFinder = network.InterfaceFinder()
	options.InterfaceMonitor = network.InterfaceMonitor()
	options.IsExempt = func() bool { return network.AutoRedirectOutputMark() != 0 }
	return config, &options
}

func (d *DefaultDialer) UDPListener(options tun.UDPEgressOptions) func(context.Context, string, netip.AddrPort) (net.PacketConn, error) {
	return func(ctx context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
		config, egress := d.UDPListenConfig(options)
		config.Control = control.Append(config.Control, control.DisableUDPNetReset())
		conn, err := listener.ListenNetworkNamespace[net.PacketConn](ctx, d.netns, func() (net.PacketConn, error) {
			local, err := d.localAddress(address.Addr().Is6(), cmp.Or(address.Port(), d.udpBindPort))
			if err != nil {
				return nil, err
			}
			if local.IsValid() {
				address = local.AddrPort()
			}
			return config.ListenPacket(ctx, network, address.String())
		})
		if err != nil || egress == nil {
			return conn, err
		}
		egress.Network = network
		return tun.NewUDPEgressConn(conn.(*net.UDPConn), *egress), nil
	}
}

func (d *DefaultDialer) ConnectUDP(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	return listener.ListenNetworkNamespace[net.Conn](ctx, d.netns, func() (net.Conn, error) {
		config, err := d.dialerFor(N.NetworkUDP, destination.IsIPv6())
		if err != nil {
			return nil, err
		}
		dialer := config.Dialer
		dialer.Control = d.udpListenConfig().Control
		if d.networkStrategy != nil && d.canUseNetworkStrategy.Load() {
			dialer.Control = control.Append(dialer.Control, d.serialInterfaceControl(*d.networkStrategy))
		}
		return dialer.DialContext(ctx, N.NetworkUDP, destination.String())
	})
}
