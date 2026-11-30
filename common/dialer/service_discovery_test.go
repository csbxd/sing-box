package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type fakeServiceDiscovery struct {
	adapter.ServiceDiscovery
	addresses []netip.AddrPort
	err       error
	calls     atomic.Int32
}

func (s *fakeServiceDiscovery) HasServer(tag string) bool { return tag == "cf" }
func (s *fakeServiceDiscovery) Discover(context.Context, option.ServiceDiscoveryQueryOptions) ([]netip.AddrPort, error) {
	s.calls.Add(1)
	return s.addresses, s.err
}

func nodeOptions() option.DialerOptions {
	return option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{ServiceDiscovery: &option.ServiceDiscoveryQueryOptions{Server: "cf"}}}
}

func TestServiceDiscoveryTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	sd := &fakeServiceDiscovery{addresses: []netip.AddrPort{M.SocksaddrFromNet(listener.Addr()).AddrPort()}}
	ctx := service.ContextWith[adapter.ServiceDiscovery](t.Context(), sd)
	server := option.ServerOptions{Server: "unresolvable.invalid", ServerPort: 1}
	d, err := NewServer(ctx, nodeOptions(), server)
	require.NoError(t, err)
	for _, parallel := range []bool{false, true} {
		var conn net.Conn
		if parallel {
			conn, err = d.(ParallelNetworkDialer).DialParallelNetwork(ctx, "tcp", server.Build(), []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, nil, nil, 0)
		} else {
			conn, err = d.DialContext(ctx, "tcp", server.Build())
		}
		require.NoError(t, err)
		require.Equal(t, listener.Addr().String(), conn.RemoteAddr().String())
		require.NoError(t, conn.Close())
	}
	// A different destination on the same dialer is an auxiliary connection.
	conn, err := d.DialContext(ctx, "tcp", M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	conn.Close()
	require.EqualValues(t, 2, sd.calls.Load())
	sd.err = errors.New("discovery unavailable")
	_, err = d.DialContext(ctx, "tcp", server.Build())
	require.ErrorContains(t, err, "discovery unavailable")
}

func TestServiceDiscoveryUDP(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	sd := &fakeServiceDiscovery{addresses: []netip.AddrPort{M.SocksaddrFromNet(listener.LocalAddr()).AddrPort()}}
	ctx := service.ContextWith[adapter.ServiceDiscovery](t.Context(), sd)
	server := option.ServerOptions{Server: "unresolvable.invalid", ServerPort: 1}
	d, err := NewServer(ctx, nodeOptions(), server)
	require.NoError(t, err)
	// Connected UDP is the path used by QUIC clients such as TUIC and Hysteria2.
	connected, err := d.DialContext(ctx, "udp", server.Build())
	require.NoError(t, err)
	require.Equal(t, listener.LocalAddr().String(), connected.RemoteAddr().String())
	connected.Close()
	for _, parallel := range []bool{false, true} {
		var conn net.PacketConn
		if parallel {
			var selected netip.Addr
			conn, selected, err = d.(ParallelNetworkDialer).ListenSerialNetworkPacket(ctx, server.Build(), []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, nil, nil, 0)
			require.False(t, selected.IsValid(), "discovery already maps the complete endpoint")
		} else {
			conn, err = d.ListenPacket(ctx, server.Build())
		}
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
		require.NoError(t, listener.SetDeadline(time.Now().Add(time.Second)))
		_, err = conn.WriteTo([]byte("ping"), server.Build())
		require.NoError(t, err)
		buffer := make([]byte, 64)
		n, source, err := listener.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, "ping", string(buffer[:n]))
		_, err = listener.WriteTo([]byte("pong"), source)
		require.NoError(t, err)
		n, source, err = conn.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, "pong", string(buffer[:n]))
		require.Equal(t, server.Build(), M.SocksaddrFromNet(source))
		require.NoError(t, conn.Close())
	}
}

func TestServiceDiscoveryDisabledAndInvalid(t *testing.T) {
	server := option.ServerOptions{Server: "127.0.0.1", ServerPort: 1}
	d, err := NewServer(t.Context(), option.DialerOptions{}, server)
	require.NoError(t, err)
	_, wrapped := d.(*serviceDiscoveryDialer)
	require.False(t, wrapped)
	_, err = NewServer(t.Context(), nodeOptions(), server)
	require.ErrorContains(t, err, "sd server not found")
	_, err = New(t.Context(), nodeOptions(), false)
	require.ErrorContains(t, err, "supported node dialer")
}

type networkDiscoveryTestDialer struct {
	ctx                 context.Context
	target              M.Socksaddr
	addresses           []netip.Addr
	strategy            *C.NetworkStrategy
	preferred, fallback []C.InterfaceType
	delay               time.Duration
	packet              net.PacketConn
	conn                net.Conn
	selected            netip.Addr
	err                 error
}

func (d *networkDiscoveryTestDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("unexpected ordinary dial")
}

func (d *networkDiscoveryTestDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected ordinary listen")
}

func (d *networkDiscoveryTestDialer) record(ctx context.Context, target M.Socksaddr, addresses []netip.Addr, strategy *C.NetworkStrategy, preferred, fallback []C.InterfaceType, delay time.Duration) {
	d.ctx, d.target, d.addresses, d.strategy = ctx, target, addresses, strategy
	d.preferred, d.fallback, d.delay = preferred, fallback, delay
}

func (d *networkDiscoveryTestDialer) DialParallelNetwork(ctx context.Context, _ string, target M.Socksaddr, addresses []netip.Addr, strategy *C.NetworkStrategy, preferred, fallback []C.InterfaceType, delay time.Duration) (net.Conn, error) {
	d.record(ctx, target, addresses, strategy, preferred, fallback, delay)
	return d.conn, d.err
}

func (d *networkDiscoveryTestDialer) ListenSerialNetworkPacket(ctx context.Context, target M.Socksaddr, addresses []netip.Addr, strategy *C.NetworkStrategy, preferred, fallback []C.InterfaceType, delay time.Duration) (net.PacketConn, netip.Addr, error) {
	d.record(ctx, target, addresses, strategy, preferred, fallback, delay)
	return d.packet, d.selected, d.err
}

func TestServiceDiscoveryParallelNetworkAuxiliary(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer packet.Close()
	ip := netip.MustParseAddr("192.0.2.2")
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), ip}
	strategy := C.NetworkStrategyFallback
	preferred, fallback := []C.InterfaceType{C.InterfaceTypeCellular}, []C.InterfaceType{C.InterfaceTypeEthernet}
	target := M.Socksaddr{Fqdn: "aux.invalid", Port: 443}
	lower := &networkDiscoveryTestDialer{conn: conn, packet: packet, selected: ip}
	sd := &fakeServiceDiscovery{err: errors.New("auxiliary must not use discovery")}
	d := &serviceDiscoveryDialer{dialer: lower, manager: sd, server: M.Socksaddr{Fqdn: "node.invalid", Port: 443}}
	got, err := d.DialParallelNetwork(ctx, "tcp", target, ips, &strategy, preferred, fallback, time.Second)
	require.NoError(t, err)
	require.Same(t, conn, got)
	output, selected, err := d.ListenSerialNetworkPacket(ctx, target, ips, &strategy, preferred, fallback, time.Second)
	require.NoError(t, err)
	require.Same(t, packet, output)
	require.Equal(t, ip, selected)
	require.Same(t, ctx, lower.ctx)
	require.Equal(t, target, lower.target)
	require.Equal(t, ips, lower.addresses)
	require.Same(t, &strategy, lower.strategy)
	require.Equal(t, preferred, lower.preferred)
	require.Equal(t, fallback, lower.fallback)
	require.Equal(t, time.Second, lower.delay)
	require.Zero(t, sd.calls.Load())
	cancel()
	lower.err = ctx.Err()
	_, err = d.DialParallelNetwork(ctx, "tcp", target, ips, &strategy, preferred, fallback, time.Second)
	require.ErrorIs(t, err, context.Canceled)
}
