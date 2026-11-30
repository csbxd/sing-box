package dialer

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ ResolveDialer         = (*serviceDiscoveryDialer)(nil)
	_ ParallelNetworkDialer = (*serviceDiscoveryDialer)(nil)
)

type serviceDiscoveryDialer struct {
	dialer  N.Dialer
	manager adapter.ServiceDiscovery
	server  M.Socksaddr
	options option.ServiceDiscoveryQueryOptions
}

func (d *serviceDiscoveryDialer) matches(destination M.Socksaddr) bool {
	return destination.Addr == d.server.Addr &&
		strings.EqualFold(strings.TrimSuffix(destination.Fqdn, "."), strings.TrimSuffix(d.server.Fqdn, ".")) &&
		(d.server.Port == 0 || destination.Port == d.server.Port)
}

func (d *serviceDiscoveryDialer) destinations(ctx context.Context, destination M.Socksaddr) ([]M.Socksaddr, error) {
	if !d.matches(destination) {
		return []M.Socksaddr{destination}, nil
	}
	addresses, err := d.manager.Discover(ctx, d.options)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, E.New("sd returned no addresses")
	}
	destinations := make([]M.Socksaddr, 0, len(addresses))
	for _, address := range addresses {
		destinations = append(destinations, M.SocksaddrFrom(address.Addr(), address.Port()))
	}
	return destinations, nil
}

func (d *serviceDiscoveryDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	destinations, err := d.destinations(ctx, destination)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, actual := range destinations {
		conn, err := d.dialer.DialContext(ctx, network, actual)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, E.Errors(errs...)
}

func (d *serviceDiscoveryDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.listenPacket(ctx, destination, d.listenPacketDirect)
}

func (d *serviceDiscoveryDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, interfaceType, fallbackInterfaceType []C.InterfaceType, fallbackDelay time.Duration) (net.Conn, error) {
	parallel, ok := d.dialer.(ParallelNetworkDialer)
	if !d.matches(destination) {
		if ok {
			return parallel.DialParallelNetwork(ctx, network, destination, destinationAddresses, strategy, interfaceType, fallbackInterfaceType, fallbackDelay)
		}
		if len(destinationAddresses) != 0 {
			return N.DialSerial(ctx, d.dialer, network, destination, destinationAddresses)
		}
		return d.dialer.DialContext(ctx, network, destination)
	}
	if !ok {
		return d.DialContext(ctx, network, destination)
	}
	destinations, err := d.destinations(ctx, destination)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, actual := range destinations {
		// Discovery selects an entire IP:port. Caller DNS addresses apply
		// to the original target, not this discovered endpoint.
		conn, err := parallel.DialParallelNetwork(ctx, network, actual, nil, strategy, interfaceType, fallbackInterfaceType, fallbackDelay)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, E.Errors(errs...)
}

func (d *serviceDiscoveryDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, interfaceType, fallbackInterfaceType []C.InterfaceType, fallbackDelay time.Duration) (net.PacketConn, netip.Addr, error) {
	parallel, ok := d.dialer.(ParallelNetworkDialer)
	if !d.matches(destination) {
		if ok {
			return parallel.ListenSerialNetworkPacket(ctx, destination, destinationAddresses, strategy, interfaceType, fallbackInterfaceType, fallbackDelay)
		}
		if len(destinationAddresses) != 0 {
			return N.ListenSerial(ctx, d.dialer, destination, destinationAddresses)
		}
		conn, err := d.dialer.ListenPacket(ctx, destination)
		return conn, netip.Addr{}, err
	}
	listen := d.listenPacketDirect
	if ok {
		listen = func(ctx context.Context, actual M.Socksaddr) (net.PacketConn, netip.Addr, error) {
			return parallel.ListenSerialNetworkPacket(ctx, actual, nil, strategy, interfaceType, fallbackInterfaceType, fallbackDelay)
		}
	}
	conn, err := d.listenPacket(ctx, destination, listen)
	// The connection already translates the logical destination, including its port.
	return conn, netip.Addr{}, err
}

func (d *serviceDiscoveryDialer) listenPacketDirect(ctx context.Context, actual M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	conn, err := d.dialer.ListenPacket(ctx, actual)
	return conn, netip.Addr{}, err
}

func (d *serviceDiscoveryDialer) listenPacket(ctx context.Context, destination M.Socksaddr, listen func(context.Context, M.Socksaddr) (net.PacketConn, netip.Addr, error)) (net.PacketConn, error) {
	destinations, err := d.destinations(ctx, destination)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, actual := range destinations {
		conn, selected, err := listen(ctx, actual)
		if err == nil {
			if selected.IsValid() && selected != actual.Addr {
				actual = M.SocksaddrFrom(selected, actual.Port)
			}
			if actual == destination {
				return conn, nil
			}
			return &serviceDiscoveryPacketConn{
				NATPacketConn: bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(conn), actual, destination),
				raw:           conn, actual: actual, original: destination,
			}, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, E.Errors(errs...)
}

func (d *serviceDiscoveryDialer) QueryOptions() adapter.DNSQueryOptions {
	if resolver, ok := d.dialer.(ResolveDialer); ok {
		return resolver.QueryOptions()
	}
	return adapter.DNSQueryOptions{}
}

func (d *serviceDiscoveryDialer) Upstream() any { return d.dialer }

// Unlike IP-only DNS NAT, SD translates the entire endpoint. Preserve a logical
// domain address on the net.PacketConn API as well as on the packet/batch APIs.
type serviceDiscoveryPacketConn struct {
	bufio.NATPacketConn
	raw      net.PacketConn
	actual   M.Socksaddr
	original M.Socksaddr
}

func (c *serviceDiscoveryPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, address, err := c.raw.ReadFrom(p)
	if err == nil && M.SocksaddrFromNet(address) == c.actual {
		address = c.original
	}
	return n, address, err
}

func (c *serviceDiscoveryPacketConn) RemoteAddr() net.Addr { return c.original }
