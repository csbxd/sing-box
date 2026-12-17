package iponly

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func DialContext(ctx context.Context, router adapter.DNSRouter, outbound N.Dialer, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsDomain() {
		return outbound.DialContext(ctx, network, destination)
	}
	addresses, err := router.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err
	}
	return N.DialSerial(ctx, outbound, network, destination, addresses)
}

func ListenPacketWithDestination(ctx context.Context, logger logger.Logger, router adapter.DNSRouter, outbound N.Dialer, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	var conn net.PacketConn
	var err error
	address := destination.Addr
	if destination.IsDomain() {
		addresses, resolveErr := router.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if resolveErr != nil {
			return nil, netip.Addr{}, resolveErr
		}
		conn, address, err = N.ListenSerial(ctx, outbound, destination, addresses)
	} else {
		conn, err = outbound.ListenPacket(ctx, destination)
	}
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return NewPacketConn(logger, conn), address, nil
}

func ListenPacket(ctx context.Context, outbound dialer.PacketDialerWithDestination, destination M.Socksaddr) (net.PacketConn, error) {
	conn, address, err := outbound.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destination.IsDomain() {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(conn), M.SocksaddrFrom(address, destination.Port), destination), nil
	}
	return conn, nil
}
