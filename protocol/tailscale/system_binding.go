//go:build with_tailscale

package tailscale

import (
	"context"
	"crypto/tls"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

func newEnvironment(ctx context.Context, logger logger.ContextLogger, direct *dialer.DefaultDialer, derpDialer N.Dialer, queryOptions adapter.DNSQueryOptions) tailscale.Environment {
	network := service.FromContext[adapter.NetworkManager](ctx)
	router := service.FromContext[adapter.DNSRouter](ctx)
	return tailscale.Environment{
		Logger:          logger,
		DERPDialer:      derpDialer,
		DirectDialer:    direct,
		ListenPacket:    direct.UDPListener(tun.UDPEgressOptions{Logger: logger}),
		InterfaceFinder: network.InterfaceFinder(),
		TLSConfig: &tls.Config{
			RootCAs: adapter.RootPoolFromContext(ctx),
			Time:    ntp.TimeFuncFromContext(ctx),
		},
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return router.Lookup(ctx, host, queryOptions)
		},
		DefaultGateway: func() netip.Addr {
			return common.Find(network.GatewayAddresses(), netip.Addr.Is4)
		},
	}
}
