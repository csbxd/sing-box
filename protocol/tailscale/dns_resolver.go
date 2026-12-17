//go:build with_tailscale

package tailscale

import (
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type dnsResolver struct {
	ctx      context.Context
	endpoint *Endpoint
	system   DNSTransport
	current  atomic.Pointer[dnsView]
	snapshot *tailscale.Snapshot
}

type dnsView struct {
	*tailscale.DNS
	servers     map[string]*dnsServer
	addresses   []netip.Addr
	environment []string
}

type dnsServer struct {
	adapter.DNSTransport
	scope  *adapter.Scope
	dialer dnsDialer
}

func (t *Endpoint) startDNS(scope *adapter.Scope) {
	t.resolver = &dnsResolver{
		ctx:      scope.Context(),
		endpoint: t,
		snapshot: t.client.Snapshot(),
		system: DNSTransport{
			TransportAdapter:       dns.NewTransportAdapter(C.DNSTypeTailscale, t.Tag()+"/magicdns", nil),
			endpoint:               t,
			acceptDefaultResolvers: true,
			acceptSearchDomain:     true,
		},
	}
	t.resolver.current.Store(&dnsView{DNS: t.resolver.snapshot.DNS})
	scope.Add(func() error {
		return t.resolver.current.Load().closeUnused(nil)
	})
}

func (r *dnsResolver) reset() {
	for _, server := range r.current.Load().servers {
		server.Reset()
	}
}

func (r *dnsResolver) update(snapshot *tailscale.Snapshot) {
	previous := r.snapshot
	r.snapshot = snapshot
	current := r.current.Load()
	servers := current.servers
	configChanged := current.DNS != snapshot.DNS
	if configChanged {
		servers = r.configureServers(snapshot.DNS, current.servers)
	}
	var addresses []netip.Addr
	var routesChanged bool
	for name, server := range servers {
		targets := *server.dialer.targets.Load()
		addresses = append(addresses, targets...)
		if server == current.servers[name] && slices.ContainsFunc(targets, func(ip netip.Addr) bool {
			return dnsRoute(previous, ip) != dnsRoute(snapshot, ip)
		}) {
			server.Reset()
			routesChanged = true
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	addresses = slices.Compact(addresses)
	environment := current.environment
	if configChanged || routesChanged {
		environment = []string{rand.Text()}
	} else if slices.Equal(current.addresses, addresses) {
		return
	}
	r.current.Store(&dnsView{
		DNS:         snapshot.DNS,
		servers:     servers,
		addresses:   addresses,
		environment: environment,
	})
	if configChanged {
		current.closeUnused(servers)
	}
}

func (r *dnsResolver) configureServers(config *tailscale.DNS, previous map[string]*dnsServer) map[string]*dnsServer {
	servers := make(map[string]*dnsServer)
	add := func(resolvers []control.Resolver) {
		for _, resolver := range resolvers {
			if servers[resolver.Addr] != nil {
				continue
			}
			server := previous[resolver.Addr]
			if server == nil || !slices.Equal(server.dialer.bootstrap, resolver.BootstrapResolution) {
				var err error
				server, err = r.startServer(resolver)
				if err != nil {
					r.endpoint.logger.Error(E.Cause(err, "start DNS resolver ", resolver))
					continue
				}
			}
			servers[resolver.Addr] = server
		}
	}
	add(config.DefaultResolvers)
	for _, resolvers := range config.Routes {
		add(resolvers)
	}
	return servers
}

func dnsRoute(snapshot *tailscale.Snapshot, address netip.Addr) string {
	if node, _ := snapshot.Route(address); node != nil {
		return node.StableID
	}
	return ""
}

func (v *dnsView) closeUnused(retained map[string]*dnsServer) error {
	var errs []error
	for address, server := range v.servers {
		if retained[address] != server {
			errs = append(errs, server.scope.Close())
		}
	}
	return E.Errors(errs...)
}

func (r *dnsResolver) startServer(resolver control.Resolver) (*dnsServer, error) {
	server := &dnsServer{dialer: dnsDialer{endpoint: r.endpoint, bootstrap: resolver.BootstrapResolution}}
	var address M.Socksaddr
	if strings.HasPrefix(resolver.Addr, "https://") || strings.HasPrefix(resolver.Addr, "http://") {
		destination, err := url.Parse(resolver.Addr)
		if err != nil {
			return nil, E.New("invalid DNS resolver URL")
		}
		if destination.Hostname() == "" {
			return nil, E.New("missing resolver host")
		}
		address = M.ParseSocksaddrHostPortStr(destination.Hostname(), destination.Port())
		var serverDialer N.Dialer = r.endpoint
		var tlsConfig tls.Config
		if destination.Scheme == "https" {
			if address.Port == 0 {
				address.Port = 443
			}
			tlsConfig, err = tls.NewClient(r.ctx, r.endpoint.logger, address.AddrString(), option.OutboundTLSOptions{
				Enabled: true,
				ALPN:    []string{"h2", "http/1.1"},
			})
			if err != nil {
				return nil, err
			}
			serverDialer = &server.dialer
		} else if address.Port == 0 {
			address.Port = 80
		}
		server.DNSTransport = transport.NewHTTPSRaw(r.system.TransportAdapter, r.endpoint.logger, serverDialer, destination, http.Header{}, address, tlsConfig)
	} else {
		address = M.ParseSocksaddr(resolver.Addr)
		if !address.IsIP() {
			return nil, E.New("invalid resolver address")
		}
		if address.Port == 0 {
			address.Port = 53
		}
		server.DNSTransport = transport.NewUDPRaw(r.endpoint.logger, r.system.TransportAdapter, &server.dialer, address)
	}
	targets := resolver.BootstrapResolution
	if address.IsIP() {
		targets = []netip.Addr{address.Addr}
	}
	server.dialer.targets.Store(&targets)
	server.scope = adapter.NewScope(r.ctx, r.endpoint.logger)
	err := server.Start(adapter.StartStateStart, server.scope)
	if err != nil {
		return nil, E.Errors(err, server.scope.Close())
	}
	return server, nil
}

type dnsDialer struct {
	endpoint  *Endpoint
	bootstrap []netip.Addr
	targets   atomic.Pointer[[]netip.Addr]
}

func (d *dnsDialer) route(address netip.Addr) N.Dialer {
	if peer, prefix := d.endpoint.client.Snapshot().Route(address); peer != nil {
		d.endpoint.logger.Trace("dial DNS resolver ", address, " via ", prefix, " on peer ", peer.StableID)
		return d.endpoint
	}
	d.endpoint.logger.Trace("dial DNS resolver ", address, " directly")
	return d.endpoint.direct
}

func (d *dnsDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsDomain() {
		return d.route(destination.Addr).DialContext(ctx, network, destination)
	}
	addresses := d.bootstrap
	if len(addresses) == 0 {
		var err error
		addresses, err = d.endpoint.dnsRouter.Lookup(ctx, destination.Fqdn, d.endpoint.queryOptions)
		if err != nil {
			return nil, err
		}
		d.targets.Store(&addresses)
	}
	return N.DialSerial(ctx, d, network, destination, addresses)
}

func (d *dnsDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.route(destination.Addr).ListenPacket(ctx, destination)
}
