//go:build with_tailscale

package tailscale

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tailscale/tailssh"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/certificate"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peerapi"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.Referrer                    = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.TailscaleEndpointOptions](registry, C.TypeTailscale, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx               context.Context
	router            adapter.Router
	logger            log.ContextLogger
	network           adapter.NetworkManager
	platformInterface adapter.PlatformInterface
	dnsRouter         adapter.DNSRouter
	resolver          *dnsResolver
	queryOptions      adapter.DNSQueryOptions
	detour            string
	controlDialer     N.Dialer
	direct            *dialer.DefaultDialer
	viaPing           *viaPingPort
	client            *tailscale.Client
	peerAPI           *peerapi.Server
	sshHostKeys       []string
	deviceOptions     device.Options
	device            device.Device
	deviceStarted     bool
	onDemand          bool
	pauseAccess       sync.Mutex
	activity          device.Activity
	keyAuth           bool
	stateDirectory    string
	sshServerOptions  *option.TailscaleSSHServerOptions
	sshServerInstance *tailssh.Server
	certificates      *certificate.Manager
	taildrop          *taildropManager
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
	if options.SSHServer != nil && options.SSHServer.Enabled {
		if err := adapter.CheckSecurityFeature(ctx, "Tailscale `ssh_server`"); err != nil {
			return nil, err
		}
	}
	for _, route := range options.AdvertiseRoutes {
		if route.Bits() == 0 {
			return nil, E.New("`advertise_routes` cannot contain a default route, use `advertise_exit_node` instead")
		}
	}
	if options.AdvertiseExitNode && options.ExitNode != "" {
		return nil, E.New("cannot advertise and use an exit node at the same time")
	}
	outbound, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	platform := service.FromContext[adapter.PlatformInterface](ctx)
	network := service.FromContext[adapter.NetworkManager](ctx)
	hostname := options.Hostname
	if hostname == "" && platform != nil {
		hostname = platform.TailscaleHostname()
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
		hostname = strings.TrimSpace(hostname)
	}
	stateDirectory, err := filepath.Abs(filemanager.BasePath(ctx, os.ExpandEnv(cmp.Or(options.StateDirectory, "tailscale"))))
	if err != nil {
		return nil, err
	}
	inbox, err := filepath.Abs(filemanager.BasePath(ctx, os.ExpandEnv(cmp.Or(options.TaildropDirectory, "Taildrop"))))
	if err != nil {
		return nil, err
	}
	system := runtime.GOOS
	switch {
	case C.IsTvOS:
		system = "tvOS"
	case C.IsIos:
		system = "iOS"
	case C.IsDarwin:
		system = "macOS"
	}
	mtu := uint32(tailscale.DefaultMTU)
	if options.SystemInterface && options.SystemInterfaceMTU != 0 {
		mtu = options.SystemInterfaceMTU
	}
	t := &Endpoint{
		Adapter:           endpoint.NewAdapter(C.TypeTailscale, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:               ctx,
		router:            router,
		logger:            logger,
		network:           network,
		platformInterface: platform,
		dnsRouter:         service.FromContext[adapter.DNSRouter](ctx),
		queryOptions:      outbound.(dialer.ResolveDialer).QueryOptions(),
		detour:            options.Detour,
		controlDialer:     outbound,
		stateDirectory:    stateDirectory,
		onDemand:          options.OnDemand,
		keyAuth:           options.AuthKey != "",
		sshServerOptions:  options.SSHServer,
		taildrop:          newTaildropManager(ctx, logger, tag, inbox, platform),
		client: tailscale.NewClient(tailscale.Options{
			Hostname:                   cmp.Or(hostname, "sing-box"),
			OS:                         system,
			AppName:                    "sing-box",
			Version:                    C.Version,
			SystemInterface:            options.SystemInterface,
			AdvertiseRoutes:            options.AdvertiseRoutes,
			AdvertiseExitNode:          options.AdvertiseExitNode,
			AdvertiseTags:              options.AdvertiseTags,
			StateDirectory:             stateDirectory,
			ControlURL:                 options.ControlURL,
			AuthKey:                    options.AuthKey,
			Ephemeral:                  options.Ephemeral,
			AcceptRoutes:               options.AcceptRoutes,
			ExitNode:                   options.ExitNode,
			ExitNodeAllowLANAccess:     options.ExitNodeAllowLANAccess,
			MTU:                        mtu,
			ListenPort:                 options.ListenPort,
			RelayServerPort:            options.RelayServerPort,
			RelayServerStaticEndpoints: options.RelayServerStaticEndpoints,
		}),
	}
	t.deviceOptions = device.Options{
		Context:        ctx,
		Logger:         logger,
		Handler:        t,
		System:         options.SystemInterface,
		InterfaceRoute: true,
		InterceptPacket: func(packet []byte, _ bool) bool {
			return t.JudgeLocalFlow(tun.PacketEndpoints(packet)) != tun.ActionBypass
		},
		Name:                options.SystemInterfaceName,
		NamePrefix:          "tailscale",
		MTU:                 mtu,
		PacketFrontHeadroom: tailscale.PacketFrontHeadroom,
		PacketRearHeadroom:  tailscale.PacketRearHeadroom,
		RouteByDestination:  t.client.OutboundQueue,
		WriteOutbound: func(packetBuffers []*buf.Buffer) error {
			return device.ReplyNoRoute(t.device, t.client.WriteBuffers(packetBuffers))
		},
		UDPTimeout:      cmp.Or(time.Duration(options.UDPTimeout), C.UDPTimeout),
		ICMPTimeout:     C.ICMPTimeout,
		InterfaceFinder: network.InterfaceFinder(),
	}
	return t, nil
}

func (t *Endpoint) References() ([]string, []string) {
	if t.detour == "" {
		return nil, nil
	}
	return []string{t.detour}, nil
}

func (t *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		if err := filemanager.MkdirAll(t.ctx, t.stateDirectory, 0o700); err != nil {
			return E.Cause(err, "create state directory")
		}
		t.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(t.ctx)
		stack, err := device.New(t.deviceOptions)
		if err != nil {
			return err
		}
		t.device = stack
		scope.Add(stack.Close)
		t.direct, err = dialer.NewDefault(t.ctx, option.DialerOptions{})
		if err != nil {
			return err
		}
		t.viaPing = newViaPingPort(t.ctx, t.logger, t.direct.ICMPControl())
		scope.Add(t.viaPing.Close)
		t.startDNS(scope)
	case adapter.StartStateStart:
		return t.startServices(scope)
	case adapter.StartStatePostStart:
		t.activity.Watch(scope, t.logger, t.updateActivity)
		err := t.client.Start(scope.Context(), tailscale.StartOptions{
			Environment:      newEnvironment(t.ctx, t.logger, t.direct, t.direct, t.queryOptions),
			ControlDialer:    t.controlDialer,
			PeerDialer:       t,
			PeerAPI:          t.peerAPI,
			SSHHostKeys:      t.sshHostKeys,
			InboundHeadroom:  device.InboundHeadroom,
			DisableIPv6:      t.deviceOptions.System && !systemIPv6Available(),
			OnChange:         t.onChange,
			OnBrowseURL:      t.browseURL,
			Configure:        t.configureInterface,
			WriteInbound:     t.device.WriteInboundBuffers,
			NewOutboundQueue: t.device.NewOutboundQueue,
		})
		if err != nil {
			return err
		}
		scope.Add(t.client.Close)
	}
	return nil
}

func (t *Endpoint) configureInterface(config tailscale.InterfaceConfig) error {
	configuration := device.Configuration{Address: config.Addresses}
	if config.Suspended {
		if !t.deviceOptions.System || !t.deviceStarted {
			return nil
		}
		return t.device.UpdateConfiguration(device.Configuration{})
	}
	if t.deviceOptions.System {
		configuration.Routes = slices.Clip(config.Routes)
		for _, address := range []netip.Addr{tailscale.MagicDNS4, tailscale.MagicDNS6} {
			if slices.ContainsFunc(config.Addresses, func(prefix netip.Prefix) bool {
				return prefix.Addr().Is4() == address.Is4()
			}) {
				configuration.Routes = append(configuration.Routes, netip.PrefixFrom(address, address.BitLen()))
				configuration.Gateway = append(configuration.Gateway, address)
			}
		}
	}
	if err := t.device.UpdateConfiguration(configuration); err != nil {
		return err
	}
	if !t.deviceStarted {
		if err := t.device.Start(); err != nil {
			return err
		}
		t.deviceStarted = true
	}
	return nil
}

func (t *Endpoint) onChange(snapshot *tailscale.Snapshot) {
	t.resolver.update(snapshot)
	if t.sshServerInstance != nil {
		t.sshServerInstance.UpdatePolicy(snapshot)
	}
}

func (t *Endpoint) browseURL(url string) {
	t.logger.Info("Waiting for authentication: ", url)
	if t.platformInterface == nil || !t.platformInterface.UsePlatformNotification() {
		return
	}
	err := t.platformInterface.SendNotification(&adapter.Notification{
		Identifier: "tailscale-authentication",
		TypeName:   "Tailscale Authentication Notifications",
		TypeID:     10,
		Title:      "Tailscale Authentication",
		Body:       F.ToString("Tailscale endpoint[", t.Tag(), "] is waiting for authentication."),
		OpenURL:    url,
	})
	if err != nil {
		t.logger.Error("send authentication notification: ", err)
	}
}

func (t *Endpoint) SetTailscaleExitNode(ctx context.Context, stableID string) error {
	return t.client.SetExitNode(ctx, stableID)
}

func (t *Endpoint) Logout(ctx context.Context) error {
	return t.client.Logout(ctx)
}

func (t *Endpoint) Reauthenticate(ctx context.Context) error {
	return t.client.Reauthenticate(ctx)
}

func (t *Endpoint) MultiplexEnabled() bool {
	return true
}

func (t *Endpoint) InterfaceUpdated(context.Context) {
	t.resolver.reset()
	t.client.InterfaceUpdated()
}

func (t *Endpoint) OnDemand() bool {
	return t.onDemand
}

func (t *Endpoint) SetKeepIdleConnections(keep bool) {
	t.activity.SetIdle(!keep)
	t.updateActivity()
}

func (t *Endpoint) updateActivity() {
	t.pauseAccess.Lock()
	defer t.pauseAccess.Unlock()
	t.client.SetSuspended(t.activity.Suspended())
}

func (t *Endpoint) HasNodeKey(k key.NodePublic) bool {
	return t.client.Snapshot().HasNodeKey(k)
}

func (t *Endpoint) PreferredAddress(_ *adapter.InboundContext, address netip.Addr) bool {
	snapshot := t.client.Snapshot()
	peer, prefix := snapshot.Route(address)
	return peer != nil && peer != snapshot.Network.Self && prefix.Bits() > 0
}

func (t *Endpoint) waitReady(ctx context.Context) error {
	if !t.onDemand {
		if !t.client.Snapshot().Online {
			return tailscale.ErrNotReady
		}
		return nil
	}
	t.SetKeepIdleConnections(true)
	ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	return t.client.WaitReady(ctx)
}

func (t *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		t.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if err := t.waitReady(ctx); err != nil {
		return nil, err
	}
	return iponly.DialContext(ctx, t.dnsRouter, t.device, network, destination)
}

func (t *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if err := t.waitReady(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	return iponly.ListenPacketWithDestination(ctx, t.logger, t.dnsRouter, t.device, destination)
}

func (t *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return iponly.ListenPacket(ctx, t, destination)
}
