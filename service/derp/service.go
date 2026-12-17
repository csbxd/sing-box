//go:build with_tailscale

package derp

import (
	"cmp"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	boxService "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/stun"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/service/filemanager"
)

func Register(registry *boxService.Registry) {
	boxService.Register[option.DERPServiceOptions](registry, C.TypeDERP, NewService)
}

type Service struct {
	boxService.Adapter
	ctx          context.Context
	logger       log.ContextLogger
	options      option.DERPServiceOptions
	listener     *listener.Listener
	stunListener *listener.Listener
	tlsConfig    tls.ServerConfig
	server       *derp.Server
	admission    admission
}

func NewService(ctx context.Context, logger log.ContextLogger, tag string, options option.DERPServiceOptions) (adapter.Service, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, E.New("TLS is required for DERP server")
	}
	if options.ConfigPath == "" {
		return nil, E.New("missing config_path")
	}
	if options.Home != "" && options.Home != "blank" && !strings.HasPrefix(options.Home, "http://") && !strings.HasPrefix(options.Home, "https://") {
		return nil, E.New("invalid home value: ", options.Home)
	}
	tlsConfig, err := tls.NewServer(ctx, logger, *options.TLS)
	if err != nil {
		return nil, err
	}
	d := &Service{
		Adapter:   boxService.NewAdapter(C.TypeDERP, tag),
		ctx:       ctx,
		logger:    logger,
		options:   options,
		tlsConfig: tlsConfig,
		admission: admission{keys: make(map[key.NodePublic]struct{})},
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Network: []string{N.NetworkTCP},
			Listen:  options.ListenOptions,
		}),
	}
	for index, encodedKey := range options.VerifyClientKey {
		publicKey, err := identity.DecodeKey(encodedKey)
		if err != nil {
			return nil, E.Cause(err, "parse verify_client_key[", index, "]")
		}
		d.admission.keys[publicKey] = struct{}{}
	}
	if options.STUN != nil && options.STUN.Enabled {
		listen := options.STUN.ListenOptions
		if listen.Listen == nil {
			listen.Listen = (*badoption.Addr)(new(netip.IPv6Unspecified()))
		}
		if listen.ListenPort == 0 {
			listen.ListenPort = 3478
		}
		d.stunListener = listener.New(listener.Options{
			Context:       ctx,
			Logger:        logger,
			Network:       []string{N.NetworkUDP},
			Listen:        listen,
			PacketHandler: d,
		})
	}
	return d, nil
}

func (d *Service) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		err := d.configureAdmission()
		if err != nil {
			return err
		}
		privateKey, err := loadPrivateKey(d.ctx, os.ExpandEnv(d.options.ConfigPath))
		if err != nil {
			return err
		}
		meshKey := d.options.MeshPSK
		if meshKey == "" && d.options.MeshPSKFile != "" {
			content, err := filemanager.ReadFile(d.ctx, d.options.MeshPSKFile)
			if err != nil {
				return err
			}
			meshKey = strings.TrimSpace(string(content))
		}
		d.server, err = derp.NewServer(derp.ServerOptions{
			Context:      scope.Context(),
			Logger:       d.logger,
			PrivateKey:   privateKey,
			MeshKey:      meshKey,
			VerifyClient: d.admission.verify,
		})
		if err != nil {
			return err
		}
		scope.Add(d.server.Close)
		mux := http.NewServeMux()
		d.server.Register(mux)
		mux.HandleFunc("/", d.serveWeb)

		protocols := d.tlsConfig.NextProtos()
		if !slices.Contains(protocols, "h2") {
			protocols = append([]string{"h2"}, protocols...)
		}
		if !slices.Contains(protocols, "http/1.1") {
			protocols = append(protocols, "http/1.1")
		}
		d.tlsConfig.SetNextProtos(protocols)
		err = d.tlsConfig.Start()
		if err != nil {
			return err
		}
		scope.Add(d.tlsConfig.Close)
		tcpListener, err := d.listener.ListenTCP()
		if err != nil {
			return err
		}
		scope.Add(d.listener.Close)
		httpServer := &http.Server{
			Handler: mux,
			BaseContext: func(net.Listener) context.Context {
				return scope.Context()
			},
		}
		badhttp.ConfigureHTTP2(httpServer)
		scope.Add(httpServer.Close)
		go httpServer.Serve(aTLS.NewListener(tcpListener, d.tlsConfig))

		if d.stunListener != nil {
			err = d.stunListener.Start()
			if err != nil {
				return err
			}
			scope.Add(d.stunListener.Close)
		}
	case adapter.StartStatePostStart:
		for index, options := range d.options.MeshWith {
			err := d.startMesh(options)
			if err != nil {
				return E.Cause(err, "mesh_with[", index, "]")
			}
		}
	}
	return nil
}

func (d *Service) NewPacket(buffer *buf.Buffer, source M.Socksaddr) {
	id, err := stun.ParseBindingRequest(buffer.Bytes())
	if err != nil {
		return
	}
	d.stunListener.PacketWriter().WritePacket(buf.As(stun.Response(id, source.AddrPort())), source)
}

func (d *Service) startMesh(options *option.DERPMeshOptions) error {
	meshDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        d.ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
		NewDialer:      true,
	})
	if err != nil {
		return err
	}
	host := cmp.Or(options.Host, options.Server)
	destination := options.Build()
	defaultPort := uint16(80)
	if options.TLS != nil && options.TLS.Enabled {
		defaultPort = 443
		tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
			Context:        d.ctx,
			Logger:         d.logger,
			ServerAddress:  host,
			Options:        *options.TLS,
			DomainResolver: options.DomainResolver,
		})
		if err != nil {
			return err
		}
		if options.Host == "" && tlsConfig.ServerName() != "" {
			host = tlsConfig.ServerName()
		}
		meshDialer = tls.NewDialer(meshDialer, tlsConfig)
	}
	destination.Port = cmp.Or(destination.Port, defaultPort)
	host = badhttp.FormatHostPort(host, destination.Port, defaultPort)
	return d.server.AddMesh(host, func(ctx context.Context) (net.Conn, error) {
		return meshDialer.DialContext(ctx, N.NetworkTCP, destination)
	})
}

func loadPrivateKey(ctx context.Context, path string) (key.NodePrivate, error) {
	var config struct{ PrivateKey key.NodePrivate }
	content, err := filemanager.ReadFile(ctx, path)
	if err == nil {
		err = json.Unmarshal(content, &config)
		if err == nil && config.PrivateKey.IsZero() {
			err = E.New("missing DERP private key")
		}
		return config.PrivateKey, err
	}
	if !os.IsNotExist(err) {
		return key.NodePrivate{}, err
	}
	err = filemanager.MkdirAll(ctx, filepath.Dir(path), 0o700)
	if err != nil {
		return key.NodePrivate{}, err
	}
	config.PrivateKey = key.NewNode()
	content, err = json.Marshal(config)
	if err != nil {
		return key.NodePrivate{}, err
	}
	return config.PrivateKey, filemanager.WriteFile(ctx, path, content, 0o600)
}

func (d *Service) References() ([]string, []string) {
	references := common.FilterNotDefault(common.Map(d.options.MeshWith, func(it *option.DERPMeshOptions) string {
		return it.Detour
	}))
	return append(references, d.options.VerifyClientEndpoint...), nil
}
