//go:build with_tailscale

package tailscale

import (
	"net/http"
	"path/filepath"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tailscale/tailssh"
	"github.com/sagernet/sing-tailscale/certificate"
	"github.com/sagernet/sing-tailscale/peerapi"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

func (t *Endpoint) startServices(scope *adapter.Scope) error {
	peerOptions := peerapi.Options{
		Client:            t.client,
		Logger:            t.logger,
		ListenTCP:         t.device.ListenTCP,
		ReadHeaderTimeout: C.TCPTimeout,
		ExchangeDNS:       t.exchangePeerDNS,
	}
	scope.Add(t.taildrop.close)
	if !C.IsTvOS {
		err := filemanager.MkdirAll(t.ctx, t.taildrop.directory, 0o700)
		if err != nil {
			return E.Cause(err, "create taildrop directory")
		}
		peerOptions.Taildrop = t.taildrop
		go t.taildrop.start()
	}
	t.peerAPI = peerapi.New(scope.Context(), peerOptions)
	scope.Add(t.peerAPI.Close)
	transport, err := service.FromContext[adapter.HTTPClientManager](t.ctx).ResolveTransport(t.ctx, t.logger, option.HTTPClientOptions{})
	if err != nil {
		return E.Cause(err, "create ACME HTTP client")
	}
	t.certificates = certificate.New(scope.Context(), t.client, filepath.Join(t.stateDirectory, "certs"), &http.Client{Transport: transport})
	if t.sshServerOptions == nil || !t.sshServerOptions.Enabled {
		return nil
	}
	degraded, err := tailssh.CheckServerSupport(t.platformInterface)
	if err != nil {
		t.logger.Warn(E.Cause(err, "SSH server unavailable"))
		return nil
	}
	if degraded != "" {
		t.logger.Warn("SSH server degraded: ", degraded)
	}
	server, err := tailssh.New(scope.Context(), tailssh.Options{
		Client:         t.client,
		Dialer:         t,
		StateDirectory: t.stateDirectory,
		Platform:       t.platformInterface,
		Logger:         t.logger,
		SSH:            *t.sshServerOptions,
	})
	if err != nil {
		return E.Cause(err, "create SSH server")
	}
	scope.Add(server.Close)
	t.sshServerInstance = server
	t.sshHostKeys = []string{server.HostKey}
	return nil
}
