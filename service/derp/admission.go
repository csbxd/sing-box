//go:build with_tailscale

package derp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

type nodeKeySource interface {
	HasNodeKey(key.NodePublic) bool
}

type admission struct {
	keys        map[key.NodePublic]struct{}
	sources     []nodeKeySource
	controllers []admissionController
}

type admissionController struct {
	url    string
	client *http.Client
}

func (d *Service) configureAdmission() error {
	inbounds := service.FromContext[adapter.InboundManager](d.ctx)
	for _, tag := range d.options.VerifyClientInbound {
		err := d.admission.addSource(inbounds.Get(tag))
		if err != nil {
			return E.Cause(err, "verify_client_inbound: ", tag)
		}
	}
	endpoints := service.FromContext[adapter.EndpointManager](d.ctx)
	for _, tag := range d.options.VerifyClientEndpoint {
		err := d.admission.addSource(endpoints.Get(tag))
		if err != nil {
			return E.Cause(err, "verify_client_endpoint: ", tag)
		}
	}
	httpClients := service.FromContext[adapter.HTTPClientManager](d.ctx)
	for index, options := range d.options.VerifyClientURL {
		transport, err := httpClients.ResolveTransport(d.ctx, d.logger, options.HTTPClientOptions)
		if err != nil {
			return E.Cause(err, "verify_client_url[", index, "]")
		}
		d.admission.controllers = append(d.admission.controllers, admissionController{
			url:    options.URL,
			client: &http.Client{Transport: transport, Timeout: 5 * time.Second},
		})
	}
	return nil
}

func (a *admission) addSource(component adapter.Inbound, found bool) error {
	if !found {
		return E.New("not found")
	}
	source, ok := component.(nodeKeySource)
	if !ok {
		return E.New(component.Type(), " does not provide node keys")
	}
	a.sources = append(a.sources, source)
	return nil
}

func (a *admission) verify(ctx context.Context, peer key.NodePublic, source netip.Addr) error {
	if len(a.keys)+len(a.sources)+len(a.controllers) == 0 {
		return nil
	}
	if _, allowed := a.keys[peer]; allowed {
		return nil
	}
	for _, keys := range a.sources {
		if keys.HasNodeKey(peer) {
			return nil
		}
	}
	if len(a.controllers) == 0 {
		return E.New("unknown DERP client ", peer)
	}
	content, err := json.Marshal(struct {
		NodePublic key.NodePublic
		Source     netip.Addr
	}{peer, source})
	if err != nil {
		return err
	}
	var errors []error
	for _, controller := range a.controllers {
		err = controller.verify(ctx, content)
		if err == nil {
			return nil
		}
		errors = append(errors, err)
	}
	return E.Errors(errors...)
}

func (c *admissionController) verify(ctx context.Context, content []byte) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(content))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return E.New("DERP admission controller: ", response.Status)
	}
	var result struct{ Allow bool }
	err = json.NewDecoder(io.LimitReader(response.Body, 4<<10)).Decode(&result)
	if err != nil {
		return err
	}
	if !result.Allow {
		return E.New("DERP admission denied")
	}
	return nil
}
