//go:build with_tailscale

package tailscale

import (
	"context"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

const (
	tailcatDefaultDERPMapURL = "https://tailcat.dev/derpmap.json"
	tailcatDERPMapMaxAge     = time.Hour
	tailcatDERPMapMaxSize    = 8 << 20
	tailcatDERPMapTimeout    = 10 * time.Second
)

type tailcatDERP struct {
	region      *derp.Region
	regionID    int
	mapURL      string
	mode        string
	httpClient  option.HTTPClientOptions
	transport   adapter.HTTPTransport
	cachedETag  string
	cachedSince time.Time
}

func newTailcatDERP(options option.TailcatDERPOptions, mode string) (*tailcatDERP, error) {
	d := &tailcatDERP{mode: mode}
	switch {
	case len(options.DERPServers) > 0 && options.DERPRegion != 0:
		return nil, E.New("`derp_region` conflicts with `derp_servers`")
	case len(options.DERPServers) > 0:
		if options.DERPMapURL != "" {
			return nil, E.New("`derp_map_url` conflicts with `derp_servers`")
		}
		if options.HTTPClient != nil {
			return nil, E.New("`http_client` conflicts with `derp_servers`")
		}
		d.region = &derp.Region{RegionID: 1, RegionCode: "1"}
		for _, server := range options.DERPServers {
			if server.Host == "" {
				return nil, E.New("missing `host` in `derp_servers`")
			}
			d.region.Nodes = append(d.region.Nodes, &derp.Node{
				Name:     server.Host,
				RegionID: 1,
				HostName: server.Host,
				CertName: server.CertName,
				IPv4:     server.IPv4,
				IPv6:     server.IPv6,
				STUNPort: int(server.STUNPort),
				DERPPort: int(server.DERPPort),
			})
		}
	case options.DERPRegion > 0:
		d.regionID = options.DERPRegion
		d.mapURL = options.DERPMapURL
		if d.mapURL == "" {
			d.mapURL = tailcatDefaultDERPMapURL
		}
		d.httpClient = common.PtrValueOrDefault(options.HTTPClient)
	default:
		return nil, E.New("one of `derp_region` or `derp_servers` is required")
	}
	return d, nil
}

func (d *tailcatDERP) start(ctx context.Context, logger logger.ContextLogger) error {
	if d.mapURL == "" {
		return nil
	}
	transport, err := service.FromContext[adapter.HTTPClientManager](ctx).ResolveTransport(ctx, logger, d.httpClient)
	if err != nil {
		return E.Cause(err, "create DERP map http client")
	}
	d.transport = transport
	return nil
}

func (d *tailcatDERP) resolve(ctx context.Context) (*derp.Region, error) {
	if d.mapURL == "" || time.Since(d.cachedSince) < tailcatDERPMapMaxAge {
		return d.region, nil
	}
	err := d.refresh(ctx)
	if err != nil && d.region == nil {
		return nil, E.Cause(err, "fetch DERP map")
	}
	return d.region, nil
}

func (d *tailcatDERP) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, tailcatDERPMapTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, d.mapURL, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Tailcat-Mode", d.mode)
	if d.cachedETag != "" {
		request.Header.Set("If-None-Match", d.cachedETag)
	}
	response, err := (&http.Client{Transport: d.transport}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified && d.region != nil {
		d.cachedSince = time.Now()
		return nil
	}
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status: ", response.Status)
	}
	var regionMap derp.Map
	err = json.NewDecoder(io.LimitReader(response.Body, tailcatDERPMapMaxSize)).Decode(&regionMap)
	if err != nil {
		return E.Cause(err, "decode DERP map")
	}
	region := regionMap.Regions[d.regionID]
	if region == nil {
		return E.New("DERP region ", d.regionID, " not found in ", d.mapURL)
	}
	if region.RegionID != d.regionID || len(region.Nodes) == 0 || slices.Contains(region.Nodes, nil) {
		return E.New("invalid DERP region ", d.regionID, " in ", d.mapURL)
	}
	d.region = region
	d.cachedETag = response.Header.Get("Etag")
	d.cachedSince = time.Now()
	return nil
}
