//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

func (t *Endpoint) StartTailscalePing(ctx context.Context, peerIP string, fn func(*adapter.TailscalePingResult)) error {
	ip, err := netip.ParseAddr(peerIP)
	if err != nil {
		return err
	}
	if err = t.waitReady(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		ping, pingErr := t.client.Ping(ctx, ip)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		result := &adapter.TailscalePingResult{
			LatencyMs:      float64(ping.Latency) / float64(time.Millisecond),
			IsDirect:       ping.Endpoint.IsValid() && ping.VNI == 0,
			PeerRelay:      ping.PeerRelay(),
			DERPRegionID:   int32(ping.DERPRegionID),
			DERPRegionCode: ping.DERPRegionCode,
		}
		if result.IsDirect {
			result.Endpoint = ping.Endpoint.String()
		}
		if pingErr != nil {
			result.Error = pingErr.Error()
		}
		fn(result)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
