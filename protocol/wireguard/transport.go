package wireguard

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

func (w *Endpoint) newTransport() *udp.Transport {
	options := udp.Options{Device: w.engine, Logger: w.logger, FrontHeadroom: device.InboundHeadroom}
	if w.hasDomain {
		query := w.dialer.(dialer.ResolveDialer).QueryOptions()
		options.Lookup = func(ctx context.Context, domain string) ([]netip.Addr, error) {
			return w.dnsRouter.Lookup(ctx, domain, query)
		}
	}
	if w.detour {
		return udp.NewDetourTransport(options, w.dialer)
	}
	direct := common.MustCast[*dialer.DefaultDialer](w.dialer)
	options.ListenPacket = direct.UDPListener(tun.UDPEgressOptions{Logger: w.logger})
	options.Connect = direct.ConnectUDP
	options.OnListenerError = func(ctx context.Context, err error) {
		w.logger.Warn(E.Cause(err, "receive WireGuard packets"))
		w.InterfaceUpdated(ctx)
	}
	options.OnActivity = w.powerRecorder()
	return udp.NewTransport(options)
}

func (w *Endpoint) powerRecorder() func(inbound bool, firstSize int, total int64) {
	manager := service.FromContext[*powerreport.Manager](w.ctx)
	if manager == nil {
		return nil
	}
	recorder := manager.Recorder()
	if recorder == nil {
		return nil
	}
	counter := recorder.TrafficCounter(powerreport.TrafficEndpoint, w.Tag())
	attribution := &powerreport.Attribution{Endpoint: w.Tag()}
	return func(inbound bool, firstSize int, total int64) {
		if inbound {
			counter.CountIn(total)
			recorder.Touch(powerreport.DirectionInbound, firstSize, attribution)
		} else {
			counter.CountOut(total)
			recorder.Touch(powerreport.DirectionOutbound, firstSize, attribution)
		}
	}
}
