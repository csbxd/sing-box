//go:build with_tailscale

package tailscale

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	dnsOutbound "github.com/sagernet/sing-box/protocol/dns"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

func (r *dnsResolver) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(*mDNS.Msg, error)) {
	options.Transport = &r.system
	r.endpoint.dnsRouter.ExchangeAsync(ctx, message, options, callback)
}

func (t *Endpoint) serveDNSConnection(conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if err := N.ReportConnHandshakeSuccess(conn, conn); err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	metadata := t.metadata(source, destination)
	metadata.Network = N.NetworkTCP
	metadata.Protocol = C.ProtocolDNS
	err := dnsOutbound.NewDNSConnection(log.ContextWithNewID(t.resolver.ctx), t.resolver, conn, metadata)
	conn.Close()
	if onClose != nil {
		onClose(err)
	}
}

func (t *Endpoint) serveDNSPacket(payload []byte, source, destination M.Socksaddr, writer N.PacketWriter) {
	var message mDNS.Msg
	if err := message.Unpack(payload); err != nil {
		t.logger.Error(E.Cause(err, "unpack MagicDNS query"))
		return
	}
	metadata := t.metadata(source, destination)
	metadata.Network = N.NetworkUDP
	metadata.Protocol = C.ProtocolDNS
	ctx := log.ContextWithNewID(t.resolver.ctx)
	dnsOutbound.ExchangePacket(ctx, t.resolver, &message, writer, metadata, func(err error) {
		if !E.IsClosedOrCanceled(err) {
			t.logger.ErrorContext(ctx, E.Cause(err, "process MagicDNS query"))
		}
	})
}
