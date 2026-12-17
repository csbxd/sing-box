//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
)

func (t *Endpoint) exchangePeerDNS(ctx context.Context, source netip.AddrPort, query *mDNS.Msg) *mDNS.Msg {
	ctx = adapter.WithContext(log.ContextWithNewID(ctx), &adapter.InboundContext{
		Inbound:     t.Tag(),
		InboundType: t.Type(),
		Source:      M.SocksaddrFromNetIP(source),
	})
	response, err := t.dnsRouter.Exchange(ctx, query, adapter.DNSQueryOptions{})
	if err == nil {
		return response
	}
	if R.IsRejected(err) {
		return dns.FixedResponseStatus(query, mDNS.RcodeRefused)
	}
	if !E.IsClosedOrCanceled(err) {
		t.logger.ErrorContext(ctx, E.Cause(err, "process peer DNS query"))
	}
	return dns.FixedResponseStatus(query, mDNS.RcodeServerFailure)
}
