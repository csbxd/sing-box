//go:build with_tailscale

package tailscale

import (
	"context"
	"net/netip"
	"os"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.DNSTransportWithPreferredDomain = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithConfiguration   = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithEnvironment     = (*DNSTransport)(nil)
)

func RegisterDNSTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.TailscaleDNSServerOptions](registry, C.DNSTypeTailscale, NewDNSTransport)
}

type DNSTransport struct {
	dns.TransportAdapter
	ctx                    context.Context
	endpointTag            string
	acceptDefaultResolvers bool
	acceptSearchDomain     bool
	endpoint               *Endpoint
}

func NewDNSTransport(ctx context.Context, _ log.ContextLogger, tag string, options option.TailscaleDNSServerOptions) (adapter.DNSTransport, error) {
	if options.Endpoint == "" {
		return nil, E.New("missing Tailscale endpoint tag")
	}
	return &DNSTransport{
		TransportAdapter:       dns.NewTransportAdapter(C.DNSTypeTailscale, tag, nil),
		ctx:                    ctx,
		endpointTag:            options.Endpoint,
		acceptDefaultResolvers: options.AcceptDefaultResolvers,
		acceptSearchDomain:     options.AcceptSearchDomain,
	}, nil
}

func (t *DNSTransport) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	endpoints := service.FromContext[adapter.EndpointManager](t.ctx)
	rawEndpoint, loaded := endpoints.Get(t.endpointTag)
	if !loaded {
		return E.New("endpoint not found: ", t.endpointTag)
	}
	endpoint, isTailscale := rawEndpoint.(*Endpoint)
	if !isTailscale {
		return E.New("endpoint is not Tailscale: ", t.endpointTag)
	}
	t.endpoint = endpoint
	return nil
}

func (t *DNSTransport) References() ([]string, []string) {
	return []string{t.endpointTag}, nil
}

func (t *DNSTransport) Reset() {
	t.endpoint.resolver.reset()
}

func (t *DNSTransport) ServerAddresses() []netip.Addr {
	return t.endpoint.resolver.current.Load().addresses
}

func (t *DNSTransport) SearchDomains() []string {
	return t.endpoint.resolver.current.Load().SearchDomains
}

func (t *DNSTransport) Environment() []string {
	return t.endpoint.resolver.current.Load().environment
}

func (t *DNSTransport) PreferredDomain(domain string) bool {
	return t.endpoint.resolver.current.Load().Preferred(domain, t.acceptSearchDomain)
}

func (t *Endpoint) PreferredDomain(_ *adapter.InboundContext, domain string) bool {
	return t.resolver.current.Load().Preferred(domain, true)
}

func (t *DNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	return transport.ExchangeSync(ctx, t, message)
}

func (t *DNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	if len(message.Question) != 1 {
		callback(nil, os.ErrInvalid)
		return
	}
	view := t.endpoint.resolver.current.Load()
	question := message.Question[0]
	if names := view.SearchNames(question.Name, t.acceptSearchDomain); len(names) != 0 {
		transport.ExchangeNames(ctx, names, question, func(name string) transport.AsyncExchanger {
			return func(ctx context.Context, done func(*mDNS.Msg, error)) {
				request := *message
				expanded := question
				expanded.Name = name
				request.Question = []mDNS.Question{expanded}
				view.exchange(ctx, &request, false, done)
			}
		}, callback)
		return
	}
	view.exchange(ctx, message, t.acceptDefaultResolvers, callback)
}

func (v *dnsView) exchange(ctx context.Context, message *mDNS.Msg, allowDefault bool, callback func(*mDNS.Msg, error)) {
	question := message.Question[0]
	result, matched := v.Lookup(question.Name)
	switch {
	case len(result.Addresses) != 0:
		callback(dns.FixedResponse(message.Id, question, result.Addresses, C.DefaultDNSTTL), nil)
		return
	case result.PTR != "":
		response := dns.FixedResponseStatus(message, mDNS.RcodeSuccess)
		if question.Qtype == mDNS.TypePTR {
			response.Answer = []mDNS.RR{&mDNS.PTR{
				Hdr: mDNS.RR_Header{Name: question.Name, Rrtype: mDNS.TypePTR, Class: mDNS.ClassINET, Ttl: C.DefaultDNSTTL},
				Ptr: result.PTR,
			}}
		}
		callback(response, nil)
		return
	case !matched && allowDefault:
		result.Resolvers = v.DefaultResolvers
	}
	if len(result.Resolvers) == 0 {
		callback(dns.FixedResponseStatus(message, mDNS.RcodeNameError), nil)
		return
	}
	exchangers := common.Map(result.Resolvers, func(resolver control.Resolver) transport.AsyncExchanger {
		return func(ctx context.Context, done func(*mDNS.Msg, error)) {
			server := v.servers[resolver.Addr]
			if server == nil {
				done(nil, E.New("unavailable DNS resolver ", resolver.Addr))
				return
			}
			server.ExchangeAsync(ctx, message, done)
		}
	})
	transport.ExchangeSequential(ctx, exchangers, nil, callback)
}
