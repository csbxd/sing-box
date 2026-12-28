package sd

import (
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// ValidateOptions checks discovery/bootstrap dependencies before any network request.
func ValidateOptions(options option.Options) error {
	if options.ServiceDiscovery == nil {
		return nil
	}
	graph := make(map[string][]string)
	parameterized := make(map[string]bool)
	addReference := func(node string, reference option.OutboundReference) {
		if reference.Tag != "" {
			graph[node] = append(graph[node], "outbound/"+reference.Tag)
		}
		// Discovery must not assume a derived outbound shares the base's dependency graph.
		// Keep existing tag-only bootstraps supported and fail closed for reachable parameters.
		if len(reference.Parameters) != 0 {
			parameterized[node] = true
		}
	}
	var roots []string
	addDialer := func(node string, dialer option.DialerOptions) {
		addReference(node, dialer.Detour)
		if dialer.ServiceDiscovery != nil {
			graph[node] = append(graph[node], "sd/"+dialer.ServiceDiscovery.Server)
		}
		if dialer.DomainResolver != nil && dialer.DomainResolver.Server != "" {
			graph[node] = append(graph[node], "dns/"+dialer.DomainResolver.Server)
		}
	}
	addOptions := func(node string, raw any) {
		graph[node] = nil
		if wrapper, ok := raw.(option.DialerOptionsWrapper); ok {
			dialOptions := wrapper.TakeDialerOptions()
			addDialer(node, dialOptions)
			if server, ok := raw.(option.ServerOptionsWrapper); ok && strings.HasPrefix(node, "outbound/") && server.TakeServerOptions().ServerIsDomain() && dialOptions.ServiceDiscovery == nil && dialOptions.DomainResolver == nil && options.Route != nil && options.Route.DefaultDomainResolver != nil {
				graph[node] = append(graph[node], "dns/"+options.Route.DefaultDomainResolver.Server)
			}
		}
	}
	tagOrIndex := func(tag string, index int) string {
		if tag != "" {
			return tag
		}
		return strconv.Itoa(index)
	}
	for i, outbound := range options.Outbounds {
		node := "outbound/" + tagOrIndex(outbound.Tag, i)
		addOptions(node, outbound.Options)
		var members []option.OutboundReference
		switch group := outbound.Options.(type) {
		case *option.SelectorOutboundOptions:
			members = group.Outbounds
		case *option.URLTestOutboundOptions:
			members = group.Outbounds
		}
		for _, reference := range members {
			addReference(node, reference)
		}
	}
	for i, endpoint := range options.Endpoints {
		node := "outbound/" + tagOrIndex(endpoint.Tag, i)
		addOptions(node, endpoint.Options)
		if netbird, ok := endpoint.Options.(*option.NetBirdEndpointOptions); ok {
			for _, dialerOptions := range []*option.DialerOptions{netbird.RelayDialer, netbird.WireGuardDialer} {
				if dialerOptions != nil {
					addDialer(node, *dialerOptions)
				}
			}
		}
	}
	if options.DNS != nil {
		for i, server := range options.DNS.Servers {
			node := "dns/" + tagOrIndex(server.Tag, i)
			addOptions(node, server.Options)
			if netbird, ok := server.Options.(*option.NetBirdDNSServerOptions); ok {
				graph[node] = append(graph[node], "outbound/"+netbird.Endpoint)
			}
		}
	}
	for _, server := range options.ServiceDiscovery.Servers {
		node := "sd/" + server.Tag
		if _, exists := graph[node]; exists || server.Tag == "" {
			return E.New("sd: empty or duplicate tag: ", server.Tag)
		}
		graph[node] = nil
		addDialer(node, server.DialerOptions)
		roots = append(roots, node)
	}
	state := make(map[string]uint8)
	var visit func(string, []string) error
	visit = func(node string, path []string) error {
		if state[node] == 1 {
			return E.New("circular sd dependency: ", strings.Join(append(path, node), " -> "))
		}
		if state[node] == 2 {
			return nil
		}
		edges, exists := graph[node]
		if !exists {
			return E.New("sd dependency not found: ", node)
		}
		if parameterized[node] {
			return E.New("parameterized outbound references are not supported in sd bootstrap dependencies: ", node)
		}
		state[node] = 1
		for _, edge := range edges {
			if err := visit(edge, append(path, node)); err != nil {
				return err
			}
		}
		state[node] = 2
		return nil
	}
	for _, root := range roots {
		if err := visit(root, nil); err != nil {
			return err
		}
	}
	return nil
}
