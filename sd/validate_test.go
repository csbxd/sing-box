package sd

import (
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestDiscoveryDependencies(t *testing.T) {
	for _, name := range []string{"valid", "missing bootstrap", "missing detour", "circular detour", "circular bootstrap", "duplicate tag", "parameterized detour", "unrelated parameterized detour", "netbird detour cycle", "netbird valid"} {
		t.Run(name, func(t *testing.T) {
			cf := cloudflareOptions()
			bootstrap := &option.RemoteDNSServerOptions{DNSServerAddressOptions: option.DNSServerAddressOptions{Server: "1.1.1.1"}}
			node := &option.TrojanOutboundOptions{DialerOptions: option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{ServiceDiscovery: &option.ServiceDiscoveryQueryOptions{Server: "cf"}}}}
			config := option.Options{
				ServiceDiscovery: &option.ServiceDiscoveryOptions{Servers: []option.ServiceDiscoveryServerOptions{cf}},
				DNS:              &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{Servers: []option.DNSServerOptions{{Type: "udp", Tag: "bootstrap", Options: bootstrap}}}},
				Outbounds:        []option.Outbound{{Type: "trojan", Tag: "node", Options: node}},
			}
			switch name {
			case "missing bootstrap":
				config.DNS = nil
			case "missing detour":
				config.ServiceDiscovery.Servers[0].Detour = option.OutboundReference{Tag: "missing"}
			case "circular detour":
				config.ServiceDiscovery.Servers[0].Detour = option.OutboundReference{Tag: "node"}
			case "circular bootstrap":
				bootstrap.Detour = option.OutboundReference{Tag: "node"}
			case "duplicate tag":
				config.ServiceDiscovery.Servers = append(config.ServiceDiscovery.Servers, cf)
			case "parameterized detour":
				config.ServiceDiscovery.Servers[0].Detour = option.OutboundReference{Tag: "node", Parameters: []byte(`{"test":true}`)}
			case "unrelated parameterized detour":
				node.Detour = option.OutboundReference{Tag: "node", Parameters: []byte(`{"test":true}`)}
			case "netbird detour cycle", "netbird valid":
				netbird := &option.NetBirdEndpointOptions{OnDemand: true}
				config.Endpoints = []option.Endpoint{{Type: "netbird", Tag: "nb", Options: netbird}}
				config.DNS.Servers[0].Options = &option.NetBirdDNSServerOptions{Endpoint: "nb"}
				if name == "netbird detour cycle" {
					netbird.RelayDialer = &option.DialerOptions{Detour: option.OutboundReference{Tag: "node"}}
				}
			}
			err := ValidateOptions(config)
			if name == "valid" || name == "unrelated parameterized detour" || name == "netbird valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
