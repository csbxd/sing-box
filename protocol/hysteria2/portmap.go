package hysteria2

import (
	"context"
	"slices"
	"time"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/hysteria2/realm"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

func newPortMappingOptions(ctx context.Context, options *option.Hysteria2RealmPortMapping, dialerOptions option.DialerOptions) (*realm.PortMappingOptions, error) {
	mappingDialer, err := dialer.NewDefault(ctx, dialerOptions)
	if err != nil {
		return nil, E.Cause(err, "create realm port mapping dialer")
	}
	return &realm.PortMappingOptions{
		Timeout:  time.Duration(options.Timeout),
		Lifetime: time.Duration(options.Lifetime),
		Interfaces: func(ctx context.Context) ([]control.Interface, *control.Interface, error) {
			finder, monitor, err := mappingDialer.InterfaceFinder(ctx)
			if err != nil {
				return nil, nil, err
			}
			bindInterface := mappingDialer.BindInterface()
			var preferred *control.Interface
			if monitor != nil {
				if bindInterface != "" && slices.Contains(monitor.MyInterfaces(), bindInterface) {
					return nil, nil, E.New("cannot map ports on local TUN interface ", bindInterface)
				}
				preferred = monitor.DefaultInterface()
			}
			interfaces, err := tun.ExternalInterfaces(finder, monitor, bindInterface)
			return interfaces, preferred, err
		},
		GatewayAddresses: mappingDialer.GatewayAddresses,
		BindDialer:       mappingDialer.Bind,
	}, nil
}
