package device

import (
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

func (d *stackDevice) ListenTCP(local netip.AddrPort) (net.Listener, error) {
	return d.stack.ListenTCP(local)
}

func (d *systemDevice) ListenTCP(local netip.AddrPort) (net.Listener, error) {
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	if d.device == nil {
		return nil, E.New("system device is not ready")
	}
	config := net.ListenConfig{
		Control: control.BindToInterface(d.options.InterfaceFinder, d.interfaceName, -1),
	}
	return config.Listen(d.options.Context, "tcp", local.String())
}
