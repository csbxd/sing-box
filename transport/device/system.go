package device

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/kernelports"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type systemDevice struct {
	baseDevice
	stateAccess   sync.RWMutex
	options       Options
	dialer        N.Dialer
	device        tun.Tun
	writeBatch    func([]*buf.Buffer) error
	ports         *kernelports.Pool
	readLoopDone  chan struct{}
	interfaceName string
	reconfiguring bool
	inet4Address  netip.Addr
	inet6Address  netip.Addr
	closed        bool
}

func newSystemDevice(options Options) *systemDevice {
	inet4Address, inet6Address := firstAddresses(options.Configuration.Address)
	return &systemDevice{
		baseDevice:   baseDevice{writeOutbound: options.WriteOutbound},
		options:      options,
		inet4Address: inet4Address,
		inet6Address: inet6Address,
	}
}

func (d *systemDevice) Start() error {
	d.stateAccess.Lock()
	defer d.stateAccess.Unlock()
	err := d.startLocked()
	if err != nil {
		return err
	}
	ports, err := kernelports.New()
	if err != nil {
		d.options.Logger.Warn(E.Cause(err, "reserve selector ports"))
	}
	d.ports = ports
	return nil
}

func (d *systemDevice) startLocked() error {
	if d.closed {
		return net.ErrClosed
	}
	if d.device != nil {
		return nil
	}
	tunOptions := d.buildTunOptions()
	tunInterface, err := OpenTun(&tunOptions, d.options.NamePrefix, d.interfaceName)
	if err != nil {
		return err
	}
	err = tunOptions.InterfaceFinder.Update()
	if err != nil {
		tunInterface.Close()
		return E.Cause(err, "update network interfaces")
	}
	interfaceDialer, err := dialer.NewDefault(d.options.Context, option.DialerOptions{
		AbstractDialerOptions: option.AbstractDialerOptions{
			BindInterface:      tunOptions.Name,
			UDPFragmentDefault: true,
		},
	})
	if err != nil {
		tunInterface.Close()
		return err
	}
	err = tunInterface.Start()
	if err != nil {
		tunInterface.Close()
		return err
	}
	d.device = tunInterface
	d.writeBatch = systemWriter(tunInterface)
	d.dialer = interfaceDialer
	d.interfaceName = tunOptions.Name
	d.options.Logger.Info("started at ", tunOptions.Name)
	readLoopDone := make(chan struct{})
	d.readLoopDone = readLoopDone
	mtu := int(d.options.MTU)
	go func() {
		d.readLoop(tunInterface, mtu)
		close(readLoopDone)
	}()
	return nil
}

func (d *systemDevice) buildTunOptions() tun.Options {
	networkManager := service.FromContext[adapter.NetworkManager](d.options.Context)
	inet4Addresses, inet6Addresses := splitPrefixes(d.options.Configuration.Address)
	inet4Routes, inet6Routes := splitPrefixes(d.options.Configuration.Routes)
	var inet4Gateway, inet6Gateway netip.Addr
	for _, gateway := range d.options.Configuration.Gateway {
		if gateway.Is4() {
			inet4Gateway = gateway
		} else {
			inet6Gateway = gateway
		}
	}
	return tun.Options{
		Name:                 d.options.Name,
		Inet4Address:         inet4Addresses,
		Inet6Address:         inet6Addresses,
		MTU:                  d.options.MTU,
		GSO:                  true,
		InterfaceScope:       true,
		InterfaceRoute:       d.options.InterfaceRoute,
		Inet4RouteAddress:    inet4Routes,
		Inet6RouteAddress:    inet6Routes,
		Inet4Gateway:         inet4Gateway,
		Inet6Gateway:         inet6Gateway,
		DNSMode:              tun.DNSModeDisabled,
		InterfaceMonitor:     networkManager.InterfaceMonitor(),
		NetworkMonitor:       networkManager.NetworkMonitor(),
		InterfaceFinder:      networkManager.InterfaceFinder(),
		Logger:               d.options.Logger,
		EXP_DisableDNSHijack: true,
	}
}

func (d *systemDevice) readLoop(tunInterface tun.Tun, mtu int) {
	linuxTUN, isLinuxTUN := tunInterface.(tun.LinuxTUN)
	if isLinuxTUN && linuxTUN.BatchSize() > 1 {
		d.readLoopLinux(linuxTUN, linuxTUN.BatchSize(), mtu)
		return
	}
	darwinTUN, isDarwinTUN := tunInterface.(tun.DarwinTUN)
	if isDarwinTUN {
		d.readLoopDarwin(darwinTUN)
		return
	}
	frontHeadroom := max(tun.PacketOffset, d.options.PacketFrontHeadroom)
	packetSize := frontHeadroom + mtu + d.options.PacketRearHeadroom
	for {
		packet := buf.NewSize(packetSize)
		packet.Resize(frontHeadroom-tun.PacketOffset, 0)
		readN, err := tunInterface.Read(packet.FreeBytes()[:tun.PacketOffset+mtu])
		if err != nil {
			packet.Release()
			if E.IsClosed(err) {
				return
			}
			d.options.Logger.Error(E.Cause(err, "read packet"))
			return
		}
		if readN <= tun.PacketOffset {
			packet.Release()
			continue
		}
		packet.Resize(frontHeadroom, readN-tun.PacketOffset)
		if d.blockIPv6Enabled() && header.IPVersion(packet.Bytes()) == header.IPv6Version {
			packet.Release()
			continue
		}
		err = d.writeOutbound([]*buf.Buffer{packet})
		if err != nil {
			d.options.Logger.Debug(E.Cause(err, "write packet"))
		}
	}
}

func (d *systemDevice) readLoopLinux(tunInterface tun.LinuxTUN, batchSize int, mtu int) {
	frontHeadroom := d.options.PacketFrontHeadroom
	packetSize := frontHeadroom + mtu + d.options.PacketRearHeadroom
	packetBuffers := make([]*buf.Buffer, batchSize)
	readBuffers := make([][]byte, batchSize)
	packetSizes := make([]int, batchSize)
	outboundBuffers := make([]*buf.Buffer, 0, batchSize)
	for i := range packetBuffers {
		packetBuffers[i] = buf.NewSize(packetSize)
	}
	defer buf.ReleaseMulti(packetBuffers)
	for {
		for i, packetBuffer := range packetBuffers {
			packetBuffer.Reset()
			packetBuffer.Resize(frontHeadroom, 0)
			readBuffers[i] = packetBuffer.FreeBytes()[:mtu]
		}
		packetCount, readErr := tunInterface.BatchRead(readBuffers, 0, packetSizes)
		blockIPv6 := d.blockIPv6Enabled()
		for i := range packetCount {
			packetBuffers[i].Truncate(packetSizes[i])
			if blockIPv6 && header.IPVersion(packetBuffers[i].Bytes()) == header.IPv6Version {
				continue
			}
			outboundBuffers = append(outboundBuffers, packetBuffers[i])
			packetBuffers[i] = buf.NewSize(packetSize)
		}
		if len(outboundBuffers) > 0 {
			writeErr := d.writeOutbound(outboundBuffers)
			if writeErr != nil {
				d.options.Logger.Debug(E.Cause(writeErr, "write packet batch"))
			}
			clear(outboundBuffers)
			outboundBuffers = outboundBuffers[:0]
		}
		if readErr != nil {
			if E.IsClosed(readErr) {
				return
			}
			d.options.Logger.Error(E.Cause(readErr, "batch read packet"))
			return
		}
	}
}

func (d *systemDevice) readLoopDarwin(tunInterface tun.DarwinTUN) {
	frontHeadroom := d.options.PacketFrontHeadroom
	rearHeadroom := d.options.PacketRearHeadroom
	for {
		packetBuffers, readErr := tunInterface.BatchRead(frontHeadroom, rearHeadroom)
		outboundBuffers := packetBuffers[:0]
		blockIPv6 := d.blockIPv6Enabled()
		for _, packetBuffer := range packetBuffers {
			if packetBuffer.IsEmpty() {
				packetBuffer.Release()
				continue
			}
			if blockIPv6 && header.IPVersion(packetBuffer.Bytes()) == header.IPv6Version {
				packetBuffer.Release()
				continue
			}
			outboundBuffers = append(outboundBuffers, packetBuffer)
		}
		if len(outboundBuffers) > 0 {
			writeErr := d.writeOutbound(outboundBuffers)
			if writeErr != nil {
				d.options.Logger.Debug(E.Cause(writeErr, "write packet batch"))
			}
		}
		if readErr != nil {
			if E.IsClosed(readErr) || E.IsMulti(readErr, syscall.EBADF) {
				return
			}
			d.options.Logger.Error(E.Cause(readErr, "batch read packet"))
			return
		}
	}
}

func (d *systemDevice) UpdateConfiguration(configuration Configuration) error {
	d.stateAccess.Lock()
	defer d.stateAccess.Unlock()
	previous := d.options.Configuration
	previousMTU := d.options.MTU
	if configuration.MTU != 0 {
		d.options.MTU = configuration.MTU
	}
	d.options.Configuration = configuration
	d.inet4Address, d.inet6Address = firstAddresses(configuration.Address)
	if d.device == nil {
		if d.interfaceName != "" {
			return d.startLocked()
		}
		return nil
	}
	if previousMTU != d.options.MTU {
		d.stopLocked()
		return d.startLocked()
	}
	if slices.Equal(previous.Address, configuration.Address) && slices.Equal(previous.Routes, configuration.Routes) && slices.Equal(previous.Gateway, configuration.Gateway) {
		return nil
	}
	tunOptions := d.buildTunOptions()
	tunOptions.Name = d.interfaceName
	err := d.device.UpdateOptions(tunOptions)
	if err != nil {
		return E.Cause(E.Errors(err, d.stopLocked()), "update tunnel configuration")
	}
	return nil
}

func (d *systemDevice) stopLocked() error {
	oldDevice := d.device
	readLoopDone := d.readLoopDone
	d.device = nil
	d.writeBatch = nil
	d.reconfiguring = true
	d.stateAccess.Unlock()
	err := oldDevice.Close()
	<-readLoopDone
	d.stateAccess.Lock()
	d.reconfiguring = false
	return err
}

func (d *systemDevice) blockIPv6Enabled() bool {
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	return d.options.Configuration.BlockIPv6
}

func (d *systemDevice) writeBuffers(packetBuffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(packetBuffers)
	d.stateAccess.RLock()
	write := d.writeBatch
	reconfiguring := d.reconfiguring
	d.stateAccess.RUnlock()
	if write == nil {
		if reconfiguring {
			return nil
		}
		return E.New("system device is not ready")
	}
	return write(packetBuffers)
}

func systemWriter(tunInterface tun.Tun) func([]*buf.Buffer) error {
	switch device := tunInterface.(type) {
	case tun.LinuxTUN:
		headroom := device.FrontHeadroom()
		return func(buffers []*buf.Buffer) error {
			packets := common.Map(buffers, func(buffer *buf.Buffer) []byte {
				buffer.ExtendHeader(headroom)
				return buffer.Bytes()
			})
			_, err := device.BatchWrite(packets, headroom)
			return err
		}
	case tun.DarwinTUN:
		return device.BatchWrite
	default:
		return func(buffers []*buf.Buffer) error {
			for _, buffer := range buffers {
				if tun.PacketOffset > 0 {
					version := header.IPVersion(buffer.Bytes())
					tun.PacketFillHeader(buffer.ExtendHeader(tun.PacketOffset), version)
				}
				_, err := device.Write(buffer.Bytes())
				if err != nil {
					return err
				}
			}
			return nil
		}
	}
}

func (d *systemDevice) interfaceDialer(destination M.Socksaddr) (N.Dialer, error) {
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid non-IP destination")
	}
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	if d.device == nil {
		return nil, E.New("system device is not ready")
	}
	return d.dialer, nil
}

func (d *systemDevice) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	interfaceDialer, err := d.interfaceDialer(destination)
	if err != nil {
		return nil, err
	}
	return interfaceDialer.DialContext(ctx, network, destination)
}

func (d *systemDevice) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	interfaceDialer, err := d.interfaceDialer(destination)
	if err != nil {
		return nil, err
	}
	return interfaceDialer.ListenPacket(ctx, destination)
}

func (d *systemDevice) PortAddresses() (netip.Addr, netip.Addr) {
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	return d.inet4Address, d.inet6Address
}

func (d *systemDevice) PortMTU() uint32 {
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	return d.options.MTU
}

func (d *systemDevice) UpstreamPort() any {
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	if d.ports == nil {
		return nil
	}
	return d.ports
}

func (d *systemDevice) Close() error {
	d.stateAccess.Lock()
	defer d.stateAccess.Unlock()
	d.closed = true
	var err error
	if d.device != nil {
		err = d.stopLocked()
	}
	if d.ports != nil {
		err = E.Errors(err, d.ports.Close())
		d.ports = nil
	}
	return err
}

func (d *systemDevice) configurationAddresses() []netip.Prefix {
	d.stateAccess.RLock()
	defer d.stateAccess.RUnlock()
	return d.options.Configuration.Address
}
