package device

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ Device = (*systemStackDevice)(nil)

type systemStackDevice struct {
	*systemDevice
	stackDevice  *stackDevice
	stackStarted bool
}

func newSystemStackDevice(options Options) (*systemStackDevice, error) {
	stackDevice, err := newStackDevice(options)
	if err != nil {
		return nil, err
	}
	device := &systemStackDevice{
		systemDevice: newSystemDevice(options),
		stackDevice:  stackDevice,
	}
	if options.InterceptPacket != nil {
		device.systemDevice.writeOutbound = func(buffers []*buf.Buffer) error {
			return splitPackets(buffers, func(packet []byte) bool {
				return options.InterceptPacket(packet, true)
			}, stackDevice.memoryTun.WriteBuffers, options.WriteOutbound)
		}
		stackDevice.writeOutbound = func(buffers []*buf.Buffer) error {
			addresses := device.systemDevice.configurationAddresses()
			return splitPackets(buffers, func(packet []byte) bool {
				destination := tun.PacketDestination(packet)
				return slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool {
					return prefix.Addr() == destination
				})
			}, device.systemDevice.writeBuffers, options.WriteOutbound)
		}
	}
	return device, nil
}

func (d *systemStackDevice) Start() error {
	if !d.stackStarted {
		err := d.stackDevice.Start()
		if err != nil {
			return err
		}
		d.stackStarted = true
	}
	return d.systemDevice.Start()
}

func (d *systemStackDevice) UpdateConfiguration(configuration Configuration) error {
	err := d.systemDevice.UpdateConfiguration(configuration)
	if err != nil {
		return err
	}
	return d.stackDevice.UpdateConfiguration(configuration)
}

func (d *systemStackDevice) IsLocalAddress(address netip.Addr) bool {
	return d.stackDevice.IsLocalAddress(address)
}

func (d *systemStackDevice) PathMTU(destination netip.Addr) uint32 {
	return d.stackDevice.memoryTun.PathMTU(destination)
}

func (d *systemStackDevice) WritePackets(packets [][]byte) error {
	return d.stackDevice.WritePackets(packets)
}

func (d *systemStackDevice) WriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	return d.systemDevice.processInboundBuffers(packetBuffers, func(unconsumedBuffers []*buf.Buffer) error {
		return d.writeInbound(unconsumedBuffers, d.stackDevice.memoryTun.WriteBuffers)
	})
}

func (d *systemStackDevice) WaitWriteInboundBuffers(packetBuffers []*buf.Buffer) error {
	return d.systemDevice.processInboundBuffers(packetBuffers, func(unconsumedBuffers []*buf.Buffer) error {
		return d.writeInbound(unconsumedBuffers, d.stackDevice.memoryTun.WaitWriteBuffers)
	})
}

func (d *systemStackDevice) writeInbound(buffers []*buf.Buffer, writeStack PacketWriter) error {
	addresses := d.systemDevice.configurationAddresses()
	interceptPacket := d.options.InterceptPacket
	return splitPackets(buffers, func(packet []byte) bool {
		destination := tun.PacketDestination(packet)
		if !slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool {
			return prefix.Contains(destination)
		}) {
			return false
		}
		return interceptPacket == nil || !interceptPacket(packet, false)
	}, d.systemDevice.writeBuffers, writeStack)
}

func splitPackets(buffers []*buf.Buffer, match func([]byte) bool, matched, other PacketWriter) error {
	var writeErr error
	var selected bool
	var write PacketWriter
	start := 0
	for i, packet := range buffers {
		current := match(packet.Bytes())
		if i > 0 && current == selected {
			continue
		}
		if i > 0 {
			writeErr = E.Errors(writeErr, write(buffers[start:i]))
		}
		start = i
		selected = current
		if selected {
			write = matched
		} else {
			write = other
		}
	}
	if start < len(buffers) {
		writeErr = E.Errors(writeErr, write(buffers[start:]))
	}
	return writeErr
}

func (d *systemStackDevice) NewOutboundQueue(handler func(packetBuffers []*buf.Buffer)) *tun.OutboundQueue {
	return d.stackDevice.NewOutboundQueue(handler)
}

func (d *systemStackDevice) Close() error {
	return E.Errors(d.stackDevice.Close(), d.systemDevice.Close())
}
