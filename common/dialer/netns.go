package dialer

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

type namespaceMonitor struct {
	*control.DefaultInterfaceFinder
	ctx          context.Context
	manager      adapter.NetworkNamespaceManager
	name         string
	logger       log.ContextLogger
	access       sync.Mutex
	users        int
	cancel       context.CancelFunc
	monitor      tun.DefaultInterfaceMonitor
	callbacks    list.List[tun.DefaultInterfaceUpdateCallback]
	myInterfaces []string
}

func newNamespaceMonitor(ctx context.Context, manager adapter.NetworkNamespaceManager, name string, err error) *namespaceMonitor {
	logger := log.StdLogger()
	if factory := service.FromContext[log.Factory](ctx); factory != nil {
		logger = factory.NewLogger("netns")
	}
	logger.Warn(E.Cause(err, "create interface monitor for network namespace ", name))
	return &namespaceMonitor{
		DefaultInterfaceFinder: control.NewInterfaceFinder(func() ([]control.Interface, error) {
			return listener.ListenNetworkNamespace(ctx, name, control.Interfaces)
		}),
		ctx:     ctx,
		manager: manager,
		name:    name,
		logger:  logger,
	}
}

func (m *namespaceMonitor) Start() error {
	m.access.Lock()
	defer m.access.Unlock()
	m.users++
	if m.users == 1 {
		ctx, cancel := context.WithCancel(m.ctx)
		m.cancel = cancel
		go m.retry(ctx)
	}
	return nil
}

func (m *namespaceMonitor) Close() error {
	m.access.Lock()
	defer m.access.Unlock()
	m.users--
	if m.users == 0 {
		m.cancel()
		m.monitor = nil
	}
	return nil
}

func (m *namespaceMonitor) retry(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
		finder, monitor, err := m.manager.InterfaceFinder(m.name)
		if err != nil {
			m.logger.Trace(E.Cause(err, "create interface monitor for network namespace ", m.name))
			continue
		}
		m.access.Lock()
		if ctx.Err() != nil {
			m.access.Unlock()
			return
		}
		m.monitor = monitor
		m.access.Unlock()
		interfaces := finder.RegisterInterfaceUpdateCallback(m.UpdateInterfaces)
		defaultInterface := monitor.RegisterCallback(m.notify)
		m.UpdateInterfaces(finder.Interfaces())
		if iif := monitor.DefaultInterface(); iif != nil {
			m.notify(iif, 0)
		}
		context.AfterFunc(ctx, func() {
			monitor.UnregisterCallback(defaultInterface)
			finder.UnregisterInterfaceUpdateCallback(interfaces)
		})
		return
	}
}

func (m *namespaceMonitor) RegisterInterfaceUpdateCallback(callback control.InterfaceUpdateCallback) *list.Element[control.InterfaceUpdateCallback] {
	element := m.DefaultInterfaceFinder.RegisterInterfaceUpdateCallback(callback)
	m.Start()
	return element
}

func (m *namespaceMonitor) UnregisterInterfaceUpdateCallback(element *list.Element[control.InterfaceUpdateCallback]) {
	m.DefaultInterfaceFinder.UnregisterInterfaceUpdateCallback(element)
	m.Close()
}

func (m *namespaceMonitor) RegisterCallback(callback tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.access.Lock()
	element := m.callbacks.PushBack(callback)
	m.access.Unlock()
	m.Start()
	return element
}

func (m *namespaceMonitor) UnregisterCallback(element *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.access.Lock()
	m.callbacks.Remove(element)
	m.access.Unlock()
	m.Close()
}

func (m *namespaceMonitor) notify(iif *control.Interface, flags int) {
	m.access.Lock()
	callbacks := m.callbacks.Array()
	m.access.Unlock()
	for _, callback := range callbacks {
		callback(iif, flags)
	}
}

func (m *namespaceMonitor) DefaultInterface() *control.Interface {
	m.access.Lock()
	defer m.access.Unlock()
	if m.monitor == nil {
		return nil
	}
	return m.monitor.DefaultInterface()
}

func (m *namespaceMonitor) RegisterMyInterface(name string) {
	m.access.Lock()
	defer m.access.Unlock()
	if !slices.Contains(m.myInterfaces, name) {
		m.myInterfaces = append(m.myInterfaces, name)
	}
}

func (m *namespaceMonitor) MyInterfaces() []string {
	m.access.Lock()
	defer m.access.Unlock()
	return m.myInterfaces
}

func (m *namespaceMonitor) OverrideAndroidVPN() bool { return false }

func (m *namespaceMonitor) AndroidVPNEnabled() bool { return false }
