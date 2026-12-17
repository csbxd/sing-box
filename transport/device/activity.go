package device

import (
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

type Activity struct {
	idle          atomic.Bool
	networkPaused atomic.Bool
}

func (a *Activity) Watch(scope *adapter.Scope, log logger.Logger, update func()) {
	WatchNetworkPause(scope, func(paused bool) {
		if a.networkPaused.Swap(paused) != paused {
			if paused {
				log.Debug("network paused")
			} else {
				log.Debug("network resumed")
			}
		}
		update()
	})
}

func (a *Activity) SetIdle(idle bool) {
	a.idle.Store(idle)
}

func (a *Activity) Suspended() bool {
	return a.idle.Load() || a.networkPaused.Load()
}

func WatchNetworkPause(scope *adapter.Scope, setPaused func(bool)) {
	ctx := scope.Context()
	manager := service.FromContext[pause.Manager](ctx)
	var access sync.Mutex
	update := func() {
		access.Lock()
		defer access.Unlock()
		if ctx.Err() == nil {
			setPaused(manager.IsNetworkPaused())
		}
	}
	callback := manager.RegisterCallback(func(event int) {
		switch event {
		case pause.EventNetworkPause, pause.EventNetworkWake:
			go update()
		}
	})
	scope.Add(func() error {
		manager.UnregisterCallback(callback)
		access.Lock()
		access.Unlock()
		return nil
	})
	if manager.IsNetworkPaused() {
		update()
	}
}
