//go:build with_tailscale

package tailssh

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os/user"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/sshpolicy"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	loginGraceTime       = 120 * time.Second
	delegateFetchTimeout = 30 * time.Minute
	holdDelegateGrace    = delegateFetchTimeout + 5*time.Minute
	ioDrainTimeout       = 30 * time.Second
	revokeFlushTimeout   = 3 * time.Second
)

type terminationError struct {
	message string
}

func (e *terminationError) Error() string {
	return e.message
}

type userLookupFunc func(username string) (*adapter.PlatformUser, error)

type sshConn struct {
	net.Conn
	server     *Server
	authCtx    context.Context
	authCancel context.CancelFunc

	node        *control.Node
	self        *control.Node
	userProfile control.UserProfile
	sshUser     string
	srcIP       netip.Addr
	connID      string
	decision    *sshpolicy.Decision
	action      *control.SSHAction
	localUser   *adapter.PlatformUser

	authCompleted atomic.Bool
	recheckAccess sync.Mutex
	access        sync.Mutex
	sessions      map[*activeSession]struct{}
	graceTimer    *time.Timer
	ruleTimer     *time.Timer
	teardown      bool
	closeOnce     sync.Once
}

type activeSession struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

func (c *sshConn) evaluatePolicy(lookup userLookupFunc, now time.Time) (*sshpolicy.Decision, *adapter.PlatformUser, error) {
	snapshot := c.server.snapshot.Load()
	peer := snapshot.PeerByIP(c.srcIP)
	if peer == nil || peer.ID != c.node.ID || peer.User != c.node.User || peer.UnsignedPeerAPIOnly || snapshot.Network.Self.ID != c.self.ID {
		return nil, nil, E.New("SSH peer identity changed")
	}
	user, lookupErr := lookup(c.sshUser)
	decision, err := sshpolicy.Match(snapshot.Network.SSHPolicy, sshpolicy.Request{
		Self:    snapshot.Network.Self,
		Peer:    peer,
		Profile: snapshot.Network.UserProfiles[peer.User],
		Source:  c.srcIP,
		SSHUser: c.sshUser,
		NonRoot: lookupErr == nil && !isRootUser(user),
	}, now)
	if err != nil || decision.Action.Reject {
		return decision, nil, err
	}
	if decision.LocalUser != c.sshUser {
		user, lookupErr = lookup(decision.LocalUser)
	}
	if lookupErr != nil {
		return nil, nil, E.Cause(lookupErr, "lookup local user ", decision.LocalUser)
	}
	return decision, user, nil
}

func isRootUser(user *adapter.PlatformUser) bool {
	return user.Username == "root" || user.Uid == 0
}

func isUserMissing(err error) bool {
	_, nameMissing := errors.AsType[user.UnknownUserError](err)
	_, uidMissing := errors.AsType[user.UnknownUserIdError](err)
	return nameMissing || uidMissing
}

func (c *sshConn) armLoginGraceLocked(duration time.Duration) {
	if c.graceTimer != nil {
		c.graceTimer.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(duration, func() {
		c.access.Lock()
		if c.authCompleted.Load() || c.graceTimer != timer {
			c.access.Unlock()
			return
		}
		c.graceTimer = nil
		c.access.Unlock()
		c.server.logger.Info("SSH login grace period expired before authentication completed")
		c.close()
	})
	c.graceTimer = timer
}

func (c *sshConn) extendLoginGrace(duration time.Duration) {
	c.access.Lock()
	defer c.access.Unlock()
	c.armLoginGraceLocked(duration)
}

func (c *sshConn) completeAuth() {
	c.access.Lock()
	c.authCompleted.Store(true)
	if c.graceTimer != nil {
		c.graceTimer.Stop()
		c.graceTimer = nil
	}
	c.access.Unlock()
	go c.recheckPolicy(c.server.lookupUser)
}

func (c *sshConn) armRuleExpiryLocked(expires time.Time) {
	if c.ruleTimer != nil {
		c.ruleTimer.Stop()
		c.ruleTimer = nil
	}
	if expires.IsZero() {
		return
	}
	duration := max(time.Until(expires), time.Millisecond)
	c.ruleTimer = time.AfterFunc(duration, func() {
		c.recheckPolicy(c.server.lookupUser)
	})
}

func (c *sshConn) stopTimers() {
	c.access.Lock()
	defer c.access.Unlock()
	c.teardown = true
	if c.graceTimer != nil {
		c.graceTimer.Stop()
		c.graceTimer = nil
	}
	if c.ruleTimer != nil {
		c.ruleTimer.Stop()
		c.ruleTimer = nil
	}
}

func (c *sshConn) close() {
	c.closeOnce.Do(func() {
		c.authCancel()
		c.Conn.Close()
	})
}

func (c *sshConn) attachSession(session *activeSession) bool {
	c.server.access.Lock()
	defer c.server.access.Unlock()
	if c.server.closed {
		return false
	}
	c.access.Lock()
	c.sessions[session] = struct{}{}
	c.access.Unlock()
	return true
}

func (c *sshConn) detachSession(session *activeSession) {
	c.access.Lock()
	delete(c.sessions, session)
	c.access.Unlock()
	close(session.done)
}

func (c *sshConn) revoke(reason error) {
	c.server.logger.Info("revoking SSH access for ", c.userProfile.LoginName, ": ", reason)
	c.access.Lock()
	sessions := slices.Collect(maps.Keys(c.sessions))
	c.access.Unlock()
	for _, session := range sessions {
		session.cancel(&terminationError{message: "Access revoked."})
	}
	ctx, cancel := context.WithTimeout(context.Background(), revokeFlushTimeout)
	defer cancel()
	for _, session := range sessions {
		select {
		case <-session.done:
		case <-ctx.Done():
		}
	}
	c.close()
}

func (c *sshConn) recheckPolicy(lookup userLookupFunc) bool {
	c.recheckAccess.Lock()
	defer c.recheckAccess.Unlock()
	decision, err := c.checkPolicy(lookup)
	if err != nil {
		c.revoke(err)
		return false
	}
	c.access.Lock()
	if !c.teardown {
		c.armRuleExpiryLocked(decision.Expires)
	}
	c.access.Unlock()
	return true
}

func (c *sshConn) latchedUser(string) (*adapter.PlatformUser, error) {
	return c.localUser, nil
}

func (c *sshConn) checkPolicy(lookup userLookupFunc) (*sshpolicy.Decision, error) {
	now := time.Now()
	fresh, user, err := c.evaluatePolicy(func(username string) (*adapter.PlatformUser, error) {
		user, err := lookup(username)
		if err != nil && !isUserMissing(err) && username == c.decision.LocalUser {
			c.server.logger.Warn("SSH policy recheck: lookup local user ", username, ": ", err, ", retaining identity")
			return c.localUser, nil
		}
		return user, err
	}, now)
	if err != nil {
		return nil, err
	}
	err = c.decision.Recheck(c.action, fresh, now)
	if err != nil {
		return nil, err
	}
	if user.Username != c.localUser.Username || user.Uid != c.localUser.Uid || user.Gid != c.localUser.Gid {
		return nil, E.New("local user ", fresh.LocalUser, " identity changed")
	}
	return fresh, nil
}
