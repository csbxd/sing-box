//go:build with_tailscale

package tailssh

import (
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gliderssh "github.com/sagernet/gliderssh"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/pkg/sftp"
	gossh "golang.org/x/crypto/ssh"
)

type sshConnContextKey struct{}

type Options struct {
	Client         *tailscale.Client
	Dialer         N.Dialer
	StateDirectory string
	Platform       adapter.PlatformInterface
	Logger         logger.ContextLogger
	SSH            option.TailscaleSSHServerOptions
}

type Server struct {
	client            *tailscale.Client
	snapshot          atomic.Pointer[tailscale.Snapshot]
	dialer            N.Dialer
	platformInterface adapter.PlatformInterface
	logger            logger.ContextLogger
	server            *gliderssh.Server
	backend           shellBackend

	HostKey           string
	disableSFTP       bool
	disableForwarding bool

	serverCtx    context.Context
	serverCancel context.CancelFunc

	access sync.Mutex
	closed bool
	conns  map[*sshConn]struct{}
	shells map[shellSession]struct{}
}

func New(ctx context.Context, options Options) (*Server, error) {
	s := &Server{
		client:            options.Client,
		dialer:            options.Dialer,
		platformInterface: options.Platform,
		logger:            options.Logger,
		disableSFTP:       options.SSH.DisableSFTP,
		disableForwarding: options.SSH.DisableForwarding,
		conns:             make(map[*sshConn]struct{}),
		shells:            make(map[shellSession]struct{}),
	}
	hostSigner, err := s.loadOrGenerateHostKey(ctx, options.StateDirectory)
	if err != nil {
		return nil, err
	}
	s.HostKey = strings.TrimSpace(string(gossh.MarshalAuthorizedKey(hostSigner.PublicKey())))
	s.serverCtx, s.serverCancel = context.WithCancel(ctx)
	s.backend = selectShellBackend(options.Platform)
	fwdHandler := &gliderssh.ForwardedTCPHandler{}
	unixFwdHandler := &gliderssh.ForwardedUnixHandler{}
	sshServer := &gliderssh.Server{
		Version: "sing-box",
		ConnCallback: func(ctx gliderssh.Context, conn net.Conn) net.Conn {
			ctx.SetValue(sshConnContextKey{}, conn)
			return conn
		},
		ServerConfigCallback: s.serverConfig,
		Handler:              s.handleSession,
		SubsystemHandlers: map[string]gliderssh.SubsystemHandler{
			"sftp": s.handleSession,
		},
		ChannelHandlers: map[string]gliderssh.ChannelHandler{
			"direct-tcpip":                   gliderssh.DirectTCPIPHandler,
			"direct-streamlocal@openssh.com": gliderssh.DirectStreamLocalHandler,
		},
		RequestHandlers: map[string]gliderssh.RequestHandler{
			"tcpip-forward":                          fwdHandler.HandleSSHRequest,
			"cancel-tcpip-forward":                   fwdHandler.HandleSSHRequest,
			"streamlocal-forward@openssh.com":        unixFwdHandler.HandleSSHRequest,
			"cancel-streamlocal-forward@openssh.com": unixFwdHandler.HandleSSHRequest,
		},
		LocalPortForwardingCallback:   s.allowLocalForward,
		ReversePortForwardingCallback: s.allowReverseForward,
	}
	if options.SSH.DisablePTY {
		sshServer.PtyCallback = func(ctx gliderssh.Context, pty gliderssh.Pty) bool {
			return false
		}
	}
	if !s.disableForwarding {
		sshServer.LocalUnixForwardingCallback = s.allowLocalUnixForward
		sshServer.ReverseUnixForwardingCallback = s.allowReverseUnixForward
	}
	maps.Copy(sshServer.RequestHandlers, gliderssh.DefaultRequestHandlers)
	maps.Copy(sshServer.ChannelHandlers, gliderssh.DefaultChannelHandlers)
	maps.Copy(sshServer.SubsystemHandlers, gliderssh.DefaultSubsystemHandlers)
	sshServer.AddHostKey(hostSigner)
	s.server = sshServer
	return s, nil
}

func (s *Server) loadOrGenerateHostKey(ctx context.Context, stateDirectory string) (gossh.Signer, error) {
	if s.platformInterface != nil {
		keyData, err := s.platformInterface.ReadSystemSSHHostKey()
		if err == nil {
			signer, parseErr := gossh.ParsePrivateKey(keyData)
			if parseErr == nil {
				s.logger.Debug("loaded SSH host key via platform")
				return signer, nil
			}
			s.logger.Warn("failed to parse SSH host key from platform: ", parseErr)
		}
	}
	if isPrivilegedUser() {
		systemKey := systemHostKeyPath()
		if systemKey != "" {
			keyData, err := filemanager.ReadFile(ctx, systemKey)
			if err == nil {
				signer, parseErr := gossh.ParsePrivateKey(keyData)
				if parseErr == nil {
					s.logger.Debug("loaded SSH host key from ", systemKey)
					return signer, nil
				}
				s.logger.Warn("failed to parse system SSH host key: ", parseErr)
			}
		}
	}
	keyPath := filepath.Join(stateDirectory, "ssh_host_ed25519_key")
	keyData, err := filemanager.ReadFile(ctx, keyPath)
	if err == nil {
		signer, parseErr := gossh.ParsePrivateKey(keyData)
		if parseErr == nil {
			s.logger.Debug("loaded SSH host key from ", keyPath)
			return signer, nil
		}
		s.logger.Warn("failed to parse SSH host key, regenerating: ", parseErr)
	}
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	keyBytes, err := gossh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		return nil, err
	}
	pemData := pem.EncodeToMemory(keyBytes)
	err = filemanager.WriteFile(ctx, keyPath, pemData, 0o600)
	if err != nil {
		return nil, err
	}
	s.logger.Info("generated SSH host key at ", keyPath)
	return gossh.NewSignerFromKey(privateKey)
}

func (s *Server) Close() error {
	s.serverCancel()
	s.access.Lock()
	s.closed = true
	for conn := range s.conns {
		conn.close()
	}
	for shell := range s.shells {
		shell.Kill()
	}
	s.access.Unlock()
	err := s.server.Close()
	return E.Errors(err, s.backend.Close())
}

func (s *Server) HandleConn(netConn net.Conn) {
	snapshot := s.snapshot.Load()
	source := M.AddrFromNet(netConn.RemoteAddr())
	peer := snapshot.PeerByIP(source)
	if peer == nil || peer.UnsignedPeerAPIOnly || snapshot.Network.SSHPolicy == nil {
		netConn.Close()
		return
	}
	authCtx, authCancel := context.WithCancel(s.serverCtx)
	defer authCancel()
	conn := &sshConn{
		Conn:        netConn,
		server:      s,
		authCtx:     authCtx,
		authCancel:  authCancel,
		srcIP:       source,
		node:        peer,
		self:        snapshot.Network.Self,
		userProfile: snapshot.Network.UserProfiles[peer.User],
		sessions:    make(map[*activeSession]struct{}),
	}
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		netConn.Close()
		return
	}
	s.conns[conn] = struct{}{}
	s.access.Unlock()
	conn.access.Lock()
	conn.armLoginGraceLocked(loginGraceTime)
	conn.access.Unlock()
	s.server.HandleConn(conn)
	conn.stopTimers()
	s.access.Lock()
	delete(s.conns, conn)
	s.access.Unlock()
}

func (s *Server) serverConfig(ctx gliderssh.Context) *gossh.ServerConfig {
	conn := s.connFromContext(ctx)
	var preAuthConn gossh.ServerPreAuthConn
	config := &gossh.ServerConfig{
		AuthLogCallback: func(_ gossh.ConnMetadata, _ string, err error) {
			if err == nil {
				conn.completeAuth()
			}
		},
		PreAuthConnCallback: func(conn gossh.ServerPreAuthConn) {
			preAuthConn = conn
		},
		NoClientAuthCallback: func(metadata gossh.ConnMetadata) (*gossh.Permissions, error) {
			return s.authenticate(conn, preAuthConn, metadata)
		},
		PasswordCallback: func(metadata gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			return s.authenticate(conn, preAuthConn, metadata)
		},
		PublicKeyCallback: func(metadata gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			return s.authenticate(conn, preAuthConn, metadata)
		},
	}
	return config
}

func (s *Server) authenticate(conn *sshConn, preAuthConn gossh.ServerPreAuthConn, metadata gossh.ConnMetadata) (*gossh.Permissions, error) {
	if conn.action != nil {
		return &gossh.Permissions{}, nil
	}
	conn.sshUser = metadata.User()
	decision, user, err := conn.evaluatePolicy(s.lookupUser, time.Now())
	if err != nil {
		s.logger.Info("SSH auth rejected for ", conn.userProfile.LoginName, " -> ", conn.sshUser, ": ", err)
		return nil, &gossh.PartialSuccessError{}
	}
	conn.decision = decision
	conn.localUser = user
	action := decision.Action
	for hops := 0; ; hops++ {
		if action.Message != "" {
			err = preAuthConn.SendAuthBanner(action.Message)
			if err != nil {
				s.logger.Info("SSH auth: send banner: ", err)
				return nil, &gossh.PartialSuccessError{}
			}
		}
		if action.Reject {
			s.logger.Info("SSH auth rejected for ", conn.userProfile.LoginName, " -> ", conn.sshUser)
			return nil, &gossh.PartialSuccessError{}
		}
		if action.HoldAndDelegate == "" {
			break
		}
		if hops >= 10 {
			s.logger.Info("SSH auth rejected: hold-and-delegate chain too long")
			return nil, &gossh.PartialSuccessError{}
		}
		conn.extendLoginGrace(holdDelegateGrace)
		action, err = s.holdAndDelegate(conn, action)
		if err != nil {
			s.logger.Info("SSH auth rejected for ", conn.userProfile.LoginName, ": ", err)
			return nil, &gossh.PartialSuccessError{}
		}
	}
	if !action.Accept {
		s.logger.Info("SSH auth rejected for ", conn.userProfile.LoginName, " -> ", conn.sshUser)
		return nil, &gossh.PartialSuccessError{}
	}
	conn.connID = newConnID()
	conn.action = action
	s.logger.Info("SSH auth accepted: ", conn.userProfile.LoginName, " -> ", conn.localUser.Username)
	return &gossh.Permissions{}, nil
}

func (s *Server) holdAndDelegate(conn *sshConn, action *control.SSHAction) (*control.SSHAction, error) {
	replacer := strings.NewReplacer(
		"$SRC_NODE_IP", url.QueryEscape(conn.srcIP.String()),
		"$SRC_NODE_ID", fmt.Sprint(conn.node.ID),
		"$DST_NODE_IP", url.QueryEscape(M.AddrFromNet(conn.LocalAddr()).String()),
		"$DST_NODE_ID", fmt.Sprint(conn.self.ID),
		"$SSH_USER", url.QueryEscape(conn.sshUser),
		"$LOCAL_USER", url.QueryEscape(conn.decision.LocalUser),
	)
	delegateURL := replacer.Replace(action.HoldAndDelegate)
	ctx, cancel := context.WithTimeout(conn.authCtx, delegateFetchTimeout)
	defer cancel()
	for {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}
		newAction, err := s.client.SSHAction(ctx, delegateURL)
		if err == nil {
			return newAction, nil
		}
		s.logger.Warn("hold and delegate: ", err)
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (s *Server) connFromContext(ctx context.Context) *sshConn {
	return ctx.Value(sshConnContextKey{}).(*sshConn)
}

func (s *Server) handleSession(session gliderssh.Session) {
	conn := s.connFromContext(session.Context())
	_, err := conn.checkPolicy(s.lookupUser)
	if err != nil {
		io.WriteString(session.Stderr(), "tailscale: access revoked\r\n")
		session.Exit(255)
		conn.revoke(err)
		return
	}
	ctx, cancel := context.WithCancelCause(session.Context())
	defer cancel(nil)
	active := &activeSession{cancel: cancel, done: make(chan struct{})}
	if !conn.attachSession(active) {
		session.Exit(255)
		return
	}
	defer conn.detachSession(active)
	if conn.action.SessionDuration != 0 {
		timer := time.AfterFunc(conn.action.SessionDuration, func() {
			cancel(&terminationError{message: "Session duration exceeded."})
		})
		defer timer.Stop()
	}
	subsystem := session.Subsystem()
	if subsystem == "sftp" {
		s.handleSFTP(ctx, cancel, session, conn)
		return
	}
	if subsystem != "" {
		fmt.Fprintf(session.Stderr(), "unsupported subsystem: %s\r\n", subsystem)
		session.Exit(1)
		return
	}
	localUser := conn.localUser
	err = verifyShellIdentity(s.platformInterface, localUser)
	if err != nil {
		s.logger.Warn("shell rejected for ", localUser.Username, ": ", err)
		fmt.Fprintf(session.Stderr(), "%s\r\n", err)
		session.Exit(1)
		return
	}
	var agentSocketPath string
	if conn.action.AllowAgentForwarding && !s.disableForwarding && gliderssh.AgentRequested(session) {
		agentListener, err := newAgentListener(localUser)
		if err == nil {
			defer agentListener.Close()
			agentSocketPath = agentListener.Addr().String()
			go gliderssh.ForwardAgentConnections(agentListener, session)
		} else {
			s.logger.Warn("create agent listener: ", err)
		}
	}
	env := s.buildEnvironment(session, conn)
	if agentSocketPath != "" {
		env = append(env, "SSH_AUTH_SOCK="+agentSocketPath)
	}
	ptyReq, winCh, isPty := session.Pty()
	session.DisablePTYEmulation()
	command := session.RawCommand()
	var term string
	var rows, cols, widthPixels, heightPixels uint16
	if isPty {
		term = ptyReq.Term
		rows = clampWindowDimension(ptyReq.Window.Height)
		cols = clampWindowDimension(ptyReq.Window.Width)
		widthPixels = clampWindowDimension(ptyReq.Window.WidthPixels)
		heightPixels = clampWindowDimension(ptyReq.Window.HeightPixels)
	}
	rec, err := s.startSessionRecording(ctx, cancel, session, conn)
	if err != nil {
		return
	}
	if rec != nil {
		defer rec.Close()
		defer cancel(nil)
	}
	shellSession, err := s.openShell(shellRequest{
		User:         localUser,
		Command:      command,
		Env:          env,
		Term:         term,
		Rows:         rows,
		Cols:         cols,
		WidthPixels:  widthPixels,
		HeightPixels: heightPixels,
	})
	if err != nil {
		s.logger.Error("failed to open shell session: ", err)
		fmt.Fprintf(session.Stderr(), "failed to open shell: %s\r\n", err)
		session.Exit(1)
		return
	}
	var shellAccess sync.Mutex
	shellAlive := true
	// Buffer to gliderssh's maxSigBufSize so the goroutine it spawns to replay
	// buffered signals (one unconditional blocking send per signal) can never wedge
	// if this connection ends before the drain goroutine consumes them all.
	sigCh := make(chan gliderssh.Signal, 128)
	session.Signals(sigCh)
	// gliderssh delivers signals synchronously from its single per-session request
	// loop while holding the session lock; an undrained sigCh blocks that loop and
	// deadlocks Exit, which needs the same lock. Drain for the whole connection
	// lifetime; sigCh is never closed by gliderssh, so stop on the connection context.
	go func() {
		for {
			select {
			case <-session.Context().Done():
				return
			case sig := <-sigCh:
				sysSig := sshSignalToSyscall(sig)
				if sysSig == 0 {
					continue
				}
				shellAccess.Lock()
				if shellAlive {
					shellSession.Signal(sysSig)
				}
				shellAccess.Unlock()
			}
		}
	}()
	if isPty && winCh != nil {
		go func() {
			for win := range winCh {
				shellAccess.Lock()
				if shellAlive {
					shellSession.Resize(
						clampWindowDimension(win.Height),
						clampWindowDimension(win.Width),
						clampWindowDimension(win.WidthPixels),
						clampWindowDimension(win.HeightPixels),
					)
				}
				shellAccess.Unlock()
			}
		}()
	}
	s.pumpSession(ctx, session, shellSession, rec)
	// Mark the shell closed under shellAccess so the drain goroutines never touch it
	// after Close (Windows process-handle use-after-close, pty fd resize race), then
	// close. The goroutines keep draining their gliderssh-owned channels until the
	// request loop ends (winCh close) and the connection closes (session context done).
	shellAccess.Lock()
	shellAlive = false
	s.closeShell(shellSession)
	shellAccess.Unlock()
}

func (s *Server) openShell(request shellRequest) (shellSession, error) {
	if s.platformInterface == nil {
		s.access.Lock()
		defer s.access.Unlock()
	}
	if err := s.serverCtx.Err(); err != nil {
		return nil, err
	}
	shell, err := s.backend.OpenSession(request)
	if err != nil {
		return nil, err
	}
	if s.platformInterface != nil {
		s.access.Lock()
		if s.closed {
			s.access.Unlock()
			shell.Kill()
			shell.Close()
			return nil, net.ErrClosed
		}
		defer s.access.Unlock()
	}
	s.shells[shell] = struct{}{}
	return shell, nil
}

func (s *Server) closeShell(shell shellSession) {
	s.access.Lock()
	delete(s.shells, shell)
	s.access.Unlock()
	shell.Close()
}

// pumpSession copies between the SSH channel and the backend session. It signals
// stdin EOF to the child (without killing it) when the client closes its input,
// and waits for all output to drain before reporting the exit status, because
// gliderssh closes the channel immediately after Exit returns.
func (s *Server) pumpSession(ctx context.Context, session gliderssh.Session, shell shellSession, rec *sessionRecording) {
	go func() {
		io.Copy(shell, session)
		shell.CloseWrite()
	}()
	outputDone := make(chan struct{})
	go func() {
		var output sync.WaitGroup
		if stderr := shell.Stderr(); stderr != nil {
			output.Go(func() {
				io.Copy(rec.writer(session.Stderr()), stderr)
			})
		}
		io.Copy(rec.writer(session), shell)
		output.Wait()
		close(outputDone)
	}()
	exitCh := make(chan uint32, 1)
	go func() {
		exitStatus, err := shell.Wait()
		if err != nil {
			s.logger.Error("wait session: ", err)
			exitStatus = 1
		}
		exitCh <- exitStatus
	}()
	select {
	case <-ctx.Done():
		termErr, isTermination := errors.AsType[*terminationError](context.Cause(ctx))
		if isTermination {
			io.WriteString(session.Stderr(), "\r\n\r\n"+termErr.message+"\r\n\r\n")
		}
		session.Exit(130)
	case exitStatus := <-exitCh:
		select {
		case <-outputDone:
		case <-ctx.Done():
		case <-time.After(ioDrainTimeout):
			s.logger.Debug("session output did not drain within ", ioDrainTimeout)
		}
		session.Exit(int(exitStatus))
	}
}

func (s *Server) handleSFTP(ctx context.Context, cancel context.CancelCauseFunc, session gliderssh.Session, conn *sshConn) {
	if s.disableSFTP {
		fmt.Fprint(session.Stderr(), "SFTP is disabled.\r\n")
		session.Exit(1)
		return
	}
	rec, err := s.startSessionRecording(ctx, cancel, session, conn)
	if err != nil {
		return
	}
	if rec != nil {
		defer rec.Close()
		defer cancel(nil)
	}
	localUser := conn.localUser
	sftpPath, err := lookupSFTPServer(s.platformInterface)
	if err != nil {
		match, matchErr := requestedUserMatchesProcess(localUser)
		if matchErr != nil {
			s.logger.Warn("builtin sftp rejected for ", localUser.Username, ": ", matchErr)
			fmt.Fprint(session.Stderr(), "SFTP unavailable: builtin server cannot impersonate a different local user.\r\n")
			session.Exit(1)
			return
		}
		if !match {
			s.logger.Warn("builtin sftp rejected for ", localUser.Username, ": running process identity differs from requested user")
			fmt.Fprint(session.Stderr(), "SFTP unavailable: builtin server cannot impersonate a different local user.\r\n")
			session.Exit(1)
			return
		}
		s.logger.Debug("sftp-server not found, using builtin: ", err)
		s.serveBuiltinSFTP(ctx, session, localUser)
		return
	}
	err = verifyShellIdentity(s.platformInterface, localUser)
	if err != nil {
		s.logger.Warn("sftp rejected for ", localUser.Username, ": ", err)
		fmt.Fprintf(session.Stderr(), "%s\r\n", err)
		session.Exit(1)
		return
	}
	env := s.buildEnvironment(session, conn)
	sftpSession, err := s.openShell(shellRequest{
		User:    localUser,
		Command: sftpCommand(sftpPath, localUser.Shell),
		Env:     env,
	})
	if err != nil {
		s.logger.Error("failed to start sftp-server: ", err)
		fmt.Fprintf(session.Stderr(), "failed to start SFTP: %s\r\n", err)
		session.Exit(1)
		return
	}
	s.pumpSession(ctx, session, sftpSession, nil)
	s.closeShell(sftpSession)
}

func (s *Server) serveBuiltinSFTP(ctx context.Context, session gliderssh.Session, user *adapter.PlatformUser) {
	// The builtin server runs in-process with no chroot/jail; WithServerWorkingDirectory
	// only sets a default for relative paths, so absolute paths are unconfined. The
	// caller only reaches here when the target user matches the process identity, so
	// this grants no access beyond what the running process already has.
	var opts []sftp.ServerOption
	if user != nil && user.HomeDir != "" {
		opts = append(opts, sftp.WithServerWorkingDirectory(user.HomeDir))
	}
	server, err := sftp.NewServer(session, opts...)
	if err != nil {
		s.logger.Error("create builtin sftp server: ", err)
		fmt.Fprintf(session.Stderr(), "failed to start SFTP: %s\r\n", err)
		session.Exit(1)
		return
	}
	defer server.Close()
	stop := context.AfterFunc(ctx, func() {
		session.Close()
	})
	defer stop()
	err = server.Serve()
	if err != nil && !errors.Is(err, io.EOF) {
		s.logger.Error("builtin sftp serve: ", err)
		session.Exit(1)
		return
	}
	session.Exit(0)
}

func (s *Server) buildEnvironment(session gliderssh.Session, conn *sshConn) []string {
	localUser := conn.localUser
	env := []string{
		"USER=" + localUser.Username,
		"LOGNAME=" + localUser.Username,
		"HOME=" + localUser.HomeDir,
		"SHELL=" + localUser.Shell,
	}
	defaultPath := defaultPathEnv(s.platformInterface)
	if defaultPath != "" {
		env = append(env, "PATH="+defaultPath)
	}
	env = append(env, platformEnvironment(localUser)...)
	remoteAddr := session.RemoteAddr()
	localAddr := session.LocalAddr()
	if remoteAddr != nil && localAddr != nil {
		remoteHost, remotePort, _ := net.SplitHostPort(remoteAddr.String())
		localHost, localPort, _ := net.SplitHostPort(localAddr.String())
		env = append(env,
			"SSH_CLIENT="+remoteHost+" "+remotePort+" "+localPort,
			"SSH_CONNECTION="+remoteHost+" "+remotePort+" "+localHost+" "+localPort,
		)
	}
	ptyReq, _, isPty := session.Pty()
	if isPty {
		env = append(env, "TERM="+ptyReq.Term)
	}
	for _, clientEnv := range session.Environ() {
		// TERM is already set authoritatively from the PTY request above; skip a
		// client-sent duplicate that would otherwise override it.
		if isPty && strings.HasPrefix(clientEnv, "TERM=") {
			continue
		}
		if acceptClientEnv(clientEnv, conn.decision) {
			env = append(env, clientEnv)
		}
	}
	return env
}

// clampWindowDimension maps a client-supplied terminal dimension into uint16 without
// the wraparound a bare cast causes (e.g. 65536 -> 0, a zero-size terminal): values
// outside the range saturate instead.
func clampWindowDimension(value int) uint16 {
	if value < 0 {
		return 0
	}
	if value > 0xffff {
		return 0xffff
	}
	return uint16(value)
}

func (s *Server) allowLocalForward(ctx gliderssh.Context, destinationHost string, destinationPort uint32) bool {
	if s.disableForwarding {
		return false
	}
	conn := s.connFromContext(ctx)
	return conn.action.AllowLocalPortForwarding && conn.recheckPolicy(conn.latchedUser)
}

func (s *Server) allowReverseForward(ctx gliderssh.Context, bindHost string, bindPort uint32) bool {
	if s.disableForwarding {
		return false
	}
	conn := s.connFromContext(ctx)
	if !conn.action.AllowRemotePortForwarding || !conn.recheckPolicy(conn.latchedUser) {
		return false
	}
	if bindHost != "localhost" {
		bindAddr, err := netip.ParseAddr(bindHost)
		if err != nil || !bindAddr.IsLoopback() {
			s.logger.Info("SSH reverse port forward rejected: binding to non-loopback address ", bindHost, " is not permitted")
			return false
		}
	}
	if bindPort != 0 && bindPort < 1024 && privilegedPortRestricted(conn.localUser) {
		s.logger.Info("SSH reverse port forward rejected: binding privileged port ", bindPort, " as ", conn.localUser.Username, " is not permitted")
		return false
	}
	return true
}

func (s *Server) allowLocalUnixForward(ctx gliderssh.Context, socketPath string) (net.Conn, error) {
	if s.disableForwarding {
		return nil, gliderssh.ErrRejected
	}
	conn := s.connFromContext(ctx)
	if !conn.action.AllowLocalPortForwarding || !conn.recheckPolicy(conn.latchedUser) {
		return nil, gliderssh.ErrRejected
	}
	opts := gliderssh.UnixForwardingOptions{
		AllowedDirectories: userSocketDirectories(conn.localUser),
	}
	return gliderssh.NewLocalUnixForwardingCallback(opts)(ctx, socketPath)
}

func (s *Server) allowReverseUnixForward(ctx gliderssh.Context, socketPath string) (net.Listener, error) {
	if s.disableForwarding {
		return nil, gliderssh.ErrRejected
	}
	conn := s.connFromContext(ctx)
	if !conn.action.AllowRemotePortForwarding || !conn.recheckPolicy(conn.latchedUser) {
		return nil, gliderssh.ErrRejected
	}
	opts := gliderssh.UnixForwardingOptions{
		AllowedDirectories: userSocketDirectories(conn.localUser),
		BindUnlink:         true,
	}
	listener, err := gliderssh.NewReverseUnixForwardingCallback(opts)(ctx, socketPath)
	if err != nil {
		return nil, err
	}
	err = chownUserSocket(listener, conn.localUser)
	if err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func (s *Server) UpdatePolicy(snapshot *tailscale.Snapshot) {
	previous := s.snapshot.Swap(snapshot)
	if previous == nil || previous.Network == snapshot.Network {
		return
	}
	s.access.Lock()
	conns := slices.Collect(maps.Keys(s.conns))
	s.access.Unlock()
	for _, conn := range conns {
		if conn.authCompleted.Load() {
			go conn.recheckPolicy(s.lookupUser)
		}
	}
}
