//go:build with_tailscale

package tailssh

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	gliderssh "github.com/sagernet/gliderssh"
	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/recording"
	E "github.com/sagernet/sing/common/exceptions"
)

func newConnID() string {
	random := make([]byte, 5)
	rand.Read(random)
	return fmt.Sprintf("ssh-conn-%s-%02x", time.Now().UTC().Format("20060102T150405"), random)
}

func (s *Server) startSessionRecording(sessionCtx context.Context, cancel context.CancelCauseFunc, session gliderssh.Session, conn *sshConn) (*sessionRecording, error) {
	recorderList, onFailure := conn.decision.Recording(conn.action)
	if len(recorderList) == 0 {
		return nil, nil
	}
	pty, _, _ := session.Pty()
	header := recording.Header{
		Width:        pty.Window.Width,
		Height:       pty.Window.Height,
		Command:      cmp.Or(session.Subsystem(), session.RawCommand()),
		Env:          map[string]string{"TERM": cmp.Or(pty.Term, "xterm-256color")},
		SSHUser:      conn.sshUser,
		LocalUser:    conn.localUser.Username,
		SrcNode:      strings.TrimSuffix(conn.node.Name, "."),
		SrcNodeID:    conn.node.StableID,
		SrcNodeTags:  conn.node.Tags,
		ConnectionID: conn.connID,
	}
	if len(conn.node.Tags) == 0 {
		header.SrcNodeUser = conn.userProfile.LoginName
		header.SrcNodeUserID = conn.node.User
	}
	upload, attempts, err := recording.Start(s.serverCtx, s.dialer, recorderList, header)
	if err != nil {
		if onFailure != nil && onFailure.RejectSessionWithMessage != "" {
			s.logger.Error("recording: rejecting session: ", err)
			io.WriteString(session.Stderr(), onFailure.RejectSessionWithMessage+"\r\n")
			session.Exit(254)
			s.notifyRecordingFailure(conn, onFailure, control.SSHSessionRecordingRejected, attempts)
			return nil, err
		}
		s.logger.Warn("recording: continuing without recording: ", err)
		s.notifyRecordingFailure(conn, onFailure, control.SSHSessionRecordingFailed, attempts)
		return nil, nil
	}
	go func() {
		uploadErr := <-upload.Done
		if uploadErr == nil {
			select {
			case <-sessionCtx.Done():
				s.logger.Debug("recording: finished uploading recording")
				return
			default:
				uploadErr = E.New("recording upload ended before the SSH session")
			}
		}
		attempts[len(attempts)-1].FailureMessage = uploadErr.Error()
		if onFailure != nil && onFailure.TerminateSessionWithMessage != "" {
			s.logger.Error("recording: terminating session: ", uploadErr)
			cancel(&terminationError{message: onFailure.TerminateSessionWithMessage})
			s.notifyRecordingFailure(conn, onFailure, control.SSHSessionRecordingTerminated, attempts)
			return
		}
		s.logger.Warn("recording: continuing without recording: ", uploadErr)
		s.notifyRecordingFailure(conn, onFailure, control.SSHSessionRecordingFailed, attempts)
	}()

	return &sessionRecording{
		Session:      upload,
		failOpen:     onFailure == nil || onFailure.TerminateSessionWithMessage == "",
		metadataOnly: session.Subsystem() != "",
	}, nil
}

func (s *Server) notifyRecordingFailure(conn *sshConn, action *control.SSHRecorderFailureAction, eventType control.SSHEventType, attempts []control.SSHRecordingAttempt) {
	if action == nil || action.NotifyURL == "" {
		return
	}
	ctx, cancel := context.WithTimeout(s.serverCtx, 30*time.Second)
	defer cancel()
	err := s.client.ReportSSHEvent(ctx, action.NotifyURL, control.SSHEvent{
		EventType:         eventType,
		ConnectionID:      conn.connID,
		NodeKey:           conn.self.Key,
		SrcNode:           conn.node.ID,
		SSHUser:           conn.sshUser,
		LocalUser:         conn.localUser.Username,
		RecordingAttempts: attempts,
	})
	if err != nil {
		s.logger.Warn("report recording failure: ", err)
	}
}

type sessionRecording struct {
	*recording.Session
	access       sync.Mutex
	failOpen     bool
	metadataOnly bool
}

func (r *sessionRecording) writer(target io.Writer) io.Writer {
	if r == nil || r.metadataOnly {
		return target
	}
	return &loggingWriter{recording: r, target: target}
}

type loggingWriter struct {
	recording *sessionRecording
	target    io.Writer
}

func (w *loggingWriter) Write(p []byte) (int, error) {
	if w.recording != nil {
		w.recording.access.Lock()
		_, err := w.recording.Write(p)
		w.recording.access.Unlock()
		if err != nil {
			if !w.recording.failOpen {
				return 0, err
			}
			w.recording = nil
		}
	}
	return w.target.Write(p)
}
