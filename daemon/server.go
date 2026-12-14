// Package daemon implements the hardened pam-smartcardd Unix-socket server
// using smartcard-go/daemonkit for socket creation, kernel peer-credential
// verification (SO_PEERCRED / LOCAL_PEERCRED), and secret wiping.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"strconv"
	"sync"
	"time"

	dkipc "github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/daemonkit/memsec"

	"github.com/smartcard-go/pam-smartcard/auth"
	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/ipc"
)

// Server accepts connections from pam_smartcard.so over a hardened Unix domain
// socket and delegates authentication requests to an *auth.Engine.
type Server struct {
	Engine            *auth.Engine
	SocketPath        string
	AllowUserSelfAuth bool
	AuthTimeout       time.Duration
	Logger            *slog.Logger

	// LookupUID resolves a PAM username to its numeric OS UID for
	// AllowUserSelfAuth checks. Defaults to os/user.Lookup.
	LookupUID func(username string) (uint32, error)

	mu      sync.Mutex
	ln      *net.UnixListener
	cleanup func()
	wg      sync.WaitGroup
}

// NewServer constructs a Server configured from cfg and engine.
func NewServer(cfg config.Config, engine *auth.Engine, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	timeout := time.Duration(cfg.AuthTimeout)
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	return &Server{
		Engine:            engine,
		SocketPath:        cfg.SocketPath,
		AllowUserSelfAuth: cfg.AllowUserSelfAuth,
		AuthTimeout:       timeout,
		Logger:            logger,
		LookupUID:         defaultLookupUID,
	}
}

func defaultLookupUID(username string) (uint32, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(uid), nil
}

// Listen binds the hardened Unix domain socket via daemonkit/ipc.ListenUnix.
// When AllowUserSelfAuth is enabled, socket permissions are adjusted to 0666
// (inside a 0755 parent directory) so non-root PAM hosts (e.g. screen lockers)
// can connect while still being strictly restricted to their own UID by
// kernel peer-credential verification.
func (s *Server) Listen() (string, error) {
	ln, cleanup, err := dkipc.ListenUnix(s.SocketPath)
	if err != nil {
		return "", err
	}
	if s.AllowUserSelfAuth {
		// Peer credential checks in authorizePeer still restrict every
		// non-root caller strictly to its own OS UID.
		if err := os.Chmod(s.SocketPath, 0o666); err != nil {
			cleanup()
			return "", fmt.Errorf("daemon: chmod socket for user self-auth: %w", err)
		}
	}
	s.mu.Lock()
	s.ln = ln
	s.cleanup = cleanup
	s.mu.Unlock()
	return s.SocketPath, nil
}

// Serve accepts and handles connections until ctx is canceled. If Listen has
// not been called yet, Serve calls Listen automatically.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		if _, err := s.Listen(); err != nil {
			return err
		}
		s.mu.Lock()
		ln = s.ln
		s.mu.Unlock()
	}

	defer s.Close()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	s.logger().Info("pam-smartcardd listening", "socket", s.SocketPath, "allow_user_self_auth", s.AllowUserSelfAuth)

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			s.logger().Warn("accept unix connection failed", "error", err)
			continue
		}
		s.wg.Add(1)
		go func(c *net.UnixConn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

// Close stops listening, removes the Unix socket, and waits for active handlers.
func (s *Server) Close() {
	s.mu.Lock()
	cleanup := s.cleanup
	s.cleanup = nil
	s.ln = nil
	s.mu.Unlock()
	if cleanup != nil {
		cleanup()
	}
	s.wg.Wait()
}

func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Server) handleConn(parentCtx context.Context, conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()

	timeout := s.AuthTimeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	peer, err := dkipc.ExtractPeer(conn)
	if err != nil {
		s.logger().Warn("rejected connection: peer credentials unavailable", "error", err)
		writeResult(conn, ipc.StatusCredInsufficient, "peer credentials unavailable")
		return
	}

	frame, err := ipc.ReadFrame(conn)
	if err != nil {
		s.logger().Warn("failed to read initial frame", "peer", peer.String(), "error", err)
		return
	}
	if frame.Type != ipc.MsgAuthBegin {
		s.logger().Warn("unexpected initial frame type", "peer", peer.String(), "type", frame.Type)
		writeResult(conn, ipc.StatusServiceErr, "expected AuthBegin frame")
		return
	}

	begin, err := ipc.DecodeAuthBegin(frame.Payload)
	if err != nil {
		s.logger().Warn("invalid AuthBegin payload", "peer", peer.String(), "error", err)
		writeResult(conn, ipc.StatusServiceErr, "malformed AuthBegin frame")
		return
	}

	if err := s.authorizePeer(peer, begin.Username); err != nil {
		s.logger().Warn("unauthorized PAM request rejected",
			"peer", peer.String(),
			"target_user", begin.Username,
			"service", begin.Service,
			"error", err,
		)
		writeResult(conn, ipc.StatusCredInsufficient, err.Error())
		return
	}

	mode, err := config.ParseMode(begin.Mode)
	if err != nil {
		writeResult(conn, ipc.StatusServiceErr, err.Error())
		return
	}

	req := auth.Request{
		Username:    begin.Username,
		Service:     begin.Service,
		RHost:       begin.RHost,
		TTY:         begin.TTY,
		Mode:        mode,
		PINRequired: begin.Flags&ipc.FlagPINRequired != 0,
		NoUserOK:    begin.Flags&ipc.FlagNoUserOK != 0,
		Cue:         begin.Flags&ipc.FlagCue != 0,
		NoInteract:  begin.Flags&ipc.FlagNoInteract != 0,
		Device:      begin.Device,
		Slot:        begin.Slot,
	}

	prompter := &socketPrompter{conn: conn}
	outcome := s.Engine.Authenticate(ctx, req, prompter)

	s.logger().Info("PAM authentication completed",
		"peer", peer.String(),
		"user", begin.Username,
		"service", begin.Service,
		"method", outcome.Method,
		"credential", outcome.CredentialID,
		"status", outcome.Status.String(),
	)

	writeResult(conn, outcome.Status, outcome.Message)
}

func (s *Server) authorizePeer(peer dkipc.PeerCred, targetUsername string) error {
	// Root PAM hosts (sudo, login, sshd, su) and same-UID daemon owners are authorized.
	if peer.UID == 0 || peer.UID == uint32(os.Getuid()) {
		return nil
	}
	if !s.AllowUserSelfAuth {
		return fmt.Errorf("peer uid %d is not authorized (root required)", peer.UID)
	}
	lookup := s.LookupUID
	if lookup == nil {
		lookup = defaultLookupUID
	}
	targetUID, err := lookup(targetUsername)
	if err != nil {
		return fmt.Errorf("cannot verify uid for user %q: %w", targetUsername, err)
	}
	if peer.UID != targetUID {
		return fmt.Errorf("peer uid %d may not authenticate target user %q (uid %d)", peer.UID, targetUsername, targetUID)
	}
	return nil
}

func writeResult(conn net.Conn, status ipc.Status, msg string) {
	payload, err := ipc.EncodeAuthResult(ipc.AuthResult{
		Status:  status,
		Message: msg,
	})
	if err != nil {
		return
	}
	_ = ipc.WriteFrame(conn, ipc.MsgAuthResult, payload)
}

// socketPrompter relays Prompter calls to pam_smartcard.so over the active Unix socket.
type socketPrompter struct {
	conn *net.UnixConn
}

func (p *socketPrompter) roundTrip(ctx context.Context, style ipc.PromptStyle, text string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	payload, err := ipc.EncodePrompt(ipc.Prompt{
		Style: style,
		Text:  text,
	})
	if err != nil {
		return nil, err
	}
	if err := ipc.WriteFrame(p.conn, ipc.MsgPrompt, payload); err != nil {
		return nil, fmt.Errorf("send prompt: %w", err)
	}
	frame, err := ipc.ReadFrame(p.conn)
	if err != nil {
		return nil, fmt.Errorf("read prompt reply: %w", err)
	}
	defer memsec.WipeBytes(frame.Payload)

	if frame.Type != ipc.MsgPromptReply {
		return nil, fmt.Errorf("unexpected frame type %d waiting for PromptReply", frame.Type)
	}
	reply, err := ipc.DecodePromptReply(frame.Payload)
	if err != nil {
		return nil, err
	}
	if reply.ErrCode != 0 {
		reply.Wipe()
		return nil, fmt.Errorf("pam_conv failed with code %d", reply.ErrCode)
	}
	return reply.Response, nil
}

func (p *socketPrompter) PromptSecret(ctx context.Context, prompt string) ([]byte, error) {
	return p.roundTrip(ctx, ipc.PromptEchoOff, prompt)
}

func (p *socketPrompter) Info(ctx context.Context, msg string) error {
	resp, err := p.roundTrip(ctx, ipc.PromptTextInfo, msg)
	memsec.WipeBytes(resp)
	return err
}

func (p *socketPrompter) Error(ctx context.Context, msg string) error {
	resp, err := p.roundTrip(ctx, ipc.PromptErrorMsg, msg)
	memsec.WipeBytes(resp)
	return err
}
