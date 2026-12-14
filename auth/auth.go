// Package auth implements vendor-neutral FIDO2 (CTAP2) and PIV (NIST SP 800-73)
// PAM authentication and credential enrollment logic.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/ipc"
)

// Prompter relays interactive prompts and status notices to the PAM host
// (pam_conv) or CLI terminal.
type Prompter interface {
	// PromptSecret requests a secret (e.g. smartcard/FIDO2 PIN) with echo off.
	// The caller is responsible for wiping the returned byte slice after use.
	PromptSecret(ctx context.Context, prompt string) ([]byte, error)
	// Info sends an informational message (e.g. "Please touch your security key...").
	Info(ctx context.Context, msg string) error
	// Error sends an error notice to the user.
	Error(ctx context.Context, msg string) error
}

// NopPrompter is a non-interactive Prompter that rejects secret prompts and
// ignores informational messages.
type NopPrompter struct{}

// PromptSecret always returns ErrNoInteract.
func (NopPrompter) PromptSecret(context.Context, string) ([]byte, error) {
	return nil, ErrNoInteract
}

// Info does nothing.
func (NopPrompter) Info(context.Context, string) error { return nil }

// Error does nothing.
func (NopPrompter) Error(context.Context, string) error { return nil }

// ErrNoInteract indicates interactive prompting is disabled or unavailable.
var ErrNoInteract = errors.New("auth: interactive prompting disabled")

// FIDO2Provider abstracts FIDO2 CTAP2 hardware discovery and session execution
// so production code uses USB HID / PC/SC NFC while tests can inject ctaptest.
type FIDO2Provider interface {
	Discover(ctx context.Context, transport ctap.TransportKind) ([]ctap.DeviceDescriptor, error)
	WithClient(ctx context.Context, desc ctap.DeviceDescriptor, fn func(*ctap.Client) error) error
}

// HardwareFIDO2Provider uses real USB HID and PC/SC NFC authenticators via ctap.
type HardwareFIDO2Provider struct{}

// Discover lists attached USB HID and/or PC/SC NFC FIDO2 authenticators.
func (HardwareFIDO2Provider) Discover(ctx context.Context, transport ctap.TransportKind) ([]ctap.DeviceDescriptor, error) {
	return ctap.Discover(ctx, ctap.DiscoverOptions{Transport: transport})
}

// WithClient opens desc and runs fn with an initialized *ctap.Client.
func (HardwareFIDO2Provider) WithClient(ctx context.Context, desc ctap.DeviceDescriptor, fn func(*ctap.Client) error) error {
	return ctap.WithDescriptor(ctx, desc, fn)
}

// PIVProvider abstracts PC/SC smartcard reader enumeration and PIV transactions
// so production code uses real PC/SC cards while tests can inject pivtest.
type PIVProvider interface {
	Readers(ctx context.Context) ([]string, error)
	Do(ctx context.Context, reader string, fn func(*piv.Card) error, opts ...piv.Option) error
}

// HardwarePIVProvider uses real PC/SC smartcard readers via pcsc + piv.
type HardwarePIVProvider struct{}

// Readers lists attached PC/SC smartcard reader names.
func (HardwarePIVProvider) Readers(ctx context.Context) ([]string, error) {
	rs, err := pcsc.ReadersContext(ctx)
	if err != nil {
		if errors.Is(err, pcsc.ErrNoReadersAvailable) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out, nil
}

// Do connects to reader, runs a PIV transaction, and closes the connection.
func (HardwarePIVProvider) Do(ctx context.Context, reader string, fn func(*piv.Card) error, opts ...piv.Option) error {
	conn, err := pcsc.Reader(reader).Connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_, err = piv.Do(ctx, conn, func(c *piv.Card) (struct{}, error) {
		return struct{}{}, fn(c)
	}, opts...)
	return err
}

// Request carries all parameters for a single PAM authentication attempt.
type Request struct {
	Username    string
	Service     string
	RHost       string
	TTY         string
	Mode        config.Mode
	PINRequired bool
	NoUserOK    bool
	Cue         bool
	NoInteract  bool
	Device      string
	Slot        string
}

// Outcome is the result of a PAM authentication attempt.
type Outcome struct {
	Status       ipc.Status
	Method       string // "fido2" or "piv" when authenticated
	CredentialID string
	Message      string
}

// Engine executes vendor-neutral FIDO2 and PIV authentication and enrollment.
type Engine struct {
	Config         config.Config
	Store          *config.Store
	FIDO2          FIDO2Provider
	PIV            PIVProvider
	Logger         *slog.Logger
	Now            func() time.Time
	RevocationOpts *pki.RevocationOptions // optional test override for FetchCRL/FetchOCSP
}

// NewEngine constructs an Engine wired with real hardware providers by default.
func NewEngine(cfg config.Config, store *config.Store, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	return &Engine{
		Config: cfg,
		Store:  store,
		FIDO2:  HardwareFIDO2Provider{},
		PIV:    HardwarePIVProvider{},
		Logger: logger,
		Now:    time.Now,
	}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) logger() *slog.Logger {
	if e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

// Authenticate evaluates req against enrolled credentials and attached FIDO2/PIV hardware.
func (e *Engine) Authenticate(ctx context.Context, req Request, prompt Prompter) Outcome {
	if prompt == nil || req.NoInteract {
		prompt = NopPrompter{}
	}
	if err := config.ValidateUsername(req.Username); err != nil {
		return Outcome{Status: ipc.StatusUserUnknown, Message: err.Error()}
	}

	mode := req.Mode
	if mode == "" {
		mode = e.Config.Mode
	}
	if mode == "" {
		mode = config.ModeAny
	}

	rec, err := e.Store.LoadUser(req.Username)
	if err != nil && !errors.Is(err, config.ErrNotFound) {
		return Outcome{Status: ipc.StatusServiceErr, Message: fmt.Sprintf("load user record: %v", err)}
	}

	hasFIDO2 := rec != nil && len(rec.FIDO2) > 0
	hasPIV := (rec != nil && len(rec.PIV) > 0) || e.Config.PIV.MapFromCert

	switch mode {
	case config.ModeFIDO2:
		if !hasFIDO2 {
			return noUserOutcome(req.NoUserOK, fmt.Sprintf("no FIDO2 credentials enrolled for %s", req.Username))
		}
		return e.authenticateFIDO2(ctx, req, rec, prompt)

	case config.ModePIV:
		if !hasPIV {
			return noUserOutcome(req.NoUserOK, fmt.Sprintf("no PIV credentials enrolled for %s", req.Username))
		}
		return e.authenticatePIV(ctx, req, rec, prompt)

	case config.ModeAny:
		if !hasFIDO2 && !hasPIV {
			return noUserOutcome(req.NoUserOK, fmt.Sprintf("no smartcard credentials enrolled for %s", req.Username))
		}
		var lastOutcome Outcome
		tried := false
		if hasFIDO2 {
			res := e.authenticateFIDO2(ctx, req, rec, prompt)
			if res.Status == ipc.StatusSuccess {
				return res
			}
			lastOutcome = res
			tried = true
			// If FIDO2 was explicitly attempted on an attached token and failed
			// authentication (e.g. bad PIN, counter rollback, user rejected)
			// and PIV isn't even configured, return immediately.
			if !hasPIV {
				return res
			}
		}
		if hasPIV {
			res := e.authenticatePIV(ctx, req, rec, prompt)
			if res.Status == ipc.StatusSuccess {
				return res
			}
			if !tried || lastOutcome.Status == ipc.StatusAuthInfoUnavail {
				return res
			}
			// Prefer AuthErr over AuthInfoUnavail so real failures aren't masked.
			if res.Status != ipc.StatusAuthInfoUnavail {
				return res
			}
			return lastOutcome
		}
		return lastOutcome

	default:
		return Outcome{Status: ipc.StatusServiceErr, Message: fmt.Sprintf("unsupported auth mode %q", mode)}
	}
}

func noUserOutcome(noUserOK bool, msg string) Outcome {
	if noUserOK {
		return Outcome{Status: ipc.StatusIgnore, Message: msg}
	}
	return Outcome{Status: ipc.StatusUserUnknown, Message: msg}
}
