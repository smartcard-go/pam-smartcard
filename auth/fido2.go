package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/daemonkit/memsec"

	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/ipc"
)

// EnrollFIDO2Options configures FIDO2 credential enrollment.
type EnrollFIDO2Options struct {
	Username    string
	RPID        string
	Label       string
	Device      string
	Transport   ctap.TransportKind
	Algorithm   int  // 0 = default preference (EdDSA, ES256, ES384)
	Resident    bool // request discoverable credential (rk=true)
	PINRequired bool
}

// EnrollFIDO2 creates a new FIDO2 credential on an attached CTAP2 authenticator
// and persists it in the user's credential store.
func (e *Engine) EnrollFIDO2(ctx context.Context, opts EnrollFIDO2Options, prompt Prompter) (config.FIDO2Credential, error) {
	if prompt == nil {
		prompt = NopPrompter{}
	}
	if err := config.ValidateUsername(opts.Username); err != nil {
		return config.FIDO2Credential{}, err
	}
	if e.FIDO2 == nil {
		return config.FIDO2Credential{}, errors.New("fido2: provider not configured")
	}
	rpID := strings.TrimSpace(opts.RPID)
	if rpID == "" {
		rpID = e.Config.FIDO2.RPID
	}
	if rpID == "" {
		rpID = config.DefaultRPID()
	}
	transport := opts.Transport
	if transport == "" {
		transport = ctap.TransportKind(e.Config.FIDO2.Transport)
	}
	devs, err := e.FIDO2.Discover(ctx, transport)
	if err != nil {
		return config.FIDO2Credential{}, fmt.Errorf("fido2: discover authenticators: %w", err)
	}
	desc, err := ctap.SelectDevice(devs, opts.Device)
	if err != nil {
		return config.FIDO2Credential{}, fmt.Errorf("fido2: select authenticator: %w", err)
	}

	var enrolled config.FIDO2Credential
	err = e.FIDO2.WithClient(ctx, desc, func(c *ctap.Client) error {
		info, err := c.GetInfo(ctx)
		if err != nil {
			return fmt.Errorf("fido2: getInfo: %w", err)
		}

		needUV := opts.PINRequired || opts.Resident || info.Options["alwaysUv"] || info.Options["clientPin"]
		var pinTok *ctap.PINToken
		if needUV {
			tok, err := acquireFIDO2AuthToken(ctx, c, info, ctap.PermMakeCredential, rpID, false, prompt)
			if err != nil {
				return err
			}
			if tok != nil {
				defer tok.Clear()
				pinTok = tok
			}
		}

		var clientDataHash [32]byte
		if _, err := rand.Read(clientDataHash[:]); err != nil {
			return fmt.Errorf("fido2: random challenge: %w", err)
		}
		var userID [16]byte
		if _, err := rand.Read(userID[:]); err != nil {
			return fmt.Errorf("fido2: random user ID: %w", err)
		}

		params := []ctap.PubKeyCredParam{
			{Type: "public-key", Alg: ctap.COSEAlgEdDSA},
			{Type: "public-key", Alg: ctap.COSEAlgES256},
			{Type: "public-key", Alg: ctap.COSEAlgES384},
		}
		if opts.Algorithm != 0 {
			params = []ctap.PubKeyCredParam{{Type: "public-key", Alg: opts.Algorithm}}
		}

		mcOpts := map[string]bool{}
		if opts.Resident {
			mcOpts["rk"] = true
		}

		_ = prompt.Info(ctx, "Please touch your security key to enroll...")
		resp, err := c.MakeCredential(ctx, ctap.MakeCredentialRequest{
			ClientDataHash:   clientDataHash[:],
			RP:               ctap.RelyingParty{ID: rpID, Name: rpID},
			User:             ctap.UserEntity{ID: userID[:], Name: opts.Username, DisplayName: opts.Username},
			PubKeyCredParams: params,
			Options:          mcOpts,
			PinToken:         pinTok,
		})
		if err != nil {
			return fmt.Errorf("fido2: makeCredential: %w", err)
		}
		if _, err := ctap.VerifyAttestation(resp, clientDataHash[:]); err != nil {
			return fmt.Errorf("fido2: verify attestation: %w", err)
		}
		ad, err := ctap.ParseAuthData(resp.AuthData)
		if err != nil {
			return fmt.Errorf("fido2: parse authData: %w", err)
		}
		if ad.CredentialPublicKey == nil || len(ad.CredentialPublicKey.Raw) == 0 || len(ad.CredentialID) == 0 {
			return errors.New("fido2: authenticator returned incomplete attested credential data")
		}

		enrolled = config.FIDO2Credential{
			CredentialID:  base64.RawURLEncoding.EncodeToString(ad.CredentialID),
			PublicKeyCOSE: base64.RawURLEncoding.EncodeToString(ad.CredentialPublicKey.Raw),
			Algorithm:     ad.CredentialPublicKey.Algorithm,
			RPID:          rpID,
			Resident:      opts.Resident,
			SignCount:     ad.SignCount,
			Label:         opts.Label,
		}
		return nil
	})
	if err != nil {
		return config.FIDO2Credential{}, err
	}
	return e.Store.AddFIDO2(opts.Username, enrolled)
}

func (e *Engine) authenticateFIDO2(ctx context.Context, req Request, rec *config.UserRecord, prompt Prompter) Outcome {
	if e.FIDO2 == nil {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: "FIDO2 provider not configured"}
	}
	transport := ctap.TransportKind(e.Config.FIDO2.Transport)
	if transport == "" {
		transport = ctap.TransportAuto
	}
	devs, err := e.FIDO2.Discover(ctx, transport)
	if err != nil {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: fmt.Sprintf("FIDO2 discovery failed: %v", err)}
	}
	if len(devs) == 0 {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: "no FIDO2 authenticator attached"}
	}
	if strings.TrimSpace(req.Device) != "" {
		d, err := ctap.SelectDevice(devs, req.Device)
		if err != nil {
			return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: err.Error()}
		}
		devs = []ctap.DeviceDescriptor{d}
	}

	// Group user's enrolled credentials by RP ID (typically a single RP ID).
	byRP := make(map[string][]config.FIDO2Credential)
	var rpOrder []string
	for _, cred := range rec.FIDO2 {
		rp := cred.RPID
		if rp == "" {
			rp = e.Config.FIDO2.RPID
		}
		if _, seen := byRP[rp]; !seen {
			rpOrder = append(rpOrder, rp)
		}
		byRP[rp] = append(byRP[rp], cred)
	}

	requireUV := req.PINRequired || strings.EqualFold(e.Config.FIDO2.UserVerification, "required")
	showCue := req.Cue || e.Config.FIDO2.Cue
	cueSent := false

	var lastErr error
	for _, desc := range devs {
		for _, rpID := range rpOrder {
			creds := byRP[rpID]
			allowList := make([]ctap.CredentialDescriptor, 0, len(creds))
			for _, cred := range creds {
				rawID, err := cred.CredentialIDBytes()
				if err != nil || len(rawID) == 0 {
					continue
				}
				allowList = append(allowList, ctap.CredentialDescriptor{
					Type: "public-key",
					ID:   rawID,
				})
			}
			if len(allowList) == 0 {
				continue
			}

			var outcome Outcome
			err := e.FIDO2.WithClient(ctx, desc, func(c *ctap.Client) error {
				info, err := c.GetInfo(ctx)
				if err != nil {
					return err
				}

				needUV := requireUV || info.Options["alwaysUv"]
				var pinTok *ctap.PINToken
				if needUV {
					tok, err := acquireFIDO2AuthToken(ctx, c, info, ctap.PermGetAssertion, rpID, req.NoInteract, prompt)
					if err != nil {
						return err
					}
					if tok != nil {
						defer tok.Clear()
						pinTok = tok
					}
				}

				var challenge [32]byte
				if _, err := rand.Read(challenge[:]); err != nil {
					return fmt.Errorf("random challenge: %w", err)
				}

				if showCue && !cueSent {
					_ = prompt.Info(ctx, "Please touch your security key...")
					cueSent = true
				}

				gaReq := ctap.GetAssertionRequest{
					RPID:           rpID,
					ClientDataHash: challenge[:],
					AllowList:      allowList,
					Options:        map[string]bool{"up": true},
					PinToken:       pinTok,
				}
				assertions, err := c.GetAssertion(ctx, gaReq)
				// If the credential has credProtect >= 2 or the authenticator
				// dynamically demands PIN/UV, prompt once and retry.
				if err != nil && pinTok == nil && (errors.Is(err, ctap.StatusError(ctap.StatusPINRequired)) || errors.Is(err, ctap.StatusError(ctap.StatusPINAuthInvalid))) {
					tok, pinErr := acquireFIDO2AuthToken(ctx, c, info, ctap.PermGetAssertion, rpID, req.NoInteract, prompt)
					if pinErr != nil {
						return pinErr
					}
					if tok != nil {
						defer tok.Clear()
						gaReq.PinToken = tok
						needUV = true
						assertions, err = c.GetAssertion(ctx, gaReq)
					}
				}
				if err != nil {
					return err
				}
				if len(assertions) == 0 {
					return errors.New("authenticator returned empty assertion list")
				}

				assertion := &assertions[0]
				matched, ok := matchFIDO2Credential(creds, assertion, len(allowList) == 1)
				if !ok {
					return errors.New("returned credential is not enrolled for user")
				}

				ad, err := ctap.ParseAuthData(assertion.AuthData)
				if err != nil {
					return fmt.Errorf("parse authData: %w", err)
				}
				if ad.Flags&ctap.FlagUP == 0 {
					return errors.New("user presence (UP) flag not set in assertion")
				}
				if needUV && ad.Flags&ctap.FlagUV == 0 {
					return errors.New("user verification (UV) required but UV flag not set")
				}

				coseRaw, err := matched.PublicKeyCOSEBytes()
				if err != nil {
					return fmt.Errorf("decode stored COSE public key: %w", err)
				}
				coseKey, err := ctap.ParseCOSEKey(coseRaw)
				if err != nil {
					return fmt.Errorf("parse stored COSE public key: %w", err)
				}
				if err := ctap.VerifyAssertion(assertion, coseKey, rpID, challenge[:]); err != nil {
					return fmt.Errorf("assertion signature verification failed: %w", err)
				}

				// Anti-cloning monotonic sign counter check (WebAuthn §7.2 step 21).
				if e.Config.FIDO2.StrictCounter && matched.SignCount > 0 {
					if ad.SignCount == 0 || ad.SignCount <= matched.SignCount {
						return fmt.Errorf("FIDO2 sign counter rollback detected (stored=%d, got=%d)", matched.SignCount, ad.SignCount)
					}
				}
				if ad.SignCount > matched.SignCount {
					if uerr := e.Store.UpdateFIDO2SignCount(req.Username, matched.CredentialID, ad.SignCount); uerr != nil {
						e.logger().Warn("failed to persist updated FIDO2 sign count", "user", req.Username, "cred", matched.ID, "error", uerr)
					}
				}

				outcome = Outcome{
					Status:       ipc.StatusSuccess,
					Method:       "fido2",
					CredentialID: matched.ID,
					Message:      fmt.Sprintf("authenticated via FIDO2 (%s)", matched.ID),
				}
				return nil
			})
			if err == nil && outcome.Status == ipc.StatusSuccess {
				return outcome
			}
			if err != nil {
				lastErr = err
				// Continue trying other authenticators on ErrNoCredentials;
				// fail fast on PIN/auth/counter/cancel errors.
				if !errors.Is(err, ctap.StatusError(ctap.StatusNoCredentials)) {
					return Outcome{Status: ipc.StatusAuthErr, Message: fmt.Sprintf("FIDO2 authentication failed: %v", err)}
				}
			}
		}
	}

	if lastErr != nil {
		return Outcome{Status: ipc.StatusAuthErr, Message: fmt.Sprintf("FIDO2 authentication failed: %v", lastErr)}
	}
	return Outcome{Status: ipc.StatusAuthErr, Message: "no matching FIDO2 credential found on attached authenticator"}
}

func acquireFIDO2AuthToken(ctx context.Context, c *ctap.Client, info *ctap.AuthenticatorInfo, perms uint8, rpID string, noInteract bool, prompt Prompter) (*ctap.PINToken, error) {
	// Prefer built-in UV (e.g. fingerprint sensor) when configured and supported.
	if info.Options["uv"] && info.Options["pinUvAuthToken"] {
		tok, err := c.GetUVToken(ctx, perms, rpID)
		if err == nil {
			return tok, nil
		}
	}
	if !info.Options["clientPin"] {
		if info.Options["uv"] {
			return nil, errors.New("built-in user verification failed and no PIN is set")
		}
		return nil, errors.New("user verification required, but authenticator has neither PIN nor built-in UV configured")
	}
	if noInteract {
		return nil, ErrNoInteract
	}
	pin, err := prompt.PromptSecret(ctx, "FIDO2 PIN: ")
	if err != nil {
		return nil, fmt.Errorf("prompt FIDO2 PIN: %w", err)
	}
	defer memsec.WipeBytes(pin)
	if len(pin) == 0 {
		return nil, errors.New("empty FIDO2 PIN")
	}
	tok, err := c.GetPINToken(ctx, pin, perms, rpID)
	if err != nil {
		return nil, fmt.Errorf("FIDO2 PIN verification failed: %w", err)
	}
	return tok, nil
}

func matchFIDO2Credential(creds []config.FIDO2Credential, assertion *ctap.Assertion, singleAllowed bool) (config.FIDO2Credential, bool) {
	if assertion.Credential != nil && len(assertion.Credential.ID) > 0 {
		for _, c := range creds {
			rawID, err := c.CredentialIDBytes()
			if err == nil && bytes.Equal(rawID, assertion.Credential.ID) {
				return c, true
			}
		}
		return config.FIDO2Credential{}, false
	}
	// Per CTAP2 §6.2, authenticators may omit credential descriptor when
	// allowList had exactly one entry.
	if singleAllowed && len(creds) == 1 {
		return creds[0], true
	}
	return config.FIDO2Credential{}, false
}
