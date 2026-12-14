package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/daemonkit/memsec"
	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/ipc"
)

var (
	// oidSmartcardLogon is Microsoft Smartcard Logon EKU (1.3.6.1.4.1.311.20.2.2).
	oidSmartcardLogon = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	// oidSubjectAltName is the X.509 SAN extension (2.5.29.17).
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	// oidUserPrincipalName is the Microsoft SAN otherName UPN OID (1.3.6.1.4.1.311.20.2.3).
	oidUserPrincipalName = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
)

// EnrollPIVOptions configures PIV certificate enrollment.
type EnrollPIVOptions struct {
	Username string
	Reader   string
	Slot     string
	Label    string
}

// ParsePIVSlot parses "9a", "9c", or "9e" into a piv.Slot.
func ParsePIVSlot(s string) (piv.Slot, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "9a":
		return piv.SlotAuthentication, nil
	case "9c":
		return piv.SlotSignature, nil
	case "9e":
		return piv.SlotCardAuthentication, nil
	default:
		return 0, fmt.Errorf("piv: unsupported authentication slot %q (want 9a, 9c, or 9e)", s)
	}
}

func formatPIVSlot(slot piv.Slot) string {
	switch slot {
	case piv.SlotAuthentication:
		return "9a"
	case piv.SlotSignature:
		return "9c"
	case piv.SlotCardAuthentication:
		return "9e"
	default:
		return fmt.Sprintf("%02x", byte(slot))
	}
}

// EnrollPIV reads the certificate from an attached PIV smartcard slot,
// optionally verifies it against the configured CA bundle, and stores its
// SHA-256 fingerprint for opts.Username.
func (e *Engine) EnrollPIV(ctx context.Context, opts EnrollPIVOptions) (config.PIVCredential, error) {
	if err := config.ValidateUsername(opts.Username); err != nil {
		return config.PIVCredential{}, err
	}
	if e.PIV == nil {
		return config.PIVCredential{}, errors.New("piv: provider not configured")
	}
	slotStr := opts.Slot
	if slotStr == "" {
		slotStr = e.Config.PIV.Slot
	}
	slot, err := ParsePIVSlot(slotStr)
	if err != nil {
		return config.PIVCredential{}, err
	}
	readers, err := e.PIV.Readers(ctx)
	if err != nil {
		return config.PIVCredential{}, fmt.Errorf("piv: list readers: %w", err)
	}
	var reader string
	if strings.TrimSpace(opts.Reader) != "" {
		reader, err = cobrax.SelectReader(readers, opts.Reader)
		if err != nil {
			return config.PIVCredential{}, err
		}
	} else {
		switch len(readers) {
		case 0:
			return config.PIVCredential{}, errors.New("piv: no smartcard readers attached")
		case 1:
			reader = readers[0]
		default:
			return config.PIVCredential{}, fmt.Errorf("piv: %d readers attached; specify --reader", len(readers))
		}
	}

	var cert *x509.Certificate
	if err := e.PIV.Do(ctx, reader, func(c *piv.Card) error {
		var cerr error
		cert, cerr = c.Certificate(ctx, slot)
		return cerr
	}); err != nil {
		return config.PIVCredential{}, fmt.Errorf("piv: read certificate from slot %s on %q: %w", formatPIVSlot(slot), reader, err)
	}

	if err := e.validatePIVCertificate(ctx, cert); err != nil {
		return config.PIVCredential{}, fmt.Errorf("piv: certificate validation failed: %w", err)
	}

	cred := config.PIVCredential{
		FingerprintSHA256: config.CertFingerprintSHA256(cert),
		Subject:           cert.Subject.String(),
		Issuer:            cert.Issuer.String(),
		Serial:            cert.SerialNumber.Text(16),
		Slot:              formatPIVSlot(slot),
		NotAfter:          cert.NotAfter.UTC(),
		Label:             opts.Label,
	}
	return e.Store.AddPIV(opts.Username, cred)
}

func (e *Engine) authenticatePIV(ctx context.Context, req Request, rec *config.UserRecord, prompt Prompter) Outcome {
	if e.PIV == nil {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: "PIV provider not configured"}
	}
	if e.Config.PIV.RequireCA && strings.TrimSpace(e.Config.PIV.CABundle) == "" {
		return Outcome{Status: ipc.StatusServiceErr, Message: "PIV require_ca is enabled but ca_bundle is unset"}
	}

	slotStr := req.Slot
	if slotStr == "" {
		slotStr = e.Config.PIV.Slot
	}
	slot, err := ParsePIVSlot(slotStr)
	if err != nil {
		return Outcome{Status: ipc.StatusServiceErr, Message: err.Error()}
	}

	readers, err := e.PIV.Readers(ctx)
	if err != nil {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: fmt.Sprintf("PC/SC readers error: %v", err)}
	}
	var matching []string
	for i, r := range readers {
		if cobrax.MatchReader(r, req.Device, i) {
			matching = append(matching, r)
		}
	}
	if len(matching) == 0 {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: "no matching smartcard reader attached"}
	}

	var lastErr error
	sawCard := false

	for _, reader := range matching {
		var cert *x509.Certificate
		readErr := e.PIV.Do(ctx, reader, func(c *piv.Card) error {
			var cerr error
			cert, cerr = c.Certificate(ctx, slot)
			return cerr
		})
		if readErr != nil {
			lastErr = readErr
			continue
		}
		sawCard = true

		// 1. Validate X.509 certificate validity, KeyUsage, EKU, CA chain, and revocation.
		if err := e.validatePIVCertificate(ctx, cert); err != nil {
			lastErr = err
			continue
		}

		// 2. Verify certificate is authorized for req.Username.
		credID, ok := e.matchPIVUser(cert, formatPIVSlot(slot), req.Username, rec)
		if !ok {
			lastErr = fmt.Errorf("certificate %s is not authorized for user %s", cert.Subject.String(), req.Username)
			continue
		}

		// 3. Hardware proof-of-possession: sign a fresh random 32-byte challenge
		//    using the private key inside the PIV card and verify against cert.PublicKey.
		if err := e.verifyPIVProofOfPossession(ctx, reader, slot, cert, req.NoInteract, prompt); err != nil {
			return Outcome{Status: ipc.StatusAuthErr, Message: fmt.Sprintf("PIV authentication failed: %v", err)}
		}

		return Outcome{
			Status:       ipc.StatusSuccess,
			Method:       "piv",
			CredentialID: credID,
			Message:      fmt.Sprintf("authenticated via PIV slot %s (%s)", formatPIVSlot(slot), credID),
		}
	}

	if !sawCard {
		return Outcome{Status: ipc.StatusAuthInfoUnavail, Message: fmt.Sprintf("no PIV card present (%v)", lastErr)}
	}
	return Outcome{Status: ipc.StatusAuthErr, Message: fmt.Sprintf("PIV authentication failed: %v", lastErr)}
}

func (e *Engine) validatePIVCertificate(ctx context.Context, cert *x509.Certificate) error {
	now := e.now()
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("certificate is not valid before %s", cert.NotBefore.UTC().Format("2006-01-02T15:04:05Z"))
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("certificate expired on %s", cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z"))
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("certificate KeyUsage lacks digitalSignature")
	}
	if e.Config.PIV.CheckEKU && (len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0) {
		hasClientAuth := slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
			slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny)
		hasSmartcardLogon := false
		for _, oid := range cert.UnknownExtKeyUsage {
			if oid.Equal(oidSmartcardLogon) {
				hasSmartcardLogon = true
				break
			}
		}
		if !hasClientAuth && !hasSmartcardLogon {
			return errors.New("certificate ExtendedKeyUsage lacks ClientAuth or SmartcardLogon")
		}
	}

	caPath := strings.TrimSpace(e.Config.PIV.CABundle)
	if caPath == "" {
		if e.Config.PIV.RequireCA {
			return errors.New("CA verification required but no ca_bundle configured")
		}
		return nil
	}

	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("read CA bundle %s: %w", caPath, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("CA bundle %s contains no valid PEM certificates", caPath)
	}

	chains, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("CA chain verification failed: %w", err)
	}

	revOpts := pki.RevocationOptions{
		CRLFiles:  e.Config.PIV.Revocation.CRLFiles,
		FetchCRLs: e.Config.PIV.Revocation.FetchCRLs,
		OCSP:      e.Config.PIV.Revocation.OCSP,
	}
	if e.RevocationOpts != nil {
		revOpts = *e.RevocationOpts
	}
	if len(revOpts.CRLFiles) > 0 || revOpts.FetchCRLs || revOpts.OCSP {
		if _, err := pki.CheckRevocation(ctx, chains, revOpts); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) matchPIVUser(cert *x509.Certificate, slot, username string, rec *config.UserRecord) (string, bool) {
	fp := config.CertFingerprintSHA256(cert)
	if rec != nil {
		for _, c := range rec.PIV {
			if strings.EqualFold(c.FingerprintSHA256, fp) {
				if c.Slot == "" || strings.EqualFold(c.Slot, slot) {
					return c.ID, true
				}
			}
		}
	}
	// Only permit automatic SAN/Subject mapping when explicitly enabled AND CA bundle is active.
	if !e.Config.PIV.MapFromCert || strings.TrimSpace(e.Config.PIV.CABundle) == "" {
		return "", false
	}

	domain := strings.ToLower(strings.TrimSpace(e.Config.PIV.UPNDomain))

	// 1. Check Microsoft SAN otherName UPN (1.3.6.1.4.1.311.20.2.3).
	for _, upn := range extractCertUPNs(cert) {
		if matchPrincipal(upn, username, domain) {
			return "upn:" + upn, true
		}
	}
	// 2. Check SAN RFC822 email addresses.
	for _, email := range cert.EmailAddresses {
		if matchPrincipal(email, username, domain) {
			return "email:" + email, true
		}
	}
	// 3. Check Subject CN (only when UPNDomain is not required).
	if domain == "" && strings.EqualFold(strings.TrimSpace(cert.Subject.CommonName), username) {
		return "cn:" + cert.Subject.CommonName, true
	}
	return "", false
}

func matchPrincipal(principal, username, requiredDomain string) bool {
	principal = strings.TrimSpace(principal)
	if requiredDomain != "" {
		return strings.EqualFold(principal, username+"@"+requiredDomain)
	}
	if strings.EqualFold(principal, username) {
		return true
	}
	local, _, ok := strings.Cut(principal, "@")
	return ok && strings.EqualFold(local, username)
}

func extractCertUPNs(cert *x509.Certificate) []string {
	var out []string
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			continue
		}
		rest := seq.Bytes
		for len(rest) > 0 {
			var elem asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &elem)
			if err != nil {
				break
			}
			// GeneralName ::= CHOICE { otherName [0] IMPLICIT OtherName, ... }
			// OtherName   ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }
			if elem.Class != asn1.ClassContextSpecific || elem.Tag != 0 || !elem.IsCompound {
				continue
			}
			var typeID asn1.ObjectIdentifier
			valRest, err := asn1.Unmarshal(elem.Bytes, &typeID)
			if err != nil || !typeID.Equal(oidUserPrincipalName) {
				continue
			}
			var valBox asn1.RawValue
			if _, err := asn1.Unmarshal(valRest, &valBox); err != nil {
				continue
			}
			if valBox.Class != asn1.ClassContextSpecific || valBox.Tag != 0 {
				continue
			}
			var upn string
			if _, err := asn1.Unmarshal(valBox.Bytes, &upn); err == nil && upn != "" {
				out = append(out, upn)
			}
		}
	}
	return out
}

func (e *Engine) verifyPIVProofOfPossession(ctx context.Context, reader string, slot piv.Slot, cert *x509.Certificate, noInteract bool, prompt Prompter) error {
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return fmt.Errorf("generate challenge: %w", err)
	}

	hashAlg, digest, err := hashForPublicKey(cert.PublicKey, challenge[:])
	if err != nil {
		return err
	}

	pinPrompt := func(ctx context.Context, ref piv.Reference) ([]byte, error) {
		if noInteract {
			return nil, ErrNoInteract
		}
		label := "Smartcard PIN: "
		if ref == piv.GlobalPIN {
			label = "Smartcard Global PIN: "
		}
		pin, err := prompt.PromptSecret(ctx, label)
		if err != nil {
			return nil, err
		}
		if len(pin) == 0 {
			memsec.WipeBytes(pin)
			return nil, errors.New("empty smartcard PIN")
		}
		return pin, nil
	}

	var sig []byte
	err = e.PIV.Do(ctx, reader, func(c *piv.Card) error {
		if slot != piv.SlotCardAuthentication {
			// Ensure a previously verified PIN session on the card cannot bypass
			// PAM PIN entry, and leave the card locked again after signing.
			_ = c.ResetSecurityStatus(ctx, piv.ApplicationPIN)
			_ = c.ResetSecurityStatus(ctx, piv.GlobalPIN)
			defer func() {
				_ = c.ResetSecurityStatus(ctx, piv.ApplicationPIN)
				_ = c.ResetSecurityStatus(ctx, piv.GlobalPIN)
			}()
		}
		key, err := c.KeyFor(slot, cert.PublicKey)
		if err != nil {
			return err
		}
		sig, err = key.Sign(ctx, digest, hashAlg)
		return err
	}, piv.WithPIN(pinPrompt))
	if err != nil {
		return err
	}

	return verifySignature(cert.PublicKey, hashAlg, digest, sig)
}

func hashForPublicKey(pub crypto.PublicKey, msg []byte) (crypto.Hash, []byte, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize > 256 {
			sum := sha512.Sum384(msg)
			return crypto.SHA384, sum[:], nil
		}
		sum := sha256.Sum256(msg)
		return crypto.SHA256, sum[:], nil
	case *rsa.PublicKey:
		sum := sha256.Sum256(msg)
		return crypto.SHA256, sum[:], nil
	case ed25519.PublicKey:
		return crypto.Hash(0), msg, nil
	default:
		return 0, nil, fmt.Errorf("unsupported PIV public key type %T", pub)
	}
}

func verifySignature(pub crypto.PublicKey, h crypto.Hash, digest, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("ECDSA challenge signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, h, digest, sig); err != nil {
			return fmt.Errorf("RSA challenge signature verification failed: %w", err)
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, digest, sig) {
			return errors.New("Ed25519 challenge signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported PIV public key type %T", pub)
	}
}
