package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/ipc"
)

// --- Fake FIDO2Provider backed by ctaptest.Authenticator + hidtest ---

type fakeFIDO2Provider struct {
	svc   *hidtest.Service
	paths []string
}

func newFakeFIDO2Provider(t *testing.T, auths ...*ctaptest.Authenticator) *fakeFIDO2Provider {
	t.Helper()
	svc := hidtest.Use(t)
	var paths []string
	for i, a := range auths {
		p := "fake-hid-" + string(rune('0'+i))
		svc.AddDevice(hid.DeviceInfo{
			Path:      p,
			Product:   "Virtual FIDO2 Token",
			UsagePage: hid.UsagePageFIDO,
			Usage:     hid.UsageFIDO,
		}, a.HIDHandler())
		paths = append(paths, p)
	}
	return &fakeFIDO2Provider{svc: svc, paths: paths}
}

func (f *fakeFIDO2Provider) Discover(_ context.Context, _ ctap.TransportKind) ([]ctap.DeviceDescriptor, error) {
	out := make([]ctap.DeviceDescriptor, len(f.paths))
	for i, p := range f.paths {
		out[i] = ctap.DeviceDescriptor{
			Index:     i,
			Transport: ctap.TransportHID,
			Path:      p,
			Name:      "Virtual FIDO2 Token",
		}
	}
	return out, nil
}

func (f *fakeFIDO2Provider) WithClient(ctx context.Context, desc ctap.DeviceDescriptor, fn func(*ctap.Client) error) error {
	dev, err := f.svc.Open(desc.Path)
	if err != nil {
		return err
	}
	tr, err := ctap.OpenHID(ctx, dev)
	if err != nil {
		_ = dev.Close()
		return err
	}
	c := ctap.New(tr)
	defer func() { _ = c.Close() }()
	return fn(c)
}

// --- Fake PIVProvider backed by pivtest.Card ---

type fakePIVProvider struct {
	cards map[string]*pivtest.Card
	order []string
}

func newFakePIVProvider(cards ...*pivtest.Card) *fakePIVProvider {
	p := &fakePIVProvider{cards: make(map[string]*pivtest.Card, len(cards))}
	for i, c := range cards {
		name := "Virtual Smartcard Reader " + string(rune('0'+i))
		p.cards[name] = c
		p.order = append(p.order, name)
	}
	return p
}

func (p *fakePIVProvider) Readers(_ context.Context) ([]string, error) {
	return append([]string(nil), p.order...), nil
}

func (p *fakePIVProvider) Do(ctx context.Context, reader string, fn func(*piv.Card) error, opts ...piv.Option) error {
	card, ok := p.cards[reader]
	if !ok {
		return errors.New("reader not found")
	}
	_, err := piv.Do(ctx, card, func(c *piv.Card) (struct{}, error) {
		return struct{}{}, fn(c)
	}, opts...)
	return err
}

// --- Recording Prompter ---

type mockPrompter struct {
	mu      sync.Mutex
	pin     string
	pinErr  error
	prompts []string
	infos   []string
	errs    []string
}

func (m *mockPrompter) PromptSecret(_ context.Context, prompt string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prompts = append(m.prompts, prompt)
	if m.pinErr != nil {
		return nil, m.pinErr
	}
	return []byte(m.pin), nil
}

func (m *mockPrompter) Info(_ context.Context, msg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.infos = append(m.infos, msg)
	return nil
}

func (m *mockPrompter) Error(_ context.Context, msg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errs = append(m.errs, msg)
	return nil
}

// --- Test X.509 CA + PIV Cert Generator ---

type testPKI struct {
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caPEMPath  string
	crlPEMPath string
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen CA key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Smartcard Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testPKI{caCert: caCert, caKey: caKey, caPEMPath: caPath}
}

func (p *testPKI) issueLeaf(t *testing.T, cn, upn string, signer crypto.Signer, notBefore, notAfter time.Time, eku []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	if upn != "" {
		// Encode Microsoft SAN otherName UPN (1.3.6.1.4.1.311.20.2.3).
		upnUTF8, err := asn1.MarshalWithParams(upn, "utf8")
		if err != nil {
			t.Fatalf("marshal UPN string: %v", err)
		}
		otherName, err := asn1.Marshal(struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue `asn1:"explicit,tag:0"`
		}{
			OID:   oidUserPrincipalName,
			Value: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: upnUTF8},
		})
		if err != nil {
			t.Fatalf("marshal otherName: %v", err)
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(otherName, &seq); err != nil {
			t.Fatalf("unmarshal otherName: %v", err)
		}
		genNames, err := asn1.Marshal([]asn1.RawValue{{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      seq.Bytes,
		}})
		if err != nil {
			t.Fatalf("marshal GeneralNames: %v", err)
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{
			Id:    oidSubjectAltName,
			Value: genNames,
		})
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, signer.Public(), p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	return cert
}

func (p *testPKI) writeCRL(t *testing.T, revokedSerials ...*big.Int) string {
	t.Helper()
	now := time.Now().UTC()
	var entries []x509.RevocationListEntry
	for _, s := range revokedSerials {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   s,
			RevocationTime: now.Add(-time.Minute),
		})
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                now.Add(-time.Minute),
		NextUpdate:                now.Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, p.caCert, p.caKey)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ca.crl")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFIDO2EnrollAuthenticatePINAndCounterRollback(t *testing.T) {
	ctx := context.Background()
	store := config.NewStore(t.TempDir())
	authToken := ctaptest.New()
	fidoProv := newFakeFIDO2Provider(t, authToken)

	// Set a FIDO2 PIN on the virtual authenticator to test PIN/UV paths.
	if err := fidoProv.WithClient(ctx, ctap.DeviceDescriptor{Path: fidoProv.paths[0]}, func(c *ctap.Client) error {
		return c.SetPIN(ctx, []byte("246810"))
	}); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}

	cfg := config.Default()
	cfg.FIDO2.RPID = "pam://workstation.test"
	cfg.FIDO2.StrictCounter = true

	eng := &Engine{
		Config: cfg,
		Store:  store,
		FIDO2:  fidoProv,
		Logger: slog.New(slog.DiscardHandler),
	}

	// Enroll EdDSA credential.
	mp := &mockPrompter{pin: "246810"}
	cred, err := eng.EnrollFIDO2(ctx, EnrollFIDO2Options{
		Username:    "alice",
		Label:       "usb-key",
		PINRequired: true,
	}, mp)
	if err != nil {
		t.Fatalf("EnrollFIDO2: %v", err)
	}
	if cred.Algorithm != ctap.COSEAlgEdDSA {
		t.Fatalf("enrolled alg = %d, want EdDSA (%d)", cred.Algorithm, ctap.COSEAlgEdDSA)
	}

	// Unknown user without nouserok -> StatusUserUnknown.
	res := eng.Authenticate(ctx, Request{Username: "bob", Mode: config.ModeFIDO2}, mp)
	if res.Status != ipc.StatusUserUnknown {
		t.Fatalf("unknown user status = %s, want PAM_USER_UNKNOWN", res.Status)
	}
	// Unknown user with nouserok -> StatusIgnore.
	res = eng.Authenticate(ctx, Request{Username: "bob", Mode: config.ModeFIDO2, NoUserOK: true}, mp)
	if res.Status != ipc.StatusIgnore {
		t.Fatalf("nouserok status = %s, want PAM_IGNORE", res.Status)
	}

	// Successful authentication with PINRequired + touch cue.
	mp = &mockPrompter{pin: "246810"}
	res = eng.Authenticate(ctx, Request{
		Username:    "alice",
		Service:     "sudo",
		Mode:        config.ModeFIDO2,
		PINRequired: true,
		Cue:         true,
	}, mp)
	if res.Status != ipc.StatusSuccess || res.Method != "fido2" {
		t.Fatalf("FIDO2 auth failed: %+v", res)
	}
	if len(mp.prompts) == 0 || len(mp.infos) == 0 {
		t.Fatalf("expected PIN prompt and touch cue, got prompts=%v infos=%v", mp.prompts, mp.infos)
	}

	// Wrong PIN must be rejected.
	badMP := &mockPrompter{pin: "000000"}
	res = eng.Authenticate(ctx, Request{
		Username:    "alice",
		Mode:        config.ModeFIDO2,
		PINRequired: true,
	}, badMP)
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("wrong PIN status = %s, want PAM_AUTH_ERR", res.Status)
	}

	// NoInteract when PINRequired must fail closed.
	res = eng.Authenticate(ctx, Request{
		Username:    "alice",
		Mode:        config.ModeFIDO2,
		PINRequired: true,
		NoInteract:  true,
	}, mp)
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("no_interact with PINRequired status = %s, want PAM_AUTH_ERR", res.Status)
	}

	// Simulate cloned-key sign counter rollback: artificially raise stored count above token's counter.
	if err := store.UpdateFIDO2SignCount("alice", cred.CredentialID, 999); err != nil {
		t.Fatalf("UpdateFIDO2SignCount: %v", err)
	}
	mp = &mockPrompter{pin: "246810"}
	res = eng.Authenticate(ctx, Request{
		Username:    "alice",
		Mode:        config.ModeFIDO2,
		PINRequired: true,
	}, mp)
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("sign counter rollback status = %s, want PAM_AUTH_ERR (%s)", res.Status, res.Message)
	}
}

func TestPIVEnrollAuthenticateCAUPNRevocationAndErrors(t *testing.T) {
	ctx := context.Background()
	pkiRoot := newTestPKI(t)
	now := time.Now().UTC()

	// Create ECDSA P-256 key + CA-signed cert with Microsoft UPN on virtual PIV card.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := pkiRoot.issueLeaf(t, "Alice Example", "alice@example.com", ecKey,
		now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	card := pivtest.NewCard()
	card.SetKey(piv.SlotAuthentication, ecKey)
	card.SetCertificate(piv.SlotAuthentication, cert)

	store := config.NewStore(t.TempDir())
	cfg := config.Default()
	cfg.PIV.CABundle = pkiRoot.caPEMPath
	cfg.PIV.RequireCA = true
	cfg.PIV.CheckEKU = true

	eng := &Engine{
		Config: cfg,
		Store:  store,
		PIV:    newFakePIVProvider(card),
		Logger: slog.New(slog.DiscardHandler),
	}

	// Enroll PIV card for alice.
	enrolled, err := eng.EnrollPIV(ctx, EnrollPIVOptions{
		Username: "alice",
		Slot:     "9a",
		Label:    "corp-piv",
	})
	if err != nil {
		t.Fatalf("EnrollPIV: %v", err)
	}
	if enrolled.Slot != "9a" {
		t.Fatalf("enrolled slot = %q, want 9a", enrolled.Slot)
	}

	// Authenticate with correct default PIV PIN ("123456").
	mp := &mockPrompter{pin: "123456"}
	res := eng.Authenticate(ctx, Request{Username: "alice", Service: "login", Mode: config.ModePIV}, mp)
	if res.Status != ipc.StatusSuccess || res.Method != "piv" {
		t.Fatalf("PIV auth failed: %+v", res)
	}
	if len(mp.prompts) != 1 {
		t.Fatalf("expected 1 PIN prompt, got %v", mp.prompts)
	}

	// Wrong PIN fails with PAM_AUTH_ERR.
	badMP := &mockPrompter{pin: "999999"}
	res = eng.Authenticate(ctx, Request{Username: "alice", Mode: config.ModePIV}, badMP)
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("wrong PIV PIN status = %s, want PAM_AUTH_ERR", res.Status)
	}

	// Test CA-verified UPN automatic mapping without explicit enrollment!
	cfgUPN := cfg
	cfgUPN.PIV.MapFromCert = true
	cfgUPN.PIV.UPNDomain = "example.com"
	engUPN := &Engine{
		Config: cfgUPN,
		Store:  config.NewStore(t.TempDir()), // empty store!
		PIV:    newFakePIVProvider(card),
		Logger: slog.New(slog.DiscardHandler),
	}
	res = engUPN.Authenticate(ctx, Request{Username: "alice", Mode: config.ModePIV}, &mockPrompter{pin: "123456"})
	if res.Status != ipc.StatusSuccess || res.CredentialID != "upn:alice@example.com" {
		t.Fatalf("UPN mapping auth failed: %+v", res)
	}
	// Wrong username must NOT match alice@example.com!
	res = engUPN.Authenticate(ctx, Request{Username: "mallory", Mode: config.ModePIV}, &mockPrompter{pin: "123456"})
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("wrong user UPN status = %s, want PAM_AUTH_ERR", res.Status)
	}

	// Revocation check: CRL revoking cert must reject authentication!
	crlPath := pkiRoot.writeCRL(t, cert.SerialNumber)
	cfgRev := cfg
	cfgRev.PIV.Revocation.CRLFiles = []string{crlPath}
	engRev := &Engine{
		Config: cfgRev,
		Store:  store,
		PIV:    newFakePIVProvider(card),
		Logger: slog.New(slog.DiscardHandler),
	}
	res = engRev.Authenticate(ctx, Request{Username: "alice", Mode: config.ModePIV}, &mockPrompter{pin: "123456"})
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("revoked cert status = %s, want PAM_AUTH_ERR (%s)", res.Status, res.Message)
	}

	// Untrusted CA must reject authentication!
	otherPKI := newTestPKI(t)
	cfgUntrusted := cfg
	cfgUntrusted.PIV.CABundle = otherPKI.caPEMPath
	engUntrusted := &Engine{
		Config: cfgUntrusted,
		Store:  store,
		PIV:    newFakePIVProvider(card),
		Logger: slog.New(slog.DiscardHandler),
	}
	res = engUntrusted.Authenticate(ctx, Request{Username: "alice", Mode: config.ModePIV}, &mockPrompter{pin: "123456"})
	if res.Status != ipc.StatusAuthErr {
		t.Fatalf("untrusted CA status = %s, want PAM_AUTH_ERR", res.Status)
	}

	// RSA-2048 PIV card works too.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert := pkiRoot.issueLeaf(t, "carol", "", rsaKey,
		now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	rsaCard := pivtest.NewCard()
	rsaCard.SetKey(piv.SlotAuthentication, rsaKey)
	rsaCard.SetCertificate(piv.SlotAuthentication, rsaCert)

	engRSA := &Engine{
		Config: cfg,
		Store:  store,
		PIV:    newFakePIVProvider(rsaCard),
		Logger: slog.New(slog.DiscardHandler),
	}
	if _, err := engRSA.EnrollPIV(ctx, EnrollPIVOptions{Username: "carol"}); err != nil {
		t.Fatalf("EnrollPIV RSA: %v", err)
	}
	res = engRSA.Authenticate(ctx, Request{Username: "carol", Mode: config.ModePIV}, &mockPrompter{pin: "123456"})
	if res.Status != ipc.StatusSuccess {
		t.Fatalf("RSA PIV auth failed: %+v", res)
	}
}

func TestModeAnyFallsBackToPIVWhenNoFIDO2Attached(t *testing.T) {
	ctx := context.Background()
	pkiRoot := newTestPKI(t)
	now := time.Now().UTC()

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := pkiRoot.issueLeaf(t, "alice", "", ecKey,
		now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	card := pivtest.NewCard()
	card.SetKey(piv.SlotAuthentication, ecKey)
	card.SetCertificate(piv.SlotAuthentication, cert)

	store := config.NewStore(t.TempDir())
	cfg := config.Default()
	cfg.Mode = config.ModeAny
	cfg.PIV.CABundle = pkiRoot.caPEMPath

	// Enroll both a FIDO2 credential (token unplugged later) and a PIV card.
	tok := ctaptest.New()
	eng := &Engine{
		Config: cfg,
		Store:  store,
		FIDO2:  newFakeFIDO2Provider(t, tok),
		PIV:    newFakePIVProvider(card),
		Logger: slog.New(slog.DiscardHandler),
	}
	if _, err := eng.EnrollFIDO2(ctx, EnrollFIDO2Options{Username: "alice"}, &mockPrompter{}); err != nil {
		t.Fatalf("EnrollFIDO2: %v", err)
	}
	if _, err := eng.EnrollPIV(ctx, EnrollPIVOptions{Username: "alice"}); err != nil {
		t.Fatalf("EnrollPIV: %v", err)
	}

	// Unplug FIDO2 token; ModeAny should cleanly authenticate via PIV!
	eng.FIDO2 = &fakeFIDO2Provider{}
	res := eng.Authenticate(ctx, Request{Username: "alice", Mode: config.ModeAny}, &mockPrompter{pin: "123456"})
	if res.Status != ipc.StatusSuccess || res.Method != "piv" {
		t.Fatalf("expected fallback to PIV, got %+v", res)
	}
}
