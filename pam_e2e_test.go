//go:build linux || darwin

package pam_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/pam-smartcard/auth"
	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/daemon"
)

type e2eFIDO2 struct {
	svc  *hidtest.Service
	path string
}

func (f e2eFIDO2) Discover(context.Context, ctap.TransportKind) ([]ctap.DeviceDescriptor, error) {
	if f.svc == nil {
		return nil, nil
	}
	return []ctap.DeviceDescriptor{{
		Index:     0,
		Transport: ctap.TransportHID,
		Path:      f.path,
		Name:      "Virtual FIDO2 Key",
	}}, nil
}

func (f e2eFIDO2) WithClient(ctx context.Context, _ ctap.DeviceDescriptor, fn func(*ctap.Client) error) error {
	dev, err := f.svc.Open(f.path)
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

type e2ePIV struct {
	card *pivtest.Card
}

func (p e2ePIV) Readers(context.Context) ([]string, error) {
	if p.card == nil {
		return nil, nil
	}
	return []string{"Virtual PC/SC Reader 0"}, nil
}

func (p e2ePIV) Do(ctx context.Context, _ string, fn func(*piv.Card) error, opts ...piv.Option) error {
	_, err := piv.Do(ctx, p.card, func(c *piv.Card) (struct{}, error) {
		return struct{}{}, fn(c)
	}, opts...)
	return err
}

type staticPrompter struct{ pin string }

func (s staticPrompter) PromptSecret(context.Context, string) ([]byte, error) {
	return []byte(s.pin), nil
}
func (staticPrompter) Info(context.Context, string) error  { return nil }
func (staticPrompter) Error(context.Context, string) error { return nil }

func TestCPAMModuleEndToEndFIDO2AndPIV(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("C compiler not installed")
	}

	tmpDir := t.TempDir()
	soPath := filepath.Join(tmpDir, "pam_smartcard.so")
	harnessPath := filepath.Join(tmpDir, "pam_e2e_harness")

	// 1. Compile the real C PAM module with strict warnings as errors.
	pamArgs := []string{"-O2", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-fPIC", "-std=c99"}
	if runtime.GOOS == "darwin" {
		pamArgs = append(pamArgs, "-bundle", "-undefined", "dynamic_lookup")
	} else {
		pamArgs = append(pamArgs, "-shared")
	}
	pamArgs = append(pamArgs, "-o", soPath, "pam/pam_smartcard.c")
	if out, err := exec.Command(cc, pamArgs...).CombinedOutput(); err != nil {
		t.Fatalf("compile pam_smartcard.so failed: %v\n%s", err, out)
	}

	// 2. Compile the standalone C PAM host harness (exports pam_get_user/pam_get_item via -rdynamic).
	harnessArgs := []string{"-O2", "-Wall", "-Wextra", "-Werror", "-std=c99", "-o", harnessPath, "pam/pam_e2e_harness.c"}
	if runtime.GOOS == "darwin" {
		harnessArgs = append(harnessArgs, "-ldl")
	} else {
		harnessArgs = append(harnessArgs, "-rdynamic", "-ldl")
	}
	if out, err := exec.Command(cc, harnessArgs...).CombinedOutput(); err != nil {
		t.Fatalf("compile pam_e2e_harness failed: %v\n%s", err, out)
	}

	// 3. Provision both a virtual FIDO2 authenticator (with PIN "246810") and a CA-backed virtual PIV card (PIN "123456").
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fidoTok := ctaptest.New()
	hidSvc := hidtest.Use(t)
	hidPath := "virtual-hid-0"
	hidSvc.AddDevice(hid.DeviceInfo{
		Path:      hidPath,
		Product:   "Virtual FIDO2 Key",
		UsagePage: hid.UsagePageFIDO,
		Usage:     hid.UsageFIDO,
	}, fidoTok.HIDHandler())
	fidoProv := e2eFIDO2{svc: hidSvc, path: hidPath}
	if err := fidoProv.WithClient(ctx, ctap.DeviceDescriptor{Path: hidPath}, func(c *ctap.Client) error {
		return c.SetPIN(ctx, []byte("246810"))
	}); err != nil {
		t.Fatalf("SetPIN: %v", err)
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "E2E Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	pivKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "alice"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, pivKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	pivCard := pivtest.NewCard()
	pivCard.SetKey(piv.SlotAuthentication, pivKey)
	pivCard.SetCertificate(piv.SlotAuthentication, leafCert)

	sockPath := filepath.Join(tmpDir, "run", "pam-smartcardd.sock")
	store := config.NewStore(filepath.Join(tmpDir, "users"))
	cfg := config.Default()
	cfg.SocketPath = sockPath
	cfg.StoreDir = store.Dir()
	cfg.FIDO2.RPID = "pam://e2e.test"
	cfg.PIV.CABundle = caPath
	cfg.PIV.RequireCA = true

	engine := &auth.Engine{
		Config: cfg,
		Store:  store,
		FIDO2:  fidoProv,
		PIV:    e2ePIV{card: pivCard},
		Logger: slog.New(slog.DiscardHandler),
	}
	if _, err := engine.EnrollFIDO2(ctx, auth.EnrollFIDO2Options{
		Username:    "alice",
		PINRequired: true,
	}, staticPrompter{pin: "246810"}); err != nil {
		t.Fatalf("EnrollFIDO2: %v", err)
	}
	if _, err := engine.EnrollPIV(ctx, auth.EnrollPIVOptions{Username: "alice"}); err != nil {
		t.Fatalf("EnrollPIV: %v", err)
	}

	// 4. Start live pam-smartcardd daemon on temp Unix socket.
	srv := daemon.NewServer(cfg, engine, slog.New(slog.DiscardHandler))
	if _, err := srv.Listen(); err != nil {
		t.Fatalf("daemon Listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	myUID := strconv.Itoa(os.Getuid())
	runHarness := func(user, service, pin string, modArgs ...string) string {
		t.Helper()
		args := append([]string{soPath, user, service, pin}, modArgs...)
		out, err := exec.Command(harnessPath, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("harness(%s, %v) exited with %v:\n%s", user, modArgs, err, out)
		}
		return string(out)
	}

	// Case A: Real C pam_smartcard.so -> Unix socket -> FIDO2 with PIN + touch cue.
	out := runHarness("alice", "sudo", "246810",
		"socket="+sockPath, "socket_uid="+myUID, "mode=fido2", "pin_required", "cue")
	if !strings.Contains(out, "SETCRED:PAM_SUCCESS") ||
		!strings.Contains(out, "ACCT:PAM_IGNORE") ||
		!strings.Contains(out, "PROMPT:FIDO2 PIN: ") ||
		!strings.Contains(out, "INFO:Please touch your security key...") ||
		!strings.Contains(out, "AUTH:PAM_SUCCESS") {
		t.Fatalf("unexpected FIDO2 E2E output:\n%s", out)
	}

	// Case B: Real C pam_smartcard.so -> Unix socket -> PIV CA-verified challenge-response + PIN prompt.
	out = runHarness("alice", "login", "123456",
		"socket="+sockPath, "socket_uid="+myUID, "mode=piv", "slot=9a")
	if !strings.Contains(out, "PROMPT:Smartcard PIN: ") ||
		!strings.Contains(out, "AUTH:PAM_SUCCESS") {
		t.Fatalf("unexpected PIV E2E output:\n%s", out)
	}

	// Case C: Wrong PIV PIN returns PAM_AUTH_ERR.
	out = runHarness("alice", "login", "000000",
		"socket="+sockPath, "socket_uid="+myUID, "mode=piv")
	if !strings.Contains(out, "AUTH:PAM_AUTH_ERR") {
		t.Fatalf("expected PAM_AUTH_ERR on wrong PIN, got:\n%s", out)
	}

	// Case D: Unknown user with nouserok returns PAM_IGNORE.
	out = runHarness("nobody", "sudo", "",
		"socket="+sockPath, "socket_uid="+myUID, "nouserok")
	if !strings.Contains(out, "AUTH:PAM_IGNORE") {
		t.Fatalf("expected PAM_IGNORE for nouserok, got:\n%s", out)
	}

	// Case E: Mismatched socket_uid is rejected by C shim before sending any data!
	wrongUID := fmt.Sprintf("%d", os.Getuid()+1)
	out = runHarness("alice", "sudo", "246810",
		"socket="+sockPath, "socket_uid="+wrongUID, "mode=fido2")
	if !strings.Contains(out, "AUTH:PAM_AUTHINFO_UNAVAIL") {
		t.Fatalf("expected PAM_AUTHINFO_UNAVAIL on wrong socket_uid, got:\n%s", out)
	}
}
