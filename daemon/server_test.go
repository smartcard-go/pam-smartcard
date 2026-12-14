package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	dkipc "github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/pam-smartcard/auth"
	"github.com/smartcard-go/pam-smartcard/config"
	"github.com/smartcard-go/pam-smartcard/ipc"
)

type testPIVProv struct {
	card *pivtest.Card
}

func (p testPIVProv) Readers(context.Context) ([]string, error) {
	return []string{"Test Reader 0"}, nil
}

func (p testPIVProv) Do(ctx context.Context, _ string, fn func(*piv.Card) error, opts ...piv.Option) error {
	_, err := piv.Do(ctx, p.card, func(c *piv.Card) (struct{}, error) {
		return struct{}{}, fn(c)
	}, opts...)
	return err
}

func TestDaemonServerSocketPromptRelayAndPeerAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Set up virtual PIV card with self-signed leaf cert.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "alice"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	card := pivtest.NewCard()
	card.SetKey(piv.SlotAuthentication, key)
	card.SetCertificate(piv.SlotAuthentication, cert)

	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "run", "pam-smartcardd.sock")
	store := config.NewStore(filepath.Join(tmpDir, "users"))
	cfg := config.Default()
	cfg.SocketPath = sockPath
	cfg.StoreDir = store.Dir()

	engine := &auth.Engine{
		Config: cfg,
		Store:  store,
		PIV:    testPIVProv{card: card},
		Logger: slog.New(slog.DiscardHandler),
	}
	if _, err := engine.EnrollPIV(ctx, auth.EnrollPIVOptions{Username: "alice"}); err != nil {
		t.Fatalf("EnrollPIV: %v", err)
	}

	srv := NewServer(cfg, engine, slog.New(slog.DiscardHandler))
	if _, err := srv.Listen(); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	// Connect over Unix socket and perform full AuthBegin -> Prompt -> PromptReply -> AuthResult flow.
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	bPayload, err := ipc.EncodeAuthBegin(ipc.AuthBegin{
		Username: "alice",
		Service:  "sudo",
		Mode:     "piv",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ipc.WriteFrame(conn, ipc.MsgAuthBegin, bPayload); err != nil {
		t.Fatal(err)
	}

	// Expect PIN prompt frame.
	f1, err := ipc.ReadFrame(conn)
	if err != nil {
		t.Fatalf("ReadFrame prompt: %v", err)
	}
	if f1.Type != ipc.MsgPrompt {
		t.Fatalf("frame 1 type = %d, want MsgPrompt", f1.Type)
	}
	p, err := ipc.DecodePrompt(f1.Payload)
	if err != nil || p.Style != ipc.PromptEchoOff {
		t.Fatalf("unexpected prompt %+v (err=%v)", p, err)
	}

	rPayload, err := ipc.EncodePromptReply(ipc.PromptReply{Response: []byte("123456")})
	if err != nil {
		t.Fatal(err)
	}
	if err := ipc.WriteFrame(conn, ipc.MsgPromptReply, rPayload); err != nil {
		t.Fatal(err)
	}

	// Expect AuthResult == PAM_SUCCESS.
	f2, err := ipc.ReadFrame(conn)
	if err != nil {
		t.Fatalf("ReadFrame result: %v", err)
	}
	if f2.Type != ipc.MsgAuthResult {
		t.Fatalf("frame 2 type = %d, want MsgAuthResult", f2.Type)
	}
	res, err := ipc.DecodeAuthResult(f2.Payload)
	if err != nil {
		t.Fatalf("DecodeAuthResult: %v", err)
	}
	if res.Status != ipc.StatusSuccess {
		t.Fatalf("result status = %s (%s), want PAM_SUCCESS", res.Status, res.Message)
	}

	// Verify peer authorization logic for non-root peers.
	otherUID := uint32(os.Getuid()) + 1000
	if err := srv.authorizePeer(dkipc.PeerCred{UID: otherUID}, "alice"); err == nil {
		t.Fatal("expected non-root peer rejected when AllowUserSelfAuth=false")
	}
	srv.AllowUserSelfAuth = true
	srv.LookupUID = func(u string) (uint32, error) {
		if u == "alice" {
			return otherUID, nil
		}
		return otherUID + 1, nil
	}
	if err := srv.authorizePeer(dkipc.PeerCred{UID: otherUID}, "alice"); err != nil {
		t.Fatalf("expected self-auth peer allowed for alice: %v", err)
	}
	if err := srv.authorizePeer(dkipc.PeerCred{UID: otherUID}, "bob"); err == nil {
		t.Fatal("expected self-auth peer rejected for different target user bob")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
}
