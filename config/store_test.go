package config

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreLifecycleAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "users")
	st := NewStore(dir)

	if _, err := st.LoadUser("alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadUser missing = %v, want ErrNotFound", err)
	}
	if _, err := st.LoadUser("../etc/passwd"); err == nil {
		t.Fatal("expected error for path-traversal username")
	}

	c1, err := st.AddFIDO2("alice", FIDO2Credential{
		CredentialID:  base64.RawURLEncoding.EncodeToString([]byte("cred-1")),
		PublicKeyCOSE: base64.RawURLEncoding.EncodeToString([]byte{0xa0}),
		Algorithm:     -8,
		RPID:          "pam://host.test",
		Label:         "primary",
	})
	if err != nil {
		t.Fatalf("AddFIDO2: %v", err)
	}
	if !strings.HasPrefix(c1.ID, "fido2-") {
		t.Fatalf("unexpected generated ID %q", c1.ID)
	}

	// Duplicate rejected.
	if _, err := st.AddFIDO2("alice", FIDO2Credential{
		CredentialID:  c1.CredentialID,
		PublicKeyCOSE: c1.PublicKeyCOSE,
		Algorithm:     -8,
		RPID:          "pam://host.test",
	}); err == nil {
		t.Fatal("expected duplicate FIDO2 credential error")
	}

	// File permissions must be 0600 inside 0700 dir.
	info, err := os.Stat(filepath.Join(dir, "alice.yaml"))
	if err != nil {
		t.Fatalf("stat alice.yaml: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("alice.yaml perm = %04o, want 0600", info.Mode().Perm())
	}

	// Sign counter monotonic update.
	if err := st.UpdateFIDO2SignCount("alice", c1.CredentialID, 7); err != nil {
		t.Fatalf("UpdateFIDO2SignCount: %v", err)
	}
	rec, err := st.LoadUser("alice")
	if err != nil {
		t.Fatalf("LoadUser: %v", err)
	}
	if len(rec.FIDO2) != 1 || rec.FIDO2[0].SignCount != 7 {
		t.Fatalf("unexpected FIDO2 records after counter update: %+v", rec.FIDO2)
	}

	// Add PIV cert fingerprint & revoke.
	fp := strings.Repeat("ab", 32)
	p1, err := st.AddPIV("alice", PIVCredential{
		FingerprintSHA256: strings.ToUpper(fp),
		Subject:           "CN=alice",
		Slot:              "9a",
	})
	if err != nil {
		t.Fatalf("AddPIV: %v", err)
	}
	if p1.FingerprintSHA256 != fp {
		t.Fatalf("fingerprint not normalized: %q", p1.FingerprintSHA256)
	}

	users, err := st.ListUsers()
	if err != nil || len(users) != 1 || users[0] != "alice" {
		t.Fatalf("ListUsers = %v, %v", users, err)
	}

	if err := st.Revoke("alice", c1.ID); err != nil {
		t.Fatalf("Revoke FIDO2: %v", err)
	}
	if err := st.Revoke("alice", p1.ID); err != nil {
		t.Fatalf("Revoke PIV: %v", err)
	}
	rec, err = st.LoadUser("alice")
	if err != nil {
		t.Fatalf("LoadUser after revoke: %v", err)
	}
	if len(rec.FIDO2) != 0 || len(rec.PIV) != 0 {
		t.Fatalf("expected empty credentials after revoke: %+v", rec)
	}
}

func TestParseU2FKeys(t *testing.T) {
	p256Key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P-256: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey Ed25519: %v", err)
	}

	kh1 := base64.StdEncoding.EncodeToString([]byte("handle-es256"))
	pub1 := hex.EncodeToString(p256Key.PublicKey().Bytes())
	kh2 := base64.RawURLEncoding.EncodeToString([]byte("handle-eddsa"))
	pub2 := hex.EncodeToString(edPub)

	input := "# pam_u2f mapping\n" +
		"alice:" + kh1 + "," + pub1 + ",es256,+presence:" + kh2 + "," + pub2 + ",eddsa,+presence\n"

	parsed, err := ParseU2FKeys(strings.NewReader(input), "pam://workstation")
	if err != nil {
		t.Fatalf("ParseU2FKeys: %v", err)
	}
	creds := parsed["alice"]
	if len(creds) != 2 {
		t.Fatalf("got %d creds, want 2", len(creds))
	}
	if creds[0].Algorithm != -7 || creds[1].Algorithm != -8 {
		t.Fatalf("unexpected algorithms: %d, %d", creds[0].Algorithm, creds[1].Algorithm)
	}
}

func TestConfigLoadAndValidate(t *testing.T) {
	// Optional missing config returns defaults.
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), true)
	if err != nil {
		t.Fatalf("Load optional missing: %v", err)
	}
	if cfg.Mode != ModeAny || cfg.PIV.Slot != "9a" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// MapFromCert without CABundle must fail validation.
	badPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badPath, []byte("piv:\n  map_from_cert: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath, false); err == nil {
		t.Fatal("expected validation error when map_from_cert=true without ca_bundle")
	}
}
