package config

import (
	"bufio"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.yaml.in/yaml/v3"
)

// ErrNotFound is returned when a user or credential record does not exist.
var ErrNotFound = errors.New("config: not found")

// UserRecord holds all enrolled FIDO2 and PIV credentials for a single PAM user.
type UserRecord struct {
	Username string            `yaml:"username"`
	FIDO2    []FIDO2Credential `yaml:"fido2,omitempty"`
	PIV      []PIVCredential   `yaml:"piv,omitempty"`
}

// FIDO2Credential represents an enrolled CTAP2 / WebAuthn credential.
type FIDO2Credential struct {
	ID            string    `yaml:"id"`
	CredentialID  string    `yaml:"credential_id"`   // base64url raw
	PublicKeyCOSE string    `yaml:"public_key_cose"` // base64url raw CBOR COSE_Key
	Algorithm     int       `yaml:"algorithm"`       // COSE alg ID (e.g. -7 ES256, -8 EdDSA)
	RPID          string    `yaml:"rp_id"`
	Resident      bool      `yaml:"resident,omitempty"`
	SignCount     uint32    `yaml:"sign_count"`
	Label         string    `yaml:"label,omitempty"`
	EnrolledAt    time.Time `yaml:"enrolled_at"`
}

// CredentialIDBytes decodes the raw credential ID bytes.
func (c FIDO2Credential) CredentialIDBytes() ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(c.CredentialID)
}

// PublicKeyCOSEBytes decodes the raw CBOR COSE_Key bytes.
func (c FIDO2Credential) PublicKeyCOSEBytes() ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(c.PublicKeyCOSE)
}

// PIVCredential represents an explicitly enrolled PIV X.509 certificate.
type PIVCredential struct {
	ID                string    `yaml:"id"`
	FingerprintSHA256 string    `yaml:"fingerprint_sha256"` // lowercase hex SHA-256 of leaf cert DER
	Subject           string    `yaml:"subject,omitempty"`
	Issuer            string    `yaml:"issuer,omitempty"`
	Serial            string    `yaml:"serial,omitempty"`
	Slot              string    `yaml:"slot,omitempty"`
	NotAfter          time.Time `yaml:"not_after,omitempty"`
	Label             string    `yaml:"label,omitempty"`
	EnrolledAt        time.Time `yaml:"enrolled_at"`
}

// CertFingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of cert.Raw.
func CertFingerprintSHA256(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Store persists per-user UserRecord YAML files atomically with 0600 permissions.
type Store struct {
	dir string
	mu  sync.Mutex
}

// NewStore opens or creates a credential store rooted at dir.
func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

// Dir returns the store root directory.
func (s *Store) Dir() string { return s.dir }

// LoadUser reads the UserRecord for username. Returns ErrNotFound if no record exists.
func (s *Store) LoadUser(username string) (*UserRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadUserLocked(username)
}

func (s *Store) loadUserLocked(username string) (*UserRecord, error) {
	path, err := UserRecordPath(s.dir, username)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: read %s: %w", path, err)
	}
	var rec UserRecord
	if err := yaml.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("store: parse %s: %w", path, err)
	}
	if rec.Username == "" {
		rec.Username = username
	}
	if rec.Username != username {
		return nil, fmt.Errorf("store: record username %q does not match file user %q", rec.Username, username)
	}
	return &rec, nil
}

// SaveUser atomically writes rec with 0600 permissions inside a 0700 directory.
func (s *Store) SaveUser(rec *UserRecord) error {
	if rec == nil {
		return errors.New("store: nil UserRecord")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveUserLocked(rec)
}

func (s *Store) saveUserLocked(rec *UserRecord) error {
	path, err := UserRecordPath(s.dir, rec.Username)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("store: create dir %s: %w", s.dir, err)
	}
	data, err := yaml.Marshal(rec)
	if err != nil {
		return fmt.Errorf("store: marshal %s: %w", rec.Username, err)
	}
	tmp, err := os.CreateTemp(s.dir, ".tmp-"+rec.Username+"-*")
	if err != nil {
		return fmt.Errorf("store: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("store: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("store: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("store: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("store: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("store: rename %s -> %s: %w", tmpName, path, err)
	}
	cleanup = false
	return nil
}

// AddFIDO2 enrolls a FIDO2 credential for username, assigning a short ID if empty.
func (s *Store) AddFIDO2(username string, cred FIDO2Credential) (FIDO2Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadUserLocked(username)
	if errors.Is(err, ErrNotFound) {
		rec = &UserRecord{Username: username}
	} else if err != nil {
		return FIDO2Credential{}, err
	}
	if cred.ID == "" {
		sum := sha256.Sum256([]byte(cred.CredentialID))
		cred.ID = "fido2-" + hex.EncodeToString(sum[:6])
	}
	if cred.EnrolledAt.IsZero() {
		cred.EnrolledAt = time.Now().UTC()
	}
	for _, existing := range rec.FIDO2 {
		if existing.CredentialID == cred.CredentialID {
			return FIDO2Credential{}, fmt.Errorf("store: FIDO2 credential %s is already enrolled for %s", existing.ID, username)
		}
	}
	rec.FIDO2 = append(rec.FIDO2, cred)
	if err := s.saveUserLocked(rec); err != nil {
		return FIDO2Credential{}, err
	}
	return cred, nil
}

// UpdateFIDO2SignCount atomically updates the stored sign counter for a
// credential identified by its base64url CredentialID.
func (s *Store) UpdateFIDO2SignCount(username, credID string, newCount uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadUserLocked(username)
	if err != nil {
		return err
	}
	updated := false
	for i := range rec.FIDO2 {
		if rec.FIDO2[i].CredentialID == credID {
			if newCount > rec.FIDO2[i].SignCount {
				rec.FIDO2[i].SignCount = newCount
				updated = true
			}
			break
		}
	}
	if !updated {
		return nil
	}
	return s.saveUserLocked(rec)
}

// AddPIV enrolls a PIV certificate for username.
func (s *Store) AddPIV(username string, cred PIVCredential) (PIVCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadUserLocked(username)
	if errors.Is(err, ErrNotFound) {
		rec = &UserRecord{Username: username}
	} else if err != nil {
		return PIVCredential{}, err
	}
	cred.FingerprintSHA256 = strings.ToLower(strings.TrimSpace(cred.FingerprintSHA256))
	if len(cred.FingerprintSHA256) != 64 {
		return PIVCredential{}, fmt.Errorf("store: invalid PIV SHA-256 fingerprint %q", cred.FingerprintSHA256)
	}
	if cred.ID == "" {
		cred.ID = "piv-" + cred.FingerprintSHA256[:12]
	}
	if cred.EnrolledAt.IsZero() {
		cred.EnrolledAt = time.Now().UTC()
	}
	for _, existing := range rec.PIV {
		if strings.EqualFold(existing.FingerprintSHA256, cred.FingerprintSHA256) {
			return PIVCredential{}, fmt.Errorf("store: PIV certificate %s is already enrolled for %s", existing.ID, username)
		}
	}
	rec.PIV = append(rec.PIV, cred)
	if err := s.saveUserLocked(rec); err != nil {
		return PIVCredential{}, err
	}
	return cred, nil
}

// Revoke removes a FIDO2 or PIV credential by ID (or fingerprint/credential ID prefix) for username.
func (s *Store) Revoke(username, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.loadUserLocked(username)
	if err != nil {
		return err
	}
	origFIDO := len(rec.FIDO2)
	rec.FIDO2 = slices.DeleteFunc(rec.FIDO2, func(c FIDO2Credential) bool {
		return c.ID == id || c.CredentialID == id
	})
	origPIV := len(rec.PIV)
	rec.PIV = slices.DeleteFunc(rec.PIV, func(c PIVCredential) bool {
		return c.ID == id || strings.EqualFold(c.FingerprintSHA256, id)
	})
	if len(rec.FIDO2) == origFIDO && len(rec.PIV) == origPIV {
		return fmt.Errorf("%w: credential %q for user %s", ErrNotFound, id, username)
	}
	return s.saveUserLocked(rec)
}

// ListUsers returns all usernames currently stored in s.
func (s *Store) ListUsers() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: read dir %s: %w", s.dir, err)
	}
	var users []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		users = append(users, strings.TrimSuffix(e.Name(), ".yaml"))
	}
	slices.Sort(users)
	return users, nil
}

// ParseU2FKeys parses a pam_u2f mapping file (`<user>:<keyHandle>,<pubKey>,<coseType>,<opts>:...`)
// and returns per-user FIDO2Credential entries bound to rpID.
// Supports ES256 (uncompressed 65-byte P-256 point) and EdDSA (32-byte Ed25519 key).
func ParseU2FKeys(r io.Reader, rpID string) (map[string][]FIDO2Credential, error) {
	out := make(map[string][]FIDO2Credential)
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 {
			return nil, fmt.Errorf("u2f_keys line %d: missing ':' separator", lineNo)
		}
		user := strings.TrimSpace(parts[0])
		if err := ValidateUsername(user); err != nil {
			return nil, fmt.Errorf("u2f_keys line %d: %w", lineNo, err)
		}
		for _, entry := range parts[1:] {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			fields := strings.Split(entry, ",")
			if len(fields) < 2 {
				return nil, fmt.Errorf("u2f_keys line %d: invalid key entry", lineNo)
			}
			khRaw, err := decodeFlexibleBase64(fields[0])
			if err != nil {
				return nil, fmt.Errorf("u2f_keys line %d: decode keyHandle: %w", lineNo, err)
			}
			pubRaw, err := decodeHexOrBase64(fields[1])
			if err != nil {
				return nil, fmt.Errorf("u2f_keys line %d: decode public key: %w", lineNo, err)
			}
			coseType := "es256"
			if len(fields) >= 3 && strings.TrimSpace(fields[2]) != "" {
				coseType = strings.ToLower(strings.TrimSpace(fields[2]))
			}
			coseBytes, alg, err := rawKeyToCOSE(coseType, pubRaw)
			if err != nil {
				return nil, fmt.Errorf("u2f_keys line %d: %w", lineNo, err)
			}
			credIDB64 := base64.RawURLEncoding.EncodeToString(khRaw)
			sum := sha256.Sum256([]byte(credIDB64))
			out[user] = append(out[user], FIDO2Credential{
				ID:            "fido2-" + hex.EncodeToString(sum[:6]),
				CredentialID:  credIDB64,
				PublicKeyCOSE: base64.RawURLEncoding.EncodeToString(coseBytes),
				Algorithm:     alg,
				RPID:          rpID,
				Label:         "imported from pam_u2f",
				EnrolledAt:    time.Now().UTC(),
			})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 %q", s)
}

func decodeHexOrBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	return decodeFlexibleBase64(s)
}

func rawKeyToCOSE(coseType string, raw []byte) ([]byte, int, error) {
	switch coseType {
	case "es256", "-7":
		if len(raw) != 65 || raw[0] != 0x04 {
			return nil, 0, fmt.Errorf("ES256 public key must be 65-byte uncompressed point, got %d bytes", len(raw))
		}
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return nil, 0, fmt.Errorf("invalid P-256 public key: %w", err)
		}
		x, y := raw[1:33], raw[33:65]
		m := map[int]any{
			1:  2,  // kty: EC2
			3:  -7, // alg: ES256
			-1: 1,  // crv: P-256
			-2: x,
			-3: y,
		}
		b, err := cbor.Marshal(m)
		return b, -7, err
	case "eddsa", "ed25519", "-8":
		if len(raw) != 32 {
			return nil, 0, fmt.Errorf("EdDSA public key must be 32 bytes, got %d", len(raw))
		}
		m := map[int]any{
			1:  1,  // kty: OKP
			3:  -8, // alg: EdDSA
			-1: 6,  // crv: Ed25519
			-2: raw,
		}
		b, err := cbor.Marshal(m)
		return b, -8, err
	default:
		return nil, 0, fmt.Errorf("unsupported pam_u2f cose type %q", coseType)
	}
}
