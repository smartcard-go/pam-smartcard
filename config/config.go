// Package config loads pam-smartcard daemon/CLI configuration and manages
// per-user FIDO2 and PIV credential enrollment records.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Mode selects which smartcard authentication method(s) are enabled.
type Mode string

const (
	ModeAny   Mode = "any"
	ModeFIDO2 Mode = "fido2"
	ModePIV   Mode = "piv"
)

// ParseMode validates a mode string. Empty string normalizes to ModeAny.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "any":
		return ModeAny, nil
	case "fido2":
		return ModeFIDO2, nil
	case "piv":
		return ModePIV, nil
	default:
		return "", fmt.Errorf("config: unknown mode %q (want any, fido2, or piv)", s)
	}
}

// Config is the daemon and CLI configuration loaded from YAML.
type Config struct {
	SocketPath        string      `yaml:"socket_path"`
	StoreDir          string      `yaml:"store_dir"`
	Mode              Mode        `yaml:"mode"`
	AuthTimeout       Duration    `yaml:"auth_timeout"`
	AllowUserSelfAuth bool        `yaml:"allow_user_self_auth"`
	FIDO2             FIDO2Config `yaml:"fido2"`
	PIV               PIVConfig   `yaml:"piv"`
}

// FIDO2Config configures FIDO2 / CTAP2 authentication behavior.
type FIDO2Config struct {
	RPID             string `yaml:"rp_id"`
	UserVerification string `yaml:"user_verification"` // required, preferred, discouraged
	Cue              bool   `yaml:"cue"`
	Transport        string `yaml:"transport"` // auto, hid, nfc
	StrictCounter    bool   `yaml:"strict_counter"`
}

// PIVConfig configures NIST SP 800-73 PIV smartcard authentication behavior.
type PIVConfig struct {
	Slot        string           `yaml:"slot"`         // 9a (default), 9c, 9e
	CABundle    string           `yaml:"ca_bundle"`    // PEM trust anchor file
	RequireCA   bool             `yaml:"require_ca"`   // fail closed if CABundle is unset
	CheckEKU    bool             `yaml:"check_eku"`    // require ClientAuth or SmartcardLogon EKU
	MapFromCert bool             `yaml:"map_from_cert"` // allow CA-verified cert UPN/email/CN mapping without explicit enrollment
	UPNDomain   string           `yaml:"upn_domain"`   // optional realm suffix when matching SAN UPN/email
	Revocation  RevocationConfig `yaml:"revocation"`
}

// RevocationConfig configures CRL and OCSP checks for PIV certificates.
type RevocationConfig struct {
	CRLFiles  []string `yaml:"crl_files"`
	FetchCRLs bool     `yaml:"fetch_crls"`
	OCSP      bool     `yaml:"ocsp"`
}

// Duration is a YAML-marshaled time.Duration.
type Duration time.Duration

// UnmarshalYAML parses a Go duration string (e.g. "45s").
func (d *Duration) UnmarshalYAML(v *yaml.Node) error {
	var s string
	if err := v.Decode(&s); err != nil {
		return err
	}
	if strings.TrimSpace(s) == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML formats d as a Go duration string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// DefaultSocketPath returns the platform-standard root daemon socket path.
func DefaultSocketPath() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/pam-smartcard/pam-smartcardd.sock"
	}
	return "/run/pam-smartcard/pam-smartcardd.sock"
}

// DefaultConfigPath returns the platform-standard YAML config file path.
func DefaultConfigPath() string {
	return "/etc/pam-smartcard/config.yaml"
}

// DefaultStoreDir returns the platform-standard per-user credential store dir.
func DefaultStoreDir() string {
	return "/etc/pam-smartcard/users"
}

// DefaultRPID returns "pam://<hostname>" (falling back to "pam://localhost").
func DefaultRPID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "localhost"
	}
	return "pam://" + strings.ToLower(strings.TrimSpace(host))
}

// Default returns a secure-by-default Config.
func Default() Config {
	return Config{
		SocketPath:        DefaultSocketPath(),
		StoreDir:          DefaultStoreDir(),
		Mode:              ModeAny,
		AuthTimeout:       Duration(45 * time.Second),
		AllowUserSelfAuth: false,
		FIDO2: FIDO2Config{
			RPID:             DefaultRPID(),
			UserVerification: "preferred",
			Cue:              true,
			Transport:        "auto",
			StrictCounter:    true,
		},
		PIV: PIVConfig{
			Slot:        "9a",
			CheckEKU:    true,
			MapFromCert: false,
		},
	}
}

// Load reads YAML configuration from path, overlaid on Default(). If path is
// empty or does not exist and optional is true, Default() is returned.
func Load(path string, optional bool) (Config, error) {
	cfg := Default()
	if strings.TrimSpace(path) == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return Config{}, fmt.Errorf("config: read %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("config: %s: %w", path, err)
	}
	return cfg, nil
}

// Validate checks cfg fields and fills missing normalized defaults.
func (c *Config) Validate() error {
	m, err := ParseMode(string(c.Mode))
	if err != nil {
		return err
	}
	c.Mode = m
	if strings.TrimSpace(c.SocketPath) == "" {
		c.SocketPath = DefaultSocketPath()
	}
	if strings.TrimSpace(c.StoreDir) == "" {
		c.StoreDir = DefaultStoreDir()
	}
	if c.AuthTimeout <= 0 {
		c.AuthTimeout = Duration(45 * time.Second)
	}
	if strings.TrimSpace(c.FIDO2.RPID) == "" {
		c.FIDO2.RPID = DefaultRPID()
	}
	switch strings.ToLower(strings.TrimSpace(c.FIDO2.UserVerification)) {
	case "", "preferred":
		c.FIDO2.UserVerification = "preferred"
	case "required", "discouraged":
		c.FIDO2.UserVerification = strings.ToLower(strings.TrimSpace(c.FIDO2.UserVerification))
	default:
		return fmt.Errorf("invalid fido2.user_verification %q", c.FIDO2.UserVerification)
	}
	switch strings.ToLower(strings.TrimSpace(c.FIDO2.Transport)) {
	case "", "auto":
		c.FIDO2.Transport = "auto"
	case "hid", "nfc":
		c.FIDO2.Transport = strings.ToLower(strings.TrimSpace(c.FIDO2.Transport))
	default:
		return fmt.Errorf("invalid fido2.transport %q", c.FIDO2.Transport)
	}
	switch strings.ToLower(strings.TrimSpace(c.PIV.Slot)) {
	case "", "9a":
		c.PIV.Slot = "9a"
	case "9c", "9e":
		c.PIV.Slot = strings.ToLower(strings.TrimSpace(c.PIV.Slot))
	default:
		return fmt.Errorf("invalid piv.slot %q (want 9a, 9c, or 9e)", c.PIV.Slot)
	}
	if c.PIV.RequireCA && strings.TrimSpace(c.PIV.CABundle) == "" {
		return errors.New("piv.require_ca is true but piv.ca_bundle is empty")
	}
	if c.PIV.MapFromCert && strings.TrimSpace(c.PIV.CABundle) == "" {
		return errors.New("piv.map_from_cert requires piv.ca_bundle for trust verification")
	}
	return nil
}

// UserRecordPath returns the validated file path for username inside dir.
func UserRecordPath(dir, username string) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	return filepath.Join(dir, username+".yaml"), nil
}

// ValidateUsername rejects empty, path-traversal, or control-character names.
func ValidateUsername(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("config: invalid username %q", name)
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00 \t\r\n") {
		return fmt.Errorf("config: invalid username %q", name)
	}
	for _, r := range name {
		if r < 0x21 || r == 0x7f {
			return fmt.Errorf("config: invalid username %q", name)
		}
	}
	return nil
}
