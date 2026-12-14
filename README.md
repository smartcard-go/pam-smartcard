# pam-smartcard

Cross-platform **Linux-PAM** and **macOS OpenPAM** smartcard authentication
stack supporting vendor-neutral **FIDO2 (CTAP2)** security keys and **NIST SP
800-73 PIV** smartcards.

## Architecture

Running the Go runtime (background OS threads, signals, allocator) directly
inside a `setuid` or forking PAM host (`sudo`, `login`, `sshd`, `su`) is
unsafe. `pam-smartcard` isolates the PAM host from Go completely:

```
sudo / login / sshd / macOS sudo_local
  └─ pam_smartcard.so        (thin C99 PAM shim, zero Go runtime, zero external deps)
       │  Unix domain socket (/run/pam-smartcard/pam-smartcardd.sock, 0600, root-owned)
       │  Mutual kernel peer-UID check (SO_PEERCRED / LOCAL_PEERCRED)
       │  Length-prefixed binary TLV protocol with bidirectional pam_conv relay
       ▼
  pam-smartcardd             (hardened Go 1.27 daemon via smartcard-go/daemonkit)
    ├─ FIDO2 / CTAP2         (smartcard-go/ctap — USB HID & PC/SC NFC)
    └─ PIV SP 800-73         (smartcard-go/piv  — PC/SC X.509 + CA + CRL/OCSP + hardware PoP)
```

### Security properties

- **Zero Go runtime in PAM hosts**: `pam_smartcard.so` is pure C99 (`-Wall -Wextra -Werror -Wpedantic`), reentrant, allocates no global mutable state, and installs no signal handlers.
- **Mutual peer authentication**: The C shim checks `lstat()` socket ownership **and** `SO_PEERCRED` / `LOCAL_PEERCRED` on the connected fd (default `socket_uid=0`). The Go daemon checks `daemonkit/ipc.ExtractPeer` on every connection, rejecting non-root peers unless `allow_user_self_auth: true` is explicitly configured (in which case non-root callers may only authenticate their own OS UID).
- **Secret hygiene**: PIN buffers are scrubbed with a volatile wipe loop in C (`secure_zero`) before `free()`, and wiped with `daemonkit/memsec.WipeBytes` in Go. `pam-smartcardd` disables core dumps and `ptrace` on startup via `memsec.HardenProcess()`.
- **FIDO2 anti-cloning & UV**: Verifies WebAuthn RP ID hash, `UP` (and `UV` when required) flags, COSE signature, and monotonic `signCount` rollback detection with atomic 0600 store updates.
- **PIV cryptographic proof-of-possession**: Verifies certificate validity, `KeyUsage`, `ExtendedKeyUsage` (`ClientAuth` or Microsoft Smartcard Logon), X.509 CA chain, optional CRL/OCSP revocation (`clikit/pki.CheckRevocation`), and signs a fresh 32-byte random hardware challenge with the card's private key.

## Building

```bash
make build   # builds pam_smartcard.so, pam-smartcardd, and pam-smartcard
make test    # runs CGO_ENABLED=0 unit tests + CGO_ENABLED=1 -race + C PAM dlopen E2E tests
make vet     # cross-platform go vet (Linux + macOS)
```

Requires a C99 compiler (`cc`), PAM development headers (`libpam0g-dev` on
Debian/Ubuntu, `pam-devel` on Fedora/RHEL, built-in SDK on macOS), and Go 1.27+.

## Installation & Configuration

### 1. Install binaries & PAM module

**Linux:**
```bash
sudo install -m 0755 pam-smartcardd pam-smartcard /usr/local/bin/
sudo install -m 0644 pam_smartcard.so /lib/security/pam_smartcard.so   # or /lib/x86_64-linux-gnu/security/
sudo install -m 0644 packaging/pam-smartcardd.service /etc/systemd/system/
sudo systemctl enable --now pam-smartcardd
```

**macOS:**
```bash
sudo install -m 0755 pam-smartcardd pam-smartcard /usr/local/bin/
sudo install -m 0644 pam_smartcard.so /usr/local/lib/pam/pam_smartcard.so
sudo install -m 0644 packaging/com.smartcardgo.pam-smartcardd.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.smartcardgo.pam-smartcardd.plist
```

### 2. Configure `/etc/pam-smartcard/config.yaml`

```yaml
socket_path: /run/pam-smartcard/pam-smartcardd.sock
store_dir: /etc/pam-smartcard/users
mode: any            # any | fido2 | piv
auth_timeout: 45s

fido2:
  rp_id: pam://workstation.example.com
  user_verification: preferred   # required | preferred | discouraged
  cue: true
  transport: auto                # auto | hid | nfc
  strict_counter: true

piv:
  slot: 9a                       # 9a | 9c | 9e
  ca_bundle: /etc/pam-smartcard/ca.pem
  require_ca: true
  check_eku: true
  map_from_cert: false           # set true to map CA-trusted SAN UPN/email/CN to usernames
  upn_domain: example.com
  revocation:
    crl_files: []
    fetch_crls: false
    ocsp: false
```

### 3. Enroll credentials

```bash
# Enroll a FIDO2 security key (USB HID or NFC)
sudo pam-smartcard enroll fido2 --user alice --label primary-key

# Or migrate existing pam_u2f keys
sudo pam-smartcard import-u2f /etc/Yubico/u2f_keys

# Enroll a PIV smartcard certificate (slot 9A)
sudo pam-smartcard enroll piv --user alice --slot 9a --label work-piv

# Inspect & test before touching /etc/pam.d
sudo pam-smartcard list alice
sudo pam-smartcard test-daemon alice --mode any
```

### 4. Enable in PAM

**Linux (`/etc/pam.d/sudo`):**
```pam
auth sufficient pam_smartcard.so nouserok cue
```

**macOS (`/etc/pam.d/sudo_local`):**
```pam
auth sufficient /usr/local/lib/pam/pam_smartcard.so nouserok cue
```

### PAM Module Options

| Option | Default | Description |
|---|---|---|
| `mode=<any\|fido2\|piv>` | daemon config | Override authentication mode for this PAM service |
| `pin_required` | off | Require FIDO2 UV/PIN or PIV PIN |
| `nouserok` | off | Return `PAM_IGNORE` if user has no enrolled credentials |
| `cue` | off | Send `"Please touch your security key..."` via `pam_conv` |
| `no_interact` | off | Do not invoke `pam_conv` for PIN entry |
| `device=<selector>` | any | Target a specific FIDO2 device or PC/SC reader |
| `slot=<9a\|9c\|9e>` | `9a` | Override PIV slot |
| `socket=<path>` | platform default | Override daemon Unix socket path |
| `socket_uid=<uid>` | `0` | Expected daemon socket/peer owner UID |
| `timeout=<sec>` | `60` | Socket I/O timeout in seconds (`1..300`) |
| `debug` | off | Log diagnostic messages to `syslog` (`LOG_AUTHPRIV`) |

## License

MIT — see [LICENSE](LICENSE).
