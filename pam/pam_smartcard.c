/*
 * pam_smartcard.c — Thin, zero-Go-runtime PAM module shim for Linux-PAM and
 * macOS OpenPAM.
 *
 * Security & architecture:
 *   - Pure C99 with zero external dependencies beyond POSIX libc and PAM
 *     headers. Safe to load into setuid/forking hosts (sudo, login, sshd, su).
 *   - Connects to pam-smartcardd over a root-owned Unix domain socket and
 *     verifies both lstat() socket ownership and kernel-verified peer UID
 *     (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS) before sending any data.
 *   - Relays PAM conversation prompts (PIN entry, touch cues) between the
 *     daemon and the host's pam_conv callback, immediately scrubbing PIN
 *     buffers in memory with a volatile wipe loop.
 *   - Uses platform-independent wire status/prompt codes mapped to native
 *     PAM_* constants so Linux-PAM and macOS OpenPAM never disagree.
 */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/ucred.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#ifndef DEFAULT_SOCKET_PATH
#define DEFAULT_SOCKET_PATH "/var/run/pam-smartcard/pam-smartcardd.sock"
#endif
#else
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#ifndef DEFAULT_SOCKET_PATH
#define DEFAULT_SOCKET_PATH "/run/pam-smartcard/pam-smartcardd.sock"
#endif
#endif

#define PROTO_VERSION       0x01u
#define FRAME_HEADER_SIZE   6u
#define MAX_PAYLOAD_SIZE    65536u
#define DEFAULT_TIMEOUT_SEC 60

/* Wire message types (must match ipc/protocol.go) */
#define MSG_AUTH_BEGIN      0x01u
#define MSG_PROMPT          0x02u
#define MSG_PROMPT_REPLY    0x03u
#define MSG_AUTH_RESULT     0x04u

/* TLV field tags (must match ipc/protocol.go) */
#define TAG_USERNAME        0x01u
#define TAG_SERVICE         0x02u
#define TAG_RHOST           0x03u
#define TAG_TTY             0x04u
#define TAG_MODE            0x05u
#define TAG_FLAGS           0x06u
#define TAG_DEVICE          0x07u
#define TAG_SLOT            0x08u
#define TAG_PROMPT_STYLE    0x10u
#define TAG_PROMPT_TEXT     0x11u
#define TAG_PROMPT_REPLY    0x12u
#define TAG_PROMPT_ERROR    0x13u
#define TAG_STATUS          0x20u
#define TAG_MESSAGE         0x21u

/* AuthFlags bitmask (must match ipc/protocol.go) */
#define FLAG_PIN_REQUIRED   (1u << 0)
#define FLAG_NOUSEROK       (1u << 1)
#define FLAG_CUE            (1u << 2)
#define FLAG_DEBUG          (1u << 3)
#define FLAG_NO_INTERACT    (1u << 4)

/* Canonical wire prompt styles */
#define WIRE_PROMPT_ECHO_OFF  1u
#define WIRE_PROMPT_ECHO_ON   2u
#define WIRE_PROMPT_ERROR_MSG 3u
#define WIRE_PROMPT_TEXT_INFO 4u

/* Canonical wire status codes */
#define WIRE_STATUS_SUCCESS           0u
#define WIRE_STATUS_AUTH_ERR          1u
#define WIRE_STATUS_USER_UNKNOWN      2u
#define WIRE_STATUS_IGNORE            3u
#define WIRE_STATUS_AUTHINFO_UNAVAIL  4u
#define WIRE_STATUS_CRED_INSUFFICIENT 5u
#define WIRE_STATUS_MAXTRIES          6u
#define WIRE_STATUS_ABORT             7u
#define WIRE_STATUS_SERVICE_ERR       8u

typedef struct {
    const char *socket_path;
    uid_t       socket_uid;
    const char *mode;
    const char *device;
    const char *slot;
    uint32_t    flags;
    int         timeout_sec;
} module_opts_t;

static void secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static void debug_log(const module_opts_t *opts, const char *fmt, ...) {
    if (!opts || (opts->flags & FLAG_DEBUG) == 0) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
#if defined(LOG_AUTHPRIV)
    vsyslog(LOG_AUTHPRIV | LOG_DEBUG, fmt, ap);
#else
    vsyslog(LOG_AUTH | LOG_DEBUG, fmt, ap);
#endif
    va_end(ap);
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static int parse_uid_str(const char *s, uid_t *out) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v > (unsigned long)UINT32_MAX) {
        return -1;
    }
    *out = (uid_t)v;
    return 0;
}

static int parse_int_range(const char *s, int min_v, int max_v, int *out) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < min_v || v > max_v) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static void parse_options(int argc, const char **argv, module_opts_t *opts) {
    memset(opts, 0, sizeof(*opts));
    opts->socket_path = DEFAULT_SOCKET_PATH;
    opts->socket_uid  = 0;
    opts->timeout_sec = DEFAULT_TIMEOUT_SEC;

    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        if (arg == NULL) {
            continue;
        }
        if (strncmp(arg, "socket=", 7) == 0 && arg[7] != '\0') {
            opts->socket_path = arg + 7;
        } else if (strncmp(arg, "socket_uid=", 11) == 0) {
            uid_t u = 0;
            if (parse_uid_str(arg + 11, &u) == 0) {
                opts->socket_uid = u;
            }
        } else if (strncmp(arg, "mode=", 5) == 0 && arg[5] != '\0') {
            opts->mode = arg + 5;
        } else if (strncmp(arg, "device=", 7) == 0 && arg[7] != '\0') {
            opts->device = arg + 7;
        } else if (strncmp(arg, "slot=", 5) == 0 && arg[5] != '\0') {
            opts->slot = arg + 5;
        } else if (strncmp(arg, "timeout=", 8) == 0) {
            int t = 0;
            if (parse_int_range(arg + 8, 1, 300, &t) == 0) {
                opts->timeout_sec = t;
            }
        } else if (strcmp(arg, "pin_required") == 0) {
            opts->flags |= FLAG_PIN_REQUIRED;
        } else if (strcmp(arg, "nouserok") == 0) {
            opts->flags |= FLAG_NOUSEROK;
        } else if (strcmp(arg, "cue") == 0) {
            opts->flags |= FLAG_CUE;
        } else if (strcmp(arg, "no_interact") == 0) {
            opts->flags |= FLAG_NO_INTERACT;
        } else if (strcmp(arg, "debug") == 0) {
            opts->flags |= FLAG_DEBUG;
        }
    }
}

static int verify_peer_uid(int fd, uid_t expected_uid) {
#if defined(__linux__)
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return -1;
    }
    return (cred.uid == expected_uid) ? 0 : -1;
#elif defined(__APPLE__)
    struct xucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) != 0) {
        return -1;
    }
    if (cred.cr_version != XUCRED_VERSION) {
        return -1;
    }
    return (cred.cr_uid == expected_uid) ? 0 : -1;
#else
    (void)fd;
    (void)expected_uid;
    return -1;
#endif
}

static int connect_daemon(const module_opts_t *opts) {
    struct stat st;
    if (lstat(opts->socket_path, &st) != 0) {
        debug_log(opts, "pam_smartcard: lstat(%s) failed: %s", opts->socket_path, strerror(errno));
        return -1;
    }
    if (!S_ISSOCK(st.st_mode)) {
        debug_log(opts, "pam_smartcard: %s is not a socket", opts->socket_path);
        return -1;
    }
    if (st.st_uid != opts->socket_uid) {
        debug_log(opts, "pam_smartcard: socket %s owned by uid %lu, expected %lu",
                  opts->socket_path, (unsigned long)st.st_uid, (unsigned long)opts->socket_uid);
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(opts->socket_path) >= sizeof(addr.sun_path)) {
        debug_log(opts, "pam_smartcard: socket path too long");
        return -1;
    }
    strcpy(addr.sun_path, opts->socket_path);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct timeval tv;
    tv.tv_sec  = opts->timeout_sec;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        debug_log(opts, "pam_smartcard: connect(%s) failed: %s", opts->socket_path, strerror(errno));
        close(fd);
        return -1;
    }

    if (verify_peer_uid(fd, opts->socket_uid) != 0) {
        debug_log(opts, "pam_smartcard: peer UID verification failed (expected %lu)",
                  (unsigned long)opts->socket_uid);
        close(fd);
        return -1;
    }

    return fd;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (n < 0) {
            if (errno == EINTR) {
                return -1;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_all(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0) {
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} buf_t;

static int buf_reserve(buf_t *b, size_t extra) {
    if (extra > MAX_PAYLOAD_SIZE || b->len > MAX_PAYLOAD_SIZE - extra) {
        return -1;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) {
        return 0;
    }
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < need) {
        ncap *= 2;
    }
    if (ncap > MAX_PAYLOAD_SIZE) {
        ncap = MAX_PAYLOAD_SIZE;
    }
    uint8_t *p = (uint8_t *)malloc(ncap);
    if (p == NULL) {
        return -1;
    }
    if (b->data != NULL) {
        memcpy(p, b->data, b->len);
        secure_zero(b->data, b->cap);
        free(b->data);
    }
    b->data = p;
    b->cap  = ncap;
    return 0;
}

static void buf_free(buf_t *b) {
    if (b->data != NULL) {
        secure_zero(b->data, b->cap);
        free(b->data);
        b->data = NULL;
    }
    b->len = 0;
    b->cap = 0;
}

static int tlv_append_bytes(buf_t *b, uint8_t tag, const uint8_t *val, size_t len) {
    if (len > 0xffffu) {
        return -1;
    }
    if (buf_reserve(b, 3 + len) != 0) {
        return -1;
    }
    b->data[b->len++] = tag;
    write_be16(b->data + b->len, (uint16_t)len);
    b->len += 2;
    if (len > 0) {
        memcpy(b->data + b->len, val, len);
        b->len += len;
    }
    return 0;
}

static int tlv_append_str(buf_t *b, uint8_t tag, const char *s) {
    if (s == NULL || *s == '\0') {
        return 0;
    }
    return tlv_append_bytes(b, tag, (const uint8_t *)s, strlen(s));
}

static int tlv_append_u32(buf_t *b, uint8_t tag, uint32_t v) {
    uint8_t raw[4];
    write_be32(raw, v);
    return tlv_append_bytes(b, tag, raw, sizeof(raw));
}

static int send_frame(int fd, uint8_t msg_type, const uint8_t *payload, size_t len) {
    if (len > MAX_PAYLOAD_SIZE) {
        return -1;
    }
    uint8_t hdr[FRAME_HEADER_SIZE];
    hdr[0] = PROTO_VERSION;
    hdr[1] = msg_type;
    write_be32(hdr + 2, (uint32_t)len);
    if (write_all(fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    if (len > 0 && write_all(fd, payload, len) != 0) {
        return -1;
    }
    return 0;
}

static int recv_frame(int fd, uint8_t *msg_type, uint8_t **payload_out, size_t *len_out) {
    uint8_t hdr[FRAME_HEADER_SIZE];
    if (read_all(fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    if (hdr[0] != PROTO_VERSION) {
        return -1;
    }
    uint32_t len = read_be32(hdr + 2);
    if (len > MAX_PAYLOAD_SIZE) {
        return -1;
    }
    uint8_t *buf = NULL;
    if (len > 0) {
        buf = (uint8_t *)malloc(len);
        if (buf == NULL) {
            return -1;
        }
        if (read_all(fd, buf, len) != 0) {
            secure_zero(buf, len);
            free(buf);
            return -1;
        }
    }
    *msg_type    = hdr[1];
    *payload_out = buf;
    *len_out     = len;
    return 0;
}

static int map_wire_prompt_style(uint8_t style, int *pam_style) {
    switch (style) {
    case WIRE_PROMPT_ECHO_OFF:
        *pam_style = PAM_PROMPT_ECHO_OFF;
        return 0;
    case WIRE_PROMPT_ECHO_ON:
        *pam_style = PAM_PROMPT_ECHO_ON;
        return 0;
    case WIRE_PROMPT_ERROR_MSG:
        *pam_style = PAM_ERROR_MSG;
        return 0;
    case WIRE_PROMPT_TEXT_INFO:
        *pam_style = PAM_TEXT_INFO;
        return 0;
    default:
        return -1;
    }
}

static int map_wire_status(uint32_t st) {
    switch (st) {
    case WIRE_STATUS_SUCCESS:
        return PAM_SUCCESS;
    case WIRE_STATUS_AUTH_ERR:
        return PAM_AUTH_ERR;
    case WIRE_STATUS_USER_UNKNOWN:
        return PAM_USER_UNKNOWN;
    case WIRE_STATUS_IGNORE:
        return PAM_IGNORE;
    case WIRE_STATUS_AUTHINFO_UNAVAIL:
        return PAM_AUTHINFO_UNAVAIL;
    case WIRE_STATUS_CRED_INSUFFICIENT:
        return PAM_CRED_INSUFFICIENT;
    case WIRE_STATUS_MAXTRIES:
        return PAM_MAXTRIES;
    case WIRE_STATUS_ABORT:
        return PAM_ABORT;
    case WIRE_STATUS_SERVICE_ERR:
    default:
        return PAM_SERVICE_ERR;
    }
}

static int handle_prompt_frame(pam_handle_t *pamh, int fd, const uint8_t *payload, size_t len) {
    uint8_t style = 0;
    int has_style = 0;
    char *text = NULL;

    size_t i = 0;
    while (i < len) {
        if (i + 3 > len) {
            free(text);
            return -1;
        }
        uint8_t tag = payload[i];
        uint16_t vlen = read_be16(payload + i + 1);
        i += 3;
        if (i + vlen > len) {
            free(text);
            return -1;
        }
        if (tag == TAG_PROMPT_STYLE && vlen == 1) {
            style = payload[i];
            has_style = 1;
        } else if (tag == TAG_PROMPT_TEXT) {
            free(text);
            text = (char *)malloc((size_t)vlen + 1);
            if (text == NULL) {
                return -1;
            }
            if (vlen > 0) {
                memcpy(text, payload + i, vlen);
            }
            text[vlen] = '\0';
        }
        i += vlen;
    }

    int pam_style = 0;
    if (!has_style || map_wire_prompt_style(style, &pam_style) != 0) {
        free(text);
        return -1;
    }

    const void *conv_void = NULL;
    int conv_rc = pam_get_item(pamh, PAM_CONV, &conv_void);
    const struct pam_conv *conv = (const struct pam_conv *)conv_void;

    buf_t reply_buf = {0};
    int send_rc = -1;

    if (conv_rc != PAM_SUCCESS || conv == NULL || conv->conv == NULL) {
        if (tlv_append_u32(&reply_buf, TAG_PROMPT_ERROR, (uint32_t)PAM_CONV_ERR) == 0) {
            send_rc = send_frame(fd, MSG_PROMPT_REPLY, reply_buf.data, reply_buf.len);
        }
        buf_free(&reply_buf);
        free(text);
        return send_rc;
    }

    struct pam_message msg;
    msg.msg_style = pam_style;
    msg.msg       = (text != NULL) ? text : "";
    const struct pam_message *msgs[1] = { &msg };
    struct pam_response *resp = NULL;

    int rc = conv->conv(1, msgs, &resp, conv->appdata_ptr);
    if (rc != PAM_SUCCESS) {
        if (tlv_append_u32(&reply_buf, TAG_PROMPT_ERROR, (uint32_t)rc) == 0) {
            send_rc = send_frame(fd, MSG_PROMPT_REPLY, reply_buf.data, reply_buf.len);
        }
    } else {
        int ok = 0;
        if (resp != NULL && resp[0].resp != NULL) {
            size_t rlen = strlen(resp[0].resp);
            ok = tlv_append_bytes(&reply_buf, TAG_PROMPT_REPLY,
                                  (const uint8_t *)resp[0].resp, rlen);
            secure_zero(resp[0].resp, rlen);
            free(resp[0].resp);
            resp[0].resp = NULL;
        }
        if (ok == 0) {
            send_rc = send_frame(fd, MSG_PROMPT_REPLY, reply_buf.data, reply_buf.len);
        }
    }

    if (resp != NULL) {
        if (resp[0].resp != NULL) {
            secure_zero(resp[0].resp, strlen(resp[0].resp));
            free(resp[0].resp);
        }
        free(resp);
    }
    buf_free(&reply_buf);
    free(text);
    return send_rc;
}

static int parse_result_frame(const module_opts_t *opts, const uint8_t *payload, size_t len, int *pam_rc) {
    uint32_t status = WIRE_STATUS_SERVICE_ERR;
    int has_status = 0;
    char msg_buf[256];
    msg_buf[0] = '\0';

    size_t i = 0;
    while (i < len) {
        if (i + 3 > len) {
            return -1;
        }
        uint8_t tag = payload[i];
        uint16_t vlen = read_be16(payload + i + 1);
        i += 3;
        if (i + vlen > len) {
            return -1;
        }
        if (tag == TAG_STATUS && vlen == 4) {
            status = read_be32(payload + i);
            has_status = 1;
        } else if (tag == TAG_MESSAGE) {
            size_t n = vlen < sizeof(msg_buf) - 1 ? vlen : sizeof(msg_buf) - 1;
            memcpy(msg_buf, payload + i, n);
            msg_buf[n] = '\0';
        }
        i += vlen;
    }
    if (!has_status) {
        return -1;
    }
    if (msg_buf[0] != '\0') {
        debug_log(opts, "pam_smartcard: daemon result status=%u msg=%s", status, msg_buf);
    }
    *pam_rc = map_wire_status(status);
    return 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    module_opts_t opts;
    parse_options(argc, argv, &opts);
    if ((flags & PAM_SILENT) != 0) {
        opts.flags &= ~FLAG_CUE;
    }

    const char *username = NULL;
    if (pam_get_user(pamh, &username, NULL) != PAM_SUCCESS || username == NULL || *username == '\0') {
        debug_log(&opts, "pam_smartcard: unable to determine PAM user");
        return PAM_USER_UNKNOWN;
    }

    const void *item = NULL;
    const char *service = NULL;
    const char *rhost   = NULL;
    const char *tty     = NULL;
    if (pam_get_item(pamh, PAM_SERVICE, &item) == PAM_SUCCESS && item != NULL) {
        service = (const char *)item;
    }
    if (pam_get_item(pamh, PAM_RHOST, &item) == PAM_SUCCESS && item != NULL) {
        rhost = (const char *)item;
    }
    if (pam_get_item(pamh, PAM_TTY, &item) == PAM_SUCCESS && item != NULL) {
        tty = (const char *)item;
    }

    int fd = connect_daemon(&opts);
    if (fd < 0) {
        return PAM_AUTHINFO_UNAVAIL;
    }

    buf_t begin = {0};
    if (tlv_append_str(&begin, TAG_USERNAME, username) != 0 ||
        tlv_append_str(&begin, TAG_SERVICE, service) != 0 ||
        tlv_append_str(&begin, TAG_RHOST, rhost) != 0 ||
        tlv_append_str(&begin, TAG_TTY, tty) != 0 ||
        tlv_append_str(&begin, TAG_MODE, opts.mode) != 0 ||
        (opts.flags != 0 && tlv_append_u32(&begin, TAG_FLAGS, opts.flags) != 0) ||
        tlv_append_str(&begin, TAG_DEVICE, opts.device) != 0 ||
        tlv_append_str(&begin, TAG_SLOT, opts.slot) != 0 ||
        send_frame(fd, MSG_AUTH_BEGIN, begin.data, begin.len) != 0) {
        buf_free(&begin);
        close(fd);
        return PAM_SERVICE_ERR;
    }
    buf_free(&begin);

    int pam_rc = PAM_AUTH_ERR;
    for (;;) {
        uint8_t msg_type = 0;
        uint8_t *payload = NULL;
        size_t plen = 0;
        if (recv_frame(fd, &msg_type, &payload, &plen) != 0) {
            pam_rc = PAM_AUTHINFO_UNAVAIL;
            break;
        }
        if (msg_type == MSG_PROMPT) {
            int prc = handle_prompt_frame(pamh, fd, payload, plen);
            secure_zero(payload, plen);
            free(payload);
            if (prc != 0) {
                pam_rc = PAM_CONV_ERR;
                break;
            }
            continue;
        }
        if (msg_type == MSG_AUTH_RESULT) {
            if (parse_result_frame(&opts, payload, plen, &pam_rc) != 0) {
                pam_rc = PAM_SERVICE_ERR;
            }
            secure_zero(payload, plen);
            free(payload);
            break;
        }
        secure_zero(payload, plen);
        free(payload);
        pam_rc = PAM_SERVICE_ERR;
        break;
    }

    close(fd);
    return pam_rc;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}
