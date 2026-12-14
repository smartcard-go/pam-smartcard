/*
 * pam_e2e_harness.c — Standalone C PAM host driver for testing the compiled
 * pam_smartcard.so end-to-end against a live pam-smartcardd Unix socket.
 *
 * Exports mock pam_get_user and pam_get_item symbols (-rdynamic) so dlopen'd
 * pam_smartcard.so calls directly into our controlled PAM handle and pam_conv
 * callback without modifying /etc/pam.d.
 *
 * Usage:
 *   pam_e2e_harness <so_path> <username> <service> <pin_reply> [pam_module_args...]
 *
 * Outputs structured lines on stdout:
 *   INFO:<msg>
 *   PROMPT:<msg>
 *   SETCRED:<rc>
 *   ACCT:<rc>
 *   AUTH:<rc>:<name>
 */

#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <security/pam_appl.h>
#include <security/pam_modules.h>

struct pam_handle {
    const char            *user;
    const char            *service;
    const char            *rhost;
    const char            *tty;
    const struct pam_conv *conv;
};

static int test_conv(int num_msg, const struct pam_message **msg,
                     struct pam_response **resp, void *appdata_ptr) {
    const char *pin = (const char *)appdata_ptr;
    struct pam_response *r = (struct pam_response *)calloc((size_t)num_msg, sizeof(*r));
    if (r == NULL) {
        return PAM_BUF_ERR;
    }
    for (int i = 0; i < num_msg; i++) {
        switch (msg[i]->msg_style) {
        case PAM_TEXT_INFO:
            printf("INFO:%s\n", msg[i]->msg ? msg[i]->msg : "");
            fflush(stdout);
            break;
        case PAM_ERROR_MSG:
            printf("ERROR:%s\n", msg[i]->msg ? msg[i]->msg : "");
            fflush(stdout);
            break;
        case PAM_PROMPT_ECHO_OFF:
        case PAM_PROMPT_ECHO_ON:
            printf("PROMPT:%s\n", msg[i]->msg ? msg[i]->msg : "");
            fflush(stdout);
            if (pin != NULL) {
                r[i].resp = strdup(pin);
                if (r[i].resp == NULL) {
                    free(r);
                    return PAM_BUF_ERR;
                }
            }
            break;
        default:
            free(r);
            return PAM_CONV_ERR;
        }
    }
    *resp = r;
    return PAM_SUCCESS;
}

int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt) {
    (void)prompt;
    if (pamh->user == NULL) {
        return PAM_SYSTEM_ERR;
    }
    *user = pamh->user;
    return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *pamh, int item_type, const void **item) {
    if (item == NULL) {
        return PAM_SYSTEM_ERR;
    }
    switch (item_type) {
    case PAM_USER:
        *item = pamh->user;
        return PAM_SUCCESS;
    case PAM_SERVICE:
        *item = pamh->service;
        return PAM_SUCCESS;
    case PAM_RHOST:
        *item = pamh->rhost;
        return PAM_SUCCESS;
    case PAM_TTY:
        *item = pamh->tty;
        return PAM_SUCCESS;
    case PAM_CONV:
        *item = pamh->conv;
        return PAM_SUCCESS;
    default:
        *item = NULL;
        return PAM_SUCCESS;
    }
}

static const char *pam_rc_name(int rc) {
    switch (rc) {
    case PAM_SUCCESS:           return "PAM_SUCCESS";
    case PAM_AUTH_ERR:          return "PAM_AUTH_ERR";
    case PAM_USER_UNKNOWN:      return "PAM_USER_UNKNOWN";
    case PAM_IGNORE:            return "PAM_IGNORE";
    case PAM_AUTHINFO_UNAVAIL:  return "PAM_AUTHINFO_UNAVAIL";
    case PAM_CRED_INSUFFICIENT: return "PAM_CRED_INSUFFICIENT";
    case PAM_CONV_ERR:          return "PAM_CONV_ERR";
    case PAM_SERVICE_ERR:       return "PAM_SERVICE_ERR";
    default:                    return "PAM_OTHER";
    }
}

typedef int (*pam_sm_fn)(pam_handle_t *, int, int, const char **);

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <so_path> <user> <service> <pin> [pam_args...]\n", argv[0]);
        return 2;
    }
    const char *so_path = argv[1];
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen(%s): %s\n", so_path, dlerror());
        return 3;
    }

    pam_sm_fn auth_fn    = (pam_sm_fn)(uintptr_t)dlsym(handle, "pam_sm_authenticate");
    pam_sm_fn setcred_fn = (pam_sm_fn)(uintptr_t)dlsym(handle, "pam_sm_setcred");
    pam_sm_fn acct_fn    = (pam_sm_fn)(uintptr_t)dlsym(handle, "pam_sm_acct_mgmt");
    if (!auth_fn || !setcred_fn || !acct_fn) {
        fprintf(stderr, "missing PAM entry points in %s\n", so_path);
        dlclose(handle);
        return 4;
    }

    struct pam_conv conv = {
        .conv        = test_conv,
        .appdata_ptr = (void *)argv[4],
    };
    struct pam_handle pamh = {
        .user    = argv[2],
        .service = argv[3],
        .rhost   = "127.0.0.1",
        .tty     = "/dev/pts/0",
        .conv    = &conv,
    };

    int pam_argc = argc - 5;
    const char **pam_argv = (const char **)(argv + 5);

    int rc_setcred = setcred_fn(&pamh, 0, pam_argc, pam_argv);
    int rc_acct    = acct_fn(&pamh, 0, pam_argc, pam_argv);
    int rc_auth    = auth_fn(&pamh, 0, pam_argc, pam_argv);

    printf("SETCRED:%s\n", pam_rc_name(rc_setcred));
    printf("ACCT:%s\n", pam_rc_name(rc_acct));
    printf("AUTH:%s\n", pam_rc_name(rc_auth));
    fflush(stdout);

    dlclose(handle);
    return 0;
}
