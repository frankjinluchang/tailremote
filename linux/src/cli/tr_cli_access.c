#include "cli/tr_cli.h"
#include "tr_json.h"
#include "tr_settings.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TR_ACCESS_CMD_MAX_LABEL_BYTES 128

static void secure_wipe_cli(void *ptr, size_t len);

static void access_usage(FILE *stream) {
    fprintf(stream,
            "Usage: tailremote access <command> [options]\n"
            "\n"
            "Commands:\n"
            "  list                              List pending requests, approved devices, and blocked sources\n"
            "  pending                           List pending approval requests\n"
            "  devices                           List approved devices\n"
            "  approve <id|code>                 Approve a pending request (id or display code)\n"
            "                                    and trust the device persistently\n"
            "  deny <id|code>                    Deny a pending request (id or display code)\n"
            "  revoke <device-id>                Revoke an approved device and close its sessions\n"
            "  denied list                       List blocked sources\n"
            "  denied remove <ip> --transport <serve|direct>\n"
            "                                    Remove a blocked source from disk\n"
            "  device add --label <text> --unattended --cookie-out <path>\n"
            "                                    Create an approved unattended device and\n"
            "                                    write its cookie to an exclusive 0600 file\n"
            "\n"
            "Options:\n"
            "  --json                            Print machine-readable JSON\n"
            "  --port <N>                        Local admin port override\n");
}

static int access_fail_permission_denied(uint16_t port) {
    char msg[384];
    snprintf(msg, sizeof(msg),
             "Cannot access the local TailRemote admin socket for port %u: permission denied. "
             "Run this command as the host user (for example: sudo -u <host-user> "
             "tailremote access ...).",
             (unsigned)port);
    return tr_cli_fail(msg);
}

static int report_api_error(uint16_t port, int status, const char *body, size_t body_len) {
    char msg[256] = {0};
    if (!tr_cli_extract_error(body, body_len, msg, sizeof(msg))) {
        if (status > 0) snprintf(msg, sizeof(msg), "Request failed (HTTP %d).", status);
        else snprintf(msg, sizeof(msg), "Request failed.");
    }
    (void)port;
    return tr_cli_fail(msg);
}

/* Returns true on HTTP 2xx responses; otherwise prints a safe error (never the
 * response body beyond the generic `error` field) and returns false. */
static bool access_api_call(uint16_t port, const char *method, const char *path,
                            const char *json_body, int *status_out, char **body_out,
                            size_t *body_len_out) {
    if (status_out) *status_out = 0;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0;
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    tr_cli_http_err_t err = tr_cli_local_http(port, method, path, json_body, 5000,
                                              &status, &body, &body_len);
    if (err != TR_CLI_HTTP_OK) {
        if (body && body_len > 0) secure_wipe_cli(body, body_len);
        free(body);
        if (err == TR_CLI_HTTP_INSECURE_OVERRIDE) {
            (void)tr_cli_fail_admin_socket_override();
            return false;
        }
        if (err == TR_CLI_HTTP_PERMISSION_DENIED) {
            (void)access_fail_permission_denied(port);
            return false;
        }
        char msg[384];
        if (err == TR_CLI_HTTP_NOT_RUNNING) {
            snprintf(msg, sizeof(msg),
                     "TailRemote host is not running, or the local admin socket for port %u is "
                     "unavailable. If the host was upgraded, restart it.",
                     (unsigned)port);
        } else if (err == TR_CLI_HTTP_TIMEOUT) {
            snprintf(msg, sizeof(msg), "Timed out waiting for the local admin socket on port %u.",
                     (unsigned)port);
        } else if (err == TR_CLI_HTTP_TOO_LARGE) {
            snprintf(msg, sizeof(msg),
                     "Local admin response from port %u is too large to read "
                     "(exceeds 512 KiB).",
                     (unsigned)port);
        } else if (tr_cli_local_http_last_error()[0]) {
            snprintf(msg, sizeof(msg), "Local admin request on port %u failed: %s",
                     (unsigned)port, tr_cli_local_http_last_error());
        } else {
            snprintf(msg, sizeof(msg), "Local admin request on port %u failed.",
                     (unsigned)port);
        }
        tr_cli_fail(msg);
        return false;
    }
    if (status < 200 || status >= 300) {
        report_api_error(port, status, body, body_len);
        if (body && body_len > 0) secure_wipe_cli(body, body_len);
        free(body);
        return false;
    }
    if (status_out) *status_out = status;
    if (body_out) *body_out = body;
    else free(body);
    if (body_len_out) *body_len_out = body ? body_len : 0;
    return true;
}

static void jv_write(tr_jb_t *jb, const tr_jv_t *v) {
    if (!v) {
        tr_jb_null(jb);
        return;
    }
    switch (v->type) {
    case TR_JV_NULL:
        tr_jb_null(jb);
        break;
    case TR_JV_BOOL:
        tr_jb_bool(jb, v->u.b);
        break;
    case TR_JV_NUMBER:
        if (v->u.num.is_int) tr_jb_int(jb, v->u.num.i);
        else tr_jb_double(jb, v->u.num.d);
        break;
    case TR_JV_STRING:
        tr_jb_strn(jb, v->u.str.s ? v->u.str.s : "",
                   v->u.str.s ? v->u.str.len : 0);
        break;
    case TR_JV_ARRAY:
        tr_jb_arr_begin(jb);
        for (size_t i = 0; i < v->u.arr.count; ++i) jv_write(jb, v->u.arr.items[i]);
        tr_jb_arr_end(jb);
        break;
    case TR_JV_OBJECT:
        tr_jb_obj_begin(jb);
        for (size_t i = 0; i < v->u.obj.count; ++i) {
            tr_jb_key(jb, v->u.obj.pairs[i].key ? v->u.obj.pairs[i].key : "");
            jv_write(jb, v->u.obj.pairs[i].val);
        }
        tr_jb_obj_end(jb);
        break;
    }
}

static bool fetch_state(uint16_t port, tr_jv_t **root_out, char **raw_out,
                        size_t *raw_len_out) {
    if (root_out) *root_out = NULL;
    if (raw_out) *raw_out = NULL;
    if (raw_len_out) *raw_len_out = 0;
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    if (!access_api_call(port, "GET", "/api/access", NULL, &status, &body, &body_len)) {
        return false;
    }
    tr_jv_t *root = tr_json_parse(body, body_len);
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        free(body);
        tr_cli_fail("Invalid response from the local admin endpoint.");
        return false;
    }
    if (root_out) *root_out = root;
    else tr_json_free(root);
    if (raw_out) *raw_out = body;
    else free(body);
    if (raw_len_out) *raw_len_out = body_len;
    return true;
}

static void print_json_body(const char *body, size_t len) {
    if (len > 0) fwrite(body, 1, len, stdout);
    if (len == 0 || body[len - 1] != '\n') fputc('\n', stdout);
}

static const char *pending_label(const tr_jv_t *p) {
    const char *name = tr_jv_str(tr_jv_get(p, "name"), "");
    if (name[0]) return name;
    const char *login = tr_jv_str(tr_jv_get(p, "login"), "");
    if (login[0]) return login;
    const char *peer = tr_jv_str(tr_jv_get(p, "peer"), "");
    if (peer[0]) return peer;
    const char *ip = tr_jv_str(tr_jv_get(p, "ip"), "");
    if (ip[0]) return ip;
    return "Unknown device";
}

static const char *device_label(const tr_jv_t *d) {
    const char *name = tr_jv_str(tr_jv_get(d, "name"), "");
    if (name[0]) return name;
    const char *login = tr_jv_str(tr_jv_get(d, "login"), "");
    if (login[0]) return login;
    const char *peer = tr_jv_str(tr_jv_get(d, "peer"), "");
    if (peer[0]) return peer;
    const char *ip = tr_jv_str(tr_jv_get(d, "ip"), "");
    if (ip[0]) return ip;
    return "Unknown device";
}

static void print_pending(const tr_jv_t *state) {
    const tr_jv_t *pending = tr_jv_get(state, "pending");
    size_t n = tr_jv_is_arr(pending) ? tr_jv_len(pending) : 0;
    printf("Pending requests: %zu\n", n);
    for (size_t i = 0; i < n; ++i) {
        const tr_jv_t *p = tr_jv_at(pending, i);
        if (!tr_jv_is_obj(p)) continue;
        const char *id = tr_jv_str(tr_jv_get(p, "id"), "");
        const char *code = tr_jv_str(tr_jv_get(p, "code"), "");
        int64_t expires = tr_jv_i64(tr_jv_get(p, "expiresAt"), 0);
        const char *ip = tr_jv_str(tr_jv_get(p, "ip"), "");
        if (!ip[0]) ip = tr_jv_str(tr_jv_get(p, "peer"), "");
        printf("  - id: %s\n", id);
        printf("    code: %s\n", code[0] ? code : "(none)");
        printf("    device: %s\n", pending_label(p));
        printf("    platform: %s\n", tr_jv_str(tr_jv_get(p, "platform"), ""));
        printf("    transport: %s\n", tr_jv_str(tr_jv_get(p, "transport"), ""));
        if (ip[0]) printf("    address: %s\n", ip);
        printf("    expiresAt: %lld\n", (long long)expires);
    }
}

static void print_devices(const tr_jv_t *state) {
    const tr_jv_t *devices = tr_jv_get(state, "devices");
    size_t n = tr_jv_is_arr(devices) ? tr_jv_len(devices) : 0;
    printf("Approved devices: %zu\n", n);
    for (size_t i = 0; i < n; ++i) {
        const tr_jv_t *d = tr_jv_at(devices, i);
        if (!tr_jv_is_obj(d)) continue;
        const char *id = tr_jv_str(tr_jv_get(d, "id"), "");
        bool unattended = tr_jv_bool(tr_jv_get(d, "unattended"), false);
        int64_t last_seen = tr_jv_i64(tr_jv_get(d, "lastSeen"), 0);
        printf("  - id: %s\n", id);
        printf("    label: %s\n", device_label(d));
        printf("    kind: %s\n", unattended ? "unattended" : "attended");
        printf("    platform: %s\n", tr_jv_str(tr_jv_get(d, "platform"), ""));
        printf("    activeSessions: %lld\n",
               (long long)tr_jv_i64(tr_jv_get(d, "activeSessions"), 0));
        int64_t created = tr_jv_i64(tr_jv_get(d, "createdAt"), 0);
        if (created > 0) printf("    createdAt: %lld\n", (long long)created);
        if (last_seen > 0) printf("    lastSeen: %lld\n", (long long)last_seen);
        else printf("    lastSeen: never\n");
    }
}

static void print_blocked(const tr_jv_t *state) {
    const tr_jv_t *blocked = tr_jv_get(state, "denied");
    size_t n = tr_jv_is_arr(blocked) ? tr_jv_len(blocked) : 0;
    printf("Blocked sources: %zu\n", n);
    if (n == 0) {
        printf("No blocked sources.\n");
        return;
    }
    for (size_t i = 0; i < n; ++i) {
        const tr_jv_t *b = tr_jv_at(blocked, i);
        if (!tr_jv_is_obj(b)) continue;
        printf("  - address: %s\n", tr_jv_str(tr_jv_get(b, "ip"), ""));
        printf("    transport: %s\n", tr_jv_str(tr_jv_get(b, "transport"), ""));
    }
}

static bool is_safe_id_arg(const char *s) {
    if (!s || !s[0]) return false;
    size_t len = strlen(s);
    if (len > 64) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

static int cmd_list(uint16_t port, bool json, bool pending_only, bool devices_only) {
    if (pending_only && devices_only) return tr_cli_fail("Invalid command.");
    if (json && !pending_only && !devices_only) {
        int status = 0;
        char *body = NULL;
        size_t body_len = 0;
        if (!access_api_call(port, "GET", "/api/access", NULL, &status, &body, &body_len)) {
            return 1;
        }
        print_json_body(body, body_len);
        free(body);
        return 0;
    }
    tr_jv_t *state = NULL;
    if (!fetch_state(port, &state, NULL, NULL)) return 1;
    int rc = 0;
    if (json) {
        tr_jb_t jb;
        tr_jb_init(&jb, 512);
        tr_jb_obj_begin(&jb);
        const char *key = pending_only ? "pending" : "devices";
        tr_jb_key(&jb, key);
        const tr_jv_t *arr = tr_jv_get(state, key);
        jv_write(&jb, arr);
        tr_jb_obj_end(&jb);
        size_t len = 0;
        char *out = tr_jb_take(&jb, &len);
        if (!out) {
            tr_json_free(state);
            return tr_cli_fail("Out of memory.");
        }
        print_json_body(out, len);
        free(out);
    } else if (pending_only) {
        print_pending(state);
    } else if (devices_only) {
        print_devices(state);
    } else {
        print_pending(state);
        print_devices(state);
        print_blocked(state);
    }
    tr_json_free(state);
    return rc;
}

static bool find_pending_token(const tr_jv_t *state, const char *arg, char *id_out,
                               size_t id_cap, char *code_out, size_t code_cap,
                               const char **error_out) {
    if (id_out && id_cap > 0) id_out[0] = '\0';
    if (code_out && code_cap > 0) code_out[0] = '\0';
    if (error_out) *error_out = NULL;
    const tr_jv_t *pending = tr_jv_get(state, "pending");
    size_t n = tr_jv_is_arr(pending) ? tr_jv_len(pending) : 0;
    /* Exact pending id always wins. */
    for (size_t i = 0; i < n; ++i) {
        const tr_jv_t *p = tr_jv_at(pending, i);
        if (!tr_jv_is_obj(p)) continue;
        const char *id = tr_jv_str(tr_jv_get(p, "id"), "");
        if (id[0] && strcmp(id, arg) == 0) {
            snprintf(id_out, id_cap, "%s", id);
            return true;
        }
    }
    /* Otherwise treat it as a six-letter display code (trim outer spaces,
     * uppercase for matching). The code never leaves the client. */
    char code[32];
    size_t len = strlen(arg);
    size_t start = 0, end = len;
    while (start < end && (arg[start] == ' ' || arg[start] == '\t')) start++;
    while (end > start && (arg[end - 1] == ' ' || arg[end - 1] == '\t')) end--;
    size_t clen = end - start;
    if (clen != 6 || clen >= sizeof(code)) {
        if (error_out) *error_out = "Pending request not found.";
        return false;
    }
    for (size_t i = 0; i < clen; ++i) {
        unsigned char c = (unsigned char)arg[start + i];
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        code[i] = (char)c;
    }
    code[clen] = '\0';
    int matches = 0;
    char match_id[128];
    match_id[0] = '\0';
    for (size_t i = 0; i < n; ++i) {
        const tr_jv_t *p = tr_jv_at(pending, i);
        if (!tr_jv_is_obj(p)) continue;
        const char *pcode = tr_jv_str(tr_jv_get(p, "code"), "");
        if (pcode[0] && strcmp(pcode, code) == 0) {
            matches++;
            const char *id = tr_jv_str(tr_jv_get(p, "id"), "");
            if (id[0]) snprintf(match_id, sizeof(match_id), "%s", id);
        }
    }
    if (matches == 1 && match_id[0]) {
        snprintf(id_out, id_cap, "%s", match_id);
        if (code_out) snprintf(code_out, code_cap, "%s", code);
        return true;
    }
    if (matches > 1) {
        if (error_out) *error_out = "Multiple pending requests share that code; use the full id.";
        return false;
    }
    if (error_out) *error_out = "Pending request not found.";
    return false;
}

static int cmd_approve_deny(uint16_t port, const char *arg, bool approve, bool json) {
    if (!arg || !arg[0]) return tr_cli_fail("Missing pending request id or code.");
    if (strlen(arg) >= 128) return tr_cli_fail("Invalid pending request id or code.");
    tr_jv_t *state = NULL;
    if (!fetch_state(port, &state, NULL, NULL)) return 1;
    char id[128] = {0};
    char code[32] = {0};
    const char *err = NULL;
    bool found = find_pending_token(state, arg, id, sizeof(id), code, sizeof(code), &err);
    tr_json_free(state);
    if (!found) return tr_cli_fail(err ? err : "Pending request not found.");
    if (!is_safe_id_arg(id)) return tr_cli_fail("Invalid pending request id.");
    char path[256];
    int pn = snprintf(path, sizeof(path), "/api/access/pending/%s/%s", id,
                      approve ? "approve" : "deny");
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return tr_cli_fail("Invalid pending request id.");
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    char *req_body = NULL;
    if (approve) {
        req_body = strdup("{}");
        if (!req_body) return tr_cli_fail("Out of memory.");
    }
    bool ok = access_api_call(port, "POST", path, req_body, &status, &body, &body_len);
    if (req_body) {
        secure_wipe_cli(req_body, strlen(req_body));
        free(req_body);
    }
    if (!ok) return 1;
    if (json) {
        print_json_body(body, body_len);
    } else if (approve) {
        if (code[0]) {
            printf("Approved pending request %s (code %s).\n", id, code);
        } else {
            printf("Approved pending request %s.\n", id);
        }
    } else {
        if (code[0]) printf("Denied pending request %s (code %s).\n", id, code);
        else printf("Denied pending request %s.\n", id);
    }
    free(body);
    return 0;
}

static int cmd_revoke(uint16_t port, const char *id, bool json) {
    if (!id || !id[0]) return tr_cli_fail("Missing device id.");
    if (!is_safe_id_arg(id)) {
        return tr_cli_fail("Invalid device id. Use an id shown by `tailremote access devices`.");
    }
    char path[256];
    int pn = snprintf(path, sizeof(path), "/api/access/devices/%s/revoke", id);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return tr_cli_fail("Invalid device id.");
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    if (!access_api_call(port, "POST", path, NULL, &status, &body, &body_len)) return 1;
    if (json) {
        print_json_body(body, body_len);
    } else {
        tr_jv_t *root = tr_json_parse(body, body_len);
        int64_t closed = tr_jv_i64(tr_jv_get(root, "sessionsClosed"), 0);
        tr_json_free(root);
        printf("Revoked device %s (sessions closed: %lld).\n", id, (long long)closed);
    }
    free(body);
    return 0;
}

static int cmd_denied_list(uint16_t port, bool json) {
    tr_jv_t *state = NULL;
    if (!fetch_state(port, &state, NULL, NULL)) return 1;
    if (json) {
        tr_jb_t jb;
        tr_jb_init(&jb, 512);
        tr_jb_obj_begin(&jb);
        tr_jb_key(&jb, "denied");
        jv_write(&jb, tr_jv_get(state, "denied"));
        tr_jb_obj_end(&jb);
        size_t len = 0;
        char *out = tr_jb_take(&jb, &len);
        if (!out) {
            tr_json_free(state);
            return tr_cli_fail("Out of memory.");
        }
        print_json_body(out, len);
        free(out);
    } else {
        print_blocked(state);
    }
    tr_json_free(state);
    return 0;
}

static bool valid_denied_ip_arg(const char *ip) {
    if (!ip || !ip[0]) return false;
    size_t len = strlen(ip);
    if (len >= 64) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)ip[i];
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

static int cmd_denied_remove(uint16_t port, int argc, const char *const *argv) {
    const char *ip = NULL;
    const char *transport = NULL;
    bool json = false;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--transport") == 0) {
            if (i + 1 >= argc) return tr_cli_fail("Missing value after --transport.");
            if (transport) return tr_cli_fail("Duplicate --transport option.");
            transport = argv[++i];
        } else if (argv[i][0] == '-') {
            return tr_cli_fail("Unknown option for access command.");
        } else if (!ip) {
            ip = argv[i];
        } else {
            return tr_cli_fail("Unexpected argument for access denied remove.");
        }
    }
    if (!ip) {
        return tr_cli_fail("Invalid deny-list request. A source address is required.");
    }
    if (!valid_denied_ip_arg(ip)) {
        return tr_cli_fail("Invalid deny-list request. "
                           "The source address must be 1 to 63 printable bytes.");
    }
    if (!transport) {
        return tr_cli_fail("Invalid deny-list request. --transport (serve or direct) is required.");
    }
    if (strcmp(transport, "serve") != 0 && strcmp(transport, "direct") != 0) {
        return tr_cli_fail("Invalid deny-list request. --transport must be serve or direct.");
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 128);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "ip", ip);
    tr_jb_kv_str(&jb, "transport", transport);
    tr_jb_obj_end(&jb);
    size_t req_len = 0;
    char *req_body = tr_jb_take(&jb, &req_len);
    if (!req_body) return tr_cli_fail("Out of memory.");
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    bool ok = access_api_call(port, "POST", "/api/access/denied/remove", req_body,
                              &status, &body, &body_len);
    free(req_body);
    if (!ok) return 1;
    if (json) {
        print_json_body(body, body_len);
    } else {
        printf("Removed blocked source %s (transport: %s).\n", ip, transport);
    }
    free(body);
    return 0;
}

/* Same label contract as the host: trim outer ASCII spaces; non-empty; <=128
 * UTF-8 bytes; reject invalid UTF-8 and ASCII control characters. */
static bool validate_label(const char *src, size_t len, char *out, size_t cap,
                           const char **error_out) {
    if (error_out) *error_out = NULL;
    if (!src || len == 0) {
        if (error_out) *error_out = "Label is required.";
        return false;
    }
    size_t start = 0, end = len;
    while (start < end && src[start] == ' ') start++;
    while (end > start && src[end - 1] == ' ') end--;
    size_t n = end - start;
    if (n == 0) {
        if (error_out) *error_out = "Label is required.";
        return false;
    }
    if (n > TR_ACCESS_CMD_MAX_LABEL_BYTES) {
        if (error_out) *error_out = "Label must be at most 128 UTF-8 bytes.";
        return false;
    }
    size_t i = start;
    while (i < end) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) {
                if (error_out) *error_out = "Label must not contain control characters.";
                return false;
            }
            i++;
            continue;
        }
        size_t need = 0;
        uint32_t cp = 0;
        if (c >= 0xC2 && c <= 0xDF) {
            need = 1;
            cp = (uint32_t)(c & 0x1F);
        } else if (c >= 0xE0 && c <= 0xEF) {
            need = 2;
            cp = (uint32_t)(c & 0x0F);
        } else if (c >= 0xF0 && c <= 0xF4) {
            need = 3;
            cp = (uint32_t)(c & 0x07);
        } else {
            if (error_out) *error_out = "Label must be valid UTF-8.";
            return false;
        }
        if (i + need >= end) {
            if (error_out) *error_out = "Label must be valid UTF-8.";
            return false;
        }
        for (size_t k = 1; k <= need; ++k) {
            unsigned char cc = (unsigned char)src[i + k];
            if ((cc & 0xC0) != 0x80) {
                if (error_out) *error_out = "Label must be valid UTF-8.";
                return false;
            }
            cp = (cp << 6) | (uint32_t)(cc & 0x3F);
        }
        if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
            (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            if (error_out) *error_out = "Label must be valid UTF-8.";
            return false;
        }
        i += need + 1;
    }
    if (!out || cap == 0 || n + 1 > cap) {
        if (error_out) *error_out = "Label is too long.";
        return false;
    }
    memcpy(out, src + start, n);
    out[n] = '\0';
    return true;
}

static bool is_hex64(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static void secure_wipe_cli(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

/* The device-create response is the only place the raw cookie is emitted.
 * It arrives as both a raw JSON HTTP body and a parsed `cookie` object with
 * `value` plus the duplicate `setCookie` string. Wipe every copy before
 * freeing the response on each success/error path. */
static void wipe_cookie_response(tr_jv_t *root, char *body, size_t body_len) {
    if (root) {
        const tr_jv_t *cookie = tr_jv_get(root, "cookie");
        const tr_jv_t *value = tr_jv_get(cookie, "value");
        if (tr_jv_is_str(value) && value->u.str.s) {
            secure_wipe_cli(value->u.str.s, value->u.str.len);
        }
        const tr_jv_t *set_cookie = tr_jv_get(cookie, "setCookie");
        if (tr_jv_is_str(set_cookie) && set_cookie->u.str.s) {
            secure_wipe_cli(set_cookie->u.str.s, set_cookie->u.str.len);
        }
        const tr_jv_t *credential = tr_jv_get(root, "credential");
        const tr_jv_t *secret = tr_jv_get(credential, "secret");
        if (tr_jv_is_str(secret) && secret->u.str.s) {
            secure_wipe_cli(secret->u.str.s, secret->u.str.len);
        }
    }
    if (body && body_len > 0) secure_wipe_cli(body, body_len);
}

static bool write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += (size_t)n;
    }
    return true;
}

static int cmd_device_add(uint16_t port, int argc, char **argv) {
    const char *label_arg = NULL;
    const char *cookie_out = NULL;
    bool unattended = false;
    bool json = false;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--label") == 0) {
            if (label_arg || i + 1 >= argc) return tr_cli_fail("Invalid --label option.");
            label_arg = argv[++i];
        } else if (strcmp(argv[i], "--cookie-out") == 0) {
            if (cookie_out || i + 1 >= argc) return tr_cli_fail("Invalid --cookie-out option.");
            cookie_out = argv[++i];
        } else if (strcmp(argv[i], "--unattended") == 0) {
            unattended = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else {
            return tr_cli_fail("Unknown option for `access device add`.");
        }
    }
    if (!unattended) return tr_cli_fail("--unattended is required for `access device add`.");
    if (!cookie_out || !cookie_out[0]) {
        return tr_cli_fail("--cookie-out <path> is required for `access device add`.");
    }
    if (strcmp(cookie_out, "-") == 0) {
        return tr_cli_fail("--cookie-out - is not supported; automation reads the file.");
    }
    if (!label_arg) return tr_cli_fail("--label <text> is required.");
    char label[TR_ACCESS_CMD_MAX_LABEL_BYTES + 1];
    const char *label_err = NULL;
    if (!validate_label(label_arg, strlen(label_arg), label, sizeof(label), &label_err)) {
        return tr_cli_fail(label_err ? label_err : "Invalid label.");
    }
    if (access(cookie_out, F_OK) == 0) {
        return tr_cli_fail("Cookie output file already exists; refusing to overwrite.");
    }
    /* Create the target exclusively before calling the API so a failed create
     * never creates a device and an existing file/symlink is never replaced. */
    int cfd = open(cookie_out, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (cfd < 0) {
        return tr_cli_fail("Cannot create cookie output file (it must not already exist).");
    }
    if (fchmod(cfd, 0600) != 0) {
        close(cfd);
        unlink(cookie_out);
        return tr_cli_fail("Cannot secure the cookie output file.");
    }
    struct stat cst;
    if (fstat(cfd, &cst) != 0 || !S_ISREG(cst.st_mode) || cst.st_uid != geteuid() ||
        (cst.st_mode & 0777) != 0600) {
        close(cfd);
        unlink(cookie_out);
        return tr_cli_fail("Cookie output file is not a private regular file.");
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 128);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "label", label);
    tr_jb_kv_bool(&jb, "unattended", true);
    tr_jb_obj_end(&jb);
    size_t req_len = 0;
    char *req_body = tr_jb_take(&jb, &req_len);
    if (!req_body) {
        close(cfd);
        unlink(cookie_out);
        return tr_cli_fail("Out of memory.");
    }

    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    bool ok = access_api_call(port, "POST", "/api/access/devices", req_body, &status,
                              &body, &body_len);
    secure_wipe_cli(req_body, req_len);
    free(req_body);
    secure_wipe_cli(label, sizeof(label));
    if (!ok) {
        close(cfd);
        unlink(cookie_out);
        free(body);
        return 1;
    }

    tr_jv_t *root = tr_json_parse(body, body_len);
    const tr_jv_t *device = tr_jv_get(root, "device");
    const tr_jv_t *cookie = tr_jv_get(root, "cookie");
    const tr_jv_t *value_v = tr_jv_get(cookie, "value");
    const char *raw_value = tr_jv_is_str(value_v) ? tr_jv_str(value_v, "") : "";
    const char *device_id = tr_jv_str(tr_jv_get(device, "id"), "");
    const char *device_name = tr_jv_str(tr_jv_get(device, "name"), "");
    bool device_unattended = tr_jv_bool(tr_jv_get(device, "unattended"), false);
    bool response_ok = tr_jv_is_obj(root) && tr_jv_is_obj(device) && tr_jv_is_obj(cookie) &&
                       device_id[0] && is_hex64(raw_value) && device_unattended;
    if (!response_ok) {
        wipe_cookie_response(root, body, body_len);
        tr_json_free(root);
        free(body);
        close(cfd);
        unlink(cookie_out);
        return tr_cli_fail("The local admin endpoint returned an invalid device response. "
                           "The device may have been created; run `tailremote access devices` "
                           "and revoke the newest device.");
    }

    char cookie_line[128];
    int cln = snprintf(cookie_line, sizeof(cookie_line), "tr_sess=%s\n", raw_value);
    bool wrote = cln > 0 && (size_t)cln < sizeof(cookie_line) &&
                 write_all(cfd, cookie_line, (size_t)cln) && fsync(cfd) == 0;
    secure_wipe_cli(cookie_line, sizeof(cookie_line));
    if (close(cfd) != 0) wrote = false;
    if (!wrote) {
        unlink(cookie_out);
        /* Best-effort rollback so a failed cookie write does not leave an
         * unusable unattended device behind. */
        char revoke_path[256];
        int rpn = snprintf(revoke_path, sizeof(revoke_path), "/api/access/devices/%s/revoke",
                           device_id);
        bool rolled_back = false;
        if (rpn > 0 && (size_t)rpn < sizeof(revoke_path)) {
            int rst = 0;
            char *rbody = NULL;
            size_t rlen = 0;
            if (access_api_call(port, "POST", revoke_path, NULL, &rst, &rbody, &rlen)) {
                rolled_back = true;
            }
            if (rbody && rlen > 0) secure_wipe_cli(rbody, rlen);
            free(rbody);
        }
        wipe_cookie_response(root, body, body_len);
        tr_json_free(root);
        free(body);
        if (rolled_back) {
            return tr_cli_fail("The cookie could not be written; the newly created device was "
                               "revoked. Check the --cookie-out path and try again.");
        }
        return tr_cli_fail("The device was created but its cookie could not be written. "
                           "Run `tailremote access devices` and revoke the newest device.");
    }

    char saved_name[160];
    snprintf(saved_name, sizeof(saved_name), "%s", device_name[0] ? device_name : label);
    char saved_id[80];
    snprintf(saved_id, sizeof(saved_id), "%s", device_id);
    if (json) {
        tr_jb_t out;
        tr_jb_init(&out, 512);
        tr_jb_obj_begin(&out);
        tr_jb_kv_bool(&out, "ok", true);
        tr_jb_key(&out, "device");
        jv_write(&out, device);
        tr_jb_kv_str(&out, "cookieOut", cookie_out);
        tr_jb_obj_end(&out);
        size_t olen = 0;
        char *json_out = tr_jb_take(&out, &olen);
        if (!json_out) {
            wipe_cookie_response(root, body, body_len);
            tr_json_free(root);
            free(body);
            return tr_cli_fail("Out of memory.");
        }
        print_json_body(json_out, olen);
        secure_wipe_cli(json_out, olen);
        free(json_out);
    } else {
        printf("Device created.\n");
        printf("  Device ID: %s\n", saved_id);
        printf("  Label: %s\n", saved_name);
        printf("  Unattended: yes\n");
        printf("  Cookie file: %s (mode 0600)\n", cookie_out);
        printf("  Cookie: tr_sess (HttpOnly, Secure, SameSite=Strict, Path=/, "
               "Max-Age=31536000)\n");
    }
    wipe_cookie_response(root, body, body_len);
    tr_json_free(root);
    free(body);
    return 0;
}

int tr_cli_cmd_access(int argc, char **argv) {
    if (argc < 1) {
        access_usage(stderr);
        return tr_cli_fail("Missing access subcommand.");
    }
    const char *action = argv[0];
    if (strcmp(action, "--help") == 0 || strcmp(action, "-h") == 0 ||
        strcmp(action, "help") == 0) {
        access_usage(stdout);
        return 0;
    }
    /* Extract the global --port N override anywhere after the subcommand. */
    int port_override = 0;
    const char *rest[64];
    int restc = 0;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0) {
            if (i + 1 >= argc) return tr_cli_fail("Missing value after --port.");
            int p = 0;
            if (!tr_cli_parse_int_strict(argv[++i], &p) || p <= 0 || p > 65535) {
                return tr_cli_fail("Invalid --port value.");
            }
            port_override = p;
            continue;
        }
        if (restc >= (int)(sizeof(rest) / sizeof(rest[0]))) {
            return tr_cli_fail("Too many arguments for access command.");
        }
        rest[restc++] = argv[i];
    }
    uint16_t port = tr_cli_resolve_port(port_override);

    if (strcmp(action, "device") == 0) {
        if (restc < 1 || strcmp(rest[0], "add") != 0) {
            return tr_cli_fail("Usage: tailremote access device add --label <text> "
                               "--unattended --cookie-out <path>");
        }
        char *sub_argv[64];
        int sub_argc = 0;
        for (int i = 1; i < restc && sub_argc < 64; ++i) sub_argv[sub_argc++] = (char *)rest[i];
        return cmd_device_add(port, sub_argc, sub_argv);
    }

    if (strcmp(action, "list") == 0 || strcmp(action, "pending") == 0 ||
        strcmp(action, "devices") == 0) {
        bool json = false;
        for (int i = 0; i < restc; ++i) {
            if (strcmp(rest[i], "--json") == 0) json = true;
            else return tr_cli_fail("Unknown option for access command.");
        }
        return cmd_list(port, json, strcmp(action, "pending") == 0,
                        strcmp(action, "devices") == 0);
    }

    if (strcmp(action, "approve") == 0 || strcmp(action, "deny") == 0) {
        if (restc < 1) return tr_cli_fail("Missing pending request id or code.");
        bool json = false;
        for (int i = 1; i < restc; ++i) {
            if (strcmp(rest[i], "--json") == 0) json = true;
            else return tr_cli_fail("Unknown option for access command.");
        }
        return cmd_approve_deny(port, rest[0], strcmp(action, "approve") == 0, json);
    }

    if (strcmp(action, "revoke") == 0) {
        if (restc < 1) return tr_cli_fail("Missing device id.");
        bool json = false;
        for (int i = 1; i < restc; ++i) {
            if (strcmp(rest[i], "--json") == 0) json = true;
            else return tr_cli_fail("Unknown option for access command.");
        }
        return cmd_revoke(port, rest[0], json);
    }

    if (strcmp(action, "denied") == 0) {
        if (restc < 1) return tr_cli_fail("Missing access denied subcommand.");
        if (strcmp(rest[0], "list") == 0) {
            bool json = false;
            for (int i = 1; i < restc; ++i) {
                if (strcmp(rest[i], "--json") == 0) json = true;
                else return tr_cli_fail("Unknown option for access command.");
            }
            return cmd_denied_list(port, json);
        }
        if (strcmp(rest[0], "remove") == 0) {
            return cmd_denied_remove(port, restc - 1, rest + 1);
        }
        return tr_cli_fail("Unknown access denied subcommand.");
    }

    return tr_cli_fail("Unknown access subcommand.");
}
