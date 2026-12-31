#include "cli/tr_cli.h"
#include "host/tr_host.h"
#include "tr_settings.h"
#include "tr_tailscale.h"
#include "tr_uds_http.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void cli_wipe_http(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

int tr_cli_fail(const char *msg) {
    fprintf(stderr, "Error: %s\n", (msg && msg[0]) ? msg : "Operation failed.");
    return 1;
}

const char *tr_cli_local_http_last_error(void) {
    return tr_uds_http_last_error();
}

int tr_cli_fail_admin_socket_override(void) {
    const char *detail = tr_cli_local_http_last_error();
    char msg[512];
    if (detail && detail[0]) {
        snprintf(msg, sizeof(msg), "Refusing TAILREMOTE_ADMIN_SOCKET override: %s", detail);
    } else {
        snprintf(msg, sizeof(msg),
                 "Refusing TAILREMOTE_ADMIN_SOCKET override: its parent directory is not private.");
    }
    return tr_cli_fail(msg);
}

bool tr_cli_parse_int_strict(const char *s, int *out) {
    if (!s || !s[0]) return false;
    if (s[0] < '0' || s[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < 0 || v > INT_MAX) return false;
    if (out) *out = (int)v;
    return true;
}

uint16_t tr_cli_host_port(void) {
    return tr_cli_resolve_port(0);
}

uint16_t tr_cli_resolve_port(int override_port) {
    if (override_port > 0 && override_port <= 65535) return (uint16_t)override_port;
    const char *env = getenv("TAILREMOTE_HOST_PORT");
    int p = 0;
    if (env && env[0] && tr_cli_parse_int_strict(env, &p) && p > 0 && p <= 65535) {
        return (uint16_t)p;
    }
    uint16_t file_port = 0;
    if (tr_settings_read_local_admin_port(&file_port)) return file_port;
    return 7442;
}

tr_cli_http_err_t tr_cli_local_http(uint16_t port, const char *method, const char *path,
                                    const char *json_body, int timeout_ms,
                                    int *http_status_out, char **body_out, size_t *body_len_out) {
    if (http_status_out) *http_status_out = 0;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0;
    if (!method || !path) return TR_CLI_HTTP_ERROR;
    tr_uds_http_err_t err = tr_uds_http_request(port, method, path, json_body, timeout_ms,
                                                http_status_out, body_out, body_len_out);
    switch (err) {
    case TR_UDS_HTTP_OK:
        return TR_CLI_HTTP_OK;
    case TR_UDS_HTTP_NOT_RUNNING:
        return TR_CLI_HTTP_NOT_RUNNING;
    case TR_UDS_HTTP_PERMISSION_DENIED:
        return TR_CLI_HTTP_PERMISSION_DENIED;
    case TR_UDS_HTTP_TIMEOUT:
        return TR_CLI_HTTP_TIMEOUT;
    case TR_UDS_HTTP_TOO_LARGE:
        return TR_CLI_HTTP_TOO_LARGE;
    case TR_UDS_HTTP_INSECURE_OVERRIDE:
        return TR_CLI_HTTP_INSECURE_OVERRIDE;
    case TR_UDS_HTTP_ERROR:
    default:
        return TR_CLI_HTTP_ERROR;
    }
}

tr_jv_t *tr_cli_fetch_status(uint16_t port, tr_cli_http_err_t *err_out) {
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    tr_cli_http_err_t err = tr_cli_local_http(port, "GET", "/api/status", NULL, 3000,
                                              &status, &body, &body_len);
    if (err_out) *err_out = err;
    if (err != TR_CLI_HTTP_OK || status != 200 || !body) {
        if (body && body_len > 0) cli_wipe_http(body, body_len);
        free(body);
        if (err == TR_CLI_HTTP_OK && err_out) *err_out = TR_CLI_HTTP_ERROR;
        return NULL;
    }
    tr_jv_t *root = tr_json_parse(body, body_len);
    if (body && body_len > 0) cli_wipe_http(body, body_len);
    free(body);
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        if (err_out) *err_out = TR_CLI_HTTP_ERROR;
        return NULL;
    }
    return root;
}

bool tr_cli_extract_error(const char *body, size_t body_len, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!body || body_len == 0 || !out || cap == 0) return false;
    tr_jv_t *root = tr_json_parse(body, body_len);
    bool found = false;
    if (tr_jv_is_obj(root)) {
        const char *err = tr_jv_str(tr_jv_get(root, "error"), NULL);
        if (err && err[0]) {
            snprintf(out, cap, "%s", err);
            found = true;
        }
    }
    tr_json_free(root);
    return found;
}

void tr_cli_print_direct_urls(uint16_t port, const char *token) {
    (void)token;
    char ips[8][64];
    size_t n = tr_tailscale_local_ipv4s(ips, 8);
    if (n == 0) return;
    printf("URLs:\n");
    for (size_t i = 0; i < n; ++i) {
        char url[256];
        tr_host_format_direct_share_url(ips[i], port, token, url, sizeof(url));
        printf("  - %s\n", url);
    }
}

void tr_cli_print_status_summary(const tr_jv_t *status) {
    if (!status) return;
    const char *url = tr_jv_str(tr_jv_get(status, "url"), "");
    const char *net_err = tr_jv_str(tr_jv_get(status, "networkError"), "");
    const tr_jv_t *direct = tr_jv_get(status, "direct");
    bool direct_enabled = tr_jv_bool(tr_jv_get(direct, "enabled"), false);
    int64_t direct_port = tr_jv_i64(tr_jv_get(direct, "port"), TR_DIRECT_DEFAULT_PORT);
    const tr_jv_t *displays = tr_jv_get(status, "displays");
    size_t disp_count = tr_jv_is_arr(displays) ? tr_jv_len(displays) : 0;

    printf("Status:     Running\n");
    printf("URL:        %s\n", url[0] ? url : "(unavailable)");
    if (direct_enabled) {
        printf("Direct:     enabled (port %lld)\n", (long long)direct_port);
        tr_cli_print_direct_urls((uint16_t)direct_port, NULL);
    } else {
        printf("Direct:     disabled\n");
    }
    if (disp_count > 0) {
        printf("Displays:   %zu\n", disp_count);
    } else {
        printf("Displays:   none\n");
    }
    if (net_err[0]) {
        printf("NetworkError: %s\n", net_err);
    }
}
