#include "tr_host_internal.h"
#include "tr_settings.h"
#include "transfer/tr_transfer_internal.h"
#include "tr_tailscale_proxy_peer.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static bool is_loopback_ip(const char *ip) {
    return ip && (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "::1") == 0);
}

static bool method_changes_state(const tailhttp_req_t *req) {
    if (!req || !req->method[0]) return false;
    return strcmp(req->method, "POST") == 0 || strcmp(req->method, "DELETE") == 0 ||
           strcmp(req->method, "PUT") == 0 || strcmp(req->method, "PATCH") == 0;
}

/* Modern browsers send Origin on state-changing requests. Sec-Fetch-Site:
 * same-origin is the accepted fallback when Origin is absent or empty. */
static bool sec_fetch_site_same_origin(const tailhttp_req_t *req) {
    const char *site = tailhttp_header(req, "Sec-Fetch-Site");
    return site && strcasecmp(site, "same-origin") == 0;
}

static bool extract_xff_last_ip(const tailhttp_req_t *req, char *out, size_t cap) {
    if (!req || !out || cap == 0) return false;
    const char *xff = tailhttp_header(req, "X-Forwarded-For");
    if (!xff || !xff[0]) return false;
    const char *last = strrchr(xff, ',');
    const char *p = last ? last + 1 : xff;
    while (*p == ' ' || *p == '\t') p++;
    snprintf(out, cap, "%s", p);
    size_t l = strlen(out);
    while (l > 0 && (out[l - 1] == ' ' || out[l - 1] == '\t')) out[--l] = '\0';
    return out[0] != '\0';
}

void tr_host_get_caller_ip(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req,
                           char *out, size_t cap) {
    if (!is_direct_req && !host->cfg.direct_mode) {
        if (extract_xff_last_ip(req, out, cap)) {
            return;
        }
    }
    snprintf(out, cap, "%s", req->peer_ip);
}

/* A loopback socket that belongs to this same UID and targets this host's
 * bound 127.0.0.1 port, with no X-Forwarded-For (i.e. not proxied by Serve).
 * This is the transport property behind both local-key management access and
 * the same-host Serve enrollment page. Loopback alone is not enough: a
 * foreign local user's connection must never be treated as local. */
static bool host_loopback_same_uid_request(tr_host_t *host, const tailhttp_req_t *req,
                                           uint16_t *port_out) {
    if (!host || !req) return false;
    if (!is_loopback_ip(req->peer_ip)) return false;
    uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
    if (bound_port == 0) return false;
    if (!tr_loopback_peer_same_user(req->peer_ip, req->peer_port, bound_port)) return false;
    if (tailhttp_header(req, "X-Forwarded-For") != NULL) return false;
    const char *host_hdr = tailhttp_header(req, "Host");
    if (!host_hdr || !host_hdr[0]) return false;
    char expected_host[64];
    snprintf(expected_host, sizeof(expected_host), "127.0.0.1:%u", (unsigned)bound_port);
    if (strcmp(host_hdr, expected_host) != 0) return false;
    if (port_out) *port_out = bound_port;
    return true;
}

bool tr_host_is_local_request(tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req) {
    if (!host || !req || is_direct_req || host->cfg.direct_mode) return false;
    if (!host_loopback_same_uid_request(host, req, NULL)) return false;
    const char *local_hdr = tailhttp_header(req, TR_LOCAL_KEY_HEADER);
    if (!local_hdr || !local_hdr[0]) return false;
    pthread_mutex_lock(&host->mu);
    bool matched = host->local_key[0] && tailhttp_const_time_eq(local_hdr, host->local_key);
    pthread_mutex_unlock(&host->mu);
    return matched;
}

static bool is_tailnet_ip(const char *ip) {
    if (!ip || !ip[0]) return false;
    struct in_addr v4;
    if (inet_pton(AF_INET, ip, &v4) == 1) {
        uint32_t addr = ntohl(v4.s_addr);
        return (addr & 0xFFC00000u) == 0x64400000u;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
        return v6.s6_addr[0] == 0xfd && v6.s6_addr[1] == 0x7a &&
               v6.s6_addr[2] == 0x11 && v6.s6_addr[3] == 0x5c &&
               v6.s6_addr[4] == 0xa1 && v6.s6_addr[5] == 0xe0;
    }
    return false;
}

static bool host_is_streaming(const tailhttp_req_t *req, void *userdata) {
    (void)userdata;
    return strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/files/upload") == 0;
}

static void host_on_direct_request(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata);

/* Serializes persisted host-global preference toggles so the in-memory value
 * and settings.json cannot diverge between concurrent POSTs. */
static pthread_mutex_t g_embedded_cursor_ctrl_mu = PTHREAD_MUTEX_INITIALIZER;

static void handle_embedded_cursor_control(tr_host_t *host, tailhttp_conn_t *conn,
                                           const tailhttp_req_t *req) {
    tr_jv_t *body = tr_json_parse(req->body ? req->body : "", req->body_len);
    if (!tr_jv_is_obj(body)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Expected JSON body {\"enabled\": true|false}.", NULL, false);
        return;
    }
    const tr_jv_t *enabled_val = tr_jv_get(body, "enabled");
    if (!tr_jv_is_bool(enabled_val)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Expected JSON body {\"enabled\": true|false}.", NULL, false);
        return;
    }
    bool enabled = tr_jv_bool(enabled_val, false);
    tr_json_free(body);

    pthread_mutex_lock(&g_embedded_cursor_ctrl_mu);
    bool saved = tr_settings_save_embedded_cursor(enabled);
    if (saved) {
        pthread_mutex_lock(&host->mu);
        host->embedded_cursor = enabled;
        pthread_mutex_unlock(&host->mu);
    }
    pthread_mutex_unlock(&g_embedded_cursor_ctrl_mu);
    if (!saved) {
        tailhttp_send_error(conn, 500, "Failed to persist the embedded cursor setting.", NULL, false);
        return;
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 96);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "ok", true);
    tr_jb_kv_bool(&jb, "enabled", enabled);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    if (!json) {
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
        return;
    }
    tailhttp_send_json(conn, 200, json, jlen, NULL);
    free(json);
}

static pthread_mutex_t g_scroll_direction_ctrl_mu = PTHREAD_MUTEX_INITIALIZER;

static void handle_scroll_direction_control(tr_host_t *host, tailhttp_conn_t *conn,
                                            const tailhttp_req_t *req) {
    tr_jv_t *body = tr_json_parse(req->body ? req->body : "", req->body_len);
    if (!tr_jv_is_obj(body)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400,
                            "Expected JSON body {\"direction\":\"natural\"|\"traditional\"}.",
                            NULL, false);
        return;
    }
    const char *raw = tr_jv_str(tr_jv_get(body, "direction"), NULL);
    tr_scroll_direction_t direction;
    if (!tr_settings_scroll_direction_parse(raw, &direction)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400,
                            "Expected JSON body {\"direction\":\"natural\"|\"traditional\"}.",
                            NULL, false);
        return;
    }
    tr_json_free(body);

    pthread_mutex_lock(&g_scroll_direction_ctrl_mu);
    bool saved = tr_settings_save_scroll_direction(direction);
    if (saved) {
        pthread_mutex_lock(&host->mu);
        host->scroll_direction = direction;
        pthread_mutex_unlock(&host->mu);
    }
    pthread_mutex_unlock(&g_scroll_direction_ctrl_mu);
    if (!saved) {
        tailhttp_send_error(conn, 500, "Failed to persist the scroll direction setting.", NULL, false);
        return;
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 96);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "ok", true);
    tr_jb_kv_str(&jb, "direction", tr_settings_scroll_direction_name(direction));
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    if (!json) {
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
        return;
    }
    tailhttp_send_json(conn, 200, json, jlen, NULL);
    free(json);
}

tailhttp_server_t *tr_host_start_direct_listener(tr_host_t *host, uint16_t port) {
    char tls_err[192] = {0};
    if (tr_host_tls_ensure(host, false, NULL, tls_err, sizeof(tls_err)) != 0) {
        pthread_mutex_lock(&host->mu);
        snprintf(host->direct_error, sizeof(host->direct_error),
                 "Failed to enable HTTPS for Direct Network: %s",
                 tls_err[0] ? tls_err : "certificate unavailable");
        pthread_mutex_unlock(&host->mu);
        return NULL;
    }
    tailhttp_config_t dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.bind_addr = "0.0.0.0";
    dcfg.port = port;
    dcfg.on_request = host_on_direct_request;
    dcfg.is_streaming = host_is_streaming;
    dcfg.userdata = host;
    dcfg.tls = tr_host_tls_get(host);
    if (!dcfg.tls) {
        pthread_mutex_lock(&host->mu);
        snprintf(host->direct_error, sizeof(host->direct_error),
                 "Failed to initialize the Direct Network HTTPS listener.");
        pthread_mutex_unlock(&host->mu);
        return NULL;
    }
    tailhttp_server_t *srv = tailhttp_create(&dcfg);
    tailhttp_tls_free(dcfg.tls);
    if (srv && tailhttp_start(srv) == 0) {
        return srv;
    }
    if (srv) tailhttp_destroy(srv);
    pthread_mutex_lock(&host->mu);
    snprintf(host->direct_error, sizeof(host->direct_error),
             "Failed to bind Direct Network port %u over HTTPS.", (unsigned)port);
    pthread_mutex_unlock(&host->mu);
    return NULL;
}

static void handle_direct_control(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    tr_jv_t *body = tr_json_parse(req->body ? req->body : "", req->body_len);
    if (!tr_jv_is_obj(body)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Expected JSON body {\"enabled\": true|false}.", NULL, false);
        return;
    }
    if (tr_jv_get(body, "rotate") || tr_jv_get(body, "rotateToken")) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Direct token rotation is not supported.", NULL, false);
        return;
    }
    const tr_jv_t *en_val = tr_jv_get(body, "enabled");
    const tr_jv_t *port_val = tr_jv_get(body, "port");
    bool has_enabled = (en_val != NULL);
    bool want_enabled = has_enabled ? tr_jv_bool(en_val, false) : false;
    bool has_port = (port_val != NULL);
    uint16_t main_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
    uint16_t parsed_port = 0;
    bool port_ok = !has_port || tr_settings_parse_direct_port_jv(port_val, main_port, &parsed_port);
    tr_json_free(body);

    if (!port_ok) {
        tailhttp_send_error(conn, 400,
                            "Port must be between 1024 and 65535 (excluding 7443 and 17581).",
                            NULL, false);
        return;
    }

    pthread_mutex_lock(&host->direct_ctrl_mu);

    pthread_mutex_lock(&host->mu);
    bool direct_mode = host->cfg.direct_mode;
    bool was_enabled = (host->direct_http != NULL);
    uint16_t prev_port = host->direct_port ? host->direct_port : TR_DIRECT_DEFAULT_PORT;
    pthread_mutex_unlock(&host->mu);

    uint16_t target_port = has_port ? parsed_port : prev_port;
    bool port_changed = has_port && (target_port != prev_port);
    bool next_enabled = direct_mode ? true : (has_enabled ? want_enabled : was_enabled);
    bool need_start = !direct_mode && next_enabled && (!was_enabled || port_changed);

    tailhttp_server_t *new_srv = NULL;
    if (need_start) {
        new_srv = tr_host_start_direct_listener(host, target_port);
        if (!new_srv) {
            pthread_mutex_lock(&host->mu);
            if (!host->direct_error[0]) {
                snprintf(host->direct_error, sizeof(host->direct_error),
                         "Failed to bind Direct Network port %u.", (unsigned)target_port);
            }
            char err_copy[sizeof(host->direct_error)];
            snprintf(err_copy, sizeof(err_copy), "%s", host->direct_error);
            pthread_mutex_unlock(&host->mu);
            pthread_mutex_unlock(&host->direct_ctrl_mu);
            char emsg[128];
            snprintf(emsg, sizeof(emsg), "%s", err_copy);
            tailhttp_send_error(conn, 500, emsg, NULL, false);
            return;
        }
        target_port = tailhttp_port(new_srv);
    }

    if (!direct_mode) {
        tr_direct_settings_t ds;
        memset(&ds, 0, sizeof(ds));
        ds.enabled = next_enabled;
        ds.port = target_port;
        if (!tr_settings_save_direct(&ds)) {
            if (new_srv) {
                tailhttp_stop(new_srv);
                tailhttp_destroy(new_srv);
            }
            pthread_mutex_unlock(&host->direct_ctrl_mu);
            tailhttp_send_error(conn, 500, "Failed to persist Direct Network settings.", NULL, false);
            return;
        }
    }

    tailhttp_server_t *to_stop = NULL;
    tr_session_t *to_close[TR_MAX_SESSIONS];
    int close_count = 0;
    bool need_wake = false;

    pthread_mutex_lock(&host->mu);
    if (!direct_mode) {
        if (new_srv) {
            to_stop = host->direct_http;
            host->direct_http = new_srv;
        } else if (!next_enabled && host->direct_http) {
            to_stop = host->direct_http;
            host->direct_http = NULL;
        }
        host->direct_port = target_port;
        host->direct_want_enabled = next_enabled;
        host->direct_error[0] = '\0';
    }
    if (port_changed || (has_enabled && !want_enabled)) {
        host->direct_listener_gen++;
        for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
            tr_session_t *s = host->sessions[i];
            if (s && s->direct) {
                tr_host_detach_session_locked(host, s);
                to_close[close_count++] = s;
            }
        }
        if (close_count > 0) {
            tr_host_refresh_idle_inhibit_locked(host);
            need_wake = tr_host_update_idle_state_locked(host);
        }
    }
    bool enabled = direct_mode || (host->direct_http != NULL);
    uint16_t port = direct_mode
                        ? (host->http ? tailhttp_port(host->http) : host->cfg.port)
                        : (host->direct_port ? host->direct_port : TR_DIRECT_DEFAULT_PORT);
    pthread_mutex_unlock(&host->mu);

    pthread_mutex_unlock(&host->direct_ctrl_mu);

    tr_host_sync_direct_mdns(host);

    if (close_count > 0) {
        tr_host_sync_sleep_inhibit(host);
    }
    for (int i = 0; i < close_count; ++i) {
        tr_host_teardown_session_resources(to_close[i]);
    }
    if (need_wake) tr_host_wake_reaper(host);
    if (to_stop) {
        tailhttp_stop(to_stop);
        tailhttp_destroy(to_stop);
    }

    tr_jb_t jb;
    tr_jb_init(&jb, 192);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "enabled", enabled);
    tr_jb_kv_uint(&jb, "port", port);
    tr_jb_kv_bool(&jb, "approvalRequired", true);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    tailhttp_send_json(conn, 200, json, jlen, NULL);
    free(json);
}

static void host_handle_request(tr_host_t *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req, bool is_direct_req) {
    /* Reject public Tailscale Funnel requests */
    if (tailhttp_header(req, "Tailscale-Funnel-Request") != NULL) {
        tailhttp_send_error(conn, 403, "Private connection required.", NULL, false);
        return;
    }

    const char *host_hdr = tailhttp_header(req, "Host");
    if (!host_hdr || !host_hdr[0]) {
        tailhttp_send_error(conn, 403, "Host header required.", NULL, false);
        return;
    }

    /* Same-host Serve enrollment: /enroll and /api/enroll/arm exist only on
     * the same-UID loopback listener and must never be proxied by Serve or
     * answered on the Direct listener. Keeping these paths out of the normal
     * routing also prevents them from creating pending device requests. */
    if (tr_host_access_is_local_enroll_path(req)) {
        uint16_t enroll_port = 0;
        if (!is_direct_req && !host->cfg.direct_mode &&
            host_loopback_same_uid_request(host, req, &enroll_port)) {
            tr_host_access_handle_local_enroll(host, conn, req, enroll_port);
        } else {
            tailhttp_send_error(conn, 403, "Enrollment is only available on this host.",
                                NULL, false);
        }
        return;
    }

    bool local = tr_host_is_local_request(host, req, is_direct_req);
    char expected_origin[320];
    expected_origin[0] = '\0';
    char caller_ip[64] = {0};
    bool trusted_serve = false;

    if (is_direct_req) {
        snprintf(expected_origin, sizeof(expected_origin), "https://%s", host_hdr);
    } else if (local) {
        uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
        snprintf(expected_origin, sizeof(expected_origin), "http://127.0.0.1:%u",
                 (unsigned)bound_port);
    } else {
        uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
        if (!is_loopback_ip(req->peer_ip) ||
            !tr_tailscale_is_trusted_loopback_proxy(req->peer_ip, req->peer_port, bound_port) ||
            !extract_xff_last_ip(req, caller_ip, sizeof(caller_ip))) {
            tailhttp_send_error(conn, 403, "Private connection required.", NULL, false);
            return;
        }
        bool allowed = false;
        pthread_mutex_lock(&host->mu);
        if (strncmp(host->ts.url, "https://", 8) == 0 && host->ts.url[8] != '\0') {
            const char *ts_authority = host->ts.url + 8;
            if (strcmp(host_hdr, ts_authority) == 0 && is_tailnet_ip(caller_ip)) {
                snprintf(expected_origin, sizeof(expected_origin), "%s", host->ts.url);
                allowed = true;
                trusted_serve = true;
            }
        }
        pthread_mutex_unlock(&host->mu);
        if (!allowed) {
            tailhttp_send_error(conn, 403, "Unknown host.", NULL, false);
            return;
        }
    }

    /* A node can reach its own Tailscale Serve URL. Never let that source
     * enter the device identity/pending path or mint a pre-issued tr_device
     * cookie. Approved devices may keep using the host, but the claim endpoint
     * and any new pending request are still off-limits. */
    if (trusted_serve && tr_host_access_gate_applies(host, is_direct_req, local)) {
        bool self_source = false;
        if (!tr_host_access_self_source(host, req, is_direct_req, &self_source)) {
            tailhttp_send_error(conn, 403, "Unable to verify Tailscale Serve source.",
                                NULL, false);
            return;
        }
        if (self_source) {
            if (tr_host_access_is_self_enroll_exchange_path(req)) {
                uint16_t bound_port = host->http ? tailhttp_port(host->http) : host->cfg.port;
                tr_host_access_handle_self_enroll_exchange(host, conn, req, is_direct_req,
                                                           bound_port);
                return;
            }
            if (tr_host_access_is_claim_path(req)) {
                tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.",
                                    NULL, false);
                return;
            }
            char self_device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
            if (!tr_host_access_device_for_request(host, req, self_device_id,
                                                   sizeof(self_device_id), NULL)) {
                tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.",
                                    NULL, false);
                return;
            }
        }
    }

    /* Reject a mismatched Origin on every state-changing request. An absent
     * or empty Origin is handled after authentication below: only requests
     * authenticated by a browser cookie must prove same-origin intent, while
     * local-key/CLI requests stay exempt. */
    bool state_change = method_changes_state(req);
    bool origin_validated = false;
    if (state_change) {
        const char *origin = tailhttp_header(req, "Origin");
        if (origin && origin[0]) {
            if (!tailhttp_origin_matches(origin, expected_origin)) {
                tailhttp_send_error(conn, 403, "Open this action from TailRemote.", NULL, false);
                return;
            }
            origin_validated = true;
        }
    }

    /* Device approval browser endpoints. The claim endpoint is deliberately
     * narrow and only accepts a short-lived pending cookie. Admin routes are
     * local-key only and reject remote callers even with a device cookie. */
    if (tr_host_access_is_claim_path(req)) {
        tr_host_access_handle_claim(host, conn, req, is_direct_req);
        return;
    }
    if (tr_host_access_is_admin_path(req->path)) {
        if (!local || is_direct_req) {
            tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
            return;
        }
        tr_host_access_handle_admin(host, conn, req);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/tls") == 0) {
        if (!local || is_direct_req || tailhttp_header(req, "X-Forwarded-For") != NULL) {
            tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
            return;
        }
        tr_host_handle_tls(host, conn);
        return;
    }

    /* Browser approval gate: Tailscale Serve and the add-on Direct Network
     * listener both require a valid approved device cookie. Local-key Hub/CLI
     * requests bypass it. */
    char access_device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    uint64_t direct_listener_gen = 0;
    bool access_cookie_auth = false;
    if (tr_host_access_gate_applies(host, is_direct_req, local)) {
        bool stale_device_cookie = false;
        if (!tr_host_access_device_for_request(host, req, access_device_id,
                                               sizeof(access_device_id),
                                               &stale_device_cookie)) {
            tr_host_access_handle_gate(host, conn, req, is_direct_req,
                                       stale_device_cookie);
            return;
        }
        access_cookie_auth = true;
        if (is_direct_req) {
            /* Snapshot the Direct listener generation for offer/session
             * checks so in-flight offers are not rejected as revoked when the
             * listener is unchanged. Device revocation is enforced through
             * device_id. */
            pthread_mutex_lock(&host->mu);
            direct_listener_gen = host->direct_listener_gen;
            pthread_mutex_unlock(&host->mu);
        }
    }

    /* A browser-cookie-authenticated state change must carry a same-origin
     * signal. A matching Origin was validated above; otherwise accept
     * Sec-Fetch-Site: same-origin. Local-key/CLI requests and
     * unauthenticated/pending-cookie requests are exempt. */
    if (state_change && access_cookie_auth && !origin_validated &&
        !sec_fetch_site_same_origin(req)) {
        tailhttp_send_error(conn, 403, "Open this action from TailRemote.", NULL, false);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/unlock") == 0) {
        tr_host_handle_unlock(host, conn, req);
        return;
    }

    /* API Routes */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/device") == 0) {
        tr_host_handle_device(host, conn, req, is_direct_req);
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/status") == 0) {
        tr_host_handle_status(host, conn, req, is_direct_req, false);
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/peers") == 0) {
        if (is_direct_req) {
            tailhttp_send_error(conn, 403, "Tailnet access required.", NULL, false);
            return;
        }
        tr_host_handle_peers(host, conn, req);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/update/install") == 0) {
        tr_host_handle_update_install(host, conn);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/wake") == 0) {
        tr_host_handle_wake(host, conn, req, is_direct_req, local);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/direct") == 0) {
        if (!local || is_direct_req) {
            tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
            return;
        }
        handle_direct_control(host, conn, req);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/embedded-cursor") == 0) {
        if (!local || is_direct_req) {
            tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
            return;
        }
        handle_embedded_cursor_control(host, conn, req);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/scroll-direction") == 0) {
        if (!local || is_direct_req) {
            tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
            return;
        }
        handle_scroll_direction_control(host, conn, req);
        return;
    }

    if ((strcmp(req->method, "GET") == 0 || strcmp(req->method, "POST") == 0) &&
        strcmp(req->path, "/api/control-state") == 0) {
        tr_host_handle_control_state(host, conn, req, is_direct_req);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/offer") == 0) {
        tr_host_handle_offer(host, conn, req, is_direct_req, direct_listener_gen,
                             access_device_id);
        return;
    }

    if (strncmp(req->path, "/api/sessions/", 14) == 0) {
        tr_host_handle_session_routes(host, conn, req, is_direct_req);
        return;
    }

    if (strcmp(req->path, "/api/displays") == 0 || strncmp(req->path, "/api/displays/", 14) == 0) {
        tr_host_handle_displays(host, conn, req);
        return;
    }

    if (strcmp(req->path, "/api/drop-target") == 0) {
        tr_host_handle_drop_target(host, conn, req);
        return;
    }

    if (strcmp(req->path, "/api/clipboard") == 0) {
        bool writing = strcmp(req->method, "POST") == 0;
        if (writing) tr_transfer_clipboard_begin(host->transfer);
        tr_host_handle_clipboard(host, conn, req);
        if (writing) tr_transfer_clipboard_suppress(host->transfer);
        return;
    }

    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/files/upload") == 0) {
        tr_host_handle_upload(host, conn, req);
        return;
    }

    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/files/download") == 0) {
        tr_transfer_download(host->transfer, conn, req);
        return;
    }

    if (strncmp(req->path, "/api/", 5) == 0) {
        tailhttp_send_error(conn, 404, "Endpoint not implemented", NULL, false);
        return;
    }

    /* SPA entry points & static web/ assets */
    if (strcmp(req->path, "/") == 0 || strcmp(req->path, "/index.html") == 0 ||
        strncmp(req->path, "/display/", 9) == 0) {
        bool allow_inline = !is_direct_req || access_cookie_auth;
        tr_host_handle_index_html(host, conn, req, is_direct_req, allow_inline, NULL);
        return;
    }

    tailhttp_serve_static(conn, host->web_dir, req->path);
}

/* Loopback-only plain-HTTP local admin listener used in headless --direct.
 * Every request must be a same-UID loopback connection to the exact
 * 127.0.0.1:<admin-port> Host with the local key header. Only status, TLS,
 * and the access admin API are routed here; browser auth, the SPA, and
 * public app APIs are never served from this listener. */
static bool host_admin_request_authorized(tr_host_t *host, const tailhttp_req_t *req,
                                          uint16_t *port_out) {
    if (!host || !req || !host->admin_http) return false;
    uint16_t bound_port = tailhttp_port(host->admin_http);
    if (bound_port == 0) return false;
    if (!is_loopback_ip(req->peer_ip)) return false;
    if (!tr_loopback_peer_same_user(req->peer_ip, req->peer_port, bound_port)) return false;
    if (tailhttp_header(req, "X-Forwarded-For") != NULL) return false;
    const char *host_hdr = tailhttp_header(req, "Host");
    char expected_host[64];
    snprintf(expected_host, sizeof(expected_host), "127.0.0.1:%u", (unsigned)bound_port);
    if (!host_hdr || strcmp(host_hdr, expected_host) != 0) return false;
    const char *key = tailhttp_header(req, TR_LOCAL_KEY_HEADER);
    if (!key || !key[0]) return false;
    pthread_mutex_lock(&host->mu);
    bool matched = host->local_key[0] && tailhttp_const_time_eq(key, host->local_key);
    pthread_mutex_unlock(&host->mu);
    if (!matched) return false;
    if (port_out) *port_out = bound_port;
    return true;
}

static void host_handle_admin_request(tr_host_t *host, tailhttp_conn_t *conn,
                                      const tailhttp_req_t *req) {
    if (tailhttp_header(req, "Tailscale-Funnel-Request") != NULL) {
        tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
        return;
    }
    uint16_t admin_port = 0;
    if (!host_admin_request_authorized(host, req, &admin_port)) {
        tailhttp_send_error(conn, 403, "Local access required.", NULL, false);
        return;
    }
    bool is_get = strcmp(req->method, "GET") == 0;
    bool is_post = strcmp(req->method, "POST") == 0;
    if (is_post) {
        const char *origin = tailhttp_header(req, "Origin");
        char expected[64];
        snprintf(expected, sizeof(expected), "http://127.0.0.1:%u", (unsigned)admin_port);
        if (!origin || strcmp(origin, expected) != 0) {
            tailhttp_send_error(conn, 403, "Open this action from TailRemote.", NULL, false);
            return;
        }
        if (req->body_len > 0) {
            const char *ctype = tailhttp_header(req, "Content-Type");
            if (!ctype || strncasecmp(ctype, "application/json", 16) != 0) {
                tailhttp_send_error(conn, 400, "Expected JSON body.", NULL, false);
                return;
            }
        }
    } else if (!is_get) {
        tailhttp_send_error(conn, 405, "Method not allowed.", NULL, false);
        return;
    }

    if (strcmp(req->path, "/api/status") == 0) {
        if (!is_get) {
            tailhttp_send_error(conn, 405, "Method not allowed.", NULL, false);
            return;
        }
        tr_host_handle_status(host, conn, req, true, true);
        return;
    }
    if (strcmp(req->path, "/api/tls") == 0) {
        if (!is_get) {
            tailhttp_send_error(conn, 405, "Method not allowed.", NULL, false);
            return;
        }
        tr_host_handle_tls(host, conn);
        return;
    }
    if (tr_host_access_is_admin_path(req->path)) {
        tr_host_access_handle_admin(host, conn, req);
        return;
    }
    tailhttp_send_error(conn, 404, "Endpoint not implemented", NULL, false);
}

static void host_on_admin_request(tailhttp_conn_t *conn, const tailhttp_req_t *req,
                                  void *userdata) {
    tr_host_t *host = (tr_host_t *)userdata;
    host_handle_admin_request(host, conn, req);
}

int tr_host_start_admin_http(tr_host_t *host) {
    if (!host || host->admin_http) return host && host->admin_http ? 0 : -1;
    tailhttp_config_t hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.bind_addr = "127.0.0.1";
    hcfg.port = 0;
    hcfg.on_request = host_on_admin_request;
    hcfg.is_streaming = host_is_streaming;
    hcfg.userdata = host;
    tailhttp_server_t *srv = tailhttp_create(&hcfg);
    if (!srv || tailhttp_start(srv) != 0) {
        if (srv) tailhttp_destroy(srv);
        return -1;
    }
    host->admin_http = srv;
    host->admin_port = tailhttp_port(srv);
    return 0;
}

void tr_host_stop_admin_http(tr_host_t *host) {
    if (!host || !host->admin_http) return;
    tailhttp_stop(host->admin_http);
    tailhttp_destroy(host->admin_http);
    host->admin_http = NULL;
    host->admin_port = 0;
}

static void host_on_request(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata) {
    tr_host_t *host = (tr_host_t *)userdata;
    host_handle_request(host, conn, req, host->cfg.direct_mode);
}

static void host_on_direct_request(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata) {
    tr_host_t *host = (tr_host_t *)userdata;
    host_handle_request(host, conn, req, true);
}

int tr_host_start_http(tr_host_t *host) {
    tailhttp_config_t hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.bind_addr = host->cfg.direct_mode ? "0.0.0.0" : "127.0.0.1";
    hcfg.port = host->cfg.port;
    hcfg.on_request = host_on_request;
    hcfg.is_streaming = host_is_streaming;
    hcfg.userdata = host;
    if (host->cfg.direct_mode) {
        char tls_err[192] = {0};
        if (tr_host_tls_ensure(host, false, NULL, tls_err, sizeof(tls_err)) != 0) {
            pthread_mutex_lock(&host->mu);
            snprintf(host->direct_error, sizeof(host->direct_error),
                     "Failed to enable HTTPS: %s",
                     tls_err[0] ? tls_err : "certificate unavailable");
            pthread_mutex_unlock(&host->mu);
            return -1;
        }
        hcfg.tls = tr_host_tls_get(host);
        if (!hcfg.tls) {
            pthread_mutex_lock(&host->mu);
            snprintf(host->direct_error, sizeof(host->direct_error),
                     "Failed to initialize the HTTPS listener.");
            pthread_mutex_unlock(&host->mu);
            return -1;
        }
    }

    host->http = tailhttp_create(&hcfg);
    if (hcfg.tls) tailhttp_tls_free(hcfg.tls);
    if (!host->http || tailhttp_start(host->http) != 0) {
        if (host->http) {
            tailhttp_destroy(host->http);
            host->http = NULL;
        }
        pthread_mutex_lock(&host->mu);
        snprintf(host->direct_error, sizeof(host->direct_error),
                 "Failed to bind HTTPS port %u.", (unsigned)host->cfg.port);
        pthread_mutex_unlock(&host->mu);
        return -1;
    }
    return 0;
}

static tailhttp_server_t *host_start_tls_listener(tr_host_t *host, const char *bind_addr,
                                                  uint16_t port, bool direct,
                                                  tailhttp_tls_t *tls) {
    if (!host || !tls) return NULL;
    tailhttp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.bind_addr = bind_addr;
    cfg.port = port;
    cfg.on_request = direct ? host_on_direct_request : host_on_request;
    cfg.is_streaming = host_is_streaming;
    cfg.userdata = host;
    cfg.tls = tls;
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    if (!srv || tailhttp_start(srv) != 0) {
        if (srv) tailhttp_destroy(srv);
        return NULL;
    }
    return srv;
}

static void host_replace_cert_fragment(char *url, size_t cap, const char *sha256_hex) {
    if (!url || cap == 0 || !sha256_hex || strlen(sha256_hex) != 64) return;
    char *hash = strchr(url, '#');
    if (hash) *hash = '\0';
    size_t len = strlen(url);
    if (len + 1 + 6 + 64 >= cap) return;
    snprintf(url + len, cap - len, "#cert=%s", sha256_hex);
}

void tr_host_tls_reaper_check(tr_host_t *host) {
    if (!host) return;
    pthread_mutex_lock(&host->direct_ctrl_mu);
    pthread_mutex_lock(&host->mu);
    bool stopping = host->stopping;
    bool direct_mode = host->cfg.direct_mode;
    bool main_https = direct_mode && host->http != NULL;
    bool addon_https = !direct_mode && host->direct_http != NULL;
    uint16_t main_port = host->http ? tailhttp_port(host->http) : 0;
    uint16_t addon_port = host->direct_http ? tailhttp_port(host->direct_http) : host->direct_port;
    tr_host_tls_state_t old_state = host->tls;
    if (old_state.ctx) tailhttp_tls_up_ref(old_state.ctx);
    pthread_mutex_unlock(&host->mu);
    if (stopping || (!main_https && !addon_https)) {
        if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        pthread_mutex_unlock(&host->direct_ctrl_mu);
        return;
    }

    bool rotated = false;
    char err[192] = {0};
    if (tr_host_tls_ensure(host, false, &rotated, err, sizeof(err)) != 0) {
        pthread_mutex_lock(&host->mu);
        snprintf(host->direct_error, sizeof(host->direct_error),
                 "Certificate rotation failed: %s", err[0] ? err : "TLS unavailable");
        pthread_mutex_unlock(&host->mu);
        if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        pthread_mutex_unlock(&host->direct_ctrl_mu);
        return;
    }
    if (!rotated) {
        if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        pthread_mutex_unlock(&host->direct_ctrl_mu);
        return;
    }

    tailhttp_tls_t *new_tls = tr_host_tls_get(host);
    if (!new_tls) {
        if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        pthread_mutex_unlock(&host->direct_ctrl_mu);
        return;
    }

    if (main_https) {
        tailhttp_server_t *old_srv = host->http;
        uint16_t port = main_port ? main_port : host->cfg.port;
        tailhttp_stop(old_srv);
        tailhttp_server_t *new_srv = host_start_tls_listener(host, "0.0.0.0", port, false, new_tls);
        if (new_srv) {
            pthread_mutex_lock(&host->mu);
            host->http = new_srv;
            host->direct_error[0] = '\0';
            if (host->url[0]) host_replace_cert_fragment(host->url, sizeof(host->url),
                                                         host->tls.sha256);
            pthread_mutex_unlock(&host->mu);
            if (old_srv) tailhttp_destroy(old_srv);
            if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        } else {
            tailhttp_server_t *fallback =
                old_state.ctx ? host_start_tls_listener(host, "0.0.0.0", port, false,
                                                        old_state.ctx)
                              : NULL;
            pthread_mutex_lock(&host->mu);
            if (fallback) {
                if (host->tls.ctx) tailhttp_tls_free(host->tls.ctx);
                host->tls = old_state;
                old_state.ctx = NULL;
                host->http = fallback;
                host->direct_error[0] = '\0';
            } else {
                host->http = NULL;
                snprintf(host->direct_error, sizeof(host->direct_error),
                         "Certificate rotation failed; HTTPS listener unavailable.");
            }
            pthread_mutex_unlock(&host->mu);
            if (old_srv) tailhttp_destroy(old_srv);
            if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        }
    } else if (addon_https) {
        tailhttp_server_t *old_srv = host->direct_http;
        uint16_t port = addon_port;
        tailhttp_stop(old_srv);
        tailhttp_server_t *new_srv =
            host_start_tls_listener(host, "0.0.0.0", port, true, new_tls);
        if (new_srv) {
            pthread_mutex_lock(&host->mu);
            host->direct_http = new_srv;
            host->direct_port = tailhttp_port(new_srv);
            host->direct_error[0] = '\0';
            pthread_mutex_unlock(&host->mu);
            if (old_srv) tailhttp_destroy(old_srv);
            if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        } else {
            tailhttp_server_t *fallback =
                old_state.ctx ? host_start_tls_listener(host, "0.0.0.0", port, true,
                                                        old_state.ctx)
                              : NULL;
            pthread_mutex_lock(&host->mu);
            if (fallback) {
                if (host->tls.ctx) tailhttp_tls_free(host->tls.ctx);
                host->tls = old_state;
                old_state.ctx = NULL;
                host->direct_http = fallback;
                host->direct_port = tailhttp_port(fallback);
                host->direct_error[0] = '\0';
            } else {
                host->direct_http = NULL;
                snprintf(host->direct_error, sizeof(host->direct_error),
                         "Certificate rotation failed; Direct Network listener unavailable.");
            }
            pthread_mutex_unlock(&host->mu);
            if (old_srv) tailhttp_destroy(old_srv);
            if (old_state.ctx) tailhttp_tls_free(old_state.ctx);
        }
    }
    tailhttp_tls_free(new_tls);
    pthread_mutex_unlock(&host->direct_ctrl_mu);
}
