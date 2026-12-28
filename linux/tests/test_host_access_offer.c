#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "host/tr_host_internal.h"
#include "host/tr_host_access.h"
#include "tailhttp/tailhttp.h"
#include "tailhttp/tailhttp_internal.h"
#include "tr_json.h"
#include "util/tr_curl.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static bool g_device_valid = true;
static uint64_t g_now_ms = 1000;
static int g_teardown_count = 0;
static tr_session_t *g_teardown_sessions[TR_MAX_SESSIONS];

uint64_t tr_host_now_ms(void) {
    g_now_ms += 1000;
    return g_now_ms;
}

bool tr_host_generate_random_hex(char *out, size_t nbytes) {
    if (!out || nbytes == 0 || nbytes > 32) return false;
    for (size_t i = 0; i < nbytes * 2; ++i) out[i] = 'a';
    out[nbytes * 2] = '\0';
    return true;
}

bool tr_host_is_local_request(const tr_host_t *host, const tailhttp_req_t *req,
                              bool is_direct_req) {
    (void)host;
    (void)req;
    (void)is_direct_req;
    return false;
}

void tr_host_get_caller_ip(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req,
                           char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (!is_direct_req && !host->cfg.direct_mode) {
        const char *xff = tailhttp_header(req, "X-Forwarded-For");
        if (xff && xff[0]) {
            const char *last = strrchr(xff, ',');
            const char *p = last ? last + 1 : xff;
            while (*p == ' ' || *p == '\t') p++;
            snprintf(out, cap, "%s", p);
            size_t l = strlen(out);
            while (l > 0 && (out[l - 1] == ' ' || out[l - 1] == '\t')) out[--l] = '\0';
            return;
        }
    }
    snprintf(out, cap, "%s", req->peer_ip);
}

void tr_host_reap_stale_sessions(tr_host_t *host) { (void)host; }
void tr_host_refresh_idle_inhibit_locked(tr_host_t *host) { (void)host; }
bool tr_host_update_idle_state_locked(tr_host_t *host) { (void)host; return false; }
void tr_host_sync_sleep_inhibit(tr_host_t *host) { (void)host; }
void tr_host_wake_reaper(tr_host_t *host) { (void)host; }

bool tr_host_detach_session_locked(tr_host_t *host, tr_session_t *s) {
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        if (host->sessions[i] == s) {
            host->sessions[i] = NULL;
            atomic_store(&s->tearing_down, true);
            atomic_store(&s->connected, false);
            return true;
        }
    }
    return false;
}

void tr_host_teardown_session_resources(tr_session_t *s) {
    CHECK(g_teardown_count < TR_MAX_SESSIONS);
    g_teardown_sessions[g_teardown_count++] = s;
}

bool tr_host_access_device_valid(tr_host_t *host, const char *device_id) {
    (void)host;
    (void)device_id;
    return g_device_valid;
}

bool tr_host_parse_valid_fps(const tr_jv_t *v, int *out) {
    if (!tr_jv_is_int(v)) return false;
    int f = (int)tr_jv_i64(v, 0);
    if (f == 30 || f == 60 || f == 90 || f == 120) {
        *out = f;
        return true;
    }
    return false;
}

bool tr_host_parse_bitrate_limit(const tr_jv_t *obj, uint32_t *out) {
    (void)obj;
    *out = 50000000u;
    return true;
}

const tr_curl_api_t *tr_curl_get(void) { return NULL; }

size_t tr_curl_write_buf_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    (void)ptr;
    (void)size;
    (void)nmemb;
    (void)userdata;
    return 0;
}

size_t tr_tailscale_local_ipv4s(char out[][64], size_t max_out) {
    (void)out;
    (void)max_out;
    return 0;
}

int tr_capture_list_displays(tr_display_t *out, int max_out) {
    if (!out || max_out <= 0) return 0;
    memset(out, 0, sizeof(*out));
    snprintf(out[0].id, sizeof(out[0].id), "D1");
    snprintf(out[0].name, sizeof(out[0].name), "Test display");
    return 1;
}

tr_input_t *tr_input_create_for_display(const char *display_id) {
    (void)display_id;
    return NULL;
}

void tr_stylus_uinput_init(tr_stylus_uinput_t *st) {
    if (st) memset(st, 0, sizeof(*st));
}

void tr_stylus_uinput_set_display(tr_stylus_uinput_t *st, const char *display_id) {
    (void)st;
    (void)display_id;
}

void tr_host_focus_start(tr_session_t *s) { (void)s; }

tailrtc_t *tr_host_create_rtc(tr_session_t *s) {
    (void)s;
    return (tailrtc_t *)0x1;
}

void *tr_host_start_media(void *userdata) {
    (void)userdata;
    return NULL;
}

void tailrtc_set_preferred_codec(tailrtc_t *rtc, const char *codec) {
    (void)rtc;
    (void)codec;
}

void tailrtc_set_prefer_h265_main10(tailrtc_t *rtc, int enabled) {
    (void)rtc;
    (void)enabled;
}

int tailrtc_handle_offer(tailrtc_t *rtc, const char *offer_sdp, const char *const *host_ips,
                         size_t host_ip_count, char *answer_buf, size_t answer_cap) {
    (void)rtc;
    (void)offer_sdp;
    (void)host_ips;
    (void)host_ip_count;
    if (!answer_buf || answer_cap < 32) return -1;
    snprintf(answer_buf, answer_cap, "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n");
    return 0;
}

void tailrtc_get_stats(tailrtc_t *rtc, tailrtc_stats_t *out) {
    (void)rtc;
    if (!out) return;
    memset(out, 0, sizeof(*out));
    snprintf(out->negotiated_profile_level_id, sizeof(out->negotiated_profile_level_id), "42e01f");
}

int tailrtc_send_datachannel(tailrtc_t *rtc, const char *utf8, size_t len) {
    (void)rtc;
    (void)utf8;
    (void)len;
    return 0;
}

bool tr_encoder_supports_hevc(void) { return false; }

static void offer_request(const char *body, tailhttp_req_t *req) {
    memset(req, 0, sizeof(*req));
    snprintf(req->method, sizeof(req->method), "POST");
    snprintf(req->path, sizeof(req->path), "/api/offer");
    snprintf(req->peer_ip, sizeof(req->peer_ip), "100.64.0.5");
    req->peer_port = 40000;
    req->body = (char *)body;
    req->body_len = strlen(body);
}

static void offer_call(tr_host_t *host, const char *body, const char *device_id,
                       bool expect_published_session, int *status_out,
                       char *wire, size_t wire_cap) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    tailhttp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.keep_alive = false;
    conn.body_complete = true;
    conn.is_head = false;
    tailhttp_req_t req;
    offer_request(body, &req);
    tr_host_handle_offer(host, &conn, &req, false, 0, device_id);
    char buf[8192];
    size_t n = 0;
    while (n < sizeof(buf) - 1) {
        ssize_t r = recv(sv[1], buf + n, sizeof(buf) - 1 - n, 0);
        if (r <= 0) break;
        n += (size_t)r;
        if (strstr(buf, "\r\n\r\n") != NULL && n >= 12) {
            /* Response fits in one buffered write; stop after draining what is available. */
            break;
        }
    }
    close(sv[0]);
    close(sv[1]);
    buf[n] = '\0';
    if (wire && wire_cap > 0) {
        snprintf(wire, wire_cap, "%s", buf);
    }
    if (status_out) {
        const char *sp = strchr(buf, ' ');
        *status_out = sp ? atoi(sp + 1) : 0;
    }
    (void)expect_published_session;
}

int main(void) {
    tr_host_t *host = (tr_host_t *)calloc(1, sizeof(*host));
    CHECK(host != NULL);
    CHECK(pthread_mutex_init(&host->mu, NULL) == 0);
    CHECK(pthread_mutex_init(&host->vdisp_mu, NULL) == 0);
    host->cfg.direct_mode = false;
    host->cfg.https_port = 7443;
    snprintf(host->ts.ipv4, sizeof(host->ts.ipv4), "100.64.0.1");

    /* Approved device id is stored on the session created by /api/offer. */
    int status = 0;
    char wire[1024];
    offer_call(host, "{\"sdp\":\"v=0\",\"displayId\":\"D1\",\"clientId\":\"c1\"}",
               "approved-device-123", true, &status, wire, sizeof(wire));
    CHECK(status == 200);
    tr_session_t *s0 = host->sessions[0];
    CHECK(s0 != NULL);
    CHECK(strcmp(s0->device_id, "approved-device-123") == 0);
    CHECK(strcmp(s0->owner, "100.64.0.5") == 0);
    CHECK(strcmp(s0->display_id, "D1") == 0);
    CHECK(s0->rtc != NULL);
    if (s0->startup_started) {
        pthread_join(s0->startup_thread, NULL);
        s0->startup_started = false;
    }

    /* Ungated/local/direct offers carry an empty device id. */
    offer_call(host, "{\"sdp\":\"v=0\",\"displayId\":\"D1\",\"clientId\":\"c1\"}",
               "", true, &status, wire, sizeof(wire));
    CHECK(status == 200);
    tr_session_t *s1 = host->sessions[1];
    CHECK(s1 != NULL);
    CHECK(s1->device_id[0] == '\0');
    if (s1->startup_started) {
        pthread_join(s1->startup_thread, NULL);
        s1->startup_started = false;
    }

    /* A revoked device cannot publish an offer even if its request raced revoke. */
    g_teardown_count = 0;
    g_device_valid = false;
    offer_call(host, "{\"sdp\":\"v=0\",\"displayId\":\"D1\",\"clientId\":\"c2\"}",
               "revoked-device-456", false, &status, wire, sizeof(wire));
    CHECK(status == 401);
    CHECK(strstr(wire, "Device access revoked") != NULL);
    CHECK(host->sessions[2] == NULL);
    CHECK(g_teardown_count == 1);
    CHECK(g_teardown_sessions[0] != NULL);
    CHECK(strcmp(g_teardown_sessions[0]->device_id, "revoked-device-456") == 0);
    if (g_teardown_sessions[0]->startup_started) {
        pthread_join(g_teardown_sessions[0]->startup_thread, NULL);
        g_teardown_sessions[0]->startup_started = false;
    }
    free(g_teardown_sessions[0]);

    g_device_valid = true;
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        if (host->sessions[i]) {
            tr_session_t *s = host->sessions[i];
            if (s->startup_started) pthread_join(s->startup_thread, NULL);
            free(s);
            host->sessions[i] = NULL;
        }
    }
    for (int i = 0; i < g_teardown_count; ++i) {
        /* already freed in the revoked case only */
    }
    pthread_mutex_destroy(&host->vdisp_mu);
    pthread_mutex_destroy(&host->mu);
    free(host);
    printf("test_host_access_offer: PASS\n");
    return 0;
}
