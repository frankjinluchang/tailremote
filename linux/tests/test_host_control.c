#include "host/tr_host_internal.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define CAP_MAX 64
#define CAP_MSG 1024

typedef struct {
    int count;
    char msgs[CAP_MAX][CAP_MSG];
    size_t lens[CAP_MAX];
} capture_t;

static tr_host_t g_host;
static tr_session_t g_s1, g_s2;
static bool g_s1_channel, g_s2_channel;
static capture_t g_cap1, g_cap2;
static uint64_t g_clock_ms = 100000;
static int g_cancel_stylus, g_cancel_input;
static int g_dummy_input;

uint64_t tr_host_now_ms(void) { return g_clock_ms; }

bool tr_host_is_local_request(const tr_host_t *host, const tailhttp_req_t *req,
                              bool is_direct_req) {
    (void)host;
    return req && !is_direct_req && req->channel == TAILHTTP_CHANNEL_ADMIN_UNIX;
}

void tr_stylus_uinput_release(tr_stylus_uinput_t *st, tr_input_t *fallback_in) {
    (void)st; (void)fallback_in;
    g_cancel_stylus++;
}

void tr_input_release_all(tr_input_t *in) {
    if (in) g_cancel_input++;
}

static capture_t *capture_for(tailrtc_t *rtc) {
    if (rtc == (tailrtc_t *)&g_s1) return &g_cap1;
    if (rtc == (tailrtc_t *)&g_s2) return &g_cap2;
    return NULL;
}

int tailrtc_send_datachannel(tailrtc_t *rtc, const char *utf8, size_t len) {
    capture_t *cap = capture_for(rtc);
    if (!cap || !utf8) return 0;
    if (cap->count < CAP_MAX) {
        size_t n = len < CAP_MSG - 1u ? len : CAP_MSG - 1u;
        memcpy(cap->msgs[cap->count], utf8, n);
        cap->msgs[cap->count][n] = '\0';
        cap->lens[cap->count] = n;
        cap->count++;
    }
    return 0;
}

static void reset_caps(void) {
    memset(&g_cap1, 0, sizeof(g_cap1));
    memset(&g_cap2, 0, sizeof(g_cap2));
}

static void session_setup(tr_session_t *s, const char *sid, const char *owner,
                          const char *label, const char *token) {
    memset(s, 0, sizeof(*s));
    s->host = &g_host;
    snprintf(s->id, sizeof(s->id), "%s", sid);
    snprintf(s->owner, sizeof(s->owner), "%s", owner);
    snprintf(s->control_label, sizeof(s->control_label), "%s", label);
    snprintf(s->token, sizeof(s->token), "%s", token);
    atomic_init(&s->refs, 1);
    atomic_init(&s->tearing_down, false);
    atomic_init(&s->connected, false);
    atomic_init(&s->ctrl_closing, false);
    tr_control_channel_init(&s->ctrl_out);
    s->rtc = (tailrtc_t *)s;
}

static void reset_case(void) {
    if (g_s1_channel) {
        tr_control_channel_destroy(&g_s1.ctrl_out);
        g_s1_channel = false;
    }
    if (g_s2_channel) {
        tr_control_channel_destroy(&g_s2.ctrl_out);
        g_s2_channel = false;
    }
    memset(&g_s1, 0, sizeof(g_s1));
    memset(&g_s2, 0, sizeof(g_s2));
    memset(g_host.sessions, 0, sizeof(g_host.sessions));
    tr_control_arbiter_reset(&g_host.control);
    g_clock_ms = 100000;
    g_cancel_stylus = 0;
    g_cancel_input = 0;
    reset_caps();
}

static void setup_pair(void) {
    reset_case();
    session_setup(&g_s1, "11111111111111111111111111111111", "grant1", "Alice",
                  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    session_setup(&g_s2, "22222222222222222222222222222222", "grant1", "Bob",
                  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    g_s1_channel = g_s2_channel = true;
    g_host.sessions[0] = &g_s1;
    g_host.sessions[1] = &g_s2;
}

static void pad_frame(char out[33], const char *keyword) {
    memset(out, ' ', 32);
    memcpy(out, keyword, strlen(keyword));
    out[32] = '\0';
}

static bool send_text(tr_session_t *s, const char *text) {
    return tr_control_handle_control_text(s, (const uint8_t *)text, strlen(text));
}

static void check_state(const char *msg, uint64_t epoch, bool you_control,
                        const char *label) {
    char prefix[256];
    snprintf(prefix, sizeof(prefix),
             "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":%llu,\"youControl\":%s,",
             (unsigned long long)epoch, you_control ? "true" : "false");
    assert(strncmp(msg, prefix, strlen(prefix)) == 0);
    if (label) {
        char needle[256];
        snprintf(needle, sizeof(needle),
                 "\"controller\":{\"label\":\"%s\",\"sinceMs\":", label);
        const char *p = strstr(msg + strlen(prefix), needle);
        assert(p != NULL);
        const char *digits = p + strlen(needle);
        assert(*digits >= '0' && *digits <= '9');
        while (*digits >= '0' && *digits <= '9') digits++;
        assert(strcmp(digits, "}}") == 0);
    } else {
        assert(strcmp(msg + strlen(prefix), "\"controller\":null}") == 0);
    }
}

static int test_sanitizer(void) {
    char out[129];
    tr_control_sanitize_label("Alice", out);
    CHECK(strcmp(out, "Alice") == 0);
    tr_control_sanitize_label("  Alice\t\tBob  ", out);
    CHECK(strcmp(out, "Alice Bob") == 0);
    tr_control_sanitize_label("A\tB", out);
    CHECK(strcmp(out, "A B") == 0);
    tr_control_sanitize_label("", out);
    CHECK(strcmp(out, "Another viewer") == 0);
    tr_control_sanitize_label(NULL, out);
    CHECK(strcmp(out, "Another viewer") == 0);
    const char *bad[] = {
        "A\nB", "A\rB", "A\x01" "B", "A\x7f" "B", "A\xc2\x80" "B",
        "A\xe2\x80\x8b" "B", "A\xe2\x80\xaa" "B", "A\xef\xbb\xbf" "B",
        "A\xe2\x80\xa8" "B", "A\xc0\x80" "B", "A\xff" "B",
        "A\xe2\x80\xa9" "B", "A\xe2\x80\x8d" "B", "A\xe2\x81\xa0" "B",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        tr_control_sanitize_label(bad[i], out);
        CHECK(strcmp(out, "Another viewer") == 0);
    }
    tr_control_sanitize_label("Bob \"The Great\" \\ <x>", out);
    CHECK(strcmp(out, "Bob \"The Great\" \\ <x>") == 0);

    char long_in[200];
    memset(long_in, 'a', 65);
    long_in[65] = '\0';
    tr_control_sanitize_label(long_in, out);
    CHECK(strlen(out) == 64);
    memset(long_in, 'a', 130);
    long_in[130] = '\0';
    tr_control_sanitize_label(long_in, out);
    CHECK(strlen(out) == 64);

    char multibyte[200];
    size_t n = 0;
    for (int i = 0; i < 50; ++i) {
        multibyte[n++] = (char)0xe4;
        multibyte[n++] = (char)0xb8;
        multibyte[n++] = (char)0xad;
    }
    multibyte[n] = '\0';
    tr_control_sanitize_label(multibyte, out);
    CHECK(strlen(out) == 42u * 3u);
    CHECK((unsigned char)out[123] == 0xe4 && (unsigned char)out[124] == 0xb8 &&
          (unsigned char)out[125] == 0xad);

    char space_trunc[200];
    n = 0;
    for (int i = 0; i < 63; ++i) space_trunc[n++] = 'a';
    space_trunc[n++] = ' ';
    space_trunc[n++] = (char)0xc3;
    space_trunc[n++] = (char)0xa9;
    space_trunc[n] = '\0';
    tr_control_sanitize_label(space_trunc, out);
    CHECK(strlen(out) == 63);
    CHECK(out[62] == 'a');
    return 0;
}

static int test_token(void) {
    char a[TR_CONTROL_TOKEN_HEX_LEN + 1], b[TR_CONTROL_TOKEN_HEX_LEN + 1];
    CHECK(tr_control_generate_token(a));
    CHECK(tr_control_generate_token(b));
    CHECK(strlen(a) == 64 && strlen(b) == 64);
    for (size_t i = 0; i < 64; ++i) {
        CHECK((a[i] >= '0' && a[i] <= '9') || (a[i] >= 'a' && a[i] <= 'f'));
        CHECK((b[i] >= '0' && b[i] <= '9') || (b[i] >= 'a' && b[i] <= 'f'));
    }
    CHECK(strcmp(a, b) != 0);
    CHECK(strcmp(a, "11111111111111111111111111111111") != 0);
    return 0;
}

static int test_arbiter_and_wire(void) {
    setup_pair();
    g_host.input = (tr_input_t *)&g_dummy_input;
    reset_caps();
    tr_control_on_connected(&g_s1);
    CHECK(g_cap1.count == 1 && g_cap2.count == 0);
    check_state(g_cap1.msgs[0], 1, true, "Alice");

    reset_caps();
    tr_control_on_connected(&g_s2);
    CHECK(g_cap1.count == 0 && g_cap2.count == 0);

    char hello[33], take[33], release[33];
    pad_frame(hello, "input-control-hello");
    pad_frame(take, "input-control-take");
    pad_frame(release, "input-control-release");
    CHECK(send_text(&g_s2, hello));
    CHECK(g_cap2.count == 1 && g_cap1.count == 0);
    check_state(g_cap2.msgs[0], 1, false, "Alice");

    CHECK(!tr_control_input_begin(&g_s2));
    CHECK(tr_control_input_begin(&g_s1));
    tr_control_input_end(&g_s1);

    reset_caps();
    CHECK(send_text(&g_s2, take));
    CHECK(g_cap1.count == 1 && g_cap2.count == 1);
    check_state(g_cap1.msgs[0], 2, false, "Bob");
    check_state(g_cap2.msgs[0], 2, true, "Bob");
    CHECK(g_cancel_stylus == 1 && g_cancel_input == 1);
    CHECK(tr_control_input_begin(&g_s2));
    tr_control_input_end(&g_s2);
    CHECK(!tr_control_input_begin(&g_s1));

    g_clock_ms += 250;
    reset_caps();
    CHECK(send_text(&g_s2, take));
    CHECK(g_cap1.count == 0 && g_cap2.count == 0);

    g_clock_ms += 1;
    reset_caps();
    CHECK(send_text(&g_s2, take));
    CHECK(g_cap1.count == 0 && g_cap2.count == 0);

    g_clock_ms += 249;
    reset_caps();
    CHECK(send_text(&g_s1, release));
    CHECK(g_cap1.count == 1 && g_cap2.count == 0);
    CHECK(strstr(g_cap1.msgs[0], "\"type\":\"input-control-denied\"") != NULL);
    CHECK(strstr(g_cap1.msgs[0], "\"action\":\"release\"") != NULL);

    g_clock_ms += 250;
    reset_caps();
    CHECK(send_text(&g_s1, release));
    CHECK(g_cap1.count == 0);

    g_clock_ms += 1000;
    reset_caps();
    CHECK(send_text(&g_s1, release));
    CHECK(g_cap1.count == 1);
    CHECK(strncmp(g_cap1.msgs[0],
                  "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"release\",\"epoch\":2}",
                  strlen("{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"release\",\"epoch\":2}")) == 0);

    g_clock_ms += 250;
    reset_caps();
    CHECK(send_text(&g_s2, release));
    CHECK(g_cap1.count == 1 && g_cap2.count == 1);
    check_state(g_cap1.msgs[0], 3, false, NULL);
    check_state(g_cap2.msgs[0], 3, false, NULL);
    CHECK(g_cancel_stylus == 2 && g_cancel_input == 2);
    CHECK(!tr_control_input_begin(&g_s2));

    g_clock_ms += 250;
    reset_caps();
    CHECK(send_text(&g_s1, take));
    CHECK(g_cap1.count == 1 && g_cap2.count == 1);
    check_state(g_cap1.msgs[0], 4, true, "Alice");
    check_state(g_cap2.msgs[0], 4, false, "Alice");

    reset_caps();
    tr_control_on_disconnected(&g_s1);
    CHECK(g_cap1.count == 0 && g_cap2.count == 1);
    check_state(g_cap2.msgs[0], 5, false, NULL);
    CHECK(!tr_control_input_begin(&g_s2));
    CHECK(g_cancel_stylus == 3 && g_cancel_input == 3);

    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    tr_host_write_input_control_json(&jb, &g_host);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    CHECK(json != NULL);
    CHECK(strstr(json, "\"epoch\":5") != NULL);
    CHECK(strstr(json, "\"controller\":null") != NULL);
    CHECK(strstr(json, "\"inputDroppedNotController\":4") != NULL);
    CHECK(strstr(json, "\"controlTakeovers\":2") != NULL);
    CHECK(strstr(json, "\"controlReleases\":1") != NULL);
    CHECK(strstr(json, "\"rateLimited\":2") != NULL);
    CHECK(strstr(json, "\"invalidControlFrames\":0") != NULL);
    CHECK(strstr(json, "\"reloadRequiredDenials\":0") != NULL);
    CHECK(strstr(json, "\"gatedDenials\":{\"unlock\":0,\"wake\":0,\"clipboard\":0,\"upload\":0,\"dropTarget\":0,\"display\":0}") != NULL);
    CHECK(strstr(json, "Alice") == NULL && strstr(json, "Bob") == NULL);
    free(json);
    return 0;
}

static int test_hello_rate_and_invalid(void) {
    setup_pair();
    reset_caps();
    tr_control_on_connected(&g_s1);
    char hello[33];
    pad_frame(hello, "input-control-hello");
    reset_caps();
    CHECK(send_text(&g_s1, hello));
    CHECK(g_cap1.count == 1);
    g_clock_ms += 100;
    reset_caps();
    CHECK(send_text(&g_s1, hello));
    CHECK(g_cap1.count == 0);
    g_clock_ms += 400;
    reset_caps();
    CHECK(send_text(&g_s1, hello));
    CHECK(g_cap1.count == 1);

    reset_caps();
    CHECK(send_text(&g_s1, "input-control-hello"));
    CHECK(send_text(&g_s1, "input-control-take     "));
    CHECK(send_text(&g_s1, "input-control-release   "));
    CHECK(send_text(&g_s1, "input-control-unknown-frame-with-padding-123"));
    CHECK(g_cap1.count == 0);
    CHECK(!send_text(&g_s1, "request-keyframe"));
    CHECK(!send_text(&g_s1, "video-ready"));
    CHECK(!send_text(&g_s1, "sas"));
    CHECK(!send_text(&g_s2, "sas"));
    CHECK(send_text(&g_s1, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));

    g_clock_ms += 500;
    reset_caps();
    CHECK(send_text(&g_s1, hello));
    CHECK(g_cap1.count == 1);
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    tr_host_write_input_control_json(&jb, &g_host);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    CHECK(json != NULL);
    CHECK(strstr(json, "\"invalidControlFrames\":5") != NULL);
    CHECK(strstr(json, "\"inputDroppedNotController\":1") != NULL);
    CHECK(strstr(json, "\"rateLimited\":1") != NULL);
    free(json);
    return 0;
}

static void req_setup(tailhttp_req_t *req, const char *sid, const char *token,
                      const char *auth_id) {
    memset(req, 0, sizeof(*req));
    snprintf(req->method, sizeof(req->method), "POST");
    snprintf(req->path, sizeof(req->path), "/api/clipboard");
    snprintf(req->peer_ip, sizeof(req->peer_ip), "100.64.0.2");
    req->channel = TAILHTTP_CHANNEL_TCP;
    snprintf(req->auth_id, sizeof(req->auth_id), "%s", auth_id);
    size_t n = 0;
    if (sid) {
        req->headers[n].name = "X-TailRemote-Session";
        req->headers[n].value = (char *)sid;
        n++;
    }
    if (token) {
        req->headers[n].name = "X-TailRemote-Session-Token";
        req->headers[n].value = (char *)token;
        n++;
    }
    req->header_count = n;
}

static int test_http_gate(void) {
    setup_pair();
    reset_caps();
    tr_control_on_connected(&g_s1);
    tr_control_on_connected(&g_s2);
    g_clock_ms += 1000;

    tailhttp_req_t req;
    const char *tok1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *tok2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    req_setup(&req, NULL, NULL, "grant1");
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_CLIPBOARD, false));
    req_setup(&req, g_s1.id, tok2, "grant1");
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_CLIPBOARD, false));
    req_setup(&req, "33333333333333333333333333333333", tok1, "grant1");
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_CLIPBOARD, false));
    req_setup(&req, g_s1.id, tok1, "grant2");
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_CLIPBOARD, false));
    req_setup(&req, g_s1.id, tok1, "grant1");
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, "22222222222222222222222222222222",
                                TR_CONTROL_ACTION_CLIPBOARD, false));
    CHECK(tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                               TR_CONTROL_ACTION_CLIPBOARD, false));

    req_setup(&req, g_s2.id, tok2, "grant1");
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_CLIPBOARD, false));
    CHECK(tr_host_control_gate(&g_host, NULL, &req, false, false, g_s2.id,
                               TR_CONTROL_ACTION_CLIPBOARD, false));
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_DISPLAY, false));
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_UPLOAD, false));
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_DROP_TARGET, false));
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_WAKE, true));

    req_setup(&req, g_s1.id, tok1, "grant1");
    req.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    CHECK(tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                               TR_CONTROL_ACTION_CLIPBOARD, false));
    req.channel = TAILHTTP_CHANNEL_TCP;

    req_setup(&req, g_s1.id, tok1, "grant1");
    CHECK(tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                               TR_CONTROL_ACTION_CLIPBOARD, false));
    g_clock_ms += 1000;
    req_setup(&req, g_s1.id, tok1, "grant1");
    CHECK(tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                               TR_CONTROL_ACTION_WAKE, true));
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_WAKE, true));
    g_clock_ms += 1000;
    CHECK(tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                               TR_CONTROL_ACTION_WAKE, true));

    atomic_store(&g_s1.ctrl_closing, true);
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_WAKE, false));
    atomic_store(&g_s1.ctrl_closing, false);
    atomic_store(&g_s1.tearing_down, true);
    CHECK(!tr_host_control_gate(&g_host, NULL, &req, false, true, NULL,
                                TR_CONTROL_ACTION_WAKE, false));
    atomic_store(&g_s1.tearing_down, false);

    tr_jb_t jb;
    tr_jb_init(&jb, 1024);
    tr_jb_obj_begin(&jb);
    tr_host_write_input_control_json(&jb, &g_host);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    CHECK(json != NULL);
    CHECK(strstr(json, "\"gatedDenials\":{\"unlock\":0,\"wake\":1,\"clipboard\":1,\"upload\":1,\"dropTarget\":1,\"display\":1}") != NULL);
    CHECK(strstr(json, "\"reloadRequiredDenials\":7") != NULL);
    CHECK(strstr(json, "\"rateLimited\":1") != NULL);
    free(json);
    return 0;
}

static int test_display_and_unlock(void) {
    setup_pair();
    atomic_store(&g_s1.connected, true);
    atomic_store(&g_s2.connected, false);

    pthread_mutex_lock(&g_host.mu);
    g_host.session_locked = true;
    g_host.can_unlock = true;
    pthread_mutex_unlock(&g_host.mu);
    CHECK(!tr_host_control_unlock_pre_session(&g_host));
    atomic_store(&g_s1.connected, false);
    CHECK(tr_host_control_unlock_pre_session(&g_host));
    pthread_mutex_lock(&g_host.control.mu);
    g_host.control.live[0] = &g_s2;
    g_host.control.live_count = 1;
    pthread_mutex_unlock(&g_host.control.mu);
    CHECK(!tr_host_control_unlock_pre_session(&g_host));
    pthread_mutex_lock(&g_host.control.mu);
    g_host.control.live[0] = NULL;
    g_host.control.live_count = 0;
    pthread_mutex_unlock(&g_host.control.mu);
    pthread_mutex_lock(&g_host.mu);
    g_host.session_locked = false;
    pthread_mutex_unlock(&g_host.mu);
    CHECK(!tr_host_control_unlock_pre_session(&g_host));
    pthread_mutex_lock(&g_host.mu);
    g_host.session_locked = true;
    g_host.can_unlock = false;
    pthread_mutex_unlock(&g_host.mu);
    CHECK(!tr_host_control_unlock_pre_session(&g_host));
    pthread_mutex_lock(&g_host.mu);
    g_host.can_unlock = true;
    pthread_mutex_unlock(&g_host.mu);

    tr_control_unlock_audit_attempt(&g_host);
    tr_control_unlock_audit_result(&g_host, 200);
    tr_control_unlock_audit_attempt(&g_host);
    tr_control_unlock_audit_result(&g_host, 429);
    tr_control_unlock_audit_attempt(&g_host);
    tr_control_unlock_audit_result(&g_host, 401);
    tr_control_unlock_audit_attempt(&g_host);
    tr_control_unlock_audit_result(&g_host, 409);
    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_host_write_unlock_audit_json(&jb, &g_host);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    CHECK(json != NULL);
    CHECK(strcmp(json,
                 "{\"unlockAudit\":{\"preSessionAttempts\":4,\"preSessionSuccesses\":1,\"preSessionDenials\":2,\"preSessionLimited\":1}}") == 0);
    free(json);

    tailhttp_req_t req;
    req_setup(&req, g_s1.id, g_s1.token, "grant1");
    const char *same_json = "{\"sessionID\":\"11111111111111111111111111111111\"}";
    const char *other_json = "{\"sessionID\":\"22222222222222222222222222222222\"}";
    tr_jv_t *same = tr_json_parse(same_json, strlen(same_json));
    CHECK(same != NULL);
    CHECK(tr_host_control_display_session_ok(&g_host, NULL, &req, false, same));
    tr_json_free(same);
    tr_jv_t *other = tr_json_parse(other_json, strlen(other_json));
    CHECK(other != NULL);
    CHECK(!tr_host_control_display_session_ok(&g_host, NULL, &req, false, other));
    tr_json_free(other);
    tr_jv_t *none = tr_json_parse("{}", 2);
    CHECK(none != NULL);
    CHECK(tr_host_control_display_session_ok(&g_host, NULL, &req, false, none));
    tr_json_free(none);
    req.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    tr_jv_t *admin = tr_json_parse(other_json, strlen(other_json));
    CHECK(admin != NULL);
    CHECK(tr_host_control_display_session_ok(&g_host, NULL, &req, false, admin));
    tr_json_free(admin);
    return 0;
}

int main(void) {
    memset(&g_host, 0, sizeof(g_host));
    pthread_mutex_init(&g_host.mu, NULL);
    tr_control_arbiter_init(&g_host.control);
    g_s1_channel = g_s2_channel = false;

    if (test_sanitizer() != 0) return 1;
    if (test_token() != 0) return 1;
    if (test_arbiter_and_wire() != 0) return 1;
    if (test_hello_rate_and_invalid() != 0) return 1;
    if (test_http_gate() != 0) return 1;
    if (test_display_and_unlock() != 0) return 1;

    reset_case();
    tr_control_arbiter_destroy(&g_host.control);
    pthread_mutex_destroy(&g_host.mu);
    puts("test_host_control: all checks passed");
    return 0;
}
