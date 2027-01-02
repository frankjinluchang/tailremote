#include "tr_host_internal.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CONTROL_FALLBACK_LABEL "Another viewer"
#define CONTROL_JS_SAFE_MAX 9007199254740991ULL
#define CONTROL_MAX_SCALARS 64
#define CONTROL_MAX_BYTES 128

#define CONTROL_HELLO_WINDOW_MS 500ULL
#define CONTROL_SWITCH_WINDOW_MS 250ULL
#define CONTROL_DENIED_WINDOW_MS 1000ULL
#define CONTROL_WAKE_WINDOW_MS 1000ULL

static const char k_control_prefix[] = "input-control-";
static const char k_hello[] = "input-control-hello";
static const char k_take[] = "input-control-take";
static const char k_release[] = "input-control-release";

typedef struct {
    uint64_t epoch;
    bool has_holder;
    char label[129];
    uint64_t since_ms;
} control_lease_snap_t;

static uint64_t js_safe_uint(uint64_t v) {
    return v > CONTROL_JS_SAFE_MAX ? CONTROL_JS_SAFE_MAX : v;
}

static uint64_t control_now_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static bool control_rate_exceeded(bool *seen, uint64_t *last_ms, uint64_t now, uint64_t window_ms) {
    if (*seen && now >= *last_ms && (now - *last_ms) < window_ms) return true;
    *seen = true;
    *last_ms = now;
    return false;
}

/* ---- strict UTF-8 label sanitizer ---- */

static bool decode_utf8_scalar(const unsigned char *s, size_t len, size_t *pos, uint32_t *out) {
    size_t i = *pos;
    unsigned char c = s[i];
    if (c < 0x80u) {
        *out = c;
        *pos = i + 1u;
        return true;
    }
    size_t extra = 0;
    uint32_t cp = 0;
    if ((c & 0xE0u) == 0xC0u) {
        extra = 1;
        cp = c & 0x1Fu;
        if (cp < 2u) return false;
    } else if ((c & 0xF0u) == 0xE0u) {
        extra = 2;
        cp = c & 0x0Fu;
    } else if ((c & 0xF8u) == 0xF0u) {
        extra = 3;
        cp = c & 0x07u;
        if (cp > 4u) return false;
    } else {
        return false;
    }
    if (i + extra >= len) return false;
    for (size_t k = 0; k < extra; ++k) {
        unsigned char cc = s[i + 1u + k];
        if ((cc & 0xC0u) != 0x80u) return false;
        cp = (cp << 6) | (uint32_t)(cc & 0x3Fu);
    }
    if (extra == 1 && cp < 0x80u) return false;
    if (extra == 2 && cp < 0x800u) return false;
    if (extra == 3 && cp < 0x10000u) return false;
    if (cp > 0x10FFFFu) return false;
    if (cp >= 0xD800u && cp <= 0xDFFFu) return false;
    *out = cp;
    *pos = i + 1u + extra;
    return true;
}

static bool is_unicode_cf(uint32_t cp) {
    if (cp == 0x00ADu) return true;
    if (cp >= 0x0600u && cp <= 0x0605u) return true;
    if (cp == 0x061Cu || cp == 0x06DDu || cp == 0x070Fu) return true;
    if (cp >= 0x0890u && cp <= 0x0891u) return true;
    if (cp == 0x08E2u || cp == 0x180Eu) return true;
    if (cp >= 0x200Bu && cp <= 0x200Fu) return true;
    if (cp >= 0x202Au && cp <= 0x202Eu) return true;
    if (cp >= 0x2060u && cp <= 0x2064u) return true;
    if (cp >= 0x2066u && cp <= 0x206Fu) return true;
    if (cp == 0xFEFFu) return true;
    if (cp >= 0xFFF9u && cp <= 0xFFFBu) return true;
    if (cp == 0x110BDu || cp == 0x110CDu) return true;
    if (cp >= 0x13430u && cp <= 0x1343Fu) return true;
    if (cp >= 0x1BCA0u && cp <= 0x1BCA3u) return true;
    if (cp >= 0x1D173u && cp <= 0x1D17Au) return true;
    if (cp == 0xE0001u) return true;
    if (cp >= 0xE0020u && cp <= 0xE007Fu) return true;
    return false;
}

static bool label_scalar_forbidden(uint32_t cp) {
    if (cp == 0u) return true;
    if (cp == 0x09u) return false; /* TAB is allowed whitespace. */
    if (cp <= 0x1Fu) return true;
    if (cp >= 0x7Fu && cp <= 0x9Fu) return true;
    if (cp == 0x2028u || cp == 0x2029u) return true;
    return is_unicode_cf(cp);
}

static size_t encode_utf8_scalar(uint32_t cp, char out[4]) {
    if (cp < 0x80u) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800u) {
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u) {
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3;
    }
    out[0] = (char)(0xF0u | (cp >> 18));
    out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = (char)(0x80u | (cp & 0x3Fu));
    return 4;
}

static void label_fallback(char out[129]) {
    snprintf(out, 129, "%s", CONTROL_FALLBACK_LABEL);
}

void tr_control_sanitize_label(const char *raw, char out[129]) {
    if (!out) return;
    out[0] = '\0';
    if (!raw || !raw[0]) {
        label_fallback(out);
        return;
    }
    size_t raw_len = strlen(raw);
    size_t pos = 0;
    while (pos < raw_len) {
        uint32_t cp = 0;
        if (!decode_utf8_scalar((const unsigned char *)raw, raw_len, &pos, &cp) ||
            label_scalar_forbidden(cp)) {
            label_fallback(out);
            return;
        }
    }

    size_t out_len = 0;
    size_t scalars = 0;
    bool started = false;
    bool pending_space = false;
    pos = 0;
    while (pos < raw_len) {
        uint32_t cp = 0;
        if (!decode_utf8_scalar((const unsigned char *)raw, raw_len, &pos, &cp)) {
            label_fallback(out);
            return;
        }
        if (cp == 0x20u || cp == 0x09u) {
            if (started) pending_space = true;
            continue;
        }
        char encoded[4];
        size_t enc_len = encode_utf8_scalar(cp, encoded);
        if (pending_space) {
            if (scalars + 2u > CONTROL_MAX_SCALARS ||
                out_len + 1u + enc_len > CONTROL_MAX_BYTES) {
                break;
            }
            out[out_len++] = ' ';
            scalars++;
            pending_space = false;
        }
        if (scalars + 1u > CONTROL_MAX_SCALARS ||
            out_len + enc_len > CONTROL_MAX_BYTES) {
            break;
        }
        memcpy(out + out_len, encoded, enc_len);
        out_len += enc_len;
        scalars++;
        started = true;
    }
    while (out_len > 0 && out[out_len - 1u] == ' ') out_len--;
    out[out_len] = '\0';
    if (out_len == 0) label_fallback(out);
}

/* ---- token + channel outbox ---- */

bool tr_control_generate_token(char out[TR_CONTROL_TOKEN_HEX_LEN + 1]) {
    if (!out) return false;
    static const char hex[] = "0123456789abcdef";
    unsigned char raw[TR_CONTROL_TOKEN_HEX_LEN / 2];
    if (RAND_bytes(raw, (int)sizeof(raw)) != 1) return false;
    for (size_t i = 0; i < sizeof(raw); ++i) {
        out[i * 2u] = hex[raw[i] >> 4];
        out[i * 2u + 1u] = hex[raw[i] & 0x0Fu];
    }
    out[TR_CONTROL_TOKEN_HEX_LEN] = '\0';
    OPENSSL_cleanse(raw, sizeof(raw));
    return true;
}

void tr_control_channel_init(tr_control_channel_t *c) {
    if (!c) return;
    memset(c, 0, sizeof(*c));
    pthread_mutex_init(&c->out_mu, NULL);
    pthread_mutex_init(&c->send_mu, NULL);
    c->next_seq = 1;
}

void tr_control_channel_close(tr_control_channel_t *c) {
    if (!c) return;
    pthread_mutex_lock(&c->send_mu);
    pthread_mutex_lock(&c->out_mu);
    c->closed = true;
    c->has_pending_state = false;
    c->has_pending_denied = false;
    c->pending_state_len = 0;
    c->pending_denied_len = 0;
    pthread_mutex_unlock(&c->out_mu);
    pthread_mutex_unlock(&c->send_mu);
}

void tr_control_channel_destroy(tr_control_channel_t *c) {
    if (!c) return;
    pthread_mutex_destroy(&c->send_mu);
    pthread_mutex_destroy(&c->out_mu);
}

static void control_channel_drain(tr_session_t *s) {
    if (!s) return;
    tr_control_channel_t *c = &s->ctrl_out;
    pthread_mutex_lock(&c->send_mu);
    for (;;) {
        char msg[TR_CONTROL_STATE_MAX];
        size_t msg_len = 0;
        bool have_msg = false;
        pthread_mutex_lock(&c->out_mu);
        if (c->closed) {
            c->has_pending_state = false;
            c->has_pending_denied = false;
            pthread_mutex_unlock(&c->out_mu);
            break;
        }
        bool pick_state = c->has_pending_state &&
            (!c->has_pending_denied || c->pending_state_seq <= c->pending_denied_seq);
        if (pick_state) {
            if (c->pending_state_len > 0 && c->pending_state_len < sizeof(msg)) {
                memcpy(msg, c->pending_state, c->pending_state_len);
                msg_len = c->pending_state_len;
                have_msg = true;
            }
            c->has_pending_state = false;
            c->pending_state_len = 0;
        } else if (c->has_pending_denied) {
            if (c->pending_denied_len > 0 && c->pending_denied_len < sizeof(msg)) {
                memcpy(msg, c->pending_denied, c->pending_denied_len);
                msg_len = c->pending_denied_len;
                have_msg = true;
            }
            c->has_pending_denied = false;
            c->pending_denied_len = 0;
        }
        pthread_mutex_unlock(&c->out_mu);
        if (!have_msg) break;
        if (!s->rtc) break;
        if (tailrtc_send_datachannel(s->rtc, msg, msg_len) < 0) break;
    }
    pthread_mutex_unlock(&c->send_mu);
}

static void control_channel_enqueue_state(tr_session_t *s, const char *json, size_t len,
                                          uint64_t epoch) {
    if (!s || !json || len == 0) return;
    tr_control_channel_t *c = &s->ctrl_out;
    bool queued = false;
    pthread_mutex_lock(&c->out_mu);
    if (!c->closed && len < sizeof(c->pending_state) && epoch >= c->last_state_epoch &&
        (!c->has_pending_state || epoch >= c->pending_state_epoch)) {
        /* A replacement state is a new event: keep it ordered after any
         * pending denied message instead of reusing the old queue slot. */
        c->pending_state_seq = c->next_seq++;
        memcpy(c->pending_state, json, len);
        c->pending_state_len = len;
        c->pending_state_epoch = epoch;
        c->last_state_epoch = epoch;
        c->has_pending_state = true;
        queued = true;
    }
    pthread_mutex_unlock(&c->out_mu);
    if (queued) control_channel_drain(s);
}

static void control_channel_enqueue_denied(tr_session_t *s, const char *json, size_t len) {
    if (!s || !json || len == 0) return;
    tr_control_channel_t *c = &s->ctrl_out;
    bool queued = false;
    pthread_mutex_lock(&c->out_mu);
    if (!c->closed && len < sizeof(c->pending_denied)) {
        if (!c->has_pending_denied) c->pending_denied_seq = c->next_seq++;
        memcpy(c->pending_denied, json, len);
        c->pending_denied_len = len;
        c->has_pending_denied = true;
        queued = true;
    }
    pthread_mutex_unlock(&c->out_mu);
    if (queued) control_channel_drain(s);
}

/* ---- session refcount ---- */

tr_session_t *tr_session_ref(tr_session_t *s) {
    if (!s) return NULL;
    atomic_fetch_add(&s->refs, 1);
    return s;
}

void tr_session_unref(tr_session_t *s) {
    if (!s) return;
    if (atomic_fetch_sub(&s->refs, 1) == 1) {
        tr_control_channel_destroy(&s->ctrl_out);
        OPENSSL_cleanse(s->token, sizeof(s->token));
        OPENSSL_cleanse(s->control_label, sizeof(s->control_label));
        free(s);
    }
}

/* ---- arbiter core ---- */

void tr_control_arbiter_init(tr_control_arbiter_t *a) {
    if (!a) return;
    memset(a, 0, sizeof(*a));
    pthread_mutex_init(&a->mu, NULL);
}

void tr_control_arbiter_reset(tr_control_arbiter_t *a) {
    if (!a) return;
    pthread_mutex_lock(&a->mu);
    memset(&a->epoch, 0, sizeof(*a) - offsetof(tr_control_arbiter_t, epoch));
    pthread_mutex_unlock(&a->mu);
}

void tr_control_arbiter_destroy(tr_control_arbiter_t *a) {
    if (!a) return;
    pthread_mutex_destroy(&a->mu);
}

static bool host_session_attached_locked(const tr_host_t *host, const tr_session_t *s) {
    if (!host || !s) return false;
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        if (host->sessions[i] == s) return true;
    }
    return false;
}

static bool control_live_contains_locked(const tr_control_arbiter_t *a, const tr_session_t *s) {
    for (size_t i = 0; i < a->live_count; ++i) {
        if (a->live[i] == s) return true;
    }
    return false;
}

static bool control_live_remove_locked(tr_control_arbiter_t *a, const tr_session_t *s) {
    for (size_t i = 0; i < a->live_count; ++i) {
        if (a->live[i] != s) continue;
        for (size_t j = i + 1; j < a->live_count; ++j) a->live[j - 1] = a->live[j];
        a->live_count--;
        a->live[a->live_count] = NULL;
        return true;
    }
    return false;
}

static bool control_live_add_locked(tr_control_arbiter_t *a, tr_session_t *s) {
    if (control_live_contains_locked(a, s)) return false;
    if (a->live_count >= TR_MAX_SESSIONS) return false;
    a->live[a->live_count++] = s;
    return true;
}

static const char *control_session_label(const tr_session_t *s) {
    if (s && s->control_label[0]) return s->control_label;
    return CONTROL_FALLBACK_LABEL;
}

/* Called with the arbiter locked. Cancels per-session stylus and held input
 * using the same per-session fallback input as normal injection. */
static void control_cancel_session_input_locked(tr_session_t *s) {
    if (!s || !s->host) return;
    tr_input_t *in = s->input ? s->input : s->host->input;
    if (s->input || s->host->input) {
        tr_stylus_uinput_release(&s->stylus, in);
    }
    if (in) tr_input_release_all(in);
}

static void control_lease_snapshot_locked(const tr_control_arbiter_t *a, control_lease_snap_t *snap) {
    memset(snap, 0, sizeof(*snap));
    snap->epoch = a->epoch;
    if (a->holder) {
        snap->has_holder = true;
        snprintf(snap->label, sizeof(snap->label), "%s", a->holder_label[0] ? a->holder_label
                                                                             : CONTROL_FALLBACK_LABEL);
        snap->since_ms = a->holder_since_ms;
    }
}

static void control_clear_holder_locked(tr_control_arbiter_t *a) {
    if (!a->holder) return;
    tr_session_t *old = a->holder;
    control_cancel_session_input_locked(old);
    a->holder = NULL;
    a->holder_id[0] = '\0';
    a->holder_owner[0] = '\0';
    a->holder_label[0] = '\0';
    a->holder_since_ms = 0;
    a->epoch++;
    a->broadcast_pending = true;
}

static void control_set_holder_locked(tr_control_arbiter_t *a, tr_session_t *s, uint64_t since_ms) {
    if (a->holder && a->holder != s) control_cancel_session_input_locked(a->holder);
    a->holder = s;
    snprintf(a->holder_id, sizeof(a->holder_id), "%s", s->id);
    snprintf(a->holder_owner, sizeof(a->holder_owner), "%s", s->owner);
    snprintf(a->holder_label, sizeof(a->holder_label), "%s", control_session_label(s));
    a->holder_since_ms = since_ms;
    a->epoch++;
    a->broadcast_pending = true;
}

static size_t control_build_state_json(char *out, size_t cap, const control_lease_snap_t *snap,
                                       bool you_control) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "type", "input-control-state");
    tr_jb_kv_uint(&jb, "protocol", 1);
    tr_jb_kv_uint(&jb, "epoch", js_safe_uint(snap->epoch));
    tr_jb_kv_bool(&jb, "youControl", you_control && snap->has_holder);
    if (snap->has_holder) {
        tr_jb_kv_obj_begin(&jb, "controller");
        tr_jb_kv_str(&jb, "label", snap->label[0] ? snap->label : CONTROL_FALLBACK_LABEL);
        tr_jb_kv_uint(&jb, "sinceMs", js_safe_uint(snap->since_ms));
        tr_jb_obj_end(&jb);
    } else {
        tr_jb_key(&jb, "controller");
        tr_jb_null(&jb);
    }
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    if (!json) return 0;
    if (len >= cap) {
        free(json);
        return 0;
    }
    memcpy(out, json, len);
    out[len] = '\0';
    free(json);
    return len;
}

static size_t control_build_denied_json(char *out, size_t cap, const char *action,
                                        uint64_t epoch) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    tr_jb_t jb;
    tr_jb_init(&jb, 128);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "type", "input-control-denied");
    tr_jb_kv_uint(&jb, "protocol", 1);
    tr_jb_kv_str(&jb, "action", action);
    tr_jb_kv_uint(&jb, "epoch", js_safe_uint(epoch));
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    if (!json) return 0;
    if (len >= cap) {
        free(json);
        return 0;
    }
    memcpy(out, json, len);
    out[len] = '\0';
    free(json);
    return len;
}

static void control_send_state_snap(tr_session_t *s, const control_lease_snap_t *snap,
                                    bool you_control) {
    if (!s) return;
    char state[TR_CONTROL_STATE_MAX];
    size_t len = control_build_state_json(state, sizeof(state), snap, you_control);
    if (len > 0) control_channel_enqueue_state(s, state, len, snap->epoch);
}

/* Broadcast the latest state to every live connected session. Snapshots and
 * refs are taken under host->mu -> arbiter; sends happen after both unlock. */
static void control_flush(tr_host_t *host) {
    if (!host) return;
    tr_session_t *recipients[TR_MAX_SESSIONS];
    size_t count = 0;
    tr_session_t *holder = NULL;
    control_lease_snap_t snap;
    memset(&snap, 0, sizeof(snap));
    bool pending = false;
    pthread_mutex_lock(&host->mu);
    tr_control_arbiter_t *a = &host->control;
    pthread_mutex_lock(&a->mu);
    if (a->broadcast_pending) {
        a->broadcast_pending = false;
        control_lease_snapshot_locked(a, &snap);
        holder = a->holder;
        for (size_t i = 0; i < a->live_count && count < TR_MAX_SESSIONS; ++i) {
            if (a->live[i]) recipients[count++] = tr_session_ref(a->live[i]);
        }
        pending = true;
    }
    pthread_mutex_unlock(&a->mu);
    pthread_mutex_unlock(&host->mu);
    if (!pending) return;
    for (size_t i = 0; i < count; ++i) {
        control_send_state_snap(recipients[i], &snap, recipients[i] == holder);
    }
    for (size_t i = 0; i < count; ++i) tr_session_unref(recipients[i]);
}

void tr_control_session_detached_locked(tr_host_t *host, tr_session_t *s) {
    if (!host || !s) return;
    OPENSSL_cleanse(s->token, sizeof(s->token));
    tr_control_arbiter_t *a = &host->control;
    pthread_mutex_lock(&a->mu);
    (void)control_live_remove_locked(a, s);
    if (a->holder == s) control_clear_holder_locked(a);
    pthread_mutex_unlock(&a->mu);
}

void tr_control_session_begin_teardown(tr_session_t *s) {
    if (!s) return;
    atomic_store(&s->ctrl_closing, true);
    tr_host_t *host = s->host;
    if (host) {
        pthread_mutex_lock(&host->mu);
        tr_control_session_detached_locked(host, s);
        pthread_mutex_unlock(&host->mu);
    }
    tr_control_channel_close(&s->ctrl_out);
    if (host) control_flush(host);
}

void tr_control_on_connected(tr_session_t *s) {
    if (!s || !s->host) return;
    tr_host_t *host = s->host;
    tr_control_arbiter_t *a = &host->control;
    pthread_mutex_lock(&host->mu);
    bool attached = host_session_attached_locked(host, s) && !atomic_load(&s->tearing_down);
    pthread_mutex_lock(&a->mu);
    if (attached && !control_live_contains_locked(a, s)) {
        if (control_live_add_locked(a, s) && !a->holder && a->live_count == 1) {
            control_set_holder_locked(a, s, control_now_wall_ms());
        }
    }
    pthread_mutex_unlock(&a->mu);
    pthread_mutex_unlock(&host->mu);
    control_flush(host);
}

void tr_control_on_disconnected(tr_session_t *s) {
    if (!s || !s->host) return;
    tr_host_t *host = s->host;
    tr_control_arbiter_t *a = &host->control;
    pthread_mutex_lock(&host->mu);
    pthread_mutex_lock(&a->mu);
    (void)control_live_remove_locked(a, s);
    if (a->holder == s) control_clear_holder_locked(a);
    pthread_mutex_unlock(&a->mu);
    pthread_mutex_unlock(&host->mu);
    control_flush(host);
}

/* ---- atomic input gate ---- */

bool tr_control_input_begin(tr_session_t *s) {
    if (!s || !s->host) return false;
    tr_control_arbiter_t *a = &s->host->control;
    pthread_mutex_lock(&a->mu);
    if (!atomic_load(&s->tearing_down) && !atomic_load(&s->ctrl_closing) &&
        control_live_contains_locked(a, s) && a->holder == s) return true;
    a->input_dropped_not_controller++;
    pthread_mutex_unlock(&a->mu);
    return false;
}

void tr_control_input_end(tr_session_t *s) {
    if (!s || !s->host) return;
    pthread_mutex_unlock(&s->host->control.mu);
}

/* ---- control text ---- */

static bool control_frame_matches(const uint8_t *data, size_t len, const char *keyword) {
    size_t kw_len = strlen(keyword);
    if (len != 32u || !data || kw_len > 32u) return false;
    if (memcmp(data, keyword, kw_len) != 0) return false;
    for (size_t i = kw_len; i < 32u; ++i) {
        if (data[i] != 0x20u) return false;
    }
    return true;
}

static void control_handle_hello(tr_session_t *s) {
    if (!s || !s->host) return;
    tr_control_arbiter_t *a = &s->host->control;
    control_lease_snap_t snap;
    bool you_control = false;
    uint64_t now = tr_host_now_ms();
    pthread_mutex_lock(&a->mu);
    if (control_rate_exceeded(&s->ctrl_hello_seen, &s->ctrl_last_hello_ms,
                              now, CONTROL_HELLO_WINDOW_MS)) {
        a->rate_limited++;
        pthread_mutex_unlock(&a->mu);
        return;
    }
    control_lease_snapshot_locked(a, &snap);
    you_control = (a->holder == s);
    pthread_mutex_unlock(&a->mu);
    control_send_state_snap(s, &snap, you_control);
}

static void control_handle_take(tr_session_t *s) {
    if (!s || !s->host) return;
    tr_host_t *host = s->host;
    tr_control_arbiter_t *a = &host->control;
    uint64_t now = tr_host_now_ms();
    bool changed = false;
    pthread_mutex_lock(&host->mu);
    pthread_mutex_lock(&a->mu);
    if (control_rate_exceeded(&s->ctrl_switch_seen, &s->ctrl_last_switch_ms,
                              now, CONTROL_SWITCH_WINDOW_MS)) {
        a->rate_limited++;
        pthread_mutex_unlock(&a->mu);
        pthread_mutex_unlock(&host->mu);
        return;
    }
    bool attached = host_session_attached_locked(host, s) && !atomic_load(&s->tearing_down);
    if (attached && control_live_contains_locked(a, s) && a->holder != s) {
        control_set_holder_locked(a, s, control_now_wall_ms());
        a->control_takeovers++;
        changed = true;
    }
    pthread_mutex_unlock(&a->mu);
    pthread_mutex_unlock(&host->mu);
    if (changed) control_flush(host);
}

static void control_handle_release(tr_session_t *s) {
    if (!s || !s->host) return;
    tr_host_t *host = s->host;
    tr_control_arbiter_t *a = &host->control;
    uint64_t now = tr_host_now_ms();
    bool broadcast = false;
    bool send_denied = false;
    uint64_t denied_epoch = 0;
    pthread_mutex_lock(&host->mu);
    pthread_mutex_lock(&a->mu);
    if (control_rate_exceeded(&s->ctrl_switch_seen, &s->ctrl_last_switch_ms,
                              now, CONTROL_SWITCH_WINDOW_MS)) {
        a->rate_limited++;
        pthread_mutex_unlock(&a->mu);
        pthread_mutex_unlock(&host->mu);
        return;
    }
    bool live = host_session_attached_locked(host, s) && !atomic_load(&s->tearing_down) &&
        control_live_contains_locked(a, s);
    if (live && a->holder == s) {
        control_clear_holder_locked(a);
        a->control_releases++;
        broadcast = true;
    } else if (live) {
        if (s->ctrl_denied_seen && now >= s->ctrl_last_denied_ms &&
            (now - s->ctrl_last_denied_ms) < CONTROL_DENIED_WINDOW_MS) {
            a->rate_limited++;
        } else {
            s->ctrl_denied_seen = true;
            s->ctrl_last_denied_ms = now;
            denied_epoch = a->epoch;
            send_denied = true;
        }
    }
    pthread_mutex_unlock(&a->mu);
    pthread_mutex_unlock(&host->mu);
    if (send_denied) {
        char denied[TR_CONTROL_DENIED_MAX];
        size_t len = control_build_denied_json(denied, sizeof(denied), "release", denied_epoch);
        if (len > 0) control_channel_enqueue_denied(s, denied, len);
    }
    if (broadcast) control_flush(host);
}

bool tr_control_handle_control_text(tr_session_t *s, const uint8_t *data, size_t len) {
    if (!s || !s->host || !data || len == 0) return false;

    if (control_frame_matches(data, len, k_hello)) {
        control_handle_hello(s);
        return true;
    }
    if (control_frame_matches(data, len, k_take)) {
        control_handle_take(s);
        return true;
    }
    if (control_frame_matches(data, len, k_release)) {
        control_handle_release(s);
        return true;
    }
    if (len == 3u && memcmp(data, "sas", 3u) == 0) {
        /* Legacy sas has no Ctrl+Alt+Del action on Linux. Count it as dropped
         * input when the sender is not the controller, then ignore it. */
        if (tr_control_input_begin(s)) tr_control_input_end(s);
        return false;
    }
    if (len > 32u ||
        (len >= sizeof(k_control_prefix) - 1 &&
         memcmp(data, k_control_prefix, sizeof(k_control_prefix) - 1) == 0)) {
        tr_control_arbiter_t *a = &s->host->control;
        pthread_mutex_lock(&a->mu);
        a->invalid_control_frames++;
        pthread_mutex_unlock(&a->mu);
        return true;
    }
    return false;
}

/* ---- HTTP token + holder gate ---- */

static bool valid_session_id_hex(const char *s) {
    if (!s || strlen(s) != 32) return false;
    for (size_t i = 0; i < 32; ++i) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    }
    return true;
}

static bool valid_token_hex(const char *s) {
    if (!s || strlen(s) != TR_CONTROL_TOKEN_HEX_LEN) return false;
    for (size_t i = 0; i < TR_CONTROL_TOKEN_HEX_LEN; ++i) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    }
    return true;
}

static void control_note_reload_denied(tr_host_t *host) {
    if (!host) return;
    pthread_mutex_lock(&host->control.mu);
    host->control.reload_required_denials++;
    pthread_mutex_unlock(&host->control.mu);
}

static void control_send_reload_required(tailhttp_conn_t *conn) {
    tailhttp_send_error(conn, 403, "Reload the viewer to use this action.",
                        "viewer-reload-required", false);
}

static void control_send_control_required(tailhttp_conn_t *conn) {
    tailhttp_send_error(conn, 403, "You do not have control.", "control-required", false);
}

bool tr_host_control_gate(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                          bool is_direct_req, bool require_holder, const char *path_sid,
                          tr_control_action_t action, bool wake_rate_limit) {
    if (!host || !req) return false;
    if (tr_host_is_local_request(host, req, is_direct_req)) return true;

    const char *sid_hdr = tailhttp_header(req, "X-TailRemote-Session");
    const char *tok_hdr = tailhttp_header(req, "X-TailRemote-Session-Token");
    if (!sid_hdr || !tok_hdr || !valid_session_id_hex(sid_hdr) || !valid_token_hex(tok_hdr) ||
        (path_sid && strcmp(path_sid, sid_hdr) != 0) || !req->auth_id[0]) {
        control_note_reload_denied(host);
        control_send_reload_required(conn);
        return false;
    }

    tr_control_arbiter_t *a = &host->control;
    bool allowed = false;
    bool control_denied = false;
    bool wake_limited = false;
    pthread_mutex_lock(&host->mu);
    tr_session_t *s = NULL;
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        tr_session_t *candidate = host->sessions[i];
        if (candidate && strcmp(candidate->id, sid_hdr) == 0) {
            s = candidate;
            break;
        }
    }
    bool bound = s && strcmp(s->owner, req->auth_id) == 0 && s->token[0] &&
        tailhttp_const_time_eq(s->token, tok_hdr) && !atomic_load(&s->tearing_down) &&
        !atomic_load(&s->ctrl_closing);
    if (!bound) {
        pthread_mutex_lock(&a->mu);
        a->reload_required_denials++;
        pthread_mutex_unlock(&a->mu);
    } else {
        pthread_mutex_lock(&a->mu);
        if (require_holder && a->holder != s) {
            if (action >= 0 && action < TR_CONTROL_ACTION_COUNT) a->gated_denials[action]++;
            control_denied = true;
        } else if (wake_rate_limit && action == TR_CONTROL_ACTION_WAKE) {
            uint64_t now = tr_host_now_ms();
            if (s->ctrl_wake_seen && now >= s->ctrl_last_wake_ms &&
                (now - s->ctrl_last_wake_ms) < CONTROL_WAKE_WINDOW_MS) {
                a->rate_limited++;
                wake_limited = true;
            } else {
                s->ctrl_wake_seen = true;
                s->ctrl_last_wake_ms = now;
                allowed = true;
            }
        } else {
            allowed = true;
        }
        pthread_mutex_unlock(&a->mu);
    }
    pthread_mutex_unlock(&host->mu);

    if (allowed) return true;
    if (control_denied) {
        control_send_control_required(conn);
    } else if (wake_limited) {
        tailhttp_send_error(conn, 429, "Too many wake requests.", "rate-limited", false);
    } else {
        control_send_reload_required(conn);
    }
    return false;
}

/* ---- unlock pre-session selection + audit ---- */

bool tr_host_control_unlock_pre_session(tr_host_t *host) {
    if (!host) return false;
    pthread_mutex_lock(&host->mu);
    bool state_ok = host->session_locked && host->can_unlock;
    bool no_live = true;
    if (state_ok) {
        for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
            tr_session_t *s = host->sessions[i];
            if (s && atomic_load(&s->connected) && !atomic_load(&s->tearing_down)) {
                no_live = false;
                break;
            }
        }
        if (no_live) {
            pthread_mutex_lock(&host->control.mu);
            if (host->control.live_count > 0) no_live = false;
            pthread_mutex_unlock(&host->control.mu);
        }
    }
    pthread_mutex_unlock(&host->mu);
    return state_ok && no_live;
}

void tr_control_unlock_audit_attempt(tr_host_t *host) {
    if (!host) return;
    pthread_mutex_lock(&host->control.mu);
    host->control.unlock_pre_session_attempts++;
    pthread_mutex_unlock(&host->control.mu);
}

void tr_control_unlock_audit_result(tr_host_t *host, int status) {
    if (!host) return;
    pthread_mutex_lock(&host->control.mu);
    if (status == 200) host->control.unlock_pre_session_successes++;
    else if (status == 429) host->control.unlock_pre_session_limited++;
    else host->control.unlock_pre_session_denials++;
    pthread_mutex_unlock(&host->control.mu);
}

void tr_host_write_unlock_audit_json(tr_jb_t *jb, tr_host_t *host) {
    if (!jb || !host) return;
    uint64_t attempts = 0, successes = 0, denials = 0, limited = 0;
    pthread_mutex_lock(&host->control.mu);
    attempts = host->control.unlock_pre_session_attempts;
    successes = host->control.unlock_pre_session_successes;
    denials = host->control.unlock_pre_session_denials;
    limited = host->control.unlock_pre_session_limited;
    pthread_mutex_unlock(&host->control.mu);
    tr_jb_kv_obj_begin(jb, "unlockAudit");
    tr_jb_kv_uint(jb, "preSessionAttempts", js_safe_uint(attempts));
    tr_jb_kv_uint(jb, "preSessionSuccesses", js_safe_uint(successes));
    tr_jb_kv_uint(jb, "preSessionDenials", js_safe_uint(denials));
    tr_jb_kv_uint(jb, "preSessionLimited", js_safe_uint(limited));
    tr_jb_obj_end(jb);
}

bool tr_host_control_display_session_ok(tr_host_t *host, tailhttp_conn_t *conn,
                                        const tailhttp_req_t *req, bool is_direct_req,
                                        const tr_jv_t *body) {
    if (!host || !req || !body) return true;
    if (tr_host_is_local_request(host, req, is_direct_req)) return true;
    const tr_jv_t *v = tr_jv_get(body, "sessionID");
    if (!v) return true;
    const char *hdr = tailhttp_header(req, "X-TailRemote-Session");
    const char *body_sid = tr_jv_is_str(v) ? tr_jv_str(v, "") : NULL;
    if (!hdr || !body_sid || !body_sid[0] || strcmp(hdr, body_sid) != 0) {
        control_note_reload_denied(host);
        control_send_reload_required(conn);
        return false;
    }
    return true;
}

/* ---- /api/status.inputControl ---- */

void tr_host_write_input_control_json(tr_jb_t *jb, tr_host_t *host) {
    if (!jb || !host) return;
    tr_control_arbiter_t *a = &host->control;
    uint64_t epoch = 0;
    bool has_holder = false;
    char label[129] = {0};
    uint64_t since_ms = 0;
    uint64_t input_dropped = 0, takeovers = 0, releases = 0;
    uint64_t gated[TR_CONTROL_ACTION_COUNT] = {0};
    uint64_t reload_denied = 0, invalid_frames = 0, rate_limited = 0;
    pthread_mutex_lock(&a->mu);
    epoch = a->epoch;
    has_holder = a->holder != NULL;
    if (has_holder) {
        snprintf(label, sizeof(label), "%s", a->holder_label[0] ? a->holder_label : CONTROL_FALLBACK_LABEL);
        since_ms = a->holder_since_ms;
    }
    input_dropped = a->input_dropped_not_controller;
    takeovers = a->control_takeovers;
    releases = a->control_releases;
    for (int i = 0; i < TR_CONTROL_ACTION_COUNT; ++i) gated[i] = a->gated_denials[i];
    reload_denied = a->reload_required_denials;
    invalid_frames = a->invalid_control_frames;
    rate_limited = a->rate_limited;
    pthread_mutex_unlock(&a->mu);

    tr_jb_kv_obj_begin(jb, "inputControl");
    tr_jb_kv_uint(jb, "epoch", js_safe_uint(epoch));
    if (has_holder) {
        tr_jb_kv_obj_begin(jb, "controller");
        tr_jb_kv_str(jb, "label", label);
        tr_jb_kv_uint(jb, "sinceMs", js_safe_uint(since_ms));
        tr_jb_obj_end(jb);
    } else {
        tr_jb_key(jb, "controller");
        tr_jb_null(jb);
    }
    tr_jb_kv_obj_begin(jb, "counters");
    tr_jb_kv_uint(jb, "inputDroppedNotController", js_safe_uint(input_dropped));
    tr_jb_kv_uint(jb, "controlTakeovers", js_safe_uint(takeovers));
    tr_jb_kv_uint(jb, "controlReleases", js_safe_uint(releases));
    tr_jb_kv_obj_begin(jb, "gatedDenials");
    tr_jb_kv_uint(jb, "unlock", js_safe_uint(gated[TR_CONTROL_ACTION_UNLOCK]));
    tr_jb_kv_uint(jb, "wake", js_safe_uint(gated[TR_CONTROL_ACTION_WAKE]));
    tr_jb_kv_uint(jb, "clipboard", js_safe_uint(gated[TR_CONTROL_ACTION_CLIPBOARD]));
    tr_jb_kv_uint(jb, "upload", js_safe_uint(gated[TR_CONTROL_ACTION_UPLOAD]));
    tr_jb_kv_uint(jb, "dropTarget", js_safe_uint(gated[TR_CONTROL_ACTION_DROP_TARGET]));
    tr_jb_kv_uint(jb, "display", js_safe_uint(gated[TR_CONTROL_ACTION_DISPLAY]));
    tr_jb_obj_end(jb);
    tr_jb_kv_uint(jb, "reloadRequiredDenials", js_safe_uint(reload_denied));
    tr_jb_kv_uint(jb, "invalidControlFrames", js_safe_uint(invalid_frames));
    tr_jb_kv_uint(jb, "rateLimited", js_safe_uint(rate_limited));
    tr_jb_obj_end(jb);
    tr_jb_obj_end(jb);
}
