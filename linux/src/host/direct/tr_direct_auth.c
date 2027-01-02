#include "host/tr_host_internal.h"

#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef struct tr_grant {
    struct tr_grant *next;
    char cookie[65];
    char id[33];
    char credential_id[65];
    char name[129];
    bool tls;
    tr_auth_transport_t transport;
    char ip[64];
} grant_t;

typedef struct {
    char json[1024];
    char headers[512];
} response_t;

static const char k_clear_cookie[] =
    "Set-Cookie: tr_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Secure\r\n";

static const char *transport_name(tr_auth_transport_t t) {
    return t == TR_AUTH_TRANSPORT_DIRECT ? "direct" : "serve";
}

static bool available(const tr_host_t *h) {
    return h->prompt_available && !h->stopping && !h->session_locked &&
           !h->prompt_locked && !h->session_inactive;
}

static void wipe(void *p, size_t n) {
    if (!p || !n) return;
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static bool is_hex64(const char *s) {
    return s && strlen(s) == 64 && strspn(s, "0123456789abcdef") == 64;
}

static bool valid_utf8(const char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) return false;
            i++;
            continue;
        }
        size_t need = 0;
        uint32_t cp = 0;
        if (c >= 0xC2 && c <= 0xDF) { need = 1; cp = c & 0x1Fu; }
        else if (c >= 0xE0 && c <= 0xEF) { need = 2; cp = c & 0x0Fu; }
        else if (c >= 0xF0 && c <= 0xF4) { need = 3; cp = c & 0x07u; }
        else return false;
        if (i + need >= len) return false;
        for (size_t k = 1; k <= need; ++k) {
            unsigned char cc = (unsigned char)s[i + k];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
            (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += need + 1;
    }
    return true;
}

/* Validate a label, trim outer spaces, reject empty/control/invalid UTF-8.
 * When sanitize_quotes is set, double quotes are replaced for display. */
static bool valid_label(const tr_jv_t *value, size_t max, char *out, size_t cap,
                        bool sanitize_quotes) {
    if (!value || !tr_jv_is_str(value) || !out || cap == 0) return false;
    const char *s = tr_jv_str(value, "");
    size_t len = tr_jv_len(value);
    if (strlen(s) != len) return false;
    size_t start = 0, end = len;
    while (start < end && (s[start] == ' ' || s[start] == '\t')) start++;
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) end--;
    size_t n = end - start;
    if (n == 0 || n > max || n + 1 > cap) return false;
    if (!valid_utf8(s + start, n)) return false;
    memcpy(out, s + start, n);
    out[n] = '\0';
    if (sanitize_quotes) {
        for (char *c = out; *c; ++c) if (*c == '"') *c = '\'';
    }
    return true;
}

static grant_t *find_grant(const tr_host_t *h, const char *id) {
    for (grant_t *g = h->grants; g; g = g->next)
        if (!strcmp(g->id, id)) return g;
    return NULL;
}

static grant_t *find_grant_by_cookie(const tr_host_t *h, const char *cookie) {
    for (grant_t *g = h->grants; g; g = g->next) {
        if (strlen(g->cookie) == 64 && CRYPTO_memcmp(g->cookie, cookie, 64) == 0) return g;
    }
    return NULL;
}

static bool grant_in_use(const tr_host_t *h, const grant_t *g) {
    for (int i = 0; i < TR_MAX_SESSIONS; i++) {
        const pending_offer_t *offer = &h->pending_offers_list[i];
        if (offer->active && !strcmp(offer->owner, g->id)) return true;
        if (h->sessions[i] && !strcmp(h->sessions[i]->owner, g->id)) return true;
    }
    return false;
}

static bool add_grant_locked(tr_host_t *h, grant_t *grant) {
    size_t count = 0;
    grant_t **slot = (grant_t **)&h->grants;
    while (*slot) {
        grant_t *g = *slot;
        if (g->credential_id[0] && !tr_credential_exists(g->credential_id)) {
            *slot = g->next;
            wipe(g, sizeof(*g));
            free(g);
        } else {
            ++count;
            slot = &g->next;
        }
    }
    if (count >= TR_AUTH_MAX_GRANTS) {
        _Static_assert(TR_AUTH_MAX_GRANTS > 2 * TR_MAX_SESSIONS, "Reserve space for active and pending offers");
        grant_t **oldest = NULL;
        for (slot = (grant_t **)&h->grants; *slot; slot = &(*slot)->next) {
            if (!grant_in_use(h, *slot)) { oldest = slot; break; }
        }
        if (!oldest) return false;
        grant_t *expired = *oldest;
        *oldest = expired->next;
        wipe(expired, sizeof(*expired));
        free(expired);
    }
    grant->next = (grant_t *)h->grants;
    h->grants = (struct tr_grant *)grant;
    return true;
}

static grant_t *new_grant(void) {
    grant_t *g = (grant_t *)calloc(1, sizeof(*g));
    if (!g || !tr_host_generate_random_hex(g->id, 16)) {
        free(g);
        return NULL;
    }
    return g;
}

static auth_fail_entry_t *attempts(tr_host_t *h, tr_auth_transport_t transport, const char *ip) {
    uint64_t now = tr_host_now_ms();
    auth_fail_entry_t *slot = h->auth_fails;
    for (int i = 0; i < TR_MAX_AUTH_TRACK; i++) {
        auth_fail_entry_t *e = &h->auth_fails[i];
        if (e->transport == transport && !strcmp(e->ip, ip)) {
            if (now - e->window_start_ms < 60000) return e;
            slot = e;
            break;
        }
        if (!e->ip[0] || e->window_start_ms < slot->window_start_ms) slot = e;
    }
    *slot = (auth_fail_entry_t){ .transport = transport, .window_start_ms = now };
    snprintf(slot->ip, sizeof(slot->ip), "%s", ip);
    return slot;
}

static bool is_denied(const tr_host_t *h, tr_auth_transport_t t, const char *ip) {
    for (int i = 0; i < TR_AUTH_MAX_DENIED; ++i) {
        if (h->denied[i].active && h->denied[i].transport == t &&
            strcmp(h->denied[i].ip, ip) == 0) return true;
    }
    return false;
}

static void save_denied_locked(tr_host_t *h) {
    (void)tr_denied_store_save(h->denied, TR_AUTH_MAX_DENIED);
}

static void add_denied_locked(tr_host_t *h, tr_auth_transport_t t, const char *ip) {
    if (!ip || !ip[0] || is_denied(h, t, ip)) return;
    int slot = 0;
    for (int i = 0; i < TR_AUTH_MAX_DENIED; ++i) {
        if (!h->denied[i].active) { slot = i; break; }
        slot = i;
    }
    h->denied[slot].active = true;
    h->denied[slot].transport = t;
    snprintf(h->denied[slot].ip, sizeof(h->denied[slot].ip), "%s", ip);
    save_denied_locked(h);
}

static bool creation_rate_allow(tr_host_t *h, tr_auth_transport_t t, const char *ip,
                                bool consume) {
    uint64_t now = tr_host_now_ms();
    tr_auth_rate_t *slot = h->queue_rates;
    for (int i = 0; i < TR_AUTH_MAX_RATE; ++i) {
        tr_auth_rate_t *r = &h->queue_rates[i];
        if (r->active && r->transport == t && !strcmp(r->ip, ip)) {
            if (now - r->window_ms >= TR_AUTH_PAIR_RATE_WINDOW_MS) {
                r->count = 0;
                r->window_ms = now;
            }
            if (consume) {
                if (r->count >= TR_AUTH_PAIR_RATE_MAX) return false;
                r->count++;
            } else if (r->count >= TR_AUTH_PAIR_RATE_MAX && now - r->window_ms < TR_AUTH_PAIR_RATE_WINDOW_MS) {
                return false;
            }
            return true;
        }
        if (!r->active || r->window_ms < slot->window_ms) slot = r;
    }
    if (!consume) return true;
    *slot = (tr_auth_rate_t){ .active = true, .transport = t, .count = 1, .window_ms = now };
    snprintf(slot->ip, sizeof(slot->ip), "%s", ip);
    return true;
}

static void close_prompt_pid(pid_t *pid) {
    if (pid && *pid > 0) {
        kill(*pid, SIGKILL);
        TEMP_FAILURE_RETRY(waitpid(*pid, NULL, 0));
        *pid = 0;
    }
}

static void wipe_pending(tr_auth_pending_t *p) {
    if (!p) return;
    wipe(p->cookie, sizeof(p->cookie));
    wipe(p->secret, sizeof(p->secret));
    p->active = false;
    p->prompt_pid = 0;
}

/* Removes only the persisted blocked source and any stale deny tombstones
 * for that same transport and address. Devices, grants, sessions, other
 * pending rows, and rate or failure counters are intentionally untouched. */
static bool remove_denied_locked(tr_host_t *h, tr_auth_transport_t t, const char *ip) {
    bool removed = false;
    for (int i = 0; i < TR_AUTH_MAX_DENIED; ++i) {
        if (h->denied[i].active && h->denied[i].transport == t &&
            strcmp(h->denied[i].ip, ip) == 0) {
            h->denied[i].active = false;
            h->denied[i].ip[0] = '\0';
            removed = true;
        }
    }
    if (!removed) return false;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (p->active && p->decision == TR_AUTH_DECISION_DENY &&
            p->transport == t && strcmp(p->ip, ip) == 0) {
            wipe_pending(p);
        }
    }
    save_denied_locked(h);
    return true;
}

int64_t tr_auth_now_sec(void);

static bool expired_now(const tr_auth_pending_t *p, int64_t now) {
    return p->active && now >= p->expires_at;
}

static int decide_pending_locked(tr_host_t *h, tr_auth_pending_t *p);
static void decide_deny_locked(tr_host_t *h, tr_auth_pending_t *p);

static void reap_locked(tr_host_t *h) {
    int64_t now = tr_auth_now_sec();
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (!p->active || !expired_now(p, now)) continue;
        close_prompt_pid(&p->prompt_pid);
        if (p->decision == TR_AUTH_DECISION_PERSISTENT && !p->delivered && p->device_id[0]) {
            (void)tr_credential_remove(p->device_id, NULL);
        }
        wipe_pending(p);
    }
}

static void apply_prompt_decision_locked(tr_host_t *h, tr_auth_pending_t *p, int code) {
    if (code == TR_PROMPT_TRUST) {
        if (decide_pending_locked(h, p) != 0) {
            p->decision = TR_AUTH_DECISION_DENY;
            add_denied_locked(h, p->transport, p->ip);
        }
    } else {
        decide_deny_locked(h, p);
    }
}

static bool any_prompt_active_locked(const tr_host_t *h) {
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i)
        if (h->pending[i].active && h->pending[i].prompt_pid > 0) return true;
    return false;
}

/* Must hold h->mu. May drop/reacquire the lock around spawning the prompt. */
static void schedule_prompt_locked(tr_host_t *h) {
    if (!available(h) || any_prompt_active_locked(h)) return;
    /* The prompt's only approval action is persistent trust. When the device
     * limit is reached, leave requests pending for the Hub/CLI to handle
     * after an approved device is revoked instead of offering a failing action. */
    if (tr_credential_count() >= TR_AUTH_MAX_DEVICES) return;
    int best = -1;
    int64_t best_created = INT64_MAX;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (!p->active || p->decision != TR_AUTH_DECISION_PENDING || p->prompt_pid > 0) continue;
        if (p->created_at < best_created) { best = i; best_created = p->created_at; }
    }
    if (best < 0) return;
    tr_auth_pending_t *p = &h->pending[best];
    char name[129], ip[64], code[7], id[65];
    snprintf(name, sizeof(name), "%s", p->name);
    snprintf(ip, sizeof(ip), "%s", p->ip);
    snprintf(code, sizeof(code), "%s", p->code);
    snprintf(id, sizeof(id), "%s", p->id);
    pthread_mutex_unlock(&h->mu);
    pid_t pid = tr_prompt_open(name, ip, code);
    pthread_mutex_lock(&h->mu);
    if (pid > 0) {
        tr_auth_pending_t *cur = &h->pending[best];
        if (cur->active && !strcmp(cur->id, id) &&
            cur->decision == TR_AUTH_DECISION_PENDING && cur->prompt_pid == 0) {
            cur->prompt_pid = pid;
        } else {
            close_prompt_pid(&pid);
        }
    }
}

bool tr_auth_poll_locked(tr_host_t *h) {
    bool denied = false;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (!p->active || p->prompt_pid <= 0) continue;
        int status = 0;
        pid_t result = TEMP_FAILURE_RETRY(waitpid(p->prompt_pid, &status, WNOHANG));
        if (result > 0) {
            p->prompt_pid = 0;
            int code = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
            if (p->decision == TR_AUTH_DECISION_PENDING) {
                apply_prompt_decision_locked(h, p, code);
            }
            if (p->decision == TR_AUTH_DECISION_DENY) denied = true;
        } else if (result < 0 && errno != EINTR) {
            p->prompt_pid = 0;
        }
    }
    reap_locked(h);
    schedule_prompt_locked(h);
    return denied;
}

void tr_auth_reap_locked(tr_host_t *h) {
    reap_locked(h);
}

void tr_auth_load_denied(tr_host_t *h) {
    if (!h) return;
    pthread_mutex_lock(&h->mu);
    memset(h->denied, 0, sizeof(h->denied));
    (void)tr_denied_store_load(h->denied, TR_AUTH_MAX_DENIED);
    pthread_mutex_unlock(&h->mu);
}

static void reset_transport_locked(tr_host_t *h, tr_auth_transport_t transport) {
    grant_t **slot = (grant_t **)&h->grants;
    while (*slot) {
        grant_t *g = *slot;
        if (g->transport == transport) {
            *slot = g->next;
            wipe(g, sizeof(*g));
            free(g);
        } else {
            slot = &g->next;
        }
    }
    for (int i = 0; i < TR_MAX_AUTH_TRACK; ++i) {
        if (h->auth_fails[i].ip[0] && h->auth_fails[i].transport == transport) {
            memset(&h->auth_fails[i], 0, sizeof(h->auth_fails[i]));
        }
    }
}

void tr_auth_reset_transport_locked(tr_host_t *h, tr_auth_transport_t transport) {
    reset_transport_locked(h, transport);
}

void tr_direct_reset_locked(tr_host_t *h) {
    tr_auth_poll_locked(h);
    reset_transport_locked(h, TR_AUTH_TRANSPORT_DIRECT);
}

static void destroy_all_locked(tr_host_t *h) {
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (!p->active) continue;
        close_prompt_pid(&p->prompt_pid);
        wipe_pending(p);
    }
    grant_t **slot = (grant_t **)&h->grants;
    while (*slot) {
        grant_t *g = *slot;
        *slot = g->next;
        wipe(g, sizeof(*g));
        free(g);
    }
    memset(h->auth_fails, 0, sizeof(h->auth_fails));
    memset(h->denied, 0, sizeof(h->denied));
    memset(h->queue_rates, 0, sizeof(h->queue_rates));
}

void tr_direct_destroy(tr_host_t *h) {
    destroy_all_locked(h);
    SSL_CTX_free(h->tls);
}

bool tr_auth_valid_locked(tr_host_t *h, const char *id, tr_auth_transport_t transport,
                          const char *ip) {
    (void)ip;
    grant_t *g = find_grant(h, id);
    if (!g) return false;
    if (g->transport != transport) return false;
    if (g->credential_id[0] && !tr_credential_exists(g->credential_id)) return false;
    return true;
}

/* Raw approval-device label for this grant. The control arbiter sanitizes it
 * when capturing a session at offer time. */
bool tr_auth_grant_label_locked(tr_host_t *h, const char *id, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!id || !id[0]) return false;
    grant_t *g = find_grant(h, id);
    if (!g || !g->name[0]) return false;
    snprintf(out, cap, "%s", g->name);
    return true;
}

/* ---- device decisions ---- */

static bool generate_code_locked(tr_host_t *h, char out[7]) {
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    for (int attempt = 0; attempt < 64; ++attempt) {
        unsigned char raw[6];
        if (RAND_bytes(raw, sizeof(raw)) != 1) return false;
        for (int i = 0; i < 6; ++i) out[i] = alphabet[raw[i] % (sizeof(alphabet) - 1)];
        out[6] = '\0';
        bool clash = false;
        for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
            if (h->pending[i].active && h->pending[i].decision == TR_AUTH_DECISION_PENDING &&
                !strcmp(h->pending[i].code, out)) { clash = true; break; }
        }
        if (!clash) return true;
    }
    return false;
}

/* Returns 0 ok, -1 store failure, -2 device limit. Approval is always persistent. */
static int decide_pending_locked(tr_host_t *h, tr_auth_pending_t *p) {
    (void)h;
    if (p->prompt_pid > 0) close_prompt_pid(&p->prompt_pid);
    if (tr_credential_count() >= TR_AUTH_MAX_DEVICES) return -2;
    tr_auth_device_t dev;
    memset(&dev, 0, sizeof(dev));
    char cookie_raw[65];
    char secret_raw[65] = {0};
    if (!tr_host_generate_random_hex(dev.id, 16) ||
        !tr_host_generate_random_hex(cookie_raw, 32)) return -1;
    if (!tr_auth_sha256_hex(cookie_raw, dev.cookie)) {
        wipe(cookie_raw, sizeof(cookie_raw));
        return -1;
    }
    bool native = strcmp(p->platform, "web") != 0;
    if (native) {
        if (!tr_host_generate_random_hex(secret_raw, 32) ||
            !tr_auth_sha256_hex(secret_raw, dev.digest)) {
            wipe(cookie_raw, sizeof(cookie_raw));
            wipe(secret_raw, sizeof(secret_raw));
            return -1;
        }
    }
    snprintf(dev.name, sizeof(dev.name), "%s", p->name);
    snprintf(dev.platform, sizeof(dev.platform), "%s", p->platform);
    snprintf(dev.transport, sizeof(dev.transport), "%s", transport_name(p->transport));
    snprintf(dev.ip, sizeof(dev.ip), "%s", p->ip);
    snprintf(dev.login, sizeof(dev.login), "%s", p->login);
    dev.created_at = tr_auth_now_sec();
    dev.last_seen = dev.created_at;
    dev.secure = p->secure;
    dev.unattended = false;
    if (!tr_credential_store_device(&dev)) {
        wipe(cookie_raw, sizeof(cookie_raw));
        wipe(secret_raw, sizeof(secret_raw));
        return -1;
    }
    p->decision = TR_AUTH_DECISION_PERSISTENT;
    p->delivered = false;
    snprintf(p->device_id, sizeof(p->device_id), "%s", dev.id);
    snprintf(p->cookie, sizeof(p->cookie), "%s", cookie_raw);
    snprintf(p->secret, sizeof(p->secret), "%s", secret_raw);
    wipe(cookie_raw, sizeof(cookie_raw));
    wipe(secret_raw, sizeof(secret_raw));
    return 0;
}

static void decide_deny_locked(tr_host_t *h, tr_auth_pending_t *p) {
    if (p->prompt_pid > 0) close_prompt_pid(&p->prompt_pid);
    p->decision = TR_AUTH_DECISION_DENY;
    add_denied_locked(h, p->transport, p->ip);
    wipe(p->cookie, sizeof(p->cookie));
    wipe(p->secret, sizeof(p->secret));
}

static tr_auth_pending_t *find_pending_id_locked(tr_host_t *h, const char *id) {
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (p->active && !strcmp(p->id, id)) return p;
    }
    return NULL;
}

static int count_pending_for_locked(const tr_host_t *h, tr_auth_transport_t t, const char *ip) {
    int n = 0;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        const tr_auth_pending_t *p = &h->pending[i];
        if (p->active && p->decision == TR_AUTH_DECISION_PENDING &&
            p->transport == t && !strcmp(p->ip, ip)) n++;
    }
    return n;
}

static int count_active_pending_locked(const tr_host_t *h) {
    int n = 0;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        const tr_auth_pending_t *p = &h->pending[i];
        if (p->active && p->decision == TR_AUTH_DECISION_PENDING) n++;
    }
    return n;
}

/* ---- cookie authentication ---- */

static bool update_device_last_seen_locked(const tr_auth_device_t *dev) {
    tr_auth_device_t updated = *dev;
    int64_t now = tr_auth_now_sec();
    if (now - updated.last_seen < 60) return true;
    updated.last_seen = now;
    return tr_credential_store_device(&updated);
}

static bool authenticate_locked(tr_host_t *h, const tailhttp_req_t *req,
                                tr_auth_transport_t transport, bool secure, const char *ip,
                                grant_t **out_grant) {
    char cookie[65];
    if (!tailhttp_cookie(req, "tr_sess", cookie, sizeof(cookie)) || !is_hex64(cookie)) {
        wipe(cookie, sizeof(cookie));
        return false;
    }
    grant_t *g = find_grant_by_cookie(h, cookie);
    if (g && g->transport == transport) {
        if (g->credential_id[0] && !tr_credential_exists(g->credential_id)) {
            wipe(cookie, sizeof(cookie));
            return false;
        }
        if (g->tls && !secure) { wipe(cookie, sizeof(cookie)); return false; }
        if (out_grant) *out_grant = g;
        wipe(cookie, sizeof(cookie));
        return true;
    }
    char digest[65];
    if (!tr_auth_sha256_hex(cookie, digest)) {
        wipe(cookie, sizeof(cookie));
        return false;
    }
    tr_auth_device_t dev;
    bool found = tr_credential_find_cookie(digest, &dev);
    wipe(digest, sizeof(digest));
    if (!found || (dev.secure && !secure)) {
        wipe(cookie, sizeof(cookie));
        return false;
    }
    g = new_grant();
    if (!g) { wipe(cookie, sizeof(cookie)); return false; }
    snprintf(g->cookie, sizeof(g->cookie), "%s", cookie);
    snprintf(g->credential_id, sizeof(g->credential_id), "%s", dev.id);
    snprintf(g->name, sizeof(g->name), "%s", dev.name);
    g->transport = transport;
    g->tls = secure;
    snprintf(g->ip, sizeof(g->ip), "%s", ip);
    if (!add_grant_locked(h, g)) {
        wipe(g, sizeof(*g));
        free(g);
        wipe(cookie, sizeof(cookie));
        return false;
    }
    (void)update_device_last_seen_locked(&dev);
    wipe(cookie, sizeof(cookie));
    if (out_grant) *out_grant = g;
    return true;
}

/* ---- auth endpoint handlers (called with h->mu held) ---- */

static int send_auth_info_locked(tr_host_t *h, tr_auth_transport_t transport, response_t *res) {
    if (transport == TR_AUTH_TRANSPORT_DIRECT && h->host_key[0]) {
        snprintf(res->json, sizeof(res->json),
                 "{\"deviceId\":\"%s\",\"hostKey\":\"%s\",\"methods\":[\"approval\",\"credential\"]}",
                 h->device_id, h->host_key);
    } else {
        snprintf(res->json, sizeof(res->json),
                 "{\"deviceId\":\"%s\",\"methods\":[\"approval\",\"credential\"]}",
                 h->device_id);
    }
    return 200;
}

static int start_pending_locked(tr_host_t *h, const tailhttp_req_t *req,
                                tr_auth_transport_t transport, bool secure, const char *ip,
                                const tr_jv_t *body, response_t *res, int *retry_after) {
    (void)req;
    if (is_denied(h, transport, ip)) return 403;
    if (attempts(h, transport, ip)->fails >= TR_AUTH_FAIL_MAX) {
        *retry_after = 60;
        return 429;
    }
    const tr_jv_t *name_v = tr_jv_get(body, "name");
    const tr_jv_t *plat_v = tr_jv_get(body, "platform");
    char name[129], platform[33];
    if (!valid_label(name_v, sizeof(name) - 1, name, sizeof(name), true) ||
        !valid_label(plat_v, sizeof(platform) - 1, platform, sizeof(platform), false)) {
        return 400;
    }
    if (count_active_pending_locked(h) >= TR_AUTH_MAX_PENDING) {
        *retry_after = 30;
        strcpy(res->json, "{\"error\":\"Approval queue is full.\"}");
        return 429;
    }
    if (count_pending_for_locked(h, transport, ip) >= TR_AUTH_MAX_PENDING_PER_IP) {
        *retry_after = 60;
        strcpy(res->json, "{\"error\":\"Too many requests.\"}");
        return 429;
    }
    if (!creation_rate_allow(h, transport, ip, false)) {
        *retry_after = 60;
        strcpy(res->json, "{\"error\":\"Too many requests.\"}");
        return 429;
    }
    int slot = -1;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        if (!h->pending[i].active) { slot = i; break; }
    }
    if (slot < 0) {
        *retry_after = 30;
        strcpy(res->json, "{\"error\":\"Approval queue is full.\"}");
        return 429;
    }
    tr_auth_pending_t *p = &h->pending[slot];
    memset(p, 0, sizeof(*p));
    if (!tr_host_generate_random_hex(p->id, 32) || !generate_code_locked(h, p->code)) {
        memset(p, 0, sizeof(*p));
        return 500;
    }
    p->active = true;
    snprintf(p->name, sizeof(p->name), "%s", name);
    snprintf(p->platform, sizeof(p->platform), "%s", platform);
    p->transport = transport;
    snprintf(p->ip, sizeof(p->ip), "%s", ip);
    p->secure = secure;
    p->created_at = tr_auth_now_sec();
    p->expires_at = p->created_at + (TR_AUTH_PENDING_TTL_MS / 1000);
    p->decision = TR_AUTH_DECISION_PENDING;
    creation_rate_allow(h, transport, ip, true);
    schedule_prompt_locked(h);
    snprintf(res->json, sizeof(res->json),
             "{\"request\":\"%s\",\"expiresIn\":600,\"code\":\"%s\"}", p->id, p->code);
    return 202;
}

/* Every browser session cookie is persistent. */
static bool add_cookie_grant_locked(tr_host_t *h, grant_t *g, response_t *res) {
    if (!add_grant_locked(h, g)) return false;
    snprintf(res->headers, sizeof(res->headers),
             "Set-Cookie: tr_sess=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d; Secure\r\n",
             g->cookie, TR_AUTH_COOKIE_MAX_AGE);
    return true;
}

static int pair_result_locked(tr_host_t *h, const tailhttp_req_t *req,
                              tr_auth_transport_t transport, bool secure, const char *ip,
                              const tr_jv_t *body, response_t *res) {
    (void)req;
    if (is_denied(h, transport, ip)) return 403;
    if (attempts(h, transport, ip)->fails >= TR_AUTH_FAIL_MAX) return 429;
    const char *handle = tr_jv_str(tr_jv_get(body, "request"), "");
    tr_auth_pending_t *match = NULL;
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (!p->active) continue;
        if (p->transport != transport || strcmp(p->ip, ip) != 0) continue;
        if (strlen(handle) == 64 && CRYPTO_memcmp(p->id, handle, 64) == 0) {
            match = p;
            break;
        }
    }
    if (!match || match->secure != secure) {
        attempts(h, transport, ip)->fails++;
        return 410;
    }
    if (match->decision == TR_AUTH_DECISION_PENDING) {
        strcpy(res->json, "{\"status\":\"pending\"}");
        return 202;
    }
    if (match->decision == TR_AUTH_DECISION_DENY) {
        wipe_pending(match);
        strcpy(res->json, "{\"error\":\"Denied.\",\"denied\":true}");
        return 403;
    }
    grant_t *g = new_grant();
    if (!g) return 500;
    g->transport = transport;
    g->tls = secure;
    snprintf(g->ip, sizeof(g->ip), "%s", ip);
    if (!is_hex64(match->cookie) || !match->device_id[0]) {
        wipe(g, sizeof(*g)); free(g); return 500;
    }
    snprintf(g->cookie, sizeof(g->cookie), "%s", match->cookie);
    snprintf(g->credential_id, sizeof(g->credential_id), "%s", match->device_id);
    snprintf(g->name, sizeof(g->name), "%s", match->name);
    bool native = strcmp(match->platform, "web") != 0 && is_hex64(match->secret);
    if (native) {
        snprintf(res->json, sizeof(res->json),
                 "{\"ok\":true,\"credentialId\":\"%s\",\"credential\":\"%s\"}",
                 match->device_id, match->secret);
    } else {
        strcpy(res->json, "{\"ok\":true}");
    }
    if (!add_cookie_grant_locked(h, g, res)) {
        wipe(g, sizeof(*g)); free(g); return 500;
    }
    wipe_pending(match);
    attempts(h, transport, ip)->fails = 0;
    return 200;
}

static int credential_login_locked(tr_host_t *h, const tailhttp_req_t *req,
                                   tr_auth_transport_t transport, bool secure, const char *ip,
                                   const tr_jv_t *body, response_t *res) {
    (void)req;
    if (attempts(h, transport, ip)->fails >= TR_AUTH_FAIL_MAX) return 429;
    if (!tr_jv_is_obj(body)) return 400;
    const char *method = tr_jv_str(tr_jv_get(body, "method"), "");
    if (strcmp(method, "credential") != 0) return 400;
    const tr_jv_t *id_v = tr_jv_get(body, "id");
    const tr_jv_t *cred_v = tr_jv_get(body, "credential");
    if (!tr_jv_is_str(id_v) || !tr_jv_is_str(cred_v)) return 400;
    const char *id = tr_jv_str(id_v, "");
    const char *credential = tr_jv_str(cred_v, "");
    if (!id[0] || !credential[0]) return 400;
    tr_auth_device_t dev;
    bool ok = tr_credential_auth(id, credential, &dev);
    if (!ok || (dev.secure && !secure)) {
        attempts(h, transport, ip)->fails++;
        strcpy(res->json, "{\"error\":\"Authentication failed.\",\"authRequired\":true}");
        return 401;
    }
    grant_t *g = new_grant();
    if (!g || !tr_host_generate_random_hex(g->cookie, 32)) {
        wipe(g, sizeof(*g)); free(g); return 500;
    }
    g->transport = transport;
    g->tls = secure;
    snprintf(g->ip, sizeof(g->ip), "%s", ip);
    snprintf(g->credential_id, sizeof(g->credential_id), "%s", dev.id);
    snprintf(g->name, sizeof(g->name), "%s", dev.name);
    strcpy(res->json, "{\"ok\":true}");
    if (!add_cookie_grant_locked(h, g, res)) {
        wipe(g, sizeof(*g)); free(g); return 500;
    }
    (void)update_device_last_seen_locked(&dev);
    attempts(h, transport, ip)->fails = 0;
    return 200;
}

static int denied_response(response_t *res) {
    strcpy(res->json, "{\"error\":\"Denied.\",\"denied\":true}");
    return 403;
}

static int auth_route_locked(tr_host_t *h, tailhttp_req_t *req, const tr_jv_t *body,
                             tr_auth_transport_t transport, bool secure, const char *ip,
                             response_t *res, bool local_status, uint64_t *gen) {
    (void)gen;
    if (local_status) return 0;
    bool get = !strcmp(req->method, "GET"), post = !strcmp(req->method, "POST");
    bool info = get && !strcmp(req->path, "/api/auth-info");
    bool request = post && !strcmp(req->path, "/api/pair-request");
    bool result = post && !strcmp(req->path, "/api/pair-result");
    bool login = post && !strcmp(req->path, "/api/auth");

    if (info) {
        if (is_denied(h, transport, ip)) return denied_response(res);
        if (attempts(h, transport, ip)->fails >= TR_AUTH_FAIL_MAX) return 429;
        return send_auth_info_locked(h, transport, res);
    }
    if (request) {
        if (is_denied(h, transport, ip)) return denied_response(res);
        int retry = 0;
        int status = start_pending_locked(h, req, transport, secure, ip, body, res, &retry);
        if (status == 429) snprintf(res->headers, sizeof(res->headers), "Retry-After: %d\r\n", retry);
        return status;
    }
    if (result) {
        int status = is_denied(h, transport, ip)
                         ? denied_response(res)
                         : pair_result_locked(h, req, transport, secure, ip, body, res);
        if (status == 429) snprintf(res->headers, sizeof(res->headers), "Retry-After: 60\r\n");
        if (status == 403 && strstr(res->json, "Denied")) {
            snprintf(res->headers, sizeof(res->headers), "%s", k_clear_cookie);
        }
        return status;
    }
    if (login) {
        int status = credential_login_locked(h, req, transport, secure, ip, body, res);
        if (status == 429) snprintf(res->headers, sizeof(res->headers), "Retry-After: 60\r\n");
        return status;
    }
    return -1; /* not an auth endpoint */
}

static bool is_auth_endpoint(const tailhttp_req_t *req) {
    if (!strcmp(req->method, "GET") && !strcmp(req->path, "/api/auth-info")) return true;
    if (strcmp(req->method, "POST") != 0) return false;
    return !strcmp(req->path, "/api/pair-request") ||
           !strcmp(req->path, "/api/pair-result") ||
           !strcmp(req->path, "/api/auth");
}

static bool is_t_link(const tailhttp_req_t *req) {
    return !strcmp(req->method, "GET") &&
           (strncmp(req->path, "/T/", 3) == 0 || strncmp(req->path, "/t/", 3) == 0);
}

static void send_auth_required(tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    static const char body[] =
        "{\"error\":\"Authentication required.\",\"authRequired\":true,\"approvalRequired\":true}";
    char headers[512];
    headers[0] = '\0';
    char cookie[65];
    if (tailhttp_cookie(req, "tr_sess", cookie, sizeof(cookie))) {
        snprintf(headers, sizeof(headers), "%s", k_clear_cookie);
    }
    tailhttp_send_json(conn, 401, body, sizeof(body) - 1, headers);
}

bool tr_auth_authorize(tr_host_t *h, tailhttp_conn_t *conn, tailhttp_req_t *req,
                       tr_auth_transport_t transport, bool local_status, uint64_t *gen) {
    response_t res;
    memset(&res, 0, sizeof(res));
    strcpy(res.json, "{}");
    char ip[64] = {0};
    tr_host_auth_client_ip(h, req, transport == TR_AUTH_TRANSPORT_DIRECT, ip, sizeof(ip));
    if (!ip[0]) snprintf(ip, sizeof(ip), "%s", req->peer_ip);
    bool secure = transport == TR_AUTH_TRANSPORT_SERVE || req->is_tls;
    tr_jv_t *body = NULL;
    if (strcmp(req->method, "POST") == 0 &&
        (!strcmp(req->path, "/api/auth") || !strcmp(req->path, "/api/pair-request") ||
         !strcmp(req->path, "/api/pair-result"))) {
        body = tr_json_parse(req->body ? req->body : "", req->body_len);
    }

    pthread_mutex_lock(&h->mu);
    tr_auth_poll_locked(h);
    int status = 0;
    bool allow = false;
    if (is_t_link(req)) {
        status = 404;
    } else if (is_auth_endpoint(req)) {
        status = auth_route_locked(h, req, body, transport, secure, ip, &res, local_status, gen);
    }
    if (status == 0 && !allow) {
        grant_t *g = NULL;
        if (authenticate_locked(h, req, transport, secure, ip, &g)) {
            snprintf(req->auth_id, sizeof(req->auth_id), "%s", g->id);
            if (gen && transport == TR_AUTH_TRANSPORT_DIRECT) *gen = h->direct_auth_gen;
            allow = true;
        } else if (!strncmp(req->path, "/api/", 5)) {
            if (is_denied(h, transport, ip)) status = denied_response(&res);
            else status = 401;
        } else {
            allow = true;
        }
    }
    pthread_mutex_unlock(&h->mu);
    tr_json_free(body);
    if (allow || local_status) return true;

    if (status == 401) {
        send_auth_required(conn, req);
    } else if (status == 403 && res.json[0] && strstr(res.json, "Denied")) {
        tailhttp_send_json(conn, 403, res.json, strlen(res.json), res.headers);
    } else if (status == 403 && res.json[0] && res.json[0] != '{') {
        tailhttp_send_error(conn, 403, res.json, NULL, false);
    } else if (status == 403 && strstr(res.json, "\"error\"")) {
        tailhttp_send_json(conn, 403, res.json, strlen(res.json), res.headers);
    } else if (status == 400) {
        tailhttp_send_error(conn, 400, "Bad request.", NULL, false);
    } else if (status == 401) {
        tailhttp_send_json(conn, 401, res.json, strlen(res.json), res.headers);
    } else if (status == 404) {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
    } else if (status == 410) {
        tailhttp_send_error(conn, 410, "Approval request expired.", NULL, false);
    } else if (status == 429) {
        const char *msg = res.json[0] == '{' ? res.json
                                             : "{\"error\":\"Too many requests.\"}";
        tailhttp_send_json(conn, 429, msg, strlen(msg), res.headers);
    } else if (status == 202) {
        tailhttp_send_json(conn, status, res.json, strlen(res.json), "Referrer-Policy: no-referrer\r\n");
    } else if (status > 0) {
        tailhttp_send_json(conn, status, res.json, strlen(res.json), res.headers);
    }
    return false;
}

/* ---- admin + revocation helpers ---- */

static int map_grant_to_device_locked(tr_host_t *h, const char *grant_id, char out[65]) {
    out[0] = '\0';
    grant_t *g = find_grant(h, grant_id);
    if (!g || !g->credential_id[0]) return 0;
    snprintf(out, 65, "%s", g->credential_id);
    return 1;
}

int tr_auth_revoke_device_locked(tr_host_t *h, const char *id,
                                 struct tr_session **to_close, int max_close) {
    if (!tr_credential_remove(id, NULL)) return -1;
    char removed_ids[TR_AUTH_MAX_GRANTS][33];
    size_t nremoved = 0;
    grant_t **slot = (grant_t **)&h->grants;
    while (*slot) {
        grant_t *g = *slot;
        if (!strcmp(g->credential_id, id)) {
            if (nremoved < TR_AUTH_MAX_GRANTS) {
                snprintf(removed_ids[nremoved], sizeof(removed_ids[nremoved]), "%s", g->id);
                nremoved++;
            }
            *slot = g->next;
            wipe(g, sizeof(*g));
            free(g);
        } else {
            slot = &g->next;
        }
    }
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        pending_offer_t *o = &h->pending_offers_list[i];
        if (!o->active) continue;
        for (size_t k = 0; k < nremoved; ++k) {
            if (strcmp(o->owner, removed_ids[k]) == 0) { o->invalidated = true; break; }
        }
    }
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (p->active && p->decision == TR_AUTH_DECISION_PERSISTENT &&
            !p->delivered && !strcmp(p->device_id, id)) {
            close_prompt_pid(&p->prompt_pid);
            wipe_pending(p);
        }
    }
    int closed = 0;
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        tr_session_t *s = h->sessions[i];
        if (!s) continue;
        bool owned = false;
        for (size_t k = 0; k < nremoved; ++k) {
            if (strcmp(s->owner, removed_ids[k]) == 0) { owned = true; break; }
        }
        if (!owned) continue;
        tr_host_detach_session_locked(h, s);
        if (to_close && closed < max_close) to_close[closed] = s;
        closed++;
    }
    return closed;
}

bool tr_auth_counts_locked(tr_host_t *h, size_t *pending_out, size_t *devices_out) {
    if (pending_out) *pending_out = (size_t)count_active_pending_locked(h);
    if (devices_out) *devices_out = tr_credential_count();
    return true;
}

static bool json_has_only_keys(const tr_jv_t *obj, const char *const *allowed, size_t n) {
    if (!tr_jv_is_obj(obj)) return false;
    for (size_t i = 0; i < obj->u.obj.count; ++i) {
        const char *k = obj->u.obj.pairs[i].key;
        bool ok = false;
        for (size_t j = 0; j < n; ++j) {
            if (k && strcmp(k, allowed[j]) == 0) { ok = true; break; }
        }
        if (!ok) return false;
    }
    return true;
}

static bool parse_json_body(const tailhttp_req_t *req, tr_jv_t **out, bool allow_empty) {
    *out = NULL;
    if (!req->body || req->body_len == 0) return allow_empty;
    if (req->body_len > 4096) return false;
    tr_jv_t *root = tr_json_parse(req->body, req->body_len);
    if (!tr_jv_is_obj(root)) {
        tr_json_free(root);
        return false;
    }
    *out = root;
    return true;
}

static bool valid_admin_id(const char *s) {
    if (!s || !s[0] || strlen(s) > 64) return false;
    for (size_t i = 0; s[i]; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '-' || c == '_')) return false;
    }
    return true;
}

static void admin_send_list(tr_host_t *h, tailhttp_conn_t *conn) {
    tr_jb_t jb;
    tr_jb_init(&jb, 2048);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "enabled", true);
    tr_jb_kv_obj_begin(&jb, "limits");
    tr_jb_kv_uint(&jb, "maxPending", TR_AUTH_MAX_PENDING);
    tr_jb_kv_uint(&jb, "maxPendingPerIp", TR_AUTH_MAX_PENDING_PER_IP);
    tr_jb_kv_uint(&jb, "maxDevices", TR_AUTH_MAX_DEVICES);
    tr_jb_kv_uint(&jb, "pendingTtlSec", TR_AUTH_PENDING_TTL_MS / 1000);
    tr_jb_obj_end(&jb);
    tr_jb_kv_arr_begin(&jb, "pending");
    for (int i = 0; i < TR_AUTH_MAX_PENDING; ++i) {
        tr_auth_pending_t *p = &h->pending[i];
        if (!p->active || p->decision != TR_AUTH_DECISION_PENDING) continue;
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", p->id);
        tr_jb_kv_str(&jb, "code", p->code);
        tr_jb_kv_str(&jb, "name", p->name);
        tr_jb_kv_str(&jb, "platform", p->platform);
        tr_jb_kv_str(&jb, "transport", transport_name(p->transport));
        tr_jb_kv_str(&jb, "ip", p->ip);
        tr_jb_kv_str(&jb, "login", p->login);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)p->created_at);
        tr_jb_kv_uint(&jb, "expiresAt", (uint64_t)p->expires_at);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    tr_auth_device_t *devices = (tr_auth_device_t *)calloc(TR_AUTH_MAX_DEVICES, sizeof(*devices));
    size_t dev_count = devices ? tr_credential_load_all(devices, TR_AUTH_MAX_DEVICES) : 0;
    tr_jb_kv_arr_begin(&jb, "devices");
    for (size_t i = 0; i < dev_count; ++i) {
        int active_sessions = 0;
        for (int s = 0; s < TR_MAX_SESSIONS; ++s) {
            if (!h->sessions[s]) continue;
            char dev_id[65];
            if (map_grant_to_device_locked(h, h->sessions[s]->owner, dev_id) &&
                strcmp(dev_id, devices[i].id) == 0) active_sessions++;
        }
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", devices[i].id);
        tr_jb_kv_str(&jb, "name", devices[i].name);
        tr_jb_kv_str(&jb, "platform", devices[i].platform);
        tr_jb_kv_bool(&jb, "unattended", devices[i].unattended);
        tr_jb_kv_str(&jb, "transport", devices[i].transport);
        tr_jb_kv_str(&jb, "ip", devices[i].ip);
        tr_jb_kv_str(&jb, "login", devices[i].login);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)devices[i].created_at);
        tr_jb_kv_uint(&jb, "lastSeen", (uint64_t)devices[i].last_seen);
        tr_jb_kv_int(&jb, "activeSessions", active_sessions);
        tr_jb_kv_bool(&jb, "secure", devices[i].secure);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    free(devices);
    /* Always present, even when empty. Sorted by transport (serve, direct)
     * and then by address so the panel and CLI see a stable list. */
    tr_jb_kv_arr_begin(&jb, "denied");
    const tr_auth_transport_t transports[2] = {
        TR_AUTH_TRANSPORT_SERVE, TR_AUTH_TRANSPORT_DIRECT
    };
    for (int ti = 0; ti < 2; ++ti) {
        const tr_auth_denied_t *rows[TR_AUTH_MAX_DENIED];
        size_t count = 0;
        for (int i = 0; i < TR_AUTH_MAX_DENIED; ++i) {
            if (h->denied[i].active && h->denied[i].transport == transports[ti])
                rows[count++] = &h->denied[i];
        }
        for (size_t i = 1; i < count; ++i) {
            const tr_auth_denied_t *cur = rows[i];
            size_t j = i;
            while (j > 0 && strcmp(rows[j - 1]->ip, cur->ip) > 0) {
                rows[j] = rows[j - 1];
                --j;
            }
            rows[j] = cur;
        }
        for (size_t i = 0; i < count; ++i) {
            tr_jb_obj_begin(&jb);
            tr_jb_kv_str(&jb, "ip", rows[i]->ip);
            tr_jb_kv_str(&jb, "transport", transport_name(rows[i]->transport));
            tr_jb_obj_end(&jb);
        }
    }
    tr_jb_arr_end(&jb);
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    if (json) {
        tailhttp_send_json(conn, 200, json, len, NULL);
        free(json);
    } else {
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
    }
}

static void admin_send_credentials_alias(tr_host_t *h, tailhttp_conn_t *conn) {
    (void)h;
    tr_auth_device_t *devices = (tr_auth_device_t *)calloc(TR_AUTH_MAX_DEVICES, sizeof(*devices));
    size_t n = devices ? tr_credential_load_all(devices, TR_AUTH_MAX_DEVICES) : 0;
    tr_jb_t jb;
    tr_jb_init(&jb, 1024);
    tr_jb_arr_begin(&jb);
    for (size_t i = 0; i < n; ++i) {
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", devices[i].id);
        tr_jb_kv_str(&jb, "name", devices[i].name);
        tr_jb_kv_str(&jb, "platform", devices[i].platform);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)devices[i].created_at);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    free(devices);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    if (json) {
        tailhttp_send_json(conn, 200, json, len, NULL);
        free(json);
    } else {
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
    }
}

static void admin_revoke(tr_host_t *h, tailhttp_conn_t *conn, const char *id) {
    if (!valid_admin_id(id)) {
        tailhttp_send_error(conn, 404, "Unknown device.", NULL, false);
        return;
    }
    tr_session_t *to_close[TR_MAX_SESSIONS];
    int close_count = 0;
    bool need_wake = false;
    pthread_mutex_lock(&h->mu);
    tr_auth_poll_locked(h);
    int closed = tr_auth_revoke_device_locked(h, id, to_close, TR_MAX_SESSIONS);
    if (closed < 0) {
        pthread_mutex_unlock(&h->mu);
        tailhttp_send_error(conn, 404, "Unknown device.", NULL, false);
        return;
    }
    if (closed > 0) {
        tr_host_refresh_idle_inhibit_locked(h);
        need_wake = tr_host_update_idle_state_locked(h);
    }
    pthread_mutex_unlock(&h->mu);
    close_count = closed > TR_MAX_SESSIONS ? TR_MAX_SESSIONS : closed;
    for (int i = 0; i < close_count; ++i) tr_host_teardown_session_resources(to_close[i]);
    if (close_count > 0) tr_host_sync_sleep_inhibit(h);
    if (need_wake) tr_host_wake_reaper(h);
    char json[64];
    snprintf(json, sizeof(json), "{\"ok\":true,\"sessionsClosed\":%d}", close_count);
    tailhttp_send_json(conn, 200, json, strlen(json), NULL);
}

void tr_host_handle_access_admin(tr_host_t *h, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req) {
    bool is_access = !strcmp(req->path, "/api/access") || !strncmp(req->path, "/api/access/", 12);
    bool is_creds = !strcmp(req->path, "/api/direct/credentials") ||
                    !strncmp(req->path, "/api/direct/credentials/", 24);
    if (!is_access && !is_creds) {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    bool get = !strcmp(req->method, "GET"), post = !strcmp(req->method, "POST"),
         del = !strcmp(req->method, "DELETE");
    if (is_creds) {
        static const char prefix[] = "/api/direct/credentials/";
        if (get && !strcmp(req->path, "/api/direct/credentials")) {
            pthread_mutex_lock(&h->mu);
            admin_send_credentials_alias(h, conn);
            pthread_mutex_unlock(&h->mu);
            return;
        }
        if (del && !strncmp(req->path, prefix, sizeof(prefix) - 1) &&
            req->path[sizeof(prefix) - 1] && !strchr(req->path + sizeof(prefix) - 1, '/')) {
            admin_revoke(h, conn, req->path + sizeof(prefix) - 1);
            return;
        }
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    if (get && !strcmp(req->path, "/api/access")) {
        pthread_mutex_lock(&h->mu);
        tr_auth_poll_locked(h);
        admin_send_list(h, conn);
        pthread_mutex_unlock(&h->mu);
        return;
    }
    if (post && !strcmp(req->path, "/api/access/denied/remove")) {
        tr_jv_t *body = NULL;
        const tr_jv_t *ip_v = NULL;
        const tr_jv_t *transport_v = NULL;
        static const char *const allowed[] = {"ip", "transport"};
        if (!parse_json_body(req, &body, false)) {
            tailhttp_send_error(conn, 400, "Invalid deny-list request.", NULL, false);
            return;
        }
        ip_v = tr_jv_get(body, "ip");
        transport_v = tr_jv_get(body, "transport");
        const char *ip_s = tr_jv_is_str(ip_v) ? tr_jv_str(ip_v, "") : "";
        const char *transport_s = tr_jv_is_str(transport_v) ? tr_jv_str(transport_v, "") : "";
        bool ip_ok = tr_jv_is_str(ip_v) && ip_s[0] && strlen(ip_s) < 64;
        tr_auth_transport_t transport = TR_AUTH_TRANSPORT_SERVE;
        bool transport_ok = false;
        if (strcmp(transport_s, "serve") == 0) {
            transport = TR_AUTH_TRANSPORT_SERVE;
            transport_ok = true;
        } else if (strcmp(transport_s, "direct") == 0) {
            transport = TR_AUTH_TRANSPORT_DIRECT;
            transport_ok = true;
        }
        if (!json_has_only_keys(body, allowed, 2) || !ip_ok || !transport_ok) {
            tr_json_free(body);
            tailhttp_send_error(conn, 400, "Invalid deny-list request.", NULL, false);
            return;
        }
        char ip[64];
        snprintf(ip, sizeof(ip), "%s", ip_s);
        tr_json_free(body);
        pthread_mutex_lock(&h->mu);
        tr_auth_poll_locked(h);
        bool removed = remove_denied_locked(h, transport, ip);
        pthread_mutex_unlock(&h->mu);
        if (!removed) {
            tailhttp_send_error(conn, 404, "Unknown denied source.", NULL, false);
            return;
        }
        tailhttp_send_json(conn, 200, "{\"ok\":true}", strlen("{\"ok\":true}"), NULL);
        return;
    }
    if (post && !strcmp(req->path, "/api/access/pending") ) {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    static const char pend_prefix[] = "/api/access/pending/";
    if (post && !strncmp(req->path, pend_prefix, sizeof(pend_prefix) - 1)) {
        const char *rest = req->path + sizeof(pend_prefix) - 1;
        const char *slash = strchr(rest, '/');
        if (!slash || strchr(slash + 1, '/')) {
            tailhttp_send_error(conn, 404, "Not found", NULL, false);
            return;
        }
        char id[65];
        size_t idlen = (size_t)(slash - rest);
        if (idlen == 0 || idlen >= sizeof(id)) {
            tailhttp_send_error(conn, 404, "Not found", NULL, false);
            return;
        }
        memcpy(id, rest, idlen);
        id[idlen] = '\0';
        bool approve = !strcmp(slash + 1, "approve");
        bool deny = !strcmp(slash + 1, "deny");
        if (!approve && !deny) {
            tailhttp_send_error(conn, 404, "Not found", NULL, false);
            return;
        }
        tr_jv_t *body = NULL;
        if (approve) {
            if (!parse_json_body(req, &body, false) ||
                !json_has_only_keys(body, NULL, 0)) {
                tr_json_free(body);
                tailhttp_send_error(conn, 400, "Invalid approval request.", NULL, false);
                return;
            }
        } else if (!parse_json_body(req, &body, true)) {
            tailhttp_send_error(conn, 400, "Bad request.", NULL, false);
            return;
        }
        pthread_mutex_lock(&h->mu);
        tr_auth_poll_locked(h);
        tr_auth_pending_t *p = find_pending_id_locked(h, id);
        int status = 0;
        char json[256] = {0};
        if (!p) {
            status = 404;
        } else if (p->decision != TR_AUTH_DECISION_PENDING) {
            status = 409;
            snprintf(json, sizeof(json), "{\"error\":\"Request already decided.\"}");
        } else if (deny) {
            decide_deny_locked(h, p);
            status = 200;
            strcpy(json, "{\"ok\":true}");
        } else {
            int rc = decide_pending_locked(h, p);
            if (rc == 0) {
                status = 200;
                snprintf(json, sizeof(json), "{\"ok\":true,\"deviceId\":\"%s\"}", p->device_id);
            } else if (rc == -2) {
                status = 409;
                strcpy(json, "{\"error\":\"Device limit reached.\",\"code\":\"device-limit\"}");
            } else {
                status = 500;
                strcpy(json, "{\"error\":\"Could not save the device.\"}");
            }
        }
        pthread_mutex_unlock(&h->mu);
        tr_json_free(body);
        if (status == 404) tailhttp_send_error(conn, 404, "Unknown approval request.", NULL, false);
        else tailhttp_send_json(conn, status, json, strlen(json), NULL);
        return;
    }
    if (post && !strcmp(req->path, "/api/access/devices")) {
        tr_jv_t *body = NULL;
        if (!parse_json_body(req, &body, false)) {
            tailhttp_send_error(conn, 400, "Expected JSON body {\"label\":\"...\",\"unattended\":true}.", NULL, false);
            return;
        }
        static const char *const allowed[] = {"label", "unattended", "secure"};
        const tr_jv_t *unatt = tr_jv_get(body, "unattended");
        const tr_jv_t *secure_v = tr_jv_get(body, "secure");
        char label[129];
        bool ok = json_has_only_keys(body, allowed, 3) &&
                  tr_jv_is_bool(unatt) && tr_jv_bool(unatt, false) &&
                  valid_label(tr_jv_get(body, "label"), sizeof(label) - 1, label, sizeof(label), false);
        bool secure_false = secure_v && tr_jv_is_bool(secure_v) && !tr_jv_bool(secure_v, false);
        if (ok && secure_v) ok = tr_jv_is_bool(secure_v) && tr_jv_bool(secure_v, false);
        tr_json_free(body);
        if (!ok) {
            const char *msg = "Expected JSON body {\"label\":\"...\",\"unattended\":true}.";
            if (secure_false) msg = "HTTPS is required for all remote devices.";
            tailhttp_send_error(conn, 400, msg, NULL, false);
            return;
        }
        char token[65], digest[65], id[65];
        if (!tr_host_generate_random_hex(token, 32) || !tr_auth_sha256_hex(token, digest)) {
            tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
            return;
        }
        int64_t now = tr_auth_now_sec();
        tr_auth_device_t dev;
        memset(&dev, 0, sizeof(dev));
        bool created = false;
        pthread_mutex_lock(&h->mu);
        tr_auth_poll_locked(h);
        if (tr_credential_count() >= TR_AUTH_MAX_DEVICES) {
            pthread_mutex_unlock(&h->mu);
            wipe(token, sizeof(token));
            tailhttp_send_json(conn, 409,
                               "{\"error\":\"Device limit reached.\",\"code\":\"device-limit\"}",
                               strlen("{\"error\":\"Device limit reached.\",\"code\":\"device-limit\"}"),
                               NULL);
            return;
        }
        for (int attempt = 0; attempt < 8; ++attempt) {
            if (!tr_host_generate_random_hex(id, 16)) break;
            if (!tr_credential_exists(id)) { created = true; break; }
        }
        if (created) {
            snprintf(dev.id, sizeof(dev.id), "%s", id);
            snprintf(dev.name, sizeof(dev.name), "%s", label);
            snprintf(dev.platform, sizeof(dev.platform), "automation");
            snprintf(dev.digest, sizeof(dev.digest), "%s", digest);
            snprintf(dev.cookie, sizeof(dev.cookie), "%s", digest);
            snprintf(dev.transport, sizeof(dev.transport), "unattended");
            dev.created_at = now;
            dev.last_seen = 0;
            dev.unattended = true;
            dev.secure = true;
            created = tr_credential_store_device(&dev);
        }
        pthread_mutex_unlock(&h->mu);
        wipe(digest, sizeof(digest));
        if (!created) {
            wipe(token, sizeof(token));
            tailhttp_send_error(conn, 500, "Could not save the device.", NULL, false);
            return;
        }
        tr_jb_t jb;
        tr_jb_init(&jb, 512);
        tr_jb_obj_begin(&jb);
        tr_jb_kv_bool(&jb, "ok", true);
        tr_jb_kv_obj_begin(&jb, "device");
        tr_jb_kv_str(&jb, "id", dev.id);
        tr_jb_kv_str(&jb, "name", dev.name);
        tr_jb_kv_str(&jb, "platform", dev.platform);
        tr_jb_kv_bool(&jb, "unattended", true);
        tr_jb_kv_bool(&jb, "secure", true);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)dev.created_at);
        tr_jb_obj_end(&jb);
        tr_jb_kv_obj_begin(&jb, "cookie");
        tr_jb_kv_str(&jb, "name", "tr_sess");
        tr_jb_kv_str(&jb, "value", token);
        tr_jb_kv_str(&jb, "attributes",
                     "Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure");
        tr_jb_obj_end(&jb);
        tr_jb_kv_obj_begin(&jb, "credential");
        tr_jb_kv_str(&jb, "id", dev.id);
        tr_jb_kv_str(&jb, "secret", token);
        tr_jb_obj_end(&jb);
        tr_jb_obj_end(&jb);
        size_t len = 0;
        char *json = tr_jb_take(&jb, &len);
        if (json) {
            tailhttp_send_json(conn, 201, json, len, "Referrer-Policy: no-referrer\r\n");
            wipe(json, len);
            free(json);
        } else {
            tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
        }
        wipe(token, sizeof(token));
        return;
    }
    static const char dev_prefix[] = "/api/access/devices/";
    if (!strncmp(req->path, dev_prefix, sizeof(dev_prefix) - 1)) {
        const char *rest = req->path + sizeof(dev_prefix) - 1;
        if (del && rest[0] && !strchr(rest, '/')) {
            admin_revoke(h, conn, rest);
            return;
        }
        static const char revoke_suffix[] = "/revoke";
        size_t rlen = strlen(rest);
        size_t slen = sizeof(revoke_suffix) - 1;
        if (post && rlen > slen && !strcmp(rest + rlen - slen, revoke_suffix)) {
            char id[65];
            size_t idlen = rlen - slen;
            if (idlen == 0 || idlen >= sizeof(id)) {
                tailhttp_send_error(conn, 404, "Unknown device.", NULL, false);
                return;
            }
            memcpy(id, rest, idlen);
            id[idlen] = '\0';
            tr_jv_t *body = NULL;
            if (!parse_json_body(req, &body, true)) {
                tailhttp_send_error(conn, 400, "Bad request.", NULL, false);
                return;
            }
            tr_json_free(body);
            admin_revoke(h, conn, id);
            return;
        }
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    tailhttp_send_error(conn, 405, "Method not allowed.", NULL, false);
}
