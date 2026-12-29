#include "tr_host_internal.h"
#include "tr_host_access.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#ifdef __linux__
#include <sys/random.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TR_ACCESS_LOGIN_MAX      128
#define TR_ACCESS_NAME_MAX       129
#define TR_ACCESS_PEER_MAX       256
#define TR_ACCESS_IP_MAX         64
#define TR_ACCESS_UA_MAX         256
#define TR_ACCESS_HASH_LEN       64
#define TR_ACCESS_TOKEN_HEX      (TR_LOCAL_KEY_BYTES * 2)
#define TR_ACCESS_PENDING_ID_BYTES 16
#define TR_ACCESS_DEVICE_ID_BYTES  16
#define TR_ACCESS_FILE_MAX_BYTES (512 * 1024)
#define TR_ACCESS_LAST_SEEN_PERSIST_SEC 60

typedef struct {
    bool active;
    bool denied;
    char id[TR_HOST_ACCESS_ID_MAX + 1];
    /* Pre-issued device credential: only its SHA-256 hash is kept here. The
     * browser holds the token in tr_device from the first pairing response;
     * approval activates this same hash in the device registry. */
    char token_hash[TR_ACCESS_HASH_LEN + 1];
    char device_id[TR_HOST_ACCESS_ID_MAX + 1];
    char pairing_code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1];
    char login[TR_ACCESS_LOGIN_MAX];
    char name[TR_ACCESS_NAME_MAX];
    char peer[TR_ACCESS_PEER_MAX];
    char ip[TR_ACCESS_IP_MAX];
    char user_agent[TR_ACCESS_UA_MAX];
    int64_t created_at;
    int64_t expires_at;
} access_pending_t;

typedef struct {
    bool active;
    bool unattended;
    char id[TR_HOST_ACCESS_ID_MAX + 1];
    char token_hash[TR_ACCESS_HASH_LEN + 1];
    char login[TR_ACCESS_LOGIN_MAX];
    char name[TR_ACCESS_NAME_MAX];
    char peer[TR_ACCESS_PEER_MAX];
    char ip[TR_ACCESS_IP_MAX];
    char user_agent[TR_ACCESS_UA_MAX];
    int64_t created_at;
    int64_t last_seen;
    int64_t last_seen_persisted;
} access_device_t;

/* Same-host Serve enrollment session. Memory-only; never persisted. The
 * browser-generated verifier is never stored: only its SHA-256 challenge is
 * retained after the same-UID loopback arm call. */
typedef struct {
    bool active;
    bool armed;
    char id[TR_HOST_ACCESS_ID_MAX + 1];
    char challenge[TR_ACCESS_HASH_LEN + 1];
    char device_id[TR_HOST_ACCESS_ID_MAX + 1];
    int64_t created_at;
    int64_t expires_at;
} access_enroll_t;

typedef struct {
    char ip[TR_ACCESS_IP_MAX];
    int64_t window_start;
    int count;
} access_rate_t;

struct tr_host_access {
    tr_host_t *host;
    pthread_mutex_t mu;
    access_pending_t pending[TR_HOST_ACCESS_MAX_PENDING];
    access_device_t devices[TR_HOST_ACCESS_MAX_DEVICES];
    access_rate_t rate[TR_HOST_ACCESS_RATE_TRACK];
    access_enroll_t enroll;
};

typedef struct {
    char login[TR_ACCESS_LOGIN_MAX];
    char name[TR_ACCESS_NAME_MAX];
    char peer[TR_ACCESS_PEER_MAX];
    char ip[TR_ACCESS_IP_MAX];
    char user_agent[TR_ACCESS_UA_MAX];
} access_identity_t;

static void access_secure_wipe(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

/* ------------------------------------------------------------------------- */
/* SHA-256 (self-contained; used for device token hashes)                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} access_sha256_t;

static const uint32_t access_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t access_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static void access_sha256_transform(access_sha256_t *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = access_rotr32(m[i - 15], 7) ^ access_rotr32(m[i - 15], 18) ^
                      (m[i - 15] >> 3);
        uint32_t s1 = access_rotr32(m[i - 2], 17) ^ access_rotr32(m[i - 2], 19) ^
                      (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t s1 = access_rotr32(e, 6) ^ access_rotr32(e, 11) ^ access_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + access_sha256_k[i] + m[i];
        uint32_t s0 = access_rotr32(a, 2) ^ access_rotr32(a, 13) ^ access_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void access_sha256_init(access_sha256_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static void access_sha256_update(access_sha256_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            access_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void access_sha256_final(access_sha256_t *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    if (i < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0;
        access_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    uint64_t bitlen = ctx->bitlen + (uint64_t)ctx->datalen * 8u;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)(bitlen >> (j * 8));
    }
    access_sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        hash[j * 4] = (uint8_t)(ctx->state[j] >> 24);
        hash[j * 4 + 1] = (uint8_t)(ctx->state[j] >> 16);
        hash[j * 4 + 2] = (uint8_t)(ctx->state[j] >> 8);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j]);
    }
}

bool tr_host_access_sha256_hex(const void *data, size_t len, char out[65]) {
    if (!out) return false;
    if (!data && len > 0) return false;
    access_sha256_t ctx;
    access_sha256_init(&ctx);
    if (len > 0) access_sha256_update(&ctx, (const uint8_t *)data, len);
    uint8_t hash[32];
    access_sha256_final(&ctx, hash);
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(hash); ++i) {
        out[i * 2] = hex[hash[i] >> 4];
        out[i * 2 + 1] = hex[hash[i] & 0x0F];
    }
    out[64] = '\0';
    access_secure_wipe(&ctx, sizeof(ctx));
    access_secure_wipe(hash, sizeof(hash));
    return true;
}

/* ------------------------------------------------------------------------- */
/* Helpers                                                                   */
/* ------------------------------------------------------------------------- */

static bool access_fill_random(uint8_t *buf, size_t len) {
    size_t got = 0;
#ifdef __linux__
    while (got < len) {
        ssize_t r = getrandom(buf + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && errno == ENOSYS) break;
        return false;
    }
    if (got == len) return true;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

static bool access_random_hex(char *out, size_t cap, size_t nbytes) {
    if (!out || nbytes == 0 || nbytes > 32 || cap < nbytes * 2 + 1) return false;
    uint8_t raw[32];
    if (!access_fill_random(raw, nbytes)) {
        out[0] = '\0';
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < nbytes; ++i) {
        out[i * 2] = hex[raw[i] >> 4];
        out[i * 2 + 1] = hex[raw[i] & 0x0F];
    }
    out[nbytes * 2] = '\0';
    access_secure_wipe(raw, sizeof(raw));
    return true;
}

/* Six uppercase letters from a CSPRNG, excluding I and O for legibility.
 * Rejection sampling keeps the alphabet uniform. This is a visual pairing
 * code only and is never used for authentication or lookup. */
static bool access_random_pairing_code(char *out, size_t cap) {
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const size_t alphabet_len = sizeof(alphabet) - 1;
    const size_t accept_limit = (256 / alphabet_len) * alphabet_len;
    if (!out || cap < TR_HOST_ACCESS_PAIRING_CODE_LEN + 1) return false;
    size_t got = 0;
    while (got < TR_HOST_ACCESS_PAIRING_CODE_LEN) {
        uint8_t raw[16];
        if (!access_fill_random(raw, sizeof(raw))) {
            access_secure_wipe(raw, sizeof(raw));
            out[0] = '\0';
            return false;
        }
        for (size_t i = 0; i < sizeof(raw) && got < TR_HOST_ACCESS_PAIRING_CODE_LEN; ++i) {
            if (raw[i] >= accept_limit) continue;
            out[got++] = alphabet[raw[i] % alphabet_len];
        }
        access_secure_wipe(raw, sizeof(raw));
    }
    out[TR_HOST_ACCESS_PAIRING_CODE_LEN] = '\0';
    return true;
}

static void access_copy_label(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src) return;
    size_t n = 0;
    bool last_space = false;
    for (const unsigned char *p = (const unsigned char *)src; *p && n + 1 < cap; ++p) {
        unsigned char c = *p;
        char out = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
        if (out == ' ') {
            if (n == 0 || last_space) continue;
            last_space = true;
        } else {
            last_space = false;
        }
        dst[n++] = out;
    }
    while (n > 0 && dst[n - 1] == ' ') n--;
    dst[n] = '\0';
}

/* Admin-supplied unattended labels are stored verbatim as UTF-8, with outer
 * ASCII spaces trimmed. Reject invalid UTF-8, NUL, and ASCII control chars
 * (CR/LF/TAB etc.), and enforce the 128-byte name cap. */
static bool access_label_valid(const char *src, size_t len, size_t *start_out,
                               size_t *len_out) {
    if (!src || len == 0) return false;
    size_t start = 0;
    size_t end = len;
    while (start < end && src[start] == ' ') start++;
    while (end > start && src[end - 1] == ' ') end--;
    if (start == end) return false;
    size_t n = end - start;
    if (n > 128) return false;
    size_t i = start;
    while (i < end) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) return false;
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
            return false;
        }
        if (i + need >= end) return false;
        for (size_t k = 1; k <= need; ++k) {
            unsigned char cc = (unsigned char)src[i + k];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (uint32_t)(cc & 0x3F);
        }
        if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
            (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }
        i += need + 1;
    }
    if (start_out) *start_out = start;
    if (len_out) *len_out = n;
    return true;
}

static void access_copy_utf8_label(char *dst, size_t cap, const char *src, size_t start,
                                   size_t len) {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src || len == 0 || len + 1 > cap) return;
    memcpy(dst, src + start, len);
    dst[len] = '\0';
}

static bool access_is_hex_string(const char *s, size_t len) {
    if (!s || strlen(s) != len) return false;
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool access_is_valid_id(const char *s) {
    if (!s || !s[0]) return false;
    size_t len = strlen(s);
    if (len > TR_HOST_ACCESS_ID_MAX) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

/* Validate that a Serve origin is a plain https:// authority with no path,
 * query, fragment, quotes, or whitespace. It is embedded in the enrollment
 * page and compared against the exchange Origin header. */
static bool access_serve_origin_valid(const char *url) {
    if (!url || strncmp(url, "https://", 8) != 0) return false;
    size_t len = strlen(url);
    if (len < 10 || len >= 320) return false;
    for (const unsigned char *p = (const unsigned char *)(url + 8); *p; ++p) {
        unsigned char c = *p;
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') || c == '.' || c == '-' ||
                  c == ':' || c == '[' || c == ']';
        if (!ok) return false;
    }
    return true;
}

static uint16_t access_bound_port(const tr_host_t *host) {
    if (!host) return 0;
    return host->http ? tailhttp_port(host->http) : host->cfg.port;
}

static void access_build_loopback_origin(uint16_t port, char *out, size_t cap) {
    if (!out || cap == 0) return;
    snprintf(out, cap, "http://127.0.0.1:%u", (unsigned)port);
}

/* Snapshot the current Serve origin only when the host is actually publishing
 * that exact https URL. Returns false when Tailscale Serve is unavailable or
 * the host has fallen back to its loopback URL. */
static bool access_serve_origin_snapshot(tr_host_t *host, char *out, size_t cap) {
    if (!host) return false;
    char ts_url[320] = {0};
    char public_url[320] = {0};
    pthread_mutex_lock(&host->mu);
    snprintf(ts_url, sizeof(ts_url), "%s", host->ts.url);
    snprintf(public_url, sizeof(public_url), "%s", host->url);
    pthread_mutex_unlock(&host->mu);
    if (!access_serve_origin_valid(ts_url)) return false;
    if (strncmp(public_url, "https://", 8) != 0 || strcmp(public_url, ts_url) != 0) {
        return false;
    }
    if (out && cap > 0) snprintf(out, cap, "%s", ts_url);
    return true;
}

static bool access_content_type_is(const tailhttp_req_t *req, const char *prefix) {
    if (!req || !prefix) return false;
    const char *ct = tailhttp_header(req, "Content-Type");
    if (!ct || !ct[0]) return false;
    size_t n = strlen(prefix);
    if (strncasecmp(ct, prefix, n) != 0) return false;
    char next = ct[n];
    return next == '\0' || next == ';' || next == ' ' || next == '\t';
}

/* Extract one field from an application/x-www-form-urlencoded body. Values are
 * strict lowercase hex and keys are fixed ASCII; percent-decoding is
 * intentionally not performed. Returns 1 when found once, 0 when absent, -1
 * for malformed input, duplicate names, or an oversized value. */
static int access_form_extract(const char *body, size_t len, const char *name,
                               char *out, size_t cap) {
    if (!body || !name || !out || cap == 0 || !name[0]) return -1;
    size_t nlen = strlen(name);
    int found = 0;
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && body[i] != '&') i++;
        size_t end = i;
        if (i < len) i++;
        if (end == start) return -1;
        size_t eq = start;
        while (eq < end && body[eq] != '=') eq++;
        if (eq == end) return -1;
        size_t klen = eq - start;
        if (klen == nlen && memcmp(body + start, name, nlen) == 0) {
            if (++found > 1) return -1;
            size_t vlen = end - (eq + 1);
            if (vlen + 1 > cap) return -1;
            memcpy(out, body + eq + 1, vlen);
            out[vlen] = '\0';
        }
    }
    return found;
}

static int64_t access_now_sec(void) {
    time_t t = time(NULL);
    return t > 0 ? (int64_t)t : 0;
}

static void access_extract_xff_last_ip(const tailhttp_req_t *req, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    const char *xff = tailhttp_header(req, "X-Forwarded-For");
    if (!xff || !xff[0]) return;
    const char *last = strrchr(xff, ',');
    const char *p = last ? last + 1 : xff;
    while (*p == ' ' || *p == '\t') p++;
    snprintf(out, cap, "%s", p);
    size_t l = strlen(out);
    while (l > 0 && (out[l - 1] == ' ' || out[l - 1] == '\t')) out[--l] = '\0';
}

static void access_caller_ip(const tr_host_t *host, const tailhttp_req_t *req,
                             bool is_direct_req, char *out, size_t cap) {
    if (!out || cap == 0) return;
    char xff[TR_ACCESS_IP_MAX];
    /* X-Forwarded-For is only meaningful for the trusted Tailscale Serve
     * proxy. On the Direct Network listener it is client-controlled and must
     * never affect identity, rates, or self-source checks. */
    if (!is_direct_req && !host->cfg.direct_mode) {
        access_extract_xff_last_ip(req, xff, sizeof(xff));
        if (xff[0]) {
            access_copy_label(out, cap, xff);
            return;
        }
    }
    access_copy_label(out, cap, req->peer_ip);
}

static void access_resolve_peer(const tr_host_t *host, const char *caller_ip,
                                char *out, size_t cap) {
    if (!out || cap == 0) return;
    char peer[TR_ACCESS_PEER_MAX];
    snprintf(peer, sizeof(peer), "%s", caller_ip ? caller_ip : "");
    pthread_mutex_lock((pthread_mutex_t *)&host->mu);
    if (host->ts.peers) {
        for (size_t i = 0; i < host->ts.peer_count; ++i) {
            const tr_ts_peer_t *p = &host->ts.peers[i];
            bool ip_match = (p->ipv4[0] && caller_ip && strcmp(p->ipv4, caller_ip) == 0) ||
                            (p->ipv6[0] && caller_ip && strcmp(p->ipv6, caller_ip) == 0);
            if (ip_match && (p->dns[0] || p->hostname[0])) {
                snprintf(peer, sizeof(peer), "%s", p->dns[0] ? p->dns : p->hostname);
                break;
            }
        }
    }
    pthread_mutex_unlock((pthread_mutex_t *)&host->mu);
    access_copy_label(out, cap, peer);
}

static void access_build_identity(const tr_host_t *host, const tailhttp_req_t *req,
                                  bool is_direct_req, access_identity_t *id) {
    memset(id, 0, sizeof(*id));
    char ip[TR_ACCESS_IP_MAX];
    access_caller_ip(host, req, is_direct_req, ip, sizeof(ip));
    snprintf(id->ip, sizeof(id->ip), "%s", ip);
    if (is_direct_req) {
        /* LAN / VPN peers have no Tailscale identity; never trust the
         * Tailscale-User-* headers or a hostname lookup on this path. */
        snprintf(id->peer, sizeof(id->peer), "%s", ip);
    } else {
        access_resolve_peer(host, ip, id->peer, sizeof(id->peer));
        access_copy_label(id->login, sizeof(id->login),
                          tailhttp_header(req, "Tailscale-User-Login"));
        access_copy_label(id->name, sizeof(id->name),
                          tailhttp_header(req, "Tailscale-User-Name"));
    }
    access_copy_label(id->user_agent, sizeof(id->user_agent),
                      tailhttp_header(req, "User-Agent"));
}

/* ------------------------------------------------------------------------- */
/* Self-source detection                                                     */
/* ------------------------------------------------------------------------- */

/* The trusted Tailscale Serve proxy is reachable from the node itself, so a
 * co-resident user could otherwise present the node's own tailnet address in
 * X-Forwarded-For and be treated as the owner's identity. Compare the Serve
 * caller with every current node address: the Tailscale status snapshot plus
 * live interface addresses restricted to the Tailscale ranges. If no
 * trustworthy set can be assembled, callers must fail closed. */

#define TR_ACCESS_SELF_IP_MAX 32

typedef struct {
    char ips[TR_ACCESS_SELF_IP_MAX][64];
    size_t count;
    /* Set when the node has more Tailscale addresses than the set can hold.
     * A truncated set is not trustworthy, so callers fail closed rather than
     * silently allow an address that was dropped. */
    bool overflow;
} access_self_ip_set_t;

/* Must stay in sync with the trusted-Serve range check in tr_host_http.c:
 * 100.64.0.0/10 and fd7a:115c:a1e0::/48. */
static bool access_is_tailnet_ip(const char *ip) {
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

static bool access_self_ip_equal(const char *a, const char *b) {
    if (!a || !b) return false;
    struct in_addr a4, b4;
    if (inet_pton(AF_INET, a, &a4) == 1 && inet_pton(AF_INET, b, &b4) == 1) {
        return a4.s_addr == b4.s_addr;
    }
    struct in6_addr a6, b6;
    if (inet_pton(AF_INET6, a, &a6) == 1 && inet_pton(AF_INET6, b, &b6) == 1) {
        return memcmp(&a6, &b6, sizeof(a6)) == 0;
    }
    return false;
}

static void access_self_ip_set_add(access_self_ip_set_t *set, const char *ip) {
    if (!set || !ip || !ip[0]) return;
    if (!access_is_tailnet_ip(ip)) return;
    for (size_t i = 0; i < set->count; ++i) {
        if (access_self_ip_equal(set->ips[i], ip)) return;
    }
    if (set->count >= TR_ACCESS_SELF_IP_MAX) {
        set->overflow = true;
        return;
    }
    snprintf(set->ips[set->count], sizeof(set->ips[set->count]), "%s", ip);
    set->count++;
}

#ifdef TAILREMOTE_ACCESS_TEST_HOOKS
static bool g_self_live_override;
static bool g_self_live_ok;
static char g_self_live_ips[TR_ACCESS_SELF_IP_MAX][64];
static size_t g_self_live_count;
static bool g_self_live_overflow;
#endif

static bool access_self_live_ips_add(access_self_ip_set_t *set) {
#ifdef TAILREMOTE_ACCESS_TEST_HOOKS
    if (g_self_live_override) {
        if (!g_self_live_ok) return false;
        for (size_t i = 0; i < g_self_live_count; ++i) {
            access_self_ip_set_add(set, g_self_live_ips[i]);
        }
        if (g_self_live_overflow) set->overflow = true;
        return true;
    }
#endif

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return false;
    for (struct ifaddrs *ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        int family = ifa->ifa_addr->sa_family;
        const void *addr = NULL;
        if (family == AF_INET) {
            addr = &((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
        } else if (family == AF_INET6) {
            addr = &((const struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
        } else {
            continue;
        }
        char ip[64];
        if (!inet_ntop(family, addr, ip, sizeof(ip))) continue;
        access_self_ip_set_add(set, ip);
    }
    freeifaddrs(ifaddr);
    return true;
}

static bool access_self_ip_set_collect(const tr_host_t *host, access_self_ip_set_t *set) {
    if (!host || !set) return false;
    memset(set, 0, sizeof(*set));

    char status_v4[64] = {0};
    char status_v6[64] = {0};
    pthread_mutex_lock((pthread_mutex_t *)&host->mu);
    snprintf(status_v4, sizeof(status_v4), "%s", host->ts.ipv4);
    snprintf(status_v6, sizeof(status_v6), "%s", host->ts.ipv6);
    pthread_mutex_unlock((pthread_mutex_t *)&host->mu);
    access_self_ip_set_add(set, status_v4);
    access_self_ip_set_add(set, status_v6);

    /* Live interface enumeration is required even when the status snapshot
     * already has addresses: an unavailable interface list cannot prove the
     * caller is not the node itself (fail closed). */
    if (!access_self_live_ips_add(set)) return false;
    return !set->overflow;
}

bool tr_host_access_self_source(tr_host_t *host, const tailhttp_req_t *req,
                                bool is_direct_req, bool *self_out) {
    if (self_out) *self_out = false;
    if (!host || !req) return false;
    /* The self-Serve guard exists because a co-resident user can reach this
     * node's own Serve URL. Direct Network requests arrive on a different
     * listener with no Serve proxy and no tailnet identity, so they never
     * consult the Serve self-IP set. */
    if (is_direct_req) return true;

    access_self_ip_set_t set;
    if (!access_self_ip_set_collect(host, &set)) return false;
    if (set.count == 0) return false;

    char caller[TR_ACCESS_IP_MAX];
    access_caller_ip(host, req, is_direct_req, caller, sizeof(caller));
    /* An empty caller address cannot be compared with the node's addresses.
     * Fail closed instead of treating an unknown source as "not self". */
    if (!caller[0]) return false;
    for (size_t i = 0; i < set.count; ++i) {
        if (access_self_ip_equal(caller, set.ips[i])) {
            if (self_out) *self_out = true;
            return true;
        }
    }
    return true;
}

/* Pulls the pre-issued durable tr_device token from the request and hashes it.
 * The plaintext token is wiped as soon as the caller-supplied hash is built. */
static bool access_request_token_hash(const tailhttp_req_t *req, char hash[65],
                                      bool *has_cookie) {
    if (has_cookie) *has_cookie = false;
    if (hash) hash[0] = '\0';
    if (!req || !hash) return false;
    char token[TR_ACCESS_TOKEN_HEX + 1] = {0};
    bool present = tailhttp_cookie(req, TR_HOST_ACCESS_DEVICE_COOKIE, token, sizeof(token));
    if (!present || !token[0]) {
        access_secure_wipe(token, sizeof(token));
        return false;
    }
    if (has_cookie) *has_cookie = true;
    bool ok = tr_host_access_sha256_hex(token, strlen(token), hash);
    access_secure_wipe(token, sizeof(token));
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Registry persistence                                                      */
/* ------------------------------------------------------------------------- */

static access_pending_t *access_find_pending_by_id_locked(struct tr_host_access *a, const char *id) {
    if (!a || !id || !id[0]) return NULL;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        if (a->pending[i].active && strcmp(a->pending[i].id, id) == 0) return &a->pending[i];
    }
    return NULL;
}

static access_device_t *access_find_device_by_id_locked(struct tr_host_access *a, const char *id) {
    if (!a || !id || !id[0]) return NULL;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        if (a->devices[i].active && strcmp(a->devices[i].id, id) == 0) return &a->devices[i];
    }
    return NULL;
}

static access_device_t *access_find_device_by_token_hash_locked(struct tr_host_access *a,
                                                                const char *hash) {
    if (!a || !hash || !hash[0]) return NULL;
    access_device_t *found = NULL;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        access_device_t *d = &a->devices[i];
        if (!d->active) continue;
        if (tailhttp_const_time_eq(d->token_hash, hash)) found = d;
    }
    return found;
}

static int access_count_devices_locked(const struct tr_host_access *a) {
    int count = 0;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        if (a->devices[i].active) count++;
    }
    return count;
}

static int access_alloc_device_slot_locked(struct tr_host_access *a) {
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        if (!a->devices[i].active) return i;
    }
    return -1;
}

static void access_drop_device_locked(access_device_t *d) {
    if (!d) return;
    access_secure_wipe(d->token_hash, sizeof(d->token_hash));
    memset(d, 0, sizeof(*d));
}

static void access_drop_pending_locked(access_pending_t *p) {
    if (!p) return;
    access_secure_wipe(p->token_hash, sizeof(p->token_hash));
    memset(p, 0, sizeof(*p));
}

static void access_drop_enroll_locked(access_enroll_t *e) {
    if (!e) return;
    access_secure_wipe(e->challenge, sizeof(e->challenge));
    memset(e, 0, sizeof(*e));
}

static bool access_load(struct tr_host_access *a) {
    char path[PATH_MAX];
    if (!tr_settings_access_path(path, sizeof(path))) return false;
    /* A registry load must not follow an attacker-controlled or symlinked
     * parent directory, even when the final file has 0600 ownership. */
    if (!tr_settings_verify_parent_dir(path)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 || st.st_size <= 0 ||
        st.st_size > TR_ACCESS_FILE_MAX_BYTES) {
        close(fd);
        return false;
    }
    char *buf = (char *)malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        return false;
    }
    size_t n = 0;
    while (n < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + n, (size_t)st.st_size - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (n == 0) {
        free(buf);
        return false;
    }
    buf[n] = '\0';
    tr_jv_t *root = tr_json_parse(buf, n);
    free(buf);
    if (!tr_jv_is_obj(root)) {
        tr_json_free(root);
        return false;
    }
    const tr_jv_t *devices = tr_jv_get(root, "devices");
    if (tr_jv_is_arr(devices)) {
        size_t count = tr_jv_len(devices);
        for (size_t i = 0; i < count; ++i) {
            const tr_jv_t *item = tr_jv_at(devices, i);
            if (!tr_jv_is_obj(item)) continue;
            const char *id = tr_jv_str(tr_jv_get(item, "id"), "");
            const char *hash = tr_jv_str(tr_jv_get(item, "tokenHash"), "");
            if (!access_is_valid_id(id) || !access_is_hex_string(hash, TR_ACCESS_HASH_LEN)) {
                continue;
            }
            if (access_find_device_by_id_locked(a, id)) continue;
            int slot = access_alloc_device_slot_locked(a);
            if (slot < 0) break;
            access_device_t *d = &a->devices[slot];
            memset(d, 0, sizeof(*d));
            d->active = true;
            d->unattended = tr_jv_bool(tr_jv_get(item, "unattended"), false);
            snprintf(d->id, sizeof(d->id), "%s", id);
            snprintf(d->token_hash, sizeof(d->token_hash), "%s", hash);
            access_copy_label(d->login, sizeof(d->login), tr_jv_str(tr_jv_get(item, "login"), ""));
            const tr_jv_t *name_v = tr_jv_get(item, "name");
            if (d->unattended && tr_jv_is_str(name_v) && name_v->u.str.s) {
                size_t ls = 0, ln = 0;
                if (name_v->u.str.len && name_v->u.str.len < TR_ACCESS_NAME_MAX &&
                    access_label_valid(name_v->u.str.s, name_v->u.str.len, &ls, &ln)) {
                    access_copy_utf8_label(d->name, sizeof(d->name), name_v->u.str.s, ls, ln);
                } else {
                    access_copy_label(d->name, sizeof(d->name),
                                      tr_jv_str(name_v, ""));
                }
            } else {
                access_copy_label(d->name, sizeof(d->name), tr_jv_str(name_v, ""));
            }
            access_copy_label(d->peer, sizeof(d->peer), tr_jv_str(tr_jv_get(item, "peer"), ""));
            access_copy_label(d->ip, sizeof(d->ip), tr_jv_str(tr_jv_get(item, "ip"), ""));
            access_copy_label(d->user_agent, sizeof(d->user_agent),
                              tr_jv_str(tr_jv_get(item, "userAgent"), ""));
            int64_t created = tr_jv_i64(tr_jv_get(item, "createdAt"), 0);
            const tr_jv_t *last_v = tr_jv_get(item, "lastSeen");
            int64_t last_seen = tr_jv_is_num(last_v) ? tr_jv_i64(last_v, 0)
                                                     : (d->unattended ? 0 : created);
            if (created <= 0) created = access_now_sec();
            if (!d->unattended && last_seen <= 0) last_seen = created;
            if (last_seen < 0) last_seen = 0;
            d->created_at = created;
            d->last_seen = last_seen;
            d->last_seen_persisted = last_seen;
        }
    }
    tr_json_free(root);
    return true;
}

static bool access_save_locked(struct tr_host_access *a) {
    char path[PATH_MAX];
    if (!tr_settings_access_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;

    tr_jb_t jb;
    tr_jb_init(&jb, 1024);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_int(&jb, "version", 1);
    tr_jb_kv_arr_begin(&jb, "devices");
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        const access_device_t *d = &a->devices[i];
        if (!d->active) continue;
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", d->id);
        tr_jb_kv_str(&jb, "tokenHash", d->token_hash);
        tr_jb_kv_str(&jb, "login", d->login);
        tr_jb_kv_str(&jb, "name", d->name);
        tr_jb_kv_str(&jb, "peer", d->peer);
        tr_jb_kv_str(&jb, "ip", d->ip);
        tr_jb_kv_str(&jb, "userAgent", d->user_agent);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)d->created_at);
        tr_jb_kv_uint(&jb, "lastSeen", (uint64_t)d->last_seen);
        if (d->unattended) tr_jb_kv_bool(&jb, "unattended", true);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    bool ok = json && tr_settings_write_atomic_0600(path, json, len);
    free(json);
    tr_settings_lock_release(lock_fd);
    return ok;
}

/* Register a device and persist the registry. Returns 0 on success, -1 when
 * the device table is full, and -2 for invalid input or a persistence failure.
 * Only the token hash is stored; the caller keeps the plaintext token long
 * enough to emit the HttpOnly cookie. */
static int access_register_device_locked(struct tr_host_access *a, const char *id,
                                         const char *token_hash, const char *login,
                                         const char *name, const char *peer, const char *ip,
                                         const char *user_agent, bool unattended,
                                         int64_t created_at, int64_t last_seen, int64_t now) {
    if (!a || !access_is_valid_id(id) ||
        !access_is_hex_string(token_hash, TR_ACCESS_HASH_LEN) ||
        access_find_device_by_id_locked(a, id) ||
        access_find_device_by_token_hash_locked(a, token_hash)) {
        return -2;
    }
    size_t label_start = 0, label_len = 0;
    if (unattended &&
        (!name || !access_label_valid(name, strlen(name), &label_start, &label_len))) {
        return -2;
    }
    int slot = access_alloc_device_slot_locked(a);
    if (slot < 0) return -1;
    access_device_t *d = &a->devices[slot];
    memset(d, 0, sizeof(*d));
    d->active = true;
    d->unattended = unattended;
    snprintf(d->id, sizeof(d->id), "%s", id);
    snprintf(d->token_hash, sizeof(d->token_hash), "%s", token_hash);
    access_copy_label(d->login, sizeof(d->login), login);
    if (unattended) {
        access_copy_utf8_label(d->name, sizeof(d->name), name, label_start, label_len);
    } else {
        access_copy_label(d->name, sizeof(d->name), name);
    }
    access_copy_label(d->peer, sizeof(d->peer), peer);
    access_copy_label(d->ip, sizeof(d->ip), ip);
    access_copy_label(d->user_agent, sizeof(d->user_agent), user_agent);
    d->created_at = created_at > 0 ? created_at : now;
    d->last_seen = last_seen > 0 ? last_seen : 0;
    d->last_seen_persisted = d->last_seen;
    if (!access_save_locked(a)) {
        access_drop_device_locked(d);
        return -2;
    }
    return 0;
}

static void access_prune_locked(struct tr_host_access *a, int64_t now) {
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        access_pending_t *p = &a->pending[i];
        if (!p->active) continue;
        if (now > p->expires_at) {
            access_drop_pending_locked(p);
        }
    }
    if (a->enroll.active && now > a->enroll.expires_at) {
        access_drop_enroll_locked(&a->enroll);
    }
}

/* ------------------------------------------------------------------------- */
/* Pending request bookkeeping                                               */
/* ------------------------------------------------------------------------- */

static int access_find_pending_by_token_hash_locked(struct tr_host_access *a, const char *hash) {
    if (!a || !hash || !hash[0]) return -1;
    int found = -1;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        access_pending_t *p = &a->pending[i];
        if (!p->active) continue;
        if (tailhttp_const_time_eq(p->token_hash, hash)) found = i;
    }
    return found;
}

static bool access_device_id_in_use_locked(const struct tr_host_access *a, const char *id) {
    if (!id || !id[0]) return true;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        if (a->devices[i].active && strcmp(a->devices[i].id, id) == 0) return true;
    }
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        if (a->pending[i].active && strcmp(a->pending[i].device_id, id) == 0) return true;
    }
    return false;
}

static bool access_pairing_code_in_use_locked(const struct tr_host_access *a, const char *code) {
    if (!code || !code[0]) return true;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        if (a->pending[i].active && strcmp(a->pending[i].pairing_code, code) == 0) return true;
    }
    return false;
}

/* Retry code generation on collision with any active pending request (including
 * a denied tombstone still awaiting its browser poll). */
static bool access_generate_unique_pairing_code_locked(const struct tr_host_access *a,
                                                       char *out, size_t cap) {
    if (!out || cap < TR_HOST_ACCESS_PAIRING_CODE_LEN + 1) return false;
    for (int attempt = 0; attempt < 32; ++attempt) {
        if (!access_random_pairing_code(out, cap)) {
            out[0] = '\0';
            return false;
        }
        if (!access_pairing_code_in_use_locked(a, out)) return true;
    }
    out[0] = '\0';
    return false;
}

static int access_alloc_pending_slot_locked(struct tr_host_access *a) {
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        if (!a->pending[i].active) return i;
    }
    int oldest_denied = -1;
    int64_t oldest_created = INT64_MAX;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        access_pending_t *p = &a->pending[i];
        if (p->active && p->denied && p->created_at < oldest_created) {
            oldest_created = p->created_at;
            oldest_denied = i;
        }
    }
    if (oldest_denied >= 0) {
        access_drop_pending_locked(&a->pending[oldest_denied]);
        return oldest_denied;
    }
    return -1;
}

/* Create a pending request for a first-time browser. Caller holds a->mu and
 * has already checked the global/per-IP/rate limits. The pre-issued durable
 * device token is written to out_token so the caller can set it as a cookie;
 * only its SHA-256 hash is retained in memory. Returns 0 on success, -1 when
 * no pending slot is available, -2 on CSPRNG failure. */
static int access_create_pending_locked(struct tr_host_access *a, const access_identity_t *id,
                                        int64_t now, char *out_token, size_t token_cap,
                                        char *out_code, size_t code_cap) {
    if (!a || !id || !out_token || !out_code || token_cap < TR_ACCESS_TOKEN_HEX + 1 ||
        code_cap < TR_HOST_ACCESS_PAIRING_CODE_LEN + 1) {
        return -2;
    }
    int slot = access_alloc_pending_slot_locked(a);
    if (slot < 0) return -1;

    char new_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    char new_device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    char new_hash[TR_ACCESS_HASH_LEN + 1] = {0};
    char new_code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    bool device_id_ok = false;
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (!access_random_hex(new_device_id, sizeof(new_device_id),
                               TR_ACCESS_DEVICE_ID_BYTES)) {
            break;
        }
        if (!access_device_id_in_use_locked(a, new_device_id)) {
            device_id_ok = true;
            break;
        }
    }
    bool ok = device_id_ok &&
              access_random_hex(new_id, sizeof(new_id), TR_ACCESS_PENDING_ID_BYTES) &&
              access_random_hex(out_token, token_cap, TR_LOCAL_KEY_BYTES) &&
              tr_host_access_sha256_hex(out_token, strlen(out_token), new_hash) &&
              access_generate_unique_pairing_code_locked(a, new_code, sizeof(new_code));
    if (!ok) {
        access_secure_wipe(out_token, token_cap);
        access_secure_wipe(new_hash, sizeof(new_hash));
        return -2;
    }

    access_pending_t *p = &a->pending[slot];
    memset(p, 0, sizeof(*p));
    p->active = true;
    snprintf(p->id, sizeof(p->id), "%s", new_id);
    snprintf(p->token_hash, sizeof(p->token_hash), "%s", new_hash);
    snprintf(p->device_id, sizeof(p->device_id), "%s", new_device_id);
    snprintf(p->pairing_code, sizeof(p->pairing_code), "%s", new_code);
    snprintf(p->login, sizeof(p->login), "%s", id->login);
    snprintf(p->name, sizeof(p->name), "%s", id->name);
    snprintf(p->peer, sizeof(p->peer), "%s", id->peer);
    snprintf(p->ip, sizeof(p->ip), "%s", id->ip);
    snprintf(p->user_agent, sizeof(p->user_agent), "%s", id->user_agent);
    p->created_at = now;
    p->expires_at = now + TR_HOST_ACCESS_PENDING_TTL_SEC;
    snprintf(out_code, code_cap, "%s", p->pairing_code);
    access_secure_wipe(new_hash, sizeof(new_hash));
    access_secure_wipe(new_code, sizeof(new_code));
    return 0;
}

static int access_count_pending_locked(const struct tr_host_access *a) {
    int count = 0;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        if (a->pending[i].active && !a->pending[i].denied) count++;
    }
    return count;
}

static int access_count_pending_for_ip_locked(const struct tr_host_access *a, const char *ip) {
    int count = 0;
    if (!ip || !ip[0]) return 0;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        const access_pending_t *p = &a->pending[i];
        if (p->active && !p->denied && strcmp(p->ip, ip) == 0) count++;
    }
    return count;
}

static bool access_rate_allow_locked(struct tr_host_access *a, const char *ip, int64_t now) {
    int slot = -1;
    int oldest = 0;
    int64_t oldest_start = INT64_MAX;
    for (int i = 0; i < TR_HOST_ACCESS_RATE_TRACK; ++i) {
        access_rate_t *r = &a->rate[i];
        if (r->ip[0] && now - r->window_start < TR_HOST_ACCESS_PENDING_RATE_WINDOW_SEC) {
            if (strcmp(r->ip, ip) == 0) {
                slot = i;
                break;
            }
            if (r->window_start < oldest_start) {
                oldest_start = r->window_start;
                oldest = i;
            }
        } else if (slot < 0) {
            slot = i;
        }
    }
    if (slot < 0) slot = oldest;
    access_rate_t *r = &a->rate[slot];
    if (!r->ip[0] || strcmp(r->ip, ip) != 0 ||
        now - r->window_start >= TR_HOST_ACCESS_PENDING_RATE_WINDOW_SEC) {
        snprintf(r->ip, sizeof(r->ip), "%s", ip);
        r->window_start = now;
        r->count = 0;
    }
    if (r->count >= TR_HOST_ACCESS_PENDING_RATE_MAX) return false;
    r->count++;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Static response assets                                                    */
/* ------------------------------------------------------------------------- */

/* Serve and the Direct Network listener are both HTTPS (loopback admin and
 * local enrollment use the local key instead of a device cookie), so every
 * device cookie is Secure. Callers must never add Domain. */
static const char *access_cookie_attrs(bool is_direct_req) {
    (void)is_direct_req;
    return "; HttpOnly; Secure; SameSite=Lax; Path=/";
}

static const char access_wait_page[] =
    "<!doctype html>\n"
    "<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
    "<title>TailRemote - Device approval</title>\n"
    "<style>\n"
    "body{margin:0;background:#0f1115;color:#e7e9ee;font:16px/1.5 system-ui,sans-serif;"
    "display:flex;min-height:100vh;align-items:center;justify-content:center}\n"
    "main{max-width:34rem;padding:2rem;text-align:center}\n"
    "h1{font-size:1.35rem;margin:0 0 1rem}\n"
    "p{margin:.6rem 0;color:#b9bfcc}\n"
    "#msg{color:#e7e9ee}\n"
    "</style></head>\n"
    "<body><main>\n"
    "<h1>Device approval required</h1>\n"
    "<p id=\"msg\">Waiting for this device to be approved on the host...</p>\n"
    "<p>Pairing code: <strong id=\"pairing-code\">__PAIRING_CODE__</strong></p>\n"
    "<p>Compare this code with the request shown in TailRemote Hub.</p>\n"
    "<p>Open TailRemote Hub on the host and approve this request from the Access tab.</p>\n"
    "</main>\n"
    "<script>\n"
    "(function(){\n"
    "  var msg=document.getElementById('msg');\n"
    "  var pairingCode=document.getElementById('pairing-code');\n"
    "  function poll(){\n"
    "    fetch('/api/access/claim',{credentials:'same-origin',cache:'no-store'})\n"
    "      .then(function(r){return r.json().catch(function(){return {};});})\n"
    "      .then(function(j){\n"
    "        var s=j&&j.state;\n"
    "        if(j&&j.code&&pairingCode){pairingCode.textContent=j.code;}\n"
    "        if(s==='approved'){window.location.reload();return;}\n"
    "        if(s==='denied'){msg.textContent='Access denied. This request was rejected on the host.';return;}\n"
    "        if(s==='expired'){window.location.reload();return;}\n"
    "        if(s==='missing'){msg.textContent='Approval session expired. Reload this page to request access again.';return;}\n"
    "        setTimeout(poll,2000);\n"
    "      })\n"
    "      .catch(function(){setTimeout(poll,3000);});\n"
    "  }\n"
    "  setTimeout(poll,1000);\n"
    "})();\n"
    "</script>\n"
    "</body></html>\n";

#define TR_ACCESS_PAIRING_PLACEHOLDER "__PAIRING_CODE__"

static bool access_render_wait_page(char *out, size_t cap, const char *code) {
    if (!out || cap == 0 || !code) return false;
    const char *placeholder = strstr(access_wait_page, TR_ACCESS_PAIRING_PLACEHOLDER);
    if (!placeholder) return false;
    size_t prefix_len = (size_t)(placeholder - access_wait_page);
    size_t suffix_offset = prefix_len + strlen(TR_ACCESS_PAIRING_PLACEHOLDER);
    size_t code_len = strlen(code);
    size_t suffix_len = strlen(access_wait_page + suffix_offset);
    size_t total = prefix_len + code_len + suffix_len;
    if (total + 1 > cap) return false;
    memcpy(out, access_wait_page, prefix_len);
    memcpy(out + prefix_len, code, code_len);
    memcpy(out + prefix_len + code_len, access_wait_page + suffix_offset, suffix_len);
    out[total] = '\0';
    return true;
}

static const char access_rate_page[] =
    "<!doctype html>\n"
    "<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
    "<title>TailRemote - Device approval</title></head>\n"
    "<body><main><h1>Too many approval requests</h1>\n"
    "<p>Try again in a minute.</p></main></body></html>\n";

static int access_send_json_no_store(tailhttp_conn_t *conn, int status, const char *json,
                                     size_t len, const char *extra_headers) {
    char combined[2048];
    int n = snprintf(combined, sizeof(combined), "Cache-Control: no-store\r\n%s",
                     extra_headers ? extra_headers : "");
    if (n <= 0 || (size_t)n >= sizeof(combined)) return -1;
    return tailhttp_send_bytes(conn, status, "application/json; charset=utf-8",
                               json ? json : "{}", json ? len : 2, combined);
}

static void access_send_auth_required(tailhttp_conn_t *conn, bool stale_cookie,
                                      bool is_direct_req) {
    static const char body[] =
        "{\"error\":\"Device approval required.\",\"authRequired\":true,"
        "\"approvalRequired\":true}";
    char extra[256];
    if (stale_cookie) {
        snprintf(extra, sizeof(extra),
                 "Referrer-Policy: no-referrer\r\n"
                 "Set-Cookie: " TR_HOST_ACCESS_DEVICE_COOKIE "=%s; Max-Age=0\r\n",
                 access_cookie_attrs(is_direct_req));
    } else {
        snprintf(extra, sizeof(extra), "Referrer-Policy: no-referrer\r\n");
    }
    access_send_json_no_store(conn, 401, body, sizeof(body) - 1, extra);
}

static void access_send_claim_state(tailhttp_conn_t *conn, int status,
                                    const char *state, const char *extra) {
    char body[64];
    int n = snprintf(body, sizeof(body), "{\"state\":\"%s\"}", state);
    if (n <= 0 || (size_t)n >= sizeof(body)) return;
    access_send_json_no_store(conn, status, body, (size_t)n, extra);
}

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

bool tr_host_access_init(tr_host_t *host) {
    if (!host) return false;
    if (host->access) return true;
    struct tr_host_access *a = (struct tr_host_access *)calloc(1, sizeof(*a));
    if (!a) return false;
    a->host = host;
    pthread_mutex_init(&a->mu, NULL);
    (void)access_load(a);
    host->access = a;
    return true;
}

void tr_host_access_destroy(tr_host_t *host) {
    if (!host || !host->access) return;
    struct tr_host_access *a = host->access;
    pthread_mutex_lock(&a->mu);
    bool dirty = false;
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        if (a->devices[i].active &&
            a->devices[i].last_seen != a->devices[i].last_seen_persisted) {
            dirty = true;
            break;
        }
    }
    if (dirty) (void)access_save_locked(a);
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        access_drop_pending_locked(&a->pending[i]);
    }
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        access_drop_device_locked(&a->devices[i]);
    }
    access_drop_enroll_locked(&a->enroll);
    pthread_mutex_unlock(&a->mu);
    pthread_mutex_destroy(&a->mu);
    host->access = NULL;
    free(a);
}

bool tr_host_access_enabled(const tr_host_t *host) {
    return host && host->access != NULL;
}

bool tr_host_access_gate_applies(const tr_host_t *host, bool is_direct_req, bool local) {
    (void)is_direct_req;
    if (local) return false;
    /* Both Tailscale Serve traffic, the add-on Direct Network (LAN / VPN)
     * listener, and headless --direct use the approved-device gate. */
    return tr_host_access_enabled(host);
}

bool tr_host_access_device_for_request(tr_host_t *host, const tailhttp_req_t *req,
                                       char *device_id, size_t device_id_cap,
                                       bool *stale_cookie_out) {
    if (stale_cookie_out) *stale_cookie_out = false;
    if (device_id && device_id_cap > 0) device_id[0] = '\0';
    if (!tr_host_access_enabled(host) || !host->access || !req) return false;
    char hash[TR_ACCESS_HASH_LEN + 1] = {0};
    bool has_cookie = false;
    if (!access_request_token_hash(req, hash, &has_cookie) || !has_cookie) {
        if (has_cookie && stale_cookie_out) *stale_cookie_out = true;
        return false;
    }
    struct tr_host_access *a = host->access;
    char found_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    bool found = false;
    int64_t now = access_now_sec();
    pthread_mutex_lock(&a->mu);
    access_device_t *d = access_find_device_by_token_hash_locked(a, hash);
    if (d) {
        found = true;
        snprintf(found_id, sizeof(found_id), "%s", d->id);
        d->last_seen = now;
        if (now - d->last_seen_persisted >= TR_ACCESS_LAST_SEEN_PERSIST_SEC) {
            if (access_save_locked(a)) d->last_seen_persisted = now;
        }
    }
    pthread_mutex_unlock(&a->mu);
    access_secure_wipe(hash, sizeof(hash));
    if (found) {
        if (device_id && device_id_cap > 0) {
            snprintf(device_id, device_id_cap, "%s", found_id);
        }
        return true;
    }
    if (stale_cookie_out) *stale_cookie_out = true;
    return false;
}

bool tr_host_access_device_valid(tr_host_t *host, const char *device_id) {
    if (!tr_host_access_enabled(host) || !host->access || !device_id || !device_id[0]) {
        return false;
    }
    struct tr_host_access *a = host->access;
    pthread_mutex_lock(&a->mu);
    bool found = access_find_device_by_id_locked(a, device_id) != NULL;
    pthread_mutex_unlock(&a->mu);
    return found;
}

bool tr_host_access_is_claim_path(const tailhttp_req_t *req) {
    return req && strcmp(req->method, "GET") == 0 &&
           strcmp(req->path, TR_HOST_ACCESS_CLAIM_PATH) == 0;
}

bool tr_host_access_is_admin_path(const char *path) {
    if (!path) return false;
    size_t n = strlen(TR_HOST_ACCESS_ADMIN_PREFIX);
    if (strncmp(path, TR_HOST_ACCESS_ADMIN_PREFIX, n) != 0) return false;
    return path[n] == '\0' || path[n] == '/';
}

/* ------------------------------------------------------------------------- */
/* Gate: waiting page / 401                                                  */
/* ------------------------------------------------------------------------- */

static bool access_is_navigation(const tailhttp_req_t *req) {
    if (strcmp(req->method, "GET") != 0 && strcmp(req->method, "HEAD") != 0) return false;
    if (strcmp(req->path, "/") == 0 || strcmp(req->path, "/index.html") == 0 ||
        strncmp(req->path, "/display/", 9) == 0) {
        return true;
    }
    const char *accept = tailhttp_header(req, "Accept");
    return accept && strstr(accept, "text/html") != NULL;
}

static void access_send_waiting_page(tr_host_t *host, tailhttp_conn_t *conn,
                                     const tailhttp_req_t *req, bool stale_device_cookie,
                                     const char *token_hash, bool is_direct_req) {
    struct tr_host_access *a = host->access;
    if (!a) {
        access_send_auth_required(conn, stale_device_cookie, is_direct_req);
        return;
    }
    access_identity_t id;
    access_build_identity(host, req, is_direct_req, &id);
    char out_token[TR_ACCESS_TOKEN_HEX + 1] = {0};
    char out_code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    int status = 200;

    int64_t now = access_now_sec();
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    int idx = -1;
    if (token_hash && token_hash[0]) {
        idx = access_find_pending_by_token_hash_locked(a, token_hash);
    }
    if (idx >= 0 && a->pending[idx].denied) {
        /* A denied request cannot be reused; the browser must pair again. */
        access_drop_pending_locked(&a->pending[idx]);
        idx = -1;
    }
    if (idx >= 0) {
        snprintf(out_code, sizeof(out_code), "%s", a->pending[idx].pairing_code);
    } else if (access_count_pending_locked(a) >= TR_HOST_ACCESS_MAX_PENDING) {
        status = 429;
    } else if (access_count_pending_for_ip_locked(a, id.ip) >=
               TR_HOST_ACCESS_MAX_PENDING_PER_IP) {
        status = 429;
    } else if (!access_rate_allow_locked(a, id.ip, now)) {
        status = 429;
    } else {
        int rc = access_create_pending_locked(a, &id, now, out_token, sizeof(out_token),
                                              out_code, sizeof(out_code));
        if (rc == -1) status = 429;
        else if (rc != 0) status = 500;
    }
    pthread_mutex_unlock(&a->mu);

    if (status == 429) {
        access_secure_wipe(out_token, sizeof(out_token));
        char clear_cookie[256];
        clear_cookie[0] = '\0';
        if (stale_device_cookie) {
            snprintf(clear_cookie, sizeof(clear_cookie),
                     "Set-Cookie: " TR_HOST_ACCESS_DEVICE_COOKIE "=%s; Max-Age=0\r\n",
                     access_cookie_attrs(is_direct_req));
        }
        char hdr[512];
        snprintf(hdr, sizeof(hdr),
                 "Cache-Control: no-store\r\n"
                 "Referrer-Policy: no-referrer\r\n"
                 "X-Frame-Options: DENY\r\n"
                 "Retry-After: 60\r\n"
                 "%s",
                 clear_cookie);
        tailhttp_send_bytes(conn, 429, "text/html; charset=utf-8",
                            access_rate_page, sizeof(access_rate_page) - 1, hdr);
        return;
    }
    if (status != 200) {
        access_secure_wipe(out_token, sizeof(out_token));
        tailhttp_send_error(conn, 500, "Could not create device approval request.", NULL, false);
        return;
    }
    char page[4096];
    if (!access_render_wait_page(page, sizeof(page), out_code)) {
        access_secure_wipe(out_token, sizeof(out_token));
        tailhttp_send_error(conn, 500, "Could not render device approval request.", NULL, false);
        return;
    }
    /* The durable device cookie is set once, at pairing. Reloads with the same
     * token reuse the pending request and do not need to resend it. */
    char cookie_hdr[256] = "";
    if (out_token[0]) {
        snprintf(cookie_hdr, sizeof(cookie_hdr),
                 "Set-Cookie: " TR_HOST_ACCESS_DEVICE_COOKIE "=%s%s; Max-Age=%d\r\n",
                 out_token, access_cookie_attrs(is_direct_req),
                 TR_HOST_ACCESS_DEVICE_COOKIE_MAX_AGE);
    }
    char hdr[768];
    snprintf(hdr, sizeof(hdr),
             "Cache-Control: no-store\r\n"
             "Referrer-Policy: no-referrer\r\n"
             "X-Frame-Options: DENY\r\n"
             "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; "
             "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n"
             "%s",
             cookie_hdr);
    access_secure_wipe(out_token, sizeof(out_token));
    tailhttp_send_bytes(conn, 200, "text/html; charset=utf-8",
                        page, strlen(page), hdr);
}

void tr_host_access_handle_gate(tr_host_t *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req, bool is_direct_req,
                                bool stale_device_cookie) {
    if (!tr_host_access_enabled(host)) {
        /* Gate should not be called when disabled; fail closed on odd states. */
        access_send_auth_required(conn, stale_device_cookie, is_direct_req);
        return;
    }
    bool self_source = false;
    if (!tr_host_access_self_source(host, req, is_direct_req, &self_source)) {
        tailhttp_send_error(conn, 403, "Unable to verify Tailscale Serve source.", NULL, false);
        return;
    }
    if (self_source) {
        tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.", NULL, false);
        return;
    }
    char hash[TR_ACCESS_HASH_LEN + 1] = {0};
    bool has_hash = access_request_token_hash(req, hash, NULL);
    const char *token_hash = (has_hash && hash[0]) ? hash : NULL;
    if (access_is_navigation(req)) {
        access_send_waiting_page(host, conn, req, stale_device_cookie, token_hash,
                                 is_direct_req);
        access_secure_wipe(hash, sizeof(hash));
        return;
    }
    bool stale = stale_device_cookie;
    if (token_hash) {
        struct tr_host_access *a = host->access;
        int64_t now = access_now_sec();
        pthread_mutex_lock(&a->mu);
        access_prune_locked(a, now);
        int idx = access_find_pending_by_token_hash_locked(a, hash);
        if (idx >= 0 && !a->pending[idx].denied && now <= a->pending[idx].expires_at) {
            stale = false;
        }
        pthread_mutex_unlock(&a->mu);
    }
    access_secure_wipe(hash, sizeof(hash));
    access_send_auth_required(conn, stale, is_direct_req);
}

/* ------------------------------------------------------------------------- */
/* Claim endpoint                                                            */
/* ------------------------------------------------------------------------- */

void tr_host_access_handle_claim(tr_host_t *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req, bool is_direct_req) {
    if (!tr_host_access_enabled(host) || !host->access) {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    bool self_source = false;
    if (!tr_host_access_self_source(host, req, is_direct_req, &self_source)) {
        tailhttp_send_error(conn, 403, "Unable to verify Tailscale Serve source.", NULL, false);
        return;
    }
    if (self_source) {
        tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.", NULL, false);
        return;
    }
    struct tr_host_access *a = host->access;
    char hash[TR_ACCESS_HASH_LEN + 1] = {0};
    bool has_cookie = false;
    bool hash_ok = access_request_token_hash(req, hash, &has_cookie);
    const char *token_hash = (hash_ok && hash[0]) ? hash : NULL;

    enum { CLAIM_MISSING, CLAIM_PENDING, CLAIM_EXPIRED, CLAIM_DENIED, CLAIM_APPROVED } result;
    result = CLAIM_MISSING;
    char code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    int64_t expires_at = 0;
    int64_t now = access_now_sec();

    if (token_hash) {
        pthread_mutex_lock(&a->mu);
        /* Approval activates the same token hash in the device registry, so
         * the registry lookup reports the approved state without minting or
         * delivering any new credential. */
        if (access_find_device_by_token_hash_locked(a, token_hash)) {
            result = CLAIM_APPROVED;
        } else {
            int idx = access_find_pending_by_token_hash_locked(a, token_hash);
            if (idx >= 0) {
                access_pending_t *p = &a->pending[idx];
                if (now > p->expires_at) {
                    access_drop_pending_locked(p);
                    result = CLAIM_EXPIRED;
                } else if (p->denied) {
                    access_drop_pending_locked(p);
                    result = CLAIM_DENIED;
                } else {
                    expires_at = p->expires_at;
                    snprintf(code, sizeof(code), "%s", p->pairing_code);
                    result = CLAIM_PENDING;
                }
            }
        }
        pthread_mutex_unlock(&a->mu);
    }
    access_secure_wipe(hash, sizeof(hash));

    char clear_device[256];
    snprintf(clear_device, sizeof(clear_device),
             "Referrer-Policy: no-referrer\r\n"
             "Set-Cookie: " TR_HOST_ACCESS_DEVICE_COOKIE "=%s; Max-Age=0\r\n",
             access_cookie_attrs(is_direct_req));

    switch (result) {
    case CLAIM_APPROVED:
        /* The browser already holds the pre-issued durable token; approval
         * only makes it active, so no Set-Cookie or token delivery is needed. */
        access_send_claim_state(conn, 200, "approved", NULL);
        break;
    case CLAIM_PENDING: {
        char body[160];
        int n = snprintf(body, sizeof(body),
                         "{\"state\":\"pending\",\"expiresAt\":%lld,\"code\":\"%s\"}",
                         (long long)expires_at, code);
        if (n > 0 && (size_t)n < sizeof(body)) {
            access_send_json_no_store(conn, 200, body, (size_t)n, NULL);
        }
        break;
    }
    case CLAIM_DENIED:
        access_send_claim_state(conn, 200, "denied", clear_device);
        break;
    case CLAIM_EXPIRED:
        access_send_claim_state(conn, 404, "expired", clear_device);
        break;
    case CLAIM_MISSING:
    default:
        access_send_claim_state(conn, 404, "missing", has_cookie ? clear_device : NULL);
        break;
    }
    access_secure_wipe(code, sizeof(code));
}

/* ------------------------------------------------------------------------- */
/* Admin routes                                                              */
/* ------------------------------------------------------------------------- */

static void access_send_json_ok(tailhttp_conn_t *conn) {
    static const char ok[] = "{\"ok\":true}";
    access_send_json_no_store(conn, 200, ok, sizeof(ok) - 1, NULL);
}

static void access_send_disabled(tailhttp_conn_t *conn) {
    tailhttp_send_error(conn, 409, "Device approval is disabled.", NULL, false);
}

/* ------------------------------------------------------------------------- */
/* Same-host Serve enrollment                                                */
/* ------------------------------------------------------------------------- */

/* Secret-free page served only on the same-UID loopback listener. The
 * 256-bit verifier is generated in this page's memory and only its SHA-256
 * challenge is sent to /api/enroll/arm; the verifier is placed into the
 * form body immediately before submitting to the Serve exchange endpoint. */
static bool access_render_enroll_page(char *out, size_t cap, const char *serve_origin,
                                      const char *heading, const char *message,
                                      bool show_button) {
    if (!out || cap == 0 || !serve_origin || !serve_origin[0]) return false;
    char controls[4096];
    controls[0] = '\0';
    if (show_button) {
        char action[400];
        int an = snprintf(action, sizeof(action), "%s" TR_HOST_ACCESS_ENROLL_EXCHANGE_PATH,
                          serve_origin);
        if (an <= 0 || (size_t)an >= sizeof(action)) return false;
        int cn = snprintf(controls, sizeof(controls),
            "<form id=\"enroll-form\" method=\"post\" action=\"%s\" autocomplete=\"off\">"
            "<input type=\"hidden\" name=\"id\" id=\"enroll-id\">"
            "<input type=\"hidden\" name=\"verifier\" id=\"enroll-verifier\">"
            "<button type=\"button\" id=\"enroll-go\">Approve this browser</button>"
            "</form>"
            "<p id=\"note\"></p>"
            "<script>(function(){"
            "var go=document.getElementById('enroll-go');"
            "var note=document.getElementById('note');"
            "var form=document.getElementById('enroll-form');"
            "function hex(buf){var s='';for(var i=0;i<buf.length;i++){"
            "var h=buf[i].toString(16);s+=(h.length<2?'0':'')+h;}return s;}"
            "go.addEventListener('click',function(){"
            "if(go.disabled)return;go.disabled=true;note.textContent='Confirming...';"
            "var b=new Uint8Array(32);crypto.getRandomValues(b);"
            "var verifier=hex(b);"
            "crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier)).then(function(d){"
            "var challenge=hex(new Uint8Array(d));"
            "return fetch('/api/enroll/arm',{method:'POST',cache:'no-store',"
            "credentials:'same-origin',"
            "headers:{'Content-Type':'application/json','X-TailRemote-Bootstrap':'1'},"
            "body:JSON.stringify({challenge:challenge})});"
            "}).then(function(r){if(!r.ok)throw new Error('arm');return r.json();})"
            ".then(function(j){if(!j||!j.id)throw new Error('id');"
            "document.getElementById('enroll-id').value=j.id;"
            "document.getElementById('enroll-verifier').value=verifier;"
            "form.submit();"
            "}).catch(function(){go.disabled=false;"
            "note.textContent='Enrollment failed or expired. Start again from the TailRemote Hub.';});"
            "});"
            "})();</script>", action);
        if (cn <= 0 || (size_t)cn >= sizeof(controls)) return false;
    }
    int n = snprintf(out, cap,
        "<!doctype html>\n"
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>TailRemote - Use this browser</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:32px;}"
        "main{max-width:560px;margin:0 auto;}"
        "h1{font-size:20px;margin:0 0 12px;}"
        "p{font-size:14px;line-height:1.5;color:#bbb;}"
        "button{background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:10px 16px;"
        "font-size:14px;cursor:pointer;}"
        "button[disabled]{background:#444;color:#999;cursor:default;}"
        "#note{min-height:20px;color:#e0a030;font-size:13px;}"
        "</style></head><body><main>"
        "<h1>%s</h1><p>%s</p>%s"
        "</main></body></html>",
        heading, message, controls);
    return n > 0 && (size_t)n < cap;
}

static const char access_enroll_unavailable_page[] =
    "<!doctype html>\n"
    "<html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    "<title>TailRemote - Use this browser</title>"
    "<style>"
    "body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:32px;}"
    "main{max-width:560px;margin:0 auto;}"
    "h1{font-size:20px;margin:0 0 12px;}"
    "p{font-size:14px;line-height:1.5;color:#bbb;}"
    "</style></head><body><main>"
    "<h1>Use this browser on this host</h1>"
    "<p>Tailscale Serve is not available on this host. Connect Tailscale and try again "
    "from the TailRemote Hub Access tab.</p>"
    "</main></body></html>";

static void access_handle_enroll_page(tr_host_t *host, tailhttp_conn_t *conn,
                                      const tailhttp_req_t *req, uint16_t bound_port) {
    (void)bound_port;
    if (!host || !req) return;
    if (!tr_host_access_enabled(host) || !host->access) {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    if (strcmp(req->method, "GET") != 0) {
        tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
        return;
    }
    char serve_origin[320] = {0};
    bool serve_ok = access_serve_origin_snapshot(host, serve_origin, sizeof(serve_origin));
    int mode = 0;
    if (serve_ok) {
        struct tr_host_access *a = host->access;
        int64_t now = access_now_sec();
        pthread_mutex_lock(&a->mu);
        access_prune_locked(a, now);
        if (!a->enroll.active) mode = 3;
        else if (a->enroll.armed) mode = 2;
        else mode = 1;
        pthread_mutex_unlock(&a->mu);
    }
    if (mode == 0) {
        static const char hdr[] =
            "Cache-Control: no-store\r\n"
            "Referrer-Policy: no-referrer\r\n"
            "X-Frame-Options: DENY\r\n"
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; "
            "frame-ancestors 'none'; base-uri 'none'\r\n";
        tailhttp_send_bytes(conn, 200, "text/html; charset=utf-8",
                            access_enroll_unavailable_page,
                            sizeof(access_enroll_unavailable_page) - 1, hdr);
        return;
    }
    const char *heading = "Use this browser on this host";
    const char *message;
    bool show_button = false;
    if (mode == 1) {
        message = "Approve this browser once to open the host's Tailscale Serve URL. "
                  "This works only for a browser on this host running as your user.";
        show_button = true;
    } else if (mode == 2) {
        message = "An enrollment is already in progress. Finish it in the browser that "
                  "opened this page, or start again from the TailRemote Hub.";
    } else {
        message = "No enrollment is in progress. Open the TailRemote Hub on this host, "
                  "go to the Access tab, and choose Use this browser.";
    }
    char page[8192];
    if (!access_render_enroll_page(page, sizeof(page), serve_origin, heading, message,
                                   show_button)) {
        tailhttp_send_error(conn, 500, "Could not render enrollment page.", NULL, false);
        return;
    }
    char hdr[1024];
    int hn;
    if (show_button) {
        hn = snprintf(hdr, sizeof(hdr),
                      "Cache-Control: no-store\r\n"
                      "Referrer-Policy: no-referrer\r\n"
                      "X-Frame-Options: DENY\r\n"
                      "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; "
                      "style-src 'unsafe-inline'; connect-src 'self'; form-action %s; "
                      "frame-ancestors 'none'; base-uri 'none'\r\n",
                      serve_origin);
    } else {
        hn = snprintf(hdr, sizeof(hdr),
                      "Cache-Control: no-store\r\n"
                      "Referrer-Policy: no-referrer\r\n"
                      "X-Frame-Options: DENY\r\n"
                      "Content-Security-Policy: default-src 'none'; "
                      "style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'\r\n");
    }
    if (hn <= 0 || (size_t)hn >= sizeof(hdr)) {
        tailhttp_send_error(conn, 500, "Could not render enrollment page.", NULL, false);
        return;
    }
    tailhttp_send_bytes(conn, 200, "text/html; charset=utf-8", page, strlen(page), hdr);
}

static void access_handle_enroll_arm(tr_host_t *host, tailhttp_conn_t *conn,
                                     const tailhttp_req_t *req, uint16_t bound_port) {
    if (!host || !req) return;
    struct tr_host_access *a = host->access;
    if (!tr_host_access_enabled(host) || !a) {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
        return;
    }
    if (strcmp(req->method, "POST") != 0) {
        tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
        return;
    }
    char loopback_origin[64];
    access_build_loopback_origin(bound_port, loopback_origin, sizeof(loopback_origin));
    if (!tailhttp_origin_matches(tailhttp_header(req, "Origin"), loopback_origin)) {
        tailhttp_send_error(conn, 403, "Enrollment requires this host's browser.", NULL, false);
        return;
    }
    const char *boot = tailhttp_header(req, TR_HOST_ACCESS_ENROLL_BOOTSTRAP_HEADER);
    if (!boot || strcmp(boot, "1") != 0) {
        tailhttp_send_error(conn, 403, "Enrollment requires this host's browser.", NULL, false);
        return;
    }
    if (!access_content_type_is(req, "application/json")) {
        tailhttp_send_error(conn, 400, "Expected JSON enrollment body.", NULL, false);
        return;
    }
    if (!req->body || req->body_len == 0 || req->body_len > 1024) {
        tailhttp_send_error(conn, 400, "Expected JSON enrollment body.", NULL, false);
        return;
    }
    tr_jv_t *root = tr_json_parse(req->body, req->body_len);
    const char *challenge = tr_jv_is_obj(root)
                                ? tr_jv_str(tr_jv_get(root, "challenge"), "")
                                : "";
    if (!access_is_hex_string(challenge, TR_HOST_ACCESS_ENROLL_CHALLENGE_HEX_LEN)) {
        tr_json_free(root);
        tailhttp_send_error(conn, 400, "Invalid enrollment challenge.", NULL, false);
        return;
    }
    int64_t now = access_now_sec();
    int err_status = 0;
    const char *err_msg = NULL;
    bool limited = false;
    char id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    int64_t expires = 0;
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    if (!a->enroll.active) {
        err_status = 409;
        err_msg = "No enrollment is in progress.";
        limited = !access_rate_allow_locked(a, "enroll-arm-invalid", now);
    } else if (a->enroll.armed) {
        err_status = 409;
        err_msg = "Enrollment is already in progress.";
        limited = !access_rate_allow_locked(a, "enroll-arm-invalid", now);
    } else {
        snprintf(a->enroll.challenge, sizeof(a->enroll.challenge), "%s", challenge);
        a->enroll.armed = true;
        snprintf(id, sizeof(id), "%s", a->enroll.id);
        expires = a->enroll.expires_at;
    }
    pthread_mutex_unlock(&a->mu);
    tr_json_free(root);
    if (err_status != 0) {
        if (limited) {
            tailhttp_send_error(conn, 429, "Too many enrollment attempts.", NULL, false);
        } else {
            tailhttp_send_error(conn, err_status, err_msg ? err_msg : "Enrollment failed.",
                                NULL, false);
        }
        return;
    }
    char body[160];
    int n = snprintf(body, sizeof(body), "{\"id\":\"%s\",\"expiresAt\":%lld}",
                     id, (long long)expires);
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        tailhttp_send_error(conn, 500, "Could not arm enrollment.", NULL, false);
        return;
    }
    access_send_json_no_store(conn, 200, body, (size_t)n, NULL);
}

void tr_host_access_handle_local_enroll(tr_host_t *host, tailhttp_conn_t *conn,
                                        const tailhttp_req_t *req, uint16_t bound_port) {
    if (!host || !req) return;
    if (strcmp(req->path, TR_HOST_ACCESS_ENROLL_PAGE_PATH) == 0) {
        access_handle_enroll_page(host, conn, req, bound_port);
        return;
    }
    if (strcmp(req->path, TR_HOST_ACCESS_ENROLL_ARM_PATH) == 0) {
        access_handle_enroll_arm(host, conn, req, bound_port);
        return;
    }
    tailhttp_send_error(conn, 404, "Not found", NULL, false);
}

bool tr_host_access_is_local_enroll_path(const tailhttp_req_t *req) {
    if (!req) return false;
    return strcmp(req->path, TR_HOST_ACCESS_ENROLL_PAGE_PATH) == 0 ||
           strcmp(req->path, TR_HOST_ACCESS_ENROLL_ARM_PATH) == 0;
}

bool tr_host_access_is_self_enroll_exchange_path(const tailhttp_req_t *req) {
    return req && strcmp(req->method, "POST") == 0 &&
           strcmp(req->path, TR_HOST_ACCESS_ENROLL_EXCHANGE_PATH) == 0;
}

static bool access_parse_exchange_body(const tailhttp_req_t *req, char *id, size_t id_cap,
                                       char *verifier, size_t verifier_cap) {
    if (!req || !id || !verifier || id_cap == 0 || verifier_cap == 0) return false;
    id[0] = '\0';
    verifier[0] = '\0';
    if (!req->body || req->body_len == 0 || req->body_len > 2048) return false;
    if (access_content_type_is(req, "application/json")) {
        tr_jv_t *root = tr_json_parse(req->body, req->body_len);
        bool ok = tr_jv_is_obj(root);
        const char *i = ok ? tr_jv_str(tr_jv_get(root, "id"), "") : "";
        const char *v = ok ? tr_jv_str(tr_jv_get(root, "verifier"), "") : "";
        if (!i[0] || !v[0] || strlen(i) >= id_cap || strlen(v) >= verifier_cap) {
            ok = false;
        } else {
            snprintf(id, id_cap, "%s", i);
            snprintf(verifier, verifier_cap, "%s", v);
        }
        tr_json_free(root);
        return ok;
    }
    if (access_content_type_is(req, "application/x-www-form-urlencoded")) {
        if (access_form_extract(req->body, req->body_len, "id", id, id_cap) != 1) {
            return false;
        }
        if (access_form_extract(req->body, req->body_len, "verifier", verifier,
                                verifier_cap) != 1) {
            return false;
        }
        return true;
    }
    return false;
}

void tr_host_access_handle_self_enroll_exchange(tr_host_t *host, tailhttp_conn_t *conn,
                                                const tailhttp_req_t *req, bool is_direct_req,
                                                uint16_t bound_port) {
    if (!host || !req) return;
    struct tr_host_access *a = host->access;
    if (is_direct_req || !tr_host_access_enabled(host) || !a) {
        tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.",
                            NULL, false);
        return;
    }
    if (strcmp(req->method, "POST") != 0) {
        tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
        return;
    }
    /* Defense in depth: the HTTP layer already classified this request as
     * trusted-Serve self-source, but verify again so this handler is safe if
     * called differently in the future. */
    bool self_source = false;
    if (!tr_host_access_self_source(host, req, false, &self_source) || !self_source) {
        tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.",
                            NULL, false);
        return;
    }
    char serve_origin[320] = {0};
    if (!access_serve_origin_snapshot(host, serve_origin, sizeof(serve_origin))) {
        tailhttp_send_error(conn, 403, "Self Tailscale Serve requests are not allowed.",
                            NULL, false);
        return;
    }
    char loopback_origin[64];
    access_build_loopback_origin(bound_port, loopback_origin, sizeof(loopback_origin));
    const char *origin = tailhttp_header(req, "Origin");
    if (!tailhttp_origin_matches(origin, serve_origin) &&
        !tailhttp_origin_matches(origin, loopback_origin)) {
        tailhttp_send_error(conn, 403, "Open this action from TailRemote.", NULL, false);
        return;
    }
    char id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    char verifier[TR_HOST_ACCESS_ENROLL_VERIFIER_HEX_LEN + 1] = {0};
    bool parsed = access_parse_exchange_body(req, id, sizeof(id), verifier, sizeof(verifier));
    if (!parsed || !access_is_hex_string(id, TR_HOST_ACCESS_ENROLL_ID_HEX_LEN) ||
        !access_is_hex_string(verifier, TR_HOST_ACCESS_ENROLL_VERIFIER_HEX_LEN)) {
        int64_t now = access_now_sec();
        bool limited = false;
        pthread_mutex_lock(&a->mu);
        access_prune_locked(a, now);
        limited = !access_rate_allow_locked(a, "enroll-exchange-invalid", now);
        pthread_mutex_unlock(&a->mu);
        access_secure_wipe(verifier, sizeof(verifier));
        if (limited) {
            tailhttp_send_error(conn, 429, "Too many enrollment attempts.", NULL, false);
        } else {
            tailhttp_send_error(conn, 403, "Enrollment failed or expired.", NULL, false);
        }
        return;
    }

    char hostname[128] = {0};
    pthread_mutex_lock(&host->mu);
    snprintf(hostname, sizeof(hostname), "%s", host->hostname);
    pthread_mutex_unlock(&host->mu);
    char raw_label[192];
    if (hostname[0]) snprintf(raw_label, sizeof(raw_label), "%s - this browser", hostname);
    else snprintf(raw_label, sizeof(raw_label), "Browser on this host");
    char device_name[TR_ACCESS_NAME_MAX];
    access_copy_label(device_name, sizeof(device_name), raw_label);
    char user_agent[TR_ACCESS_UA_MAX];
    access_copy_label(user_agent, sizeof(user_agent),
                      tailhttp_header(req, "User-Agent"));
    char caller_ip[TR_ACCESS_IP_MAX] = {0};
    access_caller_ip(host, req, false, caller_ip, sizeof(caller_ip));

    char token[TR_ACCESS_TOKEN_HEX + 1] = {0};
    char token_hash[TR_ACCESS_HASH_LEN + 1] = {0};
    char computed[TR_ACCESS_HASH_LEN + 1] = {0};
    char device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    int err_status = 0;
    const char *err_msg = NULL;
    int64_t now = access_now_sec();
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    access_enroll_t *en = &a->enroll;
    bool match = en->active && tailhttp_const_time_eq(en->id, id);
    if (!match) {
        bool limited = !access_rate_allow_locked(a, "enroll-exchange-invalid", now);
        err_status = limited ? 429 : 403;
        err_msg = limited ? "Too many enrollment attempts."
                          : "Enrollment failed or expired.";
    } else if (!en->armed || now > en->expires_at) {
        access_drop_enroll_locked(en);
        bool limited = !access_rate_allow_locked(a, "enroll-exchange-invalid", now);
        err_status = limited ? 429 : 403;
        err_msg = limited ? "Too many enrollment attempts."
                          : "Enrollment failed or expired.";
    } else {
        snprintf(device_id, sizeof(device_id), "%s", en->device_id);
        bool verified = tr_host_access_sha256_hex(verifier, strlen(verifier), computed) &&
                        tailhttp_const_time_eq(computed, en->challenge);
        /* Single-use: any matching exchange attempt consumes the record,
         * whether it succeeds or fails. */
        access_drop_enroll_locked(en);
        if (!verified) {
            err_status = 403;
            err_msg = "Enrollment failed or expired.";
        } else if (access_count_devices_locked(a) >= TR_HOST_ACCESS_MAX_DEVICES) {
            err_status = 409;
            err_msg = "Device limit reached.";
        } else if (!access_random_hex(token, sizeof(token), TR_LOCAL_KEY_BYTES) ||
                   !tr_host_access_sha256_hex(token, strlen(token), token_hash)) {
            err_status = 500;
            err_msg = "Could not approve device.";
        } else {
            int reg = access_register_device_locked(a, device_id, token_hash, "",
                                                    device_name, "this host", caller_ip,
                                                    user_agent, false, now, now, now);
            if (reg == -1) {
                err_status = 409;
                err_msg = "Device limit reached.";
            } else if (reg != 0) {
                err_status = 500;
                err_msg = "Could not persist device approval.";
            }
        }
    }
    pthread_mutex_unlock(&a->mu);
    access_secure_wipe(verifier, sizeof(verifier));
    access_secure_wipe(computed, sizeof(computed));
    access_secure_wipe(token_hash, sizeof(token_hash));

    if (err_status != 0) {
        access_secure_wipe(token, sizeof(token));
        tailhttp_send_error(conn, err_status, err_msg ? err_msg : "Enrollment failed.",
                            NULL, false);
        return;
    }
    char hdr[512];
    int hn = snprintf(hdr, sizeof(hdr),
                      "Location: /\r\n"
                      "Cache-Control: no-store\r\n"
                      "Referrer-Policy: no-referrer\r\n"
                      "X-Frame-Options: DENY\r\n"
                      "Set-Cookie: " TR_HOST_ACCESS_DEVICE_COOKIE "=%s%s; Max-Age=%d\r\n",
                      token, access_cookie_attrs(false),
                      TR_HOST_ACCESS_DEVICE_COOKIE_MAX_AGE);
    if (hn <= 0 || (size_t)hn >= sizeof(hdr)) {
        access_secure_wipe(token, sizeof(token));
        tailhttp_send_error(conn, 500, "Could not approve device.", NULL, false);
        return;
    }
    tailhttp_send_bytes(conn, 302, "text/plain", "", 0, hdr);
    access_secure_wipe(token, sizeof(token));
    access_secure_wipe(hdr, sizeof(hdr));
}

static void access_handle_enroll_start(tr_host_t *host, tailhttp_conn_t *conn) {
    struct tr_host_access *a = host ? host->access : NULL;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_disabled(conn);
        return;
    }
    char serve_origin[320] = {0};
    if (!access_serve_origin_snapshot(host, serve_origin, sizeof(serve_origin))) {
        tailhttp_send_error(conn, 409, "Tailscale Serve is not available.", NULL, false);
        return;
    }
    uint16_t port = access_bound_port(host);
    if (port == 0) {
        tailhttp_send_error(conn, 500, "Host listener is not available.", NULL, false);
        return;
    }
    int64_t now = access_now_sec();
    char id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    char device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    bool generated = false;
    int64_t expires = 0;
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    for (int attempt = 0; attempt < 4 && !generated; ++attempt) {
        if (!access_random_hex(id, sizeof(id), TR_HOST_ACCESS_ENROLL_ID_BYTES) ||
            !access_random_hex(device_id, sizeof(device_id), TR_ACCESS_DEVICE_ID_BYTES)) {
            break;
        }
        if (!access_device_id_in_use_locked(a, device_id) &&
            strcmp(id, a->enroll.id) != 0) {
            generated = true;
        }
    }
    if (!generated) {
        pthread_mutex_unlock(&a->mu);
        tailhttp_send_error(conn, 500, "Could not start enrollment.", NULL, false);
        return;
    }
    access_drop_enroll_locked(&a->enroll);
    a->enroll.active = true;
    a->enroll.armed = false;
    snprintf(a->enroll.id, sizeof(a->enroll.id), "%s", id);
    snprintf(a->enroll.device_id, sizeof(a->enroll.device_id), "%s", device_id);
    a->enroll.created_at = now;
    a->enroll.expires_at = now + TR_HOST_ACCESS_ENROLL_TTL_SEC;
    expires = a->enroll.expires_at;
    pthread_mutex_unlock(&a->mu);

    char url[128];
    int un = snprintf(url, sizeof(url), "http://127.0.0.1:%u" TR_HOST_ACCESS_ENROLL_PAGE_PATH,
                      (unsigned)port);
    if (un <= 0 || (size_t)un >= sizeof(url)) {
        tailhttp_send_error(conn, 500, "Could not start enrollment.", NULL, false);
        return;
    }
    char body[256];
    int bn = snprintf(body, sizeof(body), "{\"url\":\"%s\",\"expiresAt\":%lld}",
                      url, (long long)expires);
    if (bn <= 0 || (size_t)bn >= sizeof(body)) {
        tailhttp_send_error(conn, 500, "Could not start enrollment.", NULL, false);
        return;
    }
    access_send_json_no_store(conn, 200, body, (size_t)bn, NULL);
}

static void access_handle_enroll_cancel(tr_host_t *host, tailhttp_conn_t *conn) {
    struct tr_host_access *a = host ? host->access : NULL;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_disabled(conn);
        return;
    }
    int64_t now = access_now_sec();
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    access_drop_enroll_locked(&a->enroll);
    pthread_mutex_unlock(&a->mu);
    access_send_json_ok(conn);
}

static void access_handle_approve(tr_host_t *host, tailhttp_conn_t *conn, const char *id) {
    struct tr_host_access *a = host->access;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_disabled(conn);
        return;
    }
    int64_t now = access_now_sec();
    int err_status = 0;
    const char *err_msg = NULL;

    pthread_mutex_lock(&a->mu);
    access_pending_t *p = access_find_pending_by_id_locked(a, id);
    if (!p) {
        err_status = 404;
        err_msg = "Pending request not found.";
    } else if (now > p->expires_at) {
        err_status = 409;
        err_msg = "Pending request expired.";
    } else if (p->denied) {
        err_status = 409;
        err_msg = "Pending request already handled.";
    } else if (access_count_devices_locked(a) >= TR_HOST_ACCESS_MAX_DEVICES) {
        err_status = 409;
        err_msg = "Device limit reached.";
    } else if (!access_is_valid_id(p->device_id) ||
               !access_is_hex_string(p->token_hash, TR_ACCESS_HASH_LEN) ||
               access_find_device_by_id_locked(a, p->device_id) ||
               access_find_device_by_token_hash_locked(a, p->token_hash)) {
        err_status = 500;
        err_msg = "Failed to persist device approval.";
    } else {
        int slot = access_alloc_device_slot_locked(a);
        if (slot < 0) {
            err_status = 409;
            err_msg = "Device limit reached.";
        } else {
            access_device_t *d = &a->devices[slot];
            memset(d, 0, sizeof(*d));
            d->active = true;
            /* These fixed-size fields are all NUL-terminated when populated.
             * memcpy also avoids GCC's -Wrestrict false positive on snprintf
             * between the pending and device registry arrays under LTO. */
            memcpy(d->id, p->device_id, sizeof(d->id));
            memcpy(d->token_hash, p->token_hash, sizeof(d->token_hash));
            memcpy(d->login, p->login, sizeof(d->login));
            memcpy(d->name, p->name, sizeof(d->name));
            memcpy(d->peer, p->peer, sizeof(d->peer));
            memcpy(d->ip, p->ip, sizeof(d->ip));
            memcpy(d->user_agent, p->user_agent, sizeof(d->user_agent));
            d->created_at = p->created_at > 0 ? p->created_at : now;
            d->last_seen = now;
            d->last_seen_persisted = now;

            /* Activate the exact token hash that was pre-issued at pairing.
             * Only drop the pending request after the registry write succeeds,
             * so a failed save leaves no approved-but-unclaimed orphan. */
            if (!access_save_locked(a)) {
                access_drop_device_locked(d);
                err_status = 500;
                err_msg = "Failed to persist device approval.";
            } else {
                access_drop_pending_locked(p);
            }
        }
    }
    pthread_mutex_unlock(&a->mu);

    if (err_status != 0) {
        tailhttp_send_error(conn, err_status, err_msg ? err_msg : "Error", NULL, false);
        return;
    }
    access_send_json_ok(conn);
}

static void access_handle_deny(tr_host_t *host, tailhttp_conn_t *conn, const char *id) {
    struct tr_host_access *a = host->access;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_disabled(conn);
        return;
    }
    int64_t now = access_now_sec();
    int err_status = 0;
    const char *err_msg = NULL;
    pthread_mutex_lock(&a->mu);
    access_pending_t *p = access_find_pending_by_id_locked(a, id);
    if (!p) {
        err_status = 404;
        err_msg = "Pending request not found.";
    } else if (now > p->expires_at) {
        err_status = 409;
        err_msg = "Pending request expired.";
    } else if (p->denied) {
        err_status = 409;
        err_msg = "Pending request already handled.";
    } else {
        p->denied = true;
    }
    pthread_mutex_unlock(&a->mu);
    if (err_status != 0) {
        tailhttp_send_error(conn, err_status, err_msg ? err_msg : "Error", NULL, false);
        return;
    }
    access_send_json_ok(conn);
}

/* POST /api/access/devices: create a normal approved, unattended device. The
 * host generates the id and 256-bit token from a CSPRNG, stores only the
 * token's SHA-256 hash, and returns the raw cookie value exactly once in this
 * response. No pending request or pairing code is created. */
static void access_handle_device_add(tr_host_t *host, tailhttp_conn_t *conn,
                                     const tailhttp_req_t *req) {
    struct tr_host_access *a = host ? host->access : NULL;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_disabled(conn);
        return;
    }
    if (!access_content_type_is(req, "application/json")) {
        tailhttp_send_error(conn, 400, "Expected JSON body.", NULL, false);
        return;
    }
    if (!req->body || req->body_len == 0 || req->body_len > 2048) {
        tailhttp_send_error(conn, 400, "Invalid request body.", NULL, false);
        return;
    }
    tr_jv_t *body = tr_json_parse(req->body, req->body_len);
    if (!tr_jv_is_obj(body)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Expected JSON body.", NULL, false);
        return;
    }
    bool bad_field = false;
    for (size_t i = 0; i < body->u.obj.count; ++i) {
        const char *key = body->u.obj.pairs[i].key;
        if (!key || (strcmp(key, "label") != 0 && strcmp(key, "unattended") != 0)) {
            bad_field = true;
            break;
        }
    }
    const tr_jv_t *unattended_v = tr_jv_get(body, "unattended");
    const tr_jv_t *label_v = tr_jv_get(body, "label");
    if (bad_field || !tr_jv_is_bool(unattended_v) || !tr_jv_bool(unattended_v, false)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Invalid request body.", NULL, false);
        return;
    }
    if (!tr_jv_is_str(label_v) || !label_v->u.str.s) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Label is required.", NULL, false);
        return;
    }
    size_t label_start = 0, label_len = 0;
    const char *raw_label = label_v->u.str.s;
    size_t raw_len = label_v->u.str.len;
    if (strlen(raw_label) != raw_len ||
        !access_label_valid(raw_label, raw_len, &label_start, &label_len)) {
        tr_json_free(body);
        tailhttp_send_error(conn, 400, "Invalid label.", NULL, false);
        return;
    }
    char label[TR_ACCESS_NAME_MAX];
    access_copy_utf8_label(label, sizeof(label), raw_label, label_start, label_len);
    tr_json_free(body);

    char id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    char token[TR_ACCESS_TOKEN_HEX + 1] = {0};
    char hash[TR_ACCESS_HASH_LEN + 1] = {0};
    int64_t now = access_now_sec();
    int err_status = 0;
    const char *err_msg = NULL;
    bool generated = false;
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    if (access_count_devices_locked(a) >= TR_HOST_ACCESS_MAX_DEVICES) {
        err_status = 409;
        err_msg = "Device limit reached.";
    } else {
        for (int attempt = 0; attempt < 8; ++attempt) {
            if (!access_random_hex(id, sizeof(id), TR_ACCESS_DEVICE_ID_BYTES) ||
                !access_random_hex(token, sizeof(token), TR_LOCAL_KEY_BYTES) ||
                !tr_host_access_sha256_hex(token, strlen(token), hash)) {
                break;
            }
            if (!access_device_id_in_use_locked(a, id) &&
                !access_find_device_by_token_hash_locked(a, hash)) {
                generated = true;
                break;
            }
        }
        if (!generated) {
            err_status = 500;
            err_msg = "Could not create device.";
        } else {
            int reg = access_register_device_locked(a, id, hash, "", label, "", "", "",
                                                    true, now, 0, now);
            if (reg == -1) {
                err_status = 409;
                err_msg = "Device limit reached.";
            } else if (reg != 0) {
                err_status = 500;
                err_msg = "Failed to persist device.";
            }
        }
    }
    pthread_mutex_unlock(&a->mu);

    if (err_status != 0) {
        access_secure_wipe(token, sizeof(token));
        access_secure_wipe(hash, sizeof(hash));
        tailhttp_send_error(conn, err_status, err_msg ? err_msg : "Error", NULL, false);
        return;
    }

    static const char cookie_attributes[] =
        "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000";
    char set_cookie[256];
    int scn = snprintf(set_cookie, sizeof(set_cookie), "%s=%s; %s",
                       TR_HOST_ACCESS_DEVICE_COOKIE, token, cookie_attributes);
    tr_jb_t jb;
    tr_jb_init(&jb, 768);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "ok", true);
    tr_jb_kv_obj_begin(&jb, "device");
    tr_jb_kv_str(&jb, "id", id);
    tr_jb_kv_str(&jb, "name", label);
    tr_jb_kv_bool(&jb, "unattended", true);
    tr_jb_kv_str(&jb, "login", "");
    tr_jb_kv_str(&jb, "peer", "");
    tr_jb_kv_str(&jb, "ip", "");
    tr_jb_kv_str(&jb, "userAgent", "");
    tr_jb_kv_uint(&jb, "createdAt", (uint64_t)now);
    tr_jb_kv_uint(&jb, "lastSeen", 0);
    tr_jb_kv_uint(&jb, "activeSessions", 0);
    tr_jb_obj_end(&jb);
    tr_jb_kv_obj_begin(&jb, "cookie");
    tr_jb_kv_str(&jb, "name", TR_HOST_ACCESS_DEVICE_COOKIE);
    tr_jb_kv_str(&jb, "value", token);
    tr_jb_kv_str(&jb, "attributes", cookie_attributes);
    if (scn > 0 && (size_t)scn < sizeof(set_cookie)) {
        tr_jb_kv_str(&jb, "setCookie", set_cookie);
    }
    tr_jb_obj_end(&jb);
    tr_jb_obj_end(&jb);
    size_t jlen = 0;
    char *json = tr_jb_take(&jb, &jlen);
    access_secure_wipe(token, sizeof(token));
    access_secure_wipe(hash, sizeof(hash));
    access_secure_wipe(set_cookie, sizeof(set_cookie));
    if (!json) {
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
        return;
    }
    access_send_json_no_store(conn, 201, json, jlen, NULL);
    /* The response is the only place the raw cookie value is emitted. */
    access_secure_wipe(json, jlen);
    free(json);
}

static void access_handle_revoke(tr_host_t *host, tailhttp_conn_t *conn, const char *id) {
    struct tr_host_access *a = host->access;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_disabled(conn);
        return;
    }
    access_device_t backup;
    int err_status = 0;
    const char *err_msg = NULL;
    pthread_mutex_lock(&a->mu);
    access_device_t *d = access_find_device_by_id_locked(a, id);
    if (!d) {
        err_status = 404;
        err_msg = "Device not found.";
    } else {
        backup = *d;
        d->active = false;
        if (!access_save_locked(a)) {
            *d = backup;
            err_status = 500;
            err_msg = "Failed to persist device revocation.";
        } else {
            access_drop_device_locked(d);
        }
    }
    pthread_mutex_unlock(&a->mu);
    access_secure_wipe(&backup, sizeof(backup));
    if (err_status != 0) {
        tailhttp_send_error(conn, err_status, err_msg ? err_msg : "Error", NULL, false);
        return;
    }

    tr_session_t *to_close[TR_MAX_SESSIONS];
    int close_count = 0;
    bool need_wake = false;
    pthread_mutex_lock(&host->mu);
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        tr_session_t *s = host->sessions[i];
        if (!s || !s->device_id[0] || strcmp(s->device_id, id) != 0) continue;
        if (tr_host_detach_session_locked(host, s)) {
            to_close[close_count++] = s;
        }
    }
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        pending_offer_t *po = &host->pending_offers_list[i];
        if (po->active && po->device_id[0] && strcmp(po->device_id, id) == 0) {
            po->revoked = true;
        }
    }
    if (close_count > 0) {
        tr_host_refresh_idle_inhibit_locked(host);
        need_wake = tr_host_update_idle_state_locked(host);
    }
    pthread_mutex_unlock(&host->mu);

    if (close_count > 0) {
        tr_host_sync_sleep_inhibit(host);
    }
    for (int i = 0; i < close_count; ++i) {
        tr_host_teardown_session_resources(to_close[i]);
    }
    if (need_wake) tr_host_wake_reaper(host);

    char body[96];
    int n = snprintf(body, sizeof(body), "{\"ok\":true,\"sessionsClosed\":%d}", close_count);
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        tailhttp_send_error(conn, 500, "Error", NULL, false);
        return;
    }
    access_send_json_no_store(conn, 200, body, (size_t)n, NULL);
}

static bool access_parse_pending_action(const char *path, const char *suffix,
                                        char *id, size_t id_cap) {
    if (!path || !suffix || !id || id_cap == 0) return false;
    const char *prefix = TR_HOST_ACCESS_ADMIN_PREFIX "/pending/";
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return false;
    const char *rest = path + plen;
    size_t rlen = strlen(rest);
    size_t slen = strlen(suffix);
    if (rlen <= slen || strcmp(rest + rlen - slen, suffix) != 0) return false;
    size_t idlen = rlen - slen;
    if (idlen >= id_cap) return false;
    memcpy(id, rest, idlen);
    id[idlen] = '\0';
    if (!access_is_valid_id(id)) return false;
    return true;
}

static bool access_parse_device_revoke(const char *path, char *id, size_t id_cap) {
    if (!path || !id || id_cap == 0) return false;
    const char *prefix = TR_HOST_ACCESS_ADMIN_PREFIX "/devices/";
    size_t plen = strlen(prefix);
    if (strncmp(path, prefix, plen) != 0) return false;
    const char *rest = path + plen;
    const char *suffix = "/revoke";
    size_t rlen = strlen(rest);
    size_t slen = strlen(suffix);
    if (rlen <= slen || strcmp(rest + rlen - slen, suffix) != 0) return false;
    size_t idlen = rlen - slen;
    if (idlen >= id_cap) return false;
    memcpy(id, rest, idlen);
    id[idlen] = '\0';
    if (!access_is_valid_id(id)) return false;
    return true;
}

static void access_send_state(tr_host_t *host, tailhttp_conn_t *conn) {
    static const char disabled_state[] =
        "{\"enabled\":false,\"pending\":[],\"devices\":[],"
        "\"selfEnroll\":{\"active\":false,\"expiresAt\":0}}";
    struct tr_host_access *a = host->access;
    if (!tr_host_access_enabled(host) || !a) {
        access_send_json_no_store(conn, 200, disabled_state,
                                  sizeof(disabled_state) - 1, NULL);
        return;
    }
    access_pending_t *pends = (access_pending_t *)calloc(TR_HOST_ACCESS_MAX_PENDING, sizeof(*pends));
    access_device_t *devs = (access_device_t *)calloc(TR_HOST_ACCESS_MAX_DEVICES, sizeof(*devs));
    if (!pends || !devs) {
        free(pends);
        free(devs);
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
        return;
    }
    int pending_count = 0;
    int device_count = 0;
    int64_t now = access_now_sec();
    bool enroll_active = false;
    int64_t enroll_expires = 0;
    pthread_mutex_lock(&a->mu);
    access_prune_locked(a, now);
    if (a->enroll.active) {
        enroll_active = true;
        enroll_expires = a->enroll.expires_at;
    }
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        access_pending_t *p = &a->pending[i];
        if (!p->active || p->denied) continue;
        pends[pending_count++] = *p;
    }
    for (int i = 0; i < TR_HOST_ACCESS_MAX_DEVICES; ++i) {
        access_device_t *d = &a->devices[i];
        if (!d->active) continue;
        devs[device_count++] = *d;
    }
    pthread_mutex_unlock(&a->mu);

    uint32_t active_sessions[TR_HOST_ACCESS_MAX_DEVICES];
    memset(active_sessions, 0, sizeof(active_sessions));
    pthread_mutex_lock(&host->mu);
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        tr_session_t *s = host->sessions[i];
        if (!s || !s->device_id[0]) continue;
        for (int j = 0; j < device_count; ++j) {
            if (strcmp(s->device_id, devs[j].id) == 0) {
                active_sessions[j]++;
                break;
            }
        }
    }
    pthread_mutex_unlock(&host->mu);

    tr_jb_t jb;
    tr_jb_init(&jb, 1024);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "enabled", true);
    tr_jb_kv_arr_begin(&jb, "pending");
    for (int i = 0; i < pending_count; ++i) {
        access_pending_t *p = &pends[i];
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", p->id);
        tr_jb_kv_str(&jb, "code", p->pairing_code);
        tr_jb_kv_str(&jb, "login", p->login);
        tr_jb_kv_str(&jb, "name", p->name);
        tr_jb_kv_str(&jb, "peer", p->peer);
        tr_jb_kv_str(&jb, "ip", p->ip);
        tr_jb_kv_str(&jb, "userAgent", p->user_agent);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)p->created_at);
        tr_jb_kv_uint(&jb, "expiresAt", (uint64_t)p->expires_at);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    tr_jb_kv_arr_begin(&jb, "devices");
    for (int i = 0; i < device_count; ++i) {
        access_device_t *d = &devs[i];
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", d->id);
        tr_jb_kv_str(&jb, "login", d->login);
        tr_jb_kv_str(&jb, "name", d->name);
        tr_jb_kv_str(&jb, "peer", d->peer);
        tr_jb_kv_str(&jb, "ip", d->ip);
        tr_jb_kv_str(&jb, "userAgent", d->user_agent);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)d->created_at);
        tr_jb_kv_uint(&jb, "lastSeen", (uint64_t)d->last_seen);
        tr_jb_kv_uint(&jb, "activeSessions", active_sessions[i]);
        tr_jb_kv_bool(&jb, "unattended", d->unattended);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    tr_jb_kv_obj_begin(&jb, "selfEnroll");
    tr_jb_kv_bool(&jb, "active", enroll_active);
    tr_jb_kv_uint(&jb, "expiresAt", (uint64_t)enroll_expires);
    tr_jb_obj_end(&jb);
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);

    for (int i = 0; i < pending_count; ++i) {
        access_secure_wipe(pends[i].token_hash, sizeof(pends[i].token_hash));
    }
    for (int i = 0; i < device_count; ++i) {
        access_secure_wipe(devs[i].token_hash, sizeof(devs[i].token_hash));
    }
    free(pends);
    free(devs);

    if (!json) {
        tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
        return;
    }
    access_send_json_no_store(conn, 200, json, len, NULL);
    free(json);
}

void tr_host_access_handle_admin(tr_host_t *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req) {
    const char *path = req->path;
    bool is_get = strcmp(req->method, "GET") == 0;
    bool is_post = strcmp(req->method, "POST") == 0;

    if (strcmp(path, TR_HOST_ACCESS_ADMIN_PREFIX) == 0) {
        if (!is_get) {
            tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
            return;
        }
        access_send_state(host, conn);
        return;
    }
    if (strcmp(path, TR_HOST_ACCESS_ADMIN_PREFIX "/devices") == 0) {
        if (!is_post) {
            tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
            return;
        }
        access_handle_device_add(host, conn, req);
        return;
    }
    if (strcmp(path, TR_HOST_ACCESS_SELF_ENROLL_START_PATH) == 0 ||
        strcmp(path, TR_HOST_ACCESS_SELF_ENROLL_CANCEL_PATH) == 0) {
        if (!is_post) {
            tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
            return;
        }
        bool is_start = strcmp(path, TR_HOST_ACCESS_SELF_ENROLL_START_PATH) == 0;
        if (!tr_host_access_enabled(host) || !host->access) {
            access_send_disabled(conn);
            return;
        }
        if (is_start) access_handle_enroll_start(host, conn);
        else access_handle_enroll_cancel(host, conn);
        return;
    }
    char id[TR_HOST_ACCESS_ID_MAX + 1];
    bool is_approve = access_parse_pending_action(path, "/approve", id, sizeof(id));
    bool is_deny = !is_approve && access_parse_pending_action(path, "/deny", id, sizeof(id));
    if (is_approve || is_deny) {
        if (!is_post) {
            tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
            return;
        }
        if (!tr_host_access_enabled(host) || !host->access) {
            access_send_disabled(conn);
            return;
        }
        if (is_approve) {
            access_handle_approve(host, conn, id);
        } else {
            access_handle_deny(host, conn, id);
        }
        return;
    }
    if (access_parse_device_revoke(path, id, sizeof(id))) {
        if (!is_post) {
            tailhttp_send_error(conn, 405, "Method not allowed", NULL, false);
            return;
        }
        if (!tr_host_access_enabled(host) || !host->access) {
            access_send_disabled(conn);
            return;
        }
        access_handle_revoke(host, conn, id);
        return;
    }
    tailhttp_send_error(conn, 404, "Not found", NULL, false);
}

#ifdef TAILREMOTE_ACCESS_TEST_HOOKS
void tr_host_access_test_set_live_self_ips(bool enumeration_ok, const char *const *ips,
                                           size_t count) {
    g_self_live_override = true;
    g_self_live_ok = enumeration_ok;
    memset(g_self_live_ips, 0, sizeof(g_self_live_ips));
    g_self_live_count = 0;
    g_self_live_overflow = false;
    if (!enumeration_ok || !ips) return;
    access_self_ip_set_t set;
    memset(&set, 0, sizeof(set));
    for (size_t i = 0; i < count; ++i) access_self_ip_set_add(&set, ips[i]);
    memcpy(g_self_live_ips, set.ips, sizeof(g_self_live_ips));
    g_self_live_count = set.count;
    g_self_live_overflow = set.overflow;
}

void tr_host_access_test_clear_live_self_ips(void) {
    g_self_live_override = false;
    g_self_live_ok = false;
    memset(g_self_live_ips, 0, sizeof(g_self_live_ips));
    g_self_live_count = 0;
    g_self_live_overflow = false;
}

void tr_host_access_test_expire_all_pending(tr_host_t *host) {
    if (!host || !host->access) return;
    struct tr_host_access *a = host->access;
    pthread_mutex_lock(&a->mu);
    for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
        if (a->pending[i].active) a->pending[i].expires_at = 0;
    }
    pthread_mutex_unlock(&a->mu);
}

void tr_host_access_test_expire_all_enrollments(tr_host_t *host) {
    if (!host || !host->access) return;
    struct tr_host_access *a = host->access;
    pthread_mutex_lock(&a->mu);
    if (a->enroll.active) a->enroll.expires_at = 0;
    pthread_mutex_unlock(&a->mu);
}
#endif
