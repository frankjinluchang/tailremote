#include "tr_direct.h"
#include "tr_settings.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void hex_encode(const unsigned char *data, size_t bytes, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < bytes; i++) {
        out[i * 2] = hex[data[i] >> 4];
        out[i * 2 + 1] = hex[data[i] & 15];
    }
    out[bytes * 2] = 0;
}

bool tr_host_generate_random_hex(char *out, size_t bytes) {
    unsigned char raw[32];
    if (!out || !bytes || bytes > sizeof(raw) || RAND_bytes(raw, (int)bytes) != 1) return false;
    hex_encode(raw, bytes, out);
    return true;
}

bool tr_auth_sha256_hex(const char *secret, char out[65]) {
    if (!secret || !out) return false;
    unsigned char digest[32];
    if (!EVP_Digest(secret, strlen(secret), digest, NULL, EVP_sha256(), NULL)) return false;
    hex_encode(digest, sizeof(digest), out);
    return true;
}

int64_t tr_auth_now_sec(void) {
    time_t t = time(NULL);
    return t > 0 ? (int64_t)t : 0;
}

static bool valid_device_id(const char *id) {
    return id && strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32;
}

static bool credential_path(const char *id, char path[PATH_MAX]) {
    if (!valid_device_id(id)) return false;
    char name[48];
    snprintf(name, sizeof(name), "trusted-%s", id);
    return tr_settings_file_path(path, PATH_MAX, name);
}

static void copy_field(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) src = "";
    snprintf(dst, cap, "%s", src);
}

static bool device_from_json(const tr_jv_t *root, const char *expected_id,
                             tr_auth_device_t *out) {
    memset(out, 0, sizeof(*out));
    if (!tr_jv_is_obj(root)) return false;
    if (tr_jv_i64(tr_jv_get(root, "v"), 0) != 2) return false;
    const char *id = tr_jv_str(tr_jv_get(root, "id"), "");
    if (!valid_device_id(id)) return false;
    if (expected_id && strcmp(id, expected_id) != 0) return false;
    copy_field(out->id, sizeof(out->id), id);
    copy_field(out->name, sizeof(out->name), tr_jv_str(tr_jv_get(root, "name"), ""));
    copy_field(out->platform, sizeof(out->platform),
               tr_jv_str(tr_jv_get(root, "platform"), ""));
    copy_field(out->digest, sizeof(out->digest), tr_jv_str(tr_jv_get(root, "digest"), ""));
    copy_field(out->cookie, sizeof(out->cookie), tr_jv_str(tr_jv_get(root, "cookie"), ""));
    copy_field(out->transport, sizeof(out->transport),
               tr_jv_str(tr_jv_get(root, "transport"), ""));
    copy_field(out->ip, sizeof(out->ip), tr_jv_str(tr_jv_get(root, "ip"), ""));
    copy_field(out->login, sizeof(out->login), tr_jv_str(tr_jv_get(root, "login"), ""));
    out->created_at = tr_jv_i64(tr_jv_get(root, "createdAt"), 0);
    out->last_seen = tr_jv_i64(tr_jv_get(root, "lastSeen"), 0);
    out->unattended = tr_jv_bool(tr_jv_get(root, "unattended"), false);
    out->secure = tr_jv_bool(tr_jv_get(root, "secure"), false);
    out->legacy_cookie = tr_jv_bool(tr_jv_get(root, "legacyCookie"), false);
    return true;
}

static bool load_device(const char *id, tr_auth_device_t *out) {
    char path[PATH_MAX];
    if (!credential_path(id, path)) return false;
    if (!tr_settings_verify_parent_dir(path)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_size <= 0 || st.st_size > 8192) {
        close(fd);
        return false;
    }
    char buf[8193];
    size_t n = 0;
    while (n < sizeof(buf) - 1) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - 1 - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    buf[n] = '\0';
    tr_jv_t *root = tr_json_parse(buf, n);
    bool ok = device_from_json(root, id, out);
    tr_json_free(root);
    return ok;
}

bool tr_credential_store_device(const tr_auth_device_t *dev) {
    char path[PATH_MAX];
    if (!dev || !credential_path(dev->id, path)) return false;
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_int(&jb, "v", 2);
    tr_jb_kv_str(&jb, "id", dev->id);
    tr_jb_kv_str(&jb, "name", dev->name);
    tr_jb_kv_str(&jb, "platform", dev->platform);
    tr_jb_kv_str(&jb, "digest", dev->digest);
    tr_jb_kv_str(&jb, "cookie", dev->cookie);
    tr_jb_kv_str(&jb, "transport", dev->transport);
    tr_jb_kv_str(&jb, "ip", dev->ip);
    tr_jb_kv_str(&jb, "login", dev->login);
    tr_jb_kv_int(&jb, "createdAt", dev->created_at);
    tr_jb_kv_int(&jb, "lastSeen", dev->last_seen);
    tr_jb_kv_bool(&jb, "unattended", dev->unattended);
    tr_jb_kv_bool(&jb, "secure", dev->secure);
    tr_jb_kv_bool(&jb, "legacyCookie", dev->legacy_cookie);
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    if (!json) return false;
    bool ok = tr_settings_write_atomic_0600(path, json, len);
    free(json);
    return ok;
}

static int device_cmp(const void *a, const void *b) {
    const tr_auth_device_t *da = (const tr_auth_device_t *)a;
    const tr_auth_device_t *db = (const tr_auth_device_t *)b;
    if (da->created_at != db->created_at) return da->created_at < db->created_at ? -1 : 1;
    return strcmp(da->id, db->id);
}

size_t tr_credential_load_all(tr_auth_device_t *out, size_t cap) {
    char dir[PATH_MAX];
    if (!tr_settings_file_path(dir, sizeof(dir), ".")) return 0;
    if (!tr_settings_verify_parent_dir(dir)) return 0;
    DIR *d = opendir(dir);
    if (!d) return 0;
    size_t count = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "trusted-", 8) != 0) continue;
        const char *id = e->d_name + 8;
        tr_auth_device_t dev;
        if (!load_device(id, &dev)) continue;
        if (out && count < cap) out[count] = dev;
        count++;
    }
    closedir(d);
    if (!out || cap == 0) return count;
    size_t stored = count < cap ? count : cap;
    if (stored > 1) qsort(out, stored, sizeof(*out), device_cmp);
    return stored;
}

size_t tr_credential_count(void) {
    return tr_credential_load_all(NULL, 0);
}

bool tr_credential_find_cookie(const char *cookie_digest, tr_auth_device_t *out) {
    if (!cookie_digest || strlen(cookie_digest) != 64) return false;
    tr_auth_device_t devices[TR_AUTH_MAX_DEVICES];
    size_t n = tr_credential_load_all(devices, TR_AUTH_MAX_DEVICES);
    for (size_t i = 0; i < n; ++i) {
        if (devices[i].cookie[0] && strlen(devices[i].cookie) == 64 &&
            CRYPTO_memcmp(devices[i].cookie, cookie_digest, 64) == 0) {
            if (out) *out = devices[i];
            return true;
        }
    }
    return false;
}

bool tr_credential_auth(const char *id, const char *secret, tr_auth_device_t *out) {
    if (!id || !secret || !secret[0]) return false;
    tr_auth_device_t dev;
    if (!load_device(id, &dev)) return false;
    char digest[65];
    if (!tr_auth_sha256_hex(secret, digest)) return false;
    if (strlen(dev.digest) != 64 || CRYPTO_memcmp(dev.digest, digest, 64) != 0) {
        OPENSSL_cleanse(digest, sizeof(digest));
        return false;
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    if (out) *out = dev;
    return true;
}

bool tr_credential_remove(const char *id, tr_auth_device_t *removed) {
    if (!valid_device_id(id)) return false;
    tr_auth_device_t dev;
    if (!load_device(id, &dev)) return false;
    char path[PATH_MAX];
    if (!credential_path(id, path)) return false;
    if (unlink(path) != 0) return false;
    if (removed) *removed = dev;
    return true;
}

bool tr_credential_exists(const char *id) {
    tr_auth_device_t dev;
    return load_device(id, &dev);
}

bool tr_credential_verify(const char *id, const char *secret) {
    return tr_credential_auth(id, secret, NULL);
}

bool tr_credential_store(const char *id, const char *secret, const char *name) {
    if (!valid_device_id(id) || !secret || !secret[0]) return false;
    tr_auth_device_t existing;
    bool had = load_device(id, &existing);
    if (!had && tr_credential_count() >= TR_AUTH_MAX_DEVICES) return false;
    tr_auth_device_t dev;
    memset(&dev, 0, sizeof(dev));
    copy_field(dev.id, sizeof(dev.id), id);
    copy_field(dev.name, sizeof(dev.name), name ? name : "");
    copy_field(dev.transport, sizeof(dev.transport), "direct");
    if (!tr_auth_sha256_hex(secret, dev.digest)) return false;
    dev.created_at = tr_auth_now_sec();
    dev.last_seen = dev.created_at;
    dev.secure = true;
    return tr_credential_store_device(&dev);
}

int tr_direct_credentials(const char *revoke) {
    if (revoke) {
        if (!tr_credential_remove(revoke, NULL)) {
            fprintf(stderr, "Could not revoke this credential.\n");
            return 1;
        }
        return 0;
    }
    tr_auth_device_t *devices = (tr_auth_device_t *)calloc(TR_AUTH_MAX_DEVICES, sizeof(*devices));
    if (!devices) return 1;
    size_t n = tr_credential_load_all(devices, TR_AUTH_MAX_DEVICES);
    for (size_t i = 0; i < n; ++i) {
        printf("%s  %s\n", devices[i].id, devices[i].name);
    }
    free(devices);
    return 0;
}
