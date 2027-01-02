#include "tr_direct.h"
#include "tr_settings.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DENIED_STORE_NAME "denied-sources.json"
#define DENIED_STORE_VERSION 1
#define DENIED_STORE_MAX_BYTES 32768

static const char *transport_name(tr_auth_transport_t transport) {
    switch (transport) {
    case TR_AUTH_TRANSPORT_SERVE:
        return "serve";
    case TR_AUTH_TRANSPORT_DIRECT:
        return "direct";
    }
    return NULL;
}

static bool transport_from_name(const char *name, tr_auth_transport_t *out) {
    if (!name || !out) return false;
    if (strcmp(name, "serve") == 0) {
        *out = TR_AUTH_TRANSPORT_SERVE;
        return true;
    }
    if (strcmp(name, "direct") == 0) {
        *out = TR_AUTH_TRANSPORT_DIRECT;
        return true;
    }
    return false;
}

static bool valid_stored_ip(const char *ip) {
    if (!ip || !ip[0]) return false;
    size_t len = strlen(ip);
    if (len >= 64) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)ip[i];
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

static bool denied_store_path(char path[PATH_MAX]) {
    return tr_settings_file_path(path, PATH_MAX, DENIED_STORE_NAME);
}

bool tr_denied_store_save(const tr_auth_denied_t *entries, size_t count) {
    if (!entries && count > 0) return false;
    char path[PATH_MAX];
    if (!denied_store_path(path)) return false;

    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_int(&jb, "v", DENIED_STORE_VERSION);
    tr_jb_kv_arr_begin(&jb, "denied");
    size_t stored = 0;
    for (size_t i = 0; i < count && stored < TR_AUTH_MAX_DENIED; ++i) {
        const tr_auth_denied_t *e = &entries[i];
        if (!e->active) continue;
        const char *transport = transport_name(e->transport);
        if (!transport || !valid_stored_ip(e->ip)) continue;
        bool duplicate = false;
        for (size_t j = 0; j < i; ++j) {
            const tr_auth_denied_t *prev = &entries[j];
            if (prev->active && prev->transport == e->transport &&
                strcmp(prev->ip, e->ip) == 0) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "ip", e->ip);
        tr_jb_kv_str(&jb, "transport", transport);
        tr_jb_obj_end(&jb);
        ++stored;
    }
    tr_jb_arr_end(&jb);
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    if (!json) return false;
    bool ok = tr_settings_write_atomic_0600(path, json, len);
    free(json);
    return ok;
}

size_t tr_denied_store_load(tr_auth_denied_t *out, size_t cap) {
    if (!out || cap == 0) return 0;
    char path[PATH_MAX];
    if (!denied_store_path(path)) return 0;
    if (!tr_settings_verify_parent_dir(path)) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_size <= 0 || st.st_size > DENIED_STORE_MAX_BYTES) {
        close(fd);
        return 0;
    }
    char buf[DENIED_STORE_MAX_BYTES + 1];
    size_t n = 0;
    while (n < sizeof(buf) - 1) {
        ssize_t r = read(fd, buf + n, sizeof(buf) - 1 - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    buf[n] = '\0';
    tr_jv_t *root = tr_json_parse(buf, n);
    if (!tr_jv_is_obj(root) ||
        tr_jv_i64(tr_jv_get(root, "v"), 0) != DENIED_STORE_VERSION) {
        tr_json_free(root);
        return 0;
    }
    const tr_jv_t *list = tr_jv_get(root, "denied");
    if (!tr_jv_is_arr(list)) {
        tr_json_free(root);
        return 0;
    }
    size_t stored = 0;
    size_t total = tr_jv_len(list);
    for (size_t i = 0; i < total && stored < cap; ++i) {
        const tr_jv_t *item = tr_jv_at(list, i);
        if (!tr_jv_is_obj(item)) continue;
        const tr_jv_t *ip_v = tr_jv_get(item, "ip");
        const tr_jv_t *transport_v = tr_jv_get(item, "transport");
        if (!tr_jv_is_str(ip_v) || !tr_jv_is_str(transport_v)) continue;
        const char *ip = tr_jv_str(ip_v, "");
        tr_auth_transport_t transport = TR_AUTH_TRANSPORT_SERVE;
        if (!transport_from_name(tr_jv_str(transport_v, ""), &transport)) continue;
        if (!valid_stored_ip(ip)) continue;
        bool duplicate = false;
        for (size_t j = 0; j < stored; ++j) {
            if (out[j].active && out[j].transport == transport &&
                strcmp(out[j].ip, ip) == 0) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        memset(&out[stored], 0, sizeof(out[stored]));
        out[stored].active = true;
        out[stored].transport = transport;
        snprintf(out[stored].ip, sizeof(out[stored].ip), "%s", ip);
        ++stored;
    }
    tr_json_free(root);
    return stored;
}
