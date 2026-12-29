#include "tr_settings.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#ifdef __linux__
#include <sys/random.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

/* Environment path overrides must name a file under an explicit absolute
 * directory. Reject relative/pathless values, trailing slashes, and empty,
 * "." or ".." components so local.key, settings.json, and access.json can
 * never resolve through the process CWD or an ambiguous directory. */
static bool settings_path_override_is_safe(const char *path) {
    if (!path || path[0] != '/') return false;
    size_t len = strlen(path);
    if (len < 3 || len >= PATH_MAX) return false;
    if (path[len - 1] == '/') return false;
    bool has_parent = false;
    const char *p = path + 1;
    while (*p) {
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t seg_len = (size_t)(p - seg);
        if (seg_len == 0 ||
            (seg_len == 1 && seg[0] == '.') ||
            (seg_len == 2 && seg[0] == '.' && seg[1] == '.')) {
            return false;
        }
        if (*p == '/') {
            has_parent = true;
            p++;
        }
    }
    return has_parent;
}

static bool verify_or_repair_parent_dir(const char *path, bool create_missing) {
    if (!path || path[0] != '/') return false;
    char dir[PATH_MAX];
    int written = snprintf(dir, sizeof(dir), "%s", path);
    if (written <= 0 || (size_t)written >= sizeof(dir)) return false;
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) return false;
    *slash = '\0';

    if (create_missing) {
        for (char *p = dir + 1; *p; ++p) {
            if (*p == '/') {
                *p = '\0';
                (void)mkdir(dir, 0755);
                *p = '/';
            }
        }
        (void)mkdir(dir, 0700);
    }

    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return false;
    }
    uid_t uid = geteuid();
    if (st.st_uid == uid) {
        if ((st.st_mode & 0777) != 0700) {
            if (chmod(dir, 0700) != 0) return false;
        }
        return true;
    }
    return st.st_uid == 0 && (st.st_mode & S_ISVTX) != 0;
}

bool tr_settings_config_dir(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0]) {
        int n = snprintf(out, cap, "%s/tailremote", xdg);
        return n > 0 && (size_t)n < cap;
    }
    const char *home = getenv("HOME");
    if (!home || !home[0]) return false;
    int n = snprintf(out, cap, "%s/.config/tailremote", home);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_path(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    const char *override = getenv("TAILREMOTE_SETTINGS_PATH");
    if (override && override[0]) {
        if (!settings_path_override_is_safe(override)) return false;
        int n = snprintf(out, cap, "%s", override);
        return n > 0 && (size_t)n < cap;
    }
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/settings.json", dir);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_access_path(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    const char *override = getenv("TAILREMOTE_ACCESS_PATH");
    if (override && override[0]) {
        if (!settings_path_override_is_safe(override)) return false;
        int n = snprintf(out, cap, "%s", override);
        return n > 0 && (size_t)n < cap;
    }
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/access.json", dir);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_tls_dir(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    const char *override = getenv("TAILREMOTE_TLS_DIR");
    if (override && override[0]) {
        if (!settings_path_override_is_safe(override)) return false;
        int n = snprintf(out, cap, "%s", override);
        return n > 0 && (size_t)n < cap;
    }
    const char *settings = getenv("TAILREMOTE_SETTINGS_PATH");
    if (settings && settings[0]) {
        if (!settings_path_override_is_safe(settings)) return false;
        char dir[PATH_MAX];
        int w = snprintf(dir, sizeof(dir), "%s", settings);
        if (w <= 0 || (size_t)w >= sizeof(dir)) return false;
        char *slash = strrchr(dir, '/');
        if (!slash || slash == dir) return false;
        *slash = '\0';
        int n = snprintf(out, cap, "%s/tls", dir);
        return n > 0 && (size_t)n < cap;
    }
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/tls", dir);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_verify_parent_dir(const char *path) {
    if (!path || !path[0]) return false;
    return verify_or_repair_parent_dir(path, false);
}

int tr_settings_lock_acquire(const char *path) {
    if (!path || !path[0]) return -1;
    if (!verify_or_repair_parent_dir(path, true)) return -1;

    char lock_path[PATH_MAX];
    int n = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (n <= 0 || (size_t)n >= sizeof(lock_path)) return -1;

    int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        return -1;
    }
    (void)fchmod(fd, 0600);

    while (flock(fd, LOCK_EX) != 0) {
        if (errno == EINTR) continue;
        close(fd);
        return -1;
    }
    return fd;
}

void tr_settings_lock_release(int lock_fd) {
    if (lock_fd < 0) return;
    (void)flock(lock_fd, LOCK_UN);
    close(lock_fd);
}

bool tr_settings_write_atomic_0600(const char *path, const char *data, size_t len) {
    if (!path || !path[0] || (!data && len > 0)) return false;
    if (!verify_or_repair_parent_dir(path, true)) return false;

    char tmp[PATH_MAX];
    int fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        uint8_t rnd[8] = {0};
        size_t got = 0;
#ifdef __linux__
        while (got < sizeof(rnd)) {
            ssize_t r = getrandom(rnd + got, sizeof(rnd) - got, 0);
            if (r > 0) {
                got += (size_t)r;
                continue;
            }
            if (r < 0 && errno == EINTR) continue;
            break;
        }
#endif
        if (got < sizeof(rnd)) {
            int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            if (ufd >= 0) {
                while (got < sizeof(rnd)) {
                    ssize_t r = read(ufd, rnd + got, sizeof(rnd) - got);
                    if (r > 0) {
                        got += (size_t)r;
                        continue;
                    }
                    if (r < 0 && errno == EINTR) continue;
                    break;
                }
                close(ufd);
            }
        }
        static const char hex[] = "0123456789abcdef";
        char suffix[17];
        for (size_t i = 0; i < sizeof(rnd); ++i) {
            suffix[i * 2] = hex[rnd[i] >> 4];
            suffix[i * 2 + 1] = hex[rnd[i] & 0x0F];
        }
        suffix[16] = '\0';
        int tn = snprintf(tmp, sizeof(tmp), "%s.%ld.%s.tmp", path, (long)getpid(), suffix);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp)) return false;
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) break;
        if (errno != EEXIST) return false;
    }
    if (fd < 0) return false;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        (void)unlink(tmp);
        return false;
    }

    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            (void)unlink(tmp);
            return false;
        }
        written += (size_t)n;
    }

    if (fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp);
        return false;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp);
        return false;
    }
    if (rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return false;
    }
    return true;
}

bool tr_settings_is_valid_direct_port(int port, uint16_t host_port) {
    if (port < 1024 || port > 65535) return false;
    if (port == 7443 || port == 17581) return false;
    if (host_port != 0 && port == (int)host_port) return false;
    return true;
}

bool tr_settings_parse_direct_port_jv(const tr_jv_t *v, uint16_t host_port, uint16_t *port_out) {
    if (!v || v->type != TR_JV_NUMBER) return false;
    int64_t p = 0;
    if (v->u.num.is_int) {
        p = v->u.num.i;
    } else {
        double d = v->u.num.d;
        if (!(d >= 1024.0 && d <= 65535.0)) return false;
        int64_t di = (int64_t)d;
        if ((double)di != d) return false;
        p = di;
    }
    if (p < 1024 || p > 65535) return false;
    if (!tr_settings_is_valid_direct_port((int)p, host_port)) return false;
    if (port_out) *port_out = (uint16_t)p;
    return true;
}

static tr_jv_t *read_settings_doc(void) {
    char path[PATH_MAX];
    if (!tr_settings_path(path, sizeof(path))) return NULL;
    if (!verify_or_repair_parent_dir(path, false)) return NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        close(fd);
        return NULL;
    }
    if ((st.st_mode & 0777) != 0600) {
        (void)fchmod(fd, 0600);
    }
    enum { kMaxBytes = 65536 };
    char *buf = (char *)malloc(kMaxBytes);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t n = 0;
    while (n < (size_t)(kMaxBytes - 1)) {
        ssize_t r = read(fd, buf + n, (size_t)(kMaxBytes - 1) - n);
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
        return NULL;
    }
    buf[n] = '\0';
    tr_jv_t *root = tr_json_parse(buf, n);
    free(buf);
    if (!tr_jv_is_obj(root)) {
        tr_json_free(root);
        return NULL;
    }
    return root;
}

static void parse_direct_from_doc(const tr_jv_t *root, tr_direct_settings_t *out) {
    memset(out, 0, sizeof(*out));
    out->enabled = false;
    out->has_enabled = false;
    out->port = TR_DIRECT_DEFAULT_PORT;
    if (!root) return;

    const tr_jv_t *dn = tr_jv_get(root, "directNetwork");
    if (!tr_jv_is_obj(dn)) return;
    const tr_jv_t *en = tr_jv_get(dn, "enabled");
    if (en && en->type == TR_JV_BOOL) {
        out->enabled = en->u.b;
        out->has_enabled = true;
    }
    uint16_t p = TR_DIRECT_DEFAULT_PORT;
    if (tr_settings_parse_direct_port_jv(tr_jv_get(dn, "port"), 0, &p)) {
        out->port = p;
    }
    /* Legacy `directNetwork.token` values are deliberately ignored: browser
     * access is approval-only and the next save omits the field. */
}

static bool parse_share_tab_from_doc(const tr_jv_t *root) {
    if (!root) return false;
    const char *tab = tr_jv_str(tr_jv_get(root, "shareTab"), NULL);
    return (tab && strcmp(tab, "direct") == 0);
}

static bool parse_embedded_cursor_from_doc(const tr_jv_t *root) {
    if (!root) return true;
    const tr_jv_t *v = tr_jv_get(root, "embeddedCursor");
    if (!v || !tr_jv_is_bool(v)) return true;
    return tr_jv_bool(v, true);
}

static tr_scroll_direction_t parse_scroll_direction_from_doc(const tr_jv_t *root) {
    const char *value = root ? tr_jv_str(tr_jv_get(root, "scrollDirection"), NULL) : NULL;
    tr_scroll_direction_t direction;
    if (!tr_settings_scroll_direction_parse(value, &direction)) {
        return TR_SCROLL_DIRECTION_NATURAL;
    }
    return direction;
}

static bool fill_csprng_bytes(uint8_t *buf, size_t len) {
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
    int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (ufd < 0) return false;
    while (got < len) {
        ssize_t r = read(ufd, buf + got, len - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        close(ufd);
        return false;
    }
    close(ufd);
    return true;
}

static void write_jv_to_jb(tr_jb_t *jb, const tr_jv_t *v) {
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
        tr_jb_strn(jb, v->u.str.s ? v->u.str.s : "", v->u.str.len);
        break;
    case TR_JV_ARRAY:
        tr_jb_arr_begin(jb);
        for (size_t i = 0; i < v->u.arr.count; ++i) {
            write_jv_to_jb(jb, v->u.arr.items[i]);
        }
        tr_jb_arr_end(jb);
        break;
    case TR_JV_OBJECT:
        tr_jb_obj_begin(jb);
        for (size_t i = 0; i < v->u.obj.count; ++i) {
            if (!v->u.obj.pairs[i].key) continue;
            tr_jb_key(jb, v->u.obj.pairs[i].key);
            write_jv_to_jb(jb, v->u.obj.pairs[i].val);
        }
        tr_jb_obj_end(jb);
        break;
    }
}

/* Legacy settings could contain directNetwork.token. The shared Direct token
 * is retired: it is ignored on load and dropped whenever settings are
 * rewritten, even by saves of unrelated preferences. */
static void write_direct_network_without_token(tr_jb_t *jb, const tr_jv_t *v) {
    if (!tr_jv_is_obj(v)) {
        write_jv_to_jb(jb, v);
        return;
    }
    tr_jb_obj_begin(jb);
    for (size_t i = 0; i < v->u.obj.count; ++i) {
        const tr_jv_pair_t *pair = &v->u.obj.pairs[i];
        if (!pair->key || strcmp(pair->key, "token") == 0) continue;
        tr_jb_key(jb, pair->key);
        write_jv_to_jb(jb, pair->val);
    }
    tr_jb_obj_end(jb);
}

static void copy_other_root_keys(tr_jb_t *jb, const tr_jv_t *root,
                                 const char *skip1, const char *skip2) {
    if (!tr_jv_is_obj(root)) return;
    for (size_t i = 0; i < root->u.obj.count; ++i) {
        const char *k = root->u.obj.pairs[i].key;
        if (!k) continue;
        if (skip1 && strcmp(k, skip1) == 0) continue;
        if (skip2 && strcmp(k, skip2) == 0) continue;
        tr_jb_key(jb, k);
        if (strcmp(k, "directNetwork") == 0) {
            write_direct_network_without_token(jb, root->u.obj.pairs[i].val);
        } else {
            write_jv_to_jb(jb, root->u.obj.pairs[i].val);
        }
    }
}

static bool write_jb_atomic_locked(const char *path, tr_jb_t *jb) {
    size_t len = 0;
    char *json = tr_jb_take(jb, &len);
    if (!json) return false;
    bool ok = tr_settings_write_atomic_0600(path, json, len);
    free(json);
    return ok;
}

void tr_settings_load_direct(tr_direct_settings_t *out) {
    if (!out) return;
    tr_jv_t *root = read_settings_doc();
    parse_direct_from_doc(root, out);
    tr_json_free(root);
}

bool tr_settings_resolve_direct_enabled(const tr_direct_settings_t *cfg, bool tailscale_installed) {
    if (cfg && cfg->has_enabled) {
        return cfg->enabled;
    }
    return !tailscale_installed;
}

bool tr_settings_save_direct(const tr_direct_settings_t *cfg) {
    if (!cfg) return false;
    char path[PATH_MAX];
    if (!tr_settings_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    tr_jv_t *root = read_settings_doc();
    bool share_tab_direct = parse_share_tab_from_doc(root);
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    copy_other_root_keys(&jb, root, "directNetwork", "shareTab");
    tr_jb_kv_obj_begin(&jb, "directNetwork");
    tr_jb_kv_bool(&jb, "enabled", cfg->enabled);
    tr_jb_kv_uint(&jb, "port", cfg->port ? cfg->port : TR_DIRECT_DEFAULT_PORT);
    tr_jb_obj_end(&jb);
    tr_jb_kv_str(&jb, "shareTab", share_tab_direct ? "direct" : "tailscale");
    tr_jb_obj_end(&jb);
    tr_json_free(root);
    bool ok = write_jb_atomic_locked(path, &jb);
    tr_settings_lock_release(lock_fd);
    return ok;
}

bool tr_settings_load_share_tab_is_direct(void) {
    tr_jv_t *root = read_settings_doc();
    bool is_direct = parse_share_tab_from_doc(root);
    tr_json_free(root);
    return is_direct;
}

bool tr_settings_local_key_path(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    const char *override = getenv("TAILREMOTE_SETTINGS_PATH");
    if (override && override[0]) {
        if (!settings_path_override_is_safe(override)) return false;
        const char *slash = strrchr(override, '/');
        if (!slash || slash == override) return false;
        size_t dir_len = (size_t)(slash - override);
        int n = snprintf(out, cap, "%.*s/local.key", (int)dir_len, override);
        return n > 0 && (size_t)n < cap;
    }
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/local.key", dir);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_is_valid_local_key(const char *key) {
    if (!key) return false;
    size_t len = strlen(key);
    if (len != TR_LOCAL_KEY_HEX_LEN) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)key[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}


bool tr_settings_local_admin_port_path(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    const char *override = getenv("TAILREMOTE_SETTINGS_PATH");
    if (override && override[0]) {
        if (!settings_path_override_is_safe(override)) return false;
        const char *slash = strrchr(override, '/');
        if (!slash || slash == override) return false;
        size_t dir_len = (size_t)(slash - override);
        int n = snprintf(out, cap, "%.*s/local-admin.port", (int)dir_len, override);
        return n > 0 && (size_t)n < cap;
    }
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/local-admin.port", dir);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_write_local_admin_port(uint16_t port) {
    if (port == 0) return false;
    char path[PATH_MAX];
    if (!tr_settings_local_admin_port_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    char payload[16];
    int n = snprintf(payload, sizeof(payload), "%u\n", (unsigned)port);
    bool ok = (n > 0 && (size_t)n < sizeof(payload)) &&
              tr_settings_write_atomic_0600(path, payload, (size_t)n);
    tr_settings_lock_release(lock_fd);
    return ok;
}

bool tr_settings_read_local_admin_port(uint16_t *port_out) {
    if (port_out) *port_out = 0;
    char path[PATH_MAX];
    if (!tr_settings_local_admin_port_path(path, sizeof(path))) return false;
    if (!verify_or_repair_parent_dir(path, false)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0777) != 0600 || st.st_size <= 0 || st.st_size > 16) {
        close(fd);
        return false;
    }
    char buf[17];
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
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        --n;
    }
    buf[n] = '\0';
    if (n == 0) return false;
    unsigned long value = 0;
    for (size_t i = 0; i < n; ++i) {
        if (buf[i] < '0' || buf[i] > '9') return false;
        value = value * 10UL + (unsigned long)(buf[i] - '0');
        if (value > 65535UL) return false;
    }
    if (value == 0 || value > 65535UL) return false;
    if (port_out) *port_out = (uint16_t)value;
    return true;
}

void tr_settings_remove_local_admin_port(uint16_t expected_port) {
    /* Removal is scoped to the port this instance published so a replacement
     * instance's file is never deleted by a stale shutdown. */
    if (expected_port == 0) return;
    char path[PATH_MAX];
    if (!tr_settings_local_admin_port_path(path, sizeof(path))) return;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return;
    uint16_t current = 0;
    if (!tr_settings_read_local_admin_port(&current) || current != expected_port) {
        tr_settings_lock_release(lock_fd);
        return;
    }
    (void)unlink(path);
    tr_settings_lock_release(lock_fd);
}

bool tr_settings_write_local_key(const char *key) {
    if (!tr_settings_is_valid_local_key(key)) return false;
    char path[PATH_MAX];
    if (!tr_settings_local_key_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    char payload[TR_LOCAL_KEY_HEX_LEN + 2];
    int n = snprintf(payload, sizeof(payload), "%s\n", key);
    bool ok = (n == TR_LOCAL_KEY_HEX_LEN + 1) &&
              tr_settings_write_atomic_0600(path, payload, (size_t)n);
    tr_settings_lock_release(lock_fd);
    return ok;
}

bool tr_settings_read_local_key(char *out, size_t cap) {
    if (!out || cap < TR_LOCAL_KEY_HEX_LEN + 1) return false;
    out[0] = '\0';
    char path[PATH_MAX];
    if (!tr_settings_local_key_path(path, sizeof(path))) return false;
    if (!verify_or_repair_parent_dir(path, false)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) != 0 || st.st_size <= 0 || st.st_size > 256) {
        close(fd);
        return false;
    }
    char buf[257];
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
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        --n;
    }
    buf[n] = '\0';
    if (!tr_settings_is_valid_local_key(buf)) return false;
    memcpy(out, buf, TR_LOCAL_KEY_HEX_LEN + 1);
    return true;
}

static bool local_key_const_time_eq(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t la = strlen(a), lb = strlen(b);
    if (la == 0 || la != lb) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < la; ++i) {
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    }
    return diff == 0;
}

void tr_settings_remove_local_key(const char *expected_key) {
    /* Removal is always scoped to the caller's key. An empty/missing key must
     * never delete whatever another instance may have written. */
    if (!tr_settings_is_valid_local_key(expected_key)) return;
    char path[PATH_MAX];
    if (!tr_settings_local_key_path(path, sizeof(path))) return;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return;
    char current[TR_LOCAL_KEY_HEX_LEN + 1];
    if (!tr_settings_read_local_key(current, sizeof(current)) ||
        !local_key_const_time_eq(current, expected_key)) {
        tr_settings_lock_release(lock_fd);
        return;
    }
    (void)unlink(path);
    tr_settings_lock_release(lock_fd);
}

bool tr_settings_save_share_tab_is_direct(bool is_direct) {
    char path[PATH_MAX];
    if (!tr_settings_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    tr_jv_t *root = read_settings_doc();
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    copy_other_root_keys(&jb, root, "shareTab", NULL);
    tr_jb_kv_str(&jb, "shareTab", is_direct ? "direct" : "tailscale");
    tr_jb_obj_end(&jb);
    tr_json_free(root);
    bool ok = write_jb_atomic_locked(path, &jb);
    tr_settings_lock_release(lock_fd);
    return ok;
}

bool tr_settings_load_embedded_cursor(void) {
    tr_jv_t *root = read_settings_doc();
    bool enabled = parse_embedded_cursor_from_doc(root);
    tr_json_free(root);
    return enabled;
}

bool tr_settings_save_embedded_cursor(bool enabled) {
    char path[PATH_MAX];
    if (!tr_settings_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    tr_jv_t *root = read_settings_doc();
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    copy_other_root_keys(&jb, root, "embeddedCursor", NULL);
    tr_jb_kv_bool(&jb, "embeddedCursor", enabled);
    tr_jb_obj_end(&jb);
    tr_json_free(root);
    bool ok = write_jb_atomic_locked(path, &jb);
    tr_settings_lock_release(lock_fd);
    return ok;
}

const char *tr_settings_scroll_direction_name(tr_scroll_direction_t direction) {
    return direction == TR_SCROLL_DIRECTION_TRADITIONAL ? "traditional" : "natural";
}

bool tr_settings_scroll_direction_parse(const char *value, tr_scroll_direction_t *out) {
    if (!value || !value[0]) return false;
    if (strcmp(value, "natural") == 0) {
        if (out) *out = TR_SCROLL_DIRECTION_NATURAL;
        return true;
    }
    if (strcmp(value, "traditional") == 0) {
        if (out) *out = TR_SCROLL_DIRECTION_TRADITIONAL;
        return true;
    }
    return false;
}

tr_scroll_direction_t tr_settings_load_scroll_direction(void) {
    tr_jv_t *root = read_settings_doc();
    tr_scroll_direction_t direction = parse_scroll_direction_from_doc(root);
    tr_json_free(root);
    return direction;
}

bool tr_settings_save_scroll_direction(tr_scroll_direction_t direction) {
    char path[PATH_MAX];
    if (!tr_settings_path(path, sizeof(path))) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    tr_jv_t *root = read_settings_doc();
    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    copy_other_root_keys(&jb, root, "scrollDirection", NULL);
    tr_jb_kv_str(&jb, "scrollDirection", tr_settings_scroll_direction_name(direction));
    tr_jb_obj_end(&jb);
    tr_json_free(root);
    bool ok = write_jb_atomic_locked(path, &jb);
    tr_settings_lock_release(lock_fd);
    return ok;
}

bool tr_settings_is_valid_device_id(const char *s) {
    if (!s) return false;
    size_t len = strlen(s);
    if (len < 16 || len >= 64) return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '-')) {
            return false;
        }
    }
    return true;
}

bool tr_settings_load_or_create_device_id(char *out, size_t cap) {
    if (!out || cap < 33) return false;
    out[0] = '\0';
    char path[PATH_MAX];
    if (!tr_settings_path(path, sizeof(path))) return false;

    static pthread_mutex_t g_device_id_mu = PTHREAD_MUTEX_INITIALIZER;
    static char cached[64] = {0};
    static char cached_path[PATH_MAX] = {0};

    pthread_mutex_lock(&g_device_id_mu);
    if (cached[0] && strcmp(cached_path, path) == 0 && access(path, F_OK) == 0) {
        snprintf(out, cap, "%s", cached);
        pthread_mutex_unlock(&g_device_id_mu);
        return true;
    }

    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) {
        pthread_mutex_unlock(&g_device_id_mu);
        return false;
    }

    tr_jv_t *root = read_settings_doc();
    const char *existing = tr_jv_str(tr_jv_get(root, "deviceId"), "");
    if (tr_settings_is_valid_device_id(existing)) {
        snprintf(cached, sizeof(cached), "%s", existing);
        snprintf(cached_path, sizeof(cached_path), "%s", path);
        snprintf(out, cap, "%s", cached);
        tr_json_free(root);
        tr_settings_lock_release(lock_fd);
        pthread_mutex_unlock(&g_device_id_mu);
        return true;
    }

    uint8_t raw[16];
    if (!fill_csprng_bytes(raw, sizeof(raw))) {
        tr_json_free(root);
        tr_settings_lock_release(lock_fd);
        pthread_mutex_unlock(&g_device_id_mu);
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    char local_id[33];
    for (size_t i = 0; i < sizeof(raw); ++i) {
        local_id[i * 2] = hex[(raw[i] >> 4) & 0xF];
        local_id[i * 2 + 1] = hex[raw[i] & 0xF];
    }
    local_id[32] = '\0';

    tr_jb_t jb;
    tr_jb_init(&jb, 512);
    tr_jb_obj_begin(&jb);
    copy_other_root_keys(&jb, root, "deviceId", NULL);
    tr_jb_kv_str(&jb, "deviceId", local_id);
    tr_jb_obj_end(&jb);
    tr_json_free(root);

    bool ok = write_jb_atomic_locked(path, &jb);
    if (ok) {
        snprintf(cached, sizeof(cached), "%s", local_id);
        snprintf(cached_path, sizeof(cached_path), "%s", path);
        snprintf(out, cap, "%s", local_id);
    }
    tr_settings_lock_release(lock_fd);
    pthread_mutex_unlock(&g_device_id_mu);
    return ok;
}
