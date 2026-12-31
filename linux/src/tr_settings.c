#include "tr_settings.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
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
 * "." or ".." components so local.key, settings.json, and state files can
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

bool tr_settings_verify_parent_dir(const char *path) {
    return verify_or_repair_parent_dir(path, false);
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
    /* Legacy directNetwork.token is ignored: browser access is approval-only
     * and the next settings save drops it. */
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

static void copy_other_root_keys(tr_jb_t *jb, const tr_jv_t *root,
                                 const char *skip1, const char *skip2) {
    if (!tr_jv_is_obj(root)) return;
    for (size_t i = 0; i < root->u.obj.count; ++i) {
        const char *k = root->u.obj.pairs[i].key;
        if (!k) continue;
        if (skip1 && strcmp(k, skip1) == 0) continue;
        if (skip2 && strcmp(k, skip2) == 0) continue;
        tr_jb_key(jb, k);
        const tr_jv_t *v = root->u.obj.pairs[i].val;
        if (strcmp(k, "directNetwork") == 0 && tr_jv_is_obj(v)) {
            /* Legacy shared Direct tokens are retired: drop any stale "token"
             * while preserving the remaining Direct preferences. */
            tr_jb_obj_begin(jb);
            for (size_t j = 0; j < v->u.obj.count; ++j) {
                const char *dk = v->u.obj.pairs[j].key;
                if (!dk || strcmp(dk, "token") == 0) continue;
                tr_jb_key(jb, dk);
                write_jv_to_jb(jb, v->u.obj.pairs[j].val);
            }
            tr_jb_obj_end(jb);
        } else {
            write_jv_to_jb(jb, v);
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

bool tr_settings_file_path(char *out, size_t cap, const char *name) {
    char path[PATH_MAX];
    if (!out || !cap || !tr_settings_path(path, sizeof(path))) return false;
    const char *slash = strrchr(path, '/');
    int n = snprintf(out, cap, "%.*s%s", slash ? (int)(slash - path + 1) : 0, path, name);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_local_admin_port_path(char *out, size_t cap) {
    return tr_settings_file_path(out, cap, "local-admin.port");
}

static bool admin_override_fail(char *err, size_t cap, const char *fmt, ...) {
    if (err && cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, cap, fmt, ap);
        va_end(ap);
    }
    return false;
}

static bool validate_admin_override_ancestor(const char *dir, char *err, size_t cap) {
    struct stat st;
    if (lstat(dir, &st) != 0) {
        return admin_override_fail(err, cap,
                                   "TAILREMOTE_ADMIN_SOCKET ancestor '%s' cannot be inspected: %s",
                                   dir, strerror(errno));
    }
    if (!S_ISDIR(st.st_mode)) {
        return admin_override_fail(err, cap,
                                   "TAILREMOTE_ADMIN_SOCKET ancestor '%s' must be a real directory",
                                   dir);
    }
    /* The filesystem root is the POSIX analogue of the Windows volume-root
     * special case: it is trusted regardless of the UID a container or user
     * namespace exposes it as (some sandboxes map it to an unmapped overflow
     * UID), but it is still required to be a real, non-group/world-writable
     * directory. A process that can replace top-level entries already owns
     * the host. */
    if (strcmp(dir, "/") != 0 && st.st_uid != geteuid() && st.st_uid != 0) {
        return admin_override_fail(err, cap,
                                   "TAILREMOTE_ADMIN_SOCKET ancestor '%s' is owned by another user",
                                   dir);
    }
    bool writable = (st.st_mode & (S_IWGRP | S_IWOTH)) != 0;
    /* A root-owned sticky directory such as /tmp is safe to traverse: other
     * users cannot rename or replace entries they do not own. */
    if (writable && !(st.st_uid == 0 && (st.st_mode & S_ISVTX) != 0)) {
        return admin_override_fail(err, cap,
                                   "TAILREMOTE_ADMIN_SOCKET ancestor '%s' must not be group/world-writable",
                                   dir);
    }
    return true;
}

/* Validate an explicit TAILREMOTE_ADMIN_SOCKET path before a client connects.
 * The override parent must be the current user's private 0700 directory, and
 * every ancestor up to / must be a real directory (not a symlink), owned by the
 * current user or root (the filesystem root itself is always trusted), and not
 * group/world-writable except for a root-owned sticky directory such as /tmp.
 * The socket entry itself must not be a symlink or non-socket if it exists.
 * Default per-user socket discovery is not affected. */
bool tr_settings_validate_admin_socket_override(const char *path, char *err, size_t err_cap) {
    if (err && err_cap > 0) err[0] = '\0';
    const char *override = getenv("TAILREMOTE_ADMIN_SOCKET");
    if (!override || !override[0]) return true;
    if (!path || !path[0] || strcmp(path, override) != 0) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET does not match the resolved override path");
    }
    if (!settings_path_override_is_safe(path)) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET must be an absolute path without relative components");
    }
    char parent[PATH_MAX];
    int n = snprintf(parent, sizeof(parent), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(parent)) {
        return admin_override_fail(err, err_cap, "TAILREMOTE_ADMIN_SOCKET path is too long");
    }
    char *slash = strrchr(parent, '/');
    if (!slash || slash == parent) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET must name a socket inside a parent directory");
    }
    *slash = '\0';
    struct stat st;
    if (lstat(parent, &st) != 0) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET parent '%s' cannot be inspected: %s",
                                   parent, strerror(errno));
    }
    if (!S_ISDIR(st.st_mode)) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET parent '%s' must be a real directory",
                                   parent);
    }
    if (st.st_uid != geteuid()) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET parent '%s' must be owned by the current user",
                                   parent);
    }
    if ((st.st_mode & 0777) != 0700) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET parent '%s' must have private 0700 permissions",
                                   parent);
    }
    while (strcmp(parent, "/") != 0) {
        char *up = strrchr(parent, '/');
        if (!up) break;
        if (up == parent) {
            parent[1] = '\0';
        } else {
            *up = '\0';
        }
        if (!validate_admin_override_ancestor(parent, err, err_cap)) return false;
    }
    struct stat socket_st;
    if (lstat(path, &socket_st) == 0) {
        if (S_ISLNK(socket_st.st_mode)) {
            return admin_override_fail(err, err_cap,
                                       "TAILREMOTE_ADMIN_SOCKET '%s' must not be a symbolic link",
                                       path);
        }
        if (!S_ISSOCK(socket_st.st_mode)) {
            return admin_override_fail(err, err_cap,
                                       "TAILREMOTE_ADMIN_SOCKET '%s' exists and is not a local socket",
                                       path);
        }
        if (socket_st.st_uid != geteuid()) {
            return admin_override_fail(err, err_cap,
                                       "TAILREMOTE_ADMIN_SOCKET '%s' must be owned by the current user",
                                       path);
        }
    } else if (errno != ENOENT) {
        return admin_override_fail(err, err_cap,
                                   "TAILREMOTE_ADMIN_SOCKET '%s' cannot be inspected: %s",
                                   path, strerror(errno));
    }
    return true;
}

/* Admin IPC uses the per-user config directory. It is intentionally separate
 * from the settings-file override so host and clients always agree on the
 * socket location. TAILREMOTE_ADMIN_SOCKET is an explicit absolute override
 * for test harnesses and advanced setups; both host and clients validate it. */
bool tr_settings_admin_socket_path(uint16_t port, char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    const char *override = getenv("TAILREMOTE_ADMIN_SOCKET");
    if (override && override[0]) {
        if (!settings_path_override_is_safe(override)) return false;
        size_t len = strlen(override);
        if (len >= TR_ADMIN_SOCKET_SUN_PATH_MAX || len >= cap) return false;
        memcpy(out, override, len + 1);
        return true;
    }
    if (port == 0) return false;
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/admin-%u.sock", dir, (unsigned)port);
    return n > 0 && (size_t)n < cap && (size_t)n < TR_ADMIN_SOCKET_SUN_PATH_MAX;
}

bool tr_settings_ensure_admin_config_dir(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    char dir[PATH_MAX];
    if (!tr_settings_config_dir(dir, sizeof(dir))) return false;
    for (char *p = dir + 1; *p; ++p) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir(dir, 0755) != 0 && errno != EEXIST) return false;
        *p = '/';
    }
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return false;
    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) return false;
    if ((st.st_mode & 0777) != 0700 && chmod(dir, 0700) != 0) return false;
    int n = snprintf(out, cap, "%s", dir);
    return n > 0 && (size_t)n < cap;
}

bool tr_settings_remove_legacy_local_key(void) {
    char path[PATH_MAX];
    if (!tr_settings_file_path(path, sizeof(path), "local.key")) return false;
    if (!verify_or_repair_parent_dir(path, false)) return false;
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT;
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077) != 0) return false;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return false;
    bool ok = false;
    if (lstat(path, &st) != 0) {
        ok = errno == ENOENT;
    } else if (S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
               (st.st_mode & 0077) == 0) {
        ok = unlink(path) == 0;
    }
    tr_settings_lock_release(lock_fd);
    return ok;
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
    for (size_t i = 0; i < n; ++i) {
        if (buf[i] < '0' || buf[i] > '9') return false;
    }
    char *end = NULL;
    long p = strtol(buf, &end, 10);
    if (!end || *end != '\0' || p <= 0 || p > 65535) return false;
    if (port_out) *port_out = (uint16_t)p;
    return true;
}

void tr_settings_remove_local_admin_port(uint16_t expected_port) {
    char path[PATH_MAX];
    if (!tr_settings_local_admin_port_path(path, sizeof(path))) return;
    int lock_fd = tr_settings_lock_acquire(path);
    if (lock_fd < 0) return;
    uint16_t current = 0;
    if (expected_port != 0 &&
        (!tr_settings_read_local_admin_port(&current) || current != expected_port)) {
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
