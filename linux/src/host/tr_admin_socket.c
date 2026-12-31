#include "tr_admin_socket.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static void set_err(char *err, size_t cap, const char *fmt, ...) {
    if (!err || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, cap, fmt, ap);
    va_end(ap);
}

static bool parent_dir_is_private(const char *path, char *parent_out, size_t parent_cap) {
    if (!path || path[0] != '/') return false;
    char copy[PATH_MAX];
    int n = snprintf(copy, sizeof(copy), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(copy)) return false;
    char *slash = strrchr(copy, '/');
    if (!slash || slash == copy) return false;
    *slash = '\0';
    struct stat st;
    if (lstat(copy, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) return false;
    if (parent_out && parent_cap > 0) {
        int pn = snprintf(parent_out, parent_cap, "%s", copy);
        if (pn <= 0 || (size_t)pn >= parent_cap) return false;
    }
    return true;
}

static int acquire_lock(const char *lock_path, char *err, size_t err_cap) {
    int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        set_err(err, err_cap, "cannot open admin socket lock '%s': %s", lock_path,
                strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
        set_err(err, err_cap, "refusing unsafe admin socket lock '%s'", lock_path);
        close(fd);
        return -1;
    }
    if (fchmod(fd, 0600) != 0) {
        set_err(err, err_cap, "cannot protect admin socket lock '%s': %s", lock_path,
                strerror(errno));
        close(fd);
        return -1;
    }
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) break;
        if (errno == EINTR) continue;
        if (errno == EWOULDBLOCK || errno == EAGAIN) {
            set_err(err, err_cap,
                    "another TailRemote host is already using the local admin socket for port %s",
                    lock_path);
        } else {
            set_err(err, err_cap, "cannot lock admin socket '%s': %s", lock_path,
                    strerror(errno));
        }
        close(fd);
        return -1;
    }
    return fd;
}

static void release_lock(tr_admin_socket_t *adm) {
    if (!adm || adm->lock_fd < 0) return;
    (void)flock(adm->lock_fd, LOCK_UN);
    close(adm->lock_fd);
    adm->lock_fd = -1;
}

/* Returns 0 when the path is free or held by a stale socket we removed,
 * 1 when a live listener answered, and -1 on any unsafe or unknown state. */
static int probe_existing_socket(const char *path, uint16_t port,
                                 char *err, size_t err_cap) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT) return 0;
        set_err(err, err_cap, "cannot inspect admin socket '%s': %s", path, strerror(errno));
        return -1;
    }
    if (!S_ISSOCK(st.st_mode)) {
        set_err(err, err_cap,
                "refusing to replace non-socket path '%s' for the local admin channel", path);
        return -1;
    }
    if (st.st_uid != geteuid()) {
        set_err(err, err_cap, "refusing admin socket '%s' owned by another user", path);
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        set_err(err, err_cap, "cannot probe admin socket '%s': %s", path, strerror(errno));
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int so_err = 0;
    if (rc < 0 && errno == EINPROGRESS) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr;
        do {
            pr = poll(&pfd, 1, 500);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0) {
            set_err(err, err_cap,
                    "timed out probing existing admin socket '%s'; refusing to replace it", path);
            close(fd);
            return -1;
        }
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
            set_err(err, err_cap, "cannot probe admin socket '%s': %s", path, strerror(errno));
            close(fd);
            return -1;
        }
    } else if (rc < 0) {
        so_err = errno;
    }
    close(fd);

    if (rc == 0 || (rc < 0 && so_err == 0)) {
        set_err(err, err_cap,
                "TailRemote host is already running on port %u (live admin socket '%s')",
                (unsigned)port, path);
        return 1;
    }
    if (so_err != ECONNREFUSED) {
        set_err(err, err_cap,
                "cannot verify existing admin socket '%s' (%s); refusing to replace it",
                path, strerror(so_err));
        return -1;
    }

    struct stat st2;
    if (lstat(path, &st2) != 0) {
        if (errno == ENOENT) return 0;
        set_err(err, err_cap, "cannot re-check admin socket '%s': %s", path, strerror(errno));
        return -1;
    }
    if (!S_ISSOCK(st2.st_mode) || st2.st_uid != geteuid() ||
        st2.st_dev != st.st_dev || st2.st_ino != st.st_ino) {
        set_err(err, err_cap, "admin socket '%s' changed while being checked; refusing to replace it",
                path);
        return -1;
    }
    if (unlink(path) != 0) {
        set_err(err, err_cap, "cannot remove stale admin socket '%s': %s", path,
                strerror(errno));
        return -1;
    }
    return 0;
}

int tr_admin_socket_start(tr_admin_socket_t *adm, uint16_t port,
                          tailhttp_handler_cb on_request,
                          tailhttp_is_streaming_cb is_streaming,
                          void *userdata,
                          tailhttp_server_t **http_out,
                          char *err, size_t err_cap) {
    if (err && err_cap > 0) err[0] = '\0';
    if (!adm || !on_request || !http_out || port == 0) {
        set_err(err, err_cap, "invalid admin socket configuration");
        return -1;
    }
    *http_out = NULL;
    adm->active = false;
    adm->lock_fd = -1;
    adm->socket_path[0] = '\0';
    adm->lock_path[0] = '\0';

    const char *override = getenv("TAILREMOTE_ADMIN_SOCKET");
    bool use_override = override != NULL && override[0] != '\0';
    char config_dir[PATH_MAX];
    if (use_override) {
        if (!tr_settings_admin_socket_path(port, adm->socket_path, sizeof(adm->socket_path)) ||
            !parent_dir_is_private(adm->socket_path, NULL, 0)) {
            set_err(err, err_cap,
                    "TAILREMOTE_ADMIN_SOCKET must name a socket under a private 0700 parent owned by the current user");
            return -1;
        }
        int n = snprintf(adm->lock_path, sizeof(adm->lock_path), "%s.lock", adm->socket_path);
        if (n <= 0 || (size_t)n >= sizeof(adm->lock_path)) {
            set_err(err, err_cap, "admin socket lock path is too long");
            return -1;
        }
    } else {
        if (!tr_settings_ensure_admin_config_dir(config_dir, sizeof(config_dir))) {
            set_err(err, err_cap,
                    "cannot create or verify the private TailRemote config directory");
            return -1;
        }
        if (!tr_settings_admin_socket_path(port, adm->socket_path, sizeof(adm->socket_path))) {
            set_err(err, err_cap,
                    "admin socket path is invalid or too long (sun_path maximum is %d bytes)",
                    TR_ADMIN_SOCKET_SUN_PATH_MAX - 1);
            return -1;
        }
        int n = snprintf(adm->lock_path, sizeof(adm->lock_path), "%s/admin-%u.lock",
                         config_dir, (unsigned)port);
        if (n <= 0 || (size_t)n >= sizeof(adm->lock_path)) {
            set_err(err, err_cap, "admin socket lock path is too long");
            return -1;
        }
    }

    int lock_fd = acquire_lock(adm->lock_path, err, err_cap);
    if (lock_fd < 0) return -1;
    adm->lock_fd = lock_fd;

    int probe = probe_existing_socket(adm->socket_path, port, err, err_cap);
    if (probe != 0) {
        release_lock(adm);
        return -1;
    }

    tailhttp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.unix_socket_path = adm->socket_path;
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    cfg.on_request = on_request;
    cfg.is_streaming = is_streaming;
    cfg.userdata = userdata;
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    if (!srv || tailhttp_start(srv) != 0) {
        if (srv) tailhttp_destroy(srv);
        set_err(err, err_cap, "cannot bind admin socket '%s': %s", adm->socket_path,
                strerror(errno ? errno : EACCES));
        release_lock(adm);
        return -1;
    }

    struct stat st;
    if (lstat(adm->socket_path, &st) != 0 || !S_ISSOCK(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0777) != 0600) {
        tailhttp_stop(srv);
        tailhttp_destroy(srv);
        set_err(err, err_cap, "admin socket '%s' failed post-bind permission verification",
                adm->socket_path);
        release_lock(adm);
        return -1;
    }

    (void)tr_settings_remove_legacy_local_key();
    adm->active = true;
    *http_out = srv;
    return 0;
}

void tr_admin_socket_stop(tr_admin_socket_t *adm, tailhttp_server_t **http) {
    if (!adm) return;
    if (http && *http) {
        tailhttp_stop(*http);
        tailhttp_destroy(*http);
        *http = NULL;
    }
    if (adm->active) {
        /* tailhttp_stop already removed the socket, but if the listener was
         * detached from the host struct keep the same identity-checked path. */
        release_lock(adm);
    }
    adm->active = false;
}
