#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "host/tr_admin_socket.h"
#include "tr_settings.h"
#include "tailhttp/tailhttp.h"

#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static void rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                char child[PATH_MAX];
                int n = snprintf(child, sizeof(child), "%s/%s", path, e->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) rm_rf(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void make_root(char *root, size_t cap, const char *tag, char *cfg, size_t cfg_cap,
                      char *home, size_t home_cap, char *settings, size_t settings_cap) {
    snprintf(root, cap, "/tmp/%s-XXXXXX", tag);
    assert(mkdtemp(root) != NULL);
    snprintf(cfg, cfg_cap, "%s/cfg", root);
    snprintf(home, home_cap, "%s/home", root);
    snprintf(settings, settings_cap, "%s/cfg/tailremote/settings.json", root);
    assert(mkdir(home, 0700) == 0);
    assert(setenv("XDG_CONFIG_HOME", cfg, 1) == 0);
    assert(setenv("HOME", home, 1) == 0);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings, 1) == 0);
    unsetenv("TAILREMOTE_ADMIN_SOCKET");
}

static void write_file(const char *path, const char *data, mode_t mode) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t len = strlen(data);
    assert(write(fd, data, len) == (ssize_t)len);
    assert(close(fd) == 0);
    assert(chmod(path, mode) == 0);
}

static int make_unix_socket(const char *path, bool do_listen) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    assert(strlen(path) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, path, strlen(path) + 1);
    (void)unlink(path);
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    if (do_listen) assert(listen(fd, 4) == 0);
    return fd;
}

static bool unix_connectable(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    assert(strlen(path) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, path, strlen(path) + 1);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int saved = errno;
    assert(close(fd) == 0);
    if (rc == 0) return true;
    assert(saved == ECONNREFUSED || saved == ENOENT);
    return false;
}

static void dummy_handler(tailhttp_conn_t *conn, tailhttp_req_t *req, void *userdata) {
    (void)req;
    (void)userdata;
    tailhttp_send_json(conn, 200, "{\"ok\":true}", 11, NULL);
}

static void test_path_helpers(void) {
    char root[PATH_MAX], cfg[PATH_MAX], home[PATH_MAX], settings[PATH_MAX];
    make_root(root, sizeof(root), "tr-auth-path", cfg, sizeof(cfg), home, sizeof(home),
              settings, sizeof(settings));

    char path[TR_ADMIN_SOCKET_SUN_PATH_MAX];
    assert(!tr_settings_admin_socket_path(0, path, sizeof(path)));
    assert(tr_settings_admin_socket_path(7442, path, sizeof(path)));
    char expected[PATH_MAX];
    snprintf(expected, sizeof(expected), "%s/tailremote/admin-7442.sock", cfg);
    assert(strcmp(path, expected) == 0);

    char override[PATH_MAX];
    snprintf(override, sizeof(override), "%s/override.sock", root);
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", override, 1) == 0);
    assert(tr_settings_admin_socket_path(7442, path, sizeof(path)));
    assert(strcmp(path, override) == 0);

    assert(setenv("TAILREMOTE_ADMIN_SOCKET", "relative.sock", 1) == 0);
    assert(!tr_settings_admin_socket_path(7442, path, sizeof(path)));
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", "/tmp/", 1) == 0);
    assert(!tr_settings_admin_socket_path(7442, path, sizeof(path)));
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", "/tmp/../escape.sock", 1) == 0);
    assert(!tr_settings_admin_socket_path(7442, path, sizeof(path)));

    char too_long[512];
    memset(too_long, 'a', sizeof(too_long));
    too_long[0] = '/';
    too_long[sizeof(too_long) - 1] = '\0';
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", too_long, 1) == 0);
    assert(!tr_settings_admin_socket_path(7442, path, sizeof(path)));
    assert(!tr_settings_admin_socket_path(7442, path, 108));
    char tiny[8];
    assert(!tr_settings_admin_socket_path(7442, tiny, sizeof(tiny)));
    unsetenv("TAILREMOTE_ADMIN_SOCKET");

    /* ensure helper creates a private leaf and tightens only our own leaf. */
    char dir[PATH_MAX];
    assert(tr_settings_ensure_admin_config_dir(dir, sizeof(dir)));
    char cfgdir[PATH_MAX];
    snprintf(cfgdir, sizeof(cfgdir), "%s/tailremote", cfg);
    assert(strcmp(dir, cfgdir) == 0);
    struct stat st;
    assert(lstat(dir, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid());
    assert((st.st_mode & 0777) == 0700);
    assert(chmod(dir, 0755) == 0);
    assert(tr_settings_ensure_admin_config_dir(dir, sizeof(dir)));
    assert(lstat(dir, &st) == 0 && (st.st_mode & 0777) == 0700);

    /* a symlink leaf must fail closed, not be chmod'ed or followed. */
    char linkdir[PATH_MAX];
    snprintf(linkdir, sizeof(linkdir), "%s/tailremote", cfg);
    assert(rmdir(linkdir) == 0);
    char realdir[PATH_MAX];
    snprintf(realdir, sizeof(realdir), "%s/real", cfg);
    assert(mkdir(realdir, 0755) == 0);
    assert(symlink(realdir, linkdir) == 0);
    assert(!tr_settings_ensure_admin_config_dir(dir, sizeof(dir)));
    assert(lstat(linkdir, &st) == 0 && S_ISLNK(st.st_mode));
    assert(stat(realdir, &st) == 0 && (st.st_mode & 0777) == 0755);

    rm_rf(root);
}

static void test_legacy_key_cleanup(void) {
    char root[PATH_MAX], cfg[PATH_MAX], home[PATH_MAX], settings[PATH_MAX];
    make_root(root, sizeof(root), "tr-auth-legacy", cfg, sizeof(cfg), home, sizeof(home),
              settings, sizeof(settings));
    char dir[PATH_MAX];
    assert(tr_settings_ensure_admin_config_dir(dir, sizeof(dir)));
    char key[PATH_MAX], lock[PATH_MAX];
    snprintf(key, sizeof(key), "%s/local.key", dir);
    snprintf(lock, sizeof(lock), "%s.local.key.lock", key);

    /* Absent key with an existing private parent is already clean. */
    assert(tr_settings_remove_legacy_local_key());

    write_file(key, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n", 0600);
    assert(tr_settings_remove_legacy_local_key());
    struct stat st;
    assert(lstat(key, &st) != 0 && errno == ENOENT);

    /* Unsafe permissions are left untouched for the user to resolve. */
    write_file(key, "secret\n", 0644);
    assert(!tr_settings_remove_legacy_local_key());
    assert(lstat(key, &st) == 0 && (st.st_mode & 0777) == 0644);
    assert(unlink(key) == 0);

    /* A symlink at the legacy path is never followed or unlinked. */
    char target[PATH_MAX];
    snprintf(target, sizeof(target), "%s/elsewhere", dir);
    write_file(target, "keep\n", 0600);
    assert(symlink(target, key) == 0);
    assert(!tr_settings_remove_legacy_local_key());
    assert(lstat(key, &st) == 0 && S_ISLNK(st.st_mode));
    assert(unlink(key) == 0);
    assert(unlink(target) == 0);

    (void)unlink(lock);
    rm_rf(root);
}

static void test_socket_lifecycle(void) {
    char root[PATH_MAX], cfg[PATH_MAX], home[PATH_MAX], settings[PATH_MAX];
    make_root(root, sizeof(root), "tr-auth-sock", cfg, sizeof(cfg), home, sizeof(home),
              settings, sizeof(settings));
    char dir[PATH_MAX];
    assert(tr_settings_ensure_admin_config_dir(dir, sizeof(dir)));
    char key[PATH_MAX];
    snprintf(key, sizeof(key), "%s/local.key", dir);
    write_file(key, "legacy\n", 0600);

    const uint16_t port = 17442;
    char sock[PATH_MAX];
    snprintf(sock, sizeof(sock), "%s/admin-%u.sock", dir, (unsigned)port);
    char lock[PATH_MAX];
    snprintf(lock, sizeof(lock), "%s/admin-%u.lock", dir, (unsigned)port);

    tr_admin_socket_t adm;
    memset(&adm, 0, sizeof(adm));
    tailhttp_server_t *srv = NULL;
    char err[256];
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) == 0);
    assert(adm.active && srv != NULL);
    struct stat st;
    assert(lstat(dir, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid());
    assert((st.st_mode & 0777) == 0700);
    assert(lstat(sock, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == geteuid());
    assert((st.st_mode & 0777) == 0600);
    /* Legacy key is removed once the socket is live. */
    assert(lstat(key, &st) != 0 && errno == ENOENT);
    assert(lstat(lock, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
    time_t ctime_before = st.st_ctime;
    struct stat sock_before;
    assert(lstat(sock, &sock_before) == 0);

    /* A second host for the same port fails under the lock and never touches
     * the live socket. */
    tr_admin_socket_t adm2;
    memset(&adm2, 0, sizeof(adm2));
    tailhttp_server_t *srv2 = NULL;
    memset(err, 0, sizeof(err));
    assert(tr_admin_socket_start(&adm2, port, dummy_handler, NULL, NULL, &srv2,
                                 err, sizeof(err)) != 0);
    assert(srv2 == NULL);
    assert(strstr(err, "already") != NULL || strstr(err, "lock") != NULL);
    struct stat sock_after;
    assert(lstat(sock, &sock_after) == 0);
    assert(sock_after.st_dev == sock_before.st_dev && sock_after.st_ino == sock_before.st_ino);
    assert(sock_after.st_ctime == sock_before.st_ctime);
    assert(lstat(lock, &st) == 0 && st.st_ctime == ctime_before);
    assert(adm.active);

    tr_admin_socket_stop(&adm, &srv);
    assert(srv == NULL && !adm.active);
    assert(lstat(sock, &st) != 0 && errno == ENOENT);

    /* After a clean stop the lock is released and startup succeeds again. */
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) == 0);
    assert(adm.active && srv != NULL);
    tr_admin_socket_stop(&adm, &srv);
    assert(lstat(sock, &st) != 0 && errno == ENOENT);

    /* Stale socket left by a crash is removed and replaced. */
    int stale_fd = make_unix_socket(sock, false);
    close(stale_fd);
    struct stat stale;
    assert(lstat(sock, &stale) == 0 && S_ISSOCK(stale.st_mode));
    /* The stale socket is bound but has no listener. */
    assert(!unix_connectable(sock));
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) == 0);
    struct stat fresh;
    assert(lstat(sock, &fresh) == 0 && S_ISSOCK(fresh.st_mode));
    /* The replacement must be a live listener. Do not compare inodes: CI temp
     * filesystems can reuse the just-freed inode after unlink+rebind. */
    assert(unix_connectable(sock));
    tr_admin_socket_stop(&adm, &srv);
    assert(lstat(sock, &st) != 0 && errno == ENOENT);

    /* A non-socket path is never unlinked. */
    write_file(sock, "not-a-socket", 0600);
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);
    assert(strstr(err, "non-socket") != NULL);
    assert(lstat(sock, &st) == 0 && S_ISREG(st.st_mode));
    assert(unlink(sock) == 0);

    /* A symlink at the socket path is never followed or unlinked. */
    char target[PATH_MAX];
    snprintf(target, sizeof(target), "%s/target", root);
    write_file(target, "keep", 0600);
    assert(symlink(target, sock) == 0);
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);
    assert(lstat(sock, &st) == 0 && S_ISLNK(st.st_mode));
    assert(access(target, F_OK) == 0);
    assert(unlink(sock) == 0);
    assert(unlink(target) == 0);

    /* A live socket owned by our UID but without our lock is not replaced. */
    int live_fd = make_unix_socket(sock, true);
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);
    assert(strstr(err, "running") != NULL || strstr(err, "socket") != NULL);
    assert(lstat(sock, &st) == 0 && S_ISSOCK(st.st_mode));
    close(live_fd);
    assert(unlink(sock) == 0);

    (void)unlink(lock);
    rm_rf(root);
}

static void test_override_socket(void) {
    char root[PATH_MAX], cfg[PATH_MAX], home[PATH_MAX], settings[PATH_MAX];
    make_root(root, sizeof(root), "tr-auth-override", cfg, sizeof(cfg), home, sizeof(home),
              settings, sizeof(settings));
    char priv[PATH_MAX], sock[PATH_MAX];
    snprintf(priv, sizeof(priv), "%s/private", root);
    assert(mkdir(priv, 0700) == 0);
    snprintf(sock, sizeof(sock), "%s/admin.sock", priv);
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", sock, 1) == 0);

    const uint16_t port = 17443;
    tr_admin_socket_t adm;
    memset(&adm, 0, sizeof(adm));
    tailhttp_server_t *srv = NULL;
    char err[256];
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) == 0);
    struct stat st;
    assert(lstat(sock, &st) == 0 && S_ISSOCK(st.st_mode));
    assert((st.st_mode & 0777) == 0600);
    char lock[PATH_MAX];
    snprintf(lock, sizeof(lock), "%s.lock", sock);
    assert(lstat(lock, &st) == 0 && S_ISREG(st.st_mode));
    tr_admin_socket_stop(&adm, &srv);
    assert(lstat(sock, &st) != 0 && errno == ENOENT);

    /* Override parent must be owned by us and exactly 0700. */
    assert(chmod(priv, 0755) == 0);
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);
    assert(!adm.active && srv == NULL);
    assert(lstat(sock, &st) != 0 && errno == ENOENT);

    /* A missing override parent is not silently created. */
    char missing[PATH_MAX];
    snprintf(missing, sizeof(missing), "%s/missing/admin.sock", root);
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", missing, 1) == 0);
    memset(&adm, 0, sizeof(adm));
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);
    assert(access(missing, F_OK) != 0);

    /* Invalid/relative/long overrides are rejected. */
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", "relative.sock", 1) == 0);
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);
    char too_long[512];
    memset(too_long, 'x', sizeof(too_long));
    too_long[0] = '/';
    too_long[sizeof(too_long) - 1] = '\0';
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", too_long, 1) == 0);
    assert(tr_admin_socket_start(&adm, port, dummy_handler, NULL, NULL, &srv,
                                 err, sizeof(err)) != 0);

    unsetenv("TAILREMOTE_ADMIN_SOCKET");
    (void)unlink(lock);
    rm_rf(root);
}

int main(void) {
    alarm(20);
    test_path_helpers();
    test_legacy_key_cleanup();
    test_socket_lifecycle();
    test_override_socket();
    printf("test_local_auth: PASS\n");
    return 0;
}
