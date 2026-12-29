#include "tr_json.h"
#include "tr_settings.h"
#include "test_tls_http.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_checks = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            exit(1);                                                                     \
        }                                                                                \
    } while (0)

typedef struct {
    int exit_code;
    char out[262144];
    char err[8192];
} cmd_result_t;

typedef struct {
    int srv_fd;
    atomic_bool stop;
    const char *body;
    bool oversized;
    size_t oversized_body_len;
} http_stub_t;

static struct {
    char tmpdir[256];
    pid_t child_pid;
    http_stub_t stub;
    pthread_t stub_th;
    bool stub_started;
} g_clean = { .child_pid = 0, .stub = { .srv_fd = -1 } };

static void nap_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static void kill_pid_if_alive(pid_t *pidp) {
    if (!pidp || *pidp <= 0) return;
    kill(*pidp, SIGTERM);
    for (int i = 0; i < 40; ++i) {
        int st = 0;
        pid_t r = waitpid(*pidp, &st, WNOHANG);
        if (r == *pidp || (r < 0 && errno == ECHILD)) {
            *pidp = 0;
            return;
        }
        nap_ms(25);
    }
    kill(*pidp, SIGKILL);
    (void)waitpid(*pidp, NULL, 0);
    *pidp = 0;
}

static void cleanup_all(void) {
    kill_pid_if_alive(&g_clean.child_pid);
    if (g_clean.tmpdir[0]) {
        char pid_path[320];
        snprintf(pid_path, sizeof(pid_path), "%s/sd.pid", g_clean.tmpdir);
        FILE *pf = fopen(pid_path, "r");
        if (pf) {
            long p = 0;
            if (fscanf(pf, "%ld", &p) == 1 && p > 1) {
                kill((pid_t)p, SIGTERM);
                nap_ms(100);
                kill((pid_t)p, SIGKILL);
            }
            fclose(pf);
        }
    }
    if (g_clean.stub_started) {
        atomic_store(&g_clean.stub.stop, true);
        (void)pthread_join(g_clean.stub_th, NULL);
        g_clean.stub_started = false;
    }
    if (g_clean.stub.srv_fd >= 0) {
        close(g_clean.stub.srv_fd);
        g_clean.stub.srv_fd = -1;
    }
    if (g_clean.tmpdir[0]) {
        static const char *const k_files[] = {
            "cfg/settings.json", "cfg/settings.json.lock", "cfg/local.key", "cfg/local.key.lock",
            "cfg/local-admin.port", "cfg/local-admin.port.lock",
            "cfg/access.json", "cfg/access.json.lock",
            "cfg/tls/cert.pem", "cfg/tls/key.pem", "cfg/tls/meta.json",
            "wol-cache.json", "systemctl.log", "sd.pid", "up", "web/index.html",
            "bin/systemctl", "bin/curl", "bin_nosd/curl",
            "io/out-file", "io/err-file", "io/cookie-main", "io/cookie-json",
            "io/cookie-existing", "io/cookie-reject", "io/share-export",
            "io/bogus-export"
        };
        char p[384];
        for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_clean.tmpdir, k_files[i]);
            (void)unlink(p);
        }
        static const char *const k_dirs[] = {
            "cfg/tls", "cfg", "web", "bin", "bin_nosd", "io"
        };
        for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_clean.tmpdir, k_dirs[i]);
            (void)rmdir(p);
        }
        (void)rmdir(g_clean.tmpdir);
        g_clean.tmpdir[0] = '\0';
    }
}

static void write_file(const char *path, const char *content, mode_t mode) {
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    CHECK(fputs(content, f) >= 0);
    CHECK(fclose(f) == 0);
    CHECK(chmod(path, mode) == 0);
}

static bool read_file_to_buf(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            buf[0] = '\0';
            return false;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return true;
}

static bool wait_file_contains(const char *path, const char *needle) {
    char buf[4096];
    for (int i = 0; i < 200; ++i) {
        if (read_file_to_buf(path, buf, sizeof(buf)) && strstr(buf, needle) != NULL) return true;
        nap_ms(10);
    }
    return false;
}

static uint16_t pick_unused_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static bool tcp_port_open(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port)
    };
    bool ok = (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    close(fd);
    return ok;
}

static bool wait_for_port(uint16_t port) {
    for (int i = 0; i < 160; ++i) {
        if (tcp_port_open(port)) return true;
        nap_ms(25);
    }
    return false;
}

static uint16_t read_port_file(const char *path) {
    struct stat st;
    CHECK(lstat(path, &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK(st.st_uid == geteuid());
    CHECK((st.st_mode & 0777) == 0600);
    char buf[32];
    CHECK(read_file_to_buf(path, buf, sizeof(buf)));
    size_t n = strlen(buf);
    CHECK(n >= 2 && n <= 6 && buf[n - 1] == '\n');
    unsigned long v = 0;
    for (size_t i = 0; i + 1 < n; ++i) {
        CHECK(buf[i] >= '0' && buf[i] <= '9');
        v = v * 10UL + (unsigned long)(buf[i] - '0');
    }
    CHECK(v > 0 && v <= 65535UL);
    return (uint16_t)v;
}

static int resp_status(const char *resp) {
    if (!resp) return -1;
    const char *sp = strchr(resp, ' ');
    if (!sp) return -1;
    return atoi(sp + 1);
}

/* One plain-HTTP request (used against the headless local admin listener). */
static int plain_http_req(uint16_t port, const char *method, const char *path,
                          const char *host_hdr, const char *key, const char *origin,
                          const char *xff, const char *ctype, const char *body,
                          char *resp, size_t cap, size_t *out_len) {
    if (resp && cap > 0) resp[0] = '\0';
    if (out_len) *out_len = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char default_host[64];
    if (!host_hdr) {
        snprintf(default_host, sizeof(default_host), "127.0.0.1:%u", (unsigned)port);
        host_hdr = default_host;
    }
    char key_hdr[192] = "";
    if (key) snprintf(key_hdr, sizeof(key_hdr), "X-TailRemote-Local: %s\r\n", key);
    char origin_hdr[256] = "";
    if (origin) snprintf(origin_hdr, sizeof(origin_hdr), "Origin: %s\r\n", origin);
    char xff_hdr[192] = "";
    if (xff) snprintf(xff_hdr, sizeof(xff_hdr), "X-Forwarded-For: %s\r\n", xff);
    char ctype_hdr[160] = "";
    if (ctype) snprintf(ctype_hdr, sizeof(ctype_hdr), "Content-Type: %s\r\n", ctype);
    size_t blen = body ? strlen(body) : 0;
    char req[8192];
    int rn = snprintf(req, sizeof(req),
                      "%s %s HTTP/1.1\r\nHost: %s\r\n%s%s%s%s"
                      "Connection: close\r\nContent-Length: %zu\r\n\r\n%s",
                      method, path, host_hdr, key_hdr, origin_hdr, xff_hdr, ctype_hdr,
                      blen, body ? body : "");
    CHECK(rn > 0 && (size_t)rn < sizeof(req));
    size_t sent = 0;
    while (sent < (size_t)rn) {
        ssize_t w = send(fd, req + sent, (size_t)rn - sent, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        sent += (size_t)w;
    }
    size_t total = 0;
    while (resp && total + 1 < cap) {
        ssize_t n = recv(fd, resp + total, cap - 1 - total, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (resp && cap > 0) resp[total] = '\0';
    if (out_len) *out_len = total;
    return resp_status(resp);
}

/* One HTTPS request against the public headless Direct listener (self-signed,
 * verified by test helper's handshake without chain validation). */
static int tls_http_req(uint16_t port, const char *method, const char *path,
                        const char *host_hdr, const char *key, const char *origin,
                        const char *cookie, const char *xff, const char *accept,
                        const char *body, char *resp, size_t cap, size_t *out_len) {
    if (resp && cap > 0) resp[0] = '\0';
    if (out_len) *out_len = 0;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    char default_host[64];
    if (!host_hdr) {
        snprintf(default_host, sizeof(default_host), "127.0.0.1:%u", (unsigned)port);
        host_hdr = default_host;
    }
    char key_hdr[192] = "";
    if (key) snprintf(key_hdr, sizeof(key_hdr), "X-TailRemote-Local: %s\r\n", key);
    char origin_hdr[256] = "";
    if (origin) snprintf(origin_hdr, sizeof(origin_hdr), "Origin: %s\r\n", origin);
    char cookie_hdr[384] = "";
    if (cookie) snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %s\r\n", cookie);
    char xff_hdr[192] = "";
    if (xff) snprintf(xff_hdr, sizeof(xff_hdr), "X-Forwarded-For: %s\r\n", xff);
    char accept_hdr[64] = "";
    if (accept) snprintf(accept_hdr, sizeof(accept_hdr), "Accept: %s\r\n", accept);
    char ctype_hdr[128] = "";
    if (body) snprintf(ctype_hdr, sizeof(ctype_hdr), "Content-Type: application/json\r\n");
    size_t blen = body ? strlen(body) : 0;
    char req[8192];
    int rn = snprintf(req, sizeof(req),
                      "%s %s HTTP/1.1\r\nHost: %s\r\n%s%s%s%s%s%s"
                      "Connection: close\r\nContent-Length: %zu\r\n\r\n%s",
                      method, path, host_hdr, key_hdr, origin_hdr, cookie_hdr, xff_hdr,
                      accept_hdr, ctype_hdr, blen, body ? body : "");
    CHECK(rn > 0 && (size_t)rn < sizeof(req));
    size_t total = 0;
    int ok = test_tls_http_exchange_fd(fd, req, resp ? resp : (char[1]){0},
                                       resp ? cap : 1, &total);
    close(fd);
    if (!ok) return -1;
    if (resp && cap > 0) resp[total] = '\0';
    if (out_len) *out_len = total;
    return resp_status(resp);
}

static bool hex_lower(const char *s, size_t len) {
    if (!s || strlen(s) != len) return false;
    for (size_t i = 0; i < len; ++i) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return false;
    }
    return true;
}

static bool extract_set_cookie(const char *resp, const char *name, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    char needle[128];
    snprintf(needle, sizeof(needle), "Set-Cookie: %s=", name);
    const char *p = strstr(resp, needle);
    if (!p) return false;
    p += strlen(needle);
    const char *end = p;
    while (*end && *end != ';' && *end != '\r' && *end != '\n') end++;
    size_t n = (size_t)(end - p);
    if (n == 0 || n >= cap) return false;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

static bool extract_pairing_code(const char *body, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    const char *p = strstr(body, "Pairing code:");
    if (!p) return false;
    p += strlen("Pairing code:");
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    while (*p == '<') {
        const char *close = strchr(p, '>');
        if (!close) return false;
        p = close + 1;
    }
    size_t n = 0;
    while (n + 1 < cap && p[n] >= 'A' && p[n] <= 'Z') {
        out[n] = p[n];
        n++;
    }
    out[n] = '\0';
    return n == 6;
}

static pid_t spawn_direct_host(const char *bin, const char *host_port_s,
                               const char *web_dir, const char *path_nosd,
                               const char *out_path, const char *err_path) {
    int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(out_fd >= 0);
    int err_fd = open(err_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(err_fd >= 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (dup2(out_fd, STDOUT_FILENO) < 0 || dup2(err_fd, STDERR_FILENO) < 0) _exit(127);
        close(out_fd);
        close(err_fd);
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }
        char settings_path[400], access_path[400];
        snprintf(settings_path, sizeof(settings_path), "%s/cfg/settings.json", g_clean.tmpdir);
        snprintf(access_path, sizeof(access_path), "%s/cfg/access.json", g_clean.tmpdir);
        setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1);
        setenv("TAILREMOTE_ACCESS_PATH", access_path, 1);
        setenv("PATH", path_nosd, 1);
        setenv("XDG_RUNTIME_DIR", g_clean.tmpdir, 1);
        unsetenv("WAYLAND_DISPLAY");
        unsetenv("HYPRLAND_INSTANCE_SIGNATURE");
        unsetenv("TAILREMOTE_HOST_PORT");
        char *const argv[] = {
            (char *)bin, "up", "--direct", "--port", (char *)host_port_s,
            "--no-serve", "--web-dir", (char *)web_dir, NULL
        };
        execv(bin, argv);
        _exit(127);
    }
    close(out_fd);
    close(err_fd);
    g_clean.child_pid = pid;
    return pid;
}

static bool parse_cookie_file(const char *path, char raw[65]) {
    raw[0] = '\0';
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0777) != 0600) return false;
    char buf[256];
    if (!read_file_to_buf(path, buf, sizeof(buf))) return false;
    if (strlen(buf) != 75) return false;
    if (strncmp(buf, "tr_device=", 10) != 0) return false;
    if (buf[74] != '\n') return false;
    char value[65];
    memcpy(value, buf + 10, 64);
    value[64] = '\0';
    if (!hex_lower(value, 64)) return false;
    memcpy(raw, value, 65);
    return true;
}

static void read_local_key_file(const char *path, char key[65]) {
    key[0] = '\0';
    struct stat st;
    CHECK(lstat(path, &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK(st.st_uid == geteuid());
    CHECK((st.st_mode & 0777) == 0600);
    char buf[128];
    CHECK(read_file_to_buf(path, buf, sizeof(buf)));
    size_t n = strlen(buf);
    CHECK(n == 65 && buf[64] == '\n');
    memcpy(key, buf, 64);
    key[64] = '\0';
    CHECK(hex_lower(key, 64));
}

static void stop_child_cleanly(pid_t pid) {
    CHECK(pid > 0);
    CHECK(kill(pid, SIGTERM) == 0);
    int status = 0;
    bool reaped = false;
    for (int i = 0; i < 160; ++i) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            reaped = true;
            break;
        }
        CHECK(r >= 0);
        nap_ms(25);
    }
    if (!reaped) {
        CHECK(kill(pid, SIGKILL) == 0);
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(0);
    }
    if (g_clean.child_pid == pid) g_clean.child_pid = 0;
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void drain_fd(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (n == 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
}

static void run_cli(const char *bin, const char *const *args,
                    const char *const *env_kv, cmd_result_t *res) {
    memset(res, 0, sizeof(*res));
    res->exit_code = -1;

    int out_pipe[2], err_pipe[2];
    CHECK(pipe(out_pipe) == 0);
    CHECK(pipe(err_pipe) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[1]);
        close(err_pipe[1]);

        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }

        if (env_kv) {
            for (size_t i = 0; env_kv[i]; ++i) {
                const char *eq = strchr(env_kv[i], '=');
                if (eq) {
                    char key[128];
                    size_t klen = (size_t)(eq - env_kv[i]);
                    if (klen < sizeof(key)) {
                        memcpy(key, env_kv[i], klen);
                        key[klen] = '\0';
                        setenv(key, eq + 1, 1);
                    }
                } else {
                    unsetenv(env_kv[i]);
                }
            }
        }

        const char *argv[32];
        size_t argc = 0;
        argv[argc++] = bin;
        for (size_t i = 0; args && args[i] && argc + 1 < 32; ++i) {
            argv[argc++] = args[i];
        }
        argv[argc] = NULL;
        execv(bin, (char *const *)argv);
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);

    drain_fd(out_pipe[0], res->out, sizeof(res->out));
    drain_fd(err_pipe[0], res->err, sizeof(res->err));
    close(out_pipe[0]);
    close(err_pipe[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        CHECK(errno == EINTR);
    }
    if (WIFEXITED(status)) res->exit_code = WEXITSTATUS(status);
}

static void expect_rejected_cli(const char *bin, const char *const *args,
                                const char *const *env_kv, const char *secret,
                                const char *want_err) {
    cmd_result_t r;
    run_cli(bin, args, env_kv, &r);
    CHECK(r.exit_code == 1);
    if (want_err) CHECK(strstr(r.err, want_err) != NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    CHECK(strstr(r.err, "?token=") == NULL);
    CHECK(strstr(r.out, "tr_auth=") == NULL);
    CHECK(strstr(r.err, "tr_auth=") == NULL);
    if (secret) {
        CHECK(strstr(r.out, secret) == NULL);
        CHECK(strstr(r.err, secret) == NULL);
    }
}

static void assert_no_secret_output(const char *out, const char *err, const char *secret) {
    CHECK(strstr(out, secret) == NULL);
    CHECK(strstr(err, secret) == NULL);
    CHECK(strstr(out, "?token=") == NULL);
    CHECK(strstr(err, "?token=") == NULL);
    CHECK(strstr(out, "tr_auth=") == NULL);
    CHECK(strstr(err, "tr_auth=") == NULL);
}

static void assert_file_lacks_secret(const char *path, const char *secret) {
    char buf[65536];
    CHECK(read_file_to_buf(path, buf, sizeof(buf)));
    CHECK(strstr(buf, secret) == NULL);
}

static void assert_settings_0600(const char *settings_path, bool expected_enabled,
                                 uint16_t expected_port) {
    struct stat st;
    CHECK(lstat(settings_path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    char raw[2048];
    CHECK(read_file_to_buf(settings_path, raw, sizeof(raw)));
    CHECK(strstr(raw, "\"token\"") == NULL);
    CHECK(strstr(raw, "?token=") == NULL);

    CHECK(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
    tr_direct_settings_t ds;
    tr_settings_load_direct(&ds);
    unsetenv("TAILREMOTE_SETTINGS_PATH");

    CHECK(ds.has_enabled);
    CHECK(ds.enabled == expected_enabled);
    CHECK(ds.port == expected_port);
}

static void *http_stub_thread(void *arg) {
    http_stub_t *st = (http_stub_t *)arg;
    while (!atomic_load(&st->stop)) {
        struct pollfd pfd = { .fd = st->srv_fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept(st->srv_fd, NULL, NULL);
        if (cfd < 0) continue;
        char req[1024];
        (void)recv(cfd, req, sizeof(req), 0);
        if (st->oversized) {
            char hdr[192];
            int hn = snprintf(hdr, sizeof(hdr),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                              "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                              st->oversized_body_len);
            if (hn > 0 && send(cfd, hdr, (size_t)hn, MSG_NOSIGNAL) == (ssize_t)hn) {
                char chunk[4096];
                memset(chunk, 'x', sizeof(chunk));
                size_t sent = 0;
                while (sent < st->oversized_body_len) {
                    size_t want = st->oversized_body_len - sent;
                    if (want > sizeof(chunk)) want = sizeof(chunk);
                    ssize_t n = send(cfd, chunk, want, MSG_NOSIGNAL);
                    if (n <= 0) break;
                    sent += (size_t)n;
                }
            }
        } else {
            const char *body = st->body ? st->body : "{}";
            char resp[1024];
            int n = snprintf(resp, sizeof(resp),
                             "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                             strlen(body), body);
            if (n > 0) (void)send(cfd, resp, (size_t)n, 0);
        }
        close(cfd);
    }
    return NULL;
}

static void test_help_and_unknown(const char *bin) {
    cmd_result_t r;
    static const char *const k_help_tokens[] = {
        "tailremote start", "tailremote stop", "tailremote status",
        "tailremote direct on", "tailremote direct off",
        "tailremote access <command>", "tailremote update", "tailremote wake",
        "tailremote panel", "tailremote up", "SKILL.md", "approval-only"
    };
    const char *a_help1[] = { "--help", NULL };
    run_cli(bin, a_help1, NULL, &r);
    CHECK(r.exit_code == 0);
    for (size_t i = 0; i < sizeof(k_help_tokens) / sizeof(k_help_tokens[0]); ++i) {
        CHECK(strstr(r.out, k_help_tokens[i]) != NULL);
    }
    CHECK(strstr(r.out, "--token") == NULL);
    CHECK(strstr(r.out, "rotate-token") == NULL);
    CHECK(strstr(r.out, "Token export") == NULL);
    CHECK(strstr(r.out, "Auth Token") == NULL);

    const char *a_help2[] = { "help", NULL };
    run_cli(bin, a_help2, NULL, &r);
    CHECK(r.exit_code == 0 && strstr(r.out, "Usage:") != NULL);

    const char *a_acc_help[] = { "access", "--help", NULL };
    run_cli(bin, a_acc_help, NULL, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Usage: tailremote access") != NULL);
    CHECK(strstr(r.out, "device add --label <text> --unattended --cookie-out <path>") != NULL);
    CHECK(strstr(r.out, "approve <id|code>") != NULL);
    CHECK(strstr(r.out, "enroll [--cancel] [--open]") != NULL);

    const char *a_unk[] = { "no-such-command", NULL };
    run_cli(bin, a_unk, NULL, &r);
    CHECK(r.exit_code == 2);
    CHECK(strstr(r.err, "Unknown command: no-such-command") != NULL);
    CHECK(strstr(r.out, "Usage:") != NULL);

    const char *a_unk_acc[] = { "access", "bogus", NULL };
    run_cli(bin, a_unk_acc, NULL, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown access subcommand.") != NULL);
}

static void test_direct_offline(const char *bin, const char *settings_path, const char *path_nosd) {
    uint16_t closed_port = pick_unused_port();
    char env_settings[320], env_port[64], env_path[320];
    snprintf(env_settings, sizeof(env_settings), "TAILREMOTE_SETTINGS_PATH=%s", settings_path);
    snprintf(env_port, sizeof(env_port), "TAILREMOTE_HOST_PORT=%u", (unsigned)closed_port);
    snprintf(env_path, sizeof(env_path), "PATH=%s", path_nosd);
    const char *env[] = { env_settings, env_port, env_path, NULL };

    cmd_result_t r;

    const char *a_missing[] = { "direct", NULL };
    run_cli(bin, a_missing, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Error:") != NULL);

    const char *a_bad_sub[] = { "direct", "bogus", NULL };
    run_cli(bin, a_bad_sub, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown direct subcommand: bogus") != NULL);

    const char *a_bad_ports[][5] = {
        { "direct", "on", "--port", "80", NULL },
        { "direct", "on", "--port", "7443", NULL },
        { "direct", "on", "--port", "17581", NULL },
        { "direct", "on", "--port", "70000", NULL },
        { "direct", "on", "--port", "abc", NULL },
        { "direct", "on", "--port", NULL, NULL },
        { "direct", "port", "7443", NULL, NULL },
        { "direct", "port", "nope", NULL, NULL },
    };
    for (size_t i = 0; i < sizeof(a_bad_ports) / sizeof(a_bad_ports[0]); ++i) {
        run_cli(bin, a_bad_ports[i], env, &r);
        CHECK(r.exit_code == 1);
        CHECK(strstr(r.err, "Error:") != NULL);
    }

    const char *a_on[] = { "direct", "on", "--port", "7544", NULL };
    run_cli(bin, a_on, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7544; starts on next `tailremote start`)") != NULL);
    CHECK(strstr(r.out, "Token:") == NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    CHECK(strstr(r.err, "?token=") == NULL);

    assert_settings_0600(settings_path, true, 7544);

    /* The retired token surfaces are unknown commands. */
    const char *a_tok[] = { "direct", "token", NULL };
    run_cli(bin, a_tok, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown direct subcommand: token") != NULL);
    const char *a_rot[] = { "direct", "rotate-token", NULL };
    run_cli(bin, a_rot, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown direct subcommand: rotate-token") != NULL);
    const char *a_rot_alias[] = { "direct", "rotate", NULL };
    run_cli(bin, a_rot_alias, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown direct subcommand: rotate") != NULL);
    assert_settings_0600(settings_path, true, 7544);

    const char *a_st[] = { "direct", "status", NULL };
    run_cli(bin, a_st, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7544)") != NULL);
    CHECK(strstr(r.out, "Token:") == NULL);
    CHECK(strstr(r.out, "?token=") == NULL);

    const char *a_port[] = { "direct", "port", "7545", NULL };
    run_cli(bin, a_port, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7545; starts on next `tailremote start`)") != NULL);
    assert_settings_0600(settings_path, true, 7545);

    const char *a_off[] = { "direct", "off", NULL };
    run_cli(bin, a_off, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   disabled") != NULL);
    assert_settings_0600(settings_path, false, 7545);

    const char *a_en[] = { "direct", "enable", NULL };
    run_cli(bin, a_en, env, &r);
    CHECK(r.exit_code == 0);
    assert_settings_0600(settings_path, true, 7545);

    const char *a_dis[] = { "direct", "disable", NULL };
    run_cli(bin, a_dis, env, &r);
    CHECK(r.exit_code == 0);
    assert_settings_0600(settings_path, false, 7545);
}

static void test_direct_live_and_stop_up(const char *bin, const char *settings_path,
                                         const char *web_dir, const char *path_nosd) {
    uint16_t host_port = pick_unused_port();
    uint16_t direct_port = pick_unused_port();
    while (direct_port == host_port || direct_port < 1024 ||
           direct_port == 7443 || direct_port == 17581) {
        direct_port = pick_unused_port();
    }

    char host_port_s[16], direct_port_s[16], access_path[320];
    snprintf(host_port_s, sizeof(host_port_s), "%u", (unsigned)host_port);
    snprintf(direct_port_s, sizeof(direct_port_s), "%u", (unsigned)direct_port);
    snprintf(access_path, sizeof(access_path), "%s/cfg/access.json", g_clean.tmpdir);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1);
        setenv("TAILREMOTE_ACCESS_PATH", access_path, 1);
        setenv("PATH", path_nosd, 1);
        setenv("XDG_RUNTIME_DIR", g_clean.tmpdir, 1);
        unsetenv("WAYLAND_DISPLAY");
        unsetenv("HYPRLAND_INSTANCE_SIGNATURE");
        char *const argv[] = {
            (char *)bin, "up", "--port", host_port_s, "--no-serve", "--web-dir", (char *)web_dir, NULL
        };
        execv(bin, argv);
        _exit(127);
    }
    g_clean.child_pid = pid;

    bool up = false;
    for (int i = 0; i < 80; ++i) {
        if (tcp_port_open(host_port)) {
            up = true;
            break;
        }
        nap_ms(25);
    }
    CHECK(up);

    char env_settings[320], env_port[64], env_path[320];
    snprintf(env_settings, sizeof(env_settings), "TAILREMOTE_SETTINGS_PATH=%s", settings_path);
    snprintf(env_port, sizeof(env_port), "TAILREMOTE_HOST_PORT=%u", (unsigned)host_port);
    snprintf(env_path, sizeof(env_path), "PATH=%s", path_nosd);
    const char *env[] = { env_settings, env_port, env_path, NULL };

    cmd_result_t r;
    const char *a_on[] = { "direct", "on", "--port", direct_port_s, NULL };
    run_cli(bin, a_on, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled") != NULL);
    CHECK(strstr(r.out, "starts on next") == NULL);
    CHECK(strstr(r.out, "Token:") == NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    CHECK(strstr(r.err, "?token=") == NULL);
    CHECK(tcp_port_open(direct_port));
    assert_settings_0600(settings_path, true, direct_port);

    const char *a_sjson[] = { "status", "--json", "--port", host_port_s, NULL };
    run_cli(bin, a_sjson, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "?token=") == NULL);
    tr_jv_t *sj = tr_json_parse(r.out, strlen(r.out));
    CHECK(sj && tr_jv_is_obj(sj));
    const tr_jv_t *sd = tr_jv_get(sj, "direct");
    CHECK(sd && tr_jv_is_obj(sd));
    CHECK(tr_jv_bool(tr_jv_get(sd, "enabled"), false));
    CHECK(tr_jv_bool(tr_jv_get(sd, "approvalRequired"), false));
    CHECK(tr_jv_get(sd, "token") == NULL);
    CHECK(strstr(tr_jv_str(tr_jv_get(sj, "url"), ""), "?token=") == NULL);
    const char *sd_url = tr_jv_str(tr_jv_get(sd, "url"), "");
    CHECK(strncmp(sd_url, "https://", 8) == 0);
    CHECK(strstr(sd_url, "#cert=") != NULL);
    CHECK(strstr(sd_url, "?token=") == NULL);
    const tr_jv_t *sd_tls = tr_jv_get(sd, "tls");
    CHECK(sd_tls && tr_jv_is_obj(sd_tls));
    CHECK(strlen(tr_jv_str(tr_jv_get(sd_tls, "certSha256"), "")) == 64);
    CHECK(strlen(tr_jv_str(tr_jv_get(sd_tls, "shortCode"), "")) == 9);
    tr_json_free(sj);

    const char *a_splain[] = { "status", "--port", host_port_s, NULL };
    run_cli(bin, a_splain, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct URL: https://") != NULL);
    CHECK(strstr(r.out, "#cert=") != NULL);
    CHECK(strstr(r.out, "Certificate: self-signed; SHA-256 ") != NULL);
    CHECK(strstr(r.out, "Certificate path: ") != NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    CHECK(strstr(r.out, "Token:") == NULL);

    const char *a_rot[] = { "direct", "rotate-token", NULL };
    run_cli(bin, a_rot, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown direct subcommand: rotate-token") != NULL);
    assert_settings_0600(settings_path, true, direct_port);

    const char *a_off[] = { "direct", "off", NULL };
    run_cli(bin, a_off, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   disabled") != NULL);
    CHECK(!tcp_port_open(direct_port));
    assert_settings_0600(settings_path, false, direct_port);

    const char *a_stop[] = { "stop", NULL };
    run_cli(bin, a_stop, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Stopped TailRemote.") != NULL);

    int wst = 0;
    CHECK(waitpid(pid, &wst, 0) == pid);
    g_clean.child_pid = 0;
    CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    CHECK(!tcp_port_open(host_port));

    run_cli(bin, a_stop, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "TailRemote is not running.") != NULL);

    char spoof_script[320];
    snprintf(spoof_script, sizeof(spoof_script), "%s/up", g_clean.tmpdir);
    write_file(spoof_script, "read dummy\n", 0644);
    int hold_pipe[2];
    CHECK(pipe(hold_pipe) == 0);
    pid_t spoof = fork();
    CHECK(spoof >= 0);
    if (spoof == 0) {
        close(hold_pipe[1]);
        dup2(hold_pipe[0], STDIN_FILENO);
        close(hold_pipe[0]);
        if (chdir(g_clean.tmpdir) != 0) _exit(127);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        char *const sargv[] = { "tailremote", "up", "--port", host_port_s, NULL };
        execv("/bin/sh", sargv);
        _exit(127);
    }
    close(hold_pipe[0]);
    g_clean.child_pid = spoof;
    nap_ms(50);
    run_cli(bin, a_stop, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "TailRemote is not running.") != NULL);
    CHECK(kill(spoof, 0) == 0);
    close(hold_pipe[1]);
    CHECK(waitpid(spoof, &wst, 0) == spoof);
    g_clean.child_pid = 0;

    if (!tcp_port_open(7442)) {
        pid_t noarg = fork();
        CHECK(noarg >= 0);
        if (noarg == 0) {
            int dn = open("/dev/null", O_RDWR);
            if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); close(dn); }
            setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1);
            setenv("TAILREMOTE_ACCESS_PATH", access_path, 1);
            setenv("PATH", path_nosd, 1);
            setenv("XDG_RUNTIME_DIR", g_clean.tmpdir, 1);
            unsetenv("WAYLAND_DISPLAY");
            unsetenv("HYPRLAND_INSTANCE_SIGNATURE");
            char *const nargv[] = { (char *)bin, NULL };
            execv(bin, nargv);
            _exit(127);
        }
        g_clean.child_pid = noarg;
        bool noarg_up = false;
        for (int i = 0; i < 80; ++i) {
            if (tcp_port_open(7442)) { noarg_up = true; break; }
            nap_ms(25);
        }
        CHECK(noarg_up);
        const char *env_def[] = { env_settings, "TAILREMOTE_HOST_PORT", env_path, NULL };
        run_cli(bin, a_stop, env_def, &r);
        CHECK(r.exit_code == 0);
        CHECK(strstr(r.out, "Stopped TailRemote.") != NULL);
        CHECK(waitpid(noarg, &wst, 0) == noarg);
        g_clean.child_pid = 0;
        CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        CHECK(!tcp_port_open(7442));
    }
}

static void test_headless_access_cli(const char *bin, const char *web_dir,
                                     const char *path_nosd) {
    static const char kLegacyToken[] = "0123456789abcdef0123456789abcdef";
    static const char kSpaMarker[] = "window.__trInitialStatus=";
    char cfg_dir[300], settings_path[340], access_path[340], port_file[360], key_file[360];
    char out_path[360], err_path[360], cookie_main[360], cookie_json[360];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", g_clean.tmpdir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    snprintf(access_path, sizeof(access_path), "%s/access.json", cfg_dir);
    snprintf(port_file, sizeof(port_file), "%s/local-admin.port", cfg_dir);
    snprintf(key_file, sizeof(key_file), "%s/local.key", cfg_dir);
    snprintf(out_path, sizeof(out_path), "%s/io/out-file", g_clean.tmpdir);
    snprintf(err_path, sizeof(err_path), "%s/io/err-file", g_clean.tmpdir);
    snprintf(cookie_main, sizeof(cookie_main), "%s/io/cookie-main", g_clean.tmpdir);
    snprintf(cookie_json, sizeof(cookie_json), "%s/io/cookie-json", g_clean.tmpdir);

    char io_dir[300];
    snprintf(io_dir, sizeof(io_dir), "%s/io", g_clean.tmpdir);
    (void)mkdir(io_dir, 0700);
    char env_settings[400], env_access[400], env_path[400];
    snprintf(env_settings, sizeof(env_settings), "TAILREMOTE_SETTINGS_PATH=%s", settings_path);
    snprintf(env_access, sizeof(env_access), "TAILREMOTE_ACCESS_PATH=%s", access_path);
    snprintf(env_path, sizeof(env_path), "PATH=%s", path_nosd);
    const char *env[] = { env_settings, env_access, env_path, "TAILREMOTE_HOST_PORT", NULL };

    cmd_result_t r;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "7556");

    /* Legacy token flags are gone and never echo a supplied secret. */
    const char *a_legacy[] = {
        "up", "--direct", "--token", kLegacyToken, "--no-serve", "--web-dir", web_dir,
        "--port", port_str, NULL
    };
    expect_rejected_cli(bin, a_legacy, env, kLegacyToken,
                        "shared Direct token option was removed");
    char token_eq[128];
    snprintf(token_eq, sizeof(token_eq), "--token=%s", kLegacyToken);
    const char *a_legacy_eq[] = {
        "up", "--direct", token_eq, "--no-serve", "--web-dir", web_dir,
        "--port", port_str, NULL
    };
    expect_rejected_cli(bin, a_legacy_eq, env, kLegacyToken,
                        "shared Direct token option was removed");
    const char *a_token_file[] = {
        "up", "--direct", "--token-file", "/tmp/irrelevant-token", "--no-serve",
        "--web-dir", web_dir, "--port", port_str, NULL
    };
    expect_rejected_cli(bin, a_token_file, env, NULL, "Unknown option: --token-file");
    const char *a_token_stdin[] = {
        "up", "--direct", "--token-stdin", "--no-serve", "--web-dir", web_dir,
        "--port", port_str, NULL
    };
    expect_rejected_cli(bin, a_token_stdin, env, NULL, "Unknown option: --token-stdin");
    char bogus_export[360];
    snprintf(bogus_export, sizeof(bogus_export), "%s/io/bogus-export", g_clean.tmpdir);
    const char *a_token_export[] = {
        "up", "--direct", "--token-export", bogus_export, "--no-serve", "--web-dir", web_dir,
        "--port", port_str, NULL
    };
    expect_rejected_cli(bin, a_token_export, env, NULL, "Unknown option: --token-export");
    CHECK(access(bogus_export, F_OK) != 0);

    /* Start the headless Direct host: public HTTPS listener + loopback admin. */
    uint16_t port = pick_unused_port();
    while (port < 1024 || port == 7442 || port == 7443 || port == 17581) port = pick_unused_port();
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    (void)unlink(port_file);
    pid_t pid = spawn_direct_host(bin, port_s, web_dir, path_nosd, out_path, err_path);
    CHECK(wait_for_port(port));
    CHECK(wait_file_contains(out_path, "Press Ctrl+C to stop."));
    uint16_t admin_port = read_port_file(port_file);
    CHECK(admin_port != 0 && admin_port != port);
    char local_key[65];
    read_local_key_file(key_file, local_key);

    char outbuf[16384], errbuf[4096];
    CHECK(read_file_to_buf(out_path, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_path, errbuf, sizeof(errbuf)));
    char expect_line[512];
    snprintf(expect_line, sizeof(expect_line), "Local HTTPS: https://0.0.0.0:%u\n", (unsigned)port);
    CHECK(strstr(outbuf, expect_line) != NULL);
    snprintf(expect_line, sizeof(expect_line), "Local admin: http://127.0.0.1:%u\n",
             (unsigned)admin_port);
    CHECK(strstr(outbuf, expect_line) != NULL);
    snprintf(expect_line, sizeof(expect_line), "Admin port file: %s\n", port_file);
    CHECK(strstr(outbuf, expect_line) != NULL);
    CHECK(strstr(outbuf, "Viewer URL: https://") != NULL);
    CHECK(strstr(outbuf, "Certificate: self-signed; SHA-256 ") != NULL);
    CHECK(strstr(outbuf, "Certificate path: ") != NULL);
    CHECK(strstr(outbuf, "?token=") == NULL);
    CHECK(strstr(outbuf, "Token") == NULL);
    CHECK(strstr(errbuf, "Token") == NULL);

    /* status --json resolves the published admin port and reports the base
     * HTTPS URL plus certificate fingerprint, with no shared token. */
    const char *a_sjson[] = { "status", "--json", NULL };
    run_cli(bin, a_sjson, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "\"token\"") == NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    tr_jv_t *sj = tr_json_parse(r.out, strlen(r.out));
    CHECK(sj && tr_jv_is_obj(sj));
    const tr_jv_t *direct = tr_jv_get(sj, "direct");
    CHECK(direct && tr_jv_is_obj(direct));
    CHECK(tr_jv_bool(tr_jv_get(direct, "enabled"), false));
    CHECK(tr_jv_i64(tr_jv_get(direct, "port"), 0) == (int64_t)port);
    CHECK(tr_jv_bool(tr_jv_get(direct, "approvalRequired"), false));
    CHECK(tr_jv_get(direct, "token") == NULL);
    const tr_jv_t *dtls = tr_jv_get(direct, "tls");
    CHECK(dtls && tr_jv_is_obj(dtls));
    const char *cert_sha = tr_jv_str(tr_jv_get(dtls, "certSha256"), "");
    CHECK(hex_lower(cert_sha, 64));
    char cert_sha_copy[65];
    snprintf(cert_sha_copy, sizeof(cert_sha_copy), "%s", cert_sha);
    char expect_url[256];
    snprintf(expect_url, sizeof(expect_url), "%s", tr_jv_str(tr_jv_get(direct, "url"), ""));
    CHECK(strncmp(expect_url, "https://", 8) == 0);
    const char *url_port = strstr(expect_url, ":#");
    (void)url_port;
    char expect_suffix[256];
    snprintf(expect_suffix, sizeof(expect_suffix), ":%u/#cert=%s", (unsigned)port, cert_sha_copy);
    CHECK(strlen(expect_url) > strlen(expect_suffix) &&
          strcmp(expect_url + strlen(expect_url) - strlen(expect_suffix), expect_suffix) == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(sj, "url"), ""), expect_url) == 0);
    CHECK(strstr(outbuf, "?token=") == NULL);
    {
        char banner_url[320];
        snprintf(banner_url, sizeof(banner_url), "Viewer URL: %s\n", expect_url);
        CHECK(strstr(outbuf, banner_url) != NULL);
    }
    const tr_jv_t *stls = tr_jv_get(sj, "tls");
    CHECK(stls && tr_jv_is_obj(stls));
    CHECK(strcmp(tr_jv_str(tr_jv_get(stls, "transport"), ""), "https-direct") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(stls, "certSha256"), ""), cert_sha_copy) == 0);
    tr_json_free(sj);

    const char *a_splain[] = { "status", NULL };
    run_cli(bin, a_splain, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Status:     Running") != NULL);
    snprintf(expect_line, sizeof(expect_line), "Direct URL: %s\n", expect_url);
    CHECK(strstr(r.out, expect_line) != NULL);
    snprintf(expect_line, sizeof(expect_line), "Direct:     enabled (port %u)\n", (unsigned)port);
    CHECK(strstr(r.out, expect_line) != NULL);
    CHECK(strstr(r.out, "Certificate: self-signed; SHA-256 ") != NULL);
    CHECK(strstr(r.out, "Certificate path: ") != NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    CHECK(strstr(r.out, "Token:") == NULL);

    char resp[65536];
    size_t rlen = 0;

    /* Unapproved browser navigation gets the waiting page and a pre-issued
     * Secure device cookie; unapproved APIs get 401 approvalRequired. */
    int st = tls_http_req(port, "GET", "/", NULL, NULL, NULL, NULL, NULL, "text/html",
                          NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, "Device approval required") != NULL);
    CHECK(strstr(resp, kSpaMarker) == NULL);
    char device_token[65] = {0};
    CHECK(extract_set_cookie(resp, "tr_device", device_token, sizeof(device_token)));
    CHECK(hex_lower(device_token, 64));
    char expect_cookie[300];
    snprintf(expect_cookie, sizeof(expect_cookie),
             "Set-Cookie: tr_device=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000",
             device_token);
    CHECK(strstr(resp, expect_cookie) != NULL);
    CHECK(strstr(resp, "Set-Cookie: tr_auth=") == NULL);
    char page_code[16] = {0};
    CHECK(extract_pairing_code(resp, page_code, sizeof(page_code)));
    char device_cookie[128];
    snprintf(device_cookie, sizeof(device_cookie), "tr_device=%s", device_token);
    char tr_auth_cookie[128];
    snprintf(tr_auth_cookie, sizeof(tr_auth_cookie), "tr_auth=%s", kLegacyToken);

    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                      resp, sizeof(resp), &rlen);
    CHECK(st == 401);
    CHECK(strstr(resp, "\"approvalRequired\":true") != NULL);
    CHECK(strstr(resp, "\"service\":\"tailremote\"") == NULL);

    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, device_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 401);
    CHECK(strstr(resp, "\"service\":\"tailremote\"") == NULL);

    /* Legacy shared-token URLs, routes and tr_auth cookies never authenticate. */
    char legacy_path[256];
    snprintf(legacy_path, sizeof(legacy_path), "/?token=%s", kLegacyToken);
    st = tls_http_req(port, "GET", legacy_path, NULL, NULL, NULL, device_cookie, NULL,
                      "text/html", NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, "Device approval required") != NULL);
    CHECK(strstr(resp, kSpaMarker) == NULL);
    CHECK(strstr(resp, "Set-Cookie: tr_auth=") == NULL);
    snprintf(legacy_path, sizeof(legacy_path), "/T/%s", kLegacyToken);
    st = tls_http_req(port, "GET", legacy_path, NULL, NULL, NULL, device_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 401 || st == 403 || st == 404);
    CHECK(strstr(resp, kSpaMarker) == NULL);
    CHECK(strstr(resp, "Set-Cookie: tr_auth=") == NULL);
    snprintf(legacy_path, sizeof(legacy_path), "/t/%s", kLegacyToken);
    st = tls_http_req(port, "GET", legacy_path, NULL, NULL, NULL, device_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 401 || st == 403 || st == 404);
    CHECK(strstr(resp, kSpaMarker) == NULL);
    CHECK(strstr(resp, "Set-Cookie: tr_auth=") == NULL);
    char auth_body[128];
    snprintf(auth_body, sizeof(auth_body), "{\"token\":\"%s\"}", kLegacyToken);
    char origin_self[96];
    snprintf(origin_self, sizeof(origin_self), "https://127.0.0.1:%u", (unsigned)port);
    st = tls_http_req(port, "POST", "/api/auth", NULL, NULL, origin_self, NULL, NULL, NULL,
                      auth_body, resp, sizeof(resp), &rlen);
    CHECK(st == 401 || st == 403 || st == 404 || st == 405);
    CHECK(strstr(resp, "Set-Cookie: tr_auth=") == NULL);
    CHECK(strstr(resp, "\"authRequired\":true") != NULL || strstr(resp, "Not found") != NULL);
    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, tr_auth_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 401);
    CHECK(strstr(resp, "\"service\":\"tailremote\"") == NULL);
    CHECK(strstr(resp, "Set-Cookie: tr_auth=") == NULL);

    /* Public Direct listener rejects local-key admin routes and Serve enroll. */
    st = tls_http_req(port, "GET", "/api/access", NULL, local_key, NULL, NULL, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    CHECK(strstr(resp, "Local access required.") != NULL);
    const char *admin_body = "{\"label\":\"Forbidden device\",\"unattended\":true}";
    st = tls_http_req(port, "POST", "/api/access/devices", NULL, local_key, origin_self, NULL,
                      NULL, NULL, admin_body, resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    CHECK(strstr(resp, "Local access required.") != NULL);
    st = tls_http_req(port, "GET", "/enroll", NULL, NULL, NULL, NULL, NULL, "text/html",
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    CHECK(strstr(resp, "Enrollment is only available on this host.") != NULL);
    st = tls_http_req(port, "POST", "/api/enroll/arm", NULL, NULL,
                      "http://127.0.0.1:80", NULL, NULL, NULL, "{}", resp, sizeof(resp), &rlen);
    CHECK(st == 403);

    /* Local admin listener requires key + exact loopback Host and Origin. */
    st = plain_http_req(admin_port, "GET", "/api/access", NULL, NULL, NULL, NULL, NULL, NULL,
                        resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    char wrong_key[65];
    snprintf(wrong_key, sizeof(wrong_key), "%s", local_key);
    wrong_key[0] = wrong_key[0] == '0' ? '1' : '0';
    st = plain_http_req(admin_port, "GET", "/api/access", NULL, wrong_key, NULL, NULL, NULL,
                        NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    st = plain_http_req(admin_port, "GET", "/api/access", NULL, local_key, NULL, "100.64.0.5",
                        NULL, NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    char wrong_host[64];
    snprintf(wrong_host, sizeof(wrong_host), "127.0.0.1:%u",
             (unsigned)(admin_port == 65535 ? admin_port - 1 : admin_port + 1));
    st = plain_http_req(admin_port, "GET", "/api/access", wrong_host, local_key, NULL, NULL,
                        NULL, NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 403);

    st = plain_http_req(admin_port, "GET", "/api/status", NULL, local_key, NULL, NULL, NULL,
                        NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, "\"https-direct\"") != NULL);
    CHECK(strstr(resp, "\"approvalRequired\":true") != NULL);
    CHECK(strstr(resp, "\"token\"") == NULL);
    CHECK(strstr(resp, "?token=") == NULL);
    st = plain_http_req(admin_port, "GET", "/api/tls", NULL, local_key, NULL, NULL, NULL,
                        NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    st = plain_http_req(admin_port, "GET", "/", NULL, local_key, NULL, NULL, NULL, NULL,
                        resp, sizeof(resp), &rlen);
    CHECK(st == 404);
    CHECK(strstr(resp, kSpaMarker) == NULL);
    st = plain_http_req(admin_port, "GET", "/api/device", NULL, local_key, NULL, NULL, NULL,
                        NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 404);
    st = plain_http_req(admin_port, "GET", "/enroll", NULL, local_key, NULL, NULL, NULL, NULL,
                        resp, sizeof(resp), &rlen);
    CHECK(st == 404);
    st = plain_http_req(admin_port, "PUT", "/api/access", NULL, local_key, NULL, NULL, NULL,
                        NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 405);

    char admin_origin[96];
    snprintf(admin_origin, sizeof(admin_origin), "http://127.0.0.1:%u", (unsigned)admin_port);
    st = plain_http_req(admin_port, "POST", "/api/access/devices", NULL, local_key, NULL,
                        NULL, "application/json", admin_body, resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    CHECK(strstr(resp, "Open this action from TailRemote.") != NULL);
    st = plain_http_req(admin_port, "POST", "/api/access/devices", NULL, local_key,
                        "http://127.0.0.1:1", NULL, "application/json", admin_body,
                        resp, sizeof(resp), &rlen);
    CHECK(st == 403);
    st = plain_http_req(admin_port, "POST", "/api/access/devices", NULL, local_key,
                        admin_origin, NULL, "text/plain", admin_body,
                        resp, sizeof(resp), &rlen);
    CHECK(st == 400);
    const char *missing_unattended = "{\"label\":\"No flag\"}";
    st = plain_http_req(admin_port, "POST", "/api/access/devices", NULL, local_key,
                        admin_origin, NULL, "application/json", missing_unattended,
                        resp, sizeof(resp), &rlen);
    CHECK(st == 400);
    CHECK(strstr(resp, "Invalid request body.") != NULL);

    /* CLI resolves the pending request, approves it using a lowercase display
     * code, and the pre-issued browser cookie now reaches the host. */
    const char *a_pending[] = { "access", "pending", "--json", NULL };
    run_cli(bin, a_pending, env, &r);
    CHECK(r.exit_code == 0);
    tr_jv_t *pj = tr_json_parse(r.out, strlen(r.out));
    CHECK(pj && tr_jv_is_obj(pj));
    const tr_jv_t *parr = tr_jv_get(pj, "pending");
    CHECK(parr && tr_jv_is_arr(parr) && tr_jv_len(parr) == 1);
    const tr_jv_t *p0 = tr_jv_at(parr, 0);
    const char *pending_id = tr_jv_str(tr_jv_get(p0, "id"), "");
    const char *pending_code = tr_jv_str(tr_jv_get(p0, "code"), "");
    CHECK(hex_lower(pending_id, 32));
    CHECK(strlen(pending_code) == 6 && strcmp(pending_code, page_code) == 0);
    char lower_code[16];
    snprintf(lower_code, sizeof(lower_code), "%s", pending_code);
    for (size_t i = 0; lower_code[i]; ++i) {
        lower_code[i] = (char)tolower((unsigned char)lower_code[i]);
    }
    char pending_id_copy[65], pending_code_copy[16];
    snprintf(pending_id_copy, sizeof(pending_id_copy), "%s", pending_id);
    snprintf(pending_code_copy, sizeof(pending_code_copy), "%s", pending_code);
    tr_json_free(pj);

    const char *a_approve[] = { "access", "approve", lower_code, NULL };
    run_cli(bin, a_approve, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Approved pending request ") != NULL);
    CHECK(strstr(r.out, pending_id_copy) != NULL);
    CHECK(strstr(r.out, pending_code_copy) != NULL);

    run_cli(bin, a_pending, env, &r);
    CHECK(r.exit_code == 0);
    pj = tr_json_parse(r.out, strlen(r.out));
    CHECK(pj && tr_jv_len(tr_jv_get(pj, "pending")) == 0);
    tr_json_free(pj);

    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, device_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, "\"service\":\"tailremote\"") != NULL);
    st = tls_http_req(port, "GET", "/", NULL, NULL, NULL, device_cookie, NULL, "text/html",
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, kSpaMarker) != NULL);

    const char *a_list[] = { "access", "list", NULL };
    run_cli(bin, a_list, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Pending requests: 0") != NULL);
    CHECK(strstr(r.out, "Approved devices: 1") != NULL);
    CHECK(strstr(r.out, "kind: attended") != NULL);

    /* Access CLI approve/deny/resolve failures are safe. */
    const char *a_bad_approve[] = { "access", "approve", "ZZZZZZ", NULL };
    run_cli(bin, a_bad_approve, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Pending request not found.") != NULL);

    /* Self-enroll stays unavailable without Tailscale Serve. */
    const char *a_enroll[] = { "access", "enroll", NULL };
    run_cli(bin, a_enroll, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Tailscale Serve is not available.") != NULL);
    const char *a_enroll_cancel[] = { "access", "enroll", "--cancel", NULL };
    run_cli(bin, a_enroll_cancel, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Enrollment cancelled.") != NULL);

    /* Unattended device via CLI: exclusive 0600 cookie file, never stdout. */
    (void)unlink(cookie_main);
    const char *a_add[] = {
        "access", "device", "add", "--label", "Living room TV", "--unattended",
        "--cookie-out", cookie_main, NULL
    };
    run_cli(bin, a_add, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Device created.") != NULL);
    CHECK(strstr(r.out, "Label: Living room TV") != NULL);
    CHECK(strstr(r.out, "Unattended: yes") != NULL);
    CHECK(strstr(r.out, "(mode 0600)") != NULL);
    char raw_main[65];
    CHECK(parse_cookie_file(cookie_main, raw_main));
    CHECK(strstr(r.out, raw_main) == NULL);
    CHECK(strstr(r.err, raw_main) == NULL);
    assert_no_secret_output(r.out, r.err, raw_main);

    char access_raw[65536];
    CHECK(read_file_to_buf(access_path, access_raw, sizeof(access_raw)));
    CHECK(strstr(access_raw, raw_main) == NULL);
    CHECK(strstr(access_raw, "\"unattended\":true") != NULL);

    const char *a_dev_json[] = { "access", "devices", "--json", NULL };
    run_cli(bin, a_dev_json, env, &r);
    CHECK(r.exit_code == 0);
    tr_jv_t *dj = tr_json_parse(r.out, strlen(r.out));
    CHECK(dj && tr_jv_is_obj(dj));
    const tr_jv_t *darr = tr_jv_get(dj, "devices");
    CHECK(darr && tr_jv_is_arr(darr) && tr_jv_len(darr) == 2);
    const char *unattended_id = NULL;
    const char *unattended_name = NULL;
    const tr_jv_t *u0 = NULL;
    for (size_t i = 0; i < tr_jv_len(darr); ++i) {
        const tr_jv_t *d = tr_jv_at(darr, i);
        if (tr_jv_bool(tr_jv_get(d, "unattended"), false)) {
            unattended_id = tr_jv_str(tr_jv_get(d, "id"), "");
            unattended_name = tr_jv_str(tr_jv_get(d, "name"), "");
            u0 = d;
        }
    }
    CHECK(unattended_id != NULL && hex_lower(unattended_id, 32));
    CHECK(unattended_name && strcmp(unattended_name, "Living room TV") == 0);
    CHECK(u0 && tr_jv_i64(tr_jv_get(u0, "lastSeen"), -1) == 0);
    char unattended_id_copy[65];
    snprintf(unattended_id_copy, sizeof(unattended_id_copy), "%s", unattended_id);
    tr_json_free(dj);

    char main_cookie[128];
    snprintf(main_cookie, sizeof(main_cookie), "tr_device=%s", raw_main);
    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, main_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, "\"service\":\"tailremote\"") != NULL);
    st = tls_http_req(port, "GET", "/", NULL, NULL, NULL, main_cookie, NULL, "text/html",
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 200);
    CHECK(strstr(resp, kSpaMarker) != NULL);

    run_cli(bin, a_dev_json, env, &r);
    CHECK(r.exit_code == 0);
    dj = tr_json_parse(r.out, strlen(r.out));
    CHECK(dj && tr_jv_is_arr(tr_jv_get(dj, "devices")));
    bool saw_seen = false;
    for (size_t i = 0; i < tr_jv_len(tr_jv_get(dj, "devices")); ++i) {
        const tr_jv_t *d = tr_jv_at(tr_jv_get(dj, "devices"), i);
        if (strcmp(tr_jv_str(tr_jv_get(d, "id"), ""), unattended_id_copy) == 0) {
            CHECK(tr_jv_bool(tr_jv_get(d, "unattended"), false));
            CHECK(tr_jv_i64(tr_jv_get(d, "lastSeen"), 0) > 0);
            saw_seen = true;
        }
    }
    CHECK(saw_seen);
    tr_json_free(dj);

    const char *a_devices_plain[] = { "access", "devices", NULL };
    run_cli(bin, a_devices_plain, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Approved devices: 2") != NULL);
    CHECK(strstr(r.out, "kind: unattended") != NULL);
    CHECK(strstr(r.out, "label: Living room TV") != NULL);

    /* --json output also never reveals the raw cookie; label is trimmed. */
    (void)unlink(cookie_json);
    const char *a_add_json[] = {
        "access", "device", "add", "--label", "  Caf\xc3\xa9 TV  ", "--unattended",
        "--cookie-out", cookie_json, "--json", NULL
    };
    run_cli(bin, a_add_json, env, &r);
    CHECK(r.exit_code == 0);
    char raw_json[65];
    CHECK(parse_cookie_file(cookie_json, raw_json));
    CHECK(strcmp(raw_json, raw_main) != 0);
    CHECK(strstr(r.out, raw_json) == NULL);
    CHECK(strstr(r.err, raw_json) == NULL);
    assert_no_secret_output(r.out, r.err, raw_json);
    tr_jv_t *aj = tr_json_parse(r.out, strlen(r.out));
    CHECK(aj && tr_jv_is_obj(aj));
    CHECK(tr_jv_bool(tr_jv_get(aj, "ok"), false));
    const tr_jv_t *adev = tr_jv_get(aj, "device");
    CHECK(adev && tr_jv_is_obj(adev));
    CHECK(strcmp(tr_jv_str(tr_jv_get(adev, "name"), ""), "Caf\xc3\xa9 TV") == 0);
    CHECK(tr_jv_bool(tr_jv_get(adev, "unattended"), false));
    CHECK(hex_lower(tr_jv_str(tr_jv_get(adev, "id"), ""), 32));
    CHECK(strcmp(tr_jv_str(tr_jv_get(aj, "cookieOut"), ""), cookie_json) == 0);
    tr_json_free(aj);
    CHECK(read_file_to_buf(access_path, access_raw, sizeof(access_raw)));
    CHECK(strstr(access_raw, raw_json) == NULL);
    CHECK(strstr(access_raw, "Caf\xc3\xa9 TV") != NULL);
    /* The one-time raw cookie must exist only in the explicit cookie files,
     * never in host logs, settings/index files, or the access registry. */
    assert_file_lacks_secret(out_path, raw_main);
    assert_file_lacks_secret(out_path, raw_json);
    assert_file_lacks_secret(err_path, raw_main);
    assert_file_lacks_secret(err_path, raw_json);
    assert_file_lacks_secret(settings_path, raw_main);
    assert_file_lacks_secret(settings_path, raw_json);
    assert_file_lacks_secret(key_file, raw_main);
    assert_file_lacks_secret(key_file, raw_json);
    assert_file_lacks_secret(port_file, raw_main);
    assert_file_lacks_secret(port_file, raw_json);
    assert_file_lacks_secret(access_path, raw_main);
    assert_file_lacks_secret(access_path, raw_json);

    /* Existing targets, '-' and invalid arguments are rejected without a
     * device or file side effect. */
    char access_json_copy[65536];
    CHECK(read_file_to_buf(access_path, access_json_copy, sizeof(access_json_copy)));
    const char *a_add_existing[] = {
        "access", "device", "add", "--label", "Overwrite attempt", "--unattended",
        "--cookie-out", cookie_main, NULL
    };
    run_cli(bin, a_add_existing, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "already exists") != NULL);
    char raw_still[65];
    CHECK(parse_cookie_file(cookie_main, raw_still));
    CHECK(strcmp(raw_still, raw_main) == 0);

    char cookie_reject[360];
    snprintf(cookie_reject, sizeof(cookie_reject), "%s/io/cookie-reject", g_clean.tmpdir);
    const char *a_no_unattended[] = {
        "access", "device", "add", "--label", "No flag", "--cookie-out", cookie_reject, NULL
    };
    run_cli(bin, a_no_unattended, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "--unattended is required") != NULL);
    CHECK(access(cookie_reject, F_OK) != 0);
    const char *a_dash_cookie[] = {
        "access", "device", "add", "--label", "Dash", "--unattended", "--cookie-out", "-", NULL
    };
    run_cli(bin, a_dash_cookie, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "--cookie-out - is not supported") != NULL);
    const char *a_empty_label[] = {
        "access", "device", "add", "--label", "", "--unattended", "--cookie-out",
        cookie_reject, NULL
    };
    run_cli(bin, a_empty_label, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Label is required.") != NULL);
    const char *a_ctrl_label[] = {
        "access", "device", "add", "--label", "bad\nlabel", "--unattended", "--cookie-out",
        cookie_reject, NULL
    };
    run_cli(bin, a_ctrl_label, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Label must not contain control characters.") != NULL);
    CHECK(access(cookie_reject, F_OK) != 0);
    CHECK(read_file_to_buf(access_path, access_raw, sizeof(access_raw)));
    CHECK(strcmp(access_raw, access_json_copy) == 0);

    /* Revoking an unattended device immediately invalidates its cookie. */
    const char *a_revoke[] = { "access", "revoke", unattended_id_copy, NULL };
    run_cli(bin, a_revoke, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Revoked device ") != NULL);
    CHECK(strstr(r.out, unattended_id_copy) != NULL);
    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, main_cookie, NULL, NULL,
                      NULL, resp, sizeof(resp), &rlen);
    CHECK(st == 401);
    CHECK(strstr(resp, "\"service\":\"tailremote\"") == NULL);
    const char *a_bad_revoke[] = { "access", "revoke", "not-an-id!", NULL };
    run_cli(bin, a_bad_revoke, env, &r);
    CHECK(r.exit_code == 1);

    /* A second browser request can be denied by display code. */
    char resp2[65536];
    size_t rlen2 = 0;
    st = tls_http_req(port, "GET", "/", NULL, NULL, NULL, NULL, NULL, "text/html", NULL,
                      resp2, sizeof(resp2), &rlen2);
    CHECK(st == 200);
    char second_token[65] = {0};
    CHECK(extract_set_cookie(resp2, "tr_device", second_token, sizeof(second_token)));
    CHECK(hex_lower(second_token, 64));
    char second_code[16] = {0};
    CHECK(extract_pairing_code(resp2, second_code, sizeof(second_code)));
    run_cli(bin, a_pending, env, &r);
    CHECK(r.exit_code == 0);
    pj = tr_json_parse(r.out, strlen(r.out));
    CHECK(pj && tr_jv_len(tr_jv_get(pj, "pending")) == 1);
    CHECK(strcmp(tr_jv_str(tr_jv_get(tr_jv_at(tr_jv_get(pj, "pending"), 0), "code"), ""),
                 second_code) == 0);
    tr_json_free(pj);
    char second_lower[16];
    snprintf(second_lower, sizeof(second_lower), "%s", second_code);
    for (size_t i = 0; second_lower[i]; ++i) {
        second_lower[i] = (char)tolower((unsigned char)second_lower[i]);
    }
    const char *a_deny[] = { "access", "deny", second_lower, NULL };
    run_cli(bin, a_deny, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Denied pending request ") != NULL);
    char second_cookie[128];
    snprintf(second_cookie, sizeof(second_cookie), "tr_device=%s", second_token);
    st = tls_http_req(port, "GET", "/api/device", NULL, NULL, NULL, second_cookie, NULL, NULL,
                      NULL, resp2, sizeof(resp2), &rlen2);
    CHECK(st == 401);
    CHECK(strstr(resp2, "\"service\":\"tailremote\"") == NULL);
    run_cli(bin, a_pending, env, &r);
    CHECK(r.exit_code == 0);
    pj = tr_json_parse(r.out, strlen(r.out));
    CHECK(pj && tr_jv_len(tr_jv_get(pj, "pending")) == 0);
    tr_json_free(pj);

    /* SIGTERM removes the published port file and local key. */
    stop_child_cleanly(pid);
    CHECK(access(port_file, F_OK) != 0);
    CHECK(access(key_file, F_OK) != 0);
    CHECK(!tcp_port_open(port));
    CHECK(read_file_to_buf(out_path, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_path, errbuf, sizeof(errbuf)));
    assert_no_secret_output(outbuf, errbuf, raw_main);
    assert_no_secret_output(outbuf, errbuf, raw_json);
}

static void test_large_access_state(const char *bin, const char *web_dir,
                                    const char *path_nosd) {
    char cfg_dir[300], settings_path[340], access_path[340], port_file[360];
    char out_path[360], err_path[360], access_lock[380];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", g_clean.tmpdir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    snprintf(access_path, sizeof(access_path), "%s/access.json", cfg_dir);
    snprintf(port_file, sizeof(port_file), "%s/local-admin.port", cfg_dir);
    snprintf(out_path, sizeof(out_path), "%s/io/out-file", g_clean.tmpdir);
    snprintf(err_path, sizeof(err_path), "%s/io/err-file", g_clean.tmpdir);
    if (mkdir(cfg_dir, 0700) != 0) CHECK(errno == EEXIST);
    CHECK(chmod(cfg_dir, 0700) == 0);

    /* Seed the maximum registry (64 devices) with maximum-length fields that
     * expand when JSON-escaped: the state response is well over the old
     * 64 KiB CLI buffer. */
    char max_login[128], max_name[129], max_peer[256], max_ip[64], max_ua[256];
    memset(max_login, '"', sizeof(max_login) - 1);
    max_login[sizeof(max_login) - 1] = '\0';
    memset(max_name, '\\', sizeof(max_name) - 1);
    max_name[sizeof(max_name) - 1] = '\0';
    memset(max_peer, '"', sizeof(max_peer) - 1);
    max_peer[sizeof(max_peer) - 1] = '\0';
    memset(max_ip, '"', sizeof(max_ip) - 1);
    max_ip[sizeof(max_ip) - 1] = '\0';
    memset(max_ua, '"', sizeof(max_ua) - 1);
    max_ua[sizeof(max_ua) - 1] = '\0';

    tr_jb_t jb;
    tr_jb_init(&jb, 4096);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_int(&jb, "version", 1);
    tr_jb_kv_arr_begin(&jb, "devices");
    for (int i = 0; i < 64; ++i) {
        char id[33];
        char hash[65];
        snprintf(id, sizeof(id), "%032x", (unsigned)(i + 1));
        snprintf(hash, sizeof(hash), "%016x%016x%016x%016x",
                 (unsigned)(i + 1), (unsigned)(i + 101), (unsigned)(i + 201),
                 (unsigned)(i + 301));
        tr_jb_obj_begin(&jb);
        tr_jb_kv_str(&jb, "id", id);
        tr_jb_kv_str(&jb, "tokenHash", hash);
        tr_jb_kv_str(&jb, "login", max_login);
        tr_jb_kv_str(&jb, "name", max_name);
        tr_jb_kv_str(&jb, "peer", max_peer);
        tr_jb_kv_str(&jb, "ip", max_ip);
        tr_jb_kv_str(&jb, "userAgent", max_ua);
        tr_jb_kv_uint(&jb, "createdAt", (uint64_t)(1700000000 + i));
        tr_jb_kv_uint(&jb, "lastSeen", (uint64_t)(1700000100 + i));
        tr_jb_kv_bool(&jb, "unattended", true);
        tr_jb_obj_end(&jb);
    }
    tr_jb_arr_end(&jb);
    tr_jb_obj_end(&jb);
    size_t seed_len = 0;
    char *seed = tr_jb_take(&jb, &seed_len);
    CHECK(seed != NULL);
    CHECK(seed_len > 65536);
    write_file(access_path, seed, 0600);
    free(seed);

    char io_dir[300];
    snprintf(io_dir, sizeof(io_dir), "%s/io", g_clean.tmpdir);
    (void)mkdir(io_dir, 0700);
    char env_settings[400], env_access[400], env_path[400];
    snprintf(env_settings, sizeof(env_settings), "TAILREMOTE_SETTINGS_PATH=%s", settings_path);
    snprintf(env_access, sizeof(env_access), "TAILREMOTE_ACCESS_PATH=%s", access_path);
    snprintf(env_path, sizeof(env_path), "PATH=%s", path_nosd);
    const char *env[] = { env_settings, env_access, env_path, "TAILREMOTE_HOST_PORT", NULL };

    uint16_t port = pick_unused_port();
    while (port < 1024 || port == 7442 || port == 7443 || port == 17581) {
        port = pick_unused_port();
    }
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    (void)unlink(port_file);
    pid_t pid = spawn_direct_host(bin, port_s, web_dir, path_nosd, out_path, err_path);
    CHECK(wait_for_port(port));
    CHECK(wait_file_contains(out_path, "Press Ctrl+C to stop."));

    cmd_result_t r;
    const char *a_devices_json[] = { "access", "devices", "--json", NULL };
    run_cli(bin, a_devices_json, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strlen(r.out) > 65536);
    tr_jv_t *root = tr_json_parse(r.out, strlen(r.out));
    CHECK(root && tr_jv_is_obj(root));
    const tr_jv_t *devices = tr_jv_get(root, "devices");
    CHECK(devices && tr_jv_is_arr(devices) && tr_jv_len(devices) == 64);
    const tr_jv_t *d0 = tr_jv_at(devices, 0);
    CHECK(strlen(tr_jv_str(tr_jv_get(d0, "login"), "")) == 127);
    CHECK(strlen(tr_jv_str(tr_jv_get(d0, "name"), "")) == 128);
    CHECK(strlen(tr_jv_str(tr_jv_get(d0, "peer"), "")) == 255);
    CHECK(strlen(tr_jv_str(tr_jv_get(d0, "ip"), "")) == 63);
    CHECK(strlen(tr_jv_str(tr_jv_get(d0, "userAgent"), "")) == 255);
    tr_json_free(root);

    const char *a_list_json[] = { "access", "list", "--json", NULL };
    run_cli(bin, a_list_json, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strlen(r.out) > 65536);
    root = tr_json_parse(r.out, strlen(r.out));
    CHECK(root && tr_jv_is_obj(root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 64);
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    tr_json_free(root);

    const char *a_pending_json[] = { "access", "pending", "--json", NULL };
    run_cli(bin, a_pending_json, env, &r);
    CHECK(r.exit_code == 0);
    root = tr_json_parse(r.out, strlen(r.out));
    CHECK(root && tr_jv_is_obj(root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    tr_json_free(root);

    const char *a_list[] = { "access", "list", NULL };
    run_cli(bin, a_list, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Approved devices: 64") != NULL);

    stop_child_cleanly(pid);
    (void)unlink(access_path);
    snprintf(access_lock, sizeof(access_lock), "%s.lock", access_path);
    (void)unlink(access_lock);
    CHECK(access(port_file, F_OK) != 0);
}

static void test_start_stop_systemd(const char *bin, const char *settings_path,
                                    const char *web_dir, const char *bin_dir) {
    uint16_t host_port = pick_unused_port();
    char sd_path[320], sd_log[320], sd_pid[320];
    snprintf(sd_path, sizeof(sd_path), "%s/systemctl", bin_dir);
    snprintf(sd_log, sizeof(sd_log), "%s/systemctl.log", g_clean.tmpdir);
    snprintf(sd_pid, sizeof(sd_pid), "%s/sd.pid", g_clean.tmpdir);

    char script[2048];
    snprintf(script, sizeof(script),
             "#!/bin/sh\n"
             "printf '%%s\\n' \"$*\" >> '%s'\n"
             "case \"$2\" in\n"
             "  start)\n"
             "    if [ ! -f '%s' ] || ! kill -0 \"$(cat '%s')\" 2>/dev/null; then\n"
             "      TAILREMOTE_SETTINGS_PATH='%s' TAILREMOTE_ACCESS_PATH='%s/cfg/access.json' XDG_RUNTIME_DIR='%s' "
             "'%s' up --port '%u' --no-serve --web-dir '%s' </dev/null >/dev/null 2>&1 &\n"
             "      echo $! > '%s'\n"
             "    fi\n"
             "    exit 0\n"
             "    ;;\n"
             "  is-active)\n"
             "    if [ -f '%s' ] && kill -0 \"$(cat '%s')\" 2>/dev/null; then\n"
             "      echo active\n"
             "      exit 0\n"
             "    fi\n"
             "    echo inactive\n"
             "    exit 3\n"
             "    ;;\n"
             "  stop)\n"
             "    if [ -f '%s' ]; then\n"
             "      p=$(cat '%s')\n"
             "      kill -TERM \"$p\" 2>/dev/null || true\n"
             "      for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do\n"
             "        kill -0 \"$p\" 2>/dev/null || break\n"
             "        sleep 0.05\n"
             "      done\n"
             "      rm -f '%s'\n"
             "    fi\n"
             "    exit 0\n"
             "    ;;\n"
             "esac\n"
             "exit 1\n",
             sd_log, sd_pid, sd_pid, settings_path, g_clean.tmpdir, g_clean.tmpdir, bin,
             (unsigned)host_port, web_dir, sd_pid, sd_pid, sd_pid, sd_pid, sd_pid, sd_pid);
    write_file(sd_path, script, 0755);

    char env_settings[320], env_port[64], env_path[320];
    snprintf(env_settings, sizeof(env_settings), "TAILREMOTE_SETTINGS_PATH=%s", settings_path);
    snprintf(env_port, sizeof(env_port), "TAILREMOTE_HOST_PORT=%u", (unsigned)host_port);
    snprintf(env_path, sizeof(env_path), "PATH=%s:/usr/bin:/bin", bin_dir);
    const char *env[] = { env_settings, env_port, env_path, NULL };

    cmd_result_t r;
    const char *a_shelp[] = { "start", "--help", NULL };
    run_cli(bin, a_shelp, env, &r);
    CHECK(r.exit_code == 0 && strstr(r.out, "Usage: tailremote start\n") != NULL);
    const char *a_sport[] = { "start", "--port", "7555", NULL };
    run_cli(bin, a_sport, env, &r);
    CHECK(r.exit_code == 1 && strstr(r.err, "Unknown option: --port") != NULL);
    const char *a_shead[] = { "start", "--headless", NULL };
    run_cli(bin, a_shead, env, &r);
    CHECK(r.exit_code == 1 && strstr(r.err, "Unknown option: --headless") != NULL);
    const char *a_start[] = { "start", NULL };
    run_cli(bin, a_start, env, &r);
    CHECK(r.exit_code == 0 && strstr(r.out, "Status:     Running") != NULL && strstr(r.out, "URL:") != NULL);
    run_cli(bin, a_start, env, &r);
    CHECK(r.exit_code == 0 && strstr(r.out, "Status:     Running") != NULL);

    const char *a_stop[] = { "stop", NULL };
    run_cli(bin, a_stop, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Stopped TailRemote.") != NULL);
    CHECK(!tcp_port_open(host_port));

    FILE *lf = fopen(sd_log, "r");
    CHECK(lf != NULL);
    char log_buf[1024] = {0};
    size_t ln = fread(log_buf, 1, sizeof(log_buf) - 1, lf);
    fclose(lf);
    log_buf[ln] = '\0';
    CHECK(strstr(log_buf, "--user start tailremote-host.service") != NULL);
    CHECK(strstr(log_buf, "--user stop tailremote-host.service") != NULL);
}

static void test_wake_validation(const char *bin, const char *path_nosd) {
    char cache_path[320], env_cache[360], env_path[320];
    snprintf(cache_path, sizeof(cache_path), "%s/wol-cache.json", g_clean.tmpdir);
    snprintf(env_cache, sizeof(env_cache), "TAILREMOTE_WOL_CACHE_PATH=%s", cache_path);
    snprintf(env_path, sizeof(env_path), "PATH=%s", path_nosd);
    const char *env[] = { env_cache, env_path, NULL };

    cmd_result_t r;

    const char *a_help[] = { "wake", "--help", NULL };
    run_cli(bin, a_help, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Usage: tailremote wake") != NULL);

    const char *bad_cases[][5] = {
        { "wake", NULL, NULL, NULL, NULL },
        { "wake", "--unknown", NULL, NULL, NULL },
        { "wake", "aa:bb:cc:dd:ee:ff", "extra", NULL, NULL },
        { "wake", "aa:bb:cc:dd:ee:ff", "--broadcast", NULL, NULL },
        { "wake", "aa:bb:cc:dd:ee:ff", "--broadcast", "127.0.0.1", NULL },
        { "wake", "aa:bb:cc:dd:ee:ff", "--broadcast", "999.1.1.1", NULL },
        { "wake", "aa:bb:cc:dd:ee:ff", "--broadcast", "0.0.0.0", NULL },
        { "wake", "00:00:00:00:00:00", NULL, NULL, NULL },
        { "wake", "FF:FF:FF:FF:FF:FF", NULL, NULL, NULL },
        { "wake", "offline-unknown-peer", NULL, NULL, NULL },
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); ++i) {
        run_cli(bin, bad_cases[i], env, &r);
        CHECK(r.exit_code == 1);
        CHECK(strstr(r.err, "Error:") != NULL);
    }

    const char *a_unk_peer[] = { "wake", "offline-unknown-peer", NULL };
    run_cli(bin, a_unk_peer, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "No cached MAC address found for 'offline-unknown-peer'") != NULL);

    write_file(cache_path,
               "[{\"id\":\"n1\",\"name\":\"sleeping-box\",\"dns\":\"sleeping-box.tail.ts.net\","
               "\"lan\":[{\"mac\":\"AA:BB:CC:DD:EE:01\",\"ip\":\"198.51.100.42\","
               "\"broadcast\":\"198.51.100.255\",\"subnet\":\"198.51.100.0/24\"}]}]",
               0600);
    const char *a_offlan[] = { "wake", "sleeping-box", NULL };
    run_cli(bin, a_offlan, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "198.51.100.0/24") != NULL);
}

static void test_update_check(const char *bin, const char *path_nosd) {
    cmd_result_t r;
    const char *a_help[] = { "update", "--help", NULL };
    run_cli(bin, a_help, NULL, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Usage: tailremote update") != NULL);

    const char *a_bad[] = { "update", "--bogus", NULL };
    run_cli(bin, a_bad, NULL, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown option: --bogus") != NULL);

    uint16_t closed_port = pick_unused_port();
    char url_env[128], path_env[320];
    snprintf(url_env, sizeof(url_env), "TAILREMOTE_UPDATE_URL=http://127.0.0.1:%u/latest.json",
             (unsigned)closed_port);
    snprintf(path_env, sizeof(path_env), "PATH=%s", path_nosd);
    const char *env_offline[] = { url_env, path_env, NULL };
    const char *a_check[] = { "update", "--check", NULL };
    run_cli(bin, a_check, env_offline, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Could not check for updates.") != NULL);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(srv >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(srv, 4) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t srv_port = ntohs(addr.sin_port);

    g_clean.stub.srv_fd = srv;
    atomic_store(&g_clean.stub.stop, false);
    g_clean.stub.body = "{\"version\":\"1.0.0\"}";
    CHECK(pthread_create(&g_clean.stub_th, NULL, http_stub_thread, &g_clean.stub) == 0);
    g_clean.stub_started = true;

    snprintf(url_env, sizeof(url_env), "TAILREMOTE_UPDATE_URL=http://127.0.0.1:%u/latest.json",
             (unsigned)srv_port);
    const char *env_live[] = { url_env, path_env, NULL };

    run_cli(bin, a_check, env_live, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Up to date") != NULL);

    g_clean.stub.body =
        "{\"version\":\"9.9.9\","
        "\"releaseUrl\":\"https://github.com/LewisOrton/tailremote/releases/tag/v9.9.9\"}";
    run_cli(bin, a_check, env_live, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Current:") != NULL);
    CHECK(strstr(r.out, "Latest:   9.9.9") != NULL);
    CHECK(strstr(r.out, "Release:  https://github.com/LewisOrton/tailremote/releases/tag/v9.9.9") != NULL);
}

static void test_access_oversized_diagnostic(const char *bin, const char *path_nosd) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(srv >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(srv, 4) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t srv_port = ntohs(addr.sin_port);

    http_stub_t stub;
    memset(&stub, 0, sizeof(stub));
    stub.srv_fd = srv;
    atomic_init(&stub.stop, false);
    stub.oversized = true;
    stub.oversized_body_len = (512u * 1024u) + 4096u;
    pthread_t th;
    CHECK(pthread_create(&th, NULL, http_stub_thread, &stub) == 0);

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)srv_port);
    char xdg_env[320], path_env[400];
    snprintf(xdg_env, sizeof(xdg_env), "XDG_CONFIG_HOME=%s", g_clean.tmpdir);
    snprintf(path_env, sizeof(path_env), "PATH=%s", path_nosd);
    const char *env[] = {
        xdg_env, path_env, "TAILREMOTE_SETTINGS_PATH",
        "TAILREMOTE_HOST_PORT", NULL
    };
    const char *a_list[] = { "access", "list", "--json", "--port", port_s, NULL };
    cmd_result_t r;
    run_cli(bin, a_list, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "too large") != NULL);
    CHECK(strstr(r.err, "512") != NULL);
    CHECK(strstr(r.err, "Local admin request") == NULL);
    CHECK(r.out[0] == '\0');

    atomic_store(&stub.stop, true);
    CHECK(pthread_join(th, NULL) == 0);
    close(srv);
}

int main(int argc, char **argv) {
    CHECK(argc >= 2 && argv[1] && argv[1][0]);
    const char *bin = argv[1];

    char tmpl[] = "/tmp/tr-cli-test-XXXXXX";
    CHECK(mkdtemp(tmpl) != NULL);
    snprintf(g_clean.tmpdir, sizeof(g_clean.tmpdir), "%s", tmpl);
    atexit(cleanup_all);

    char cfg_dir[300], settings_path[320], web_dir[300], idx_path[320];
    char bin_dir[300], bin_nosd[300], curl_link1[320], curl_link2[320];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", g_clean.tmpdir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    snprintf(web_dir, sizeof(web_dir), "%s/web", g_clean.tmpdir);
    snprintf(idx_path, sizeof(idx_path), "%s/index.html", web_dir);
    snprintf(bin_dir, sizeof(bin_dir), "%s/bin", g_clean.tmpdir);
    snprintf(bin_nosd, sizeof(bin_nosd), "%s/bin_nosd", g_clean.tmpdir);
    snprintf(curl_link1, sizeof(curl_link1), "%s/curl", bin_dir);
    snprintf(curl_link2, sizeof(curl_link2), "%s/curl", bin_nosd);

    CHECK(mkdir(web_dir, 0755) == 0);
    CHECK(mkdir(bin_dir, 0755) == 0);
    CHECK(mkdir(bin_nosd, 0755) == 0);
    write_file(idx_path, "<!doctype html><script></script>", 0644);
    const char *curl_candidates[] = {
        "/usr/bin/curl", "/bin/curl", "/run/current-system/sw/bin/curl"
    };
    const char *curl_real = NULL;
    for (size_t i = 0; i < sizeof(curl_candidates) / sizeof(curl_candidates[0]); ++i) {
        if (access(curl_candidates[i], X_OK) == 0) {
            curl_real = curl_candidates[i];
            break;
        }
    }
    CHECK(curl_real != NULL);
    CHECK(symlink(curl_real, curl_link1) == 0);
    CHECK(symlink(curl_real, curl_link2) == 0);

    test_help_and_unknown(bin);
    test_direct_offline(bin, settings_path, bin_nosd);
    test_direct_live_and_stop_up(bin, settings_path, web_dir, bin_nosd);
    test_headless_access_cli(bin, web_dir, bin_nosd);
    test_large_access_state(bin, web_dir, bin_nosd);
    test_start_stop_systemd(bin, settings_path, web_dir, bin_dir);
    test_wake_validation(bin, bin_nosd);
    test_update_check(bin, bin_nosd);
    test_access_oversized_diagnostic(bin, bin_nosd);

    printf("[test_cli_subcommands] PASS (%d checks)\n", g_checks);
    return 0;
}
