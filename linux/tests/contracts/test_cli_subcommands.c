#include "tr_json.h"
#include "tr_settings.h"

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
    char out[16384];
    char err[8192];
} cmd_result_t;

typedef struct {
    int srv_fd;
    atomic_bool stop;
    const char *body;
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
            "wol-cache.json", "systemctl.log", "sd.pid", "up", "web/index.html",
            "bin/systemctl", "bin/curl", "bin_nosd/curl",
            "io/token-file", "io/export-file", "io/out-file", "io/err-file",
            "io/export-stdin", "io/out-stdin", "io/err-stdin",
            "io/export-auto", "io/out-auto", "io/err-auto",
            "io/bad0644", "io/badshort", "io/badlong", "io/badchar", "io/badempty",
            "io/badextra", "io/badcrlf", "io/badnul", "io/token-symlink", "io/fifo-token"
        };
        char p[384];
        for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_clean.tmpdir, k_files[i]);
            (void)unlink(p);
        }
        static const char *const k_dirs[] = {
            "cfg", "web", "bin", "bin_nosd", "io/open", "io/tokendir", "io"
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

static void write_bytes_file(const char *path, const void *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    size_t off = 0;
    const char *p = (const char *)data;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        CHECK(n > 0);
        off += (size_t)n;
    }
    CHECK(close(fd) == 0);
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

static int http_auth_status(uint16_t port, const char *token) {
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
    char body[160];
    snprintf(body, sizeof(body), "{\"token\":\"%s\"}", token);
    char req[1024];
    snprintf(req, sizeof(req),
             "POST /api/auth HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "Origin: http://127.0.0.1:%u\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             (unsigned)port, (unsigned)port, strlen(body), body);
    size_t len = strlen(req);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, req + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    char resp[1024];
    size_t total = 0;
    while (total + 1 < sizeof(resp)) {
        ssize_t n = read(fd, resp + total, sizeof(resp) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    resp[total] = '\0';
    char *sp = strchr(resp, ' ');
    return sp ? atoi(sp + 1) : -1;
}

static void check_cmdline_hides_secret(pid_t pid, const char *secret,
                                       const char *token_path, const char *export_path) {
    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/%ld/cmdline", (long)pid);
    int fd = open(proc_path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    char raw[4096];
    size_t total = 0;
    while (total + 1 < sizeof(raw)) {
        ssize_t n = read(fd, raw + total, sizeof(raw) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    CHECK(total > 0);

    bool saw_token_path = token_path == NULL;
    bool saw_export_path = export_path == NULL;
    size_t off = 0;
    while (off < total) {
        const char *arg = raw + off;
        size_t len = strnlen(arg, total - off);
        CHECK(len < 600);
        char a[600];
        memcpy(a, arg, len);
        a[len] = '\0';
        CHECK(strstr(a, secret) == NULL);
        CHECK(strcmp(a, "--token") != 0);
        CHECK(strncmp(a, "--token=", 8) != 0);
        if (token_path && strcmp(a, token_path) == 0) saw_token_path = true;
        if (export_path && strcmp(a, export_path) == 0) saw_export_path = true;
        off += len + 1;
    }
    CHECK(saw_token_path);
    CHECK(saw_export_path);
}

static pid_t spawn_direct_host(const char *bin, const char *host_port_s,
                               const char *web_dir, const char *path_nosd,
                               const char *token_file, const char *stdin_token,
                               const char *export_path, const char *out_path,
                               const char *err_path) {
    int in_pipe[2] = {-1, -1};
    if (stdin_token) {
        CHECK(pipe(in_pipe) == 0);
        size_t off = 0, len = strlen(stdin_token);
        while (off < len) {
            ssize_t n = write(in_pipe[1], stdin_token + off, len - off);
            CHECK(n > 0);
            off += (size_t)n;
        }
        CHECK(close(in_pipe[1]) == 0);
        in_pipe[1] = -1;
    }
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
        if (stdin_token) {
            if (dup2(in_pipe[0], STDIN_FILENO) < 0) _exit(127);
            close(in_pipe[0]);
        } else {
            int devnull = open("/dev/null", O_RDONLY);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
        }
        char settings_path[400];
        snprintf(settings_path, sizeof(settings_path), "%s/cfg/settings.json", g_clean.tmpdir);
        setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1);
        setenv("PATH", path_nosd, 1);
        setenv("XDG_RUNTIME_DIR", g_clean.tmpdir, 1);
        unsetenv("WAYLAND_DISPLAY");
        unsetenv("HYPRLAND_INSTANCE_SIGNATURE");

        char *argv[32] = {
            (char *)bin, "up", "--direct", "--port", (char *)host_port_s,
            "--no-serve", "--web-dir", (char *)web_dir
        };
        size_t argc = 8;
        if (token_file) {
            argv[argc++] = (char *)"--token-file";
            argv[argc++] = (char *)token_file;
        }
        if (stdin_token) argv[argc++] = (char *)"--token-stdin";
        if (export_path) {
            argv[argc++] = (char *)"--token-export";
            argv[argc++] = (char *)export_path;
        }
        argv[argc] = NULL;
        execv(bin, argv);
        _exit(127);
    }
    close(out_fd);
    close(err_fd);
    if (in_pipe[0] >= 0) close(in_pipe[0]);
    g_clean.child_pid = pid;
    return pid;
}

static void check_export_file(const char *path, uint16_t port, const char *token) {
    struct stat st;
    CHECK(lstat(path, &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK(st.st_uid == geteuid());
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(st.st_size > 0 && st.st_size < 512);

    char buf[512];
    CHECK(read_file_to_buf(path, buf, sizeof(buf)));
    char prefix[128];
    snprintf(prefix, sizeof(prefix), "token=%s\nurl=http://", token);
    CHECK(strncmp(buf, prefix, strlen(prefix)) == 0);
    char suffix[160];
    snprintf(suffix, sizeof(suffix), ":%u/?token=%s\n", (unsigned)port, token);
    size_t n = strlen(buf), sn = strlen(suffix);
    CHECK(n >= sn);
    CHECK(strcmp(buf + n - sn, suffix) == 0);
    const char *url = strstr(buf, "\nurl=");
    CHECK(url != NULL);
    CHECK(strncmp(url + 5, "http://", 7) == 0);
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
    CHECK(strstr(r.out, "Auth Token") == NULL);
    CHECK(strstr(r.err, "Auth Token") == NULL);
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
    CHECK(strstr(out, "Auth Token") == NULL);
    CHECK(strstr(err, "Auth Token") == NULL);
}

static bool is_lower_hex32(const char *s) {
    if (!s || strlen(s) != 32) return false;
    for (int i = 0; i < 32; ++i) {
        if (!strchr("0123456789abcdef", s[i])) return false;
    }
    return true;
}

static void assert_settings_0600(const char *settings_path, bool expected_enabled,
                                 uint16_t expected_port, char tok_out[65]) {
    struct stat st;
    CHECK(lstat(settings_path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    CHECK(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
    tr_direct_settings_t ds;
    tr_settings_load_direct(&ds);
    unsetenv("TAILREMOTE_SETTINGS_PATH");

    CHECK(ds.has_enabled);
    CHECK(ds.enabled == expected_enabled);
    CHECK(ds.port == expected_port);
    CHECK(tr_settings_is_valid_direct_token(ds.token));
    if (tok_out) snprintf(tok_out, 65, "%s", ds.token);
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
        const char *body = st->body ? st->body : "{}";
        char resp[1024];
        int n = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                         "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                         strlen(body), body);
        if (n > 0) (void)send(cfd, resp, (size_t)n, 0);
        close(cfd);
    }
    return NULL;
}

static void test_help_and_unknown(const char *bin) {
    cmd_result_t r;
    static const char *const k_help_tokens[] = {
        "tailremote start", "tailremote stop", "tailremote status",
        "tailremote direct on", "tailremote direct off", "tailremote direct rotate-token",
        "tailremote update", "tailremote wake", "tailremote panel", "tailremote up", "SKILL.md"
    };
    const char *a_help1[] = { "--help", NULL };
    run_cli(bin, a_help1, NULL, &r);
    CHECK(r.exit_code == 0);
    for (size_t i = 0; i < sizeof(k_help_tokens) / sizeof(k_help_tokens[0]); ++i) {
        CHECK(strstr(r.out, k_help_tokens[i]) != NULL);
    }
    CHECK(strstr(r.out, "--token-file") != NULL);
    CHECK(strstr(r.out, "--token-stdin") != NULL);
    CHECK(strstr(r.out, "--token-export") != NULL);
    CHECK(strstr(r.out, "--token <TOKEN>") == NULL);
    CHECK(strstr(r.out, "Auth Token") == NULL);

    const char *a_help2[] = { "help", NULL };
    run_cli(bin, a_help2, NULL, &r);
    CHECK(r.exit_code == 0 && strstr(r.out, "Usage:") != NULL);

    const char *a_unk[] = { "no-such-command", NULL };
    run_cli(bin, a_unk, NULL, &r);
    CHECK(r.exit_code == 2);
    CHECK(strstr(r.err, "Unknown command: no-such-command") != NULL);
    CHECK(strstr(r.out, "Usage:") != NULL);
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

    char tok1[65] = {0};
    assert_settings_0600(settings_path, true, 7544, tok1);
    CHECK(is_lower_hex32(tok1));
    CHECK(strstr(r.out, tok1) == NULL);

    const char *a_tok[] = { "direct", "token", NULL };
    run_cli(bin, a_tok, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Direct Network tokens are not printed") != NULL);
    CHECK(strstr(r.out, tok1) == NULL);
    CHECK(strstr(r.err, tok1) == NULL);

    const char *a_st[] = { "direct", "status", NULL };
    run_cli(bin, a_st, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7544)") != NULL);
    CHECK(strstr(r.out, tok1) == NULL);
    CHECK(strstr(r.out, "Token:") == NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    CHECK(strstr(r.err, tok1) == NULL);

    const char *a_port[] = { "direct", "port", "7545", NULL };
    run_cli(bin, a_port, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7545; starts on next `tailremote start`)") != NULL);
    CHECK(strstr(r.out, tok1) == NULL);
    char tok_after_port[65] = {0};
    assert_settings_0600(settings_path, true, 7545, tok_after_port);
    CHECK(strcmp(tok_after_port, tok1) == 0);

    const char *a_rot[] = { "direct", "rotate-token", NULL };
    run_cli(bin, a_rot, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7545; starts on next `tailremote start`)") != NULL);
    CHECK(strstr(r.out, tok1) == NULL);
    char tok2[65] = {0};
    assert_settings_0600(settings_path, true, 7545, tok2);
    CHECK(is_lower_hex32(tok2));
    CHECK(strcmp(tok2, tok1) != 0);
    CHECK(strstr(r.out, tok2) == NULL);
    CHECK(strstr(r.err, tok2) == NULL);

    const char *a_rot_alias[] = { "direct", "rotate", NULL };
    run_cli(bin, a_rot_alias, env, &r);
    CHECK(r.exit_code == 0);
    char tok3[65] = {0};
    assert_settings_0600(settings_path, true, 7545, tok3);
    CHECK(is_lower_hex32(tok3));
    CHECK(strcmp(tok3, tok2) != 0);
    CHECK(strstr(r.out, tok2) == NULL);
    CHECK(strstr(r.out, tok3) == NULL);

    const char *a_off[] = { "direct", "off", NULL };
    run_cli(bin, a_off, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   disabled") != NULL);
    CHECK(strstr(r.out, tok3) == NULL);
    char tok_after_off[65] = {0};
    assert_settings_0600(settings_path, false, 7545, tok_after_off);
    CHECK(strcmp(tok_after_off, tok3) == 0);

    const char *a_en[] = { "direct", "enable", NULL };
    run_cli(bin, a_en, env, &r);
    CHECK(r.exit_code == 0);
    assert_settings_0600(settings_path, true, 7545, NULL);

    const char *a_dis[] = { "direct", "disable", NULL };
    run_cli(bin, a_dis, env, &r);
    CHECK(r.exit_code == 0);
    assert_settings_0600(settings_path, false, 7545, NULL);
}

static void test_direct_live_and_stop_up(const char *bin, const char *settings_path,
                                         const char *web_dir, const char *path_nosd) {
    uint16_t host_port = pick_unused_port();
    uint16_t direct_port = pick_unused_port();
    while (direct_port == host_port || direct_port < 1024 ||
           direct_port == 7443 || direct_port == 17581) {
        direct_port = pick_unused_port();
    }

    char host_port_s[16], direct_port_s[16];
    snprintf(host_port_s, sizeof(host_port_s), "%u", (unsigned)host_port);
    snprintf(direct_port_s, sizeof(direct_port_s), "%u", (unsigned)direct_port);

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

    char tok1[65] = {0};
    assert_settings_0600(settings_path, true, direct_port, tok1);
    CHECK(is_lower_hex32(tok1));
    CHECK(strstr(r.out, tok1) == NULL);

    const char *a_sjson[] = { "status", "--json", "--port", host_port_s, NULL };
    run_cli(bin, a_sjson, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, tok1) == NULL);
    CHECK(strstr(r.out, "?token=") == NULL);
    tr_jv_t *sj = tr_json_parse(r.out, strlen(r.out));
    CHECK(sj && tr_jv_is_obj(sj));
    const tr_jv_t *sd = tr_jv_get(sj, "direct");
    CHECK(sd && tr_jv_is_obj(sd));
    CHECK(tr_jv_bool(tr_jv_get(sd, "enabled"), false));
    CHECK(tr_jv_get(sd, "token") == NULL);
    CHECK(strstr(tr_jv_str(tr_jv_get(sj, "url"), ""), "?token=") == NULL);
    tr_json_free(sj);

    const char *a_rot[] = { "direct", "rotate-token", NULL };
    run_cli(bin, a_rot, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled") != NULL);
    CHECK(strstr(r.out, tok1) == NULL);
    CHECK(strstr(r.err, tok1) == NULL);
    char tok2[65] = {0};
    assert_settings_0600(settings_path, true, direct_port, tok2);
    CHECK(is_lower_hex32(tok2));
    CHECK(strcmp(tok2, tok1) != 0);
    CHECK(strstr(r.out, tok2) == NULL);

    const char *a_off[] = { "direct", "off", NULL };
    run_cli(bin, a_off, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   disabled") != NULL);
    CHECK(strstr(r.out, tok2) == NULL);
    CHECK(!tcp_port_open(direct_port));
    assert_settings_0600(settings_path, false, direct_port, NULL);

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
             "      TAILREMOTE_SETTINGS_PATH='%s' XDG_RUNTIME_DIR='%s' "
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
             sd_log, sd_pid, sd_pid, settings_path, g_clean.tmpdir, bin,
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

static void test_up_token_input_and_export(const char *bin, const char *web_dir,
                                           const char *path_nosd) {
    static const char kFileToken[] = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789._~-";
    static const char kStdinToken[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._";
    static const char kSecret[] = "0123456789abcdef0123456789abcdef";
    CHECK(strlen(kFileToken) == 40);
    CHECK(strlen(kStdinToken) == 64);
    CHECK(strlen(kSecret) == 32);
    CHECK(tr_settings_is_valid_direct_token(kFileToken));
    CHECK(tr_settings_is_valid_direct_token(kStdinToken));
    CHECK(tr_settings_is_valid_direct_token(kSecret));

    char io_dir[300];
    snprintf(io_dir, sizeof(io_dir), "%s/io", g_clean.tmpdir);
    CHECK(mkdir(io_dir, 0700) == 0);
    CHECK(chmod(io_dir, 0700) == 0);

    char token_path[400], export_path[400], out_path[400], err_path[400];
    char export_stdin[400], out_stdin[400], err_stdin[400];
    char export_auto[400], out_auto[400], err_auto[400];
    snprintf(token_path, sizeof(token_path), "%s/token-file", io_dir);
    snprintf(export_path, sizeof(export_path), "%s/export-file", io_dir);
    snprintf(out_path, sizeof(out_path), "%s/out-file", io_dir);
    snprintf(err_path, sizeof(err_path), "%s/err-file", io_dir);
    snprintf(export_stdin, sizeof(export_stdin), "%s/export-stdin", io_dir);
    snprintf(out_stdin, sizeof(out_stdin), "%s/out-stdin", io_dir);
    snprintf(err_stdin, sizeof(err_stdin), "%s/err-stdin", io_dir);
    snprintf(export_auto, sizeof(export_auto), "%s/export-auto", io_dir);
    snprintf(out_auto, sizeof(out_auto), "%s/out-auto", io_dir);
    snprintf(err_auto, sizeof(err_auto), "%s/err-auto", io_dir);

    char token_content[80];
    snprintf(token_content, sizeof(token_content), "%s\n", kFileToken);
    write_file(token_path, token_content, 0600);

    char bad0644[400], badshort[400], badlong_path[400], badchar_path[400];
    char badempty[400], badextra_path[400], badcrlf_path[400], badnul_path[400];
    char symlink_path[400], fifo_path[400], token_dir[400], missing_path[400];
    char open_dir[400], open_export[400], missing_export[400];
    snprintf(bad0644, sizeof(bad0644), "%s/bad0644", io_dir);
    snprintf(badshort, sizeof(badshort), "%s/badshort", io_dir);
    snprintf(badlong_path, sizeof(badlong_path), "%s/badlong", io_dir);
    snprintf(badchar_path, sizeof(badchar_path), "%s/badchar", io_dir);
    snprintf(badempty, sizeof(badempty), "%s/badempty", io_dir);
    snprintf(badextra_path, sizeof(badextra_path), "%s/badextra", io_dir);
    snprintf(badcrlf_path, sizeof(badcrlf_path), "%s/badcrlf", io_dir);
    snprintf(badnul_path, sizeof(badnul_path), "%s/badnul", io_dir);
    snprintf(symlink_path, sizeof(symlink_path), "%s/token-symlink", io_dir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/fifo-token", io_dir);
    snprintf(token_dir, sizeof(token_dir), "%s/tokendir", io_dir);
    snprintf(missing_path, sizeof(missing_path), "%s/does-not-exist", io_dir);
    snprintf(open_dir, sizeof(open_dir), "%s/open", io_dir);
    snprintf(open_export, sizeof(open_export), "%s/export", open_dir);
    snprintf(missing_export, sizeof(missing_export), "%s/missing-dir/export", io_dir);

    write_file(bad0644, kFileToken, 0644);
    write_file(badshort, "short", 0600);
    char badlong[66];
    memset(badlong, 'a', 65);
    badlong[65] = '\0';
    write_file(badlong_path, badlong, 0600);
    char badchar[33];
    memcpy(badchar, kSecret, 32);
    badchar[31] = '!';
    badchar[32] = '\0';
    write_file(badchar_path, badchar, 0600);
    write_file(badempty, "", 0600);
    char badextra[80];
    snprintf(badextra, sizeof(badextra), "%s\n\n", kSecret);
    write_file(badextra_path, badextra, 0600);
    char badcrlf[80];
    snprintf(badcrlf, sizeof(badcrlf), "%s\r\n", kSecret);
    write_file(badcrlf_path, badcrlf, 0600);
    char badnul[33];
    memcpy(badnul, kSecret, 32);
    badnul[32] = '\0';
    write_bytes_file(badnul_path, badnul, sizeof(badnul), 0600);
    CHECK(mkfifo(fifo_path, 0600) == 0);
    CHECK(mkdir(token_dir, 0700) == 0);
    CHECK(symlink(token_path, symlink_path) == 0);
    CHECK(mkdir(open_dir, 0777) == 0);
    CHECK(chmod(open_dir, 0777) == 0);

    uint16_t dead_port = pick_unused_port();
    char dead_port_s[16];
    snprintf(dead_port_s, sizeof(dead_port_s), "%u", (unsigned)dead_port);
    char env_settings[400], env_port[64], env_path[400];
    snprintf(env_settings, sizeof(env_settings), "TAILREMOTE_SETTINGS_PATH=%s/cfg/settings.json",
             g_clean.tmpdir);
    snprintf(env_port, sizeof(env_port), "TAILREMOTE_HOST_PORT=%u", (unsigned)dead_port);
    snprintf(env_path, sizeof(env_path), "PATH=%s", path_nosd);
    const char *env[] = { env_settings, env_port, env_path, NULL };

    /* Legacy secret-bearing flag is rejected without echoing the secret. */
    const char *a_token[] = {
        "up", "--direct", "--token", kFileToken, "--no-serve", "--web-dir", web_dir,
        "--port", dead_port_s, NULL
    };
    expect_rejected_cli(bin, a_token, env, kFileToken, "--token is no longer accepted");
    char token_eq[96];
    snprintf(token_eq, sizeof(token_eq), "--token=%s", kFileToken);
    const char *a_token_eq[] = {
        "up", "--direct", token_eq, "--no-serve", "--web-dir", web_dir,
        "--port", dead_port_s, NULL
    };
    expect_rejected_cli(bin, a_token_eq, env, kFileToken, "--token is no longer accepted");

    const char *a_both[] = {
        "up", "--direct", "--token-file", token_path, "--token-stdin",
        "--no-serve", "--web-dir", web_dir, "--port", dead_port_s, NULL
    };
    expect_rejected_cli(bin, a_both, env, kFileToken, "Use either --token-file or --token-stdin");
    const char *a_file_nodirect[] = {
        "up", "--token-file", token_path, "--no-serve", "--web-dir", web_dir,
        "--port", dead_port_s, NULL
    };
    expect_rejected_cli(bin, a_file_nodirect, env, kFileToken, "requires --direct");
    const char *a_export_nodirect[] = {
        "up", "--token-export", export_path, "--no-serve", "--web-dir", web_dir,
        "--port", dead_port_s, NULL
    };
    expect_rejected_cli(bin, a_export_nodirect, env, kFileToken, "requires --direct");
    const char *a_missing_file[] = { "up", "--direct", "--token-file", NULL };
    expect_rejected_cli(bin, a_missing_file, env, NULL, "Missing path after --token-file");
    const char *a_missing_export[] = { "up", "--direct", "--token-export", NULL };
    expect_rejected_cli(bin, a_missing_export, env, NULL, "Missing path after --token-export");
    const char *a_stdin_empty[] = {
        "up", "--direct", "--token-stdin", "--no-serve", "--web-dir", web_dir,
        "--port", dead_port_s, NULL
    };
    expect_rejected_cli(bin, a_stdin_empty, env, kFileToken, "Invalid Direct token");

    const char *bad_files[][3] = {
        { bad0644, kFileToken, "bad0644" },
        { badshort, NULL, "badshort" },
        { badlong_path, NULL, "badlong" },
        { badchar_path, kSecret, "badchar" },
        { badempty, NULL, "badempty" },
        { badextra_path, kSecret, "badextra" },
        { badcrlf_path, kSecret, "badcrlf" },
        { badnul_path, kSecret, "badnul" },
        { symlink_path, kFileToken, "symlink" },
        { fifo_path, NULL, "fifo" },
        { token_dir, NULL, "directory" },
        { missing_path, NULL, "missing" },
    };
    for (size_t i = 0; i < sizeof(bad_files) / sizeof(bad_files[0]); ++i) {
        const char *a_badfile[] = {
            "up", "--direct", "--token-file", bad_files[i][0],
            "--no-serve", "--web-dir", web_dir, "--port", dead_port_s, NULL
        };
        expect_rejected_cli(bin, a_badfile, env, bad_files[i][1], "Invalid Direct token");
    }

    /* File token (with one trailing newline) + safe export. */
    uint16_t port1 = pick_unused_port();
    char port1_s[16];
    snprintf(port1_s, sizeof(port1_s), "%u", (unsigned)port1);
    pid_t pid = spawn_direct_host(bin, port1_s, web_dir, path_nosd, token_path, NULL,
                                  export_path, out_path, err_path);
    CHECK(wait_for_port(port1));
    CHECK(wait_file_contains(out_path, "Press Ctrl+C to stop."));
    char outbuf[4096], errbuf[4096];
    CHECK(read_file_to_buf(out_path, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_path, errbuf, sizeof(errbuf)));
    CHECK(strstr(outbuf, "Token export:") != NULL);
    CHECK(strstr(outbuf, export_path) != NULL);
    assert_no_secret_output(outbuf, errbuf, kFileToken);
    check_cmdline_hides_secret(pid, kFileToken, token_path, export_path);
    check_export_file(export_path, port1, kFileToken);
    CHECK(http_auth_status(port1, kFileToken) == 200);
    char lower_file[80];
    snprintf(lower_file, sizeof(lower_file), "%s", kFileToken);
    for (size_t i = 0; lower_file[i]; ++i) lower_file[i] = (char)tolower((unsigned char)lower_file[i]);
    CHECK(http_auth_status(port1, lower_file) == 401);
    stop_child_cleanly(pid);
    CHECK(read_file_to_buf(out_path, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_path, errbuf, sizeof(errbuf)));
    assert_no_secret_output(outbuf, errbuf, kFileToken);

    /* 64-char stdin token (with one trailing newline) + safe export. */
    uint16_t port2 = pick_unused_port();
    char port2_s[16];
    snprintf(port2_s, sizeof(port2_s), "%u", (unsigned)port2);
    char stdin_data[80];
    snprintf(stdin_data, sizeof(stdin_data), "%s\n", kStdinToken);
    pid = spawn_direct_host(bin, port2_s, web_dir, path_nosd, NULL, stdin_data,
                            export_stdin, out_stdin, err_stdin);
    CHECK(wait_for_port(port2));
    CHECK(wait_file_contains(out_stdin, "Press Ctrl+C to stop."));
    CHECK(read_file_to_buf(out_stdin, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_stdin, errbuf, sizeof(errbuf)));
    CHECK(strstr(outbuf, "Token export:") != NULL);
    CHECK(strstr(outbuf, export_stdin) != NULL);
    assert_no_secret_output(outbuf, errbuf, kStdinToken);
    check_cmdline_hides_secret(pid, kStdinToken, NULL, export_stdin);
    check_export_file(export_stdin, port2, kStdinToken);
    CHECK(http_auth_status(port2, kStdinToken) == 200);
    char lower_stdin[80];
    snprintf(lower_stdin, sizeof(lower_stdin), "%s", kStdinToken);
    for (size_t i = 0; lower_stdin[i]; ++i) {
        lower_stdin[i] = (char)tolower((unsigned char)lower_stdin[i]);
    }
    CHECK(http_auth_status(port2, lower_stdin) == 401);
    stop_child_cleanly(pid);
    CHECK(read_file_to_buf(out_stdin, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_stdin, errbuf, sizeof(errbuf)));
    assert_no_secret_output(outbuf, errbuf, kStdinToken);

    /* Auto-generated direct token is exported without appearing in output. */
    uint16_t port3 = pick_unused_port();
    char port3_s[16];
    snprintf(port3_s, sizeof(port3_s), "%u", (unsigned)port3);
    pid = spawn_direct_host(bin, port3_s, web_dir, path_nosd, NULL, NULL,
                            export_auto, out_auto, err_auto);
    CHECK(wait_for_port(port3));
    CHECK(wait_file_contains(out_auto, "Press Ctrl+C to stop."));
    char export_buf[512];
    CHECK(read_file_to_buf(export_auto, export_buf, sizeof(export_buf)));
    CHECK(strncmp(export_buf, "token=", 6) == 0);
    const char *auto_end = strchr(export_buf, '\n');
    CHECK(auto_end != NULL);
    CHECK((size_t)(auto_end - (export_buf + 6)) == 32);
    char auto_token[33] = {0};
    memcpy(auto_token, export_buf + 6, 32);
    CHECK(is_lower_hex32(auto_token));
    check_export_file(export_auto, port3, auto_token);
    CHECK(read_file_to_buf(out_auto, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_auto, errbuf, sizeof(errbuf)));
    CHECK(strstr(outbuf, "Token export:") != NULL);
    CHECK(strstr(outbuf, export_auto) != NULL);
    assert_no_secret_output(outbuf, errbuf, auto_token);
    check_cmdline_hides_secret(pid, auto_token, NULL, export_auto);
    CHECK(http_auth_status(port3, auto_token) == 200);
    stop_child_cleanly(pid);
    CHECK(read_file_to_buf(out_auto, outbuf, sizeof(outbuf)));
    CHECK(read_file_to_buf(err_auto, errbuf, sizeof(errbuf)));
    assert_no_secret_output(outbuf, errbuf, auto_token);

    /* Export failures are secret-free and do not create the target. */
    uint16_t port4 = pick_unused_port();
    char port4_s[16];
    snprintf(port4_s, sizeof(port4_s), "%u", (unsigned)port4);
    const char *a_export_missing[] = {
        "up", "--direct", "--token-file", token_path, "--token-export", missing_export,
        "--port", port4_s, "--no-serve", "--web-dir", web_dir, NULL
    };
    expect_rejected_cli(bin, a_export_missing, env, kFileToken,
                        "Failed to export Direct token/URL file");
    CHECK(access(missing_export, F_OK) != 0);

    uint16_t port5 = pick_unused_port();
    char port5_s[16];
    snprintf(port5_s, sizeof(port5_s), "%u", (unsigned)port5);
    const char *a_export_open[] = {
        "up", "--direct", "--token-file", token_path, "--token-export", open_export,
        "--port", port5_s, "--no-serve", "--web-dir", web_dir, NULL
    };
    expect_rejected_cli(bin, a_export_open, env, kFileToken,
                        "Failed to export Direct token/URL file");
    CHECK(access(open_export, F_OK) != 0);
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
    const char *curl_real = access("/usr/bin/curl", X_OK) == 0 ? "/usr/bin/curl" : "/bin/curl";
    CHECK(symlink(curl_real, curl_link1) == 0);
    CHECK(symlink(curl_real, curl_link2) == 0);

    test_help_and_unknown(bin);
    test_direct_offline(bin, settings_path, bin_nosd);
    test_direct_live_and_stop_up(bin, settings_path, web_dir, bin_nosd);
    test_up_token_input_and_export(bin, web_dir, bin_nosd);
    test_start_stop_systemd(bin, settings_path, web_dir, bin_dir);
    test_wake_validation(bin, bin_nosd);
    test_update_check(bin, bin_nosd);

    printf("[test_cli_subcommands] PASS (%d checks)\n", g_checks);
    return 0;
}
