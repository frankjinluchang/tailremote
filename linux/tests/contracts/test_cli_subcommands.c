#include "tr_json.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <dirent.h>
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
#include <sys/un.h>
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
            "cfg/direct.pem", "cfg/direct.pem.lock",
            "cfg/settings.json", "cfg/settings.json.lock", "cfg/local.key", "cfg/local.key.lock",
            "wol-cache.json", "systemctl.log", "sd.pid", "up", "web/index.html",
            "bin/systemctl", "bin/curl", "bin_nosd/curl"
        };
        char p[384];
        for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_clean.tmpdir, k_files[i]);
            (void)unlink(p);
        }
        static const char *const k_dirs[] = { "cfg", "web", "bin", "bin_nosd" };
        for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_clean.tmpdir, k_dirs[i]);
            (void)rmdir(p);
        }
        char admin_dir[384];
        snprintf(admin_dir, sizeof(admin_dir), "%s/tailremote", g_clean.tmpdir);
        DIR *ad = opendir(admin_dir);
        if (ad) {
            struct dirent *de;
            while ((de = readdir(ad)) != NULL) {
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                snprintf(p, sizeof(p), "%s/%s", admin_dir, de->d_name);
                (void)unlink(p);
            }
            closedir(ad);
        }
        (void)rmdir(admin_dir);
        (void)rmdir(g_clean.tmpdir);
        g_clean.tmpdir[0] = '\0';
    }
}

static const char *find_curl(char *out, size_t cap) {
    const char *env = getenv("TAILREMOTE_CURL");
    if (env && env[0] && access(env, X_OK) == 0) {
        snprintf(out, cap, "%s", env);
        return out;
    }
    static const char *const kFixed[] = { "/usr/bin/curl", "/bin/curl" };
    for (size_t i = 0; i < sizeof(kFixed) / sizeof(kFixed[0]); ++i) {
        if (access(kFixed[i], X_OK) == 0) {
            snprintf(out, cap, "%s", kFixed[i]);
            return out;
        }
    }
    const char *path = getenv("PATH");
    if (!path) return NULL;
    const char *p = path;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t len = colon ? (size_t)(colon - p) : strlen(p);
        if (len > 0 && len + 6 < cap) {
            char dir[PATH_MAX];
            if (len < sizeof(dir)) {
                memcpy(dir, p, len);
                dir[len] = '\0';
                snprintf(out, cap, "%s/curl", dir);
                if (access(out, X_OK) == 0) return out;
            }
        }
        if (!colon) break;
        p = colon + 1;
    }
    return NULL;
}

static void write_file(const char *path, const char *content, mode_t mode) {
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    CHECK(fputs(content, f) >= 0);
    CHECK(fclose(f) == 0);
    CHECK(chmod(path, mode) == 0);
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

static void assert_settings_0600(const char *settings_path, bool expected_enabled,
                                 uint16_t expected_port) {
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

    FILE *fp = fopen(settings_path, "rb");
    CHECK(fp != NULL);
    char raw[2048] = {0};
    size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
    fclose(fp);
    CHECK(raw_n > 0);
    raw[raw_n] = '\0';
    CHECK(strstr(raw, "\"token\"") == NULL);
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
        "tailremote direct on", "tailremote direct off",
        "tailremote access list", "tailremote access approve", "tailremote access devices",
        "tailremote access denied list", "tailremote access denied remove",
        "tailremote access device add", "tailremote update", "tailremote wake",
        "tailremote panel", "tailremote up", "SKILL.md"
    };
    const char *a_help1[] = { "--help", NULL };
    run_cli(bin, a_help1, NULL, &r);
    CHECK(r.exit_code == 0);
    for (size_t i = 0; i < sizeof(k_help_tokens) / sizeof(k_help_tokens[0]); ++i) {
        CHECK(strstr(r.out, k_help_tokens[i]) != NULL);
    }
    CHECK(strstr(r.out, "--once") == NULL);
    CHECK(strstr(r.out, "Always Trust") == NULL);
    CHECK(strstr(r.out, "Allow once") == NULL);

    const char *a_help2[] = { "help", NULL };
    run_cli(bin, a_help2, NULL, &r);
    CHECK(r.exit_code == 0 && strstr(r.out, "Usage:") != NULL);

    const char *a_unk[] = { "no-such-command", NULL };
    run_cli(bin, a_unk, NULL, &r);
    CHECK(r.exit_code == 2);
    CHECK(strstr(r.err, "Unknown command: no-such-command") != NULL);
    CHECK(strstr(r.out, "Usage:") != NULL);

    /* One-time approval was removed; the CLI only approves persistently. */
    const char *a_once[] = { "access", "approve", "ABCDEF", "--once", NULL };
    run_cli(bin, a_once, NULL, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown option for access command.") != NULL);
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

    assert_settings_0600(settings_path, true, 7544);

    const char *a_tok[] = { "direct", "token", NULL };
    run_cli(bin, a_tok, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "tokens were removed") != NULL);
    const char *a_rot[] = { "direct", "rotate-token", NULL };
    run_cli(bin, a_rot, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "tokens were removed") != NULL);
    const char *a_rot_alias[] = { "direct", "rotate", NULL };
    run_cli(bin, a_rot_alias, env, &r);
    CHECK(r.exit_code == 1);

    const char *a_st[] = { "direct", "status", NULL };
    run_cli(bin, a_st, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Direct:   enabled (port 7544)") != NULL);
    CHECK(strstr(r.out, "A3K9M7") == NULL);

    const char *a_port[] = { "direct", "port", "7545", NULL };
    run_cli(bin, a_port, env, &r);
    CHECK(r.exit_code == 0);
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

    /* Access CLI argument validation works without a host. */
    const char *a_add_dash[] = { "access", "device", "add", "--label", "Desk",
                                 "--unattended", "--cookie-out", "-", NULL };
    run_cli(bin, a_add_dash, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "--cookie-out - is not supported") != NULL);
    const char *a_add_unatt[] = { "access", "device", "add", "--label", "Desk",
                                  "--cookie-out", "/tmp/x", NULL };
    run_cli(bin, a_add_unatt, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "--unattended is required") != NULL);
    const char *a_acc_help[] = { "access", "--help", NULL };
    run_cli(bin, a_acc_help, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "tailremote access") != NULL);
    CHECK(strstr(r.out, "approve <id|code>") != NULL);
    CHECK(strstr(r.out, "denied list") != NULL);
    CHECK(strstr(r.out, "denied remove <ip> --transport <serve|direct>") != NULL);
    CHECK(strstr(r.out, "--once") == NULL);
    CHECK(strstr(r.out, "Allow once") == NULL);
    CHECK(strstr(r.out, "Always Trust") == NULL);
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
    CHECK(tcp_port_open(direct_port));

    assert_settings_0600(settings_path, true, direct_port);

    /* Access CLI reads the approval state from the live local host. */
    const char *a_list[] = { "access", "list", "--json", NULL };
    run_cli(bin, a_list, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "\"pending\"") != NULL && strstr(r.out, "\"devices\"") != NULL);
    const char *a_list_human[] = { "access", "list", NULL };
    run_cli(bin, a_list_human, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Blocked sources:") != NULL);
    const char *a_denied_list[] = { "access", "denied", "list", NULL };
    run_cli(bin, a_denied_list, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strcmp(r.out, "Blocked sources: 0\nNo blocked sources.\n") == 0);
    const char *a_denied_json[] = { "access", "denied", "list", "--json", NULL };
    run_cli(bin, a_denied_json, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strcmp(r.out, "{\"denied\":[]}\n") == 0);
    const char *a_denied_bad[] = { "access", "denied", "remove", "127.0.0.1",
                                   "--transport", "tcp", NULL };
    run_cli(bin, a_denied_bad, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Invalid deny-list request.") != NULL);
    const char *a_denied_unknown[] = { "access", "denied", "remove", "127.0.0.99",
                                       "--transport", "direct", NULL };
    run_cli(bin, a_denied_unknown, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Unknown denied source.") != NULL);
    const char *a_pending[] = { "access", "pending", "--json", NULL };
    run_cli(bin, a_pending, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "\"pending\"") != NULL);
    const char *a_devs[] = { "access", "devices", "--json", NULL };
    run_cli(bin, a_devs, env, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "\"devices\"") != NULL);
    const char *a_alias[] = { "direct", "trusted", NULL };
    run_cli(bin, a_alias, env, &r);
    CHECK(r.exit_code == 0);
    const char *a_approve_missing[] = { "access", "approve", "ZZZZZZ", NULL };
    run_cli(bin, a_approve_missing, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "Pending request not found") != NULL);
    const char *a_revoke_missing[] = { "access", "revoke",
                                       "00000000000000000000000000000000", NULL };
    run_cli(bin, a_revoke_missing, env, &r);
    CHECK(r.exit_code == 1);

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

static void test_update_check(const char *bin, const char *path_nosd, bool have_curl) {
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
    if (!have_curl) {
        printf("[test_cli_subcommands] skipping live update check: curl not found\n");
        return;
    }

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
        "{\"version\":\"9.9.9-fork.1\","
        "\"releaseUrl\":\"https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.9-fork.1\"}";
    run_cli(bin, a_check, env_live, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Current:") != NULL);
    CHECK(strstr(r.out, "Latest:   9.9.9-fork.1") != NULL);
    CHECK(strstr(r.out, "Release:  https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.9-fork.1") != NULL);
    CHECK(strstr(r.out, "Command:") == NULL);

    /* Fork feed policy autoInstall:false: check prints the release page and
     * neither `update --check` nor `update` offers/runs an auto-install command. */
    g_clean.stub.body =
        "{\"version\":\"9.9.9-fork.1\",\"autoInstall\":false,"
        "\"releaseUrl\":\"https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.9-fork.1\","
        "\"platforms\":{\"linux-deb-amd64\":{\"version\":\"9.9.9-fork.1\","
        "\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.9-fork.1/tailremote_9.9.9-fork.1_amd64.deb\"],"
        "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}}";
    run_cli(bin, a_check, env_live, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Current:") != NULL);
    CHECK(strstr(r.out, "Latest:   9.9.9-fork.1") != NULL);
    CHECK(strstr(r.out, "Release:  https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.9-fork.1") != NULL);
    CHECK(strstr(r.out, "Command:") == NULL);
    CHECK(strstr(r.out, "sudo ") == NULL);

    const char *a_update[] = { "update", NULL };
    run_cli(bin, a_update, env_live, &r);
    CHECK(r.exit_code == 0);
    CHECK(strstr(r.out, "Update available:") != NULL);
    CHECK(strstr(r.out, "-> 9.9.9-fork.1") != NULL);
    CHECK(strstr(r.out, "Release:  https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.9-fork.1") != NULL);
    CHECK(strstr(r.out, "Automatic installation is disabled") != NULL);
    CHECK(strstr(r.out, "Updating") == NULL);
    CHECK(strstr(r.out, "sudo ") == NULL);
    CHECK(strstr(r.out, "Command:") == NULL);
}

/* The client refuses a TAILREMOTE_ADMIN_SOCKET override whose parent is not a
 * private 0700 directory, before connecting and with a clear diagnostic. */
static void test_admin_override_refused_cli(const char *bin) {
    char shared[320], sock[380], env_sock[420];
    snprintf(shared, sizeof(shared), "%s/shared", g_clean.tmpdir);
    CHECK(mkdir(shared, 0700) == 0);
    CHECK(chmod(shared, 0770) == 0);
    snprintf(sock, sizeof(sock), "%s/admin.sock", shared);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    CHECK(strlen(sock) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, sock, strlen(sock) + 1);
    CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(lfd, 4) == 0);
    int flags = fcntl(lfd, F_GETFL, 0);
    CHECK(flags >= 0);
    CHECK(fcntl(lfd, F_SETFL, flags | O_NONBLOCK) == 0);

    snprintf(env_sock, sizeof(env_sock), "TAILREMOTE_ADMIN_SOCKET=%s", sock);
    const char *env[] = { env_sock, "TAILREMOTE_HOST_PORT", NULL };
    cmd_result_t r;

    const char *a_json[] = { "status", "--json", NULL };
    run_cli(bin, a_json, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "TAILREMOTE_ADMIN_SOCKET") != NULL);
    CHECK(strstr(r.err, "0700") != NULL);

    const char *a_status[] = { "status", NULL };
    run_cli(bin, a_status, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.out, "TAILREMOTE_ADMIN_SOCKET") != NULL);

    const char *a_access[] = { "access", "list", "--json", NULL };
    run_cli(bin, a_access, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "TAILREMOTE_ADMIN_SOCKET") != NULL);

    const char *a_direct_status[] = { "direct", "status", NULL };
    run_cli(bin, a_direct_status, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "TAILREMOTE_ADMIN_SOCKET") != NULL);

    const char *a_direct_on[] = { "direct", "on", NULL };
    run_cli(bin, a_direct_on, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "TAILREMOTE_ADMIN_SOCKET") != NULL);

    const char *a_start[] = { "start", NULL };
    run_cli(bin, a_start, env, &r);
    CHECK(r.exit_code == 1);
    CHECK(strstr(r.err, "TAILREMOTE_ADMIN_SOCKET") != NULL);

    /* Fail closed: not one client command may have reached the socket. */
    int accepted = accept(lfd, NULL, NULL);
    if (accepted >= 0) close(accepted);
    CHECK(accepted < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));

    close(lfd);
    CHECK(unlink(sock) == 0);
    CHECK(rmdir(shared) == 0);
}

int main(int argc, char **argv) {
    CHECK(argc >= 2 && argv[1] && argv[1][0]);
    const char *bin = argv[1];

    char tmpl[] = "/tmp/tr-cli-test-XXXXXX";
    CHECK(mkdtemp(tmpl) != NULL);
    snprintf(g_clean.tmpdir, sizeof(g_clean.tmpdir), "%s", tmpl);
    atexit(cleanup_all);
    CHECK(setenv("XDG_CONFIG_HOME", g_clean.tmpdir, 1) == 0);
    unsetenv("TAILREMOTE_ADMIN_SOCKET");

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
    char curl_path[PATH_MAX];
    const char *curl_real = find_curl(curl_path, sizeof(curl_path));
    bool have_curl = curl_real != NULL;
    if (have_curl) {
        CHECK(symlink(curl_real, curl_link1) == 0);
        CHECK(symlink(curl_real, curl_link2) == 0);
    }

    test_help_and_unknown(bin);
    test_direct_offline(bin, settings_path, bin_nosd);
    test_direct_live_and_stop_up(bin, settings_path, web_dir, bin_nosd);
    test_start_stop_systemd(bin, settings_path, web_dir, bin_dir);
    test_wake_validation(bin, bin_nosd);
    test_update_check(bin, bin_nosd, have_curl);
    test_admin_override_refused_cli(bin);

    printf("[test_cli_subcommands] PASS (%d checks)\n", g_checks);
    return 0;
}
