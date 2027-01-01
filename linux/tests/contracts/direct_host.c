#include "host/tr_host_internal.h"
#include "tr_settings.h"
#include "host/tr_tailscale_proxy_peer.h"

#undef NDEBUG
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

bool tr_tailscale_is_trusted_loopback_proxy(const char *ip, uint16_t peer, uint16_t server) {
    (void)peer;
    (void)server;
    return !strcmp(ip, "127.0.0.1");
}

bool tr_prompt_available(void) { return true; }

pid_t tr_prompt_open(const char *name, const char *ip, const char *code, bool allow_trust) {
    (void)name;
    (void)ip;
    (void)allow_trust;
    (void)code;
    pid_t pid = fork();
    if (pid) return pid;
    closefrom(3);
    char c;
    if (read(STDIN_FILENO, &c, 1) != 1) _exit(1);
    _exit(c == 'y' ? TR_PROMPT_TRUST : c == 'o' ? TR_PROMPT_ONCE : c == 'n' ? TR_PROMPT_DENY : 1);
}

int tr_test_displays(tr_display_t *out, int cap) {
    assert(cap > 0);
    out[0] = (tr_display_t){ .id = "monitor", .width = 1280, .height = 720 };
    return 1;
}

size_t tr_test_addresses(char ips[][64], size_t cap) {
    assert(cap >= 2);
    strcpy(ips[0], "192.168.0.5");
    strcpy(ips[1], "100.64.0.1");
    return 2;
}

size_t tr_test_ipv6_addresses(char ips[][64], size_t cap) {
    assert(cap >= 2);
    strcpy(ips[0], "fd00::5");
    strcpy(ips[1], "fd7a:115c:a1e0::1");
    return 2;
}

void *tr_host_start_media(void *data) {
    tr_session_t *s = data;
    assert(s->tailscale_only == (!s->direct && !s->host->direct_http));
    return NULL;
}

int main(int argc, char **argv) {
    tr_host_config_t cfg = { .no_serve = true };
    cfg.direct_mode = argc > 1 && !strcmp(argv[1], "direct");
    tr_host_t *h = tr_host_create(&cfg);
    assert(h);
    h->cfg.port = 0;
    const char *env_ipv4 = getenv("TAILREMOTE_TEST_TS_IPV4");
    const char *env_ipv6 = getenv("TAILREMOTE_TEST_TS_IPV6");
    const char *env_dns = getenv("TAILREMOTE_TEST_TS_DNS");
    const char *env_url = getenv("TAILREMOTE_TEST_TS_URL");
    snprintf(h->ts.ipv4, sizeof(h->ts.ipv4), "%s", env_ipv4 ? env_ipv4 : "100.64.0.1");
    snprintf(h->ts.ipv6, sizeof(h->ts.ipv6), "%s",
             env_ipv6 ? env_ipv6 : "fd7a:115c:a1e0::1");
    snprintf(h->ts.dns, sizeof(h->ts.dns), "%s",
             env_dns ? env_dns : "desk.tailnet.ts.net");
    snprintf(h->ts.url, sizeof(h->ts.url), "%s",
             env_url ? env_url : "https://desk.ts.net:7443");
    h->session_inactive = argc > 1 && !strcmp(argv[1], "inactive");
    h->session_locked = argc > 1 && !strcmp(argv[1], "locked");
    assert(tr_host_start_http(h) == 0);
    assert(tr_host_start_admin(h) == 0);
    if (!cfg.direct_mode && (argc == 1 || strcmp(argv[1], "off"))) {
        h->direct_http = tr_host_start_direct_listener(h, 0);
        assert(h->direct_http);
        h->direct_port = tailhttp_port(h->direct_http);
    }
    printf("%u %u\n", tailhttp_port(h->http), tailhttp_port(cfg.direct_mode ? h->http : h->direct_http));
    fflush(stdout);
    for (;;) {
        struct pollfd input = { .fd = STDIN_FILENO };
        if (poll(&input, 1, 1000) > 0 && (input.revents & POLLHUP)) break;
    }
    pthread_mutex_lock(&h->mu);
    for (int i = 0; i < TR_MAX_SESSIONS; ++i)
        if (h->sessions[i]) puts(h->sessions[i]->id);
    pthread_mutex_unlock(&h->mu);
    tr_host_destroy(h);
    return 0;
}
