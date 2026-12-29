#include "tr_host_internal.h"
#include "tailtls/tailtls.h"

#include <stdio.h>
#include <string.h>

static int host_tls_fail(char *err, size_t cap, const char *message) {
    if (err && cap > 0) snprintf(err, cap, "%s", message);
    return -1;
}

int tr_host_tls_ensure(tr_host_t *host, bool force_rotate, bool *rotated,
                       char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (rotated) *rotated = false;
    if (!host) return host_tls_fail(err, err_cap, "Host unavailable");

    char hostname[128] = {0};
    char ts_dns[256] = {0};
    char ts_hostname[128] = {0};
    char ts_ipv4[64] = {0};
    pthread_mutex_lock(&host->mu);
    snprintf(hostname, sizeof(hostname), "%s", host->hostname);
    snprintf(ts_dns, sizeof(ts_dns), "%s", host->ts.dns);
    snprintf(ts_hostname, sizeof(ts_hostname), "%s", host->ts.hostname);
    snprintf(ts_ipv4, sizeof(ts_ipv4), "%s", host->ts.ipv4);
    pthread_mutex_unlock(&host->mu);

    const char *dns_names[2];
    size_t dns_count = 0;
    if (ts_dns[0]) dns_names[dns_count++] = ts_dns;
    if (ts_hostname[0]) dns_names[dns_count++] = ts_hostname;

    char ips[8][64];
    const char *ip_ptrs[16];
    size_t ip_count = tr_tailscale_local_ipv4s(ips, 8);
    for (size_t i = 0; i < ip_count; ++i) ip_ptrs[i] = ips[i];
    if (ts_ipv4[0] && ip_count < 16) {
        bool dup = false;
        for (size_t i = 0; i < ip_count; ++i) {
            if (strcmp(ip_ptrs[i], ts_ipv4) == 0) { dup = true; break; }
        }
        if (!dup) ip_ptrs[ip_count++] = ts_ipv4;
    }

    static pthread_mutex_t g_tls_ensure_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&g_tls_ensure_mu);
    tailtls_identity_t *id = NULL;
    char tls_err[192] = {0};
    int rc = tailtls_identity_ensure(hostname[0] ? hostname : NULL,
                                     dns_names, dns_count,
                                     ip_ptrs, ip_count,
                                     force_rotate, &id,
                                     tls_err, sizeof(tls_err));
    pthread_mutex_unlock(&g_tls_ensure_mu);
    if (rc != 0 || !id) {
        if (err && err_cap) {
            snprintf(err, err_cap, "%s", tls_err[0] ? tls_err : "Certificate unavailable");
        }
        return -1;
    }

    tailhttp_tls_t *ctx = tailhttp_tls_create(id->cert_path, id->key_path);
    if (!ctx) {
        tailtls_identity_free(id);
        return host_tls_fail(err, err_cap,
                             "Could not initialize the TLS listener from the host certificate");
    }

    pthread_mutex_lock(&host->mu);
    bool had = host->tls.ready && host->tls.sha256[0];
    bool changed = had && strcmp(host->tls.sha256, id->sha256) != 0;
    tailhttp_tls_t *old_ctx = host->tls.ctx;
    memset(&host->tls, 0, sizeof(host->tls));
    host->tls.ctx = ctx;
    host->tls.ready = true;
    host->tls.rotated = changed;
    snprintf(host->tls.sha256, sizeof(host->tls.sha256), "%s", id->sha256);
    snprintf(host->tls.sha256_display, sizeof(host->tls.sha256_display), "%s", id->sha256_display);
    snprintf(host->tls.short_code, sizeof(host->tls.short_code), "%s", id->short_code);
    snprintf(host->tls.not_after, sizeof(host->tls.not_after), "%s", id->not_after);
    snprintf(host->tls.subject, sizeof(host->tls.subject), "%s", id->subject);
    snprintf(host->tls.issuer, sizeof(host->tls.issuer), "%s", id->issuer);
    snprintf(host->tls.cert_path, sizeof(host->tls.cert_path), "%s", id->cert_path);
    snprintf(host->tls.key_path, sizeof(host->tls.key_path), "%s", id->key_path);
    if (id->cert_pem_len > 0 && id->cert_pem_len < sizeof(host->tls.cert_pem)) {
        memcpy(host->tls.cert_pem, id->cert_pem, id->cert_pem_len);
        host->tls.cert_pem[id->cert_pem_len] = '\0';
        host->tls.cert_pem_len = id->cert_pem_len;
    }
    pthread_mutex_unlock(&host->mu);

    tailtls_identity_free(id);
    if (old_ctx) tailhttp_tls_free(old_ctx);
    if (rotated) *rotated = changed;
    return 0;
}

tailhttp_tls_t *tr_host_tls_get(tr_host_t *host) {
    if (!host) return NULL;
    tailhttp_tls_t *ctx = NULL;
    pthread_mutex_lock(&host->mu);
    if (host->tls.ready && host->tls.ctx) {
        ctx = host->tls.ctx;
        tailhttp_tls_up_ref(ctx);
    }
    pthread_mutex_unlock(&host->mu);
    return ctx;
}

void tr_host_tls_free(tr_host_t *host) {
    if (!host) return;
    pthread_mutex_lock(&host->mu);
    tailhttp_tls_t *ctx = host->tls.ctx;
    memset(&host->tls, 0, sizeof(host->tls));
    pthread_mutex_unlock(&host->mu);
    if (ctx) tailhttp_tls_free(ctx);
}

void tr_host_tls_info(const tr_host_t *host, tr_host_tls_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!host) return;
    tr_host_t *mutable_host = (tr_host_t *)host;
    pthread_mutex_lock(&mutable_host->mu);
    out->ready = host->tls.ready;
    out->rotated = host->tls.rotated;
    snprintf(out->sha256, sizeof(out->sha256), "%s", host->tls.sha256);
    snprintf(out->sha256_display, sizeof(out->sha256_display), "%s", host->tls.sha256_display);
    snprintf(out->short_code, sizeof(out->short_code), "%s", host->tls.short_code);
    snprintf(out->not_after, sizeof(out->not_after), "%s", host->tls.not_after);
    snprintf(out->cert_path, sizeof(out->cert_path), "%s", host->tls.cert_path);
    snprintf(out->key_path, sizeof(out->key_path), "%s", host->tls.key_path);
    pthread_mutex_unlock(&mutable_host->mu);
}

void tr_host_format_direct_share_url(const char *ip, uint16_t port, const char *cert_sha256,
                                     char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!ip || !ip[0]) return;
    bool have_cert = cert_sha256 && strlen(cert_sha256) == 64;
    if (have_cert) {
        snprintf(out, cap, "https://%s:%u/#cert=%s", ip, (unsigned)port, cert_sha256);
    } else {
        snprintf(out, cap, "https://%s:%u/", ip, (unsigned)port);
    }
}
