#include "host/tr_update.h"
#include "tr_json.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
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

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static void nap_ms(int ms) {
    struct timespec nap = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&nap, NULL);
}

static void test_default_feed_url(void) {
    CHECK(strcmp(TR_UPDATE_DEFAULT_URL,
                 "https://frankjinluchang.github.io/tailremote/latest.json") == 0);
    CHECK(strstr(TR_UPDATE_FORK_RELEASE_BASE, "frankjinluchang/tailremote") != NULL);
    CHECK(strstr(TR_UPDATE_FORK_RELEASE_BASE, "LewisOrton") == NULL);
    CHECK(strstr(TR_UPDATE_DEFAULT_URL, "updates.tailremote.com") == NULL);
}

static void test_semver_comparisons(void) {
    /* Strict upgrades */
    CHECK(tr_update_semver_is_newer("2.2.0", "2.1.0"));
    CHECK(tr_update_semver_is_newer("v2.2.0", "2.1.0"));
    CHECK(tr_update_semver_is_newer("V2.2.1", "v2.2.0"));
    CHECK(tr_update_semver_is_newer("3.0.0", "2.99.99"));
    CHECK(tr_update_semver_is_newer("2.10.0", "2.2.9"));
    CHECK(tr_update_semver_is_newer("2.1.1", "2.1"));
    CHECK(tr_update_semver_is_newer(" 2.2.0 \n", "2.1.0"));
    CHECK(tr_update_semver_is_newer("2.2.0", "2.2.0-rc1"));

    /* SemVer 2.0 prerelease precedence */
    CHECK(tr_update_semver_is_newer("2.2.0-rc.2", "2.2.0-rc.1"));
    CHECK(tr_update_semver_is_newer("2.2.0-rc.10", "2.2.0-rc.2"));
    CHECK(tr_update_semver_is_newer("2.2.0-rc2", "2.2.0-rc1"));
    CHECK(tr_update_semver_is_newer("2.2.0-alpha.beta", "2.2.0-alpha.1"));
    CHECK(tr_update_semver_is_newer("2.2.0-alpha.1", "2.2.0-alpha"));
    CHECK(tr_update_semver_is_newer("2.2.0-beta", "2.2.0-alpha.9"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc.1", "2.2.0-rc.2"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc.2", "2.2.0-rc.10"));
    CHECK(!tr_update_semver_is_newer("2.2.0-alpha.1", "2.2.0-alpha.beta"));
    CHECK(!tr_update_semver_is_newer("2.2.0-alpha", "2.2.0-alpha.1"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc.1", "2.2.0-rc.1"));

    /* Equal & downgrade rejections */
    CHECK(!tr_update_semver_is_newer("2.1.0", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("v2.1.0", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.1", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.0.9", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("1.9.9", "2.0.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc1", "2.2.0"));

    /* Fork-aware ordering: fork.N > base, numeric N, upstream guard */
    CHECK(tr_update_semver_is_newer("2.6.1-fork.3", "2.6.1-fork.2"));
    CHECK(tr_update_semver_is_newer("v2.6.1-fork.3", "v2.6.1-fork.2"));
    CHECK(tr_update_semver_is_newer("2.6.1-fork.10", "2.6.1-fork.2"));
    CHECK(tr_update_semver_is_newer("2.6.1-fork.10", "2.6.1-fork.9"));
    CHECK(tr_update_semver_is_newer("2.6.2-fork.1", "2.6.1-fork.2"));
    CHECK(tr_update_semver_is_newer("2.6.1-fork.2", "2.6.1"));
    CHECK(tr_update_semver_is_newer("2.6.1-fork.2", "2.6.1-rc.1"));
    CHECK(tr_update_semver_is_newer("2.6.2-fork.1", "2.6.1-rc.1"));
    CHECK(!tr_update_semver_is_newer("2.6.1-fork.2", "2.6.1-fork.2"));
    CHECK(!tr_update_semver_is_newer("2.6.1-fork.2", "2.6.1-fork.3"));
    CHECK(!tr_update_semver_is_newer("2.6.1-fork.9", "2.6.1-fork.10"));
    CHECK(!tr_update_semver_is_newer("2.6.0-fork.99", "2.6.1-fork.2"));
    /* Upstream (non-fork) versions are never offered to fork builds. */
    CHECK(!tr_update_semver_is_newer("2.6.1", "2.6.1-fork.2"));
    CHECK(!tr_update_semver_is_newer("2.6.2", "2.6.1-fork.2"));
    CHECK(!tr_update_semver_is_newer("3.0.0", "2.6.1-fork.2"));
    CHECK(!tr_update_semver_is_newer("2.6.1-rc.1", "2.6.1-fork.2"));
    CHECK(!tr_update_semver_is_newer("2.6.1-fork", "2.6.1-fork.2"));
    CHECK(!tr_update_semver_is_newer("2.6.1-fork.x", "2.6.1-fork.2"));
    /* Ordinary SemVer behavior is preserved for non-fork builds. */
    CHECK(tr_update_semver_is_newer("2.6.2", "2.6.1"));

    /* Malformed inputs */
    CHECK(!tr_update_semver_is_newer("", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0", ""));
    CHECK(!tr_update_semver_is_newer(NULL, "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0", NULL));
    CHECK(!tr_update_semver_is_newer("v", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2", "1.0.0"));
    CHECK(!tr_update_semver_is_newer("2..0", "2.0.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0.", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0abc", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("-2.2.0", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0+", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc..1", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-.rc1", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc1.", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0;rm -rf /", "2.1.0"));
}

static void test_manifest_parsing(void) {
    tr_update_info_t info;

    /* Fork feed manifest: asset URLs use the fork GitHub release host,
     * top-level autoInstall:false, and an explicit fork releaseUrl. */
    const char *full_json =
        "{"
        "  \"version\": \"2.2.0\","
        "  \"releaseUrl\": \"https://github.com/frankjinluchang/tailremote/releases/tag/v2.2.0\","
        "  \"autoInstall\": false,"
        "  \"notes\": \"Linux update notifications and bug fixes.\","
        "  \"platforms\": {"
        "    \"linux-arch-x86_64\": {"
        "      \"version\": \"2.2.0\","
        "      \"urls\": [\"https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst\"],"
        "      \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF\""
        "    },"
        "    \"linux-deb-amd64\": {"
        "      \"version\": \"2.2.0\","
        "      \"urls\": [\"https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote_2.2.0_amd64.deb\"],"
        "      \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg\""
        "    },"
        "    \"linux-deb-arm64\": {"
        "      \"version\": \"2.2.1\","
        "      \"urls\": [\"https://github.com/frankjinluchang/tailremote/releases/download/v2.2.1/tailremote_2.2.1_arm64.deb\"],"
        "      \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
        "    }"
        "  }"
        "}";
    CHECK(tr_update_parse_manifest(full_json, strlen(full_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK(info.auto_install == false);
    CHECK((info.pkg_url[0] != '\0') == (info.sha256[0] != '\0'));

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.1.0", "linux-arch-x86_64", &info));
    CHECK(info.available == true);
    CHECK(info.auto_install == false);
    CHECK(strcmp(info.current, "2.1.0") == 0);
    CHECK(strcmp(info.latest, "2.2.0") == 0);
    CHECK(strcmp(info.notes, "Linux update notifications and bug fixes.") == 0);
    CHECK(strcmp(info.release_url, "https://github.com/frankjinluchang/tailremote/releases/tag/v2.2.0") == 0);
    CHECK(strcmp(info.pkg_url, "https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst") == 0);
    CHECK(strcmp(info.sha256, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.1.0", "linux-deb-amd64", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.latest, "2.2.0") == 0);
    CHECK(info.pkg_url[0] == '\0');
    CHECK(info.sha256[0] == '\0');

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.2.0", "linux-deb-arm64", &info));
    CHECK(info.available == true);
    CHECK(info.auto_install == false);
    CHECK(strcmp(info.latest, "2.2.1") == 0);
    CHECK(strcmp(info.pkg_url, "https://github.com/frankjinluchang/tailremote/releases/download/v2.2.1/tailremote_2.2.1_arm64.deb") == 0);

    /* Up-to-date and downgrade cases */
    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.2.0", "linux-arch-x86_64", &info));
    CHECK(info.available == false);
    CHECK(strcmp(info.latest, "2.2.0") == 0);

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.3.0", "linux-arch-x86_64", &info));
    CHECK(info.available == false);

    /* Fork-tagged ordering and never offer upstream to a fork build */
    const char *fork_json =
        "{\"version\":\"2.6.1-fork.10\",\"autoInstall\":false,\"platforms\":{"
        "\"linux-deb-amd64\":{\"version\":\"2.6.1-fork.10\","
        "\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.10/tailremote_2.6.1-fork.10_amd64.deb\"],"
        "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}}";
    CHECK(tr_update_parse_manifest_for_platform(fork_json, strlen(fork_json), "2.6.1-fork.2", "linux-deb-amd64", &info));
    CHECK(info.available == true);
    CHECK(info.auto_install == false);
    CHECK(strcmp(info.latest, "2.6.1-fork.10") == 0);
    CHECK(strcmp(info.release_url, "https://github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.10") == 0);
    CHECK(strcmp(info.pkg_url, "https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.10/tailremote_2.6.1-fork.10_amd64.deb") == 0);

    CHECK(tr_update_parse_manifest_for_platform(fork_json, strlen(fork_json), "2.6.1-fork.10", "linux-deb-amd64", &info));
    CHECK(info.available == false);

    const char *upstream_json = "{\"version\":\"2.6.2\",\"platforms\":{}}";
    CHECK(tr_update_parse_manifest(upstream_json, strlen(upstream_json), "2.6.1-fork.2", &info));
    CHECK(info.available == false);
    CHECK(info.auto_install == true);
    CHECK(strcmp(info.latest, "2.6.2") == 0);
    CHECK(strcmp(info.release_url, "https://github.com/frankjinluchang/tailremote/releases/tag/v2.6.2") == 0);

    const char *same_base_upstream = "{\"version\":\"2.6.1\",\"platforms\":{}}";
    CHECK(tr_update_parse_manifest(same_base_upstream, strlen(same_base_upstream), "2.6.1-fork.2", &info));
    CHECK(info.available == false);

    /* Minimal manifest with custom https releaseUrl (legacy policy default true) */
    const char *min_json =
        "{\"version\":\"v2.2.1\",\"releaseUrl\":\"https://tailremote.com/releases/v2.2.1\"}";
    CHECK(tr_update_parse_manifest(min_json, strlen(min_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK(info.auto_install == true);
    CHECK(strcmp(info.latest, "2.2.1") == 0);
    CHECK(strcmp(info.release_url, "https://tailremote.com/releases/v2.2.1") == 0);

    /* Platform-specific version overrides top-level version */
    const char *plat_override =
        "{\"version\":\"2.1.0\",\"platforms\":{\"linux-arch-x86_64\":{\"version\":\"2.2.3\"}}}";
    CHECK(tr_update_parse_manifest_for_platform(plat_override, strlen(plat_override), "2.1.0", "linux-arch-x86_64", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.latest, "2.2.3") == 0);
    CHECK(info.pkg_url[0] == '\0' && info.sha256[0] == '\0');

    /* Unsafe (non-https) releaseUrl is ignored and falls back to the fork tag URL */
    const char *unsafe_url_json =
        "{\"version\":\"2.2.0\",\"releaseUrl\":\"javascript:alert(1)\"}";
    CHECK(tr_update_parse_manifest(unsafe_url_json, strlen(unsafe_url_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.release_url, "https://github.com/frankjinluchang/tailremote/releases/tag/v2.2.0") == 0);

    const char *http_url_json =
        "{\"version\":\"2.2.0\",\"releaseUrl\":\"http://example.com/releases/v2.2.0\"}";
    CHECK(tr_update_parse_manifest(http_url_json, strlen(http_url_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.release_url, "https://github.com/frankjinluchang/tailremote/releases/tag/v2.2.0") == 0);

    /* Asset URLs outside the fork release host are not trusted for install. */
    const char *untrusted_asset_json =
        "{\"version\":\"2.6.1-fork.3\",\"autoInstall\":false,\"platforms\":{"
        "\"linux-deb-amd64\":{\"version\":\"2.6.1-fork.3\","
        "\"urls\":[\"https://dl.tailremote.com/releases/v2.6.1-fork.3/tailremote_2.6.1-fork.3_amd64.deb\"],"
        "\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}}";
    CHECK(tr_update_parse_manifest_for_platform(untrusted_asset_json, strlen(untrusted_asset_json),
                                                "2.6.1-fork.2", "linux-deb-amd64", &info));
    CHECK(info.available == true);
    CHECK(info.pkg_url[0] == '\0');
    CHECK(strcmp(info.sha256, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);

    /* Malformed JSON & invalid manifests */
    CHECK(!tr_update_parse_manifest("", 0, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{bad json", 9, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("[]", 2, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{}", 2, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{\"version\":123}", 15, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{\"version\":\"not-a-ver\"}", 23, "2.1.0", &info));
    const char *bad_policy_str = "{\"version\":\"2.2.0\",\"autoInstall\":\"no\"}";
    CHECK(!tr_update_parse_manifest(bad_policy_str, strlen(bad_policy_str), "2.1.0", &info));
    const char *bad_policy_int = "{\"version\":\"2.2.0\",\"autoInstall\":0}";
    CHECK(!tr_update_parse_manifest(bad_policy_int, strlen(bad_policy_int), "2.1.0", &info));
}

static void test_command_formatting(void) {
    char cmd[1024];
    const char *good_sha = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    CHECK(tr_update_format_command_for_platform(
        "2.2.0",
        "https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst?download=1",
        good_sha,
        "linux-arch-x86_64",
        cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "d=$(mktemp -d)") != NULL);
    CHECK(strstr(cmd, "trap 'rm -rf \"$d\"' EXIT") != NULL);
    CHECK(strstr(cmd, "/tmp/tailremote") == NULL);
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.2.0-1-x86_64.pkg.tar.zst\"; curl -fsSL -o \"$f\" 'https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst?download=1'") != NULL);
    CHECK(strstr(cmd, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") != NULL);
    CHECK(strstr(cmd, "sha256sum -c -") != NULL);
    CHECK(strstr(cmd, "sudo pacman -U \"$f\"") != NULL);
    CHECK(strstr(cmd, "systemctl --user daemon-reload") != NULL);
    CHECK(strstr(cmd, "systemctl --user reenable tailremote-host.service") != NULL);
    CHECK(strstr(cmd, "systemctl --user restart tailremote-host.service") != NULL);

    const char *hashes[] = { NULL, "", "0123",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg" };
    const char *platforms[] = { "linux-arch-x86_64", "linux-deb-amd64", "linux-deb-arm64" };
    for (size_t i = 0; i < sizeof(platforms) / sizeof(platforms[0]); ++i) {
        for (size_t j = 0; j < sizeof(hashes) / sizeof(hashes[0]); ++j) {
            cmd[0] = 'x';
            CHECK(!tr_update_format_command_for_platform("2.2.0", NULL, hashes[j], platforms[i], cmd, sizeof(cmd)));
            CHECK(cmd[0] == '\0');
        }
    }

    /* Malformed/unsafe asset URL is ignored and the command falls back to the fork release asset. */
    const char *bad_fork_url =
        "https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/a'b.pkg.tar.zst";
    CHECK(!tr_update_is_safe_url(bad_fork_url));
    CHECK(tr_update_format_command_for_platform(
        "2.2.0", bad_fork_url, good_sha, "linux-arch-x86_64", cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "a'b") == NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst'") != NULL);

    CHECK(tr_update_format_command_for_platform(
        "2.2.0",
        "https://evil.example.com/pkg;rm -rf /",
        good_sha,
        "linux-arch-x86_64",
        cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "evil.example.com") == NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst'") != NULL);

    /* Upstream GitHub and dl.tailremote.com hosts are no longer trusted. */
    CHECK(tr_update_format_command_for_platform(
        "2.4.0",
        "https://github.com/LewisOrton/tailremote/releases/download/v2.4.0/tailremote_2.4.0_amd64.deb",
        good_sha,
        "linux-deb-amd64",
        cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "LewisOrton") == NULL);
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.4.0-amd64.deb\"") != NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.4.0/tailremote_2.4.0_amd64.deb'") != NULL);

    CHECK(tr_update_format_command_for_platform(
        "2.4.0",
        "https://dl.tailremote.com/releases/v2.4.0/tailremote_2.4.0_amd64.deb",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "linux-deb-amd64",
        cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "d=$(mktemp -d)") != NULL);
    CHECK(strstr(cmd, "trap 'rm -rf \"$d\"' EXIT") != NULL);
    CHECK(strstr(cmd, "/tmp/tailremote") == NULL);
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.4.0-amd64.deb\"") != NULL);
    CHECK(strstr(cmd, "dl.tailremote.com") == NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.4.0/tailremote_2.4.0_amd64.deb'") != NULL);
    CHECK(strstr(cmd, "sha256sum -c -") != NULL);
    CHECK(strstr(cmd, "sudo apt-get install -y \"$f\"") != NULL);
    CHECK(strstr(cmd, "systemctl --user daemon-reload") != NULL);
    CHECK(strstr(cmd, "systemctl --user reenable tailremote-host.service") != NULL);
    CHECK(strstr(cmd, "systemctl --user restart tailremote-host.service") != NULL);

    CHECK(tr_update_format_command_for_platform(
        "2.4.0",
        "https://evil.example.com/bad.deb",
        good_sha,
        "linux-deb-arm64",
        cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "evil.example.com") == NULL);
    CHECK(strstr(cmd, "d=$(mktemp -d)") != NULL);
    CHECK(strstr(cmd, "/tmp/tailremote") == NULL);
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.4.0-arm64.deb\"") != NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.4.0/tailremote_2.4.0_arm64.deb'") != NULL);
    CHECK(strstr(cmd, "sudo apt-get install -y \"$f\"") != NULL);

    /* Trusted fork release asset URLs are used verbatim (full fork version in path/filename). */
    CHECK(tr_update_format_command_for_platform(
        "2.6.1-fork.2",
        "https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.2/tailremote_2.6.1-fork.2_amd64.deb",
        good_sha,
        "linux-deb-amd64",
        cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.6.1-fork.2-amd64.deb\"") != NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.2/tailremote_2.6.1-fork.2_amd64.deb'") != NULL);
    CHECK(strstr(cmd, "sudo apt-get install -y \"$f\"") != NULL);

    /* Fallback URLs use the fork repository and Arch's '_' package version. */
    CHECK(tr_update_format_command_for_platform("2.6.1-fork.2", NULL, good_sha,
                                                "linux-arch-x86_64", cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.6.1-fork.2-1-x86_64.pkg.tar.zst\"") != NULL);
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.2/tailremote-2.6.1_fork.2-1-x86_64.pkg.tar.zst'") != NULL);
    CHECK(strstr(cmd, "sudo pacman -U \"$f\"") != NULL);

    CHECK(tr_update_format_command_for_platform("2.6.1-fork.2", NULL, good_sha,
                                                "linux-deb-amd64", cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "'https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.2/tailremote_2.6.1-fork.2_amd64.deb'") != NULL);
    CHECK(strstr(cmd, "sudo apt-get install -y \"$f\"") != NULL);

    const char *plat = tr_update_platform_key();
    if (plat) {
        CHECK(strcmp(plat, "linux-arch-x86_64") == 0 ||
              strcmp(plat, "linux-deb-amd64") == 0 ||
              strcmp(plat, "linux-deb-arm64") == 0);
        CHECK(tr_update_format_command("2.4.0", NULL, good_sha, cmd, sizeof(cmd)));
        CHECK(strstr(cmd, "systemctl --user restart tailremote-host.service") != NULL);
    } else {
        CHECK(!tr_update_format_command("2.4.0", NULL, good_sha, cmd, sizeof(cmd)));
    }

    CHECK(!tr_update_format_command_for_platform("2.2.0;id", NULL, good_sha, platforms[0], cmd, sizeof(cmd)));
    CHECK(!tr_update_format_command_for_platform("", NULL, good_sha, platforms[0], cmd, sizeof(cmd)));
}

typedef struct {
    atomic_bool *stop_flag;
    bool result;
} cancel_ctx_t;

static void *fetch_worker(void *arg) {
    cancel_ctx_t *ctx = (cancel_ctx_t *)arg;
    tr_update_info_t info;
    ctx->result = tr_update_fetch("2.1.0", ctx->stop_flag, &info);
    return NULL;
}

static void test_fetch_cancellation(void) {
    /* Pre-cancelled stop flag returns immediately */
    atomic_bool pre_stop = true;
    tr_update_info_t info;
    CHECK(!tr_update_fetch("2.1.0", &pre_stop, &info));

    /* Mid-flight cancellation against a stalled local TCP listener */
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

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/latest.json", (unsigned)ntohs(addr.sin_port));
    CHECK(setenv("TAILREMOTE_UPDATE_URL", url, 1) == 0);

    atomic_bool stop = false;
    cancel_ctx_t ctx = { .stop_flag = &stop, .result = true };
    int64_t t0 = now_ms();
    pthread_t th;
    CHECK(pthread_create(&th, NULL, fetch_worker, &ctx) == 0);

    struct timespec sleep_ts = { 0, 120 * 1000 * 1000 };
    nanosleep(&sleep_ts, NULL);
    atomic_store(&stop, true);
    CHECK(pthread_join(th, NULL) == 0);
    int64_t elapsed = now_ms() - t0;

    unsetenv("TAILREMOTE_UPDATE_URL");
    close(srv);

    CHECK(ctx.result == false);
    CHECK(elapsed < 2000);
}

static void write_exec_script(const char *path, const char *body) {
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    CHECK(fputs(body, f) >= 0);
    CHECK(fclose(f) == 0);
    CHECK(chmod(path, 0755) == 0);
}

typedef struct {
    int srv_fd;
    atomic_bool allow_manifest, stop, notify;
    atomic_int release, req_count;
} manifest_srv_ctx_t;

static void *manifest_server_thread(void *arg) {
    manifest_srv_ctx_t *ctx = (manifest_srv_ctx_t *)arg;
    static const char kBody[] =
        "{\"version\":\"9.9.9-fork.1\",\"notes\":\"Web update test\",\"platforms\":{"
        "\"linux-arch-x86_64\":{\"version\":\"9.9.9-fork.1\",\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.9-fork.1/tailremote-9.9.9_fork.1-1-x86_64.pkg.tar.zst\"],\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"},"
        "\"linux-deb-amd64\":{\"version\":\"9.9.9-fork.1\",\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.9-fork.1/tailremote_9.9.9-fork.1_amd64.deb\"],\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"},"
        "\"linux-deb-arm64\":{\"version\":\"9.9.9-fork.1\",\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.9-fork.1/tailremote_9.9.9-fork.1_arm64.deb\"],\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}}";
    static const char kNotifyBody[] =
        "{\"version\":\"9.9.10-fork.1\",\"autoInstall\":false,"
        "\"releaseUrl\":\"https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.10-fork.1\","
        "\"notes\":\"Notify update test\",\"platforms\":{"
        "\"linux-arch-x86_64\":{\"version\":\"9.9.10-fork.1\",\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.10-fork.1/tailremote-9.9.10_fork.1-1-x86_64.pkg.tar.zst\"],\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"},"
        "\"linux-deb-amd64\":{\"version\":\"9.9.10-fork.1\",\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.10-fork.1/tailremote_9.9.10-fork.1_amd64.deb\"],\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"},"
        "\"linux-deb-arm64\":{\"version\":\"9.9.10-fork.1\",\"urls\":[\"https://github.com/frankjinluchang/tailremote/releases/download/v9.9.10-fork.1/tailremote_9.9.10-fork.1_arm64.deb\"],\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}}";
    while (!atomic_load(&ctx->stop)) {
        struct pollfd pfd = { .fd = ctx->srv_fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept(ctx->srv_fd, NULL, NULL);
        if (cfd < 0) continue;
        atomic_fetch_add(&ctx->req_count, 1);
        char req_buf[1024];
        (void)recv(cfd, req_buf, sizeof(req_buf), 0);
        while (!atomic_load(&ctx->allow_manifest) && !atomic_load(&ctx->stop)) nap_ms(20);
        if (!atomic_load(&ctx->stop)) {
            char advancing_body[512];
            const char *body = kBody;
            int release = atomic_load(&ctx->release);
            if (release) {
                const char *sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
                snprintf(advancing_body, sizeof(advancing_body),
                         "{\"version\":\"%s\",\"platforms\":{"
                         "\"linux-arch-x86_64\":{\"sha256\":\"%s\"},"
                         "\"linux-deb-amd64\":{\"sha256\":\"%s\"},"
                         "\"linux-deb-arm64\":{\"sha256\":\"%s\"}}}",
                         release == 231 ? "2.3.1" : "2.4.0", sha, sha, sha);
                body = advancing_body;
            }
            if (atomic_load(&ctx->notify)) body = kNotifyBody;
            char resp[4096];
            int rn = snprintf(resp, sizeof(resp),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                              "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                              strlen(body), body);
            if (rn > 0) (void)send(cfd, resp, (size_t)rn, 0);
        }
        close(cfd);
    }
    return NULL;
}

static uint16_t bind_ephemeral_port(int *out_fd) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(fd, 8) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);
    if (out_fd) *out_fd = fd;
    else close(fd);
    return port;
}

static void test_advancing_manifest_refresh(void) {
    manifest_srv_ctx_t ctx = {0};
    uint16_t port = bind_ephemeral_port(&ctx.srv_fd);
    atomic_store(&ctx.allow_manifest, true);
    atomic_store(&ctx.release, 231);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, manifest_server_thread, &ctx) == 0);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/latest.json", port);
    CHECK(setenv("TAILREMOTE_UPDATE_URL", url, 1) == 0);
    tr_update_info_t cached = {0};
    uint64_t checked = 0;
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 1000, 300000));
    CHECK(cached.available && strcmp(cached.latest, "2.3.1") == 0);
    atomic_store(&ctx.release, 240);
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 2000, 300000));
    CHECK(strcmp(cached.latest, "2.3.1") == 0);
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 301000, 300000));
    CHECK(strcmp(cached.latest, "2.4.0") == 0);
    atomic_store(&ctx.release, 231);
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 302000, 0));
    CHECK(strcmp(cached.latest, "2.3.1") == 0);
    atomic_store(&ctx.release, 240);
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 363000, 60000));
    CHECK(strcmp(cached.latest, "2.4.0") == 0);
    char command[1024];
    if (tr_update_platform_key()) {
        CHECK(tr_update_format_command(cached.latest, cached.pkg_url, cached.sha256, command, sizeof(command)));
        CHECK(strstr(command, "2.4.0") && !strstr(command, "2.3.1"));
    } else {
        CHECK(!tr_update_format_command(cached.latest, cached.pkg_url, cached.sha256, command, sizeof(command)));
    }
    atomic_store(&ctx.stop, true);
    CHECK(pthread_join(thread, NULL) == 0);
    close(ctx.srv_fd);
    CHECK(!tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 424000, 60000));
    CHECK(cached.available && strcmp(cached.latest, "2.4.0") == 0);
    unsetenv("TAILREMOTE_UPDATE_URL");
}

static int http_req(uint16_t port, const char *method, const char *path,
                    const char *origin, const char *cookie, const char *body,
                    char *resp_buf, size_t resp_cap, const char **json_out) {
    if (json_out) *json_out = NULL;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port)
    };
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return -1; }
    char req[2048];
    int off = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n",
                       method, path, (unsigned)port);
    if (origin) {
        off += snprintf(req + off, sizeof(req) - (size_t)off, "Origin: %s\r\n", origin);
    }
    if (cookie) {
        off += snprintf(req + off, sizeof(req) - (size_t)off, "Cookie: tr_sess=%s\r\n", cookie);
    }
    if (body) {
        off += snprintf(req + off, sizeof(req) - (size_t)off,
                        "Content-Type: application/json\r\nContent-Length: %zu\r\n",
                        strlen(body));
    } else {
        off += snprintf(req + off, sizeof(req) - (size_t)off, "Content-Length: 0\r\n");
    }
    off += snprintf(req + off, sizeof(req) - (size_t)off, "Connection: close\r\n\r\n");
    if (body) off += snprintf(req + off, sizeof(req) - (size_t)off, "%s", body);
    CHECK(off > 0 && (size_t)off < sizeof(req));
    CHECK(send(fd, req, (size_t)off, 0) == (ssize_t)off);
    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t r = recv(fd, resp_buf + total, resp_cap - 1 - total, 0);
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    resp_buf[total] = '\0';
    int status = -1;
    (void)sscanf(resp_buf, "HTTP/%*d.%*d %d", &status);
    char *sep = strstr(resp_buf, "\r\n\r\n");
    if (sep && json_out) *json_out = sep + 4;
    return status;
}

static int admin_req(const char *sock_path, const char *method, const char *path,
                     const char *origin, const char *body,
                     char *resp_buf, size_t resp_cap, const char **json_out) {
    if (json_out) *json_out = NULL;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    char req[2048];
    int off = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost\r\n", method, path);
    if (origin) {
        off += snprintf(req + off, sizeof(req) - (size_t)off, "Origin: %s\r\n", origin);
    }
    if (body) {
        off += snprintf(req + off, sizeof(req) - (size_t)off,
                        "Content-Type: application/json\r\nContent-Length: %zu\r\n",
                        strlen(body));
    } else {
        off += snprintf(req + off, sizeof(req) - (size_t)off, "Content-Length: 0\r\n");
    }
    off += snprintf(req + off, sizeof(req) - (size_t)off, "Connection: close\r\n\r\n");
    if (body) off += snprintf(req + off, sizeof(req) - (size_t)off, "%s", body);
    CHECK(off > 0 && (size_t)off < sizeof(req));
    size_t sent = 0;
    while (sent < (size_t)off) {
        ssize_t w = send(fd, req + sent, (size_t)off - sent, 0);
        if (w <= 0) break;
        sent += (size_t)w;
    }
    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t r = recv(fd, resp_buf + total, resp_cap - 1 - total, 0);
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    resp_buf[total] = '\0';
    int status = -1;
    (void)sscanf(resp_buf, "HTTP/%*d.%*d %d", &status);
    char *sep = strstr(resp_buf, "\r\n\r\n");
    if (sep && json_out) *json_out = sep + 4;
    return status;
}

static struct {
    pid_t host_pid;
    manifest_srv_ctx_t mctx;
    pthread_t mth;
    bool mth_started;
    char tmpdir[256];
} g_http_cleanup = { .host_pid = 0, .mctx = { .srv_fd = -1 } };

static void cleanup_http_contract(void) {
    if (g_http_cleanup.host_pid > 0) {
        kill(g_http_cleanup.host_pid, SIGTERM);
        (void)waitpid(g_http_cleanup.host_pid, NULL, 0);
        g_http_cleanup.host_pid = 0;
    }
    if (g_http_cleanup.mth_started) {
        atomic_store(&g_http_cleanup.mctx.stop, true);
        (void)pthread_join(g_http_cleanup.mth, NULL);
        g_http_cleanup.mth_started = false;
    }
    if (g_http_cleanup.mctx.srv_fd >= 0) {
        close(g_http_cleanup.mctx.srv_fd);
        g_http_cleanup.mctx.srv_fd = -1;
    }
    if (g_http_cleanup.tmpdir[0]) {
        static const char *const kFiles[] = {
            "launched", "fail_term", "settings.json", "settings.json.lock", "direct.pem",
            "direct.pem.lock", "local.key", "local.key.lock", "local-admin.port",
            "local-admin.port.lock", "admin.sock", "admin.sock.lock",
            "bin/omarchy-launch-floating-terminal-with-presentation",
            "bin/curl", "web/index.html"
        };
        char p[384];
        for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_http_cleanup.tmpdir, kFiles[i]);
            (void)unlink(p);
        }
        snprintf(p, sizeof(p), "%s/bin", g_http_cleanup.tmpdir);
        (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/web", g_http_cleanup.tmpdir);
        (void)rmdir(p);
        (void)rmdir(g_http_cleanup.tmpdir);
        g_http_cleanup.tmpdir[0] = '\0';
    }
}

static const char *find_curl_path(char *out, size_t cap) {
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

static pid_t spawn_update_http_host(const char *host_bin, uint16_t host_port,
                                    const char *web_dir, const char *upd_url,
                                    const char *settings_path, const char *admin_sock,
                                    const char *bin_dir, const char *tmpdir) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)host_port);
    pid_t pid = fork();
    if (pid != 0) return pid;
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        close(devnull);
    }
    setenv("TAILREMOTE_UPDATE_URL", upd_url, 1);
    setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1);
    setenv("TAILREMOTE_ADMIN_SOCKET", admin_sock, 1);
    setenv("PATH", bin_dir, 1);
    setenv("XDG_RUNTIME_DIR", tmpdir, 1);
    unsetenv("WAYLAND_DISPLAY");
    unsetenv("HYPRLAND_INSTANCE_SIGNATURE");
    char *const argv[] = {
        (char *)host_bin, "up", "--port", port_str,
        "--no-serve", "--web-dir", (char *)web_dir, NULL
    };
    execv(host_bin, argv);
    _exit(127);
}

static void test_http_update_contract(const char *host_bin) {
    char curl_path[PATH_MAX];
    if (!find_curl_path(curl_path, sizeof(curl_path))) {
        printf("[test_update_check] skipping HTTP update contract: curl not found\n");
        return;
    }
    char tmpdir[] = "/tmp/tr-update-http-XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);
    snprintf(g_http_cleanup.tmpdir, sizeof(g_http_cleanup.tmpdir), "%s", tmpdir);
    atexit(cleanup_http_contract);

    char bin_dir[256], web_dir[256], idx_path[300], settings_path[300];
    char admin_sock[320], curl_link[300], term_path[320], fail_path[300], marker_path[300];
    snprintf(bin_dir, sizeof(bin_dir), "%s/bin", tmpdir);
    snprintf(web_dir, sizeof(web_dir), "%s/web", tmpdir);
    snprintf(idx_path, sizeof(idx_path), "%s/index.html", web_dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", tmpdir);
    snprintf(admin_sock, sizeof(admin_sock), "%s/admin.sock", tmpdir);
    snprintf(curl_link, sizeof(curl_link), "%s/curl", bin_dir);
    snprintf(term_path, sizeof(term_path), "%s/omarchy-launch-floating-terminal-with-presentation", bin_dir);
    snprintf(fail_path, sizeof(fail_path), "%s/fail_term", tmpdir);
    snprintf(marker_path, sizeof(marker_path), "%s/launched", tmpdir);

    CHECK(mkdir(bin_dir, 0755) == 0);
    CHECK(mkdir(web_dir, 0755) == 0);
    write_exec_script(idx_path, "<!doctype html><script></script>");
    CHECK(symlink(curl_path, curl_link) == 0);
    /* Keep the update contract test on its isolated admin socket (no Direct
     * listener, no Tailscale Serve). */
    write_exec_script(settings_path, "{\"directNetwork\":{\"enabled\":false}}\n");

    char term_script[768];
    snprintf(term_script, sizeof(term_script),
             "#!/bin/sh\nif [ -f '%s' ]; then exit 1; fi\necho x >> '%s'\nexit 0\n",
             fail_path, marker_path);
    write_exec_script(term_path, term_script);
    write_exec_script(fail_path, "1");

    uint16_t manifest_port = bind_ephemeral_port(&g_http_cleanup.mctx.srv_fd);
    uint16_t host_port = bind_ephemeral_port(NULL);

    atomic_store(&g_http_cleanup.mctx.allow_manifest, false);
    atomic_store(&g_http_cleanup.mctx.req_count, 0);
    atomic_store(&g_http_cleanup.mctx.stop, false);
    CHECK(pthread_create(&g_http_cleanup.mth, NULL, manifest_server_thread, &g_http_cleanup.mctx) == 0);
    g_http_cleanup.mth_started = true;

    char upd_url[128], origin[64];
    snprintf(upd_url, sizeof(upd_url), "http://127.0.0.1:%u/latest.json", (unsigned)manifest_port);
    snprintf(origin, sizeof(origin), "http://127.0.0.1:%u", (unsigned)host_port);

    pid_t pid = spawn_update_http_host(host_bin, host_port, web_dir, upd_url,
                                       settings_path, admin_sock, bin_dir, tmpdir);
    CHECK(pid > 0);
    g_http_cleanup.host_pid = pid;

    char resp[8192];
    const char *body = NULL;
    int st = -1;
    bool ready = false;
    for (int i = 0; i < 200; ++i) {
        st = admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                       resp, sizeof(resp), &body);
        if (st == 200) ready = true;
        if (ready) break;
        nap_ms(50);
    }
    CHECK(ready);

    /* Update install is local/admin-only: remote listeners reject it before
     * Origin/auth checks; other TCP routes still require Serve/Direct auth. */
    CHECK(http_req(host_port, "POST", "/api/update/install", origin, NULL, NULL,
                   resp, sizeof(resp), &body) == 404);
    CHECK(http_req(host_port, "GET", "/api/device", NULL, NULL, NULL,
                   resp, sizeof(resp), &body) == 403);

    /* Passive /api/status omits "available", /api/update/install returns 409,
     * and neither triggers a fetch. */
    CHECK(admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                   resp, sizeof(resp), &body) == 200);
    tr_jv_t *root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    const tr_jv_t *upd = tr_jv_get(root, "update");
    CHECK(upd != NULL && strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "idle") == 0);
    CHECK(tr_jv_get(upd, "available") == NULL);
    CHECK(tr_jv_bool(tr_jv_get(upd, "autoInstall"), false) == true);
    tr_json_free(root);

    CHECK(admin_req(admin_sock, "POST", "/api/update/install", NULL, NULL,
                   resp, sizeof(resp), &body) == 409);
    nap_ms(300);
    CHECK(atomic_load(&g_http_cleanup.mctx.req_count) == 0);
    atomic_store(&g_http_cleanup.mctx.allow_manifest, true);
    CHECK(admin_req(admin_sock, "GET", "/api/status?checkUpdate=1", NULL, NULL,
                    resp, sizeof(resp), &body) == 200);
    bool got_avail = false;
    for (int i = 0; i < 80; ++i) {
        st = admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                      resp, sizeof(resp), &body);
        if (st == 200 && body) {
            root = tr_json_parse(body, strlen(body));
            upd = tr_jv_get(root, "update");
            if (upd && strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0) {
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "available"), ""), "9.9.9-fork.1") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "latest"), ""), "9.9.9-fork.1") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "notes"), ""), "Web update test") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "releaseUrl"), ""),
                             "https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.9-fork.1") == 0);
                CHECK(tr_jv_bool(tr_jv_get(upd, "autoInstall"), false) == true);
                got_avail = true;
                tr_json_free(root);
                break;
            }
            tr_json_free(root);
        }
        nap_ms(50);
    }
    CHECK(got_avail);
    CHECK(atomic_load(&g_http_cleanup.mctx.req_count) == 1);

    if (!tr_update_platform_key()) {
        /* Unsupported distro rejects /api/update/install with 409 without spawning a terminal */
        CHECK(admin_req(admin_sock, "POST", "/api/update/install", origin, NULL,
                       resp, sizeof(resp), &body) == 409);
        CHECK(access(marker_path, F_OK) != 0);
    } else {
        /* Origin is irrelevant on the OS-authenticated admin channel. */
        CHECK(admin_req(admin_sock, "POST", "/api/update/install", "http://evil.example", NULL,
                       resp, sizeof(resp), &body) == 200);
        root = tr_json_parse(body, strlen(body));
        CHECK(root != NULL);
        upd = tr_jv_get(root, "update");
        CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
        CHECK(tr_jv_bool(tr_jv_get(upd, "launching"), false));
        tr_json_free(root);
        bool failed_launch = false;
        for (int i = 0; i < 100; ++i) {
            CHECK(admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                           resp, sizeof(resp), &body) == 200);
            root = tr_json_parse(body, strlen(body));
            upd = tr_jv_get(root, "update");
            failed_launch = strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "error") == 0;
            if (failed_launch) CHECK(tr_jv_str(tr_jv_get(upd, "error"), "")[0]);
            tr_json_free(root);
            if (failed_launch) break;
            nap_ms(20);
        }
        CHECK(failed_launch);

        /* Terminal launch success returns 200 with state "available" */
        CHECK(unlink(fail_path) == 0);
        CHECK(admin_req(admin_sock, "POST", "/api/update/install", NULL, NULL,
                       resp, sizeof(resp), &body) == 200);
        root = tr_json_parse(body, strlen(body));
        CHECK(root != NULL);
        CHECK(tr_jv_bool(tr_jv_get(root, "ok"), false) == true);
        CHECK(tr_jv_bool(tr_jv_get(root, "queued"), false) == true);
        upd = tr_jv_get(root, "update");
        CHECK(upd != NULL);
        CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "available"), ""), "9.9.9-fork.1") == 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "latest"), ""), "9.9.9-fork.1") == 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
        CHECK(tr_jv_bool(tr_jv_get(upd, "launching"), false));
        tr_json_free(root);

        struct stat mst;
        bool launched = false;
        for (int i = 0; i < 100; ++i) {
            if (stat(marker_path, &mst) == 0 && mst.st_size >= 2) {
                launched = true;
                break;
            }
            nap_ms(10);
        }
        CHECK(launched);
        off_t first_size = mst.st_size;
        bool ready_after = false;
        for (int i = 0; i < 100; ++i) {
            CHECK(admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                           resp, sizeof(resp), &body) == 200);
            root = tr_json_parse(body, strlen(body));
            upd = tr_jv_get(root, "update");
            CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
            ready_after = !tr_jv_bool(tr_jv_get(upd, "launching"), true);
            tr_json_free(root);
            if (ready_after) break;
            nap_ms(10);
        }
        CHECK(ready_after);

        /* Repeated POST within cooldown returns 200 with launched:false and does not re-spawn */
        CHECK(admin_req(admin_sock, "POST", "/api/update/install", NULL, NULL,
                       resp, sizeof(resp), &body) == 200);
        root = tr_json_parse(body, strlen(body));
        CHECK(root != NULL);
        CHECK(tr_jv_bool(tr_jv_get(root, "ok"), false) == true);
        CHECK(tr_jv_bool(tr_jv_get(root, "launched"), true) == false);
        tr_json_free(root);
        CHECK(stat(marker_path, &mst) == 0 && mst.st_size == first_size);

    }

    kill(pid, SIGTERM);
    int wstatus = 0;
    CHECK(waitpid(pid, &wstatus, 0) == pid);
    g_http_cleanup.host_pid = 0;
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    /* Notify-only fork feed (autoInstall:false): status exposes available,
     * latest, notes, releaseUrl and the autoInstall policy; /api/update/install
     * refuses with 409 and must not fetch, spawn a terminal, or transition
     * state. */
    (void)unlink(marker_path);
    atomic_store(&g_http_cleanup.mctx.allow_manifest, true);
    atomic_store(&g_http_cleanup.mctx.notify, true);
    atomic_store(&g_http_cleanup.mctx.release, 0);
    atomic_store(&g_http_cleanup.mctx.req_count, 0);
    (void)unlink(admin_sock);
    uint16_t notify_port = bind_ephemeral_port(NULL);
    snprintf(origin, sizeof(origin), "http://127.0.0.1:%u", (unsigned)notify_port);
    pid = spawn_update_http_host(host_bin, notify_port, web_dir, upd_url,
                                 settings_path, admin_sock, bin_dir, tmpdir);
    CHECK(pid > 0);
    g_http_cleanup.host_pid = pid;
    ready = false;
    for (int i = 0; i < 200; ++i) {
        st = admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                       resp, sizeof(resp), &body);
        if (st == 200) ready = true;
        if (ready) break;
        nap_ms(50);
    }
    CHECK(ready);

    /* Before any check the legacy default policy (autoInstall=true) is reported. */
    CHECK(admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                   resp, sizeof(resp), &body) == 200);
    root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    upd = tr_jv_get(root, "update");
    CHECK(upd != NULL && strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "idle") == 0);
    CHECK(tr_jv_bool(tr_jv_get(upd, "autoInstall"), false) == true);
    tr_json_free(root);

    CHECK(admin_req(admin_sock, "GET", "/api/status?checkUpdate=1", NULL, NULL,
                    resp, sizeof(resp), &body) == 200);
    bool got_notify = false;
    for (int i = 0; i < 80; ++i) {
        st = admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                       resp, sizeof(resp), &body);
        if (st == 200 && body) {
            root = tr_json_parse(body, strlen(body));
            upd = tr_jv_get(root, "update");
            if (upd && strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0) {
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "available"), ""), "9.9.10-fork.1") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "latest"), ""), "9.9.10-fork.1") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "notes"), ""), "Notify update test") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "releaseUrl"), ""),
                             "https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.10-fork.1") == 0);
                CHECK(tr_jv_bool(tr_jv_get(upd, "autoInstall"), true) == false);
                CHECK(tr_jv_bool(tr_jv_get(upd, "launching"), true) == false);
                got_notify = true;
                tr_json_free(root);
                break;
            }
            tr_json_free(root);
        }
        nap_ms(50);
    }
    CHECK(got_notify);
    CHECK(atomic_load(&g_http_cleanup.mctx.req_count) == 1);

    CHECK(admin_req(admin_sock, "POST", "/api/update/install", NULL, NULL,
                   resp, sizeof(resp), &body) == 409);
    root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    const char *notify_err = tr_jv_str(tr_jv_get(root, "error"), "");
    CHECK(strstr(notify_err, "disabled") != NULL);
    CHECK(strstr(notify_err, "https://github.com/frankjinluchang/tailremote/releases/tag/v9.9.10-fork.1") != NULL);
    tr_json_free(root);
    nap_ms(350);
    CHECK(access(marker_path, F_OK) != 0);
    CHECK(atomic_load(&g_http_cleanup.mctx.req_count) == 1);
    CHECK(admin_req(admin_sock, "GET", "/api/status", NULL, NULL,
                   resp, sizeof(resp), &body) == 200);
    root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    upd = tr_jv_get(root, "update");
    CHECK(upd != NULL);
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "available"), ""), "9.9.10-fork.1") == 0);
    CHECK(tr_jv_bool(tr_jv_get(upd, "autoInstall"), true) == false);
    CHECK(tr_jv_bool(tr_jv_get(upd, "launching"), true) == false);
    tr_json_free(root);

    kill(pid, SIGTERM);
    CHECK(waitpid(pid, &wstatus, 0) == pid);
    g_http_cleanup.host_pid = 0;
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    cleanup_http_contract();
}

static void test_notes_i18n(void) {
    static const char *const k_vars[3] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    char *saved[3] = {0};
    for (int i = 0; i < 3; ++i) {
        const char *v = getenv(k_vars[i]);
        saved[i] = v ? strdup(v) : NULL;
    }
    const char *i18n_json =
        "{\"version\":\"2.5.0\",\"notes\":\"Top notes\",\"notesI18n\":{"
        "\"en\":\"En notes\",\"zh-Hans\":\"Hans notes\","
        "\"zh-Hant\":\"Hant notes\",\"ja\":\"Ja notes\"}}";
    const char *empty_i18n = "{\"version\":\"2.5.0\",\"notes\":\"Top notes\",\"notesI18n\":{}}";
    const char *partial_i18n =
        "{\"version\":\"2.5.0\",\"notes\":\"Top notes\",\"notesI18n\":{\"en\":\"En fb\",\"ja\":\"\"}}";
    static const struct { const char *all, *msg, *lang, *want; } k_cases[] = {
        { NULL, NULL, "zh_CN.UTF-8", "Hans notes" },
        { NULL, NULL, "zh_TW.UTF-8", "Hant notes" },
        { NULL, "ja_JP.UTF-8", "zh_CN.UTF-8", "Ja notes" },
        { "C", "POSIX", "sv_SE.UTF-8", "En notes" },
        { "C", NULL, NULL, "En notes" },
    };
    tr_update_info_t info;
    for (size_t i = 0; i < sizeof(k_cases) / sizeof(k_cases[0]); ++i) {
        const char *vals[3] = { k_cases[i].all, k_cases[i].msg, k_cases[i].lang };
        for (int j = 0; j < 3; ++j)
            (void)(vals[j] ? setenv(k_vars[j], vals[j], 1) : unsetenv(k_vars[j]));
        CHECK(tr_update_parse_manifest(i18n_json, strlen(i18n_json), "2.1.0", &info));
        CHECK(strcmp(info.notes, k_cases[i].want) == 0);
    }
    setenv("LC_ALL", "ja_JP.UTF-8", 1);
    CHECK(tr_update_parse_manifest(partial_i18n, strlen(partial_i18n), "2.1.0", &info));
    CHECK(strcmp(info.notes, "En fb") == 0);
    CHECK(tr_update_parse_manifest(empty_i18n, strlen(empty_i18n), "2.1.0", &info));
    CHECK(strcmp(info.notes, "Top notes") == 0);
    for (int i = 0; i < 3; ++i) {
        if (saved[i]) { setenv(k_vars[i], saved[i], 1); free(saved[i]); }
        else unsetenv(k_vars[i]);
    }
}

extern int test_update_platform_contracts(void);

int main(int argc, char **argv) {
    test_default_feed_url();
    test_semver_comparisons();
    test_manifest_parsing();
    test_notes_i18n();
    test_command_formatting();
    g_checks += test_update_platform_contracts();
    test_fetch_cancellation();
    test_advancing_manifest_refresh();
    if (argc > 1 && argv[1][0]) {
        test_http_update_contract(argv[1]);
    }
    printf("[test_update_check] PASS (%d checks)\n", g_checks);
    return 0;
}
