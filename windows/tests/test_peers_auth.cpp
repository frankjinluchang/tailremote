#include <winsock2.h>
#include <ws2tcpip.h>
#include "HostInternal.h"
#include "TestHttp.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace tv;
using namespace tv::host_detail;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                            \
        }                                                                        \
    } while (0)

namespace {

struct SlowPeer {
    SOCKET listener = INVALID_SOCKET;
    std::atomic<int> probes{0};
    std::thread worker;
    bool start() {
        listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        BOOL reuse = TRUE;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(7443);
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        if (bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
            listen(listener, 16) != 0) return false;
        worker = std::thread([this] {
            for (;;) {
                SOCKET fd = accept(listener, nullptr, nullptr);
                if (fd == INVALID_SOCKET) break;
                ++probes;
                char hello[8192];
                recv(fd, hello, sizeof(hello), 0);
                Sleep(300);
                const char alert[] = {21, 3, 3, 0, 2, 2, 40};
                send(fd, alert, sizeof(alert), 0);
                shutdown(fd, SD_SEND);
                closesocket(fd);
            }
        });
        return true;
    }
    ~SlowPeer() {
        closesocket(listener);
        if (worker.joinable()) worker.join();
    }
};

} // namespace

int main() {
    HostState state;
    state.test = false;
    state.peerCache.setTtl(std::chrono::milliseconds(100));
    state.localKey = settings::generateLocalKey();
    state.net.authority = "win.ts.net:7443";
    state.net.selfIps = {"100.64.0.10"};
    TailnetPeer viewerPeer;
    viewerPeer.id = "viewer-phone";
    viewerPeer.name = "Phone";
    viewerPeer.dns = "phone.ts.net";
    viewerPeer.os = "iOS";
    viewerPeer.online = true;
    viewerPeer.ips = {"100.64.0.99"};
    state.net.peers.push_back(viewerPeer);

    state.directCfg.enabled = true;
    state.directCfg.deviceId = "0123456789abcdef0123456789abcdef";

    std::atomic<bool> trustedProxy{true};
    state.tailscaleProxyVerifier = [&](int, int) { return trustedProxy.load(); };

    http::Server mainSrv;
    CHECK(mainSrv.wsaOk());
    const int mainPort = mainSrv.bind_to_any_port("127.0.0.1");
    CHECK(mainPort > 0);
    state.port = mainPort;
    state.localHost = "127.0.0.1:" + std::to_string(mainPort);
    state.local = [&](const Req& r) {
        if (r.get_header_value("Host") != state.localHost || r.has_header("X-Forwarded-For")) return false;
        return constantTimeEqual(r.get_header_value("X-TailRemote-Local"), state.localKey);
    };

    wchar_t temp[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(temp), temp) > 0);
    const std::wstring dir = fs::join(temp, L"tr-peers-auth-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removePath(dir);
    CHECK(fs::createDirectories(dir));
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { (void)fs::removePath(dir); }
    } cleanup{dir};
    (void)state.auth.load(dir);
    http::DirectTlsNames names;
    names.dnsNames = {"localhost"};
    names.ipAddresses = {"127.0.0.1"};
    state.directCfg.hostKey = state.auth.tls.load(fs::join(dir, L"direct.key"), names);
    CHECK(state.directCfg.hostKey.size() == 43);

    registerTailnetAuth(mainSrv, state);
    registerAuthRoutes(mainSrv, state, AuthTransport::Serve);
    registerApprovalRoutes(mainSrv, state);
    registerPeersRoute(mainSrv, state);
    mainSrv.Post("/api/settings", [&](const Req& r, Res& res) {
        if (!state.local(r)) return replyError(res, "Local settings required", 403);
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true);
        reply(res, doc);
    });

    http::Server directSrv;
    CHECK(directSrv.wsaOk());
    const int directPort = directSrv.bind_to_any_port("127.0.0.1");
    CHECK(directPort > 0);
    registerAuthRoutes(directSrv, state, AuthTransport::Direct);
    registerPeersRoute(directSrv, state);

    SlowPeer slow;
    CHECK(slow.start());
    TailnetPeer slowNode;
    slowNode.id = "slow-peer";
    slowNode.dns = "127.0.0.1";
    slowNode.os = "linux";
    state.net.peers.push_back(slowNode);

    int probesPerSweep = 0;
    {
        PeerCache baseline;
        baseline.get({slowNode});
        probesPerSweep = slow.probes.load();
        CHECK(probesPerSweep > 0);
    }
    slow.probes = 0;

    std::thread mainThread([&] { mainSrv.listen_after_bind(); });
    std::thread directThread([&] { directSrv.listen_after_bind(); });

    int rc = 0;
    std::string serveCookie;
    do {
        std::atomic<int> successes{0};
        std::vector<std::thread> callers;
        for (int i = 0; i < 8; ++i) callers.emplace_back([&] {
            auto response = rawRequest(mainPort, "GET", "/api/peers", state.localHost,
                                       {{"X-TailRemote-Local", state.localKey}});
            if (response.status == 200) ++successes;
        });
        for (auto& caller : callers) caller.join();
        if (successes != 8 || slow.probes != probesPerSweep) {
            std::fprintf(stderr, "FAIL: cold success=%d probes=%d\n", successes.load(), slow.probes.load());
            rc = 1; break;
        }
        // 1. Local panel request -> 200
        auto rLocal = rawRequest(mainPort, "GET", "/api/peers", state.localHost,
                                 {{"X-TailRemote-Local", state.localKey}});
        auto localJson = JsonDoc::parse(rLocal.body);
        if (rLocal.status != 200 || !localJson || !localJson.root().isArray()) {
            std::fprintf(stderr, "FAIL: local /api/peers status=%d body=%s\n", rLocal.status, rLocal.body.c_str());
            rc = 1;
            break;
        }

        if (slow.probes != probesPerSweep) {
            std::fprintf(stderr, "FAIL: warm probes=%d expected=%d\n", slow.probes.load(), probesPerSweep);
            rc = 1; break;
        }
        auto manual = rawRequest(mainPort, "GET", "/api/peers?refresh=1", state.localHost,
                                  {{"X-TailRemote-Local", state.localKey}});
        if (manual.status != 200) {
            std::fprintf(stderr, "FAIL: manual refresh status=%d\n", manual.status);
            rc = 1; break;
        }
        for (int i = 0; i < 8; ++i)
            rawRequest(mainPort, "GET", "/api/peers?refresh=1", state.localHost,
                       {{"X-TailRemote-Local", state.localKey}});
        for (int i = 0; i < 500 && slow.probes < 2 * probesPerSweep; ++i) Sleep(10);
        Sleep(400);
        if (slow.probes != 2 * probesPerSweep) {
            std::fprintf(stderr, "FAIL: manual probes=%d expected=%d\n", slow.probes.load(), 2 * probesPerSweep);
            rc = 1; break;
        }
        Sleep(150);
        auto stale = rawRequest(mainPort, "GET", "/api/peers", state.localHost,
                                 {{"X-TailRemote-Local", state.localKey}});
        if (stale.status != 200) {
            std::fprintf(stderr, "FAIL: stale refresh status=%d\n", stale.status);
            rc = 1; break;
        }
        for (int i = 0; i < 500 && slow.probes < 3 * probesPerSweep; ++i) Sleep(10);
        Sleep(400);
        if (slow.probes != 3 * probesPerSweep) {
            std::fprintf(stderr, "FAIL: stale probes=%d expected=%d\n", slow.probes.load(), 3 * probesPerSweep);
            rc = 1; break;
        }

        // 2. Serve requests must pass the approval gate before reaching /api/peers.
        auto rTailnetUnauth = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                         {{"X-Forwarded-For", "100.64.0.99"}});
        {
            auto doc = JsonDoc::parse(rTailnetUnauth.body);
            if (rTailnetUnauth.status != 401 || !doc || !doc.root().boolean("authRequired", false) ||
                !doc.root().boolean("approvalRequired", false)) {
                std::fprintf(stderr, "FAIL: tailnet unauth /api/peers status=%d body=%s\n",
                             rTailnetUnauth.status, rTailnetUnauth.body.c_str());
                rc = 1;
                break;
            }
        }
        auto rPair = rawRequest(mainPort, "POST", "/api/pair-request", "win.ts.net:7443",
                                {{"X-Forwarded-For", "100.64.0.99"},
                                 {"Origin", "https://win.ts.net:7443"},
                                 {"Content-Type", "application/json"}},
                                R"({"name":"Phone","platform":"Windows"})");
        auto pairDoc = JsonDoc::parse(rPair.body);
        if (rPair.status != 202 || !pairDoc || pairDoc.root().str("request").empty()) {
            std::fprintf(stderr, "FAIL: pair-request status=%d body=%s\n", rPair.status, rPair.body.c_str());
            rc = 1;
            break;
        }
        auto rApprove = rawRequest(mainPort, "POST",
                                   "/api/access/pending/" + pairDoc.root().str("request") + "/approve",
                                   state.localHost,
                                   {{"X-TailRemote-Local", state.localKey},
                                    {"Origin", "http://" + state.localHost},
                                    {"Content-Type", "application/json"}},
                                   R"({"scope":"persistent"})");
        if (rApprove.status != 200) {
            std::fprintf(stderr, "FAIL: approve status=%d body=%s\n", rApprove.status, rApprove.body.c_str());
            rc = 1;
            break;
        }
        auto rPairResult = rawRequest(mainPort, "POST", "/api/pair-result", "win.ts.net:7443",
                                      {{"X-Forwarded-For", "100.64.0.99"},
                                       {"Origin", "https://win.ts.net:7443"},
                                       {"Content-Type", "application/json"}},
                                      rPair.body);
        serveCookie = sessionCookie(rPairResult);
        if (rPairResult.status != 200 || serveCookie.empty()) {
            std::fprintf(stderr, "FAIL: pair-result status=%d body=%s\n", rPairResult.status, rPairResult.body.c_str());
            rc = 1;
            break;
        }
        auto rTailnet = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                   {{"X-Forwarded-For", "100.64.0.99"}, {"Cookie", serveCookie}});
        auto tailnetJson = JsonDoc::parse(rTailnet.body);
        if (rTailnet.status != 200 || !tailnetJson || !tailnetJson.root().isArray() || rTailnet.body != rLocal.body) {
            std::fprintf(stderr, "FAIL: tailnet /api/peers status=%d body=%s\n", rTailnet.status, rTailnet.body.c_str());
            rc = 1;
            break;
        }

        // 2b. A browser on the host itself reaching Serve (X-Forwarded-For = this
        // node's tailnet IP) is allowed past the proxy check but still needs approval.
        auto rSelfUnauth = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                      {{"X-Forwarded-For", "100.64.0.10"}});
        {
            auto doc = JsonDoc::parse(rSelfUnauth.body);
            if (rSelfUnauth.status != 401 || !doc || !doc.root().boolean("authRequired", false) ||
                !doc.root().boolean("approvalRequired", false)) {
                std::fprintf(stderr, "FAIL: host-own Serve unauth status=%d body=%s\n",
                             rSelfUnauth.status, rSelfUnauth.body.c_str());
                rc = 1;
                break;
            }
        }
        auto rSelfPair = rawRequest(mainPort, "POST", "/api/pair-request", "win.ts.net:7443",
                                    {{"X-Forwarded-For", "100.64.0.10"},
                                     {"Origin", "https://win.ts.net:7443"},
                                     {"Content-Type", "application/json"}},
                                    R"({"name":"This PC","platform":"web"})");
        auto selfPairDoc = JsonDoc::parse(rSelfPair.body);
        if (rSelfPair.status != 202 || !selfPairDoc || selfPairDoc.root().str("request").empty()) {
            std::fprintf(stderr, "FAIL: host-own Serve pair-request status=%d body=%s\n",
                         rSelfPair.status, rSelfPair.body.c_str());
            rc = 1;
            break;
        }
        auto rSelfApprove = rawRequest(mainPort, "POST",
                                       "/api/access/pending/" + selfPairDoc.root().str("request") + "/approve",
                                       state.localHost,
                                       {{"X-TailRemote-Local", state.localKey},
                                        {"Origin", "http://" + state.localHost},
                                        {"Content-Type", "application/json"}},
                                       R"({"scope":"once"})");
        if (rSelfApprove.status != 200) {
            std::fprintf(stderr, "FAIL: host-own Serve approve status=%d body=%s\n",
                         rSelfApprove.status, rSelfApprove.body.c_str());
            rc = 1;
            break;
        }
        auto rSelfResult = rawRequest(mainPort, "POST", "/api/pair-result", "win.ts.net:7443",
                                      {{"X-Forwarded-For", "100.64.0.10"},
                                       {"Origin", "https://win.ts.net:7443"},
                                       {"Content-Type", "application/json"}},
                                      rSelfPair.body);
        const std::string selfCookie = sessionCookie(rSelfResult);
        if (rSelfResult.status != 200 || selfCookie.empty()) {
            std::fprintf(stderr, "FAIL: host-own Serve pair-result status=%d body=%s\n",
                         rSelfResult.status, rSelfResult.body.c_str());
            rc = 1;
            break;
        }
        auto rSelfPeers = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                     {{"X-Forwarded-For", "100.64.0.10"}, {"Cookie", selfCookie}});
        if (rSelfPeers.status != 200 || rSelfPeers.body != rLocal.body) {
            std::fprintf(stderr, "FAIL: host-own Serve authed status=%d body=%s\n",
                         rSelfPeers.status, rSelfPeers.body.c_str());
            rc = 1;
            break;
        }

        // 3. Direct is TLS-only and never exposes local admin routes to remote clients.
        const std::string directHost = "127.0.0.1:" + std::to_string(directPort);
        auto rDirectPlain = rawRequest(directPort, "GET", "/api/peers", directHost);
        auto rDirectTls = tlsRequest(directPort, "GET", "/api/peers", directHost);
        auto rDirectInfo = tlsRequest(directPort, "GET", "/api/auth-info", directHost);
        if (rDirectPlain.status != 403 || rDirectPlain.body.find("HTTPS required.") == std::string::npos ||
            rDirectTls.status != 403 || rDirectInfo.status != 200 ||
            JsonDoc::parse(rDirectInfo.body).root().str("hostKey") != state.directCfg.hostKey) {
            std::fprintf(stderr, "FAIL: direct checks plain=%d tls=%d info=%d\n", rDirectPlain.status,
                         rDirectTls.status, rDirectInfo.status);
            rc = 1;
            break;
        }

        // 4. Unauthenticated / untrusted remote requests on main listener -> 403
        auto rNoXff = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443");
        auto rWrongHost = rawRequest(mainPort, "GET", "/api/peers", "other.ts.net:7443",
                                     {{"X-Forwarded-For", "100.64.0.99"}});
        auto rUnknownIp = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                     {{"X-Forwarded-For", "100.64.0.200"}});
        auto rFunnel = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                  {{"X-Forwarded-For", "100.64.0.99"}, {"Tailscale-Funnel-Request", "?1"}});
        trustedProxy.store(false);
        auto rUntrustedProxy = rawRequest(mainPort, "GET", "/api/peers", "win.ts.net:7443",
                                          {{"X-Forwarded-For", "100.64.0.99"}});
        trustedProxy.store(true);
        if (rNoXff.status != 403 || rWrongHost.status != 403 || rUnknownIp.status != 403 ||
            rFunnel.status != 403 || rUntrustedProxy.status != 403) {
            std::fprintf(stderr, "FAIL: unauth checks %d %d %d %d %d\n",
                         rNoXff.status, rWrongHost.status, rUnknownIp.status,
                         rFunnel.status, rUntrustedProxy.status);
            rc = 1;
            break;
        }

        // 5. Local-only admin route remains 403 for an authenticated Tailscale viewer and
        // 401 when unauthenticated.
        auto rRemoteSettings = rawRequest(mainPort, "POST", "/api/settings", "win.ts.net:7443",
                                          {{"X-Forwarded-For", "100.64.0.99"},
                                           {"Origin", "https://win.ts.net:7443"},
                                           {"Cookie", serveCookie},
                                           {"Content-Type", "application/json"}},
                                          "{}");
        auto rRemoteSettingsUnauth = rawRequest(mainPort, "POST", "/api/settings", "win.ts.net:7443",
                                                {{"X-Forwarded-For", "100.64.0.99"},
                                                 {"Origin", "https://win.ts.net:7443"},
                                                 {"Content-Type", "application/json"}},
                                                "{}");
        if (rRemoteSettings.status != 403 || rRemoteSettingsUnauth.status != 401) {
            std::fprintf(stderr, "FAIL: remote /api/settings auth=%d unauth=%d\n",
                         rRemoteSettings.status, rRemoteSettingsUnauth.status);
            rc = 1;
            break;
        }
    } while (false);

    mainSrv.stop();
    directSrv.stop();
    mainThread.join();
    directThread.join();

    if (rc == 0) std::puts("test_peers_auth: PASS");
    return rc;
}
