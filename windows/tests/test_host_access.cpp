#include <winsock2.h>
#include <ws2tcpip.h>
#include <sddl.h>
#include "HostInternal.h"
#include "HostAccess.h"
#include "SettingsStore.h"
#include "TlsIdentity.h"
#include "WinFs.h"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace tv;
using namespace tv::host_detail;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                               \
        }                                                                           \
    } while (0)

namespace {

struct HttpReply {
    int status = 0;
    std::string headers;
    std::string body;
};

HttpReply rawRequest(int port, const std::string& method, const std::string& path,
                     const std::string& hostHeader,
                     const std::vector<std::pair<std::string, std::string>>& extraHeaders = {},
                     const std::string& body = {}) {
    HttpReply out;
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return out;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(fd);
        return out;
    }
    std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + hostHeader +
                      "\r\nConnection: close\r\n";
    for (const auto& [k, v] : extraHeaders) req += k + ": " + v + "\r\n";
    if (!body.empty()) req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    req += "\r\n" + body;
    size_t sent = 0;
    while (sent < req.size()) {
        const int n = send(fd, req.data() + sent, static_cast<int>(req.size() - sent), 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
    std::string raw;
    char buf[4096];
    for (;;) {
        const int n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    closesocket(fd);
    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return out;
    out.headers = raw.substr(0, sep);
    out.body = raw.substr(sep + 4);
    const size_t sp1 = out.headers.find(' ');
    if (sp1 != std::string::npos) out.status = std::atoi(out.headers.c_str() + sp1 + 1);
    return out;
}

std::string lowerCopy(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trimCopy(std::string s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::string headerValue(const HttpReply& r, const std::string& name) {
    const std::string want = lowerCopy(name);
    size_t pos = 0;
    while (pos < r.headers.size()) {
        const auto end = r.headers.find("\r\n", pos);
        const std::string line =
            r.headers.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        const auto colon = line.find(':');
        if (colon != std::string::npos && lowerCopy(line.substr(0, colon)) == want)
            return trimCopy(line.substr(colon + 1));
        if (end == std::string::npos) break;
        pos = end + 2;
    }
    return {};
}

std::string cookieValue(const std::string& setCookie, const std::string& name) {
    const std::string prefix = name + "=";
    if (setCookie.rfind(prefix, 0) != 0) return {};
    const auto end = setCookie.find(';', prefix.size());
    return setCookie.substr(prefix.size(), end == std::string::npos ? std::string::npos : end - prefix.size());
}

std::string extractPairingCode(const std::string& html) {
    const std::string marker = "id=\"pairing-code\">";
    const auto pos = html.find(marker);
    if (pos == std::string::npos) return {};
    const auto start = pos + marker.size();
    if (start + kAccessPairingCodeLen > html.size()) return {};
    return html.substr(start, kAccessPairingCodeLen);
}

std::vector<BYTE> sidBytesFromString(const wchar_t* text) {
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(text, &sid) || !sid) return {};
    std::vector<BYTE> out(GetLengthSid(sid));
    std::memcpy(out.data(), sid, out.size());
    LocalFree(sid);
    return out;
}

HttpReply adminGet(int port, const HostState& state) {
    return rawRequest(port, "GET", "/api/access", state.localHost,
                      {{"X-TailRemote-Local", state.localKey}});
}

HttpReply adminPost(int port, const HostState& state, const std::string& path) {
    return rawRequest(port, "POST", path, state.localHost,
                      {{"X-TailRemote-Local", state.localKey},
                       {"Origin", "http://" + state.localHost},
                       {"Content-Type", "application/json"}},
                      "{}");
}

HttpReply adminPostJson(int port, const HostState& state, const std::string& path,
                        const std::string& body) {
    return rawRequest(port, "POST", path, state.localHost,
                      {{"X-TailRemote-Local", state.localKey},
                       {"Origin", "http://" + state.localHost},
                       {"Content-Type", "application/json"}},
                      body);
}

constexpr const char* kEnrollVerifier = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
constexpr const char* kEnrollChallenge =
    "a8ae6e6ee929abea3afcfc5258c8ccd6f85273e0d4626d26c7279f3250f77c8e";

std::string jsonStringField(const std::string& body, const char* key) {
    JsonDoc doc = JsonDoc::parse(body);
    return doc.isObject() ? doc.root().str(key) : std::string{};
}

struct RunningServer {
    http::Server& srv;
    std::thread thread;
    RunningServer(http::Server& server, int) : srv(server) {
        thread = std::thread([this] { srv.listen_after_bind(); });
    }
    ~RunningServer() {
        srv.stop();
        if (thread.joinable()) thread.join();
    }
};

} // namespace

int main() {
    wchar_t tempBase[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(tempBase), tempBase) > 0);
    const std::wstring testDir =
        fs::join(tempBase, L"tr-host-access-test-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removePath(testDir);
    fs::createDirectories(testDir);
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { (void)fs::removePath(dir); }
    } cleanup{testDir};

    HostState state;
    state.test = true;
    state.accessFile = fs::join(testDir, L"access.json");
    state.directCfg.enabled = true;
    state.localKey = settings::generateLocalKey();
    CHECK(!state.localKey.empty());
    state.net.authority = "host.ts.net:443";
    state.net.selfIps = {"100.64.0.10"};
    bool proxyAllowed = true;
    bool selfIpsOk = true;
    bool ownerAllowed = true;
    state.tailscaleProxyVerifier = [&](int, int) { return proxyAllowed; };
    state.liveSelfIpsProvider = [&](std::vector<std::string>& out) {
        if (!selfIpsOk) return false;
        out = {"100.64.0.10"};
        return true;
    };
    state.loopbackOwnerVerifier = [&](int, int) { return ownerAllowed; };
    CHECK(accessInit(state));

    http::Server mainSrv;
    http::Server directSrv;
    CHECK(mainSrv.wsaOk() && directSrv.wsaOk());
    const int mainPort = mainSrv.bind_to_any_port("127.0.0.1");
    const int directPort = directSrv.bind_to_any_port("127.0.0.1");
    CHECK(mainPort > 0 && directPort > 0);
    state.port = mainPort;
    state.localHost = "127.0.0.1:" + std::to_string(mainPort);
    state.local = [&](const Req& r) {
        return r.get_header_value("Host") == state.localHost && !r.has_header("X-Forwarded-For") &&
               constantTimeEqual(r.get_header_value(settings::kLocalKeyHeader), state.localKey);
    };

    registerTailnetAuth(mainSrv, state);
    registerAccessRoutes(mainSrv, state);
    mainSrv.Get("/api/probe", [](const Req&, Res& res) {
        res.set_content("probe-ok", "text/plain");
        res.set_header("Cache-Control", "no-store");
    });
    registerDirectAuth(directSrv, state);
    registerSessionRoutes(directSrv, true, state);
    directSrv.Get("/api/probe", [](const Req&, Res& res) {
        res.set_content("probe-ok", "text/plain");
        res.set_header("Cache-Control", "no-store");
    });

    RunningServer mainRun(mainSrv, mainPort);
    RunningServer directRun(directSrv, directPort);

    const std::string directHost = "127.0.0.1:" + std::to_string(directPort);
    const std::string directOrigin = directOriginForHost(directHost);

    // 1. First navigation issues a pre-issued tr_device token and a pending request.
    //    Tokens, X-Forwarded-For, and Tailscale identity headers must not bypass approval.
    const std::vector<std::pair<std::string, std::string>> firstNavHeaders = {
        {"User-Agent", "approval-test-agent"},
        {"Accept", "text/html"},
        {"X-Forwarded-For", "203.0.113.9"},
        {"Tailscale-User-Login", "evil@example.test"},
        {"Tailscale-User-Name", "Evil"},
    };
    auto r = rawRequest(directPort, "GET", "/?token=A3K9M7", directHost, firstNavHeaders);
    CHECK(r.status == 200);
    const std::string setCookieA = headerValue(r, "Set-Cookie");
    CHECK(setCookieA.rfind("tr_device=", 0) == 0);
    CHECK(setCookieA.find("tr_direct=") == std::string::npos);
    CHECK(setCookieA.find("HttpOnly") != std::string::npos);
    CHECK(setCookieA.find("SameSite=Lax") != std::string::npos);
    CHECK(setCookieA.find("Path=/") != std::string::npos);
    CHECK(setCookieA.find("Max-Age=31536000") != std::string::npos);
    CHECK(setCookieA.find("Secure") != std::string::npos);
    CHECK(setCookieA.find("Domain") == std::string::npos);
    const std::string tokenA = cookieValue(setCookieA, kAccessDeviceCookie);
    CHECK(tokenA.size() == kAccessTokenHexLen);
    const std::string codeA = extractPairingCode(r.body);
    CHECK(codeA.size() == static_cast<size_t>(kAccessPairingCodeLen));
    for (char c : codeA) CHECK(c >= 'A' && c <= 'Z');

    auto stateReply = adminGet(mainPort, state);
    CHECK(stateReply.status == 200);
    CHECK(stateReply.body.find("tokenHash") == std::string::npos);
    CHECK(stateReply.body.find(tokenA) == std::string::npos);
    JsonDoc stateDoc = JsonDoc::parse(stateReply.body);
    CHECK(stateDoc.isObject());
    CHECK(stateDoc.root().boolean("enabled", false));
    CHECK(stateDoc.root()["pending"].size() == 1);
    std::string pendingIdA, pendingCode, pendingIp, pendingLogin, pendingName, pendingUa;
    stateDoc.root()["pending"].forEachArray([&](JsonVal p) {
        pendingIdA = p.str("id");
        pendingCode = p.str("code");
        pendingIp = p.str("ip");
        pendingLogin = p.str("login");
        pendingName = p.str("name");
        pendingUa = p.str("userAgent");
    });
    CHECK(pendingIdA.size() == 32);
    CHECK(pendingCode == codeA);
    CHECK(pendingIp == "127.0.0.1");
    CHECK(pendingLogin.empty());
    CHECK(pendingName.empty());
    CHECK(pendingUa == "approval-test-agent");

    // Admin routes are never served on the Direct listener.
    r = rawRequest(directPort, "GET", "/api/access", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 403);

    // A pending cookie still gets the approval marker on API calls, without losing its cookie.
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 401);
    CHECK(headerValue(r, "Set-Cookie").empty());
    CHECK(headerValue(r, "Referrer-Policy") == "no-referrer");
    JsonDoc errDoc = JsonDoc::parse(r.body);
    CHECK(errDoc.isObject());
    CHECK(errDoc.root().str("error") == "Device approval required.");
    CHECK(errDoc.root().boolean("authRequired", false));
    CHECK(errDoc.root().boolean("approvalRequired", false));

    // The claim endpoint reports the pending code.
    r = rawRequest(directPort, "GET", "/api/access/claim", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 200);
    JsonDoc claimDoc = JsonDoc::parse(r.body);
    CHECK(claimDoc.isObject());
    CHECK(claimDoc.root().str("state") == "pending");
    CHECK(claimDoc.root().str("code") == codeA);
    CHECK(claimDoc.root().i64("expiresAt", 0) > accessNowSec());

    // Reloading the waiting page reuses the pending request and does not resend the cookie.
    r = rawRequest(directPort, "GET", "/", directHost,
                   {{"Cookie", "tr_device=" + tokenA}, {"Accept", "text/html"}});
    CHECK(r.status == 200);
    CHECK(headerValue(r, "Set-Cookie").empty());
    CHECK(extractPairingCode(r.body) == codeA);

    // 2. Local-key approval activates the pre-issued token; no new cookie is handed out.
    r = adminPost(mainPort, state, "/api/access/pending/" + pendingIdA + "/approve");
    CHECK(r.status == 200);
    JsonDoc okDoc = JsonDoc::parse(r.body);
    CHECK(okDoc.isObject() && okDoc.root().boolean("ok", false));
    r = rawRequest(directPort, "GET", "/api/access/claim", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 200);
    CHECK(r.body == "{\"state\":\"approved\"}");
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 200);
    CHECK(r.body == "probe-ok");

    // The retired shared token, its bootstrap paths, and /api/auth are not browser auth.
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_direct=A3K9M7"}});
    CHECK(r.status == 401);
    CHECK(JsonDoc::parse(r.body).root().boolean("approvalRequired", false));
    r = rawRequest(directPort, "GET", "/T/A3K9M7", directHost, {});
    CHECK(r.status == 401);
    CHECK(headerValue(r, "Set-Cookie").find("tr_direct=") == std::string::npos);
    r = rawRequest(directPort, "GET", "/T/A3K9M7", directHost,
                   {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 404);
    CHECK(headerValue(r, "Location").empty());
    CHECK(headerValue(r, "Set-Cookie").find("tr_direct=") == std::string::npos);
    r = rawRequest(directPort, "GET", "/t/A3K9M7", directHost,
                   {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 404);
    CHECK(headerValue(r, "Set-Cookie").find("tr_direct=") == std::string::npos);
    r = rawRequest(directPort, "GET", "/?token=A3K9M7", directHost, {});
    CHECK(r.status == 200);
    CHECK(headerValue(r, "Set-Cookie").rfind("tr_device=", 0) == 0);
    CHECK(headerValue(r, "Set-Cookie").find("tr_direct=") == std::string::npos);
    // Clean up that incidental pending request (it also consumes one rate slot).
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        std::string incidentalId;
        sdoc.root()["pending"].forEachArray([&](JsonVal p) { incidentalId = p.str("id"); });
        if (!incidentalId.empty()) adminPost(mainPort, state, "/api/access/pending/" + incidentalId + "/deny");
    }
    r = rawRequest(directPort, "POST", "/api/auth", directHost,
                   {{"Cookie", "tr_device=" + tokenA}, {"Origin", directOrigin},
                    {"Content-Type", "application/json"}},
                   "{\"token\":\"A3K9M7\"}");
    CHECK(r.status == 404);
    CHECK(headerValue(r, "Set-Cookie").empty());

    stateReply = adminGet(mainPort, state);
    JsonDoc approvedDoc = JsonDoc::parse(stateReply.body);
    CHECK(approvedDoc.isObject());
    std::string deviceA;
    approvedDoc.root()["devices"].forEachArray([&](JsonVal d) { deviceA = d.str("id"); });
    CHECK(deviceA.size() == 32);
    CHECK(stateReply.body.find("tokenHash") == std::string::npos);
    CHECK(stateReply.body.find(tokenA) == std::string::npos);

    // The registry is hash-only and carries the private ACL.
    std::string registryText;
    CHECK(settings::readPrivateFile(state.accessFile, registryText, kAccessFileMaxBytes));
    CHECK(registryText.find(tokenA) == std::string::npos);
    CHECK(registryText.find("tokenHash") != std::string::npos);
    CHECK(registryText.find(deviceA) != std::string::npos);
    CHECK(settings::verifyLocalKeyAcl(state.accessFile, true));

    // 3. A second device on the same socket IP is independent.
    auto navB = rawRequest(directPort, "GET", "/", directHost,
                           {{"User-Agent", "agent-b"}, {"Accept", "text/html"}});
    CHECK(navB.status == 200);
    const std::string tokenB = cookieValue(headerValue(navB, "Set-Cookie"), kAccessDeviceCookie);
    CHECK(tokenB.size() == kAccessTokenHexLen);
    CHECK(tokenB != tokenA);
    JsonDoc pendingBdoc = JsonDoc::parse(adminGet(mainPort, state).body);
    std::string pendingB;
    pendingBdoc.root()["pending"].forEachArray([&](JsonVal p) { pendingB = p.str("id"); });
    CHECK(!pendingB.empty());
    r = adminPost(mainPort, state, "/api/access/pending/" + pendingB + "/approve");
    CHECK(r.status == 200);
    JsonDoc devicesDoc = JsonDoc::parse(adminGet(mainPort, state).body);
    std::string deviceB;
    devicesDoc.root()["devices"].forEachArray([&](JsonVal d) {
        if (d.str("id") != deviceA) deviceB = d.str("id");
    });
    CHECK(!deviceB.empty() && deviceB != deviceA);
    CHECK(JsonDoc::parse(adminGet(mainPort, state).body).root()["pending"].size() == 0);

    // 4. Session ownership follows the approved device id, not the shared LAN IP.
    // Route paths accept only hex session ids, so keep these routable for the
    // session data-route ownership check below.
    const std::string sessA = "a0a";
    const std::string sessB = "b0b";
    {
        std::lock_guard lock(state.mutex);
        Active b;
        b.owner = "127.0.0.1";
        b.deviceId = deviceB;
        b.direct = true;
        state.sessions.emplace(sessB, std::move(b));
    }
    auto controlGet = [&](const std::string& token) {
        return rawRequest(directPort, "GET", "/api/control-state", directHost,
                          {{"Cookie", "tr_device=" + token}});
    };
    auto viewingOf = [](const HttpReply& reply) {
        JsonDoc doc = JsonDoc::parse(reply.body);
        return doc.isObject() && doc.root().boolean("viewing", false);
    };
    r = controlGet(tokenA);
    CHECK(r.status == 200);
    CHECK(!viewingOf(r));

    r = controlGet(tokenB);
    CHECK(r.status == 200);
    CHECK(viewingOf(r));

    // Session data routes authorize by approved device id too: A must not be
    // able to close B's session even though both share the loopback address.
    r = rawRequest(directPort, "DELETE", "/api/sessions/" + sessB, directHost,
                   {{"Cookie", "tr_device=" + tokenA}, {"Origin", directOrigin}});
    CHECK(r.status == 404);
    CHECK(JsonDoc::parse(r.body).root().str("error") == "Session closed");
    {
        std::lock_guard lock(state.mutex);
        CHECK(state.sessions.find(sessB) != state.sessions.end());
    }

    r = rawRequest(directPort, "GET", "/api/control-state", directHost, {{"Cookie", "tr_direct=A3K9M7"}});
    CHECK(r.status == 401);

    {
        std::lock_guard lock(state.mutex);
        Active a;
        a.owner = "127.0.0.1";
        a.deviceId = deviceA;
        a.direct = true;
        state.sessions.emplace(sessA, std::move(a));
    }
    JsonDoc countDoc = JsonDoc::parse(adminGet(mainPort, state).body);
    int sessionsA = -1, sessionsB = -1;
    countDoc.root()["devices"].forEachArray([&](JsonVal d) {
        if (d.str("id") == deviceA) sessionsA = d.i32("activeSessions", -1);
        if (d.str("id") == deviceB) sessionsB = d.i32("activeSessions", -1);
    });
    CHECK(sessionsA == 1 && sessionsB == 1);

    // Revoking A closes A's session and leaves B's session and device intact.
    r = adminPost(mainPort, state, "/api/access/devices/" + deviceA + "/revoke");
    CHECK(r.status == 200);
    JsonDoc revokeDoc = JsonDoc::parse(r.body);
    CHECK(revokeDoc.isObject());
    CHECK(revokeDoc.root().boolean("ok", false));
    CHECK(revokeDoc.root().i32("sessionsClosed", -1) == 1);
    {
        std::lock_guard lock(state.mutex);
        CHECK(state.sessions.find(sessA) == state.sessions.end());
        CHECK(state.sessions.find(sessB) != state.sessions.end());
    }
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 401);
    CHECK(headerValue(r, "Set-Cookie").find("tr_device=;") == 0);
    CHECK(headerValue(r, "Set-Cookie").find("Max-Age=0") != std::string::npos);
    CHECK(headerValue(r, "Set-Cookie").find("Secure") != std::string::npos);
    CHECK(JsonDoc::parse(r.body).root().boolean("approvalRequired", false));
    r = controlGet(tokenB);
    CHECK(r.status == 200 && viewingOf(r));
    r = rawRequest(directPort, "GET", "/api/access/claim", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 404);
    CHECK(headerValue(r, "Set-Cookie").find("Max-Age=0") != std::string::npos);
    CHECK(JsonDoc::parse(r.body).root().str("state") == "missing");

    // 5. Deny tombstones, method checks, missing/expired requests.
    auto navC = rawRequest(directPort, "GET", "/", directHost,
                           {{"User-Agent", "agent-c"}, {"Accept", "text/html"}});
    CHECK(navC.status == 200);
    const std::string tokenC = cookieValue(headerValue(navC, "Set-Cookie"), kAccessDeviceCookie);
    CHECK(tokenC.size() == kAccessTokenHexLen);
    JsonDoc pendingCdoc = JsonDoc::parse(adminGet(mainPort, state).body);
    std::string pendingC;
    pendingCdoc.root()["pending"].forEachArray([&](JsonVal p) { pendingC = p.str("id"); });
    CHECK(!pendingC.empty());
    r = rawRequest(mainPort, "GET", "/api/access/pending/" + pendingC + "/approve", state.localHost,
                   {{"X-TailRemote-Local", state.localKey}});
    CHECK(r.status == 405);
    r = adminPost(mainPort, state, "/api/access/pending/" + pendingC + "/deny");
    CHECK(r.status == 200);
    r = adminPost(mainPort, state, "/api/access/pending/" + pendingC + "/approve");
    CHECK(r.status == 409);
    CHECK(r.body.find("Pending request already handled.") != std::string::npos);
    r = rawRequest(directPort, "GET", "/api/access/claim", directHost, {{"Cookie", "tr_device=" + tokenC}});
    CHECK(r.status == 200);
    CHECK(JsonDoc::parse(r.body).root().str("state") == "denied");
    CHECK(headerValue(r, "Set-Cookie").find("Max-Age=0") != std::string::npos);
    r = adminPost(mainPort, state, "/api/access/pending/" + pendingC + "/approve");
    CHECK(r.status == 404);
    CHECK(r.body.find("Pending request not found.") != std::string::npos);
    r = adminPost(mainPort, state, "/api/access/pending/not-a-valid-id/approve");
    CHECK(r.status == 404);

    auto navD = rawRequest(directPort, "GET", "/", directHost,
                           {{"User-Agent", "agent-d"}, {"Accept", "text/html"}});
    CHECK(navD.status == 200);
    const std::string tokenD = cookieValue(headerValue(navD, "Set-Cookie"), kAccessDeviceCookie);
    CHECK(tokenD.size() == kAccessTokenHexLen);
    JsonDoc pendingDdoc = JsonDoc::parse(adminGet(mainPort, state).body);
    std::string pendingD;
    pendingDdoc.root()["pending"].forEachArray([&](JsonVal p) { pendingD = p.str("id"); });
    CHECK(!pendingD.empty());
    {
        std::lock_guard lock(state.access.mutex);
        bool found = false;
        for (auto& p : state.access.pending) {
            if (p.active && p.id == pendingD) {
                p.expiresAt = accessNowSec() - 1;
                found = true;
            }
        }
        CHECK(found);
    }
    r = adminPost(mainPort, state, "/api/access/pending/" + pendingD + "/approve");
    CHECK(r.status == 409);
    CHECK(r.body.find("Pending request expired.") != std::string::npos);
    r = rawRequest(directPort, "GET", "/api/access/claim", directHost, {{"Cookie", "tr_device=" + tokenD}});
    CHECK(r.status == 404);
    CHECK(JsonDoc::parse(r.body).root().str("state") == "expired");
    CHECK(headerValue(r, "Set-Cookie").find("Max-Age=0") != std::string::npos);

    // 6. Per-IP pending cap (4) rejects the fifth unpaired request.
    for (int i = 0; i < kAccessMaxPendingPerIp; ++i) {
        auto nav = rawRequest(directPort, "GET", "/", directHost,
                              {{"User-Agent", "cap-agent"}, {"Accept", "text/html"}});
        CHECK(nav.status == 200);
        CHECK(cookieValue(headerValue(nav, "Set-Cookie"), kAccessDeviceCookie).size() == kAccessTokenHexLen);
    }
    r = rawRequest(directPort, "GET", "/", directHost, {{"Accept", "text/html"}});
    CHECK(r.status == 429);
    CHECK(r.body.find("Too many approval requests") != std::string::npos);
    CHECK(headerValue(r, "Retry-After") == "60");
    CHECK(JsonDoc::parse(adminGet(mainPort, state).body).root()["pending"].size() ==
          static_cast<size_t>(kAccessMaxPendingPerIp));

    // Denied tombstones are reclaimed under slot pressure rather than
    // permanently consuming the 16 pending slots until their TTL expires.
    {
        std::lock_guard lock(state.access.mutex);
        const int64_t now = accessNowSec();
        for (int i = 0; i < kAccessMaxPending; ++i) {
            auto& p = state.access.pending[i];
            p = AccessPending{};
            p.active = true;
            p.denied = true;
            p.id = "denied-" + std::to_string(i);
            p.deviceId = "denied-device-" + std::to_string(i);
            p.tokenHash = std::string(kAccessHashLen, 'a');
            p.pairingCode = "AAAA" + std::to_string(10 + i);
            p.ip = "127.0.0.1";
            p.createdAt = i;
            p.expiresAt = now + kAccessPendingTtlSec;
        }
    }
    auto reclaimed = rawRequest(directPort, "GET", "/", directHost, {{"Accept", "text/html"}});
    CHECK(reclaimed.status == 200);
    CHECK(cookieValue(headerValue(reclaimed, "Set-Cookie"), kAccessDeviceCookie).size() == kAccessTokenHexLen);
    CHECK(JsonDoc::parse(adminGet(mainPort, state).body).root()["pending"].size() == 1);

    // 7. Persistence: reload keeps approved B, while a corrupt/hostile file fails closed.
    accessShutdown(state);
    CHECK(accessInit(state));
    CHECK(JsonDoc::parse(adminGet(mainPort, state).body).root()["pending"].size() == 0);
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_device=" + tokenB}});
    CHECK(r.status == 200);
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_device=" + tokenA}});
    CHECK(r.status == 401);

    CHECK(settings::writePrivateFileAtomic(state.accessFile, "this is not json", nullptr));
    CHECK(!accessInit(state));
    r = rawRequest(directPort, "GET", "/api/probe", directHost, {{"Cookie", "tr_device=" + tokenB}});
    CHECK(r.status == 401);
    CHECK(JsonDoc::parse(adminGet(mainPort, state).body).root()["devices"].size() == 0);

    // 8. Owner checks and unattended device administration.
    CHECK(!settings::isAuthorizedLocalOwnerProcess(0));
    CHECK(!settings::isAuthorizedLocalOwnerProcess(4)); // Windows System PID.
    CHECK(settings::isAuthorizedLocalOwnerProcess(GetCurrentProcessId()) ==
          !settings::isRunningAsSystem());
    {
        // Pure owner-decision matrix: SYSTEM is always rejected; the
        // authorized interactive user is accepted without elevation; another
        // user only when elevated and a member of Administrators.
        const auto systemSid = sidBytesFromString(L"S-1-5-18");
        const auto userSid = sidBytesFromString(L"S-1-5-21-1111111111-2222222222-3333333333-1001");
        const auto otherSid = sidBytesFromString(L"S-1-5-21-1111111111-2222222222-3333333333-1002");
        CHECK(!systemSid.empty() && !userSid.empty() && !otherSid.empty());
        CHECK(!settings::localOwnerSidAllowed(systemSid, userSid, true, true));
        CHECK(!settings::localOwnerSidAllowed(systemSid, {}, true, true));
        CHECK(settings::localOwnerSidAllowed(userSid, userSid, false, false));
        CHECK(settings::localOwnerSidAllowed(userSid, userSid, true, false));
        CHECK(settings::localOwnerSidAllowed(otherSid, otherSid, false, false));
        CHECK(!settings::localOwnerSidAllowed(otherSid, userSid, false, true));
        CHECK(!settings::localOwnerSidAllowed(otherSid, userSid, true, false));
        CHECK(settings::localOwnerSidAllowed(otherSid, userSid, true, true));
        CHECK(!settings::localOwnerSidAllowed(std::vector<BYTE>{}, userSid, true, true));
        CHECK(!settings::localOwnerSidAllowed(std::vector<BYTE>{1, 2, 3}, userSid, true, true));
        // A SID header that claims a sub-authority the buffer does not hold
        // must fail closed even when the caller is an elevated administrator.
        const std::vector<BYTE> truncatedSid{1, 1, 0, 0, 0, 0, 0, 5, 0, 0};
        CHECK(!settings::localOwnerSidAllowed(truncatedSid, userSid, true, true));
        CHECK(!settings::localOwnerSidAllowed(truncatedSid, truncatedSid, true, true));
        // A complete SID with trailing slack is still a valid owner SID.
        std::vector<BYTE> paddedUserSid = userSid;
        paddedUserSid.push_back(0);
        CHECK(settings::localOwnerSidAllowed(paddedUserSid, userSid, false, false));
        // A malformed authorized SID must not reach EqualSid; the elevated
        // administrator fallback still applies to the valid user SID.
        CHECK(settings::localOwnerSidAllowed(userSid, truncatedSid, true, true));
        CHECK(!settings::localOwnerSidAllowed(userSid, truncatedSid, false, false));
    }
    CHECK(settings::writePrivateFileAtomic(
        state.accessFile, "{\"version\":1,\"devices\":[]}", nullptr));
    CHECK(accessInit(state));

    const std::string unattendedBody = "{\"label\":\"Automation\",\"unattended\":true}";
    r = adminPostJson(mainPort, state, "/api/access/devices", unattendedBody);
    CHECK(r.status == 201);
    CHECK(headerValue(r, "Set-Cookie").empty());
    JsonDoc addDoc = JsonDoc::parse(r.body);
    CHECK(addDoc.isObject());
    CHECK(addDoc.root().boolean("ok", false));
    const auto addDevice = addDoc.root()["device"];
    const auto addCookie = addDoc.root()["cookie"];
    CHECK(addDevice.isObject() && addCookie.isObject());
    CHECK(accessIsValidId(addDevice.str("id")));
    CHECK(addDevice.str("id").size() == 32);
    CHECK(addDevice.str("name") == "Automation");
    CHECK(addDevice.boolean("unattended", false));
    CHECK(addDevice.str("login").empty());
    CHECK(addDevice.str("peer").empty());
    CHECK(addDevice.str("ip").empty());
    CHECK(addDevice.str("userAgent").empty());
    CHECK(addDevice.i64("lastSeen", -1) == 0);
    CHECK(addDevice.i32("activeSessions", -1) == 0);
    const std::string unattendedToken = addCookie.str("value");
    CHECK(unattendedToken.size() == kAccessTokenHexLen);
    CHECK(addCookie.str("name") == kAccessDeviceCookie);
    const std::string cookieAttrs =
        "HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000";
    CHECK(addCookie.str("attributes") == cookieAttrs);
    CHECK(addCookie.str("setCookie") ==
          std::string("tr_device=") + unattendedToken + "; " + cookieAttrs);
    CHECK(adminGet(mainPort, state).body.find(unattendedToken) == std::string::npos);
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.isObject());
        CHECK(sdoc.root()["devices"].size() == 1);
        const auto listed = sdoc.root()["devices"];
        bool sawUnattended = false;
        listed.forEachArray([&](JsonVal d) {
            if (d.str("id") == addDevice.str("id") && d.boolean("unattended", false) &&
                d.i64("lastSeen", -1) == 0)
                sawUnattended = true;
        });
        CHECK(sawUnattended);
    }
    CHECK(settings::readPrivateFile(state.accessFile, registryText, kAccessFileMaxBytes));
    CHECK(registryText.find("tokenHash") != std::string::npos);
    CHECK(registryText.find("\"unattended\": true") != std::string::npos ||
          registryText.find("\"unattended\":true") != std::string::npos);
    CHECK(registryText.find(unattendedToken) == std::string::npos);
    CHECK(settings::verifyLocalKeyAcl(state.accessFile, true));

    // The raw token authenticates Direct and updates lastSeen; it is never persisted.
    r = rawRequest(directPort, "GET", "/api/probe", directHost,
                   {{"Cookie", "tr_device=" + unattendedToken}});
    CHECK(r.status == 200 && r.body == "probe-ok");
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        bool sawLastSeen = false;
        sdoc.root()["devices"].forEachArray([&](JsonVal d) {
            if (d.str("id") == addDevice.str("id") && d.i64("lastSeen", 0) > 0) sawLastSeen = true;
        });
        CHECK(sawLastSeen);
    }
    CHECK(settings::readPrivateFile(state.accessFile, registryText, kAccessFileMaxBytes));
    CHECK(registryText.find(unattendedToken) == std::string::npos);

    // Admin input validation on the unattended add endpoint.
    CHECK(rawRequest(mainPort, "POST", "/api/access/devices", state.localHost,
                     {{"X-TailRemote-Local", state.localKey},
                      {"Content-Type", "application/json"}},
                     unattendedBody).status == 403);
    CHECK(rawRequest(mainPort, "POST", "/api/access/devices", state.localHost,
                     {{"X-TailRemote-Local", state.localKey},
                      {"Origin", "https://attacker.test"},
                      {"Content-Type", "application/json"}},
                     unattendedBody).status == 403);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"x\",\"unattended\":false}").status == 400);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"x\",\"unattended\":true,\"extra\":1}").status == 400);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"\",\"unattended\":true}").status == 400);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"   \",\"unattended\":true}").status == 400);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"a\\nb\",\"unattended\":true}").status == 400);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"" + std::string(129, 'a') + "\",\"unattended\":true}").status == 400);
    CHECK(adminPostJson(mainPort, state, "/api/access/devices",
                        "{\"label\":\"bad\xff\",\"unattended\":true}").status == 400);
    r = rawRequest(mainPort, "POST", "/api/access/devices", state.localHost,
                   {{"X-TailRemote-Local", state.localKey},
                    {"Origin", "http://" + state.localHost},
                    {"Content-Type", "text/plain"}},
                   unattendedBody);
    CHECK(r.status == 400);
    r = rawRequest(mainPort, "POST", "/api/access/devices", state.localHost,
                   {{"X-TailRemote-Local", state.localKey},
                    {"Origin", "http://" + state.localHost},
                    {"Content-Type", "application/json"},
                    {"X-Forwarded-For", "100.64.0.9"}},
                   unattendedBody);
    CHECK(r.status == 403);
    CHECK(rawRequest(directPort, "POST", "/api/access/devices", directHost,
                     {{"Cookie", "tr_device=" + unattendedToken},
                      {"Origin", directOrigin},
                      {"Content-Type", "application/json"}},
                     unattendedBody).status == 403);

    // Persistence failure rolls back the in-memory device and returns 500.
    const std::wstring goodAccessPath = state.accessFile;
    const std::wstring blockerPath = fs::join(testDir, L"blocker");
    {
        HANDLE h = CreateFileW(blockerPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(h != INVALID_HANDLE_VALUE);
        CloseHandle(h);
    }
    state.accessFile = fs::join(blockerPath, L"access.json");
    r = adminPostJson(mainPort, state, "/api/access/devices",
                      "{\"label\":\"Never persisted\",\"unattended\":true}");
    CHECK(r.status == 500);
    CHECK(r.body.find("Failed to persist device.") != std::string::npos);
    CHECK(headerValue(r, "Set-Cookie").empty());
    state.accessFile = goodAccessPath;
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.root()["devices"].size() == 1);
    }

    // A never-used unattended device keeps lastSeen 0 across reload.
    r = adminPostJson(mainPort, state, "/api/access/devices",
                      "{\"label\":\"Never seen\",\"unattended\":true}");
    CHECK(r.status == 201);
    JsonDoc unseenDoc = JsonDoc::parse(r.body);
    const std::string unseenToken = unseenDoc.root()["cookie"].str("value");
    const std::string unseenId = unseenDoc.root()["device"].str("id");
    CHECK(unseenToken.size() == kAccessTokenHexLen);
    accessShutdown(state);
    CHECK(accessInit(state));
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.root()["devices"].size() == 2);
        bool sawUnseen = false;
        sdoc.root()["devices"].forEachArray([&](JsonVal d) {
            if (d.str("id") == unseenId && d.boolean("unattended", false) &&
                d.i64("lastSeen", -1) == 0)
                sawUnseen = true;
        });
        CHECK(sawUnseen);
    }
    r = rawRequest(directPort, "GET", "/api/probe", directHost,
                   {{"Cookie", "tr_device=" + unseenToken}});
    CHECK(r.status == 200 && r.body == "probe-ok");

    // 9. Trusted-Serve self-source classification and same-host browser enrollment.
    const std::string authority = state.net.authority;
    const std::string serveOrigin = "https://" + authority;
    const std::string selfIp = "100.64.0.10";
    const std::string remoteIp = "100.64.0.99";
    const std::string enrollTarget = "http://127.0.0.1:" + std::to_string(mainPort) + "/enroll";
    auto serveHeaders = [&](const std::string& xff, const std::string& cookie = {},
                            const std::string& origin = {}) {
        std::vector<std::pair<std::string, std::string>> h;
        h.push_back({"X-Forwarded-For", xff});
        if (!cookie.empty()) h.push_back({"Cookie", cookie});
        if (!origin.empty()) h.push_back({"Origin", origin});
        return h;
    };
    auto startEnroll = [&] {
        return adminPost(mainPort, state, "/api/access/self-enroll/start");
    };
    auto armEnroll = [&](const std::string& challenge,
                         const std::vector<std::pair<std::string, std::string>>& extra) {
        auto headers = extra;
        headers.push_back({"X-TailRemote-Bootstrap", "1"});
        headers.push_back({"Content-Type", "application/json"});
        return rawRequest(mainPort, "POST", "/api/enroll/arm", state.localHost, headers,
                          "{\"challenge\":\"" + challenge + "\"}");
    };
    auto exchange = [&](const std::string& id, const std::string& verifier,
                        const std::string& xff, const std::string& origin,
                        const std::string& ua = "enroll-agent") {
        return rawRequest(mainPort, "POST", "/api/enroll/exchange", authority,
                          {{"X-Forwarded-For", xff}, {"Origin", origin},
                           {"Content-Type", "application/json"}, {"User-Agent", ua}},
                          "{\"id\":\"" + id + "\",\"verifier\":\"" + verifier + "\"}");
    };
    auto loopbackOrigin = "http://" + state.localHost;

    r = startEnroll();
    CHECK(r.status == 200);
    CHECK(jsonStringField(r.body, "url") == enrollTarget);
    CHECK(JsonDoc::parse(r.body).root().i64("expiresAt", 0) > accessNowSec());
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.root()["selfEnroll"].isObject());
        CHECK(sdoc.root()["selfEnroll"].boolean("active", false));
        CHECK(sdoc.root()["selfEnroll"].i64("expiresAt", 0) > accessNowSec());
    }
    ownerAllowed = false;
    CHECK(rawRequest(mainPort, "GET", "/enroll", state.localHost, {}).status == 403);
    ownerAllowed = true;
    r = rawRequest(mainPort, "GET", "/enroll", state.localHost, {});
    CHECK(r.status == 200);
    CHECK(r.body.find("Approve this browser") != std::string::npos);
    CHECK(headerValue(r, "Content-Security-Policy").find("form-action " + serveOrigin) !=
          std::string::npos);
    CHECK(rawRequest(mainPort, "GET", "/enroll", state.localHost,
                     {{"X-Forwarded-For", "100.64.0.9"}}).status == 403);
    CHECK(rawRequest(mainPort, "GET", "/enroll", "other.ts.net:443", {}).status == 403);

    CHECK(adminPost(mainPort, state, "/api/access/self-enroll/cancel").status == 200);
    CHECK(!JsonDoc::parse(adminGet(mainPort, state).body).root()["selfEnroll"].boolean("active", true));
    r = rawRequest(mainPort, "GET", "/enroll", state.localHost, {});
    CHECK(r.status == 200);
    CHECK(r.body.find("No enrollment is in progress") != std::string::npos);
    CHECK(armEnroll(kEnrollChallenge,
                    {{"Origin", loopbackOrigin}}).status == 409);

    CHECK(startEnroll().status == 200);
    CHECK(armEnroll(kEnrollChallenge,
                    {{"Origin", "https://wrong.test"}}).status == 403);
    CHECK(armEnroll(kEnrollChallenge, {}).status == 403);
    CHECK(armEnroll("bad", {{"Origin", loopbackOrigin}}).status == 400);
    r = rawRequest(mainPort, "POST", "/api/enroll/arm", state.localHost,
                   {{"Origin", loopbackOrigin}, {"X-TailRemote-Bootstrap", "1"},
                    {"Content-Type", "text/plain"}},
                   "{\"challenge\":\"" + std::string(kEnrollChallenge) + "\"}");
    CHECK(r.status == 400);
    r = rawRequest(mainPort, "POST", "/api/enroll/arm", state.localHost,
                   {{"Origin", loopbackOrigin}, {"X-TailRemote-Bootstrap", "1"},
                    {"Content-Type", "application/json"}, {"X-Forwarded-For", "100.64.0.9"}},
                   "{\"challenge\":\"" + std::string(kEnrollChallenge) + "\"}");
    CHECK(r.status == 403);
    r = armEnroll(kEnrollChallenge, {{"Origin", loopbackOrigin}});
    CHECK(r.status == 200);
    const std::string enrollId = jsonStringField(r.body, "id");
    CHECK(enrollId.size() == 32);
    for (char c : enrollId) {
        CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }
    CHECK(JsonDoc::parse(r.body).root().i64("expiresAt", 0) > accessNowSec());
    CHECK(armEnroll(kEnrollChallenge, {{"Origin", loopbackOrigin}}).status == 409);
    r = rawRequest(mainPort, "GET", "/enroll", state.localHost, {});
    CHECK(r.status == 200);
    CHECK(r.body.find("already in progress") != std::string::npos);

    // Self-source requests are denied without an approved device and never
    // create pending state; an unarmed/self exchange is rejected.
    r = rawRequest(mainPort, "GET", "/api/probe", authority, serveHeaders(selfIp));
    CHECK(r.status == 403);
    CHECK(headerValue(r, "Set-Cookie").empty());
    CHECK(JsonDoc::parse(adminGet(mainPort, state).body).root()["pending"].size() == 0);
    r = rawRequest(mainPort, "GET", "/api/access/claim", authority, serveHeaders(selfIp));
    CHECK(r.status == 403);
    CHECK(exchange(enrollId, std::string(64, 'f'), selfIp, "https://wrong.test").status == 403);
    CHECK(rawRequest(mainPort, "GET", "/api/access", authority, serveHeaders(selfIp)).status == 403);
    CHECK(rawRequest(mainPort, "GET", "/api/access", authority, serveHeaders(remoteIp)).status == 403);

    // Valid same-host exchange: self-source + Serve origin + armed enrollment.
    r = exchange(enrollId, kEnrollVerifier, selfIp, serveOrigin);
    CHECK(r.status == 302);
    CHECK(headerValue(r, "Location") == "/");
    const std::string selfCookie = headerValue(r, "Set-Cookie");
    CHECK(selfCookie.rfind("tr_device=", 0) == 0);
    CHECK(selfCookie.find("HttpOnly") != std::string::npos);
    CHECK(selfCookie.find("Secure") != std::string::npos);
    CHECK(selfCookie.find("SameSite=Lax") != std::string::npos);
    CHECK(selfCookie.find("Path=/") != std::string::npos);
    CHECK(selfCookie.find("Max-Age=31536000") != std::string::npos);
    const std::string selfToken = cookieValue(selfCookie, kAccessDeviceCookie);
    CHECK(selfToken.size() == kAccessTokenHexLen);
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.root()["pending"].size() == 0);
        CHECK(sdoc.root()["devices"].size() == 3);
        bool sawSelf = false;
        sdoc.root()["devices"].forEachArray([&](JsonVal d) {
            if (d.str("peer") == "this host" && !d.boolean("unattended", true) &&
                d.str("login").empty() && d.i64("lastSeen", 0) > 0 &&
                d.str("userAgent") == "enroll-agent" &&
                d.str("name").ends_with(" - this browser") && d.str("ip") == selfIp)
                sawSelf = true;
        });
        CHECK(sawSelf);
    }
    CHECK(rawRequest(directPort, "GET", "/api/probe", directHost,
                     {{"Cookie", "tr_device=" + selfToken}}).status == 200);
    r = rawRequest(mainPort, "GET", "/api/probe", authority,
                   serveHeaders(selfIp, "tr_device=" + selfToken));
    CHECK(r.status == 200 && r.body == "probe-ok");
    CHECK(rawRequest(mainPort, "GET", "/api/access/claim", authority,
                     serveHeaders(selfIp, "tr_device=" + selfToken)).status == 403);
    CHECK(rawRequest(mainPort, "GET", "/api/access", authority,
                     serveHeaders(selfIp, "tr_device=" + selfToken)).status == 403);
    CHECK(rawRequest(mainPort, "GET", "/T/A3K9M7", authority,
                     serveHeaders(selfIp, "tr_device=" + selfToken)).status == 404);

    // Exchange replay and wrong-verifier single-use behavior.
    CHECK(exchange(enrollId, kEnrollVerifier, selfIp, serveOrigin).status == 403);
    CHECK(startEnroll().status == 200);
    r = armEnroll(kEnrollChallenge, {{"Origin", loopbackOrigin}});
    CHECK(r.status == 200);
    const std::string enrollId2 = jsonStringField(r.body, "id");
    CHECK(exchange(enrollId2, std::string(64, 'f'), selfIp, serveOrigin).status == 403);
    CHECK(exchange(enrollId2, kEnrollVerifier, selfIp, serveOrigin).status == 403);

    // Self-enroll windows expire after the TTL: state reports it inactive,
    // /enroll reports no enrollment, arm/exchange refuse, and a fresh window
    // can be started afterwards.
    r = startEnroll();
    CHECK(r.status == 200);
    r = armEnroll(kEnrollChallenge, {{"Origin", loopbackOrigin}});
    CHECK(r.status == 200);
    const std::string expiredEnrollId = jsonStringField(r.body, "id");
    CHECK(expiredEnrollId.size() == 32);
    {
        std::lock_guard lock(state.access.mutex);
        state.access.enroll.expiresAt = accessNowSec() - 1;
    }
    CHECK(!JsonDoc::parse(adminGet(mainPort, state).body)
               .root()["selfEnroll"]
               .boolean("active", true));
    r = rawRequest(mainPort, "GET", "/enroll", state.localHost, {});
    CHECK(r.status == 200);
    CHECK(r.body.find("No enrollment is in progress") != std::string::npos);
    CHECK(armEnroll(kEnrollChallenge, {{"Origin", loopbackOrigin}}).status == 409);
    r = exchange(expiredEnrollId, kEnrollVerifier, selfIp, serveOrigin);
    CHECK(r.status == 403);
    CHECK(r.body.find("Enrollment failed or expired.") != std::string::npos);
    r = startEnroll();
    CHECK(r.status == 200);
    CHECK(JsonDoc::parse(r.body).root().i64("expiresAt", 0) > accessNowSec());
    CHECK(adminPost(mainPort, state, "/api/access/self-enroll/cancel").status == 200);

    // Remote Serve approval lifecycle and identity capture.
    r = rawRequest(mainPort, "GET", "/", authority,
                   {{"X-Forwarded-For", remoteIp}, {"Accept", "text/html"},
                    {"User-Agent", "serve-agent"},
                    {"Tailscale-User-Login", "alice@example.test"},
                    {"Tailscale-User-Name", "Alice"}});
    CHECK(r.status == 200);
    const std::string serveCookie = headerValue(r, "Set-Cookie");
    CHECK(serveCookie.rfind("tr_device=", 0) == 0);
    const std::string serveToken = cookieValue(serveCookie, kAccessDeviceCookie);
    CHECK(serveToken.size() == kAccessTokenHexLen);
    const std::string serveCode = extractPairingCode(r.body);
    CHECK(serveCode.size() == static_cast<size_t>(kAccessPairingCodeLen));
    std::string servePendingId;
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.root()["pending"].size() == 1);
        bool servePendingFieldsOk = false;
        sdoc.root()["pending"].forEachArray([&](JsonVal p) {
            servePendingId = p.str("id");
            servePendingFieldsOk =
                p.str("code") == serveCode && p.str("ip") == remoteIp &&
                p.str("peer") == remoteIp && p.str("login") == "alice@example.test" &&
                p.str("name") == "Alice" && p.str("userAgent") == "serve-agent";
        });
        CHECK(servePendingFieldsOk);
    }
    CHECK(!servePendingId.empty());
    r = rawRequest(mainPort, "GET", "/api/probe", authority,
                   serveHeaders(remoteIp, "tr_device=" + serveToken));
    CHECK(r.status == 401);
    CHECK(headerValue(r, "Set-Cookie").empty());
    CHECK(JsonDoc::parse(r.body).root().boolean("approvalRequired", false));
    r = rawRequest(mainPort, "GET", "/api/access/claim", authority,
                   serveHeaders(remoteIp, "tr_device=" + serveToken));
    CHECK(r.status == 200);
    JsonDoc serveClaim = JsonDoc::parse(r.body);
    CHECK(serveClaim.root().str("state") == "pending");
    CHECK(serveClaim.root().str("code") == serveCode);
    CHECK(rawRequest(mainPort, "GET", "/api/probe", authority,
                     serveHeaders(selfIp, "tr_device=" + serveToken)).status == 403);
    r = adminPost(mainPort, state, "/api/access/pending/" + servePendingId + "/approve");
    CHECK(r.status == 200);
    r = rawRequest(mainPort, "GET", "/api/probe", authority,
                   serveHeaders(remoteIp, "tr_device=" + serveToken));
    CHECK(r.status == 200 && r.body == "probe-ok");

    // Untrusted Serve callers and classification failures fail closed.
    CHECK(rawRequest(mainPort, "GET", "/api/probe", authority,
                     {{"X-Forwarded-For", "203.0.113.5"}}).status == 403);
    CHECK(rawRequest(mainPort, "GET", "/api/probe", authority,
                     {{"X-Forwarded-For", remoteIp},
                      {"Tailscale-Funnel-Request", "?1"}}).status == 403);
    CHECK(rawRequest(mainPort, "GET", "/api/probe", "other.ts.net:443",
                     {{"X-Forwarded-For", remoteIp}}).status == 403);
    proxyAllowed = false;
    CHECK(rawRequest(mainPort, "GET", "/api/probe", authority,
                     {{"X-Forwarded-For", remoteIp}}).status == 403);
    proxyAllowed = true;
    selfIpsOk = false;
    r = rawRequest(mainPort, "GET", "/api/probe", authority, serveHeaders(selfIp));
    CHECK(r.status == 403);
    CHECK(r.body.find("Unable to verify Tailscale Serve source.") != std::string::npos);
    selfIpsOk = true;

    // Serve-only enrollment paths are rejected off this host's loopback owner.
    CHECK(rawRequest(mainPort, "GET", "/enroll", authority,
                     {{"X-Forwarded-For", remoteIp}}).status == 403);
    CHECK(rawRequest(mainPort, "POST", "/api/enroll/arm", authority,
                     {{"X-Forwarded-For", remoteIp}, {"Origin", loopbackOrigin},
                      {"X-TailRemote-Bootstrap", "1"}, {"Content-Type", "application/json"}},
                     "{\"challenge\":\"" + std::string(kEnrollChallenge) + "\"}").status == 403);
    CHECK(rawRequest(directPort, "GET", "/enroll", directHost,
                     {{"Cookie", "tr_device=" + unattendedToken}}).status == 403);
    CHECK(rawRequest(directPort, "POST", "/api/enroll/exchange", directHost,
                     {{"Cookie", "tr_device=" + unattendedToken}, {"Origin", directOrigin},
                      {"Content-Type", "application/json"}}, "{}").status == 403);

    // Invalid arm/exchange attempts are rate limited (10 per 60 seconds).
    CHECK(adminPost(mainPort, state, "/api/access/self-enroll/cancel").status == 200);
    bool armLimited = false;
    for (int i = 0; i < 15; ++i) {
        r = armEnroll(kEnrollChallenge, {{"Origin", loopbackOrigin}});
        if (r.status == 429) {
            armLimited = true;
            break;
        }
        CHECK(r.status == 409);
    }
    CHECK(armLimited);
    bool exchangeLimited = false;
    for (int i = 0; i < 15; ++i) {
        r = exchange(std::string(32, 'a'), kEnrollVerifier, selfIp, serveOrigin);
        if (r.status == 429) {
            exchangeLimited = true;
            break;
        }
        CHECK(r.status == 403);
    }
    CHECK(exchangeLimited);

    // 10. Device limit (64) rejects unattended add without consuming a slot.
    {
        std::lock_guard lock(state.access.mutex);
        for (int i = 0; i < kAccessMaxDevices; ++i) {
            auto& d = state.access.devices[i];
            d = AccessDevice{};
            d.active = true;
            d.id = "limit-device-" + std::to_string(i);
            d.tokenHash = std::string(kAccessHashLen, 'b');
            d.name = "limit";
        }
    }
    r = adminPostJson(mainPort, state, "/api/access/devices",
                      "{\"label\":\"Over limit\",\"unattended\":true}");
    CHECK(r.status == 409);
    CHECK(r.body.find("Device limit reached.") != std::string::npos);
    CHECK(headerValue(r, "Set-Cookie").empty());
    {
        JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
        CHECK(sdoc.root()["devices"].size() == kAccessMaxDevices);
    }

    // 11. Registry breadth: valid JSON with an invalid schema, oversized files,
    //     and a pre-upgrade fixture whose approved cookie survives reload.
    {
        auto noDevices = [&]() {
            JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
            return sdoc.isObject() && sdoc.root()["devices"].size() == 0;
        };
        accessShutdown(state);

        // Valid JSON object whose devices field has the wrong type: nothing is
        // trusted, but the registry itself is treated as empty rather than an
        // unreadable file.
        CHECK(settings::writePrivateFileAtomic(
            state.accessFile, "{\"version\":1,\"devices\":{\"id\":\"x\"}}", nullptr));
        CHECK(accessInit(state));
        CHECK(noDevices());

        // A JSON array at the root is not a registry object and fails closed.
        CHECK(settings::writePrivateFileAtomic(state.accessFile, "[]", nullptr));
        CHECK(!accessInit(state));
        CHECK(noDevices());

        // Valid schema with malformed rows: non-object rows, ids with unsafe
        // characters or over the 64-character cap, bad hashes, and duplicate
        // ids are skipped; an overlong unattended label falls back to the
        // bounded display label and unattended records drop any login. Both
        // well-formed rows load.
        const std::string validHash(kAccessHashLen, 'c');
        {
            auto doc = MutJsonDoc::object();
            auto root = doc.root();
            root.set("version", 1);
            auto arr = root.addArr("devices");
            arr.push(42);
            auto badId = arr.pushObj();
            badId.set("id", "bad/id").set("tokenHash", validHash);
            auto longId = arr.pushObj();
            longId.set("id", std::string(65, 'a')).set("tokenHash", validHash);
            auto badHash = arr.pushObj();
            badHash.set("id", "schema-bad-hash").set("tokenHash", "xyz");
            auto good = arr.pushObj();
            good.set("id", "schema-device-1")
                .set("tokenHash", validHash)
                .set("unattended", true)
                .set("name", "Fixture Device")
                .set("login", "legacy-login");
            auto dup = arr.pushObj();
            dup.set("id", "schema-device-1").set("tokenHash", validHash);
            auto longLabel = arr.pushObj();
            longLabel.set("id", "schema-device-2")
                .set("tokenHash", validHash)
                .set("unattended", true)
                .set("name", std::string(200, 'x'));
            CHECK(settings::writePrivateFileAtomic(state.accessFile, doc.dump(), nullptr));
        }
        CHECK(accessInit(state));
        {
            JsonDoc sdoc = JsonDoc::parse(adminGet(mainPort, state).body);
            CHECK(sdoc.isObject());
            auto devices = sdoc.root()["devices"];
            CHECK(devices.size() == 2);
            bool sawGood = false, sawLong = false;
            devices.forEachArray([&](JsonVal d) {
                if (d.str("id") == "schema-device-1") {
                    sawGood = d.boolean("unattended", false) && d.str("login").empty() &&
                              d.str("name") == "Fixture Device";
                }
                if (d.str("id") == "schema-device-2") {
                    sawLong = d.str("name") == std::string(128, 'x');
                }
            });
            CHECK(sawGood);
            CHECK(sawLong);
        }

        // Oversized access.json (larger than kAccessFileMaxBytes) fails closed.
        {
            std::string oversized = "{\"version\":1,\"devices\":[]";
            oversized.append(600 * 1024, ' ');
            oversized += "}";
            CHECK(oversized.size() > kAccessFileMaxBytes);
            CHECK(settings::writePrivateFileAtomic(state.accessFile, oversized, nullptr));
        }
        CHECK(!accessInit(state));
        CHECK(noDevices());

        // Pre-upgrade fixture: a hand-written access.json from before this
        // build (same on-disk schema) authenticates an approved tr_device
        // cookie across accessInit/accessShutdown reloads. The retired legacy
        // Direct token is still rejected, and the legacy settings token field
        // is discarded by the Direct config parser.
        const std::string legacyToken(64, 'd');
        const std::string legacyHash = tls::Identity::sha256Hex(
            reinterpret_cast<const unsigned char*>(legacyToken.data()), legacyToken.size());
        CHECK(legacyHash.size() == kAccessHashLen);
        {
            auto doc = MutJsonDoc::object();
            auto root = doc.root();
            root.set("version", 1);
            auto arr = root.addArr("devices");
            auto row = arr.pushObj();
            row.set("id", "pre-upgrade-device")
                .set("tokenHash", legacyHash)
                .set("login", "old-user")
                .set("name", "Pre-upgrade device")
                .set("peer", "old-peer")
                .set("ip", "192.0.2.44")
                .set("userAgent", "old-agent")
                .set("createdAt", static_cast<int64_t>(1700000000))
                .set("lastSeen", static_cast<int64_t>(1700000100));
            CHECK(settings::writePrivateFileAtomic(state.accessFile, doc.dump(), nullptr));
        }
        CHECK(accessInit(state));
        r = rawRequest(directPort, "GET", "/api/probe", directHost,
                       {{"Cookie", "tr_device=" + legacyToken}});
        CHECK(r.status == 200 && r.body == "probe-ok");
        CHECK(rawRequest(directPort, "GET", "/api/probe", directHost,
                         {{"Cookie", "tr_direct=A3K9M7"}}).status == 401);
        accessShutdown(state);
        CHECK(accessInit(state));
        r = rawRequest(directPort, "GET", "/api/probe", directHost,
                       {{"Cookie", "tr_device=" + legacyToken}});
        CHECK(r.status == 200 && r.body == "probe-ok");
        CHECK(rawRequest(directPort, "GET", "/api/probe", directHost,
                         {{"Cookie", "tr_direct=A3K9M7"}}).status == 401);

        {
            JsonDoc settingsDoc = JsonDoc::parse(
                "{\"directNetwork\":{\"enabled\":true,\"port\":7444,\"token\":\"A3K9M7\"}}");
            CHECK(settingsDoc.isObject());
            CHECK(settingsDoc.root()["directNetwork"].str("token") == "A3K9M7");
            DirectConfig legacyCfg = parseDirectConfig(settingsDoc.root(), true);
            CHECK(legacyCfg.enabled);
            CHECK(legacyCfg.port == 7444);
            auto statusDoc = directStatusDoc(legacyCfg, {}, legacyHash);
            const std::string statusText = statusDoc.dump();
            CHECK(statusText.find("token") == std::string::npos);
            CHECK(statusText.find("shareUrl") == std::string::npos);
            CHECK(statusText.find("qrUrl") == std::string::npos);
            CHECK(statusDoc.root().view().boolean("approvalRequired", false));
        }
    }

    mainRun.srv.stop();
    directRun.srv.stop();
    mainRun.thread.join();
    directRun.thread.join();
    std::puts("test_host_access: PASS");
    (void)fs::removePath(testDir);
    return 0;
}
