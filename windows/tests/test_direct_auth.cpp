#include "TestHttp.h"
#include "TestAdmin.h"
#include "HostInternal.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <wincrypt.h>
#include <winhttp.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

using namespace tv;
using namespace tv::host_detail;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 1; } } while (0)

namespace {
bool addHeader(std::vector<std::pair<std::string, std::string>>& headers, const std::string& name,
               const std::string& value) {
    if (value.empty()) return false;
    headers.emplace_back(name, value);
    return true;
}

struct PlainListener {
    http::Server server;
    int port = server.bind_to_any_port("127.0.0.1");
    std::string host = "127.0.0.1:" + std::to_string(port);
    std::thread worker;
    void start() { worker = std::thread([&] { server.listen_after_bind(); }); }
    ~PlainListener() {
        server.stop();
        if (worker.joinable()) worker.join();
    }
};

struct TlsListener {
    http::Server server;
    int port = server.bind_to_any_port("127.0.0.1");
    std::string host = "127.0.0.1:" + std::to_string(port);
    std::thread worker;
    void start() { worker = std::thread([&] { server.listen_after_bind(); }); }
    ~TlsListener() {
        server.stop();
        if (worker.joinable()) worker.join();
    }
    HttpReply send(const std::string& method, const std::string& path, const std::string& body = {},
                   const std::string& cookie = {}, bool origin = true,
                   const std::vector<std::pair<std::string, std::string>>& extra = {}) {
        std::vector<std::pair<std::string, std::string>> headers;
        if (origin) addHeader(headers, "Origin", "https://" + host);
        if (!cookie.empty()) addHeader(headers, "Cookie", cookie);
        for (const auto& [name, value] : extra) addHeader(headers, name, value);
        return tlsRequest(port, method, path, host, headers, body);
    }
};

struct PairReply {
    HttpReply reply;
    std::string request;
    std::string code;
};

PairReply startPair(TlsListener& lan, const std::string& name, const std::string& platform) {
    PairReply out;
    out.reply = lan.send("POST", "/api/pair-request",
                         "{\"name\":\"" + name + "\",\"platform\":\"" + platform + "\"}");
    if (out.reply.status == 202) {
        auto doc = JsonDoc::parse(out.reply.body);
        if (doc) {
            out.request = doc.root().str("request");
            out.code = doc.root().str("code");
        }
    }
    return out;
}

bool isCode(const std::string& code) {
    if (code.size() != 6) return false;
    for (char c : code) {
        if (c < 'A' || c > 'Z' || c == 'I' || c == 'O') return false;
    }
    return true;
}

bool isHex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

std::string cookieValue(const std::string& setCookie) {
    const std::string prefix = "tr_sess=";
    if (setCookie.rfind(prefix, 0) != 0) return {};
    const auto end = setCookie.find(';', prefix.size());
    return setCookie.substr(prefix.size(), end == std::string::npos ? std::string::npos : end - prefix.size());
}

std::string pinFromCertificate(int port, bool& ok) {
    ok = false;
    std::string pin;
    auto session = WinHttpOpen(L"TLS contract", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!session) return {};
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
    auto connection = WinHttpConnect(session, L"127.0.0.1", INTERNET_PORT(port), 0);
    auto request = connection ? WinHttpOpenRequest(connection, L"GET", L"/api/auth-info", nullptr, nullptr,
                                                   nullptr, WINHTTP_FLAG_SECURE)
                              : nullptr;
    if (request) {
        DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                      SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    }
    PCCERT_CONTEXT cert = nullptr;
    bool sent = request && WinHttpSendRequest(request, nullptr, 0, nullptr, 0, 0, 0) &&
                WinHttpReceiveResponse(request, nullptr);
    DWORD length = sizeof(cert);
    if (sent && WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &length) && cert) {
        BYTE bytes[32];
        length = sizeof(bytes);
        if (CryptHashPublicKeyInfo(0, CALG_SHA_256, 0, X509_ASN_ENCODING,
                                   &cert->pCertInfo->SubjectPublicKeyInfo, bytes, &length)) {
            char key[45];
            length = sizeof(key);
            if (CryptBinaryToStringA(bytes, sizeof(bytes), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, key,
                                     &length)) {
                pin.assign(key, 43);
                std::replace(pin.begin(), pin.end(), '+', '-');
                std::replace(pin.begin(), pin.end(), '/', '_');
                ok = true;
            }
        }
    }
    if (cert) CertFreeCertificateContext(cert);
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return pin;
}

std::string offer() {
    auto doc = MutJsonDoc::object();
    doc.root().set("displayID", "screen").set("fps", 30).set("clientId", "viewer").set("sdp",
        "v=0\r\no=- 123456789 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 104\r\nc=IN IP4 0.0.0.0\r\n"
        "a=ice-ufrag:remufrag\r\na=ice-pwd:remotepassword1234567890\r\n"
        "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
        "a=setup:actpass\r\na=mid:0\r\na=recvonly\r\na=rtcp-mux\r\na=rtpmap:104 H264/90000\r\n"
        "a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640032\r\n");
    return doc.dump();
}
} // namespace

int main() {
    wchar_t temp[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(temp), temp) > 0);
    const std::wstring dir = fs::join(temp, L"tr-direct-auth-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removePath(dir);
    CHECK(fs::createDirectories(dir));
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { (void)fs::removePath(dir); }
    } cleanup{dir};

    HostState state;
    TlsListener lan;
    CHECK(lan.port > 0);
    state.test = true;
    state.net.authority = "host.ts.net:7443";
    state.net.selfIps = {"100.64.0.10"};
    TailnetPeer viewer;
    viewer.id = "viewer";
    viewer.name = "Viewer";
    viewer.dns = "viewer.ts.net";
    viewer.ips = {"100.64.0.11"};
    state.net.peers.push_back(viewer);
    state.tailscaleProxyVerifier = [](int, int) { return true; };
    state.local = [](const Req& r) { return r.channel == http::Channel::AdminSocket; };
    state.directCfg.enabled = true;
    state.directCfg.deviceId = "0123456789abcdef0123456789abcdef";
    state.available = [] {
        Display d{};
        d.id = "screen";
        d.bounds = {0, 0, 640, 480};
        return std::vector<Display>{d};
    };
    (void)state.auth.load(dir);
    http::DirectTlsNames names;
    names.dnsNames = {"localhost"};
    names.ipAddresses = {"127.0.0.1"};
    state.directCfg.hostKey = state.auth.tls.load(fs::join(dir, L"direct.key"), names);
    CHECK(state.directCfg.hostKey.size() == 43);

    AdminServerFixture localAdminFixture(L"directauth", [&](http::Server& srv) {
        registerAccessRoutes(srv, state);
        registerPairPromptRoute(srv, state);
    });
    CHECK(localAdminFixture.started);
    registerAuthRoutes(lan.server, state, AuthTransport::Direct);
    registerSessionRoutes(lan.server, true, state);
    lan.server.Get("/api/probe", [](const Req&, Res& res) {
        res.set_content("probe-ok", "text/plain");
        res.set_header("Cache-Control", "no-store");
    });

    // A second transport-neutral state exercises Serve's approval gate and session
    // candidate handling without invoking the desktop wake/update side effects.
    HostState serveState;
    PlainListener serve;
    CHECK(serve.port > 0);
    serveState.test = true;
    serveState.net.authority = state.net.authority;
    serveState.net.selfIps = {"100.64.0.10"};
    serveState.directCfg.deviceId = "fedcba9876543210fedcba9876543210";
    serveState.available = state.available;
    const std::wstring serveDir = fs::join(dir, L"serve");
    CHECK(fs::createDirectories(serveDir));
    (void)serveState.auth.load(serveDir);
    serveState.local = [](const Req& r) { return r.channel == http::Channel::AdminSocket; };
    registerAuthRoutes(serve.server, serveState, AuthTransport::Serve);
    registerSessionRoutes(serve.server, false, serveState);
    serve.server.Get("/api/probe", [](const Req&, Res& res) {
        res.set_content("probe-ok", "text/plain");
        res.set_header("Cache-Control", "no-store");
    });
    AdminServerFixture serveAdminFixture(L"serveauth", [&](http::Server& srv) {
        registerAccessRoutes(srv, serveState);
    });
    CHECK(serveAdminFixture.started);
    serve.server.set_pre_routing_handler([&](Req& r, Res& res) {
        using enum http::Server::HandlerResponse;
        if (serveState.local(r)) return Unhandled;
        if (authGateRequest(serveState, r, res, AuthTransport::Serve)) return Handled;
        return Unhandled;
    });
    lan.start();
    serve.start();

    auto localAdmin = [&](const std::string& method, const std::string& path,
                          const std::string& body = {}, bool = true) {
        std::vector<std::pair<std::string, std::string>> headers{
            {"Host", "evil.example"},
            {"Origin", "https://evil.example"},
            {"X-TailRemote-Local", "deadbeef"},
            {"Content-Type", "application/json"},
        };
        return localAdminFixture.request(method, path, headers, body);
    };
    auto serveSend = [&](const std::string& method, const std::string& path,
                         const std::string& body = {}, const std::string& cookie = {},
                         bool origin = true,
                         const std::vector<std::pair<std::string, std::string>>& extra = {}) {
        std::vector<std::pair<std::string, std::string>> headers;
        addHeader(headers, "X-Forwarded-For", "100.64.0.11");
        if (origin) addHeader(headers, "Origin", "https://" + serveState.net.authority);
        if (!cookie.empty()) addHeader(headers, "Cookie", cookie);
        for (const auto& [name, value] : extra) addHeader(headers, name, value);
        if (!body.empty()) addHeader(headers, "Content-Type", "application/json");
        return rawRequest(serve.port, method, path, serveState.net.authority, headers, body);
    };
    auto serveAdmin = [&](const std::string& method, const std::string& path,
                          const std::string& body = {}) {
        std::vector<std::pair<std::string, std::string>> headers{
            {"Host", "evil.example"},
            {"Origin", "https://evil.example"},
            {"X-TailRemote-Local", "deadbeef"},
            {"Content-Type", "application/json"},
        };
        return serveAdminFixture.request(method, path, headers, body);
    };
    auto withSession = [](const std::string& sid, const std::string& token) {
        std::vector<std::pair<std::string, std::string>> headers;
        if (!sid.empty()) headers.emplace_back("X-TailRemote-Session", sid);
        if (!token.empty()) headers.emplace_back("X-TailRemote-Session-Token", token);
        return headers;
    };

    // 1. Direct is HTTPS-only, advertises approval + credential (never code), and pins hostKey.
    auto plain = rawRequest(lan.port, "GET", "/api/auth-info", lan.host);
    CHECK(plain.status == 403);
    CHECK(plain.body.find("HTTPS required.") != std::string::npos);
    auto info = lan.send("GET", "/api/auth-info");
    CHECK(info.status == 200);
    auto infoDoc = JsonDoc::parse(info.body);
    CHECK(infoDoc && infoDoc.root().str("deviceId") == state.directCfg.deviceId);
    std::vector<std::string> methods;
    infoDoc.root()["methods"].forEachArray([&](JsonVal m) { methods.push_back(m.str()); });
    CHECK(methods.size() == 2);
    CHECK(std::find(methods.begin(), methods.end(), "approval") != methods.end());
    CHECK(std::find(methods.begin(), methods.end(), "credential") != methods.end());
    CHECK(std::find(methods.begin(), methods.end(), "code") == methods.end());
    bool pinOk = false;
    auto certPin = pinFromCertificate(lan.port, pinOk);
    CHECK(pinOk && certPin == infoDoc.root().str("hostKey"));

    auto serveInfo = serveSend("GET", "/api/auth-info");
    CHECK(serveInfo.status == 200);
    auto serveInfoDoc = JsonDoc::parse(serveInfo.body);
    CHECK(serveInfoDoc && serveInfoDoc.root().str("deviceId") == serveState.directCfg.deviceId);
    CHECK(!serveInfoDoc.root().contains("hostKey"));

    // 2. Persistent approval on Direct: pair-request -> local admin approve -> cookie + credential.
    auto pair1 = startPair(lan, "Tablet", "Windows");
    CHECK(pair1.reply.status == 202);
    CHECK(isHex64(pair1.request));
    CHECK(isCode(pair1.code));
    {
        auto pending = localAdmin("GET", "/api/access");
        CHECK(pending.status == 200);
        auto doc = JsonDoc::parse(pending.body);
        CHECK(doc && doc.root()["pending"].size() == 1);
    }
    auto prompt = localAdmin("POST", "/api/pair-prompt", "{\"pid\":1}");
    CHECK(prompt.status == 200);
    auto promptDoc = JsonDoc::parse(prompt.body);
    CHECK(promptDoc && promptDoc.root().str("code") == pair1.code);
    CHECK(promptDoc.root().boolean("allowApprove", false));
    auto pendingResult = lan.send("POST", "/api/pair-result", pair1.reply.body);
    CHECK(pendingResult.status == 202);
    auto approved = localAdmin("POST", "/api/access/pending/" + pair1.request + "/approve", "{}");
    CHECK(approved.status == 200);
    auto approvedDoc = JsonDoc::parse(approved.body);
    CHECK(approvedDoc && approvedDoc.root().boolean("ok", false));
    const std::string deviceId = approvedDoc.root().str("deviceId");
    CHECK(isHex64(deviceId));
    auto persistResult = lan.send("POST", "/api/pair-result", pair1.reply.body);
    CHECK(persistResult.status == 200);
    auto persistDoc = JsonDoc::parse(persistResult.body);
    CHECK(persistDoc && persistDoc.root().boolean("ok", false));
    CHECK(!persistDoc.root().contains("scope"));
    const std::string credential = persistDoc.root().str("credential");
    CHECK(persistDoc.root().str("credentialId") == deviceId);
    CHECK(isHex64(credential));
    const std::string setCookie = headerValue(persistResult, "Set-Cookie");
    const std::string cookiePersist = sessionCookie(persistResult);
    CHECK(cookiePersist.rfind("tr_sess=", 0) == 0);
    const std::string persistValue = cookieValue(setCookie);
    CHECK(isHex64(persistValue));
    CHECK(setCookie.find("; Path=/") != std::string::npos);
    CHECK(setCookie.find("; HttpOnly") != std::string::npos);
    CHECK(setCookie.find("; SameSite=Strict") != std::string::npos);
    CHECK(setCookie.find("; Secure") != std::string::npos);
    CHECK(setCookie.find("; Max-Age=31536000") != std::string::npos);
    CHECK(persistValue != credential);

    // 3. Unauthenticated API calls are rejected with the approval gate, old links are gone, code login is gone.
    auto unauth = lan.send("GET", "/api/probe");
    CHECK(unauth.status == 401);
    auto unauthDoc = JsonDoc::parse(unauth.body);
    CHECK(unauthDoc && unauthDoc.root().boolean("authRequired", false));
    CHECK(unauthDoc.root().boolean("approvalRequired", false));
    CHECK(headerValue(unauth, "Cache-Control") == "no-store");
    auto authed = lan.send("GET", "/api/probe", {}, cookiePersist);
    CHECK(authed.status == 200);
    // /api/control-state is retired: Windows remote is 401 unauthenticated, 404 authenticated.
    CHECK(lan.send("GET", "/api/control-state").status == 401);
    CHECK(lan.send("GET", "/api/control-state", {}, cookiePersist).status == 404);
    auto probe = lan.send("GET", "/api/probe", {}, cookiePersist);
    CHECK(probe.status == 200 && probe.body == "probe-ok");
    CHECK(lan.send("GET", "/api/probe").status == 401);
    CHECK(lan.send("GET", "/T/" + pair1.code, {}, cookiePersist).status == 404);
    CHECK(lan.send("GET", "/t/" + pair1.code, {}, cookiePersist).status == 404);
    CHECK(lan.send("GET", "/T/" + pair1.code).status == 404);
    auto codeLogin = lan.send("POST", "/api/auth",
                              "{\"method\":\"code\",\"code\":\"" + pair1.code + "\"}");
    CHECK(codeLogin.status == 400);
    auto credentialLogin = lan.send(
        "POST", "/api/auth",
        "{\"method\":\"credential\",\"id\":\"" + deviceId + "\",\"credential\":\"" + credential + "\"}");
    CHECK(credentialLogin.status == 200);
    const std::string credentialCookie = sessionCookie(credentialLogin);
    CHECK(credentialCookie.rfind("tr_sess=", 0) == 0);
    CHECK(credentialCookie != cookiePersist);
    CHECK(headerValue(credentialLogin, "Set-Cookie").find("; Secure") != std::string::npos);
    CHECK(lan.send("GET", "/api/probe", {}, credentialCookie).status == 200);

    // 4. Approval bodies are empty objects only; legacy scope fields and empty,
    // non-object or unknown-field bodies are rejected without changing pending.
    auto pair2 = startPair(lan, "Browser <b>", "web");
    CHECK(pair2.reply.status == 202);
    const size_t devicesBefore = state.auth.trusted.size();
    for (const char* scope : {"once", "persistent"}) {
        auto rejected = localAdmin("POST", "/api/access/pending/" + pair2.request + "/approve",
                                   std::string("{\"scope\":\"") + scope + "\"}");
        CHECK(rejected.status == 400);
        auto rejectedDoc = JsonDoc::parse(rejected.body);
        CHECK(rejectedDoc && rejectedDoc.root().str("error") == "Invalid approval request.");
    }
    for (const char* badBody : {"", "[]", "{\"unexpected\":true}"}) {
        auto rejected = localAdmin("POST", "/api/access/pending/" + pair2.request + "/approve",
                                   badBody);
        CHECK(rejected.status == 400);
        auto rejectedDoc = JsonDoc::parse(rejected.body);
        CHECK(rejectedDoc && rejectedDoc.root().str("error") == "Invalid approval request.");
    }
    CHECK(state.auth.trusted.size() == devicesBefore);
    auto stillPending = lan.send("POST", "/api/pair-result", pair2.reply.body);
    CHECK(stillPending.status == 202);

    // The tray prompt accepts only persistent/deny/unavailable decisions.
    auto prompt2 = localAdmin("POST", "/api/pair-prompt", "{\"pid\":1}");
    CHECK(prompt2.status == 200);
    auto prompt2Doc = JsonDoc::parse(prompt2.body);
    CHECK(prompt2Doc && prompt2Doc.root().boolean("allowApprove", false));
    auto rejectedDecision = localAdmin("POST", "/api/pair-prompt",
                                       "{\"pid\":1,\"request\":\"" + pair2.request +
                                       "\",\"decision\":\"once\"}");
    CHECK(rejectedDecision.status == 400);
    auto rejectedDecisionDoc = JsonDoc::parse(rejectedDecision.body);
    CHECK(rejectedDecisionDoc && rejectedDecisionDoc.root().str("error") == "Invalid decision.");
    CHECK(lan.send("POST", "/api/pair-result", pair2.reply.body).status == 202);

    // The valid empty body approves persistently with a persistent cookie and
    // no scope or credential fields for a browser client.
    auto pair2Approved = localAdmin("POST", "/api/access/pending/" + pair2.request + "/approve",
                                   "{}");
    CHECK(pair2Approved.status == 200);
    auto pair2ApprovedDoc = JsonDoc::parse(pair2Approved.body);
    CHECK(pair2ApprovedDoc && pair2ApprovedDoc.root().boolean("ok", false));
    CHECK(!pair2ApprovedDoc.root().contains("scope"));
    const std::string pair2DeviceId = pair2ApprovedDoc.root().str("deviceId");
    CHECK(isHex64(pair2DeviceId));
    auto pair2Result = lan.send("POST", "/api/pair-result", pair2.reply.body);
    CHECK(pair2Result.status == 200);
    auto pair2Doc = JsonDoc::parse(pair2Result.body);
    CHECK(pair2Doc && pair2Doc.root().boolean("ok", false));
    CHECK(!pair2Doc.root().contains("scope") && !pair2Doc.root().contains("credential") &&
          !pair2Doc.root().contains("credentialId"));
    const std::string pair2SetCookie = headerValue(pair2Result, "Set-Cookie");
    CHECK(pair2SetCookie.find("; Max-Age=31536000") != std::string::npos);
    const std::string pair2Cookie = sessionCookie(pair2Result);
    CHECK(lan.send("GET", "/api/probe", {}, pair2Cookie).status == 200);
    CHECK(localAdmin("POST", "/api/access/devices/" + pair2DeviceId + "/revoke", "{}").status == 200);
    CHECK(lan.send("GET", "/api/probe", {}, pair2Cookie).status == 401);

    // 5. Persistent grants are not bound to one session: repeated offers and
    // session teardown keep the grant usable while session ownership isolates grants.
    const auto interfaces = listDirectInterfaces();
    if (!interfaces.empty()) {
        const auto body = offer();
        auto firstOffer = lan.send("POST", "/api/offer", body, cookiePersist);
        CHECK(firstOffer.status == 200);
        CHECK(headerValue(firstOffer, "Cache-Control") == "no-store");
        auto firstOfferDoc = JsonDoc::parse(firstOffer.body);
        CHECK(firstOfferDoc);
        const std::string firstSid = firstOfferDoc.root().str("sessionID");
        const std::string firstToken = firstOfferDoc.root().str("sessionToken");
        CHECK(isHex64(firstToken));
        CHECK(firstToken != firstSid);
        const std::string firstSession = "/api/sessions/" + firstSid;

        auto repeatOffer = lan.send("POST", "/api/offer", body, cookiePersist);
        CHECK(repeatOffer.status == 200);
        auto repeatOfferDoc = JsonDoc::parse(repeatOffer.body);
        CHECK(repeatOfferDoc);
        const std::string repeatSid = repeatOfferDoc.root().str("sessionID");
        const std::string repeatToken = repeatOfferDoc.root().str("sessionToken");
        CHECK(isHex64(repeatToken) && repeatToken != firstToken);
        const std::string repeatSession = "/api/sessions/" + repeatSid;
        CHECK(repeatSession != firstSession);

        auto credentialOffer = lan.send("POST", "/api/offer", body, credentialCookie);
        CHECK(credentialOffer.status == 200);
        auto credentialOfferDoc = JsonDoc::parse(credentialOffer.body);
        CHECK(credentialOfferDoc);
        const std::string credentialSid = credentialOfferDoc.root().str("sessionID");
        const std::string credentialToken = credentialOfferDoc.root().str("sessionToken");
        CHECK(isHex64(credentialToken) && credentialToken != firstToken && credentialToken != repeatToken);
        const std::string credentialSession =
            "/api/sessions/" + credentialSid;

        // Old viewers (missing/partial token headers) must reload.
        auto oldStats = lan.send("GET", firstSession + "/stats", {}, cookiePersist);
        CHECK(oldStats.status == 403);
        auto oldStatsDoc = JsonDoc::parse(oldStats.body);
        CHECK(oldStatsDoc && oldStatsDoc.root().str("code") == "viewer-reload-required");
        auto partialStats = lan.send("GET", firstSession + "/stats", {}, cookiePersist, true,
                                     withSession(firstSid, {}));
        CHECK(partialStats.status == 403);
        // A grant cannot delete or inspect another grant's session, even with a valid token.
        auto crossDelete = lan.send("DELETE", credentialSession, {}, cookiePersist, true,
                                    withSession(credentialSid, credentialToken));
        CHECK(crossDelete.status == 403);
        auto crossDeleteDoc = JsonDoc::parse(crossDelete.body);
        CHECK(crossDeleteDoc && crossDeleteDoc.root().str("code") == "viewer-reload-required");
        auto crossStats = lan.send("GET", firstSession + "/stats", {}, credentialCookie, true,
                                   withSession(firstSid, firstToken));
        CHECK(crossStats.status == 403);
        // The session header id must match the path id and the session token.
        auto mismatchedPath = lan.send("GET", credentialSession + "/stats", {}, cookiePersist, true,
                                       withSession(firstSid, firstToken));
        CHECK(mismatchedPath.status == 403);
        auto mismatchedToken = lan.send("GET", firstSession + "/stats", {}, cookiePersist, true,
                                        withSession(firstSid, repeatToken));
        CHECK(mismatchedToken.status == 403);
        auto mismatchedTokenDoc = JsonDoc::parse(mismatchedToken.body);
        CHECK(mismatchedTokenDoc && mismatchedTokenDoc.root().str("code") == "viewer-reload-required");
        CHECK(lan.send("GET", credentialSession + "/stats", {}, credentialCookie, true,
                       withSession(credentialSid, credentialToken)).status == 200);
        CHECK(lan.send("GET", firstSession + "/stats", {}, cookiePersist, true,
                       withSession(firstSid, firstToken)).status == 200);

        // Closing a session does not end its persistent grant.
        CHECK(lan.send("DELETE", credentialSession, {}, credentialCookie, true,
                       withSession(credentialSid, credentialToken)).status == 200);
        auto staleToken = lan.send("GET", credentialSession + "/stats", {}, credentialCookie, true,
                                   withSession(credentialSid, credentialToken));
        CHECK(staleToken.status == 403);
        CHECK(lan.send("GET", "/api/probe", {}, credentialCookie).status == 200);
        auto reoffer = lan.send("POST", "/api/offer", body, credentialCookie);
        CHECK(reoffer.status == 200);
        auto reofferDoc = JsonDoc::parse(reoffer.body);
        CHECK(reofferDoc);
        const std::string reofferSid = reofferDoc.root().str("sessionID");
        const std::string reofferToken = reofferDoc.root().str("sessionToken");
        CHECK(isHex64(reofferToken) && reofferToken != credentialToken);
        const std::string reofferSession = "/api/sessions/" + reofferSid;
        CHECK(lan.send("DELETE", reofferSession, {}, credentialCookie, true,
                       withSession(reofferSid, reofferToken)).status == 200);
        CHECK(lan.send("DELETE", repeatSession, {}, cookiePersist, true,
                       withSession(repeatSid, repeatToken)).status == 200);
        CHECK(lan.send("GET", "/api/probe", {}, cookiePersist).status == 200);
    } else {
        std::fprintf(stderr, "SKIP: no non-loopback interface for Direct offer checks\n");
    }

    // 6. Pending queue cap (4 per transport+IP, 10 creations/min) and deny tombstone.
    auto pairA = startPair(lan, "A", "web");
    auto pairB = startPair(lan, "B", "web");
    auto pairC = startPair(lan, "C", "web");
    auto pairD = startPair(lan, "D", "web");
    CHECK(pairA.reply.status == 202 && pairB.reply.status == 202 && pairC.reply.status == 202 &&
          pairD.reply.status == 202);
    auto pairE = startPair(lan, "E", "web");
    CHECK(pairE.reply.status == 429);
    CHECK(!headerValue(pairE.reply, "Retry-After").empty());
    auto pendingA = lan.send("POST", "/api/pair-result", pairA.reply.body);
    CHECK(pendingA.status == 202);
    auto denied = localAdmin("POST", "/api/access/pending/" + pairA.request + "/deny", "{}");
    CHECK(denied.status == 200);
    auto deniedResult = lan.send("POST", "/api/pair-result", pairA.reply.body);
    CHECK(deniedResult.status == 403);
    auto deniedDoc = JsonDoc::parse(deniedResult.body);
    CHECK(deniedDoc && deniedDoc.root().boolean("denied", false));
    auto deniedAgain = startPair(lan, "Blocked", "web");
    CHECK(deniedAgain.reply.status == 403);
    CHECK(lan.send("GET", "/api/probe", {}, cookiePersist).status == 200);
    auto deniedApi = lan.send("GET", "/api/probe");
    CHECK(deniedApi.status == 403);
    auto deniedApiDoc = JsonDoc::parse(deniedApi.body);
    CHECK(deniedApiDoc && deniedApiDoc.root().boolean("denied", false));

    // 7. Unattended provisioning is TLS-only, exclusive and never exposes plaintext opt-out.
    auto badSecure = localAdmin("POST", "/api/access/devices",
                                "{\"label\":\"Bad\",\"unattended\":true,\"secure\":false}");
    CHECK(badSecure.status == 400);
    auto badUnattended = localAdmin("POST", "/api/access/devices",
                                    "{\"label\":\"Bad\",\"unattended\":false}");
    CHECK(badUnattended.status == 400);
    auto added = localAdmin("POST", "/api/access/devices",
                            "{\"label\":\"Automation\",\"unattended\":true}");
    CHECK(added.status == 201);
    auto addedDoc = JsonDoc::parse(added.body);
    CHECK(addedDoc && addedDoc.root()["device"].boolean("unattended", false));
    CHECK(addedDoc.root()["device"].boolean("secure", false));
    CHECK(addedDoc.root()["device"].str("platform") == "automation");
    const std::string autoId = addedDoc.root()["device"].str("id");
    const std::string autoToken = addedDoc.root()["cookie"].str("value");
    CHECK(isHex64(autoId) && isHex64(autoToken));
    CHECK(addedDoc.root()["cookie"].str("name") == "tr_sess");
    CHECK(addedDoc.root()["cookie"].str("attributes").find("Secure") != std::string::npos);
    CHECK(addedDoc.root()["cookie"].str("attributes").find("Max-Age=31536000") != std::string::npos);
    CHECK(addedDoc.root()["credential"].str("id") == autoId);
    CHECK(addedDoc.root()["credential"].str("secret") == autoToken);
    auto autoCookie = "tr_sess=" + autoToken;
    CHECK(lan.send("GET", "/api/probe", {}, autoCookie).status == 200);
    CHECK(lan.send("POST", "/api/auth",
                   "{\"method\":\"credential\",\"id\":\"" + autoId + "\",\"credential\":\"" + autoToken + "\"}")
              .status == 200);
    CHECK(lan.send("GET", "/api/access").status == 403);

    // A deny tombstone is per (transport, peer IP) and the gate answers denied
    // addresses with 403 before it would report a revoked cookie as 401. The
    // deny behavior above is asserted; remove the Direct entry through the API
    // (which also updates denied.json) so the revocation checks below exercise
    // 401 on the same loopback peer.
    std::string deniedDirectIp;
    {
        std::lock_guard lock(state.mutex);
        for (const auto& entry : state.auth.denied) {
            if (entry.transport == AuthTransport::Direct) deniedDirectIp = entry.ip;
        }
    }
    CHECK(!deniedDirectIp.empty());
    auto clearedDirectDenied = localAdmin(
        "POST", "/api/access/denied/remove",
        "{\"ip\":\"" + deniedDirectIp + "\",\"transport\":\"direct\"}");
    CHECK(clearedDirectDenied.status == 200);
    CHECK(lan.send("GET", "/api/probe").status == 401);

    // 8. Revocation removes the device, invalidates its cookie, and closes its sessions.
    auto revokePersist = localAdmin("POST", "/api/access/devices/" + deviceId + "/revoke", "{}");
    CHECK(revokePersist.status == 200);
    auto revoked = lan.send("GET", "/api/probe", {}, cookiePersist);
    CHECK(revoked.status == 401);
    auto revokedDoc = JsonDoc::parse(revoked.body);
    CHECK(revokedDoc && revokedDoc.root().boolean("authRequired", false));
    const std::string clearCookie = headerValue(revoked, "Set-Cookie");
    CHECK(clearCookie.find("tr_sess=;") == 0);
    CHECK(clearCookie.find("Max-Age=0") != std::string::npos);
    CHECK(clearCookie.find("; Secure") != std::string::npos);
    CHECK(lan.send("GET", "/api/probe", {}, credentialCookie).status == 401);
    CHECK(lan.send("POST", "/api/auth",
                   "{\"method\":\"credential\",\"id\":\"" + deviceId + "\",\"credential\":\"" + credential + "\"}")
              .status == 401);
    auto revokeAuto = localAdmin("DELETE", "/api/direct/credentials/" + autoId);
    CHECK(revokeAuto.status == 200);
    CHECK(lan.send("GET", "/api/probe", {}, autoCookie).status == 401);
    auto devices = localAdmin("GET", "/api/access");
    CHECK(devices.status == 200);
    auto devicesDoc = JsonDoc::parse(devices.body);
    CHECK(devicesDoc && devicesDoc.root()["devices"].size() == 0);

    // 9. Serve (Tailscale) shares the approval gate and cookie format; code/link bypasses are gone.
    auto serveUnauth = serveSend("GET", "/api/probe");
    CHECK(serveUnauth.status == 401);
    CHECK(serveSend("GET", "/api/control-state").status == 401);
    auto serveUnauthDoc = JsonDoc::parse(serveUnauth.body);
    CHECK(serveUnauthDoc && serveUnauthDoc.root().boolean("authRequired", false) &&
          serveUnauthDoc.root().boolean("approvalRequired", false));
    auto servePair = serveSend("POST", "/api/pair-request", "{\"name\":\"Browser\",\"platform\":\"web\"}");
    CHECK(servePair.status == 202);
    auto servePairDoc = JsonDoc::parse(servePair.body);
    CHECK(servePairDoc);
    const std::string serveRequest = servePairDoc.root().str("request");
    CHECK(isCode(servePairDoc.root().str("code")));
    auto serveApproved = serveAdmin("POST", "/api/access/pending/" + serveRequest + "/approve",
                                    "{}");
    CHECK(serveApproved.status == 200);
    auto serveResult = serveSend("POST", "/api/pair-result", servePair.body);
    CHECK(serveResult.status == 200);
    const std::string serveCookie = sessionCookie(serveResult);
    CHECK(serveCookie.rfind("tr_sess=", 0) == 0);
    const std::string serveSetCookie = headerValue(serveResult, "Set-Cookie");
    CHECK(serveSetCookie.find("; Secure") != std::string::npos);
    CHECK(serveSetCookie.find("; Max-Age=31536000") != std::string::npos);
    CHECK(serveSend("GET", "/api/probe", {}, serveCookie).status == 200);
    CHECK(serveSend("GET", "/api/control-state", {}, serveCookie).status == 404);
    CHECK(serveSend("GET", "/T/abc", {}, serveCookie).status == 404);
    auto serveCodeLogin = serveSend("POST", "/api/auth", "{\"method\":\"code\",\"code\":\"ABCDEF\"}");
    CHECK(serveCodeLogin.status == 400);

    // 10. Serve offer uses the tailnet IP and advertises the Direct candidate only while enabled.
    const std::string candidate =
        interfaces.empty() ? std::string{} : " " + interfaces.front().address + " ";
    for (bool enabled : {true, false}) {
        {
            std::lock_guard lock(serveState.mutex);
            serveState.directCfg.enabled = enabled;
        }
        auto response = serveSend("POST", "/api/offer", offer(), serveCookie);
        CHECK(response.status == 200);
        CHECK(headerValue(response, "Cache-Control") == "no-store");
        auto doc = JsonDoc::parse(response.body);
        CHECK(doc);
        auto sdp = doc.root().str("sdp");
        CHECK(sdp.find(" 100.64.0.10 ") != std::string::npos);
        if (!candidate.empty())
            CHECK((sdp.find(candidate) != std::string::npos) == enabled);
        const std::string session = doc.root().str("sessionID");
        const std::string token = doc.root().str("sessionToken");
        CHECK(isHex64(token) && token != session);
        {
            std::lock_guard lock(serveState.mutex);
            auto it = serveState.sessions.find(session);
            CHECK(it != serveState.sessions.end());
            CHECK(it->second.clientIp == "100.64.0.11");
            CHECK(it->second.peerIp == "100.64.0.11");
            CHECK(it->second.owner != serveCookie.substr(8));
            CHECK(!it->second.direct);
            CHECK(it->second.sessionToken == token);
        }
        CHECK(serveSend("DELETE", "/api/sessions/" + session, {}, serveCookie, true,
                        withSession(session, token)).status == 200);
        CHECK(serveSend("GET", "/api/sessions/" + session + "/stats", {}, serveCookie, true,
                        withSession(session, token)).status == 403);
    }
    {
        std::lock_guard lock(serveState.mutex);
        serveState.directCfg.enabled = true;
    }

    std::puts("test_direct_auth: PASS");
    return 0;
}
