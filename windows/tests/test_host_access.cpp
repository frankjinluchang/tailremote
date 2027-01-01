#include "HostInternal.h"
#include "AccessLimits.h"
#include "SettingsStore.h"
#include "TestAdmin.h"
#include "TestHttp.h"
#include "WinFs.h"
#include "direct/DirectAuth.h"
#include "direct/DirectTls.h"
#include <chrono>
#include <cstdio>
#include <ctime>
#include <string>
#include <thread>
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
std::string hex64(char seed) {
    std::string out(64, seed);
    return out;
}

DirectAuth::Pending makePending(const std::string& id, const std::string& code,
                                const std::string& name, const std::string& platform,
                                const std::string& ip = {}) {
    DirectAuth::Pending p;
    p.request = id;
    p.code = code;
    p.name = name;
    p.platform = platform;
    p.ip = ip;
    p.transport = AuthTransport::Serve;
    p.created = DirectAuth::Clock::now();
    p.expiry = p.created + std::chrono::seconds(kAuthPendingTtlSec);
    p.createdAt = 1700000000;
    p.decision = DirectAuth::Decision::Pending;
    p.secure = true;
    return p;
}

struct StateDir {
    std::wstring path;
    ~StateDir() { (void)fs::removeAll(path); }
};

int testStoreAndIdentity() {
    wchar_t temp[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(temp), temp) > 0);
    const std::wstring base = fs::join(temp, L"tr-host-access-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removeAll(base);
    CHECK(fs::createDirectories(base));
    StateDir cleanup{base};

    // 1. Upstream v1 rows are not imported; there is no silent legacy migration.
    CHECK(!panel::accessAtDeviceLimit(63, 64));
    CHECK(panel::accessAtDeviceLimit(64, 64));
    CHECK(!panel::accessAtDeviceLimit(1, 0)); // zero/missing cap falls back to 64
    CHECK(panel::accessAtDeviceLimit(64, 0));
    {
        const std::wstring dir = fs::join(base, L"legacy");
        CHECK(fs::createDirectories(dir));
        const std::string id = hex64('a');
        const std::string digest = hex64('b');
        const std::string legacy = "[{\"id\":\"" + id + "\",\"name\":\"Old\",\"platform\":\"iOS\","
                                   "\"digest\":\"" + digest + "\",\"cookieDigest\":\"" + digest + "\"}]";
        CHECK(settings::writePrivateFile(fs::join(dir, L"trusted.json"), legacy));
        DirectAuth auth;
        CHECK(!auth.load(dir));
        CHECK(auth.trusted.empty());
        DirectAuth authV1;
        const std::string v1 = "[{\"v\":1,\"id\":\"" + id + "\",\"name\":\"Old\",\"platform\":\"iOS\","
                               "\"digest\":\"" + digest + "\",\"cookieDigest\":\"" + digest + "\"}]";
        CHECK(settings::writePrivateFile(fs::join(dir, L"trusted.json"), v1));
        CHECK(!authV1.load(dir));
        CHECK(authV1.trusted.empty());
    }

    // 2. v2 rows load strictly; invalid digests fail closed and leave no devices.
    {
        const std::wstring dir = fs::join(base, L"v2");
        CHECK(fs::createDirectories(dir));
        const std::string id = hex64('c');
        const std::string digest = hex64('d');
        const std::string cookieDigest = hex64('e');
        const std::string row = "[{\"v\":2,\"id\":\"" + id + "\",\"name\":\"Laptop\","
                                "\"platform\":\"Windows\",\"digest\":\"" + digest + "\","
                                "\"cookieDigest\":\"" + cookieDigest + "\",\"browserDigest\":\"\","
                                "\"transport\":\"direct\",\"ip\":\"192.0.2.5\",\"login\":\"\","
                                "\"createdAt\":1700000000,\"lastSeen\":1700000001,"
                                "\"unattended\":false,\"secure\":true,\"legacyCookie\":false}]";
        CHECK(settings::writePrivateFile(fs::join(dir, L"trusted.json"), row));
        DirectAuth auth;
        CHECK(auth.load(dir));
        CHECK(auth.trusted.size() == 1);
        CHECK(auth.trusted[0].id == id);
        CHECK(auth.trusted[0].digest == digest);
        CHECK(auth.trusted[0].cookieDigest == cookieDigest);
        CHECK(auth.trusted[0].secure);
        CHECK(!auth.trusted[0].legacyCookie);
        CHECK(auth.trusted[0].transport == "direct");

        const std::string bad = "[{\"v\":2,\"id\":\"" + id + "\",\"digest\":\"short\"}]";
        CHECK(settings::writePrivateFile(fs::join(dir, L"trusted.json"), bad));
        DirectAuth broken;
        CHECK(!broken.load(dir));
        CHECK(broken.trusted.empty());
    }

    // 3. Save writes v2 fields and never raw secrets; load clears in-memory sessions.
    {
        const std::wstring dir = fs::join(base, L"save");
        CHECK(fs::createDirectories(dir));
        DirectAuth auth;
        DirectAuth::Credential c;
        c.id = settings::generateLocalKey();
        c.name = "Saved";
        c.platform = "macOS";
        c.digest = settings::generateLocalKey();
        c.browserDigest = settings::generateLocalKey();
        c.transport = "serve";
        c.ip = "100.64.0.7";
        c.createdAt = 1700000000;
        c.secure = true;
        c.unattended = false;
        CHECK(auth.load(dir));
        auth.trusted.push_back(c);
        auth.grants["stale"] = DirectAuth::Grant{};
        auth.pending.push_back(makePending(hex64('f'), "ABCDEF", "Stale", "web"));
        CHECK(auth.save());
        std::string saved;
        CHECK(settings::readPrivateFile(fs::join(dir, L"trusted.json"), saved));
        auto doc = JsonDoc::parse(saved);
        CHECK(doc.isArray() && doc.root().size() == 1);
        bool sawRow = false;
        bool rowOk = true;
        doc.root().forEachArray([&](JsonVal r) {
            sawRow = true;
            rowOk = rowOk && r.i32("v", 0) == 2 && r.str("id") == c.id &&
                    r.str("digest") == c.digest && r.str("browserDigest") == c.browserDigest &&
                    r.str("transport") == "serve" && r.boolean("secure", false) &&
                    !r.contains("cookie") && !r.contains("token");
        });
        CHECK(sawRow && rowOk);
        CHECK(saved.find("\"token\"") == std::string::npos);
        CHECK(saved.find("\"cookie\"") == std::string::npos);

        DirectAuth loaded;
        CHECK(loaded.load(dir));
        CHECK(loaded.grants.empty());
        CHECK(loaded.pending.empty());
        CHECK(loaded.trusted.size() == 1);
        CHECK(loaded.trusted[0].browserDigest == c.browserDigest);
    }

    // 4. Transport reset clears only that transport's grants; pending state stays.
    {
        DirectAuth auth;
        DirectAuth::Grant direct, serve;
        direct.transport = AuthTransport::Direct;
        serve.transport = AuthTransport::Serve;
        auth.grants["g-direct"] = direct;
        auth.grants["g-serve"] = serve;
        auth.pending.push_back(makePending(hex64('1'), "AAAAAA", "Direct", "web"));
        auth.pending.back().transport = AuthTransport::Direct;
        auth.pending.back().cookie = "secret-cookie";
        auth.pending.push_back(makePending(hex64('2'), "BBBBBB", "Serve", "web"));
        auth.pending.back().cookie = "serve-cookie";
        auth.resetTransport(AuthTransport::Direct);
        CHECK(!auth.grants.contains("g-direct"));
        CHECK(auth.grants.contains("g-serve"));
        // Pending requests are host state, not listener state; both transports keep
        // their pending rows (and undelivered raw cookies) across a transport reset.
        CHECK(auth.pending.size() == 2);
        CHECK(auth.pending[0].transport == AuthTransport::Direct);
        CHECK(auth.pending[0].cookie == "secret-cookie");
        CHECK(auth.pending[1].transport == AuthTransport::Serve);
        CHECK(auth.pending[1].cookie == "serve-cookie");

        auth.resetSessions();
        CHECK(auth.grants.empty());
        CHECK(auth.pending.empty());
    }

    // 5. Certificate SAN extension and expiry trigger key-preserving reissue.
    {
        const std::wstring dir = fs::join(base, L"tls");
        CHECK(fs::createDirectories(dir));
        const std::wstring path = fs::join(dir, L"direct.key");
        http::DirectTls tls;
        http::DirectTlsNames names;
        names.dnsNames = {"localhost"};
        names.ipAddresses = {"127.0.0.1"};
        bool reissued = false;
        const std::string pin1 = tls.load(path, names, &reissued);
        CHECK(pin1.size() == 43);
        CHECK(reissued);
        http::DirectTls again;
        const std::string pin2 = again.load(path, names, &reissued);
        CHECK(pin2 == pin1);
        CHECK(!reissued);
        names.dnsNames.push_back("extra.example");
        http::DirectTls renewed;
        const std::string pin3 = renewed.load(path, names, &reissued);
        CHECK(pin3 == pin1);
        CHECK(reissued);
        const std::string pin4 = renewed.load(path, names, &reissued);
        CHECK(pin4 == pin1);
        CHECK(!reissued);
    }

    // 6. Certificate contents and expiry-triggered same-key reissue.
    {
        const std::wstring dir = fs::join(base, L"tls-expiry");
        CHECK(fs::createDirectories(dir));
        const std::wstring path = fs::join(dir, L"direct.key");
        http::DirectTlsNames names;
        names.dnsNames = {"localhost", "extra.example"};
        names.ipAddresses = {"127.0.0.1", "192.168.1.42"};
        const std::time_t t0 = 1700000000;
        auto utc = [](std::time_t t) {
            std::tm tm{};
            if (gmtime_s(&tm, &t) != 0) return std::string{};
            char buf[32]{};
            if (std::strftime(buf, sizeof(buf), "%y%m%d%H%M%SZ", &tm) != 13) return std::string{};
            return std::string(buf);
        };
        http::DirectTls first;
        bool reissued = false;
        const std::string pinA = first.load(path, names, &reissued, t0);
        CHECK(pinA.size() == 43);
        CHECK(reissued);
        std::string data;
        CHECK(settings::readPrivateFile(path, data));
        CHECK(data.size() > 64);
        const std::string cert = data.substr(32);
        // SAN entries, CA:FALSE basicConstraints, digitalSignature keyUsage and
        // serverAuth EKU are present in the DER certificate.
        CHECK(cert.find("localhost") != std::string::npos);
        CHECK(cert.find("extra.example") != std::string::npos);
        CHECK(cert.find(std::string("\x87\x04\xc0\xa8\x01\x2a", 6)) != std::string::npos);
        CHECK(cert.find(std::string("\x55\x1d\x11", 3)) != std::string::npos);
        CHECK(cert.find(std::string("\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00", 12)) !=
              std::string::npos);
        CHECK(cert.find(std::string("\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80", 14)) !=
              std::string::npos);
        CHECK(cert.find(std::string("\x2b\x06\x01\x05\x05\x07\x03\x01", 8)) != std::string::npos);
        // 397-day validity with a one-hour backdate relative to the test clock.
        CHECK(cert.find(utc(t0 - 3600)) != std::string::npos);
        CHECK(cert.find(utc(t0 + 397 * 86400)) != std::string::npos);

        // More than 30 days left: reused, no reissue.
        http::DirectTls still;
        const std::string pinB = still.load(path, names, &reissued, t0 + 397 * 86400 - 31 * 86400);
        CHECK(pinB == pinA);
        CHECK(!reissued);

        // Less than 30 days left: reissued with the same key and pin.
        const std::time_t t1 = t0 + 397 * 86400 - 29 * 86400;
        http::DirectTls renew;
        const std::string pinC = renew.load(path, names, &reissued, t1);
        CHECK(pinC == pinA);
        CHECK(reissued);
        std::string renewedData;
        CHECK(settings::readPrivateFile(path, renewedData));
        CHECK(renewedData.size() > 64);
        const std::string renewedCert = renewedData.substr(32);
        CHECK(renewedCert != cert);
        CHECK(renewedCert.find(utc(t1 - 3600)) != std::string::npos);
        CHECK(renewedCert.find(utc(t1 + 397 * 86400)) != std::string::npos);
    }
    return 0;
}

int testAdminContract() {
    wchar_t temp[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(temp), temp) > 0);
    const std::wstring dir = fs::join(temp, L"tr-host-admin-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removeAll(dir);
    CHECK(fs::createDirectories(dir));
    StateDir cleanup{dir};

    HostState state;
    state.test = true;
    (void)state.auth.load(dir);

    http::Server server;
    CHECK(server.wsaOk());
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    state.port = port;
    state.localHost = "127.0.0.1:" + std::to_string(port);
    state.local = [](const Req& r) { return r.channel == http::Channel::AdminSocket; };
    registerAuthRoutes(server, state, AuthTransport::Serve);
    std::thread worker([&] { server.listen_after_bind(); });
    struct Stop {
        http::Server& s;
        std::thread& t;
        ~Stop() {
            s.stop();
            if (t.joinable()) t.join();
        }
    } stop{server, worker};

    AdminServerFixture adminFixture(L"hostaccess", [&](http::Server& srv) {
        registerAccessRoutes(srv, state);
        registerPairPromptRoute(srv, state);
    });
    CHECK(adminFixture.started);

    auto admin = [&](const std::string& method, const std::string& path, const std::string& body = {},
                     bool = true, bool = true) {
        // Host, Origin, proxy headers and the retired local key must all be
        // ignored on the admin socket.
        std::vector<std::pair<std::string, std::string>> headers{
            {"Host", "evil.example"},
            {"Origin", "https://evil.example"},
            {"X-TailRemote-Local", "deadbeef"},
            {"X-Forwarded-For", "203.0.113.9"},
            {"Content-Type", "application/json"},
        };
        return adminFixture.request(method, path, headers, body);
    };
    auto unauthenticatedPost = [&](const std::string& path, const std::string& body) {
        return rawRequest(port, "POST", path, state.localHost,
                          {{"Content-Type", "application/json"}}, body);
    };

    // 1. Pending list exposes id/platform; admin actions are authorized only by
    // the AF_UNIX admin channel, never by Host/Origin or the retired key header.
    const std::string p1 = settings::generateLocalKey();
    CHECK(settings::isValidLocalKey(p1));
    state.auth.pending.push_back(makePending(p1, "ABCXYZ", "Phone", "web"));
    auto listed = admin("GET", "/api/access");
    CHECK(listed.status == 200);
    auto listedDoc = JsonDoc::parse(listed.body);
    CHECK(listedDoc && listedDoc.root()["pending"].size() == 1);
    CHECK(listedDoc.root()["limits"].i32("maxDevices", 0) == int(kAuthMaxDevices));
    CHECK(listedDoc.root()["limits"].i32("maxPending", 0) == kAuthMaxPending);
    CHECK(listedDoc.root()["limits"].i32("maxPendingPerIp", 0) == kAuthMaxPendingPerIp);
    CHECK(listedDoc.root()["limits"].i32("pendingTtlSec", 0) == int(kAuthPendingTtlSec));
    bool sawPending = false;
    bool pendingOk = true;
    listedDoc.root()["pending"].forEachArray([&](JsonVal row) {
        sawPending = true;
        pendingOk = pendingOk && row.str("id") == p1 && row.str("platform") == "web" &&
                    row.str("code") == "ABCXYZ" && row.str("transport") == "serve";
    });
    CHECK(sawPending && pendingOk);
    const std::string approvePath = "/api/access/pending/" + p1 + "/approve";
    // Admin routes do not exist on the TCP Serve listener, even with a
    // same-origin request or the retired key header.
    auto tcpApprove = unauthenticatedPost(approvePath, "{}");
    CHECK(tcpApprove.status == 404 || tcpApprove.status == 403);
    auto tcpApproveKey = rawRequest(port, "POST", approvePath, state.localHost,
                                    {{"Content-Type", "application/json"},
                                     {"Origin", "http://" + state.localHost},
                                     {"X-TailRemote-Local", "deadbeef"}},
                                    "{}");
    CHECK(tcpApproveKey.status == 404 || tcpApproveKey.status == 403);
    // Approval accepts only an empty JSON object; legacy scope fields, empty
    // bodies and non-objects are rejected without touching the pending request.
    for (const char* badBody : {"{\"scope\":\"once\"}", "{\"scope\":\"persistent\"}",
                                "{\"unexpected\":true}", "[]", ""}) {
        auto rejected = admin("POST", approvePath, badBody);
        CHECK(rejected.status == 400);
        auto rejectedDoc = JsonDoc::parse(rejected.body);
        CHECK(rejectedDoc && rejectedDoc.root().str("error") == "Invalid approval request.");
    }
    CHECK(state.auth.trusted.empty());
    auto stillPending = rawRequest(port, "POST", "/api/pair-result", state.localHost,
                                   {{"Content-Type", "application/json"}},
                                   "{\"request\":\"" + p1 + "\"}");
    CHECK(stillPending.status == 202);
    auto firstApproved = admin("POST", approvePath, "{}");
    CHECK(firstApproved.status == 200);
    auto firstApprovedDoc = JsonDoc::parse(firstApproved.body);
    CHECK(firstApprovedDoc && firstApprovedDoc.root().boolean("ok", false));
    CHECK(!firstApprovedDoc.root().contains("scope"));
    const std::string firstDeviceId = firstApprovedDoc.root().str("deviceId");
    CHECK(settings::isValidLocalKey(firstDeviceId));
    auto firstResult = rawRequest(port, "POST", "/api/pair-result", state.localHost,
                                  {{"Content-Type", "application/json"}},
                                  "{\"request\":\"" + p1 + "\"}");
    CHECK(firstResult.status == 200);
    auto firstResultDoc = JsonDoc::parse(firstResult.body);
    CHECK(firstResultDoc && firstResultDoc.root().boolean("ok", false));
    CHECK(!firstResultDoc.root().contains("scope") &&
          !firstResultDoc.root().contains("credential") &&
          !firstResultDoc.root().contains("credentialId"));
    const std::string firstCookie = headerValue(firstResult, "Set-Cookie");
    CHECK(firstCookie.rfind("tr_sess=", 0) == 0);
    CHECK(firstCookie.find("; Secure") != std::string::npos);
    CHECK(firstCookie.find("; Max-Age=31536000") != std::string::npos);
    CHECK(sessionCookie(firstResult).rfind("tr_sess=", 0) == 0);
    CHECK(admin("POST", "/api/access/devices/" + firstDeviceId + "/revoke", "{}").status == 200);

    // 2. Persistent approval creates a device; pair-result sets Max-Age and a credential
    // for native platforms.
    const std::string p2 = settings::generateLocalKey();
    state.auth.pending.push_back(makePending(p2, "DEFGHJ", "Laptop", "Windows"));
    auto persistentApproved = admin("POST", "/api/access/pending/" + p2 + "/approve", "{}");
    CHECK(persistentApproved.status == 200);
    auto persistentDoc = JsonDoc::parse(persistentApproved.body);
    CHECK(persistentDoc && settings::isValidLocalKey(persistentDoc.root().str("deviceId")));
    CHECK(state.auth.trusted.size() == 1);
    const std::string deviceId = persistentDoc.root().str("deviceId");
    auto persistentResult = rawRequest(port, "POST", "/api/pair-result", state.localHost,
                                       {{"Content-Type", "application/json"}},
                                       "{\"request\":\"" + p2 + "\"}");
    CHECK(persistentResult.status == 200);
    auto persistentResultDoc = JsonDoc::parse(persistentResult.body);
    CHECK(persistentResultDoc && persistentResultDoc.root().boolean("ok", false));
    CHECK(!persistentResultDoc.root().contains("scope"));
    CHECK(persistentResultDoc.root().str("credentialId") == deviceId);
    CHECK(settings::isValidLocalKey(persistentResultDoc.root().str("credential")));
    const std::string persistentCookie = headerValue(persistentResult, "Set-Cookie");
    CHECK(persistentCookie.find("tr_sess=") == 0);
    CHECK(persistentCookie.find("; Secure") != std::string::npos);
    CHECK(persistentCookie.find("; Max-Age=31536000") != std::string::npos);

    // 3. Unattended creation is TLS-only and returns the cookie plus credential.
    auto added = admin("POST", "/api/access/devices", "{\"label\":\"Automation\",\"unattended\":true}");
    CHECK(added.status == 201);
    auto addedDoc = JsonDoc::parse(added.body);
    CHECK(addedDoc && addedDoc.root()["device"].boolean("unattended", false));
    CHECK(addedDoc.root()["device"].boolean("secure", false));
    CHECK(addedDoc.root()["device"].str("platform") == "automation");
    CHECK(addedDoc.root()["cookie"].str("name") == "tr_sess");
    CHECK(settings::isValidLocalKey(addedDoc.root()["cookie"].str("value")));
    CHECK(addedDoc.root()["cookie"].str("attributes").find("Secure") != std::string::npos);
    CHECK(addedDoc.root()["cookie"].str("attributes").find("Max-Age=31536000") != std::string::npos);
    CHECK(state.auth.trusted.size() == 2);
    CHECK(admin("POST", "/api/access/devices",
                "{\"label\":\"Bad\",\"unattended\":true,\"secure\":false}").status == 400);
    CHECK(admin("POST", "/api/access/devices",
                "{\"label\":\"Bad\",\"unattended\":false}").status == 400);
    CHECK(admin("POST", "/api/access/devices", "{\"unattended\":true}").status == 400);

    // 4. At the 64-device cap device creation returns 409 and the prompt hides
    // Approve (allowApprove=false), leaving Deny available in the Windows tray.
    while (state.auth.trusted.size() < size_t(kAuthMaxDevices)) {
        DirectAuth::Credential c;
        c.id = settings::generateLocalKey();
        c.name = "Filler";
        c.platform = "web";
        c.browserDigest = settings::generateLocalKey();
        c.transport = "serve";
        c.secure = true;
        state.auth.trusted.push_back(std::move(c));
    }
    auto atCap = admin("POST", "/api/access/devices", "{\"label\":\"Overflow\",\"unattended\":true}");
    CHECK(atCap.status == 409);
    auto capDoc = JsonDoc::parse(atCap.body);
    CHECK(capDoc && capDoc.root().str("code") == "device-limit");
    const std::string p3 = settings::generateLocalKey();
    state.auth.pending.push_back(makePending(p3, "KLMNPQ", "Cap", "web"));
    auto prompt = admin("POST", "/api/pair-prompt", "{\"pid\":1}");
    CHECK(prompt.status == 200);
    auto promptDoc = JsonDoc::parse(prompt.body);
    CHECK(promptDoc && promptDoc.root().str("request") == p3);
    CHECK(promptDoc.root().str("code") == "KLMNPQ");
    CHECK(!promptDoc.root().boolean("allowApprove", true));
    // The panel's Approve button calls this approve route; at the cap it must
    // fail with the device-limit error and leave the pending request undecided.
    auto capApprove = admin("POST", "/api/access/pending/" + p3 + "/approve", "{}");
    CHECK(capApprove.status == 409);
    auto capApproveDoc = JsonDoc::parse(capApprove.body);
    CHECK(capApproveDoc && capApproveDoc.root().str("code") == "device-limit");
    CHECK(state.auth.pending.size() == 1 && state.auth.pending[0].decision ==
                                                   DirectAuth::Decision::Pending);

    // 5. Deny is a tombstone for new requests and is delivered by pair-result.
    const std::string p4 = settings::generateLocalKey();
    state.auth.pending.push_back(makePending(p4, "RSTUVW", "Blocked", "web"));
    auto denied = admin("POST", "/api/access/pending/" + p4 + "/deny", "{}");
    CHECK(denied.status == 200);
    auto deniedResult = rawRequest(port, "POST", "/api/pair-result", state.localHost,
                                   {{"Content-Type", "application/json"}},
                                   "{\"request\":\"" + p4 + "\"}");
    CHECK(deniedResult.status == 403);
    auto deniedDoc = JsonDoc::parse(deniedResult.body);
    CHECK(deniedDoc && deniedDoc.root().boolean("denied", false));
    auto deniedPair = rawRequest(port, "POST", "/api/pair-request", state.localHost,
                                 {{"Content-Type", "application/json"}},
                                 "{\"name\":\"Again\",\"platform\":\"web\"}");
    CHECK(deniedPair.status == 403);
    auto deniedAgainDoc = JsonDoc::parse(deniedPair.body);
    CHECK(deniedAgainDoc && deniedAgainDoc.root().boolean("denied", false));

    // 6. The local admin list is local-only and pending/device rows use the new schema.
    CHECK(rawRequest(port, "GET", "/api/access", state.localHost).status == 404);
    auto listDevices = admin("GET", "/api/access");
    CHECK(listDevices.status == 200);
    auto devicesDoc = JsonDoc::parse(listDevices.body);
    CHECK(devicesDoc && devicesDoc.root()["devices"].size() == size_t(kAuthMaxDevices));
    bool sawAutomation = false;
    bool automationOk = true;
    devicesDoc.root()["devices"].forEachArray([&](JsonVal row) {
        if (row.boolean("unattended", false) && row.str("platform") == "automation") {
            sawAutomation = true;
            automationOk = automationOk && row.boolean("secure", false) &&
                           row.str("transport") == "unattended";
        }
    });
    CHECK(sawAutomation && automationOk);

    // 7. Revoke removes the device and reports closed sessions; the route requires admin.
    auto revoke = admin("POST", "/api/access/devices/" + deviceId + "/revoke", "{}");
    CHECK(revoke.status == 200);
    auto revokeDoc = JsonDoc::parse(revoke.body);
    CHECK(revokeDoc && revokeDoc.root().boolean("ok", false));
    CHECK(state.auth.trusted.size() == size_t(kAuthMaxDevices - 1));
    CHECK(admin("POST", "/api/access/devices/" + deviceId + "/revoke", "{}").status == 404);
    CHECK(rawRequest(port, "POST", "/api/access/devices/" + hex64('0') + "/revoke", state.localHost,
                     {{"Content-Type", "application/json"}}, "{}").status == 404);

    // 8. Pending TTL/reap and undelivered persistent-device rollback.
    {
        const std::string p5 = settings::generateLocalKey();
        state.auth.pending.push_back(makePending(p5, "WXYZAB", "Expiring", "web"));
        auto before = admin("GET", "/api/access");
        CHECK(before.status == 200);
        auto beforeDoc = JsonDoc::parse(before.body);
        CHECK(beforeDoc);
        bool sawExpiry = false;
        beforeDoc.root()["pending"].forEachArray([&](JsonVal row) {
            if (row.str("id") == p5) {
                sawExpiry = row.i64("expiresAt", 0) - row.i64("createdAt", 0) ==
                            int64_t(kAuthPendingTtlSec);
            }
        });
        CHECK(sawExpiry);
        // Approve persistently so a device is created, then let the undelivered
        // pending expire; reaping must remove the pending and roll back the device.
        const size_t devicesBefore = state.auth.trusted.size();
        auto approved = admin("POST", "/api/access/pending/" + p5 + "/approve", "{}");
        CHECK(approved.status == 200);
        CHECK(state.auth.trusted.size() == devicesBefore + 1);
        CHECK(state.auth.pending.size() == 2);
        for (auto& pending : state.auth.pending)
            pending.expiry = DirectAuth::Clock::now() - std::chrono::seconds(1);
        auto reaped = admin("GET", "/api/access");
        CHECK(reaped.status == 200);
        auto reapedDoc = JsonDoc::parse(reaped.body);
        CHECK(reapedDoc);
        CHECK(reapedDoc.root()["pending"].size() == 0);
        CHECK(state.auth.pending.empty());
        CHECK(state.auth.trusted.size() == devicesBefore);
    }

    // 9. The global pending queue cap (16) rejects new requests with Retry-After.
    {
        for (int i = 0; i < kAuthMaxPending; ++i) {
            const std::string id = settings::generateLocalKey();
            CHECK(settings::isValidLocalKey(id));
            state.auth.pending.push_back(makePending(id, "ABCDEF", "Queued", "web"));
        }
        auto full = rawRequest(port, "POST", "/api/pair-request", state.localHost,
                               {{"X-Forwarded-For", "100.64.0.50"},
                                {"Origin", "https://" + state.localHost},
                                {"Content-Type", "application/json"}},
                               R"({"name":"Overflow","platform":"web"})");
        CHECK(full.status == 429);
        CHECK(headerValue(full, "Retry-After") == "30");
        CHECK(state.auth.pending.size() == size_t(kAuthMaxPending));
    }

    (void)persistentCookie;
    return 0;
}
} // namespace

int main() {
    if (testStoreAndIdentity() != 0) return 1;
    if (testAdminContract() != 0) return 1;
    std::puts("test_host_access: ALL PASSED");
    return 0;
}
