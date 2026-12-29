// Tests for the Windows CLI commands beyond `access device add`: access
// list/pending/devices/approve/deny/revoke/enroll, status/url, and
// `direct rotate-cert`, driven through the real CLI functions against an
// isolated loopback admin endpoint.
#include <winsock2.h>
#include <windows.h>
#include <io.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "Json.h"
#include "TailHTTP.h"
#include "WinFs.h"
#include "cli/Cli.h"
#include "cli/CliInternal.h"

using namespace tv;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                            \
        }                                                                        \
    } while (0)

namespace {

int gSavedStdout = -1;
int gSavedStderr = -1;

bool captureBegin(const std::wstring& outPath, const std::wstring& errPath) {
    std::fflush(stdout);
    std::fflush(stderr);
    gSavedStdout = _dup(_fileno(stdout));
    gSavedStderr = _dup(_fileno(stderr));
    if (gSavedStdout < 0 || gSavedStderr < 0) return false;
    FILE* stream = nullptr;
    if (_wfreopen_s(&stream, outPath.c_str(), L"w", stdout) != 0 || !stream) return false;
    if (_wfreopen_s(&stream, errPath.c_str(), L"w", stderr) != 0 || !stream) return false;
    return true;
}

std::string readFileRaw(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size{};
    std::string out;
    if (GetFileSizeEx(file, &size) && size.QuadPart >= 0 && size.QuadPart <= 1024 * 1024) {
        out.resize(static_cast<size_t>(size.QuadPart));
        size_t done = 0;
        while (done < out.size()) {
            DWORD got = 0;
            if (!ReadFile(file, out.data() + done, static_cast<DWORD>(out.size() - done), &got,
                          nullptr) ||
                got == 0) {
                break;
            }
            done += got;
        }
        out.resize(done);
    }
    CloseHandle(file);
    return out;
}

// stdout/stderr are opened in text mode, so Windows translates each '\n' to
// "\r\n". Normalize only those pairs so exact-output assertions compare the
// logical lines the CLI wrote.
std::string normalizeCrlf(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\r' && i + 1 < raw.size() && raw[i + 1] == '\n') continue;
        out.push_back(raw[i]);
    }
    return out;
}

void captureEnd(const std::wstring& outPath, const std::wstring& errPath, std::string& out,
                std::string& err) {
    std::fflush(stdout);
    std::fflush(stderr);
    if (gSavedStdout >= 0) {
        _dup2(gSavedStdout, _fileno(stdout));
        _close(gSavedStdout);
        gSavedStdout = -1;
    }
    if (gSavedStderr >= 0) {
        _dup2(gSavedStderr, _fileno(stderr));
        _close(gSavedStderr);
        gSavedStderr = -1;
    }
    out = normalizeCrlf(readFileRaw(outPath));
    err = normalizeCrlf(readFileRaw(errPath));
    DeleteFileW(outPath.c_str());
    DeleteFileW(errPath.c_str());
}

template <typename Fn>
int captureRun(const std::wstring& outPath, const std::wstring& errPath, Fn fn, std::string& out,
               std::string& err) {
    if (!captureBegin(outPath, errPath)) return -999;
    const int code = fn();
    captureEnd(outPath, errPath, out, err);
    return code;
}

std::vector<std::string> accessArgs(int port, const std::string& action) {
    return {"tailremote", "access", action, "--port", std::to_string(port)};
}

std::vector<std::string> accessArgs(int port, const std::string& action, const std::string& arg) {
    return {"tailremote", "access", action, arg, "--port", std::to_string(port)};
}

std::vector<std::string> cliArgs(const std::string& command) {
    return {"tailremote", command};
}

struct FakeAdmin {
    struct Pending {
        std::string id, code, login, name, peer, ip, userAgent;
        long long expiresAt = 0;
    };
    struct Device {
        std::string id, login, name, peer, ip, userAgent;
        long long lastSeen = 0;
        int activeSessions = 0;
        bool unattended = false;
    };
    struct Capture {
        std::string method, path, body, origin, contentType;
    };

    mutable std::mutex mu;
    std::vector<Pending> pending;
    std::vector<Device> devices;
    std::vector<Capture> captures;
    std::string statusJson;
    std::string tlsJson;
    std::string actionBody = "{\"ok\":true}";
    std::string enrollStartBody;
    std::string enrollCancelBody = "{\"ok\":true}";
    std::string directBody;
    std::string forcedPath;
    std::string forcedBody;
    int forcedStatus = 0;

    void setStandard() {
        std::lock_guard lock(mu);
        pending = {
            {"11112222333344445555666677778888", "ABC123", "alice", "Alice", "100.64.0.2",
             "100.64.0.2", "UA/1", 9999999999LL},
            {"22223333444455556666777788889999", "DEF456", "", "Bob", "192.0.2.7", "192.0.2.7",
             "UA/2", 9999999998LL},
        };
        devices = {
            {"aaaabbbbccccddddeeeeffff00001111", "bob", "Dev One", "", "192.0.2.7", "UA/2", 123,
             1, false},
            {"bbbbccccddddeeeeffff000011112222", "", "Automation", "", "", "", 0, 0, true},
        };
    }

    void setPending(std::vector<Pending> p) {
        std::lock_guard lock(mu);
        pending = std::move(p);
    }
    void setDevices(std::vector<Device> d) {
        std::lock_guard lock(mu);
        devices = std::move(d);
    }
    void setActionBody(std::string body) {
        std::lock_guard lock(mu);
        actionBody = std::move(body);
    }
    void force(const std::string& path, int status, const std::string& body) {
        std::lock_guard lock(mu);
        forcedPath = path;
        forcedStatus = status;
        forcedBody = body;
    }
    void clearForce() {
        std::lock_guard lock(mu);
        forcedPath.clear();
        forcedStatus = 0;
        forcedBody.clear();
    }

    bool find(const std::string& method, const std::string& path, Capture& out) const {
        std::lock_guard lock(mu);
        for (auto it = captures.rbegin(); it != captures.rend(); ++it) {
            if (it->method == method && it->path == path) {
                out = *it;
                return true;
            }
        }
        return false;
    }
    int count(const std::string& method, const std::string& path) const {
        std::lock_guard lock(mu);
        int n = 0;
        for (const auto& c : captures) {
            if (c.method == method && c.path == path) ++n;
        }
        return n;
    }
    int total() const {
        std::lock_guard lock(mu);
        return static_cast<int>(captures.size());
    }
    void clearCaptures() {
        std::lock_guard lock(mu);
        captures.clear();
    }
    std::string stateJson() const {
        std::lock_guard lock(mu);
        return stateJsonLocked();
    }

private:
    std::string stateJsonLocked() const {
        auto doc = MutJsonDoc::object();
        auto root = doc.root();
        root.set("enabled", true);
        auto pArr = root.addArr("pending");
        for (const auto& p : pending) {
            auto row = pArr.pushObj();
            row.set("id", p.id)
                .set("code", p.code)
                .set("login", p.login)
                .set("name", p.name)
                .set("peer", p.peer)
                .set("ip", p.ip)
                .set("userAgent", p.userAgent)
                .set("createdAt", static_cast<int64_t>(1))
                .set("expiresAt", static_cast<int64_t>(p.expiresAt));
        }
        auto dArr = root.addArr("devices");
        for (const auto& d : devices) {
            auto row = dArr.pushObj();
            row.set("id", d.id)
                .set("login", d.login)
                .set("name", d.name)
                .set("peer", d.peer)
                .set("ip", d.ip)
                .set("userAgent", d.userAgent)
                .set("createdAt", static_cast<int64_t>(1))
                .set("lastSeen", static_cast<int64_t>(d.lastSeen))
                .set("activeSessions", d.activeSessions)
                .set("unattended", d.unattended);
        }
        root.addObj("selfEnroll").set("active", false).set("expiresAt", static_cast<int64_t>(0));
        return doc.dump();
    }

    static bool hasPrefix(const std::string& s, const char* prefix) {
        return s.rfind(prefix, 0) == 0;
    }

    static void respond(http::Response& res, int status, const std::string& body) {
        res.status = status;
        res.set_content(body, "application/json");
    }

public:
    bool handle(const http::Request& req, http::Response& res) {
        std::lock_guard lock(mu);
        captures.push_back({req.method, req.path, req.body, req.get_header_value("Origin"),
                            req.get_header_value("Content-Type")});
        if (!forcedPath.empty() && req.path == forcedPath) {
            respond(res, forcedStatus != 0 ? forcedStatus : 500, forcedBody);
            return true;
        }
        if (req.method == "GET" && req.path == "/api/access") {
            respond(res, 200, stateJsonLocked());
            return true;
        }
        if (req.method == "GET" && req.path == "/api/status") {
            respond(res, 200, statusJson);
            return true;
        }
        if (req.method == "GET" && req.path == "/api/tls") {
            respond(res, 200, tlsJson);
            return true;
        }
        if (req.method == "POST") {
            if (req.path == "/api/access/self-enroll/start") {
                respond(res, 200, enrollStartBody);
                return true;
            }
            if (req.path == "/api/access/self-enroll/cancel") {
                respond(res, 200, enrollCancelBody);
                return true;
            }
            if (hasPrefix(req.path, "/api/access/pending/") ||
                hasPrefix(req.path, "/api/access/devices/")) {
                respond(res, 200, actionBody);
                return true;
            }
            if (req.path == "/api/direct") {
                respond(res, 200, directBody);
                return true;
            }
        }
        return false;
    }
};

std::string makeStatusJson(bool directEnabled) {
    auto doc = MutJsonDoc::object();
    auto root = doc.root();
    root.set("name", "Test PC")
        .set("url", "https://test-pc.ts.net:7443")
        .set("networkError", "")
        .set("connections", 0)
        .set("remoteUnlock", false)
        .set("virtualDisplayDriverInstalled", false)
        .set("virtualDisplayDriverDisabled", false);
    auto codecs = root.addArr("codecs");
    codecs.push("h264").push("hevc");
    auto displays = root.addArr("displays");
    auto disp = displays.pushObj();
    disp.set("id", "disp0")
        .set("name", "Primary")
        .set("width", 1920)
        .set("height", 1080)
        .set("pixelWidth", 1920)
        .set("pixelHeight", 1080)
        .set("refreshRate", 60.0)
        .set("primary", true);
    root.addArr("sessions");
    auto update = root.addObj("update");
    update.set("current", "2.0.0").set("available", "").set("state", "idle");
    auto direct = root.addObj("direct");
    direct.set("enabled", directEnabled).set("port", 7444).set("approvalRequired", true);
    if (directEnabled) {
        direct.set("error", "");
        auto urls = direct.addArr("urls");
        urls.push("https://192.168.1.50:7444#cert="
                  "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41");
    } else {
        direct.addArr("urls");
    }
    return doc.dump();
}

std::string makeTlsJson() {
    auto doc = MutJsonDoc::object();
    auto tls = doc.root().addObj("tls");
    tls.set("certSha256",
            "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41")
        .set("certSha256Display",
             "3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:"
             "E1:00:CD:8E:9B:41")
        .set("shortCode", "7WFX-9CTF")
        .set("notAfter", "2028-01-30T06:22:47Z");
    doc.root().set("certPath", "C:\\ProgramData\\TailRemote\\tls\\cert.der");
    return doc.dump();
}

std::string makeDirectBody() {
    auto doc = MutJsonDoc::object();
    auto root = doc.root();
    root.set("enabled", true).set("port", 7444).set("approvalRequired", true);
    auto urls = root.addArr("urls");
    urls.push("https://192.168.1.20:7444#cert="
              "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41");
    return doc.dump();
}

} // namespace

int main() {
    wchar_t tempBase[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(tempBase), tempBase) > 0);
    const std::wstring testDir =
        fs::join(tempBase, L"tr-cli-commands-test-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removeAll(testDir);
    CHECK(fs::createDirectories(testDir));
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { (void)fs::removeAll(dir); }
    } cleanup{testDir};
    const std::wstring outPath = fs::join(testDir, L"stdout.txt");
    const std::wstring errPath = fs::join(testDir, L"stderr.txt");

    FakeAdmin fake;
    fake.setStandard();
    fake.statusJson = makeStatusJson(false);
    fake.tlsJson = makeTlsJson();
    fake.directBody = makeDirectBody();

    http::Server srv;
    CHECK(srv.wsaOk());
    // Register real routes so the server reads POST bodies before dispatching
    // (the pre-routing hook runs before the body is consumed).
    auto route = [&](const http::Request& req, http::Response& res) {
        (void)fake.handle(req, res);
    };
    srv.Get("/api/access", route);
    srv.Get("/api/status", route);
    srv.Get("/api/tls", route);
    srv.Post("/api/access/self-enroll/start", route);
    srv.Post("/api/access/self-enroll/cancel", route);
    srv.Post("/api/access/pending/{id}/approve", route);
    srv.Post("/api/access/pending/{id}/deny", route);
    srv.Post("/api/access/devices/{id}/revoke", route);
    srv.Post("/api/direct", route);
    const int port = srv.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    const std::string origin = "http://127.0.0.1:" + std::to_string(port);
    fake.enrollStartBody = "{\"url\":\"http://127.0.0.1:" + std::to_string(port) +
                           "/enroll\",\"expiresAt\":1700000000}";
    std::thread serverThread([&] { srv.listen_after_bind(); });
    struct ServerStop {
        http::Server& s;
        std::thread& t;
        ServerStop(http::Server& server, std::thread& thread) : s(server), t(thread) {}
        ~ServerStop() {
            s.stop();
            if (t.joinable()) t.join();
        }
    } serverStop{srv, serverThread};

    std::string out, err;
    int code = 0;
    FakeAdmin::Capture cap;

    // 1. Human and JSON list/pending/devices rendering.
    {
        const std::string expectedList =
            "Pending requests: 2\n"
            "  - id: 11112222333344445555666677778888\n"
            "    code: ABC123\n"
            "    device: Alice\n"
            "    address: 100.64.0.2\n"
            "    expiresAt: 9999999999\n"
            "  - id: 22223333444455556666777788889999\n"
            "    code: DEF456\n"
            "    device: Bob\n"
            "    address: 192.0.2.7\n"
            "    expiresAt: 9999999998\n"
            "Approved devices: 2\n"
            "  - id: aaaabbbbccccddddeeeeffff00001111\n"
            "    label: Dev One\n"
            "    kind: attended\n"
            "    lastSeen: 123\n"
            "  - id: bbbbccccddddeeeeffff000011112222\n"
            "    label: Automation\n"
            "    kind: unattended\n"
            "    lastSeen: never\n";
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "list")); }, out, err);
        CHECK(code == 0);
        CHECK(out == expectedList);
        CHECK(err.empty());
        CHECK(fake.find("GET", "/api/access", cap));
        CHECK(cap.origin == origin);
        CHECK(cap.body.empty());
        CHECK(cap.contentType.empty());

        const std::string expectedPending =
            "Pending requests: 2\n"
            "  - id: 11112222333344445555666677778888\n"
            "    code: ABC123\n"
            "    device: Alice\n"
            "    address: 100.64.0.2\n"
            "    expiresAt: 9999999999\n"
            "  - id: 22223333444455556666777788889999\n"
            "    code: DEF456\n"
            "    device: Bob\n"
            "    address: 192.0.2.7\n"
            "    expiresAt: 9999999998\n";
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "pending")); }, out, err);
        CHECK(code == 0);
        CHECK(out == expectedPending);
        CHECK(err.empty());

        const std::string expectedDevices =
            "Approved devices: 2\n"
            "  - id: aaaabbbbccccddddeeeeffff00001111\n"
            "    label: Dev One\n"
            "    kind: attended\n"
            "    lastSeen: 123\n"
            "  - id: bbbbccccddddeeeeffff000011112222\n"
            "    label: Automation\n"
            "    kind: unattended\n"
            "    lastSeen: never\n";
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "devices")); }, out, err);
        CHECK(code == 0);
        CHECK(out == expectedDevices);
        CHECK(err.empty());

        const std::string stateText = fake.stateJson();
        std::string jsonArgs = "list";
        auto listJsonArgs = accessArgs(port, jsonArgs);
        listJsonArgs.push_back("--json");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(listJsonArgs); }, out, err);
        CHECK(code == 0);
        CHECK(out == stateText + "\n");
        CHECK(err.empty());

        auto pendingJsonArgs = accessArgs(port, "pending");
        pendingJsonArgs.push_back("--json");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(pendingJsonArgs); }, out, err);
        CHECK(code == 0);
        CHECK(err.empty());
        {
            JsonDoc doc = JsonDoc::parse(out);
            CHECK(doc.isObject());
            CHECK(doc.root()["pending"].isArray());
            CHECK(doc.root()["pending"].size() == 2);
            CHECK(!doc.root().contains("devices"));
            bool matched = false;
            doc.root()["pending"].forEachArray([&](JsonVal p) {
                if (p.str("id") == "11112222333344445555666677778888" &&
                    p.str("code") == "ABC123" && p.str("name") == "Alice" &&
                    p.str("ip") == "100.64.0.2")
                    matched = true;
            });
            CHECK(matched);
        }

        auto devicesJsonArgs = accessArgs(port, "devices");
        devicesJsonArgs.push_back("--json");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(devicesJsonArgs); }, out, err);
        CHECK(code == 0);
        CHECK(err.empty());
        {
            JsonDoc doc = JsonDoc::parse(out);
            CHECK(doc.isObject());
            CHECK(doc.root()["devices"].isArray());
            CHECK(doc.root()["devices"].size() == 2);
            CHECK(!doc.root().contains("pending"));
            bool matched = false;
            doc.root()["devices"].forEachArray([&](JsonVal d) {
                if (d.str("id") == "bbbbccccddddeeeeffff000011112222" &&
                    d.boolean("unattended", false) && d.i64("lastSeen", -1) == 0)
                    matched = true;
            });
            CHECK(matched);
        }
    }

    // 2. Approve/deny by full id and by 6-character display code.
    {
        const std::string id1 = "11112222333344445555666677778888";
        const std::string id2 = "22223333444455556666777788889999";
        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "approve", id1)); }, out, err);
        CHECK(code == 0);
        CHECK(out == "Approved pending request " + id1 + ".\n");
        CHECK(err.empty());
        CHECK(fake.find("POST", "/api/access/pending/" + id1 + "/approve", cap));
        CHECK(cap.body.empty());
        CHECK(cap.contentType.empty());
        CHECK(cap.origin == origin);
        CHECK(fake.count("POST", "/api/access/pending/" + id1 + "/approve") == 1);

        // Lowercase + surrounding spaces resolve to the canonical display code.
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "approve", " abc123 ")); },
                          out, err);
        CHECK(code == 0);
        CHECK(out == "Approved pending request " + id1 + " (code ABC123).\n");
        CHECK(err.empty());
        CHECK(fake.count("POST", "/api/access/pending/" + id1 + "/approve") == 2);
        CHECK(fake.count("POST", "/api/access/pending/" + id2 + "/approve") == 0);

        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "deny", "def456")); }, out,
                          err);
        CHECK(code == 0);
        CHECK(out == "Denied pending request " + id2 + " (code DEF456).\n");
        CHECK(err.empty());
        CHECK(fake.find("POST", "/api/access/pending/" + id2 + "/deny", cap));
        CHECK(cap.body.empty());
        CHECK(cap.origin == origin);

        fake.setActionBody("{\"ok\":true,\"requestId\":\"" + id1 + "\",\"state\":\"approved\"}");
        auto jsonArgs = accessArgs(port, "approve", id1);
        jsonArgs.push_back("--json");
        code = captureRun(outPath, errPath, [&] { return cli::runAccess(jsonArgs); }, out, err);
        CHECK(code == 0);
        CHECK(out == "{\"ok\":true,\"requestId\":\"" + id1 +
                         "\",\"state\":\"approved\"}\n");
        CHECK(err.empty());
    }

    // 3. Ambiguous, unknown, malformed, and unsafe pending identifiers fail
    //    before any action POST.
    {
        const std::string id1 = "11112222333344445555666677778888";
        const std::string id2 = "22223333444455556666777788889999";
        std::vector<FakeAdmin::Pending> dup = {
            {id1, "SAME12", "", "One", "100.64.0.2", "100.64.0.2", "", 9999999999LL},
            {id2, "SAME12", "", "Two", "100.64.0.3", "100.64.0.3", "", 9999999999LL},
        };
        fake.setPending(dup);
        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "approve", "SAME12")); },
                          out, err);
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Multiple pending requests share that code; use the full id.") !=
              std::string::npos);
        CHECK(fake.count("POST", "/api/access/pending/" + id1 + "/approve") == 0);
        CHECK(fake.count("POST", "/api/access/pending/" + id2 + "/approve") == 0);
        CHECK(fake.count("GET", "/api/access") == 1);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "approve", "NOPE99")); },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Pending request not found.") != std::string::npos);
        CHECK(fake.total() == 1);
        CHECK(fake.count("GET", "/api/access") == 1);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "deny", "ABC")); }, out, err);
        CHECK(code != 0);
        CHECK(err.find("Pending request not found.") != std::string::npos);
        CHECK(fake.total() == 1);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              return cli::runAccess(
                                  accessArgs(port, "approve", std::string(128, 'a')));
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Invalid pending request id or code.") != std::string::npos);
        CHECK(fake.total() == 0);

        std::vector<FakeAdmin::Pending> badId = {
            {"bad/id", "BAD123", "", "Bad", "100.64.0.2", "100.64.0.2", "", 9999999999LL},
        };
        fake.setPending(badId);
        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "approve", "bad/id")); },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Invalid pending request id.") != std::string::npos);
        CHECK(fake.count("GET", "/api/access") == 1);
        CHECK(fake.count("POST", "/api/access/pending/bad/id/approve") == 0);
        fake.setPending(dup);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "approve",
                                                               "--port", std::to_string(port)};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Missing pending request id or code.") != std::string::npos);
        CHECK(fake.total() == 0);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "approve",
                                                               id1, "extra", "--port",
                                                               std::to_string(port)};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Unknown option for access command.") != std::string::npos);
        CHECK(fake.total() == 0);
    }

    // 4. Revoke paths and admin API errors.
    {
        fake.setStandard();
        fake.setActionBody("{\"ok\":true,\"sessionsClosed\":2}");
        const std::string deviceId = "aaaabbbbccccddddeeeeffff00001111";
        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "revoke", deviceId)); },
                          out, err);
        CHECK(code == 0);
        CHECK(out == "Revoked device " + deviceId + " (sessions closed: 2).\n");
        CHECK(err.empty());
        CHECK(fake.find("POST", "/api/access/devices/" + deviceId + "/revoke", cap));
        CHECK(cap.body.empty());
        CHECK(cap.origin == origin);
        CHECK(cap.contentType.empty());

        auto jsonArgs = accessArgs(port, "revoke", deviceId);
        jsonArgs.push_back("--json");
        code = captureRun(outPath, errPath, [&] { return cli::runAccess(jsonArgs); }, out, err);
        CHECK(code == 0);
        CHECK(out == "{\"ok\":true,\"sessionsClosed\":2}\n");
        CHECK(err.empty());

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "revoke", "bad id!")); },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Invalid device id. Use an id shown by `tailremote access devices`.") !=
              std::string::npos);
        CHECK(fake.total() == 0);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "revoke",
                                                               "--port", std::to_string(port)};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Missing device id.") != std::string::npos);
        CHECK(fake.total() == 0);

        fake.force("/api/access/devices/" + deviceId + "/revoke", 403,
                   "{\"error\":\"Local access required.\"}");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "revoke", deviceId)); },
                          out, err);
        fake.clearForce();
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Local access required. Run this command as the host user or an elevated "
                       "administrator.") != std::string::npos);
        CHECK(err.find("tr_device") == std::string::npos);
    }

    // 5. List/state errors, invalid responses, and argument validation.
    {
        fake.setStandard();
        fake.clearCaptures();
        fake.force("/api/access", 500, "{\"error\":\"access store unavailable\"}");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "list")); }, out, err);
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Error: access store unavailable\n") != std::string::npos);

        auto listJsonArgs = accessArgs(port, "list");
        listJsonArgs.push_back("--json");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(listJsonArgs); }, out, err);
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Error: access store unavailable\n") != std::string::npos);

        fake.force("/api/access", 403, "{\"error\":\"Forbidden\"}");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "devices")); }, out, err);
        fake.clearForce();
        CHECK(code != 0);
        CHECK(err.find("Forbidden Run this command as the host user or an elevated "
                       "administrator.") != std::string::npos);

        fake.force("/api/access", 200, "not json");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "pending")); }, out, err);
        fake.clearForce();
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Invalid response from the local admin endpoint.") != std::string::npos);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "list",
                                                               "--bogus", "--port",
                                                               std::to_string(port)};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Unknown option for access command.") != std::string::npos);
        CHECK(fake.total() == 0);

        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "list",
                                                               "--port"};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Missing value after --port.") != std::string::npos);

        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "list",
                                                               "--port", "0"};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Invalid --port value.") != std::string::npos);

        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "frobnicate"};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Unknown access subcommand.") != std::string::npos);

        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "--help"};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code == 0);
        CHECK(out.find("Usage: tailremote access <command>") != std::string::npos);
        CHECK(err.empty());
    }

    // 6. Same-host Serve enrollment start/cancel.
    {
        fake.clearCaptures();
        fake.clearForce();
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "enroll")); }, out, err);
        CHECK(code == 0);
        CHECK(out == "Enrollment URL: http://127.0.0.1:" + std::to_string(port) +
                          "/enroll\nExpires at: 1700000000\n"
                          "Open it in the owner's browser on this host within the expiry window.\n");
        CHECK(err.empty());
        CHECK(fake.find("POST", "/api/access/self-enroll/start", cap));
        CHECK(cap.body.empty());
        CHECK(cap.contentType.empty());
        CHECK(cap.origin == origin);

        auto jsonArgs = accessArgs(port, "enroll");
        jsonArgs.push_back("--json");
        code = captureRun(outPath, errPath, [&] { return cli::runAccess(jsonArgs); }, out, err);
        CHECK(code == 0);
        CHECK(out == fake.enrollStartBody + "\n");
        CHECK(err.empty());

        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "enroll", "--cancel")); },
                          out, err);
        CHECK(code == 0);
        CHECK(out == "Enrollment cancelled.\n");
        CHECK(err.empty());
        CHECK(fake.find("POST", "/api/access/self-enroll/cancel", cap));
        CHECK(cap.body.empty());
        CHECK(cap.origin == origin);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "enroll",
                                                               "--cancel", "--open", "--port",
                                                               std::to_string(port)};
                              return cli::runAccess(args);
                          },
                          out, err);
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("--open cannot be combined with --cancel.") != std::string::npos);
        CHECK(fake.total() == 0);

        // A malformed enrollment URL must be rejected before any browser launch.
        fake.force("/api/access/self-enroll/start", 200,
                   "{\"url\":\"https://evil.example/enroll\",\"expiresAt\":1700000000}");
        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] {
                              std::vector<std::string> args = {"tailremote", "access", "enroll",
                                                               "--open", "--port",
                                                               std::to_string(port)};
                              return cli::runAccess(args);
                          },
                          out, err);
        fake.clearForce();
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("The local admin endpoint returned an invalid enrollment URL.") !=
              std::string::npos);
        CHECK(fake.count("POST", "/api/access/self-enroll/start") == 1);

        fake.force("/api/access/self-enroll/start", 500,
                   "{\"error\":\"Serve is not available for enrollment.\"}");
        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "enroll")); }, out, err);
        fake.clearForce();
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Serve is not available for enrollment.") != std::string::npos);

        code = captureRun(outPath, errPath,
                          [&] { return cli::runAccess(accessArgs(port, "enroll", "--bogus")); },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Unknown option for `access enroll`.") != std::string::npos);
    }

    // 7. Status/URL through the real local-admin seam: JSON fetch + text render.
    {
        cli::testing::setApiPortOverride(port);
        fake.statusJson = makeStatusJson(false);
        fake.clearCaptures();
        auto status = cli::fetchStatus();
        CHECK(status.has_value());
        CHECK(status->root().str("name") == "Test PC");
        CHECK(status->root().str("url") == "https://test-pc.ts.net:7443");
        CHECK(status->root()["direct"].boolean("approvalRequired", false));
        CHECK(fake.find("GET", "/api/status", cap));
        CHECK(cap.origin == origin);
        CHECK(cap.contentType.empty());

        code = captureRun(outPath, errPath, [&] { return cli::emitStatus(*status, false); }, out,
                          err);
        CHECK(code == 0);
        CHECK(err.empty());
        CHECK(out.rfind("Device:   Test PC\n", 0) == 0);
        CHECK(out.find("Version:  2.0.0\n") != std::string::npos);
        CHECK(out.find("Host:     Windows ") != std::string::npos);
        CHECK(out.find(", service=none, codecs=h264,hevc, vdd=") != std::string::npos);
        CHECK(out.find("Status:   Ready\n") != std::string::npos);
        CHECK(out.find("URL:      https://test-pc.ts.net:7443\n") != std::string::npos);
        CHECK(out.find("Direct:   disabled\n") != std::string::npos);
        CHECK(out.find("Displays:\n  - Primary (1920x1080, 60Hz, primary)\n") != std::string::npos);
        CHECK(out.find("Sessions: none\n") != std::string::npos);
        CHECK(out.find("token") == std::string::npos);
        CHECK(out.find("shareUrl") == std::string::npos);

        // Direct enabled adds the HTTPS URL list and certificate details.
        fake.statusJson = makeStatusJson(true);
        fake.tlsJson = makeTlsJson();
        fake.clearCaptures();
        auto directStatus = cli::fetchStatus();
        CHECK(directStatus.has_value());
        CHECK(directStatus->root()["direct"].boolean("enabled", false));
        code = captureRun(outPath, errPath,
                          [&] { return cli::emitStatus(*directStatus, false); }, out, err);
        CHECK(code == 0);
        CHECK(err.empty());
        CHECK(out.find("Direct:   enabled (port 7444)\n  - https://192.168.1.50:7444#cert="
                       "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41\n") !=
              std::string::npos);
        CHECK(out.find("Certificate: self-signed; SHA-256 3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:"
                       "67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41; code "
                       "7WFX-9CTF; valid until 2028-01-30T06:22:47Z\n") != std::string::npos);
        CHECK(out.find("Certificate path: C:\\ProgramData\\TailRemote\\tls\\cert.der\n") !=
              std::string::npos);
        CHECK(fake.find("GET", "/api/tls", cap));

        // `tailremote url` uses the same local-admin path.
        code = captureRun(outPath, errPath,
                          [&] { return tv::runCli(cliArgs("url"), false); }, out, err);
        CHECK(code == 0);
        CHECK(out == "https://test-pc.ts.net:7443\n");
        CHECK(err.empty());
        cli::testing::setApiPortOverride(0);
    }

    // 8. `direct rotate-cert` against the local admin endpoint.
    {
        cli::testing::setApiPortOverride(port);
        fake.clearForce();
        fake.directBody = makeDirectBody();
        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return tv::runCli({"tailremote", "direct", "rotate-cert"}, false); },
                          out, err);
        CHECK(code == 0);
        CHECK(err.empty());
        CHECK(out == "Direct:   enabled (port 7444)\nURLs:\n  - https://192.168.1.20:7444#cert="
                      "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41\n");
        CHECK(out.find("token") == std::string::npos);
        CHECK(fake.find("POST", "/api/direct", cap));
        CHECK(cap.body == "{\"rotateCertificate\":true}");
        CHECK(cap.contentType == "application/json");
        CHECK(cap.origin == origin);

        fake.force("/api/direct", 500,
                   "{\"error\":\"Could not rotate the Direct Network certificate: disk full\"}");
        code = captureRun(outPath, errPath,
                          [&] { return tv::runCli({"tailremote", "direct", "rotate-cert"}, false); },
                          out, err);
        fake.clearForce();
        CHECK(code != 0);
        CHECK(out.empty());
        CHECK(err.find("Error: Could not rotate the Direct Network certificate: disk full\n") !=
              std::string::npos);

        fake.clearCaptures();
        code = captureRun(outPath, errPath,
                          [&] { return tv::runCli({"tailremote", "direct"}, false); }, out, err);
        CHECK(code != 0);
        CHECK(err.find("Usage: tailremote direct on [--port N] | off | rotate-cert") !=
              std::string::npos);
        CHECK(fake.total() == 0);

        code = captureRun(outPath, errPath,
                          [&] { return tv::runCli({"tailremote", "direct", "bogus"}, false); },
                          out, err);
        CHECK(code != 0);
        CHECK(err.find("Unknown direct subcommand: bogus") != std::string::npos);
        CHECK(fake.total() == 0);

        cli::testing::setApiPortOverride(0);
    }

    std::puts("test_cli_commands: ALL PASSED");
    return 0;
}
