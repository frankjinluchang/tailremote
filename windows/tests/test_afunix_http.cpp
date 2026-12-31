#include "AfUnixHttp.h"
#include "TestAdmin.h"
#include "WinFs.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>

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

std::string lowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

int testClientAndHeaders() {
    std::mutex mutex;
    std::string seenHost, seenOrigin, seenKey, seenProbe, seenContentType, seenBody;
    std::atomic<int> calls{0};
    // Non-ASCII directory name exercises UTF-8 conversion for the socket path.
    AdminServerFixture fixture(L"é", [&](http::Server& srv) {
        srv.Get("/api/status", [&](const Req& r, Res& res) {
            {
                std::lock_guard lock(mutex);
                seenHost = r.get_header_value("Host");
                seenOrigin = r.get_header_value("Origin");
                seenKey = r.get_header_value("X-TailRemote-Local");
                seenProbe = r.get_header_value("X-Probe");
            }
            ++calls;
            auto doc = MutJsonDoc::object();
            doc.root().set("ok", true).set("channel", "admin");
            reply(res, doc);
            res.set_header("Set-Cookie", "tr_sess=secret; Path=/; HttpOnly");
            res.set_header("Cache-Control", "public, max-age=60");
        });
        srv.Post("/api/settings", [&](const Req& r, Res& res) {
            {
                std::lock_guard lock(mutex);
                seenContentType = r.get_header_value("Content-Type");
                seenBody = r.body;
            }
            auto doc = MutJsonDoc::object();
            doc.root().set("ok", true).set("echo", r.body);
            reply(res, doc);
        });
        srv.Post("/api/update/check", [&](const Req&, Res& res) {
            Sleep(600);
            auto doc = MutJsonDoc::object();
            doc.root().set("ok", true);
            reply(res, doc);
        });
        srv.Get("/api/displays/{id}/modes", [&](const Req& r, Res& res) {
            auto doc = MutJsonDoc::object();
            doc.root().set("ok", true).set("id", r.segment);
            reply(res, doc);
        });
    });
    CHECK(fixture.started);

    http::RequestOptions opts;
    opts.method = L"GET";
    // Non-ASCII path/query and header value exercise w2u() with -1 input.
    opts.path = L"/api/status?probe=café";
    opts.maxBytes = 2 * 1024 * 1024;
    // These headers must be ignored by the admin channel and filtered by the
    // client; the server must still run the admin route.
    const std::wstring hostile = L"Host: evil.example\r\nOrigin: https://evil.example\r\n"
                                 L"X-TailRemote-Local: deadbeef\r\nX-Forwarded-For: 203.0.113.9\r\n"
                                 L"Content-Length: 999\r\nX-Probe: café\r\n";
    opts.headers = hostile.c_str();
    auto resp = http::afUnixRequest(fixture.socketPath, opts, 2000, 2000, 4000);
    CHECK(resp.transportOk);
    CHECK(resp.status == 200);
    CHECK(resp.body.find("\"ok\":true") != std::string::npos);
    CHECK(calls.load() == 1);
    {
        std::lock_guard lock(mutex);
        CHECK(seenHost == "localhost");
        CHECK(seenOrigin.empty());
        CHECK(seenKey.empty());
        CHECK(seenProbe == "caf\xC3\xA9");
    }
    const std::string headers = lowerAscii(resp.headers);
    CHECK(headers.find("set-cookie") == std::string::npos);
    CHECK(headers.find("cache-control: no-store") != std::string::npos);
    CHECK(headers.find("public") == std::string::npos);

    // POST body framing and JSON content type.
    http::RequestOptions post;
    post.method = L"POST";
    post.path = L"/api/settings";
    post.body = R"({"hello":"world"})";
    post.maxBytes = 1024 * 1024;
    auto postResp = http::afUnixRequest(fixture.socketPath, post, 2000, 2000, 4000);
    CHECK(postResp.transportOk);
    CHECK(postResp.status == 200);
    CHECK(postResp.body.find("\"ok\":true") != std::string::npos);
    {
        std::lock_guard lock(mutex);
        CHECK(seenBody == post.body);
        CHECK(seenContentType == "application/json");
    }

    // maxBytes truncation still reports the status.
    http::RequestOptions truncated = post;
    truncated.maxBytes = 8;
    auto truncResp = http::afUnixRequest(fixture.socketPath, truncated, 2000, 2000, 4000);
    CHECK(truncResp.transportOk);
    CHECK(truncResp.truncated);
    CHECK(truncResp.body.size() == 8);

    // Receive timeout is surfaced as WSAETIMEDOUT.
    http::RequestOptions slow;
    slow.method = L"POST";
    slow.path = L"/api/update/check";
    slow.body = "{}";
    slow.maxBytes = 4096;
    auto slowResp = http::afUnixRequest(fixture.socketPath, slow, 1000, 1000, 100);
    CHECK(!slowResp.transportOk);
    CHECK(slowResp.winError == WSAETIMEDOUT);

    // The admin wildcard matcher rejects "." and ".." placeholders.
    http::RequestOptions wildcard;
    wildcard.method = L"GET";
    wildcard.maxBytes = 4096;
    wildcard.path = L"/api/displays/ok/modes";
    auto wildcardOk = http::afUnixRequest(fixture.socketPath, wildcard, 2000, 2000, 4000);
    CHECK(wildcardOk.transportOk);
    CHECK(wildcardOk.status == 200);
    wildcard.path = L"/api/displays/../modes";
    auto wildcardDotDot = http::afUnixRequest(fixture.socketPath, wildcard, 2000, 2000, 4000);
    CHECK(wildcardDotDot.transportOk);
    CHECK(wildcardDotDot.status == 404);
    wildcard.path = L"/api/displays/./modes";
    auto wildcardDot = http::afUnixRequest(fixture.socketPath, wildcard, 2000, 2000, 4000);
    CHECK(wildcardDot.transportOk);
    CHECK(wildcardDot.status == 404);

    // The client validates an explicit override parent too: the fixture's
    // private parent is accepted.
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", fixture.socketPath.c_str()));
    auto overrideResp = http::afUnixRequest(fixture.socketPath, opts, 2000, 2000, 4000);
    CHECK(overrideResp.transportOk);
    CHECK(overrideResp.status == 200);
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", nullptr));

    // A permissive override parent is refused before connecting.
    const std::wstring badDir = uniqueAdminDir(L"override-bad");
    CHECK(!badDir.empty());
    CHECK(fs::createDirectories(badDir));
    CHECK(applyTestSddl(badDir, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"));
    const std::wstring badPath = fs::join(badDir, L"admin.sock");
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", badPath.c_str()));
    auto badResp = http::afUnixRequest(badPath, opts, 500, 500, 500);
    CHECK(!badResp.transportOk);
    CHECK(badResp.winError == WSAEACCES);
    CHECK(badResp.error.find("TAILREMOTE_ADMIN_SOCKET") != std::string::npos);
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", nullptr));
    fs::removeAll(badDir);

    return 0;
}

int testMissingStaleAndLongPaths() {
    const std::wstring dir = uniqueAdminDir(L"paths");
    CHECK(!dir.empty());
    CHECK(fs::createDirectories(dir));

    http::RequestOptions opts;
    opts.method = L"GET";
    opts.path = L"/api/status";
    opts.maxBytes = 4096;

    auto missing = http::afUnixRequest(fs::join(dir, L"missing.sock"), opts, 500, 500, 500);
    CHECK(!missing.transportOk);
    CHECK(missing.status == 0);
    CHECK(missing.winError != 0);

    // A stale socket (listener gone, path still present) is not usable.
    const std::wstring stalePath = fs::join(dir, L"stale.sock");
    std::string utf8;
    const int n = WideCharToMultiByte(CP_UTF8, 0, stalePath.data(), int(stalePath.size()), nullptr, 0,
                                      nullptr, nullptr);
    CHECK(n > 0 && size_t(n) + 1 <= 108);
    utf8.resize(size_t(n));
    WideCharToMultiByte(CP_UTF8, 0, stalePath.data(), int(stalePath.size()), utf8.data(), n, nullptr,
                        nullptr);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, utf8.c_str(), utf8.size() + 1);
    SOCKET raw = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(raw != INVALID_SOCKET);
    CHECK(bind(raw, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == 0);
    CHECK(listen(raw, SOMAXCONN) == 0);
    closesocket(raw);
    auto stale = http::afUnixRequest(stalePath, opts, 500, 500, 500);
    CHECK(!stale.transportOk);
    CHECK(stale.winError != 0);
    DeleteFileW(stalePath.c_str());

    const std::wstring longPath = fs::join(dir, std::wstring(120, L'x'));
    auto tooLong = http::afUnixRequest(longPath, opts, 500, 500, 500);
    CHECK(!tooLong.transportOk);
    CHECK(tooLong.winError == WSAEINVAL);

    fs::removeAll(dir);
    return 0;
}

} // namespace

int main() {
    SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", nullptr);
    if (testClientAndHeaders() != 0) return 1;
    if (testMissingStaleAndLongPaths() != 0) return 1;
    std::puts("test_afunix_http: ALL PASSED");
    return 0;
}
