#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include "TailHTTP.h"
#include "TlsIdentity.h"
#include "WinFs.h"
#include <algorithm>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace tv;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        if (!(cond)) {                                                              \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                               \
        }                                                                           \
    } while (0)

namespace {

using HttpHandle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;

struct HttpResult {
    bool ok = false;
    int status = 0;
    std::string body;
    DWORD error = 0;
};

// Small WinHTTP client used only by this test. For TLS it intentionally
// ignores trust/hostname errors so the test validates the server-side
// SChannel handshake and HTTP transport, not Windows' trust store.
HttpResult sendRequest(int port, const wchar_t* method, const wchar_t* path,
                       const std::string& body, bool secure) {
    HttpResult out;
    HttpHandle session(WinHttpOpen(L"TailRemoteTlsTransportTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0),
                       WinHttpCloseHandle);
    if (!session) {
        out.error = GetLastError();
        return out;
    }
    WinHttpSetTimeouts(session.get(), 5000, 5000, 5000, 5000);
    HttpHandle connect(WinHttpConnect(session.get(), L"127.0.0.1", static_cast<INTERNET_PORT>(port), 0),
                       WinHttpCloseHandle);
    if (!connect) {
        out.error = GetLastError();
        return out;
    }
    HttpHandle request(WinHttpOpenRequest(connect.get(), method, path, nullptr, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES,
                                          secure ? WINHTTP_FLAG_SECURE : 0),
                       WinHttpCloseHandle);
    if (!request) {
        out.error = GetLastError();
        return out;
    }
    DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    (void)WinHttpSetOption(request.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects));
    if (secure) {
        // The server presents a self-signed leaf with no revocation information.
        // WinHTTP does not define SECURITY_FLAG_IGNORE_REVOCATION; ignoring the
        // unknown CA also means no revocation check can be performed.
        DWORD security = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE |
                         SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_SECURITY_FLAGS, &security, sizeof(security))) {
            out.error = GetLastError();
            return out;
        }
    }
    const DWORD bodyLen = static_cast<DWORD>(body.size());
    LPVOID bodyPtr = body.empty() ? WINHTTP_NO_REQUEST_DATA
                                  : static_cast<LPVOID>(const_cast<char*>(body.data()));
    if (!WinHttpSendRequest(request.get(), WINHTTP_NO_ADDITIONAL_HEADERS, 0, bodyPtr, bodyLen, bodyLen, 0) ||
        !WinHttpReceiveResponse(request.get(), nullptr)) {
        out.error = GetLastError();
        return out;
    }
    DWORD status = 0;
    DWORD statusBytes = sizeof(status);
    if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusBytes,
                             WINHTTP_NO_HEADER_INDEX)) {
        out.error = GetLastError();
        return out;
    }
    out.status = static_cast<int>(status);
    char buffer[8192];
    for (;;) {
        DWORD read = 0;
        if (!WinHttpReadData(request.get(), buffer, sizeof(buffer), &read)) {
            out.error = GetLastError();
            return out;
        }
        if (read == 0) break;
        out.body.append(buffer, read);
        if (out.body.size() > 2u * 1024u * 1024u) {
            out.error = ERROR_BUFFER_OVERFLOW;
            return out;
        }
    }
    out.ok = true;
    return out;
}

// A raw plaintext request to the TLS port must never receive an HTTP response.
bool plaintextGetsNoHttp(int port) {
    SOCKET socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (socket == INVALID_SOCKET) return false;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<u_short>(port));
    inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    if (::connect(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        closesocket(socket);
        return false;
    }
    DWORD timeout = 5000;
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    const char request[] = "GET /tls-probe HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    (void)send(socket, request, static_cast<int>(sizeof(request) - 1), 0);
    std::string received;
    char buffer[1024];
    for (;;) {
        const int n = recv(socket, buffer, sizeof(buffer), 0);
        if (n <= 0) break;
        received.append(buffer, static_cast<size_t>(n));
        if (received.size() > 8192) break;
    }
    closesocket(socket);
    return received.find("HTTP/") == std::string::npos;
}

struct ServerRunner {
    http::Server& server;
    std::thread thread;
    explicit ServerRunner(http::Server& s) : server(s) {
        thread = std::thread([&server = server] { server.listen_after_bind(); });
    }
    ~ServerRunner() {
        server.stop();
        if (thread.joinable()) thread.join();
    }
};

} // namespace

int main() {
    wchar_t tempRoot[MAX_PATH]{};
    const DWORD tempLen = GetTempPathW(ARRAYSIZE(tempRoot), tempRoot);
    CHECK(tempLen > 0 && tempLen < ARRAYSIZE(tempRoot));
    const std::wstring dir =
        fs::join(tempRoot, L"tr-tls-transport-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                               std::to_wstring(GetTickCount64()));
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { fs::removeAll(dir); }
    } cleanup{dir};

    tls::IdentityOptions options;
    options.directory = dir;
    options.ipv4s = {"127.0.0.1"};
    options.dnsNames = {"localhost"};
    options.deviceId = "dev-win-0123456789";
    std::string err;
    auto identity = tls::Identity::loadOrCreate(options, &err);
    CHECK(identity != nullptr);
    CHECK(identity->metadata().certSha256.size() == 64);

    // 1. HTTPS listener on loopback with SChannel.
    http::Server server;
    CHECK(server.wsaOk());
    CHECK(server.setTlsIdentity(identity, &err));
    server.Get("/tls-probe", [](const http::Request&, http::Response& res) {
        res.set_content("tls-ok", "text/plain");
    });
    server.Post("/tls-echo", [](const http::Request& req, http::Response& res) {
        res.set_content(req.body, "application/octet-stream");
    });
    const int tlsPort = server.bind_to_any_port("127.0.0.1");
    CHECK(tlsPort > 0);
    ServerRunner tlsRunner{server};

    // The identity cannot be swapped on a live listener.
    CHECK(!server.setTlsIdentity(nullptr, &err));
    CHECK(err.find("active") != std::string::npos);

    // 1a. HTTPS GET through the SChannel server.
    HttpResult get = sendRequest(tlsPort, L"GET", L"/tls-probe", {}, true);
    CHECK(get.ok);
    CHECK(get.status == 200);
    CHECK(get.body == "tls-ok");

    // 1b. A body larger than one TLS record exercises multi-record encrypt
    // and decrypt plus SECBUFFER_EXTRA handling on both directions.
    std::string large(70000, '\0');
    for (size_t i = 0; i < large.size(); ++i)
        large[i] = static_cast<char>((i * 31u + 7u) & 0xFFu);
    HttpResult echo = sendRequest(tlsPort, L"POST", L"/tls-echo", large, true);
    CHECK(echo.ok);
    CHECK(echo.status == 200);
    CHECK(echo.body.size() == large.size());
    CHECK(echo.body == large);

    // 1c. Plaintext HTTP on the TLS port must not receive HTTP bytes.
    CHECK(plaintextGetsNoHttp(tlsPort));

    // The listener survives a rejected plaintext connection.
    HttpResult after = sendRequest(tlsPort, L"GET", L"/tls-probe", {}, true);
    CHECK(after.ok);
    CHECK(after.status == 200);
    CHECK(after.body == "tls-ok");

    // 2. A non-loopback listener without TLS is refused (fail closed).
    {
        http::Server plain;
        CHECK(plain.wsaOk());
        CHECK(plain.bind_to_any_port("0.0.0.0") <= 0);
        CHECK(plain.lastError().find("HTTPS") != std::string::npos);
    }

    // 3. The loopback admin/Serve listener remains plain HTTP-capable.
    {
        http::Server loopback;
        CHECK(loopback.wsaOk());
        loopback.Get("/plain", [](const http::Request&, http::Response& res) {
            res.set_content("plain-ok", "text/plain");
        });
        const int plainPort = loopback.bind_to_any_port("127.0.0.1");
        CHECK(plainPort > 0);
        ServerRunner plainRunner{loopback};
        HttpResult plain = sendRequest(plainPort, L"GET", L"/plain", {}, false);
        CHECK(plain.ok);
        CHECK(plain.status == 200);
        CHECK(plain.body == "plain-ok");
    }

    std::puts("test_tls_transport: ALL PASSED");
    return 0;
}
