// Tests for `tailremote access device add` against an isolated loopback admin
// endpoint. The fake endpoint ignores the local key; the test drives the real
// CLI argument parsing, exclusive pre-create, file payload, stdout/stderr
// handling, and rollback paths.
#include <winsock2.h>
#include <windows.h>
#include <io.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "I18n.h"
#include "SettingsStore.h"
#include "TailHTTP.h"
#include "WinFs.h"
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

bool writeFileRaw(const std::wstring& path, const std::string& data) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    const bool ok = data.empty() ||
                    (WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &wrote,
                               nullptr) &&
                     wrote == static_cast<DWORD>(data.size()));
    CloseHandle(file);
    return ok;
}

bool fileExists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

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
    out = readFileRaw(outPath);
    err = readFileRaw(errPath);
    DeleteFileW(outPath.c_str());
    DeleteFileW(errPath.c_str());
}

struct FakeState {
    int requests = 0;
    int responseStatus = 201;
    std::string responseBody;
    std::string lastBody;
    std::string lastOrigin;
    std::string lastContentType;
    std::wstring probePath;
    bool probeExistsAtRequest = false;
    uint64_t probeSizeAtRequest = 0;
    bool corruptProbeOnRequest = false;
};

std::vector<std::string> deviceArgs(int port, const std::string& label,
                                    const std::string& cookieOut, bool json = false,
                                    bool includeUnattended = true, bool includeCookie = true) {
    std::vector<std::string> args{"tailremote", "access", "device", "add", "--port",
                                  std::to_string(port)};
    if (!label.empty()) {
        args.push_back("--label");
        args.push_back(label);
    }
    if (includeUnattended) args.push_back("--unattended");
    if (includeCookie) {
        args.push_back("--cookie-out");
        args.push_back(cookieOut);
    }
    if (json) args.push_back("--json");
    return args;
}

std::string successResponse(const std::string& token, const std::string& id,
                            const std::string& label) {
    return "{\"ok\":true,\"device\":{\"id\":\"" + id + "\",\"name\":\"" + label +
           "\",\"unattended\":true},\"cookie\":{\"name\":\"tr_device\",\"value\":\"" + token +
           "\",\"attributes\":\"HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000\","
           "\"setCookie\":\"tr_device=" +
           token +
           "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=31536000\"}}";
}

} // namespace

int main() {
    wchar_t tempBase[MAX_PATH]{};
    CHECK(GetTempPathW(ARRAYSIZE(tempBase), tempBase) > 0);
    const std::wstring testDir =
        fs::join(tempBase, L"tr-cli-access-test-" + std::to_wstring(GetCurrentProcessId()));
    (void)fs::removeAll(testDir);
    CHECK(fs::createDirectories(testDir));
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { (void)fs::removeAll(dir); }
    } cleanup{testDir};

    http::Server srv;
    CHECK(srv.wsaOk());
    const int port = srv.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);

    FakeState state;
    srv.Post("/api/access/devices", [&](const http::Request& r, http::Response& res) {
        ++state.requests;
        state.lastBody = r.body;
        state.lastOrigin = r.get_header_value("Origin");
        state.lastContentType = r.get_header_value("Content-Type");
        if (!state.probePath.empty()) {
            state.probeExistsAtRequest = fileExists(state.probePath);
            const std::string before = readFileRaw(state.probePath);
            state.probeSizeAtRequest = before.size();
            if (state.corruptProbeOnRequest) {
                HANDLE file = CreateFileW(state.probePath.c_str(), GENERIC_WRITE,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE |
                                              FILE_SHARE_DELETE,
                                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                          nullptr);
                if (file != INVALID_HANDLE_VALUE) {
                    DWORD wrote = 0;
                    static const char junk[] = "x";
                    WriteFile(file, junk, 1, &wrote, nullptr);
                    CloseHandle(file);
                }
            }
        }
        res.status = state.responseStatus;
        res.set_content(state.responseBody, "application/json");
    });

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

    const std::wstring outPath = fs::join(testDir, L"stdout.txt");
    const std::wstring errPath = fs::join(testDir, L"stderr.txt");
    const std::string kToken =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::string kSecondToken =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const std::string kDeviceId = "0123456789abcdef0123456789abcdef";
    const std::string kSecondDeviceId = "fedcba9876543210fedcba9876543210";

    auto run = [&](const std::vector<std::string>& args, std::string& out, std::string& err) {
        if (!captureBegin(outPath, errPath)) return -999;
        const int code = cli::runAccess(args);
        captureEnd(outPath, errPath, out, err);
        return code;
    };

    // Successful creation: pre-created empty file is visible to the admin
    // endpoint before it responds, then receives the exact cookie line.
    {
        const std::wstring cookiePath = fs::join(testDir, L"Automation.cookie");
        const std::string cookieArg = i18n::toUtf8(cookiePath);
        state.responseStatus = 201;
        state.responseBody = successResponse(kToken, kDeviceId, "Automation");
        state.requests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        state.probeSizeAtRequest = 999;
        std::string out, err;
        const int code = run(deviceArgs(port, "Automation", cookieArg), out, err);
        CHECK(code == 0);
        CHECK(state.requests == 1);
        CHECK(state.lastBody == "{\"label\":\"Automation\",\"unattended\":true}");
        CHECK(state.lastOrigin == "http://127.0.0.1:" + std::to_string(port));
        CHECK(state.lastContentType == "application/json");
        CHECK(state.probeExistsAtRequest);
        CHECK(state.probeSizeAtRequest == 0);
        CHECK(fileExists(cookiePath));
        CHECK(readFileRaw(cookiePath) == "tr_device=" + kToken + "\n");
        CHECK(settings::verifyLocalKeyAcl(cookiePath, true));
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
        CHECK(out.find("Device created.") != std::string::npos);
        CHECK(out.find("Device ID: " + kDeviceId) != std::string::npos);
        CHECK(out.find("Label: Automation") != std::string::npos);
        CHECK(out.find("tr_device=") == std::string::npos);
        CHECK(err.empty());
    }

    // JSON mode prints the device and cookie path, never the raw cookie.
    {
        const std::wstring cookiePath = fs::join(testDir, L"LivingRoom.cookie");
        const std::string cookieArg = i18n::toUtf8(cookiePath);
        state.responseStatus = 201;
        state.responseBody = successResponse(kSecondToken, kSecondDeviceId, "Living room TV");
        state.requests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        std::string out, err;
        const int code =
            run(deviceArgs(port, "Living room TV", cookieArg, /*json=*/true), out, err);
        CHECK(code == 0);
        CHECK(state.requests == 1);
        CHECK(readFileRaw(cookiePath) == "tr_device=" + kSecondToken + "\n");
        CHECK(out.find(kSecondToken) == std::string::npos);
        CHECK(err.find(kSecondToken) == std::string::npos);
        CHECK(out.find("tr_device=") == std::string::npos);
        JsonDoc doc = JsonDoc::parse(out);
        CHECK(doc.isObject());
        CHECK(doc.root().boolean("ok", false));
        CHECK(doc.root().str("cookieOut") == cookieArg);
        CHECK(doc.root()["device"].str("id") == kSecondDeviceId);
        CHECK(doc.root()["device"].boolean("unattended", false));
        CHECK(err.empty());
    }

    // Exclusive pre-create refuses an existing file before contacting the host.
    {
        const std::wstring cookiePath = fs::join(testDir, L"Exists.cookie");
        CHECK(writeFileRaw(cookiePath, "keep\n"));
        state.responseStatus = 201;
        state.responseBody = successResponse(kToken, kDeviceId, "Exists");
        state.requests = 0;
        state.probePath.clear();
        std::string out, err;
        const int code =
            run(deviceArgs(port, "Exists", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.requests == 0);
        CHECK(readFileRaw(cookiePath) == "keep\n");
        CHECK(err.find("already exists") != std::string::npos);
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
    }

    // Required options fail before creating the output file or calling the API.
    {
        const std::wstring missingFile = fs::join(testDir, L"Missing.cookie");
        const std::string cookieArg = i18n::toUtf8(missingFile);
        state.requests = 0;
        std::string out, err;
        CHECK(run(deviceArgs(port, "NoUnattended", cookieArg, false, false, true), out, err) != 0);
        CHECK(err.find("--unattended is required") != std::string::npos);
        CHECK(!fileExists(missingFile));
        CHECK(run(deviceArgs(port, "NoCookie", cookieArg, false, true, false), out, err) != 0);
        CHECK(err.find("--cookie-out") != std::string::npos);
        CHECK(run(deviceArgs(port, "", cookieArg), out, err) != 0);
        CHECK(err.find("--label") != std::string::npos);
        CHECK(!fileExists(missingFile));
        CHECK(run(deviceArgs(port, "Dash", "-"), out, err) != 0);
        CHECK(err.find("not supported") != std::string::npos);
        CHECK(!fileExists(missingFile));
        CHECK(state.requests == 0);
    }

    // Persist/API failure removes the pre-created file and never prints a token.
    {
        const std::wstring cookiePath = fs::join(testDir, L"ApiFail.cookie");
        state.responseStatus = 500;
        state.responseBody = "{\"error\":\"Failed to persist device.\"}";
        state.requests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        std::string out, err;
        const int code =
            run(deviceArgs(port, "ApiFail", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.requests == 1);
        CHECK(state.probeExistsAtRequest);
        CHECK(!fileExists(cookiePath));
        CHECK(err.find("Failed to persist device.") != std::string::npos);
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
    }

    // Invalid response removes the pre-created file.
    {
        const std::wstring cookiePath = fs::join(testDir, L"BadResponse.cookie");
        state.responseStatus = 201;
        state.responseBody = successResponse("abc", kDeviceId, "BadResponse");
        state.requests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        std::string out, err;
        const int code =
            run(deviceArgs(port, "BadResponse", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.requests == 1);
        CHECK(state.probeExistsAtRequest);
        CHECK(!fileExists(cookiePath));
        CHECK(err.find("invalid device response") != std::string::npos);
        CHECK(out.find("abc") == std::string::npos);
        CHECK(err.find("tr_device=abc") == std::string::npos);
    }

    // A write failure after the device was created removes the file and tells
    // the caller to inspect/revoke the newest device.
    {
        const std::wstring cookiePath = fs::join(testDir, L"WriteFail.cookie");
        state.responseStatus = 201;
        state.responseBody = successResponse(kToken, kDeviceId, "WriteFail");
        state.requests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = true;
        state.probeExistsAtRequest = false;
        state.probeSizeAtRequest = 999;
        std::string out, err;
        const int code =
            run(deviceArgs(port, "WriteFail", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.requests == 1);
        CHECK(state.probeExistsAtRequest);
        CHECK(state.probeSizeAtRequest == 0);
        CHECK(!fileExists(cookiePath));
        CHECK(err.find("cookie could not be written") != std::string::npos);
        CHECK(err.find("revoke the newest device") != std::string::npos);
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
    }

    std::puts("test_cli_access: ALL PASSED");
    return 0;
}
