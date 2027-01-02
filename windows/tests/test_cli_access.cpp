// Tests for `tailremote access` against an isolated AF_UNIX admin endpoint.
// TAILREMOTE_ADMIN_SOCKET points the CLI at a fake socket; the test drives the
// real CLI argument parsing, local code resolution, private cookie pre-create,
// file payload, stdout/stderr handling, and rollback paths.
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
#include "TestAdmin.h"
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
    int listRequests = 0;
    int deviceRequests = 0;
    int actionRequests = 0;
    int deviceStatus = 201;
    int actionStatus = 200;
    std::string accessBody;
    std::string deviceBody;
    std::string actionBody;
    std::string lastDevicePath, lastDeviceBody, lastDeviceOrigin, lastDeviceContentType;
    std::string lastActionPath, lastActionBody, lastActionOrigin;
    std::wstring probePath;
    bool probeExistsAtRequest = false;
    uint64_t probeSizeAtRequest = 0;
    bool corruptProbeOnRequest = false;
};

std::vector<std::string> deviceArgs(int port, const std::string& label,
                                    const std::string& cookieOut, bool json = false,
                                    bool includeUnattended = true, bool includeCookie = true) {
    std::vector<std::string> args{"tailremote", "access", "--port", std::to_string(port),
                                  "device", "add"};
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
           "\",\"platform\":\"automation\",\"unattended\":true,\"secure\":true},"
           "\"cookie\":{\"name\":\"tr_sess\",\"value\":\"" + token +
           "\",\"attributes\":\"Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure\"},"
           "\"credential\":{\"id\":\"" + id + "\",\"secret\":\"" + token + "\"}}";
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

    FakeState state;
    auto probe = [&] {
        if (state.probePath.empty()) return;
        state.probeExistsAtRequest = fileExists(state.probePath);
        state.probeSizeAtRequest = readFileRaw(state.probePath).size();
        if (state.corruptProbeOnRequest) {
            HANDLE file = CreateFileW(state.probePath.c_str(), GENERIC_WRITE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (file != INVALID_HANDLE_VALUE) {
                DWORD wrote = 0;
                static const char junk[] = "x";
                WriteFile(file, junk, 1, &wrote, nullptr);
                CloseHandle(file);
            }
        }
    };
    AdminServerFixture adminFixture(L"cliaccess", [&](http::Server& srv) {
        srv.Get("/api/access", [&](const http::Request&, http::Response& res) {
            ++state.listRequests;
            res.set_content(state.accessBody, "application/json");
        });
        srv.Post("/api/access/devices", [&](const http::Request& r, http::Response& res) {
            ++state.deviceRequests;
            state.lastDevicePath = r.path;
            state.lastDeviceBody = r.body;
            state.lastDeviceOrigin = r.get_header_value("Origin");
            state.lastDeviceContentType = r.get_header_value("Content-Type");
            probe();
            res.status = state.deviceStatus;
            res.set_content(state.deviceBody, "application/json");
        });
        auto action = [&](const http::Request& r, http::Response& res) {
            ++state.actionRequests;
            state.lastActionPath = r.path;
            state.lastActionBody = r.body;
            state.lastActionOrigin = r.get_header_value("Origin");
            res.status = state.actionStatus;
            res.set_content(state.actionBody, "application/json");
        };
        srv.Post("/api/access/pending/{id}/approve", action);
        srv.Post("/api/access/pending/{id}/deny", action);
        srv.Post("/api/access/devices/{id}/revoke", action);
        srv.Post("/api/access/denied/remove", action);
    });
    CHECK(adminFixture.started);
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", adminFixture.socketPath.c_str()));
    const int port = 17581;

    const std::wstring outPath = fs::join(testDir, L"stdout.txt");
    const std::wstring errPath = fs::join(testDir, L"stderr.txt");
    // The CLI prints device IDs, so tokens must be distinct values or the
    // "raw token is never printed" checks would fail for correct output.
    const std::string kToken =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const std::string kSecondToken =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const std::string kDeviceId =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::string kSecondDeviceId =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    auto run = [&](const std::vector<std::string>& args, std::string& out, std::string& err) {
        if (!captureBegin(outPath, errPath)) return -999;
        const int code = cli::runAccess(args);
        captureEnd(outPath, errPath, out, err);
        return code;
    };

    // 1. Successful creation: the private empty file exists before the admin
    // endpoint responds, then receives exactly `tr_sess=<T>\n`.
    {
        const std::wstring cookiePath = fs::join(testDir, L"Automation.cookie");
        const std::string cookieArg = i18n::toUtf8(cookiePath);
        state.deviceStatus = 201;
        state.deviceBody = successResponse(kToken, kDeviceId, "Automation");
        state.deviceRequests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        state.probeSizeAtRequest = 999;
        std::string out, err;
        const int code = run(deviceArgs(port, "Automation", cookieArg), out, err);
        CHECK(code == 0);
        CHECK(state.deviceRequests == 1);
        CHECK(state.lastDeviceBody == "{\"label\":\"Automation\",\"unattended\":true,\"secure\":true}");
        CHECK(state.lastDeviceOrigin.empty());
        CHECK(state.lastDeviceContentType == "application/json");
        CHECK(state.probeExistsAtRequest);
        CHECK(state.probeSizeAtRequest == 0);
        CHECK(fileExists(cookiePath));
        CHECK(readFileRaw(cookiePath) == "tr_sess=" + kToken + "\n");
        CHECK(settings::verifyPathAcl(cookiePath, false, settings::authorizedUserSidBytes(), false,
                                      true));
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
        CHECK(out.find("Device created.") != std::string::npos);
        CHECK(out.find("Device ID: " + kDeviceId) != std::string::npos);
        CHECK(out.find("Label: Automation") != std::string::npos);
        CHECK(out.find("tr_sess=") == std::string::npos);
        CHECK(out.find("tr_device") == std::string::npos);
        CHECK(err.empty());
    }

    // 2. JSON mode prints the device and cookie path, never the raw cookie.
    {
        const std::wstring cookiePath = fs::join(testDir, L"LivingRoom.cookie");
        const std::string cookieArg = i18n::toUtf8(cookiePath);
        state.deviceStatus = 201;
        state.deviceBody = successResponse(kSecondToken, kSecondDeviceId, "Living room TV");
        state.deviceRequests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        std::string out, err;
        const int code = run(deviceArgs(port, "Living room TV", cookieArg, /*json=*/true), out, err);
        CHECK(code == 0);
        CHECK(state.deviceRequests == 1);
        CHECK(readFileRaw(cookiePath) == "tr_sess=" + kSecondToken + "\n");
        CHECK(out.find(kSecondToken) == std::string::npos);
        CHECK(err.find(kSecondToken) == std::string::npos);
        CHECK(out.find("tr_sess=") == std::string::npos);
        JsonDoc doc = JsonDoc::parse(out);
        CHECK(doc.isObject());
        CHECK(doc.root().boolean("ok", false));
        CHECK(doc.root().str("cookieOut") == cookieArg);
        CHECK(doc.root()["device"].str("id") == kSecondDeviceId);
        CHECK(doc.root()["device"].str("platform") == "automation");
        CHECK(doc.root()["device"].boolean("unattended", false));
        CHECK(err.empty());
    }

    // 3. Exclusive pre-create refuses an existing file before contacting the host.
    {
        const std::wstring cookiePath = fs::join(testDir, L"Exists.cookie");
        CHECK(writeFileRaw(cookiePath, "keep\n"));
        state.deviceStatus = 201;
        state.deviceBody = successResponse(kToken, kDeviceId, "Exists");
        state.deviceRequests = 0;
        state.probePath.clear();
        std::string out, err;
        const int code = run(deviceArgs(port, "Exists", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.deviceRequests == 0);
        CHECK(readFileRaw(cookiePath) == "keep\n");
        CHECK(err.find("already exists") != std::string::npos);
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
    }

    // 4. Required options fail before creating the output file or calling the API.
    {
        const std::wstring missingFile = fs::join(testDir, L"Missing.cookie");
        const std::string cookieArg = i18n::toUtf8(missingFile);
        state.deviceRequests = 0;
        state.probePath.clear();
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
        CHECK(err.find("`-`") != std::string::npos);
        CHECK(!fileExists(missingFile));
        CHECK(state.deviceRequests == 0);
    }

    // 5. API failure removes the pre-created file and never prints a token.
    {
        const std::wstring cookiePath = fs::join(testDir, L"ApiFail.cookie");
        state.deviceStatus = 500;
        state.deviceBody = "{\"error\":\"Failed to persist device.\"}";
        state.deviceRequests = 0;
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        std::string out, err;
        const int code = run(deviceArgs(port, "ApiFail", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.deviceRequests == 1);
        CHECK(state.probeExistsAtRequest);
        CHECK(!fileExists(cookiePath));
        CHECK(err.find("Failed to persist device.") != std::string::npos);
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
    }

    // 6. Invalid response removes the file and revokes the ambiguous device.
    {
        const std::wstring cookiePath = fs::join(testDir, L"BadResponse.cookie");
        state.deviceStatus = 201;
        state.deviceBody = successResponse("abc", kDeviceId, "BadResponse");
        state.deviceRequests = 0;
        state.actionRequests = 0;
        state.actionStatus = 200;
        state.actionBody = "{\"ok\":true}";
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = false;
        state.probeExistsAtRequest = false;
        std::string out, err;
        const int code = run(deviceArgs(port, "BadResponse", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.deviceRequests == 1);
        CHECK(state.probeExistsAtRequest);
        CHECK(!fileExists(cookiePath));
        CHECK(err.find("invalid device response") != std::string::npos);
        CHECK(err.find(kDeviceId) != std::string::npos);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/devices/" + kDeviceId + "/revoke");
        CHECK(state.lastActionBody == "{}");
        CHECK(out.find("abc") == std::string::npos);
        CHECK(err.find("tr_sess=abc") == std::string::npos);
    }

    // 7. A write failure after the device was created removes the file, rolls
    // the device back, and reports the device id without exposing the token.
    {
        const std::wstring cookiePath = fs::join(testDir, L"WriteFail.cookie");
        state.deviceStatus = 201;
        state.deviceBody = successResponse(kToken, kDeviceId, "WriteFail");
        state.deviceRequests = 0;
        state.actionRequests = 0;
        state.actionStatus = 200;
        state.actionBody = "{\"ok\":true}";
        state.probePath = cookiePath;
        state.corruptProbeOnRequest = true;
        state.probeExistsAtRequest = false;
        state.probeSizeAtRequest = 999;
        std::string out, err;
        const int code = run(deviceArgs(port, "WriteFail", i18n::toUtf8(cookiePath)), out, err);
        CHECK(code != 0);
        CHECK(state.deviceRequests == 1);
        CHECK(state.probeExistsAtRequest);
        CHECK(state.probeSizeAtRequest == 0);
        CHECK(!fileExists(cookiePath));
        CHECK(err.find("cookie could not be written") != std::string::npos);
        CHECK(err.find(kDeviceId) != std::string::npos);
        CHECK(err.find("revoked") != std::string::npos);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/devices/" + kDeviceId + "/revoke");
        CHECK(out.find(kToken) == std::string::npos);
        CHECK(err.find(kToken) == std::string::npos);
    }

    // 8. approve resolves a display code locally, sends only the pending id,
    // and sends an empty approval body.
    {
        CHECK(i18n::tr("en", i18n::Key::PairApprove) == L"Approve");
        CHECK(i18n::tr("en", i18n::Key::AccessApprove) == L"Approve");
        state.accessBody =
            "{\"enabled\":true,\"pending\":[{\"id\":\"" + kDeviceId +
            "\",\"code\":\"ABCXYZ\",\"name\":\"Phone\",\"platform\":\"iOS\","
            "\"transport\":\"direct\",\"ip\":\"127.0.0.1\",\"expiresAt\":1700000000}],"
            "\"devices\":[],\"denied\":[{\"ip\":\"100.64.0.7\",\"transport\":\"serve\"},"
            "{\"ip\":\"100.64.0.9\",\"transport\":\"direct\"}]}";
        state.listRequests = 0;
        state.actionRequests = 0;
        state.actionStatus = 200;
        state.actionBody = "{\"ok\":true,\"deviceId\":\"" + kDeviceId + "\"}";
        std::string out, err;
        const int code = run({"tailremote", "access", "--port", std::to_string(port),
                              "approve", "abcxyz", "--json"}, out, err);
        CHECK(code == 0);
        CHECK(state.listRequests == 1);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/pending/" + kDeviceId + "/approve");
        CHECK(state.lastActionBody == "{}");
        CHECK(state.lastActionOrigin.empty());
        JsonDoc doc = JsonDoc::parse(out);
        CHECK(doc.isObject() && doc.root().boolean("ok", false) &&
              doc.root().str("deviceId") == kDeviceId);
        CHECK(!doc.root().contains("scope"));
        CHECK(out.find("ABCXYZ") == std::string::npos);
        CHECK(err.empty());

        // The removed once option is not accepted by the CLI.
        state.listRequests = 0;
        state.actionRequests = 0;
        out.clear();
        err.clear();
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "approve", "abcxyz", "--once", "--json"}, out, err) != 0);
        CHECK(state.listRequests == 0);
        CHECK(state.actionRequests == 0);
        CHECK(err.find("Unknown option for access command.") != std::string::npos);
    }

    // 9. Approve by full id, deny, revoke, and list JSON.
    {
        state.listRequests = 0;
        state.actionRequests = 0;
        state.actionStatus = 200;
        state.actionBody = "{\"ok\":true,\"deviceId\":\"" + kDeviceId + "\"}";
        std::string out, err;
        int code = run({"tailremote", "access", "--port", std::to_string(port),
                        "approve", kDeviceId}, out, err);
        CHECK(code == 0);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/pending/" + kDeviceId + "/approve");
        CHECK(state.lastActionBody == "{}");
        CHECK(out.find("Approved pending request " + kDeviceId) != std::string::npos);
        CHECK(out.find("scope") == std::string::npos);
        CHECK(err.empty());

        state.actionRequests = 0;
        state.actionBody = "{\"ok\":true}";
        CHECK(run({"tailremote", "access", "--port", std::to_string(port), "deny", kDeviceId},
                  out, err) == 0);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/pending/" + kDeviceId + "/deny");
        CHECK(state.lastActionBody == "{}");

        state.actionRequests = 0;
        state.actionBody = "{\"ok\":true,\"sessionsClosed\":2}";
        CHECK(run({"tailremote", "access", "--port", std::to_string(port), "revoke", kDeviceId},
                  out, err) == 0);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/devices/" + kDeviceId + "/revoke");
        CHECK(state.lastActionBody == "{}");
        CHECK(out.find("Revoked device " + kDeviceId) != std::string::npos);
        CHECK(out.find("sessions closed: 2") != std::string::npos);

        state.listRequests = 0;
        CHECK(run({"tailremote", "access", "--port", std::to_string(port), "list", "--json"},
                  out, err) == 0);
        CHECK(state.listRequests == 1);
        JsonDoc doc = JsonDoc::parse(out);
        CHECK(doc.isObject() && doc.root()["pending"].size() == 1);
        CHECK(doc.root()["pending"].size() == 1 && doc.root()["pending"].isArray());
        CHECK(doc.root()["denied"].isArray() && doc.root()["denied"].size() == 2);
    }

    // 10. Unknown/missing pending code fails without contacting an action route.
    {
        state.actionRequests = 0;
        std::string out, err;
        const int code = run({"tailremote", "access", "--port", std::to_string(port),
                              "approve", "ZZZZZZ"}, out, err);
        CHECK(code != 0);
        CHECK(state.actionRequests == 0);
        CHECK(err.find("Pending request not found") != std::string::npos);
    }

    // 11. Blocked-source listing filters /api/access for the denied section;
    // access list still includes blocked sources in text and JSON output.
    {
        state.listRequests = 0;
        std::string out, err;
        int code = run({"tailremote", "access", "--port", std::to_string(port),
                        "denied", "list"}, out, err);
        CHECK(code == 0);
        CHECK(state.listRequests == 1);
        CHECK(out.find("Blocked sources: 2") != std::string::npos);
        CHECK(out.find("  - address: 100.64.0.9") != std::string::npos);
        CHECK(out.find("    transport: direct") != std::string::npos);
        CHECK(out.find("  - address: 100.64.0.7") != std::string::npos);
        CHECK(out.find("    transport: serve") != std::string::npos);
        CHECK(out.find("Pending requests:") == std::string::npos);
        CHECK(out.find("Approved devices:") == std::string::npos);
        CHECK(err.empty());

        state.listRequests = 0;
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "denied", "list", "--json"}, out, err);
        CHECK(code == 0);
        CHECK(state.listRequests == 1);
        JsonDoc deniedJson = JsonDoc::parse(out);
        CHECK(deniedJson.isObject() && !deniedJson.root().contains("pending") &&
              !deniedJson.root().contains("devices"));
        CHECK(deniedJson.root()["denied"].isArray() && deniedJson.root()["denied"].size() == 2);
        std::string deniedOrder;
        deniedJson.root()["denied"].forEachArray([&](JsonVal row) {
            deniedOrder += row.str("ip") + "/" + row.str("transport") + ";";
        });
        CHECK(deniedOrder == "100.64.0.7/serve;100.64.0.9/direct;");
        CHECK(err.empty());

        state.listRequests = 0;
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "list"}, out, err);
        CHECK(code == 0);
        CHECK(out.find("Pending requests: 1") != std::string::npos);
        CHECK(out.find("Approved devices: 0") != std::string::npos);
        CHECK(out.find("Blocked sources: 2") != std::string::npos);
        CHECK(out.find("  - address: 100.64.0.9") != std::string::npos);
        CHECK(err.empty());

        state.accessBody = "{\"enabled\":true,\"pending\":[],\"devices\":[],\"denied\":[]}";
        state.listRequests = 0;
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "denied", "list"}, out, err);
        CHECK(code == 0);
        CHECK(out.find("Blocked sources: 0") != std::string::npos);
        CHECK(out.find("No blocked sources.") != std::string::npos);
        CHECK(out.find("  - address:") == std::string::npos);
        CHECK(err.empty());

        state.listRequests = 0;
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "denied", "list", "--json"}, out, err);
        CHECK(code == 0);
        JsonDoc emptyJson = JsonDoc::parse(out);
        CHECK(emptyJson.isObject() && emptyJson.root()["denied"].isArray() &&
              emptyJson.root()["denied"].size() == 0);
        CHECK(err.empty());
    }

    // 12. Blocked-source removal posts the exact two-field body, prints only on
    // success, and reports API or argument errors with a nonzero exit code.
    {
        state.actionRequests = 0;
        state.actionStatus = 200;
        state.actionBody = "{\"ok\":true}";
        std::string out, err;
        int code = run({"tailremote", "access", "--port", std::to_string(port),
                        "denied", "remove", "100.64.0.9", "--transport", "direct"},
                       out, err);
        CHECK(code == 0);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionPath == "/api/access/denied/remove");
        CHECK(state.lastActionBody == "{\"ip\":\"100.64.0.9\",\"transport\":\"direct\"}");
        CHECK(state.lastActionOrigin.empty());
        CHECK(out.find("Removed blocked source 100.64.0.9 (transport: direct).") !=
              std::string::npos);
        CHECK(err.empty());

        state.actionRequests = 0;
        state.actionBody = "{\"ok\":true}";
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "denied", "remove", "100.64.0.7", "--transport", "serve", "--json"},
                   out, err);
        CHECK(code == 0);
        CHECK(state.actionRequests == 1);
        CHECK(state.lastActionBody == "{\"ip\":\"100.64.0.7\",\"transport\":\"serve\"}");
        JsonDoc removeJson = JsonDoc::parse(out);
        CHECK(removeJson.isObject() && removeJson.root().boolean("ok", false));
        CHECK(out.find("Removed blocked source") == std::string::npos);
        CHECK(err.empty());

        state.actionRequests = 0;
        state.actionStatus = 404;
        state.actionBody = "{\"error\":\"Unknown denied source.\"}";
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "denied", "remove", "100.64.0.99", "--transport", "direct"},
                   out, err);
        CHECK(code != 0);
        CHECK(state.actionRequests == 1);
        CHECK(err.find("Unknown denied source.") != std::string::npos);
        CHECK(out.find("Removed blocked source") == std::string::npos);

        state.actionRequests = 0;
        state.actionStatus = 400;
        state.actionBody = "{\"error\":\"Invalid deny-list request.\"}";
        code = run({"tailremote", "access", "--port", std::to_string(port),
                    "denied", "remove", "100.64.0.77", "--transport", "serve"},
                   out, err);
        CHECK(code != 0);
        CHECK(state.actionRequests == 1);
        CHECK(err.find("Invalid deny-list request.") != std::string::npos);

        state.actionRequests = 0;
        state.actionStatus = 200;
        state.actionBody = "{\"ok\":true}";
        const std::string overlongIp(64, '1');
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "--transport", "serve"}, out, err) != 0);
        CHECK(err.find("Missing source address.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "100.64.0.9", "--transport"}, out, err) != 0);
        CHECK(err.find("Missing value after --transport.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "100.64.0.9"}, out, err) != 0);
        CHECK(err.find("Missing --transport value (serve or direct).") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "100.64.0.9", "--transport", "tcp"}, out, err) != 0);
        CHECK(err.find("Invalid --transport value. Use serve or direct.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", overlongIp, "--transport", "serve"}, out, err) != 0);
        CHECK(err.find("Invalid source address.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "100.64.0.9", "--transport", "serve",
                   "--transport", "direct"}, out, err) != 0);
        CHECK(err.find("Duplicate --transport option.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "100.64.0.9", "100.64.0.10",
                   "--transport", "serve"}, out, err) != 0);
        CHECK(err.find("Unexpected argument for access denied remove.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "remove", "100.64.0.9", "--transport", "serve", "--bogus"},
                  out, err) != 0);
        CHECK(err.find("Unknown option for access command.") != std::string::npos);
        CHECK(state.actionRequests == 0);

        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied"}, out, err) != 0);
        CHECK(err.find("Missing access denied subcommand.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "bogus"}, out, err) != 0);
        CHECK(err.find("Unknown access denied subcommand.") != std::string::npos);
        CHECK(run({"tailremote", "access", "--port", std::to_string(port),
                   "denied", "list", "extra"}, out, err) != 0);
        CHECK(err.find("Unknown option for access command.") != std::string::npos);
        CHECK(state.actionRequests == 0);
    }

    std::puts("test_cli_access: ALL PASSED");
    return 0;
}
