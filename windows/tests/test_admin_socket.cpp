#include "AdminSocket.h"
#include "SettingsStore.h"
#include "TestAdmin.h"
#include "WinFs.h"
#include <cstdio>
#include <cstring>
#include <string>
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
void makeRegularFile(const std::wstring& path, const char* text = "x") {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
        CloseHandle(h);
    }
}

int testCreateLifecycle() {
    const std::wstring dir = uniqueAdminDir(L"life");
    CHECK(!dir.empty());
    const std::wstring path = fs::join(dir, L"admin.sock");
    const auto sid = settings::authorizedUserSidBytes();
    CHECK(!sid.empty());

    admin_socket::Listener listener;
    std::string err;
    CHECK(admin_socket::create(path, sid, &listener, &err));
    CHECK(listener.socket != INVALID_SOCKET);
    CHECK(listener.lock != INVALID_HANDLE_VALUE);
    CHECK(admin_socket::isAfunixSocketPath(path));
    CHECK(admin_socket::probeLive(path, 1000));
    CHECK(settings::verifyPathAcl(dir, true, sid, true, false, &err));
    CHECK(settings::verifyPathAcl(path, false, sid, false, false, &err));

    // A second host cannot start over a live socket and must not unlink it.
    admin_socket::Listener second;
    std::string secondErr;
    CHECK(!admin_socket::create(path, sid, &second, &secondErr));
    CHECK(admin_socket::isAfunixSocketPath(path));
    CHECK(admin_socket::probeLive(path, 1000));

    admin_socket::destroy(listener);
    CHECK(!admin_socket::isAfunixSocketPath(path));
    CHECK(GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES);
    CHECK(!admin_socket::probeLive(path, 300));

    // Stale socket recovery: the socket path remains after the owner exits.
    CHECK(admin_socket::create(path, sid, &listener, &err));
    closesocket(listener.socket);
    listener.socket = INVALID_SOCKET;
    CloseHandle(listener.lock);
    listener.lock = INVALID_HANDLE_VALUE;
    CHECK(admin_socket::isAfunixSocketPath(path));
    CHECK(!admin_socket::probeLive(path, 300));
    admin_socket::Listener recovered;
    CHECK(admin_socket::create(path, sid, &recovered, &err));
    CHECK(admin_socket::probeLive(path, 1000));
    admin_socket::destroy(recovered);

    // Refuse a regular file at the socket path; never delete it.
    makeRegularFile(path, "keep");
    CHECK(!admin_socket::isAfunixSocketPath(path));
    admin_socket::Listener blocked;
    std::string blockedErr;
    CHECK(!admin_socket::create(path, sid, &blocked, &blockedErr));
    CHECK(blockedErr.find("non-AF_UNIX") != std::string::npos);
    CHECK(GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES);
    DeleteFileW(path.c_str());

    // Refuse a directory at the socket path.
    CHECK(CreateDirectoryW(path.c_str(), nullptr));
    CHECK(!admin_socket::create(path, sid, &blocked, &blockedErr));
    CHECK(GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES);
    RemoveDirectoryW(path.c_str());

    // Identity-checked unlink: destroy must not remove a replacement file.
    CHECK(admin_socket::create(path, sid, &listener, &err));
    closesocket(listener.socket);
    listener.socket = INVALID_SOCKET;
    CHECK(DeleteFileW(path.c_str()));
    makeRegularFile(path, "replacement");
    admin_socket::destroy(listener);
    CHECK(GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES);
    DeleteFileW(path.c_str());

    // Paths at or beyond the AF_UNIX sun_path limit fail closed.
    const std::wstring longDir = fs::join(dir, std::wstring(100, L'x'));
    const std::wstring longPath = fs::join(longDir, L"admin.sock");
    CHECK(!admin_socket::create(longPath, sid, &blocked, &blockedErr));

    fs::removeAll(dir);
    return 0;
}

int testLiveRawListener() {
    const std::wstring dir = uniqueAdminDir(L"live");
    CHECK(!dir.empty());
    const std::wstring path = fs::join(dir, L"admin.sock");
    CHECK(fs::createDirectories(dir));
    const auto sid = settings::authorizedUserSidBytes();
    CHECK(!sid.empty());

    std::string utf8;
    const int n = WideCharToMultiByte(CP_UTF8, 0, path.data(), int(path.size()), nullptr, 0, nullptr, nullptr);
    CHECK(n > 0 && size_t(n) + 1 <= 108);
    utf8.resize(size_t(n));
    WideCharToMultiByte(CP_UTF8, 0, path.data(), int(path.size()), utf8.data(), n, nullptr, nullptr);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, utf8.c_str(), utf8.size() + 1);
    SOCKET raw = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(raw != INVALID_SOCKET);
    CHECK(bind(raw, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == 0);
    CHECK(listen(raw, SOMAXCONN) == 0);
    CHECK(admin_socket::isAfunixSocketPath(path));

    admin_socket::Listener listener;
    std::string err;
    CHECK(!admin_socket::create(path, sid, &listener, &err));
    CHECK(err.find("already running") != std::string::npos);
    CHECK(admin_socket::probeLive(path, 1000));

    closesocket(raw);
    DeleteFileW(path.c_str());
    fs::removeAll(dir);
    return 0;
}

int testDataDirectoryAndLegacyKey() {
    const std::wstring dir = uniqueAdminDir(L"data");
    CHECK(!dir.empty());
    CHECK(fs::createDirectories(dir));
    const auto sid = settings::authorizedUserSidBytes();
    CHECK(!sid.empty());
    // The path assertion below must observe the data-directory default, not a
    // developer or harness override inherited from the environment.
    SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", nullptr);
    settings::setDataDirectoryForTest(dir);
    const std::wstring socketPath = settings::resolveAdminSocketPath(17581);
    CHECK(socketPath == fs::join(dir, L"admin-17581.sock"));

    const std::wstring keyPath = fs::join(dir, L"local.key");
    // A permissive key file (untrusted read/write ACE) must be left in place.
    makeRegularFile(keyPath, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    CHECK(applyTestSddl(keyPath, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1201bf;;;BU)"));
    CHECK(!settings::removeLegacyLocalKey());
    CHECK(GetFileAttributesW(keyPath.c_str()) != INVALID_FILE_ATTRIBUTES);
    DeleteFileW(keyPath.c_str());

    // An owned private regular key file is removed.
    makeRegularFile(keyPath, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    CHECK(applyTestSddl(keyPath, settings::buildPrivateSddl(false, sid).c_str()));
    CHECK(GetFileAttributesW(keyPath.c_str()) != INVALID_FILE_ATTRIBUTES);
    CHECK(settings::removeLegacyLocalKey());
    CHECK(GetFileAttributesW(keyPath.c_str()) == INVALID_FILE_ATTRIBUTES);

    // A key granted FullControl to the authorized user (the mask icacls /grant F
    // produces) is still a private key for a trusted SID and must be removed.
    const std::wstring userSid = sidString(sid);
    CHECK(!userSid.empty());
    const std::wstring fullControlKey =
        L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + userSid + L")";
    makeRegularFile(keyPath, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    CHECK(applyTestSddl(keyPath, fullControlKey.c_str()));
    CHECK(settings::removeLegacyLocalKey());
    CHECK(GetFileAttributesW(keyPath.c_str()) == INVALID_FILE_ATTRIBUTES);

    // A key with both a trusted-user grant and an untrusted Users ACE is
    // refused, and the diagnostic names the offending SID/mask.
    const std::wstring permissiveWithUser =
        L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)(A;;FA;;;" + userSid + L")";
    makeRegularFile(keyPath, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    CHECK(applyTestSddl(keyPath, permissiveWithUser.c_str()));
    std::string keyErr;
    CHECK(!settings::removeLegacyLocalKey(&keyErr));
    CHECK(keyErr.find("untrusted ACE") != std::string::npos);
    CHECK(keyErr.find("S-1-5-32-545") != std::string::npos);
    CHECK(DeleteFileW(keyPath.c_str()) != FALSE);

    // A key created inside a private data directory inherits that directory's
    // DACL. It is private even without SE_DACL_PROTECTED on the file itself.
    CHECK(applyTestSddl(dir, settings::buildPrivateSddl(true, sid).c_str()));
    makeRegularFile(keyPath, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");
    CHECK(GetFileAttributesW(keyPath.c_str()) != INVALID_FILE_ATTRIBUTES);
    CHECK(settings::removeLegacyLocalKey());
    CHECK(GetFileAttributesW(keyPath.c_str()) == INVALID_FILE_ATTRIBUTES);

    // A directory named local.key is not a legacy key file and must be left alone.
    CHECK(CreateDirectoryW(keyPath.c_str(), nullptr));
    CHECK(!settings::removeLegacyLocalKey());
    CHECK(GetFileAttributesW(keyPath.c_str()) != INVALID_FILE_ATTRIBUTES);
    RemoveDirectoryW(keyPath.c_str());

    settings::setDataDirectoryForTest({});
    fs::removeAll(dir);
    return 0;
}

int testOverrideParentValidation() {
    const auto sid = settings::authorizedUserSidBytes();
    CHECK(!sid.empty());
    const std::wstring base = uniqueAdminDir(L"override");
    CHECK(!base.empty());
    const std::wstring badPath = fs::join(base, L"admin.sock");

    // Missing override parent: refuse and do not create it.
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", badPath.c_str()));
    admin_socket::Listener listener;
    std::string err;
    CHECK(!admin_socket::create(badPath, sid, &listener, &err));
    CHECK(err.find("TAILREMOTE_ADMIN_SOCKET") != std::string::npos);
    CHECK(GetFileAttributesW(base.c_str()) == INVALID_FILE_ATTRIBUTES);

    // Existing permissive override parent: refuse without repairing its ACL.
    CHECK(fs::createDirectories(base));
    CHECK(applyTestSddl(base, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"));
    CHECK(!admin_socket::create(badPath, sid, &listener, &err));
    CHECK(err.find("TAILREMOTE_ADMIN_SOCKET") != std::string::npos);
    std::string aclErr;
    CHECK(!settings::verifyPathAcl(base, true, sid, true, true, &aclErr));

    // A valid private override parent is accepted.
    CHECK(applyTestSddl(base, settings::buildPrivateSddl(true, sid).c_str()));
    CHECK(admin_socket::create(badPath, sid, &listener, &err));
    CHECK(admin_socket::probeLive(badPath, 1000));
    admin_socket::destroy(listener);

    // A private child under a permissive ancestor is still refused.
    const std::wstring child = fs::join(base, L"private");
    CHECK(fs::createDirectories(child));
    CHECK(applyTestSddl(child, settings::buildPrivateSddl(true, sid).c_str()));
    CHECK(applyTestSddl(base, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)"));
    const std::wstring childPath = fs::join(child, L"admin.sock");
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", childPath.c_str()));
    CHECK(!admin_socket::create(childPath, sid, &listener, &err));
    CHECK(err.find("TAILREMOTE_ADMIN_SOCKET") != std::string::npos);
    CHECK(SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", nullptr));
    fs::removeAll(base);
    return 0;
}

int testEmptySidFailsClosed() {
    const std::wstring dir = uniqueAdminDir(L"emptysid");
    CHECK(!dir.empty());
    CHECK(fs::createDirectories(dir));
    CHECK(applyTestSddl(dir, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
    std::string err;
    CHECK(!settings::verifyPathAcl(dir, true, {}, true, false, &err));
    CHECK(settings::buildPrivateSddl(true, {}) == L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    admin_socket::Listener listener;
    CHECK(!admin_socket::create(fs::join(dir, L"admin.sock"), {}, &listener, &err));
    CHECK(err.find("SID") != std::string::npos);
    fs::removeAll(dir);
    return 0;
}

} // namespace

int main() {
    SetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", nullptr);
    if (testCreateLifecycle() != 0) return 1;
    if (testLiveRawListener() != 0) return 1;
    if (testDataDirectoryAndLegacyKey() != 0) return 1;
    if (testOverrideParentValidation() != 0) return 1;
    if (testEmptySidFailsClosed() != 0) return 1;
    std::puts("test_admin_socket: ALL PASSED");
    return 0;
}
