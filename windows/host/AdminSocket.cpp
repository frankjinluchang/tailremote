#include "AdminSocket.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <ws2tcpip.h>
#include <winioctl.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#if defined(__has_include)
#  if __has_include(<afunix.h>)
#    include <afunix.h>
#    define TV_HAVE_AFUNIX_HEADER 1
#  endif
#endif
#ifndef TV_HAVE_AFUNIX_HEADER
#  define UNIX_PATH_MAX 108
typedef struct sockaddr_un {
    ADDRESS_FAMILY sun_family;
    char sun_path[UNIX_PATH_MAX];
} SOCKADDR_UN, *PSOCKADDR_UN;
#endif
#ifndef AF_UNIX
#  define AF_UNIX 1
#endif
#ifndef IO_REPARSE_TAG_AF_UNIX
#  define IO_REPARSE_TAG_AF_UNIX 0x80000023
#endif

namespace tv::admin_socket {
namespace {

constexpr size_t kUnixPathMax = 108;

bool ensureWsa() {
    static std::once_flag once;
    static int rc = -1;
    std::call_once(once, [] {
        WSADATA w{};
        rc = WSAStartup(MAKEWORD(2, 2), &w);
    });
    return rc == 0;
}

std::string win32Message(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                       FORMAT_MESSAGE_IGNORE_INSERTS,
                                   nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::string out;
    if (n && buffer) {
        int size = WideCharToMultiByte(CP_UTF8, 0, buffer, int(n), nullptr, 0, nullptr, nullptr);
        if (size > 0) {
            out.resize(size);
            if (WideCharToMultiByte(CP_UTF8, 0, buffer, int(n), out.data(), size, nullptr, nullptr) <= 0) {
                out.clear();
            }
        }
        while (!out.empty() && (out.back() == '\r' || out.back() == '\n')) out.pop_back();
        LocalFree(buffer);
    }
    if (out.empty()) out = "Win32 error " + std::to_string(code);
    return out;
}

std::string wsaMessage(int code) {
    return "Winsock error " + std::to_string(code) + ": " + win32Message(static_cast<DWORD>(code));
}

std::string w2u(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(size_t(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), out.data(), n, nullptr, nullptr) <= 0) return {};
    return out;
}

bool isAbsolutePath(const std::wstring& path) {
    if (path.size() >= 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        const wchar_t c = path[0];
        return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
    }
    return path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\';
}

bool queryReparseTag(const std::wstring& path, DWORD* tagOut, DWORD* errOut) {
    if (tagOut) *tagOut = 0;
    if (errOut) *errOut = 0;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) {
        if (errOut) *errOut = GetLastError();
        return false;
    }
    alignas(8) BYTE buf[16 * 1024]{};
    DWORD bytes = 0;
    const BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buf,
                                    static_cast<DWORD>(sizeof(buf)), &bytes, nullptr);
    const DWORD err = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (!ok || bytes < sizeof(DWORD)) {
        if (errOut) *errOut = err ? err : ERROR_INVALID_DATA;
        return false;
    }
    DWORD tag = 0;
    std::memcpy(&tag, buf, sizeof(tag));
    if (tagOut) *tagOut = tag;
    return true;
}

bool makeUnixAddr(const std::wstring& path, sockaddr_un& addr, std::string* err) {
    const std::string u = w2u(path);
    if (u.empty()) {
        if (err) *err = "empty socket path";
        return false;
    }
    if (u.size() + 1 > kUnixPathMax) {
        if (err) *err = "socket path is " + std::to_string(u.size()) + " UTF-8 bytes; maximum is " +
                        std::to_string(kUnixPathMax - 1);
        return false;
    }
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, u.c_str(), u.size() + 1);
    return true;
}

struct FileIdentity {
    DWORD volumeSerial = 0;
    DWORD fileIndexHigh = 0;
    DWORD fileIndexLow = 0;
    bool valid = false;
};

bool fileIdentity(const std::wstring& path, FileIdentity& out) {
    out = FileIdentity{};
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const bool ok = GetFileInformationByHandle(h, &info) != FALSE;
    CloseHandle(h);
    if (!ok) return false;
    out.volumeSerial = info.dwVolumeSerialNumber;
    out.fileIndexHigh = info.nFileIndexHigh;
    out.fileIndexLow = info.nFileIndexLow;
    out.valid = true;
    return true;
}

bool sameIdentity(const FileIdentity& a, const FileIdentity& b) {
    return a.valid && b.valid && a.volumeSerial == b.volumeSerial &&
           a.fileIndexHigh == b.fileIndexHigh && a.fileIndexLow == b.fileIndexLow;
}

int connectUnixOnce(const std::wstring& path, int timeoutMs, bool* connected) {
    if (connected) *connected = false;
    if (!ensureWsa()) return WSAGetLastError();
    sockaddr_un addr{};
    std::string addrErr;
    if (!makeUnixAddr(path, addr, &addrErr)) return WSAEINVAL;
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return WSAGetLastError();
    u_long nonblocking = 1;
    if (ioctlsocket(s, FIONBIO, &nonblocking) != 0) {
        const int e = WSAGetLastError();
        closesocket(s);
        return e;
    }
    int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr)));
    if (rc == 0) {
        closesocket(s);
        if (connected) *connected = true;
        return 0;
    }
    int e = WSAGetLastError();
    if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) {
        closesocket(s);
        return e;
    }
    fd_set writeSet;
    fd_set exceptSet;
    FD_ZERO(&writeSet);
    FD_ZERO(&exceptSet);
    FD_SET(s, &writeSet);
    FD_SET(s, &exceptSet);
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    const int selected = select(0, nullptr, &writeSet, &exceptSet, &tv);
    if (selected <= 0) {
        e = selected == 0 ? WSAETIMEDOUT : WSAGetLastError();
        closesocket(s);
        return e;
    }
    int soError = 0;
    int soLen = static_cast<int>(sizeof(soError));
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soError), &soLen) != 0) {
        e = WSAGetLastError();
        closesocket(s);
        return e;
    }
    if (soError == 0 && FD_ISSET(s, &exceptSet)) soError = WSAECONNREFUSED;
    closesocket(s);
    if (soError != 0) return soError;
    if (connected) *connected = true;
    return 0;
}

} // namespace

std::wstring defaultPath(int port) {
    return settings::resolveAdminSocketPath(port);
}

bool isAfunixSocketPath(const std::wstring& path, std::string* why) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (why) *why = "path missing";
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        if (why) *why = "not a reparse point";
        return false;
    }
    DWORD tag = 0, err = 0;
    if (!queryReparseTag(path, &tag, &err)) {
        if (why) *why = "FSCTL_GET_REPARSE_POINT failed: " + std::to_string(err) + " " + win32Message(err);
        return false;
    }
    if (tag != IO_REPARSE_TAG_AF_UNIX) {
        if (why) *why = "reparse tag is not IO_REPARSE_TAG_AF_UNIX";
        return false;
    }
    return true;
}

bool probeLive(const std::wstring& path, int timeoutMs, int* wsaError) {
    bool connected = false;
    const int e = connectUnixOnce(path, timeoutMs, &connected);
    if (wsaError) *wsaError = connected ? 0 : e;
    return connected;
}

bool create(const std::wstring& path, const std::vector<unsigned char>& authorizedUserSid,
            Listener* out, std::string* err) {
    auto fail = [&](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (!out) return fail("invalid admin socket listener");
    *out = Listener{};
    if (!ensureWsa()) return fail("Winsock initialization failed: " + wsaMessage(WSAGetLastError()));
    if (authorizedUserSid.empty()) return fail("authorized user SID is unavailable");
    if (path.empty() || !isAbsolutePath(path)) return fail("admin socket path must be absolute");
    std::string addrErr;
    sockaddr_un addr{};
    if (!makeUnixAddr(path, addr, &addrErr)) return fail("invalid admin socket path: " + addrErr);

    const std::wstring parent = fs::parentPath(path);
    if (parent.empty() || parent == path) return fail("invalid admin socket parent directory");
    if (settings::isAdminSocketOverridePath(path)) {
        // An explicit TAILREMOTE_ADMIN_SOCKET must already sit in a private,
        // trusted-owner directory; never create or repair an override parent.
        if (!settings::validateAdminSocketOverrideParent(path, authorizedUserSid, &addrErr)) {
            return fail("insecure TAILREMOTE_ADMIN_SOCKET parent: " + addrErr);
        }
    } else {
        if (!settings::ensurePrivateDirectory(parent, authorizedUserSid, &addrErr)) {
            return fail("could not secure admin socket directory: " + addrErr);
        }
        if (!settings::verifyPathAcl(parent, true, authorizedUserSid, true, false, &addrErr)) {
            return fail("admin socket directory ACL verification failed: " + addrErr);
        }
    }

    const std::wstring lockPath = path + L".lock";
    HANDLE lock = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                              OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (lock == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_SHARING_VIOLATION) {
            return fail("another TailRemote host is already using " + w2u(lockPath));
        }
        return fail("could not open admin socket lock: " + win32Message(e));
    }
    struct LockGuard {
        HANDLE h;
        ~LockGuard() {
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    } lockGuard{lock};
    BY_HANDLE_FILE_INFORMATION lockInfo{};
    if (!GetFileInformationByHandle(lock, &lockInfo) ||
        (lockInfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return fail("unsafe admin socket lock path");
    }
    if (!settings::verifyPathAcl(lockPath, false, authorizedUserSid, false, false, &addrErr)) {
        return fail("admin socket lock ACL verification failed: " + addrErr);
    }

    const DWORD existingAttrs = GetFileAttributesW(path.c_str());
    if (existingAttrs != INVALID_FILE_ATTRIBUTES) {
        std::string why;
        if (!isAfunixSocketPath(path, &why)) {
            return fail("refusing to replace non-AF_UNIX path at " + w2u(path) + ": " + why);
        }
        FileIdentity before;
        if (!fileIdentity(path, before)) return fail("could not capture existing admin socket identity");
        int wsaError = 0;
        const bool live = probeLive(path, 500, &wsaError);
        if (live) {
            return fail("TailRemote host is already running (admin socket " + w2u(path) + " is live)");
        }
        if (wsaError != WSAECONNREFUSED) {
            return fail("could not verify existing admin socket (" + wsaMessage(wsaError) +
                        "); refusing to replace it");
        }
        std::string whyAfter;
        FileIdentity after;
        if (!isAfunixSocketPath(path, &whyAfter) || !fileIdentity(path, after) ||
            !sameIdentity(before, after)) {
            return fail("existing admin socket changed while being checked; refusing to replace it");
        }
        if (!DeleteFileW(path.c_str())) {
            return fail("could not remove stale admin socket: " + win32Message(GetLastError()));
        }
    }

    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return fail("could not create admin socket: " + wsaMessage(WSAGetLastError()));
    bool bound = false;
    FileIdentity boundIdentity;
    bool haveBoundIdentity = false;
    auto closeAndCleanup = [&]() {
        if (s != INVALID_SOCKET) {
            closesocket(s);
            s = INVALID_SOCKET;
        }
        if (bound && haveBoundIdentity) {
            FileIdentity current;
            if (isAfunixSocketPath(path) && fileIdentity(path, current) &&
                sameIdentity(boundIdentity, current)) {
                DeleteFileW(path.c_str());
            }
        }
    };
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr))) != 0) {
        const int e = WSAGetLastError();
        closeAndCleanup();
        return fail("could not bind admin socket: " + wsaMessage(e));
    }
    bound = true;
    if (!fileIdentity(path, boundIdentity)) {
        closeAndCleanup();
        return fail("could not capture admin socket identity after bind");
    }
    haveBoundIdentity = true;
    if (listen(s, SOMAXCONN) != 0) {
        const int e = WSAGetLastError();
        closeAndCleanup();
        return fail("could not listen on admin socket: " + wsaMessage(e));
    }
    std::string why;
    if (!isAfunixSocketPath(path, &why)) {
        closeAndCleanup();
        return fail("admin socket path is not an AF_UNIX socket after bind: " + why);
    }
    if (!settings::verifyPathAcl(path, false, authorizedUserSid, false, false, &addrErr)) {
        closeAndCleanup();
        return fail("admin socket ACL verification failed: " + addrErr);
    }
    FileIdentity identity;
    if (!fileIdentity(path, identity)) {
        closeAndCleanup();
        return fail("could not capture admin socket identity");
    }

    out->socket = s;
    out->lock = lock;
    out->path = path;
    out->volumeSerial = identity.volumeSerial;
    out->fileIndexHigh = identity.fileIndexHigh;
    out->fileIndexLow = identity.fileIndexLow;
    out->haveIdentity = true;
    lockGuard.h = INVALID_HANDLE_VALUE; // ownership transferred
    return true;
}

void destroy(Listener& listener) {
    if (listener.socket != INVALID_SOCKET) {
        closesocket(listener.socket);
        listener.socket = INVALID_SOCKET;
    }
    if (!listener.path.empty() && listener.haveIdentity) {
        FileIdentity current;
        if (isAfunixSocketPath(listener.path) && fileIdentity(listener.path, current) &&
            current.volumeSerial == listener.volumeSerial &&
            current.fileIndexHigh == listener.fileIndexHigh &&
            current.fileIndexLow == listener.fileIndexLow) {
            DeleteFileW(listener.path.c_str());
        }
    }
    if (listener.lock != INVALID_HANDLE_VALUE) {
        CloseHandle(listener.lock);
        listener.lock = INVALID_HANDLE_VALUE;
    }
    listener.path.clear();
    listener.haveIdentity = false;
}

} // namespace tv::admin_socket
