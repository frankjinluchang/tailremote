// afunix_acl_spike.cpp
//
// Self-contained Windows AF_UNIX admin-channel proof for TailRemote.
//
// What it proves (or disproves, loudly, with exact Win32/Winsock codes):
//   1. An AF_UNIX listener socket created inside a directory whose protected
//      DACL grants only SYSTEM + Administrators + the authorized user can be
//      connected to and spoken to over HTTP/1.1 by that authorized user.
//   2. A second non-admin standard local user is denied at connect()
//      (expected WSAEACCES = 10013), cannot create files/directories in the
//      private directory, cannot delete or replace the socket, and cannot
//      connect even to a socket that inherits a read/execute-only ACE.
//   3. Stale-socket recovery, live-socket detection, delete-while-open and
//      non-socket/symlink fail-closed behavior.
//   4. SIO_AF_UNIX_GETPEERPID availability (informational, feature-detected).
//   5. A minimal raw Winsock AF_UNIX HTTP client (the prototype for the
//      Windows CLI/panel transport) plus a minimal HTTP server.
//
// The program is also the two-account acceptance gate for the design in
// tmp/uds-admin-design.md section 4.3. It is MSVC C++20 / Winsock only.
//
// Build (x64 Native Tools Command Prompt for VS 2022):
//   cl /nologo /std:c++20 /EHsc /W4 /DUNICODE /D_UNICODE \
//      tmp\win-afunix-spike\afunix_acl_spike.cpp /Fe:tmp\win-afunix-spike\afunix_acl_spike.exe
//   (ws2_32.lib, advapi32.lib, netapi32.lib, shell32.lib, ole32.lib are linked
//    with #pragma comment under MSVC.)
//
// Run (elevated, creates and removes two temporary standard local users):
//   tmp\win-afunix-spike\afunix_acl_spike.exe --auto-users --require-multi-user
//
// See README.md next to this file for VM/CI commands and interpretation.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <lm.h>
#include <shlobj.h>
#include <wtsapi32.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <io.h>
#include <fcntl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

// ---- SDK compatibility: afunix.h, AF_UNIX, SIO_AF_UNIX_GETPEERPID ----------
#if defined(__has_include)
#  if __has_include(<afunix.h>)
#    include <afunix.h>
#    define SPIKE_HAVE_AFUNIX_HEADER 1
#  endif
#endif
#ifndef SPIKE_HAVE_AFUNIX_HEADER
#  define UNIX_PATH_MAX 108
typedef struct sockaddr_un {
    ADDRESS_FAMILY sun_family;
    char sun_path[UNIX_PATH_MAX];
} SOCKADDR_UN, *PSOCKADDR_UN;
#endif
#ifndef AF_UNIX
#  define AF_UNIX 1
#endif
#ifndef SIO_AF_UNIX_GETPEERPID
#  ifndef _WSAIOR
#    define _WSAIOR(IOC, x) ((IOC) | (x))
#  endif
#  ifndef IOC_VENDOR
#    define IOC_VENDOR 0x18000000
#  endif
#  define SIO_AF_UNIX_GETPEERPID _WSAIOR(IOC_VENDOR, 256)
#endif
#ifndef IO_REPARSE_TAG_AF_UNIX
#  define IO_REPARSE_TAG_AF_UNIX 0x80000023
#endif
#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#  define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif

namespace fs = std::filesystem;

namespace {

// ---- tiny test harness ------------------------------------------------------
int g_pass = 0;
int g_fail = 0;
int g_skip = 0;

void emit(const std::string& s) {
    std::fputs(s.c_str(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}
void pass(const std::string& name, const std::string& detail = {}) {
    ++g_pass;
    emit("PASS " + name + (detail.empty() ? "" : "  [" + detail + "]"));
}
void fail(const std::string& name, const std::string& detail = {}) {
    ++g_fail;
    emit("FAIL " + name + (detail.empty() ? "" : "  [" + detail + "]"));
}
void skip(const std::string& name, const std::string& detail = {}) {
    ++g_skip;
    emit("SKIP " + name + (detail.empty() ? "" : "  [" + detail + "]"));
}
void info(const std::string& s) { emit("INFO " + s); }

std::string w2u(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}
std::wstring u2w(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), out.data(), n);
    return out;
}

std::string hex32(DWORD v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(v));
    return buf;
}

std::string win32Message(DWORD code) {
    if (code == 0) return "ERROR_SUCCESS";
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
    std::wstring msg;
    if (n > 0 && buf) msg.assign(buf, n);
    if (buf) LocalFree(buf);
    while (!msg.empty() && (msg.back() == L'\r' || msg.back() == L'\n' || msg.back() == L' ')) msg.pop_back();
    if (msg.empty()) return "code " + std::to_string(code);
    return w2u(msg);
}

const char* wsaName(int e) {
    switch (e) {
        case 0: return "ok";
#ifdef WSAEACCES
        case WSAEACCES: return "WSAEACCES";
#endif
#ifdef WSAEADDRINUSE
        case WSAEADDRINUSE: return "WSAEADDRINUSE";
#endif
#ifdef WSAECONNREFUSED
        case WSAECONNREFUSED: return "WSAECONNREFUSED";
#endif
#ifdef WSAEAFNOSUPPORT
        case WSAEAFNOSUPPORT: return "WSAEAFNOSUPPORT";
#endif
#ifdef WSAEINVAL
        case WSAEINVAL: return "WSAEINVAL";
#endif
#ifdef WSAENOTSOCK
        case WSAENOTSOCK: return "WSAENOTSOCK";
#endif
#ifdef WSAEWOULDBLOCK
        case WSAEWOULDBLOCK: return "WSAEWOULDBLOCK";
#endif
#ifdef WSAETIMEDOUT
        case WSAETIMEDOUT: return "WSAETIMEDOUT";
#endif
#ifdef WSAECONNRESET
        case WSAECONNRESET: return "WSAECONNRESET";
#endif
#ifdef WSAENOTCONN
        case WSAENOTCONN: return "WSAENOTCONN";
#endif
#ifdef WSAEMSGSIZE
        case WSAEMSGSIZE: return "WSAEMSGSIZE";
#endif
#ifdef WSAEOPNOTSUPP
        case WSAEOPNOTSUPP: return "WSAEOPNOTSUPP";
#endif
#ifdef WSAEINPROGRESS
        case WSAEINPROGRESS: return "WSAEINPROGRESS";
#endif
#ifdef WSAEALREADY
        case WSAEALREADY: return "WSAEALREADY";
#endif
        default: return "WSA_OTHER";
    }
}

std::string wsaText(int e) {
    return std::to_string(e) + " (" + wsaName(e) + ") " + win32Message(static_cast<DWORD>(e));
}

bool ensureWsa() {
    static std::once_flag once;
    static int rc = -1;
    std::call_once(once, [] {
        WSADATA w{};
        rc = WSAStartup(MAKEWORD(2, 2), &w);
    });
    return rc == 0;
}

// ---- SIDs / token helpers ---------------------------------------------------
struct SidBytes {
    std::vector<BYTE> bytes;
    bool valid() const { return !bytes.empty(); }
    PSID sid() const { return const_cast<BYTE*>(bytes.data()); }
};

SidBytes copySidBytes(PSID sid) {
    SidBytes out;
    if (!sid || !IsValidSid(sid)) return out;
    const DWORD len = GetLengthSid(sid);
    out.bytes.resize(len);
    if (!CopySid(len, out.bytes.data(), sid)) out.bytes.clear();
    return out;
}

SidBytes tokenUserSidBytes(HANDLE token) {
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) return {};
    std::vector<BYTE> buf(needed);
    if (!GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) return {};
    auto* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
    return copySidBytes(tu->User.Sid);
}

SidBytes currentUserSid() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
    SidBytes sid = tokenUserSidBytes(token);
    CloseHandle(token);
    return sid;
}

SidBytes lookupAccountSid(const std::wstring& name) {
    SidBytes out;
    DWORD cbSid = SECURITY_MAX_SID_SIZE;
    std::vector<BYTE> sidBuf(cbSid);
    wchar_t domain[256]{};
    DWORD cchDomain = 256;
    SID_NAME_USE use{};
    if (!LookupAccountNameW(nullptr, name.c_str(), sidBuf.data(), &cbSid, domain, &cchDomain, &use))
        return out;
    return copySidBytes(sidBuf.data());
}

std::wstring sidToString(const SidBytes& sid) {
    if (!sid.valid()) return {};
    wchar_t* s = nullptr;
    if (!ConvertSidToStringSidW(sid.sid(), &s) || !s) return {};
    std::wstring out(s);
    LocalFree(s);
    return out;
}

std::string sidDisplayName(PSID sid) {
    if (!sid || !IsValidSid(sid)) return "?";
    wchar_t name[256]{};
    wchar_t domain[256]{};
    DWORD cchName = 256, cchDomain = 256;
    SID_NAME_USE use{};
    if (LookupAccountSidW(nullptr, sid, name, &cchName, domain, &cchDomain, &use)) {
        return w2u(domain) + "\\" + w2u(name);
    }
    wchar_t* s = nullptr;
    if (ConvertSidToStringSidW(sid, &s) && s) {
        std::string out = w2u(s);
        LocalFree(s);
        return out;
    }
    return "?";
}

bool isTrustedSid(PSID sid, const SidBytes& authorized) {
    if (!sid || !IsValidSid(sid)) return false;
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid))
        return true;
    return authorized.valid() && EqualSid(sid, authorized.sid());
}

bool isElevated() {
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID admins = nullptr;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &admins))
        return false;
    BOOL member = FALSE;
    CheckTokenMembership(nullptr, admins, &member);
    FreeSid(admins);
    return member != FALSE;
}

std::wstring currentUserName() {
    wchar_t name[256]{};
    DWORD n = 256;
    if (GetUserNameW(name, &n)) return name;
    return L"?";
}

std::wstring osBuildString() {
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto fn = nt ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(nt, "RtlGetVersion")) : nullptr;
    if (fn && fn(&vi) == 0) {
        return std::to_wstring(vi.dwMajorVersion) + L"." + std::to_wstring(vi.dwMinorVersion) + L"." +
               std::to_wstring(vi.dwBuildNumber);
    }
    return L"unknown";
}

DWORD osBuildNumber() {
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto fn = nt ? reinterpret_cast<RtlGetVersionFn>(GetProcAddress(nt, "RtlGetVersion")) : nullptr;
    if (fn && fn(&vi) == 0) return vi.dwBuildNumber;
    return 0;
}

// ---- SDDL / ACL helpers -----------------------------------------------------
// Mirrors windows/host/SettingsStore.cpp buildPrivateSddl() for directories:
// protected DACL, SYSTEM + Administrators full, authorized user 0x1301bf.
std::wstring privateDirSddl(const SidBytes& user) {
    std::wstring sddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    if (user.valid()) {
        sddl += L"(A;OICI;0x1301bf;;;" + sidToString(user) + L")";
    }
    return sddl;
}
// Open-but-traversable directory: authenticated users get read/execute only.
// A socket inheriting this proves connect() itself requires write on the
// socket file's DACL (not just directory traversal).
std::wstring openDirSddl(const SidBytes& user) {
    std::wstring sddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    if (user.valid()) {
        sddl += L"(A;OICI;FA;;;" + sidToString(user) + L")";
    }
    sddl += L"(A;OICI;0x1200a9;;;AU)";
    return sddl;
}
std::wstring readOnlyDirSddl() {
    return L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)";
}
std::wstring writableDirSddl() {
    return L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)";
}

bool setPathDaclFromSddl(const std::wstring& path, const std::wstring& sddl, std::string* err) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) ||
        !sd) {
        if (err) *err = "ConvertStringSecurityDescriptorToSecurityDescriptor failed: " +
                        std::to_string(GetLastError()) + " " + win32Message(GetLastError());
        return false;
    }
    struct SdGuard {
        PSECURITY_DESCRIPTOR p;
        ~SdGuard() { if (p) LocalFree(p); }
    } guard{sd};
    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) {
        if (err) *err = "SDDL has no DACL";
        return false;
    }
    DWORD rc = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                     DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, dacl, nullptr);
    if (rc != ERROR_SUCCESS) {
        if (err) *err = "SetNamedSecurityInfoW failed: " + std::to_string(rc) + " " + win32Message(rc);
        return false;
    }
    return true;
}

bool createDirWithSddl(const std::wstring& dir, const std::wstring& sddl, std::string* err) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) ||
        !sd) {
        if (err) *err = "SDDL parse failed";
        return false;
    }
    struct SdGuard {
        PSECURITY_DESCRIPTOR p;
        ~SdGuard() { if (p) LocalFree(p); }
    } guard{sd};
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    BOOL ok = CreateDirectoryW(dir.c_str(), &sa);
    DWORD created = GetLastError();
    if (!ok && created != ERROR_ALREADY_EXISTS) {
        if (err) *err = "CreateDirectoryW failed: " + std::to_string(created) + " " + win32Message(created);
        return false;
    }
    // Always (re)apply the exact protected DACL: a pre-existing directory must
    // not be trusted to already carry the policy.
    return setPathDaclFromSddl(dir, sddl, err);
}

struct AclSummary {
    bool queryOk = false;
    bool protectedDacl = false;
    bool ownerTrusted = false;
    bool onlyTrustedWrite = true;
    bool authorizedHasWrite = false;
    bool broadWrite = false;
    std::vector<std::string> aces;
    std::string error;
};

AclSummary inspectAcl(const std::wstring& path, const SidBytes& authorized) {
    AclSummary out;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD rc = GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                     OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                     &owner, nullptr, &dacl, nullptr, &sd);
    if (rc != ERROR_SUCCESS || !sd) {
        out.error = "GetNamedSecurityInfoW=" + std::to_string(rc) + " " + win32Message(rc);
        return out;
    }
    struct SdGuard {
        PSECURITY_DESCRIPTOR p;
        ~SdGuard() { if (p) LocalFree(p); }
    } guard{sd};
    out.queryOk = true;
    out.ownerTrusted = owner && isTrustedSid(owner, authorized);
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD rev = 0;
    GetSecurityDescriptorControl(sd, &ctrl, &rev);
    out.protectedDacl = (ctrl & SE_DACL_PROTECTED) != 0;
    constexpr DWORD kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                                 WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE | GENERIC_ALL |
                                 FILE_DELETE_CHILD;
    if (dacl) {
        ACL_SIZE_INFORMATION ai{};
        if (GetAclInformation(dacl, &ai, static_cast<DWORD>(sizeof(ai)), AclSizeInformation)) {
            for (DWORD i = 0; i < ai.AceCount; ++i) {
                LPVOID p = nullptr;
                if (!GetAce(dacl, i, &p) || !p) continue;
                auto* hdr = static_cast<ACE_HEADER*>(p);
                if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
                    auto* allow = static_cast<ACCESS_ALLOWED_ACE*>(p);
                    PSID sid = reinterpret_cast<PSID>(&allow->SidStart);
                    const bool trusted = isTrustedSid(sid, authorized);
                    std::string desc = "ALLOW " + sidDisplayName(sid) + " mask=" + hex32(allow->Mask) +
                                       (trusted ? " [trusted]" : " [UNTRUSTED]");
                    out.aces.push_back(desc);
                    if ((allow->Mask & kWriteMask) != 0 && !trusted) {
                        out.onlyTrustedWrite = false;
                        out.broadWrite = true;
                    }
                    if (authorized.valid() && EqualSid(sid, authorized.sid()) &&
                        (allow->Mask & kWriteMask) != 0) {
                        out.authorizedHasWrite = true;
                    }
                } else {
                    out.aces.push_back("ACE type=" + std::to_string(hdr->AceType) + " flags=" +
                                       hex32(hdr->AceFlags));
                }
            }
        }
    } else {
        out.aces.push_back("(null DACL)");
        out.onlyTrustedWrite = false;
    }
    return out;
}

// ---- filesystem / path helpers ---------------------------------------------
std::wstring modulePath() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (static_cast<size_t>(n) < buf.size()) {
            buf.resize(n);
            return buf;
        }
        buf.resize(buf.size() * 2);
    }
}

std::wstring knownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &p)) || !p) return {};
    std::wstring out(p);
    CoTaskMemFree(p);
    return out;
}

std::wstring tempDir() {
    wchar_t buf[MAX_PATH + 1]{};
    DWORD n = GetTempPathW(MAX_PATH, buf);
    if (n == 0 || n > MAX_PATH) return {};
    return std::wstring(buf, n);
}

std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    if (a.back() == L'\\' || a.back() == L'/') return a + b;
    return a + L"\\" + b;
}

bool pathExists(const std::wstring& p) {
    // Do not use std::filesystem::exists: MSVC follows reparse points, and an
    // AF_UNIX socket is a reparse point (IO_REPARSE_TAG_AF_UNIX), so exists()
    // reports false for a socket that is present. GetFileAttributesW reports
    // the directory entry itself, so it sees live, stale and re-created sockets.
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool isReparsePointPath(const std::wstring& p) {
    DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

// Reads the reparse tag through FSCTL_GET_REPARSE_POINT on a handle opened with
// FILE_FLAG_OPEN_REPARSE_POINT. Returns false and the failing Win32 code if the
// handle/ioctl cannot be used.
bool queryReparseTag(const std::wstring& p, DWORD* tagOut, DWORD* errOut) {
    if (tagOut) *tagOut = 0;
    if (errOut) *errOut = 0;
    HANDLE h = CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) {
        if (errOut) *errOut = GetLastError();
        return false;
    }
    alignas(8) BYTE buf[16 * 1024]{};
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, buf, static_cast<DWORD>(sizeof(buf)), &bytes, nullptr);
    DWORD err = ok ? 0 : GetLastError();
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

// An AF_UNIX socket path on Windows is an NTFS reparse point with tag
// IO_REPARSE_TAG_AF_UNIX (0x80000023). Anything else at the path (regular
// file, directory, symlink, mount point, another reparse tag) is not ours and
// must never be unlinked.
bool isAfunixSocketPath(const std::wstring& p, std::string* why = nullptr) {
    DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (why) *why = "path missing";
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        if (why) *why = "not a reparse point";
        return false;
    }
    DWORD tag = 0, err = 0;
    if (!queryReparseTag(p, &tag, &err)) {
        if (why) *why = "FSCTL_GET_REPARSE_POINT failed: " + std::to_string(err) + " " + win32Message(err);
        return false;
    }
    if (tag != IO_REPARSE_TAG_AF_UNIX) {
        if (why) *why = "reparse tag " + hex32(tag) + " != IO_REPARSE_TAG_AF_UNIX";
        return false;
    }
    return true;
}

// ---- AF_UNIX address / socket helpers --------------------------------------
bool makeUnixAddr(const std::wstring& path, sockaddr_un& addr, std::string* err) {
    std::string u = w2u(path);
    if (u.empty()) {
        if (err) *err = "empty socket path";
        return false;
    }
    if (u.size() + 1 > UNIX_PATH_MAX) {
        if (err) *err = "socket path is " + std::to_string(u.size()) + " bytes, UNIX_PATH_MAX is " +
                        std::to_string(UNIX_PATH_MAX - 1) + " (excluding NUL)";
        return false;
    }
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, u.c_str(), u.size() + 1);
    return true;
}

bool sendAll(SOCKET s, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int n = send(s, data.data() + sent, static_cast<int>(std::min<size_t>(data.size() - sent, 65536)), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

int connectUnixOnce(const std::wstring& path) {
    if (!ensureWsa()) return WSAGetLastError();
    sockaddr_un addr{};
    std::string err;
    if (!makeUnixAddr(path, addr, &err)) return WSAEINVAL;
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return WSAGetLastError();
    int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr)));
    int e = rc == 0 ? 0 : WSAGetLastError();
    closesocket(s);
    return e;
}

int bindUnixOnce(const std::wstring& path) {
    if (!ensureWsa()) return WSAGetLastError();
    sockaddr_un addr{};
    std::string err;
    if (!makeUnixAddr(path, addr, &err)) return WSAEINVAL;
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return WSAGetLastError();
    int rc = bind(s, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr)));
    int e = rc == 0 ? 0 : WSAGetLastError();
    closesocket(s);
    if (e == 0) DeleteFileW(path.c_str()); // best-effort cleanup for a successful probe bind
    return e;
}

// ---- minimal HTTP-over-AF_UNIX client (prototype for CLI/panel) ------------
struct AfUnixRequest {
    std::string method = "GET";
    std::string path = "/";
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
    size_t maxBytes = 1024 * 1024;
    int timeoutMs = 3000;
};

struct AfUnixPeerInfo {
    int connectedPeerPidWsa = -1;
    DWORD connectedPeerPid = 0;
    DWORD connectedPeerPidBytes = 0;
};

struct AfUnixResponse {
    bool transportOk = false;
    bool truncated = false;
    int status = 0;
    int winError = 0;
    std::string headers;
    std::string body;
    std::string error;
};

std::string lowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

// Parses the header block and reports whether a full Content-Length body is
// already present. Returns false until "\r\n\r\n" is seen.
bool responseStatus(const std::string& raw, size_t* bodyStart, bool* hasContentLength, size_t* contentLength) {
    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return false;
    *bodyStart = sep + 4;
    *hasContentLength = false;
    *contentLength = 0;
    size_t lineEnd = raw.find("\r\n");
    if (lineEnd == std::string::npos) lineEnd = sep;
    size_t pos = lineEnd + 2;
    while (pos < sep) {
        size_t end = raw.find("\r\n", pos);
        if (end == std::string::npos || end > sep) break;
        std::string line = raw.substr(pos, end - pos);
        const size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string key = lowerAscii(line.substr(0, colon));
            std::string val = line.substr(colon + 1);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.erase(val.begin());
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();
            if (key == "content-length") {
                *hasContentLength = true;
                *contentLength = static_cast<size_t>(std::strtoull(val.c_str(), nullptr, 10));
            }
        }
        pos = end + 2;
    }
    return true;
}

AfUnixResponse afUnixRequest(const std::wstring& socketPath, const AfUnixRequest& req, int connectTimeoutMs = 2000,
                             int ioTimeoutMs = 3000, AfUnixPeerInfo* peerInfo = nullptr) {
    AfUnixResponse out;
    if (!ensureWsa()) {
        out.winError = WSAGetLastError();
        out.error = "WSAStartup failed";
        return out;
    }
    sockaddr_un addr{};
    std::string addrErr;
    if (!makeUnixAddr(socketPath, addr, &addrErr)) {
        out.error = addrErr;
        return out;
    }
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) {
        out.winError = WSAGetLastError();
        out.error = "socket(): " + wsaText(out.winError);
        return out;
    }
    // Non-blocking connect with timeout so a wedged listener cannot hang the CLI.
    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);
    int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr)));
    int connErr = rc == 0 ? 0 : WSAGetLastError();
    if (connErr == WSAEWOULDBLOCK || connErr == WSAEINPROGRESS || connErr == WSAEALREADY) {
        fd_set wr, ex;
        FD_ZERO(&wr);
        FD_ZERO(&ex);
        FD_SET(s, &wr);
        FD_SET(s, &ex);
        timeval tv{};
        tv.tv_sec = connectTimeoutMs / 1000;
        tv.tv_usec = (connectTimeoutMs % 1000) * 1000;
        int sel = select(0, nullptr, &wr, &ex, &tv);
        if (sel <= 0) {
            connErr = sel == 0 ? WSAETIMEDOUT : WSAGetLastError();
        } else {
            int soerr = 0;
            int optlen = sizeof(soerr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soerr), &optlen) == 0 &&
                soerr != 0) {
                connErr = soerr;
            } else if (FD_ISSET(s, &ex)) {
                connErr = WSAECONNREFUSED;
            } else {
                connErr = 0;
            }
        }
    }
    if (connErr != 0) {
        out.winError = connErr;
        out.error = "connect(): " + wsaText(connErr);
        closesocket(s);
        return out;
    }
    nonblock = 0;
    ioctlsocket(s, FIONBIO, &nonblock);
    const DWORD timeout = static_cast<DWORD>(std::max(1, ioTimeoutMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), static_cast<int>(sizeof(timeout)));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), static_cast<int>(sizeof(timeout)));

    if (peerInfo) {
        DWORD pid = 0;
        DWORD bytes = 0;
        int ioc = WSAIoctl(s, SIO_AF_UNIX_GETPEERPID, nullptr, 0, &pid, static_cast<DWORD>(sizeof(pid)), &bytes, nullptr, nullptr);
        peerInfo->connectedPeerPidWsa = ioc == 0 ? 0 : WSAGetLastError();
        peerInfo->connectedPeerPid = pid;
        peerInfo->connectedPeerPidBytes = bytes;
    }

    std::string request = req.method + " " + req.path + " HTTP/1.1\r\n";
    request += "Host: localhost\r\n";
    request += "Connection: close\r\n";
    bool haveLength = false;
    for (const auto& [k, v] : req.headers) {
        if (lowerAscii(k) == "content-length") haveLength = true;
        request += k + ": " + v + "\r\n";
    }
    if (!req.body.empty() || req.method == "POST" || req.method == "PUT" || req.method == "PATCH") {
        if (!haveLength) request += "Content-Length: " + std::to_string(req.body.size()) + "\r\n";
        if (!req.body.empty()) request += "Content-Type: application/json\r\n";
    }
    request += "\r\n";
    request += req.body;
    if (!sendAll(s, request)) {
        out.winError = WSAGetLastError();
        out.error = "send(): " + wsaText(out.winError);
        closesocket(s);
        return out;
    }

    std::string raw;
    char buf[8192];
    for (;;) {
        int n = recv(s, buf, static_cast<int>(sizeof(buf)), 0);
        if (n > 0) {
            raw.append(buf, static_cast<size_t>(n));
            if (raw.size() > req.maxBytes + 65536) {
                out.truncated = true;
                break;
            }
            size_t bodyStart = 0, contentLength = 0;
            bool hasLen = false;
            if (responseStatus(raw, &bodyStart, &hasLen, &contentLength) && hasLen) {
                if (raw.size() >= bodyStart + contentLength) break;
            }
            continue;
        }
        if (n == 0) break;
        const int e = WSAGetLastError();
        if (raw.empty()) {
            out.winError = e;
            out.error = "recv(): " + wsaText(e);
            closesocket(s);
            return out;
        }
        // Timeout or reset after a partial response: parse what we have; the
        // Content-Length check below marks a short body as truncated.
        if (e != WSAETIMEDOUT && e != WSAECONNRESET) out.winError = e;
        break;
    }
    closesocket(s);

    size_t bodyStart = 0, contentLength = 0;
    bool hasLen = false;
    if (!responseStatus(raw, &bodyStart, &hasLen, &contentLength)) {
        out.error = "malformed response (no header terminator), bytes=" + std::to_string(raw.size());
        return out;
    }
    const size_t lineEnd = raw.find("\r\n");
    std::string statusLine = raw.substr(0, lineEnd == std::string::npos ? raw.size() : lineEnd);
    const size_t sp1 = statusLine.find(' ');
    if (sp1 == std::string::npos) {
        out.error = "malformed status line: " + statusLine;
        return out;
    }
    out.status = std::atoi(statusLine.c_str() + sp1 + 1);
    out.headers = raw.substr(0, bodyStart);
    out.body = raw.substr(bodyStart);
    if (hasLen) {
        if (out.body.size() < contentLength) {
            out.truncated = true;
        } else if (out.body.size() > contentLength) {
            out.body.resize(contentLength);
        }
    }
    if (out.body.size() > req.maxBytes) {
        out.body.resize(req.maxBytes);
        out.truncated = true;
    }
    out.transportOk = out.status > 0;
    return out;
}

// ---- minimal HTTP-over-AF_UNIX server for the proof ------------------------
struct SpikeServer {
    SOCKET listener = INVALID_SOCKET;
    std::thread acceptThread;
    std::atomic<bool> stop{false};
    std::atomic<int> acceptCount{0};
    std::atomic<int> httpRequests{0};
    std::atomic<DWORD> lastPeerPid{0};
    std::atomic<int> peerPidWsa{-1};
    std::atomic<DWORD> peerPidBytes{0};
    std::atomic<int> activeHandlers{0};
    std::wstring path;

    ~SpikeServer() { stopAndJoin(); }

    bool start(const std::wstring& p, std::string* err) {
        path = p;
        sockaddr_un addr{};
        std::string addrErr;
        if (!makeUnixAddr(p, addr, &addrErr)) {
            if (err) *err = addrErr;
            return false;
        }
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener == INVALID_SOCKET) {
            if (err) *err = "socket(): " + wsaText(WSAGetLastError());
            return false;
        }
        if (bind(listener, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr))) != 0) {
            const int e = WSAGetLastError();
            if (err) *err = "bind(): " + wsaText(e);
            closesocket(listener);
            listener = INVALID_SOCKET;
            return false;
        }
        if (listen(listener, 16) != 0) {
            const int e = WSAGetLastError();
            if (err) *err = "listen(): " + wsaText(e);
            closesocket(listener);
            listener = INVALID_SOCKET;
            return false;
        }
        stop.store(false);
        acceptThread = std::thread([this] { acceptLoop(); });
        return true;
    }

    void acceptLoop() {
        while (!stop.load()) {
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(listener, &rd);
            timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = 100 * 1000;
            int ready = select(0, &rd, nullptr, nullptr, &tv);
            if (ready <= 0) continue;
            SOCKET c = accept(listener, nullptr, nullptr);
            if (c == INVALID_SOCKET) {
                if (stop.load()) break;
                continue;
            }
            ++acceptCount;
            DWORD pid = 0, bytes = 0;
            int ioc = WSAIoctl(c, SIO_AF_UNIX_GETPEERPID, nullptr, 0, &pid, static_cast<DWORD>(sizeof(pid)), &bytes, nullptr,
                               nullptr);
            if (ioc == 0) {
                lastPeerPid.store(pid);
                peerPidWsa.store(0);
                peerPidBytes.store(bytes);
            } else {
                peerPidWsa.store(WSAGetLastError());
            }
            ++activeHandlers;
            std::thread([this, c] { handleConn(c); }).detach();
        }
    }

    void handleConn(SOCKET c) {
        DWORD timeout = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), static_cast<int>(sizeof(timeout)));
        std::string req;
        char buf[4096];
        while (req.find("\r\n\r\n") == std::string::npos && req.size() < 16384) {
            int n = recv(c, buf, static_cast<int>(sizeof(buf)), 0);
            if (n <= 0) break;
            req.append(buf, static_cast<size_t>(n));
        }
        if (req.find("\r\n\r\n") == std::string::npos) {
            closesocket(c);
            --activeHandlers;
            return;
        }
        const size_t lineEnd = req.find("\r\n");
        const std::string firstLine = req.substr(0, lineEnd);
        std::string method, requestPath;
        {
            const size_t sp1 = firstLine.find(' ');
            const size_t sp2 = sp1 == std::string::npos ? std::string::npos : firstLine.find(' ', sp1 + 1);
            if (sp1 != std::string::npos) {
                method = firstLine.substr(0, sp1);
                requestPath = sp2 == std::string::npos ? firstLine.substr(sp1 + 1)
                                                       : firstLine.substr(sp1 + 1, sp2 - sp1 - 1);
            }
        }
        (void)method;
        const size_t q = requestPath.find('?');
        if (q != std::string::npos) requestPath.resize(q);
        ++httpRequests;
        std::string status = "200 OK";
        std::string body;
        if (requestPath == "/api/spike" || requestPath == "/api/status" || requestPath == "/api/device") {
            body = "{\"ok\":true,\"service\":\"tailremote-afunix-spike\",\"channel\":\"admin\",\"pid\":" +
                   std::to_string(GetCurrentProcessId()) + "}";
        } else {
            status = "404 Not Found";
            body = "{\"error\":\"Not found\"}";
        }
        std::string response = "HTTP/1.1 " + status +
                               "\r\nContent-Type: application/json\r\nContent-Length: " +
                               std::to_string(body.size()) +
                               "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + body;
        sendAll(c, response);
        shutdown(c, SD_SEND);
        closesocket(c);
        --activeHandlers;
    }

    void stopAndJoin() {
        stop.store(true);
        if (acceptThread.joinable()) acceptThread.join();
        if (listener != INVALID_SOCKET) {
            closesocket(listener);
            listener = INVALID_SOCKET;
        }
        for (int i = 0; i < 400 && activeHandlers.load() > 0; ++i) Sleep(10);
    }
};

// ---- temp users / child processes ------------------------------------------
std::wstring randomToken(int len) {
    static const wchar_t* alphabet = L"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    std::wstring out;
    out.reserve(static_cast<size_t>(len));
    unsigned char bytes[64]{};
    if (BCryptGenRandom(nullptr, bytes, static_cast<ULONG>(sizeof(bytes)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        for (int i = 0; i < len; ++i) out.push_back(alphabet[(GetTickCount64() + i * 7) % 55]);
        return out;
    }
    for (int i = 0; i < len; ++i) out.push_back(alphabet[bytes[i] % 55]);
    return out;
}

struct TempUser {
    std::wstring name;
    std::wstring password;
    bool created = false;
    TempUser() = default;
    TempUser(const TempUser&) = delete;
    TempUser& operator=(const TempUser&) = delete;
    ~TempUser() {
        if (created) NetUserDel(nullptr, name.c_str());
    }
};

NET_API_STATUS addToUsersGroup(const std::wstring& name) {
    // Resolve the localized name of the built-in Users group via its SID.
    BYTE sidBuf[SECURITY_MAX_SID_SIZE]{};
    DWORD sidSize = sizeof(sidBuf);
    if (!CreateWellKnownSid(WinBuiltinUsersSid, nullptr, sidBuf, &sidSize)) return ERROR_INVALID_SID;
    wchar_t groupName[256]{};
    wchar_t domain[256]{};
    DWORD cchName = 256, cchDomain = 256;
    SID_NAME_USE use{};
    if (!LookupAccountSidW(nullptr, sidBuf, groupName, &cchName, domain, &cchDomain, &use)) return GetLastError();
    LOCALGROUP_MEMBERS_INFO_3 info{};
    info.lgrmi3_domainandname = const_cast<LPWSTR>(name.c_str());
    return NetLocalGroupAddMembers(nullptr, groupName, 3, reinterpret_cast<LPBYTE>(&info), 1);
}

bool createTempUser(TempUser& u, std::string* err) {
    u.name = L"TrSpike" + randomToken(8);
    u.password = L"TrS!" + randomToken(12) + L"aZ9";
    USER_INFO_1 ui{};
    ui.usri1_name = const_cast<LPWSTR>(u.name.c_str());
    ui.usri1_password = const_cast<LPWSTR>(u.password.c_str());
    ui.usri1_priv = USER_PRIV_USER;
    ui.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    NET_API_STATUS st = NetUserAdd(nullptr, 1, reinterpret_cast<LPBYTE>(&ui), nullptr);
    if (st != NERR_Success) {
        if (err) *err = "NetUserAdd failed: " + std::to_string(st) + " " + win32Message(st);
        return false;
    }
    u.created = true;
    const NET_API_STATUS groupStatus = addToUsersGroup(u.name);
    if (groupStatus != NERR_Success && groupStatus != ERROR_MEMBER_IN_ALIAS) {
        if (err) *err = "add to Users group failed: " + std::to_string(groupStatus) + " " + win32Message(groupStatus);
        NetUserDel(nullptr, u.name.c_str());
        u.created = false;
        return false;
    }
    return true;
}

void enablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, static_cast<DWORD>(sizeof(tp)), nullptr, nullptr);
    }
    CloseHandle(token);
}

std::wstring quoteArg(const std::wstring& a) {
    std::wstring out = L"\"";
    for (wchar_t c : a) {
        if (c == L'"') out += L'\\';
        out.push_back(c);
    }
    out += L"\"";
    return out;
}

struct SpawnResult {
    bool launched = false;
    DWORD exitCode = 0;
    DWORD createError = 0;
    std::string error;
    std::string method;
};

SpawnResult runAsUser(const std::wstring& exe, const std::wstring& args, const std::wstring& user,
                      const std::wstring& password, DWORD timeoutMs = 120000) {
    SpawnResult out;
    const std::wstring cmdLine = quoteArg(exe) + L" " + args;
    // Use the (AU RX) directory containing the child exe as its working
    // directory: the caller's cwd may not be traversable by the temp user.
    std::wstring exeDir = exe;
    const size_t slash = exeDir.find_last_of(L"\\/");
    if (slash != std::wstring::npos) exeDir.resize(slash); else exeDir.clear();
    const wchar_t* childCwd = exeDir.empty() ? nullptr : exeDir.c_str();
    auto waitAndFinish = [&](PROCESS_INFORMATION& pi) {
        DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
        if (wait == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &out.exitCode);
        } else {
            out.error = "child did not exit within timeout";
            TerminateProcess(pi.hProcess, 99);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        out.launched = true;
    };
    // 1) CreateProcessWithLogonW (secondary logon service, works from an admin token).
    {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        std::wstring mutableCmd = cmdLine;
        BOOL ok = CreateProcessWithLogonW(user.c_str(), L".", password.c_str(), LOGON_WITH_PROFILE,
                                          exe.c_str(), mutableCmd.data(),
                                          CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, childCwd,
                                          &si, &pi);
        if (ok) {
            out.method = "CreateProcessWithLogonW";
            waitAndFinish(pi);
            return out;
        }
        out.createError = GetLastError();
    }
    // 2) LogonUserW + CreateProcessAsUserW fallback.
    {
        enablePrivilege(SE_ASSIGNPRIMARYTOKEN_NAME);
        enablePrivilege(SE_INCREASE_QUOTA_NAME);
        HANDLE token = nullptr;
        if (LogonUserW(user.c_str(), L".", password.c_str(), LOGON32_LOGON_INTERACTIVE,
                       LOGON32_PROVIDER_DEFAULT, &token)) {
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            std::wstring mutableCmd = cmdLine;
            BOOL ok = CreateProcessAsUserW(token, exe.c_str(), mutableCmd.data(), nullptr, nullptr, FALSE,
                                           CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, childCwd, &si,
                                           &pi);
            DWORD err = ok ? 0 : GetLastError();
            CloseHandle(token);
            if (ok) {
                out.method = "CreateProcessAsUserW";
                waitAndFinish(pi);
                return out;
            }
            out.createError = err;
        } else if (out.createError == 0) {
            out.createError = GetLastError();
        }
    }
    out.error = "could not spawn child as " + w2u(user) + ": " + std::to_string(out.createError) + " " +
                win32Message(out.createError);
    return out;
}

bool writeResultFile(const std::wstring& path, const std::string& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    CloseHandle(h);
    return ok && written == text.size();
}

struct ChildResult {
    bool fileOk = false;
    std::map<std::string, std::string> values;  // name -> raw remainder after the value
    std::map<std::string, std::string> text;    // name -> description after the value
};

ChildResult readResultFile(const std::wstring& path) {
    ChildResult out;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return out;
    std::string data;
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(h, buf, static_cast<DWORD>(sizeof(buf)), &n, nullptr) && n > 0) data.append(buf, n);
    CloseHandle(h);
    out.fileOk = true;
    size_t pos = 0;
    while (pos < data.size()) {
        size_t end = data.find('\n', pos);
        if (end == std::string::npos) end = data.size();
        std::string line = data.substr(pos, end - pos);
        pos = end + 1;
        if (line.rfind("RESULT ", 0) != 0) continue;
        std::string rest = line.substr(7);
        size_t sp = rest.find(' ');
        std::string name = sp == std::string::npos ? rest : rest.substr(0, sp);
        std::string tail = sp == std::string::npos ? std::string{} : rest.substr(sp + 1);
        size_t sp2 = tail.find(' ');
        std::string value = sp2 == std::string::npos ? tail : tail.substr(0, sp2);
        std::string text = sp2 == std::string::npos ? std::string{} : tail.substr(sp2 + 1);
        out.values[name] = value;
        out.text[name] = text;
    }
    return out;
}

long resultValue(const ChildResult& r, const std::string& name, bool* found = nullptr) {
    auto it = r.values.find(name);
    if (it == r.values.end()) {
        if (found) *found = false;
        return -99999;
    }
    if (found) *found = true;
    return std::strtol(it->second.c_str(), nullptr, 10);
}

std::string resultDetail(const ChildResult& r, const std::string& name) {
    auto v = r.values.find(name);
    if (v == r.values.end()) return "missing";
    auto t = r.text.find(name);
    return v->second + (t == r.text.end() || t->second.empty() ? "" : " " + t->second);
}

// ---- child modes ------------------------------------------------------------
int runChildHttp(const std::wstring& socketPath, const std::wstring& resultPath) {
    ensureWsa();
    std::string lines;
    lines += "RESULT pid " + std::to_string(GetCurrentProcessId()) + " " +
             std::to_string(GetCurrentProcessId()) + "\n";
    const int connectCode = connectUnixOnce(socketPath);
    lines += "RESULT connect " + std::to_string(connectCode) + " " + wsaName(connectCode) + "\n";
    if (connectCode == 0) {
        AfUnixRequest req;
        req.method = "GET";
        req.path = "/api/spike";
        AfUnixResponse resp = afUnixRequest(socketPath, req, 2000, 3000, nullptr);
        const int status = resp.transportOk ? resp.status : 0;
        lines += "RESULT http_status " + std::to_string(status) + " transport=" +
                 (resp.transportOk ? "1" : "0") +
                 (resp.error.empty() ? "" : " err=" + resp.error) + "\n";
        const bool bodyOk = resp.transportOk && resp.status == 200 &&
                            resp.body.find("\"ok\":true") != std::string::npos;
        lines += "RESULT http_body_ok " + std::to_string(bodyOk ? 1 : 0) + "\n";
    } else {
        lines += "RESULT http_status 0 transport=0\nRESULT http_body_ok 0\n";
    }
    return writeResultFile(resultPath, lines) ? 0 : 3;
}

int runChildProbe(const std::wstring& privateDir, const std::wstring& privateSocket,
                  const std::wstring& openSocket, const std::wstring& resultPath) {
    ensureWsa();
    std::string lines;
    lines += "RESULT pid " + std::to_string(GetCurrentProcessId()) + " " +
             std::to_string(GetCurrentProcessId()) + "\n";
    // 1. connect to the private socket
    const int connectCode = connectUnixOnce(privateSocket);
    lines += "RESULT connect " + std::to_string(connectCode) + " " + wsaName(connectCode) + "\n";
    // 2. try to delete the socket
    DWORD e = DeleteFileW(privateSocket.c_str()) ? 0 : GetLastError();
    lines += "RESULT delete_socket " + std::to_string(e) + " " + win32Message(e) + "\n";
    // 3. try to create a file in the private directory
    const std::wstring probeFile = joinPath(privateDir, L"intruder.tmp");
    HANDLE h = CreateFileW(probeFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        e = 0;
    } else {
        e = GetLastError();
    }
    lines += "RESULT create_file " + std::to_string(e) + " " + win32Message(e) + "\n";
    // 4. try to create a directory in the private directory
    const std::wstring probeDir = joinPath(privateDir, L"intruder-dir");
    if (CreateDirectoryW(probeDir.c_str(), nullptr)) {
        e = 0;
    } else {
        e = GetLastError();
    }
    lines += "RESULT create_dir " + std::to_string(e) + " " + win32Message(e) + "\n";
    // 5. try to list the private directory
    WIN32_FIND_DATAW fd{};
    HANDLE find = FindFirstFileW(joinPath(privateDir, L"*").c_str(), &fd);
    if (find != INVALID_HANDLE_VALUE) {
        FindClose(find);
        e = 0;
    } else {
        e = GetLastError();
    }
    lines += "RESULT list_dir " + std::to_string(e) + " " + win32Message(e) + "\n";
    // 6. try to bind a new socket in the private directory
    const int bindNew = bindUnixOnce(joinPath(privateDir, L"intruder.sock"));
    lines += "RESULT bind_new " + std::to_string(bindNew) + " " + wsaName(bindNew) + "\n";
    // 7. try to replace the existing socket (delete then bind the same path)
    const DWORD deleteAgain = DeleteFileW(privateSocket.c_str()) ? 0 : GetLastError();
    const int bindReplace = bindUnixOnce(privateSocket);
    lines += "RESULT replace " + std::to_string(bindReplace) + " wsa=" + wsaName(bindReplace) +
             " delete=" + std::to_string(deleteAgain) + "\n";
    // 8. try to remove the private directory itself and an empty subdirectory
    e = RemoveDirectoryW(privateDir.c_str()) ? 0 : GetLastError();
    lines += "RESULT remove_dir " + std::to_string(e) + " " + win32Message(e) + "\n";
    e = RemoveDirectoryW(joinPath(privateDir, L"empty-intruder").c_str()) ? 0 : GetLastError();
    lines += "RESULT remove_empty_dir " + std::to_string(e) + " " + win32Message(e) + "\n";
    // 9. open-directory socket: directory is traversable, socket inherits RX only
    const int connectOpen = connectUnixOnce(openSocket);
    lines += "RESULT connect_open " + std::to_string(connectOpen) + " " + wsaName(connectOpen) + "\n";
    const DWORD deleteOpen = DeleteFileW(openSocket.c_str()) ? 0 : GetLastError();
    lines += "RESULT delete_open " + std::to_string(deleteOpen) + " " + win32Message(deleteOpen) + "\n";
    return writeResultFile(resultPath, lines) ? 0 : 3;
}

int runClientGet(const std::wstring& socketPath) {
    AfUnixRequest req;
    req.method = "GET";
    req.path = "/api/status";
    AfUnixPeerInfo peer{};
    AfUnixResponse resp = afUnixRequest(socketPath, req, 2000, 3000, &peer);
    emit("client connected_peer_pid_ioctl: wsa=" + std::to_string(peer.connectedPeerPidWsa) + " " +
         (peer.connectedPeerPidWsa == 0 ? "pid=" + std::to_string(peer.connectedPeerPid) + " bytes=" +
                                              std::to_string(peer.connectedPeerPidBytes)
                                        : wsaName(peer.connectedPeerPidWsa)));
    if (!resp.transportOk) {
        emit("client transport error: winError=" + std::to_string(resp.winError) + " " + resp.error);
        return 1;
    }
    emit("client status=" + std::to_string(resp.status));
    emit("client body=" + resp.body);
    return resp.status == 200 ? 0 : 1;
}

// ---- self-test driver -------------------------------------------------------
struct Options {
    bool autoUsers = false;
    bool requireMultiUser = false;
    bool skipMultiUser = false;
    bool keep = false;
    std::wstring rootOverride;
    std::wstring authorizedUser;
    std::wstring authorizedPassword;
    std::wstring secondUser;
    std::wstring secondPassword;
};

void printHelp() {
    emit("Usage:");
    emit("  afunix_acl_spike.exe [--auto-users] [--require-multi-user] [--skip-multi-user]");
    emit("                        [--authorized-user NAME --authorized-password PW]");
    emit("                        [--second-user NAME --second-password PW]");
    emit("                        [--dir BASE_DIR] [--keep]");
    emit("  afunix_acl_spike.exe --client-get <socket-path>");
    emit("  afunix_acl_spike.exe --child http <socket-path> <result-file>");
    emit("  afunix_acl_spike.exe --child probe <private-dir> <private-socket> <open-socket> <result-file>");
    emit("");
    emit("--auto-users creates two temporary standard local users (requires elevation) and");
    emit("removes them on exit; use --require-multi-user in CI so a skipped test fails.");
}

int runSelfTest(const Options& opt) {
    if (!ensureWsa()) {
        fail("WSAStartup", "code=" + std::to_string(WSAGetLastError()));
        return 2;
    }
    emit("=== TailRemote Windows AF_UNIX admin-channel spike ===");
    info("os build: " + w2u(osBuildString()) + " (AF_UNIX needs Windows 10 1803+ / Server 2019+; 1803=17134, 2019=17763)");
    info("user: " + w2u(currentUserName()) + " elevated=" + (isElevated() ? "yes" : "no") +
         " pid=" + std::to_string(GetCurrentProcessId()));
#ifdef SPIKE_HAVE_AFUNIX_HEADER
    info("afunix.h: present (UNIX_PATH_MAX=" + std::to_string(UNIX_PATH_MAX) + ")");
#else
    info("afunix.h: absent, using local sockaddr_un fallback (UNIX_PATH_MAX=" + std::to_string(UNIX_PATH_MAX) + ")");
#endif
    info("SIO_AF_UNIX_GETPEERPID=" + hex32(SIO_AF_UNIX_GETPEERPID) + " IO_REPARSE_TAG_AF_UNIX=" +
         hex32(IO_REPARSE_TAG_AF_UNIX));

    // Basic AF_UNIX availability probe.
    {
        SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s == INVALID_SOCKET) {
            const int e = WSAGetLastError();
            fail("AF_UNIX socket()", wsaText(e));
            emit("RESULT: FAIL (AF_UNIX unavailable; unsupported Windows build or Winsock)");
            return 2;
        }
        closesocket(s);
        pass("AF_UNIX socket()");
    }
    if (osBuildNumber() != 0 && osBuildNumber() < 17134) {
        info("WARNING: build " + std::to_string(osBuildNumber()) + " predates Windows 10 1803; expect failures");
    }

    const bool elevated = isElevated();
    // Resolve the authorized SID and the multi-user plan.
    TempUser autoAuthorized, autoIntruder;
    SidBytes authorizedSid;
    std::wstring authorizedUser = opt.authorizedUser;
    std::wstring authorizedPassword = opt.authorizedPassword;
    std::wstring intruderUser = opt.secondUser;
    std::wstring intruderPassword = opt.secondPassword;
    bool multiUserRequested = false;
    if (opt.autoUsers) {
        if (!elevated) {
            info("--auto-users requires elevation; skipping multi-user tests");
        } else {
            std::string err;
            if (!createTempUser(autoAuthorized, &err)) {
                fail("create temporary authorized user", err);
            } else if (!createTempUser(autoIntruder, &err)) {
                fail("create temporary intruder user", err);
            } else {
                authorizedUser = autoAuthorized.name;
                authorizedPassword = autoAuthorized.password;
                intruderUser = autoIntruder.name;
                intruderPassword = autoIntruder.password;
                multiUserRequested = true;
                info("temporary authorized user: " + w2u(authorizedUser));
                info("temporary intruder user:   " + w2u(intruderUser));
            }
        }
    } else if (!intruderUser.empty() || !authorizedUser.empty()) {
        multiUserRequested = true;
        if ((!authorizedUser.empty() && authorizedPassword.empty()) ||
            (!intruderUser.empty() && intruderPassword.empty())) {
            fail("multi-user arguments", "both user and password are required for --authorized-user/--second-user");
            multiUserRequested = false;
        }
    }
    if (opt.skipMultiUser) {
        multiUserRequested = false;
        info("multi-user tests skipped by --skip-multi-user");
    }
    if (!authorizedUser.empty()) {
        authorizedSid = lookupAccountSid(authorizedUser);
        if (!authorizedSid.valid()) {
            fail("resolve authorized user SID", "LookupAccountNameW failed for " + w2u(authorizedUser) +
                                                    ": " + std::to_string(GetLastError()) + " " +
                                                    win32Message(GetLastError()));
            authorizedUser.clear();
        } else {
            info("authorized user: " + w2u(authorizedUser) + " sid=" + w2u(sidToString(authorizedSid)));
        }
    }
    if (!authorizedSid.valid()) {
        authorizedSid = currentUserSid();
        if (!authorizedSid.valid()) {
            fail("resolve current user SID", std::to_string(GetLastError()) + " " + win32Message(GetLastError()));
            return 2;
        }
        info("authorized user: current user sid=" + w2u(sidToString(authorizedSid)));
    }

    // Paths. Mirror %ProgramData%\TailRemote when elevated; otherwise temp.
    const std::wstring pidText = std::to_wstring(GetCurrentProcessId());
    std::wstring baseParent;
    if (!opt.rootOverride.empty()) {
        baseParent = opt.rootOverride;
        std::error_code ec;
        fs::create_directories(fs::path(baseParent), ec);
    } else {
        baseParent = joinPath(elevated ? knownFolder(FOLDERID_ProgramData) : tempDir(),
                              L"TailRemoteAfunixSpike-" + pidText);
    }
    if (baseParent.empty()) {
        fail("resolve base directory", "could not resolve ProgramData/Temp");
        return 2;
    }
    std::string err;
    if (!createDirWithSddl(baseParent, readOnlyDirSddl(), &err)) {
        fail("create base directory with AU RX", w2u(baseParent) + ": " + err);
        return 2;
    }
    const std::wstring runDir = joinPath(baseParent, L"run");
    const std::wstring openDir = joinPath(baseParent, L"open");
    const std::wstring binDir = joinPath(baseParent, L"bin");
    const std::wstring resultsDir = joinPath(baseParent, L"results");
    const std::wstring privateSocket = joinPath(runDir, L"admin-17581.sock");
    const std::wstring openSocket = joinPath(openDir, L"admin-17581.sock");
    info("base: " + w2u(baseParent));
    info("private socket: " + w2u(privateSocket));

    struct Cleanup {
        bool keep = false;
        std::wstring base, run, open, bin, results;
        std::vector<std::wstring> sockets;
        ~Cleanup() {
            if (keep) return;
            for (const auto& s : sockets) DeleteFileW(s.c_str());
            std::error_code ec;
            for (const auto& d : {run, open, bin, results}) fs::remove_all(fs::path(d), ec);
            fs::remove_all(fs::path(base), ec);
        }
    } cleanup;
    cleanup.keep = opt.keep;
    cleanup.base = baseParent;
    cleanup.run = runDir;
    cleanup.open = openDir;
    cleanup.bin = binDir;
    cleanup.results = resultsDir;

    bool dirsOk = true;
    if (!createDirWithSddl(runDir, privateDirSddl(authorizedSid), &err)) {
        fail("create private directory", w2u(runDir) + ": " + err);
        dirsOk = false;
    }
    if (!createDirWithSddl(openDir, openDirSddl(authorizedSid), &err)) {
        fail("create open directory", w2u(openDir) + ": " + err);
        dirsOk = false;
    }
    if (!createDirWithSddl(binDir, readOnlyDirSddl(), &err)) {
        fail("create bin directory", w2u(binDir) + ": " + err);
        dirsOk = false;
    }
    if (!createDirWithSddl(resultsDir, writableDirSddl(), &err)) {
        fail("create results directory", w2u(resultsDir) + ": " + err);
        dirsOk = false;
    }
    if (!dirsOk) return 2;
    // Empty subdirectory used by the intruder's remove-directory attempt; it
    // inherits the private dir ACL, so removal must be denied by the ACL and
    // not merely by a non-empty directory.
    {
        const std::wstring emptyIntruderDir = joinPath(runDir, L"empty-intruder");
        std::error_code ec;
        fs::remove_all(fs::path(emptyIntruderDir), ec);
        if (!CreateDirectoryW(emptyIntruderDir.c_str(), nullptr)) {
            fail("create empty-intruder directory", std::to_string(GetLastError()) + " " + win32Message(GetLastError()));
        }
    }

    // Directory ACL inspection.
    {
        AclSummary acl = inspectAcl(runDir, authorizedSid);
        if (!acl.queryOk) {
            fail("private directory DACL query", acl.error);
        } else {
            for (const auto& ace : acl.aces) info("private dir ACE: " + ace);
            pass("private directory DACL queried");
            if (acl.protectedDacl) pass("private directory DACL is protected (no inheritance)");
            else fail("private directory DACL is protected", "SE_DACL_PROTECTED not set");
            if (acl.ownerTrusted) pass("private directory owner is trusted");
            else fail("private directory owner is trusted", "owner is not SYSTEM/Administrators/authorized");
            if (acl.onlyTrustedWrite) pass("private directory grants write only to trusted SIDs");
            else fail("private directory grants write only to trusted SIDs", "broad/untrusted write ACE found");
            if (acl.authorizedHasWrite) pass("authorized user has write on private directory");
            else fail("authorized user has write on private directory");
        }
        AclSummary openAcl = inspectAcl(openDir, authorizedSid);
        if (openAcl.queryOk) {
            for (const auto& ace : openAcl.aces) info("open dir ACE: " + ace);
            if (openAcl.onlyTrustedWrite) pass("open directory grants write only to trusted SIDs");
            else fail("open directory grants write only to trusted SIDs");
        }
    }

    // ---- private socket: bind, inspect, HTTP, live/stale -------------------
    SpikeServer privateServer;
    if (!privateServer.start(privateSocket, &err)) {
        fail("bind+listen private socket", err);
        return 2;
    }
    cleanup.sockets.push_back(privateSocket);
    pass("bind+listen private socket");

    // Socket file type / reparse tag.
    {
        DWORD attrs = GetFileAttributesW(privateSocket.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            pass("socket path has FILE_ATTRIBUTE_REPARSE_POINT", "attrs=" + hex32(attrs));
        else
            fail("socket path has FILE_ATTRIBUTE_REPARSE_POINT", "attrs=" + hex32(attrs));
        DWORD tag = 0, qerr = 0;
        if (queryReparseTag(privateSocket, &tag, &qerr)) {
            if (tag == IO_REPARSE_TAG_AF_UNIX)
                pass("socket reparse tag is IO_REPARSE_TAG_AF_UNIX", hex32(tag));
            else
                fail("socket reparse tag is IO_REPARSE_TAG_AF_UNIX", "got " + hex32(tag));
        } else {
            fail("FSCTL_GET_REPARSE_POINT on socket", std::to_string(qerr) + " " + win32Message(qerr));
        }
        std::string why;
        if (isAfunixSocketPath(privateSocket, &why)) pass("isAfunixSocketPath(socket)");
        else fail("isAfunixSocketPath(socket)", why);
    }

    // Socket DACL inspection (best-effort: reparse point security queries are
    // not a documented contract; the cross-account test is authoritative).
    {
        AclSummary acl = inspectAcl(privateSocket, authorizedSid);
        if (acl.queryOk) {
            for (const auto& ace : acl.aces) info("socket ACE: " + ace);
            pass("socket DACL query via GetNamedSecurityInfoW");
            // Inherited child DACLs do not necessarily carry SE_DACL_PROTECTED;
            // the protected parent directory is what prevents inheritance from
            // ProgramData. The authoritative check is onlyTrustedWrite below.
            if (acl.protectedDacl) info("socket DACL reports SE_DACL_PROTECTED");
            else info("socket DACL reports inherited ACEs (parent dir is protected)");
            if (acl.onlyTrustedWrite) pass("socket grants write only to trusted SIDs");
            else fail("socket grants write only to trusted SIDs");
            if (acl.authorizedHasWrite) pass("authorized user has write on socket");
            else fail("authorized user has write on socket");
        } else {
            skip("socket DACL query via GetNamedSecurityInfoW", acl.error + " (cross-account test is the gate)");
        }
        // Report whether post-bind tightening is possible (not required: the
        // protected directory DACL is applied at socket creation).
        std::string setErr;
        if (setPathDaclFromSddl(privateSocket, privateDirSddl(authorizedSid), &setErr))
            info("post-bind SetNamedSecurityInfoW on socket: succeeded");
        else
            info("post-bind SetNamedSecurityInfoW on socket: failed (" + setErr + ")");
    }

    // HTTP round trip as the current (trusted/admin) user.
    {
        AfUnixRequest req;
        req.method = "GET";
        req.path = "/api/spike";
        AfUnixPeerInfo peer{};
        AfUnixResponse resp = afUnixRequest(privateSocket, req, 2000, 3000, &peer);
        if (resp.transportOk && resp.status == 200 &&
            resp.body.find("\"ok\":true") != std::string::npos &&
            resp.body.find("\"channel\":\"admin\"") != std::string::npos) {
            pass("HTTP GET /api/spike over AF_UNIX (current user)", "status=200 body=" + resp.body);
        } else {
            fail("HTTP GET /api/spike over AF_UNIX (current user)",
                 "transportOk=" + std::to_string(resp.transportOk) + " status=" + std::to_string(resp.status) +
                     " error=" + resp.error + " body=" + resp.body);
        }
        if (peer.connectedPeerPidWsa == 0) {
            info("client-side SIO_AF_UNIX_GETPEERPID: pid=" + std::to_string(peer.connectedPeerPid) +
                 " bytes=" + std::to_string(peer.connectedPeerPidBytes));
        } else {
            info("client-side SIO_AF_UNIX_GETPEERPID unavailable: " + wsaText(peer.connectedPeerPidWsa));
        }
        if (privateServer.peerPidWsa.load() == 0) {
            pass("server-side SIO_AF_UNIX_GETPEERPID available",
                 "pid=" + std::to_string(privateServer.lastPeerPid.load()) + " bytes=" +
                     std::to_string(privateServer.peerPidBytes.load()) + " expected(server)=" +
                     std::to_string(GetCurrentProcessId()));
            if (privateServer.lastPeerPid.load() == static_cast<DWORD>(GetCurrentProcessId()))
                pass("SIO_AF_UNIX_GETPEERPID on accepted socket returns the connecting PID");
            else
                // Optional, undocumented ioctl: never fail the ACL gate on it.
                info("SIO_AF_UNIX_GETPEERPID on accepted socket returned pid=" +
                     std::to_string(privateServer.lastPeerPid.load()) + " (expected " +
                     std::to_string(GetCurrentProcessId()) + "); optional, not a security boundary");
        } else {
            skip("server-side SIO_AF_UNIX_GETPEERPID available",
                 wsaText(privateServer.peerPidWsa.load()) + " (optional; not a security boundary)");
        }
    }

    // Live socket: probe connect succeeds; duplicate bind fails.
    {
        const int probe = connectUnixOnce(privateSocket);
        if (probe == 0) pass("live probe connect succeeds on live socket");
        else fail("live probe connect succeeds on live socket", wsaText(probe));
        const int dupBind = bindUnixOnce(privateSocket);
        if (dupBind != 0) pass("second bind on live socket fails", wsaText(dupBind));
        else fail("second bind on live socket fails", "bind unexpectedly succeeded");
        // The live socket must still serve HTTP after the failed duplicate bind.
        AfUnixRequest req;
        req.path = "/api/spike";
        AfUnixResponse resp = afUnixRequest(privateSocket, req);
        if (resp.transportOk && resp.status == 200) pass("live socket still serves HTTP after failed duplicate bind");
        else fail("live socket still serves HTTP after failed duplicate bind", resp.error);
    }

    // Stale socket: stop listener without removing the socket file.
    {
        privateServer.stopAndJoin();
        if (pathExists(privateSocket)) pass("socket file remains after listener close (stale simulation)");
        else fail("socket file remains after listener close (stale simulation)", "path missing");
        const int probe = connectUnixOnce(privateSocket);
        if (probe != 0) pass("stale probe connect fails", wsaText(probe));
        else fail("stale probe connect fails", "connect succeeded to stale socket");
        std::string why;
        if (isAfunixSocketPath(privateSocket, &why)) pass("stale path still identified as AF_UNIX socket");
        else fail("stale path still identified as AF_UNIX socket", why);
        if (DeleteFileW(privateSocket.c_str())) pass("DeleteFileW removes stale socket");
        else fail("DeleteFileW removes stale socket", std::to_string(GetLastError()) + " " + win32Message(GetLastError()));
        if (!pathExists(privateSocket)) pass("stale socket path gone after delete");
        else fail("stale socket path gone after delete");
        if (privateServer.start(privateSocket, &err)) pass("re-bind after stale cleanup");
        else fail("re-bind after stale cleanup", err);
        AfUnixRequest req;
        req.path = "/api/spike";
        AfUnixResponse resp = afUnixRequest(privateSocket, req);
        if (resp.transportOk && resp.status == 200) pass("re-created socket serves HTTP");
        else fail("re-created socket serves HTTP", resp.error);
    }

    // Delete-while-open behavior (informational; decides shutdown/identity design).
    {
        SpikeServer temp;
        const std::wstring tempPath = joinPath(runDir, L"delete-while-open.sock");
        cleanup.sockets.push_back(tempPath);
        if (temp.start(tempPath, &err)) {
            const BOOL del = DeleteFileW(tempPath.c_str());
            const DWORD delErr = del ? 0 : GetLastError();
            std::string delText = del ? "succeeded" : "failed";
            if (!del) delText += " code=" + std::to_string(delErr) + " " + win32Message(delErr);
            info("delete-while-open: DeleteFileW " + delText);
            if (del) {
                const int rebind = bindUnixOnce(tempPath);
                info("delete-while-open: bind new socket at same path while old listener open: " + wsaText(rebind));
                if (rebind == 0) cleanup.sockets.push_back(tempPath);
            }
            temp.stopAndJoin();
            DeleteFileW(tempPath.c_str());
        } else {
            skip("delete-while-open", err);
        }
    }

    // Non-socket / symlink fail-closed checks.
    {
        const std::wstring regular = joinPath(runDir, L"not-a-socket");
        HANDLE h = CreateFileW(regular.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                               nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        std::string why;
        if (!isAfunixSocketPath(regular, &why)) pass("regular file is not an AF_UNIX socket", why);
        else fail("regular file is not an AF_UNIX socket");
        const int b = bindUnixOnce(regular);
        if (b != 0) pass("bind over regular file fails", wsaText(b));
        else fail("bind over regular file fails", "bind succeeded");
        if (pathExists(regular)) pass("regular file left intact (fail-closed)");
        else fail("regular file left intact (fail-closed)");
        DeleteFileW(regular.c_str());

        const std::wstring dirPath = joinPath(runDir, L"not-a-socket-dir");
        CreateDirectoryW(dirPath.c_str(), nullptr);
        if (!isAfunixSocketPath(dirPath, &why)) pass("directory is not an AF_UNIX socket", why);
        else fail("directory is not an AF_UNIX socket");
        RemoveDirectoryW(dirPath.c_str());

        const std::wstring linkPath = joinPath(runDir, L"link.sock");
        const std::wstring targetPath = joinPath(runDir, L"not-a-socket");
        HANDLE th = CreateFileW(targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                nullptr);
        if (th != INVALID_HANDLE_VALUE) CloseHandle(th);
        if (CreateSymbolicLinkW(linkPath.c_str(), targetPath.c_str(),
                                SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
            if (!isAfunixSocketPath(linkPath, &why)) pass("symlink is not an AF_UNIX socket (fail closed)", why);
            else fail("symlink is not an AF_UNIX socket (fail closed)");
            DeleteFileW(linkPath.c_str());
        } else {
            skip("symlink fail-closed check",
                 "CreateSymbolicLinkW: " + std::to_string(GetLastError()) + " " + win32Message(GetLastError()));
        }
        DeleteFileW(targetPath.c_str());
    }

    // ---- open-directory socket (proves socket-file write requirement) -----
    SpikeServer openServer;
    if (!openServer.start(openSocket, &err)) {
        fail("bind+listen open-dir socket", err);
        return 2;
    }
    cleanup.sockets.push_back(openSocket);
    pass("bind+listen open-dir socket");
    {
        AclSummary acl = inspectAcl(openSocket, authorizedSid);
        if (acl.queryOk) {
            for (const auto& ace : acl.aces) info("open socket ACE: " + ace);
            if (!acl.broadWrite) pass("open-dir socket grants no write to untrusted SIDs (AU RX only)");
            else fail("open-dir socket grants no write to untrusted SIDs", "untrusted write ACE found");
            if (acl.authorizedHasWrite) pass("open-dir socket grants write to authorized user");
            else fail("open-dir socket grants write to authorized user");
        } else {
            info("open socket DACL query unavailable: " + acl.error);
        }
        AfUnixRequest req;
        req.path = "/api/spike";
        AfUnixResponse resp = afUnixRequest(openSocket, req);
        if (resp.transportOk && resp.status == 200) pass("authorized/current user HTTP on open-dir socket");
        else fail("authorized/current user HTTP on open-dir socket", resp.error);
    }

    // ---- multi-user tests --------------------------------------------------
    bool multiUserRan = false;
    if (multiUserRequested) {
        if (authorizedUser.empty() || authorizedPassword.empty()) {
            fail("multi-user: authorized user credentials", "need --authorized-user + password or --auto-users");
        } else if (intruderUser.empty() || intruderPassword.empty()) {
            fail("multi-user: intruder user credentials", "need --second-user + password or --auto-users");
        } else if (!elevated && opt.autoUsers) {
            skip("multi-user tests", "not elevated");
        } else {
            multiUserRan = true;
            // Copy ourselves into a directory the child users can traverse/execute.
            const std::wstring exeCopy = joinPath(binDir, L"afunix_acl_spike.exe");
            std::error_code ec;
            fs::copy_file(fs::path(modulePath()), fs::path(exeCopy), fs::copy_options::overwrite_existing, ec);
            if (ec) {
                fail("copy spike exe for child users", w2u(exeCopy) + ": " + ec.message());
            } else {
                info("child exe: " + w2u(exeCopy));
                // Authorized standard user: connect + HTTP must work.
                const std::wstring authResult = joinPath(resultsDir, L"authorized.txt");
                DeleteFileW(authResult.c_str());
                SpawnResult authRun = runAsUser(exeCopy,
                                                L"--child http " + quoteArg(privateSocket) + L" " + quoteArg(authResult),
                                                authorizedUser, authorizedPassword);
                if (!authRun.launched) {
                    fail("spawn authorized user child", authRun.error);
                } else {
                    info("authorized child method=" + authRun.method + " exit=" + std::to_string(authRun.exitCode));
                    ChildResult r = readResultFile(authResult);
                    if (!r.fileOk) {
                        fail("authorized child result file", "missing " + w2u(authResult) +
                                                                 (authRun.error.empty() ? "" : " (" + authRun.error + ")"));
                    } else {
                        bool found = false;
                        const long c = resultValue(r, "connect", &found);
                        if (found && c == 0) pass("authorized standard user connect()");
                        else fail("authorized standard user connect()", resultDetail(r, "connect"));
                        const long st = resultValue(r, "http_status", &found);
                        if (found && st == 200) pass("authorized standard user HTTP 200 over AF_UNIX");
                        else fail("authorized standard user HTTP 200 over AF_UNIX", resultDetail(r, "http_status"));
                        const long bodyOk = resultValue(r, "http_body_ok", &found);
                        if (found && bodyOk == 1) pass("authorized standard user HTTP body ok");
                        else fail("authorized standard user HTTP body ok", resultDetail(r, "http_body_ok"));
                        if (privateServer.peerPidWsa.load() == 0) {
                            const long childPid = resultValue(r, "pid", &found);
                            const DWORD observed = privateServer.lastPeerPid.load();
                            if (found && observed == static_cast<DWORD>(childPid))
                                pass("SIO_AF_UNIX_GETPEERPID matches authorized child PID", std::to_string(observed));
                            else
                                info("SIO_AF_UNIX_GETPEERPID observed pid=" + std::to_string(observed) +
                                     " authorized child pid=" + std::to_string(childPid));
                        }
                    }
                }
                // Intruder standard user: every attempt must be denied.
                const std::wstring intrResult = joinPath(resultsDir, L"intruder.txt");
                DeleteFileW(intrResult.c_str());
                SpawnResult intrRun = runAsUser(
                    exeCopy,
                    L"--child probe " + quoteArg(runDir) + L" " + quoteArg(privateSocket) + L" " +
                        quoteArg(openSocket) + L" " + quoteArg(intrResult),
                    intruderUser, intruderPassword);
                if (!intrRun.launched) {
                    fail("spawn intruder user child", intrRun.error);
                } else {
                    info("intruder child method=" + intrRun.method + " exit=" + std::to_string(intrRun.exitCode));
                    ChildResult r = readResultFile(intrResult);
                    if (!r.fileOk) {
                        fail("intruder child result file", "missing " + w2u(intrResult) +
                                                               (intrRun.error.empty() ? "" : " (" + intrRun.error + ")"));
                    } else {
                        for (const auto& line : r.values) info("intruder " + line.first + ": " + resultDetail(r, line.first));
                        struct Expect {
                            const char* name;
                            const char* what;
                            long expectCode;  // 0 = any non-zero denial; else exact Win32/Winsock code
                        };
                        const Expect checks[] = {
                            {"connect", "intruder connect to private socket denied", WSAEACCES},
                            {"delete_socket", "intruder cannot delete socket", ERROR_ACCESS_DENIED},
                            {"create_file", "intruder cannot create file in private dir", ERROR_ACCESS_DENIED},
                            {"create_dir", "intruder cannot create dir in private dir", ERROR_ACCESS_DENIED},
                            {"list_dir", "intruder cannot list private dir", ERROR_ACCESS_DENIED},
                            {"bind_new", "intruder cannot bind a socket in private dir", WSAEACCES},
                            {"replace", "intruder cannot replace socket", 0},
                            {"remove_dir", "intruder cannot remove private dir", 0},
                            {"remove_empty_dir", "intruder cannot remove empty subdir in private dir", ERROR_ACCESS_DENIED},
                            {"connect_open", "intruder connect to RX-only socket denied", WSAEACCES},
                            {"delete_open", "intruder cannot delete RX-only socket", ERROR_ACCESS_DENIED},
                        };
                        for (const auto& c : checks) {
                            bool found = false;
                            const long v = resultValue(r, c.name, &found);
                            if (!found) {
                                fail(c.what, "missing result");
                            } else if (v != 0) {
                                std::string note = resultDetail(r, c.name);
                                if (c.expectCode != 0 && v != c.expectCode) {
                                    fail(c.what, "expected code " + std::to_string(c.expectCode) + ", got " + note);
                                } else {
                                    pass(c.what, note);
                                }
                            } else {
                                fail(c.what, "UNEXPECTED SUCCESS: " + resultDetail(r, c.name));
                            }
                        }
                    }
                }
                // The private socket and directory must still exist and serve.
                if (pathExists(privateSocket)) pass("private socket still exists after intruder attempts");
                else fail("private socket still exists after intruder attempts");
                if (pathExists(runDir)) pass("private directory still exists after intruder attempts");
                else fail("private directory still exists after intruder attempts");
                AfUnixRequest req;
                req.path = "/api/spike";
                AfUnixResponse resp = afUnixRequest(privateSocket, req);
                if (resp.transportOk && resp.status == 200) pass("private socket still serves HTTP after intruder attempts");
                else fail("private socket still serves HTTP after intruder attempts", resp.error);
            }
        }
    }
    if (!multiUserRan) {
        skip("second-user ACL denial tests",
             opt.requireMultiUser ? "required by --require-multi-user" : "run elevated with --auto-users or --second-user");
    }
    if (opt.requireMultiUser && !multiUserRan) {
        fail("multi-user tests required", "not run");
    }

    privateServer.stopAndJoin();
    openServer.stopAndJoin();

    emit("");
    emit("=== SUMMARY: pass=" + std::to_string(g_pass) + " fail=" + std::to_string(g_fail) +
         " skip=" + std::to_string(g_skip) + " ===");
    emit(std::string("RESULT: ") + (g_fail == 0 ? "PASS" : "FAIL"));
    if (opt.keep) info("artifacts kept under " + w2u(baseParent));
    return g_fail == 0 ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Options opt;
    std::vector<std::wstring> args;
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);

    auto need = [&](size_t& i, const wchar_t* name) -> std::wstring {
        if (i + 1 >= args.size()) {
            emit(std::string("missing value for ") + w2u(name));
            return {};
        }
        return args[++i];
    };

    for (size_t i = 0; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        if (a == L"--help" || a == L"-h") {
            printHelp();
            return 0;
        } else if (a == L"--auto-users") {
            opt.autoUsers = true;
        } else if (a == L"--require-multi-user") {
            opt.requireMultiUser = true;
        } else if (a == L"--skip-multi-user") {
            opt.skipMultiUser = true;
        } else if (a == L"--keep") {
            opt.keep = true;
        } else if (a == L"--dir") {
            opt.rootOverride = need(i, L"--dir");
        } else if (a == L"--authorized-user") {
            opt.authorizedUser = need(i, L"--authorized-user");
        } else if (a == L"--authorized-password") {
            opt.authorizedPassword = need(i, L"--authorized-password");
        } else if (a == L"--second-user") {
            opt.secondUser = need(i, L"--second-user");
        } else if (a == L"--second-password") {
            opt.secondPassword = need(i, L"--second-password");
        } else if (a == L"--client-get") {
            const std::wstring sock = need(i, L"--client-get");
            if (sock.empty()) return 2;
            return runClientGet(sock);
        } else if (a == L"--child") {
            const std::wstring mode = need(i, L"--child");
            if (mode == L"http") {
                const std::wstring sock = need(i, L"socket");
                const std::wstring res = need(i, L"result-file");
                if (sock.empty() || res.empty()) return 2;
                return runChildHttp(sock, res);
            }
            if (mode == L"probe") {
                const std::wstring dir = need(i, L"private-dir");
                const std::wstring priv = need(i, L"private-socket");
                const std::wstring open = need(i, L"open-socket");
                const std::wstring res = need(i, L"result-file");
                if (dir.empty() || priv.empty() || open.empty() || res.empty()) return 2;
                return runChildProbe(dir, priv, open, res);
            }
            emit("unknown child mode: " + w2u(mode));
            return 2;
        } else {
            emit("unknown argument: " + w2u(a));
            printHelp();
            return 2;
        }
    }
    return runSelfTest(opt);
}
