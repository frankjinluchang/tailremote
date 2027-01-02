#include "SettingsStore.h"
#include "WinFs.h"
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <wtsapi32.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <mutex>
#include <vector>

namespace tv::settings {
namespace {

std::mutex gSettingsMutex;
std::mutex gDataDirMutex;
std::wstring gDataDirectoryOverride;

bool isRunningAsSystem() {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID sysSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sysSid))
        return false;
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, sysSid, &isMember);
    FreeSid(sysSid);
    return isMember != FALSE;
}

std::wstring knownFolderPath(REFKNOWNFOLDERID id, HANDLE token = nullptr) {
    PWSTR p = nullptr;
    HRESULT hr = SHGetKnownFolderPath(id, 0, token, &p);
    if (FAILED(hr) || !p)
        return {};
    std::wstring dir(p);
    CoTaskMemFree(p);
    return fs::join(fs::join(dir, L"TailRemote"), L"settings.json");
}

// Resolves the logged-in user's LocalAppData settings path even when running as SYSTEM
// (used for one-time migration into ProgramData).
std::wstring legacyUserSettingsPath() {
    if (!isRunningAsSystem()) {
        return knownFolderPath(FOLDERID_LocalAppData, nullptr);
    }
    HANDLE userToken = nullptr;
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId != 0xFFFFFFFF && WTSQueryUserToken(sessionId, &userToken)) {
        auto path = knownFolderPath(FOLDERID_LocalAppData, userToken);
        CloseHandle(userToken);
        return path;
    }
    return {};
}

bool isRunningAsAdmins() {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminsSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &adminsSid))
        return false;
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, adminsSid, &isMember);
    FreeSid(adminsSid);
    return isMember != FALSE;
}

std::vector<BYTE> tokenUserSidBytes(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0) return {};
    std::vector<BYTE> buf(size);
    if (!GetTokenInformation(token, TokenUser, buf.data(), size, &size)) return {};
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
    if (!user->User.Sid || !IsValidSid(user->User.Sid)) return {};
    const DWORD sidLen = GetLengthSid(user->User.Sid);
    std::vector<BYTE> sid(sidLen);
    if (!CopySid(sidLen, sid.data(), user->User.Sid)) return {};
    return sid;
}

std::wstring sidToString(PSID sid) {
    if (!sid || !IsValidSid(sid)) return {};
    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(sid, &sidStr) || !sidStr) return {};
    std::wstring out(sidStr);
    LocalFree(sidStr);
    return out;
}

std::string sidToUtf8(PSID sid) {
    const std::wstring wide = sidToString(sid);
    if (wide.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, wide.data(), int(wide.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(size_t(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, wide.data(), int(wide.size()), out.data(), n, nullptr, nullptr) <= 0) {
        return {};
    }
    return out;
}

std::string sidLabel(PSID sid) {
    if (!sid) return "<null>";
    if (!IsValidSid(sid)) return "<invalid>";
    std::string value = sidToUtf8(sid);
    return value.empty() ? "<unreadable>" : value;
}

std::string formatHex(DWORD value) {
    char buffer[16]{};
    std::snprintf(buffer, sizeof(buffer), "0x%08lx", static_cast<unsigned long>(value));
    return buffer;
}

constexpr wchar_t kServiceUserKey[] = L"SOFTWARE\\TailRemote\\ServiceUser";

std::vector<BYTE> savedServiceUserSid() {
    DWORD size = SECURITY_MAX_SID_SIZE;
    std::vector<BYTE> sid(size);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kServiceUserKey, L"Sid", RRF_RT_REG_BINARY,
                     nullptr, sid.data(), &size) != ERROR_SUCCESS || size < 8 ||
        !IsValidSid(sid.data()) || GetLengthSid(sid.data()) != size) return {};
    sid.resize(size);
    return sid;
}

std::vector<BYTE> settingsAclUserSid(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION info{};
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const bool valid = GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS;
    CloseHandle(file);
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } guard{sd};
    if (!valid || !dacl) return {};
    constexpr DWORD modify = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(dacl, i, &entry)) return {};
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || (ace->Header.AceFlags & INHERIT_ONLY_ACE) ||
            (ace->Mask & modify) != modify) continue;
        PSID sid = const_cast<DWORD*>(&ace->SidStart);
        if (!IsValidSid(sid) || IsWellKnownSid(sid, WinLocalSystemSid) ||
            IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) continue;
        DWORD nameSize = 0, domainSize = 0;
        SID_NAME_USE type{};
        LookupAccountSidW(nullptr, sid, nullptr, &nameSize, nullptr, &domainSize, &type);
        std::vector<wchar_t> name(nameSize), domain(domainSize);
        if (!LookupAccountSidW(nullptr, sid, name.data(), &nameSize, domain.data(), &domainSize, &type) ||
            type != SidTypeUser) continue;
        std::vector<BYTE> result(GetLengthSid(sid));
        if (CopySid(static_cast<DWORD>(result.size()), result.data(), sid)) return result;
    }
    return {};
}

std::vector<BYTE> interactiveUserSid() {
    DWORD processId = 0;
    GetWindowThreadProcessId(GetShellWindow(), &processId);
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return {};
    HANDLE token = nullptr;
    const bool opened = OpenProcessToken(process, TOKEN_QUERY, &token) != FALSE;
    CloseHandle(process);
    if (!opened) return {};
    auto sid = tokenUserSidBytes(token);
    CloseHandle(token);
    return sid;
}

bool isPathReparsePoint(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool isPathOrAncestorReparsePoint(const std::wstring& path) {
    std::wstring current = path;
    for (int depth = 0; depth < 64 && !current.empty(); ++depth) {
        if (isPathReparsePoint(current)) return true;
        const std::wstring parent = fs::parentPath(current);
        if (parent.empty() || parent == current) break;
        current = parent;
    }
    return false;
}

bool isTrustedSid(PSID sid, const std::vector<BYTE>& authorizedUserSid) {
    if (!sid || !IsValidSid(sid)) return false;
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) {
        return true;
    }
    if (!authorizedUserSid.empty() && EqualSid(sid, const_cast<BYTE*>(authorizedUserSid.data()))) {
        return true;
    }
    return false;
}

bool verifyHandleSecurity(HANDLE handle, const std::vector<BYTE>& authorizedUserSid, bool checkRead = false,
                          bool requireProtected = true, std::string* err = nullptr) {
    if (err) err->clear();
    auto fail = [&](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    if (authorizedUserSid.empty()) return fail("authorized user SID is unavailable");
    PSID ownerSid = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const DWORD securityError = GetSecurityInfo(
        handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &ownerSid, nullptr, &dacl, nullptr, &sd);
    if (securityError != ERROR_SUCCESS) {
        return fail("GetSecurityInfo failed (Win32 error " + std::to_string(securityError) + ")");
    }
    if (!sd) return fail("GetSecurityInfo returned no security descriptor");
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } guard{sd};

    if (!isTrustedSid(ownerSid, authorizedUserSid)) {
        return fail("untrusted owner SID " + sidLabel(ownerSid));
    }
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(sd, &control, &revision)) {
        return fail("GetSecurityDescriptorControl failed (Win32 error " +
                    std::to_string(GetLastError()) + ")");
    }
    if (requireProtected && (control & SE_DACL_PROTECTED) == 0) {
        return fail("DACL is not protected (control " + formatHex(control) + ")");
    }
    if (!dacl) {
        return fail("path has no DACL");
    }
    ACL_SIZE_INFORMATION aclInfo{};
    if (!GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
        return fail("GetAclInformation failed (Win32 error " + std::to_string(GetLastError()) + ")");
    }
    constexpr DWORD kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                                 FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE |
                                 GENERIC_ALL;
    constexpr DWORD kReadMask = FILE_READ_DATA | FILE_LIST_DIRECTORY | FILE_READ_EA | FILE_READ_ATTRIBUTES |
                                READ_CONTROL | GENERIC_READ | GENERIC_ALL;
    const DWORD checkedMask = checkRead ? (kWriteMask | kReadMask) : kWriteMask;
    for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
        LPVOID acePtr = nullptr;
        if (!GetAce(dacl, i, &acePtr) || !acePtr) {
            return fail("GetAce failed at index " + std::to_string(i) + " (Win32 error " +
                        std::to_string(GetLastError()) + ")");
        }
        const auto* hdr = static_cast<const ACE_HEADER*>(acePtr);
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(acePtr);
            if ((allow->Mask & checkedMask) != 0) {
                PSID aceSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allow->SidStart));
                if (!isTrustedSid(aceSid, authorizedUserSid)) {
                    return fail("untrusted ACE SID " + sidLabel(aceSid) + " mask " +
                                formatHex(allow->Mask) + " at index " + std::to_string(i));
                }
            }
        }
    }
    return true;
}

bool securePathHandle(const std::wstring& path, bool isDirectory, bool checkRead = false,
                      const std::vector<BYTE>* userOverride = nullptr) {
    if (path.empty()) return false;
    const bool elevated = isRunningAsSystem() || isRunningAsAdmins();
    const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | (isDirectory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL);
    const DWORD desired = READ_CONTROL | WRITE_DAC | (elevated ? WRITE_OWNER : 0u);
    HANDLE h = CreateFileW(path.c_str(), desired, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, flags, nullptr);
    bool canModify = (h != INVALID_HANDLE_VALUE);
    if (!canModify) {
        if (GetLastError() != ERROR_ACCESS_DENIED) return false;
        h = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, flags, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
    }
    struct HandleGuard { HANDLE h; ~HandleGuard() { CloseHandle(h); } } guard{h};

    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }
    const bool actualDir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (actualDir != isDirectory) {
        return false;
    }

    const auto userSidBytes = userOverride ? *userOverride : authorizedUserSidBytes();
    if (!canModify) {
        return verifyHandleSecurity(h, userSidBytes, checkRead);
    }

    const std::wstring sddl = buildPrivateSddl(isDirectory, userSidBytes);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } sdGuard{sd};

    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) {
        return false;
    }

    PSID adminsSid = nullptr;
    struct SidGuard { PSID s; ~SidGuard() { if (s) FreeSid(s); } } adminsGuard{nullptr};
    SECURITY_INFORMATION secInfo = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (elevated) {
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                      0, 0, 0, 0, 0, 0, &adminsSid)) {
            return false;
        }
        adminsGuard.s = adminsSid;
        secInfo |= OWNER_SECURITY_INFORMATION;
    }

    if (SetSecurityInfo(h, SE_FILE_OBJECT, secInfo, elevated ? adminsSid : nullptr, nullptr, dacl, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    return verifyHandleSecurity(h, userSidBytes, checkRead);
}

bool createPrivateDirectory(const std::wstring& dir, const std::vector<BYTE>& userSidBytes) {
    if (dir.empty()) return false;
    const std::wstring sddl = buildPrivateSddl(true, userSidBytes);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } sdGuard{sd};

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    if (CreateDirectoryW(dir.c_str(), &sa) || GetLastError() == ERROR_ALREADY_EXISTS) {
        return true;
    }
    auto grandParent = fs::parentPath(dir);
    if (!grandParent.empty() && grandParent != dir) {
        bool created = false;
        fs::createDirectories(grandParent, &created);
    }
    return CreateDirectoryW(dir.c_str(), &sa) || GetLastError() == ERROR_ALREADY_EXISTS;
}

bool ensurePrivateMachineDirAcl(const std::wstring& dir, const std::wstring& filePath, bool checkRead = false) {
    if (!securePathHandle(dir, true, checkRead)) {
        return false;
    }
    if (!filePath.empty() && GetFileAttributesW(filePath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!securePathHandle(filePath, false, checkRead)) {
            return false;
        }
    }
    return true;
}

std::wstring resolveSettingsPath() {
    {
        std::lock_guard lock(gDataDirMutex);
        if (!gDataDirectoryOverride.empty()) {
            return fs::join(gDataDirectoryOverride, L"settings.json");
        }
    }
    return knownFolderPath(FOLDERID_ProgramData, nullptr);
}

std::string readFileBytes(const std::wstring& path) {
    if (path.empty()) return {};
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    struct HandleGuard { HANDLE h; ~HandleGuard() { CloseHandle(h); } } guard{f};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(f, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return {};
    }
    LARGE_INTEGER sz{};
    std::string out;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 16 * 1024 * 1024) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        size_t done = 0;
        while (done < out.size()) {
            DWORD got = 0;
            DWORD want = static_cast<DWORD>(std::min<size_t>(out.size() - done, 1024u * 1024u));
            if (!ReadFile(f, out.data() + done, want, &got, nullptr) || got == 0) {
                out.resize(done);
                break;
            }
            done += got;
        }
    }
    return out;
}

std::string readSettingsBytes(const std::wstring& primary) {
    auto text = readFileBytes(primary);
    if (!text.empty()) return text;
    // One-time read fallback when migrating an older LocalAppData config into ProgramData.
    return readFileBytes(legacyUserSettingsPath());
}

} // namespace

std::vector<BYTE> authorizedUserSidBytes() {
    if (!isRunningAsSystem()) {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
        auto sid = tokenUserSidBytes(token);
        CloseHandle(token);
        return sid;
    }
    HANDLE userToken = nullptr;
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId != 0xFFFFFFFF && WTSQueryUserToken(sessionId, &userToken)) {
        auto sid = tokenUserSidBytes(userToken);
        CloseHandle(userToken);
        return sid;
    }
    return savedServiceUserSid();
}

std::wstring buildPrivateSddl(bool isDirectory, const std::vector<BYTE>& userSidBytes) {
    std::wstring sddl = isDirectory
        ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    const std::wstring userSid = userSidBytes.empty() ? L"" : sidToString(const_cast<BYTE*>(userSidBytes.data()));
    if (!userSid.empty() && userSid != L"S-1-5-18") {
        sddl += isDirectory
            ? (L"(A;OICI;0x1301bf;;;" + userSid + L")")
            : (L"(A;;0x1301bf;;;" + userSid + L")");
    }
    return sddl;
}

void setDataDirectoryForTest(const std::wstring& dir) {
    std::lock_guard lock(gDataDirMutex);
    gDataDirectoryOverride = dir;
}

std::wstring resolveDataDirectory() {
    std::lock_guard lock(gDataDirMutex);
    if (!gDataDirectoryOverride.empty()) return gDataDirectoryOverride;
    const auto settingsPath = knownFolderPath(FOLDERID_ProgramData, nullptr);
    return settingsPath.empty() ? std::wstring{} : fs::parentPath(settingsPath);
}

std::wstring resolveAdminSocketPath(int port) {
    wchar_t overridePath[32768]{};
    const DWORD n = GetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", overridePath,
                                            ARRAYSIZE(overridePath));
    if (n > 0 && n < ARRAYSIZE(overridePath)) return std::wstring(overridePath, n);
    const auto dir = resolveDataDirectory();
    if (dir.empty() || port <= 0) return {};
    return fs::join(dir, L"admin-" + std::to_wstring(port) + L".sock");
}

bool ensurePrivateDirectory(const std::wstring& dir, const std::vector<BYTE>& userSidBytes,
                            std::string* err) {
    auto fail = [&](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    if (dir.empty()) return fail("empty private directory path");
    if (isPathOrAncestorReparsePoint(dir)) return fail("private directory path traverses a reparse point");
    if (!createPrivateDirectory(dir, userSidBytes)) return fail("could not create private directory");
    if (!securePathHandle(dir, true, false, &userSidBytes)) {
        return fail("could not secure private directory");
    }
    return verifyPathAcl(dir, true, userSidBytes, true, false, err);
}

bool verifyPathAcl(const std::wstring& path, bool isDirectory,
                   const std::vector<BYTE>& userSidBytes, bool requireProtected,
                   bool checkRead, std::string* err) {
    auto fail = [&](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    if (path.empty()) return fail("empty ACL path");
    if (userSidBytes.empty()) return fail("authorized user SID is unavailable");
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return fail("path does not exist");
    const bool actualDirectory = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (actualDirectory != isDirectory) {
        return fail(isDirectory ? "path is not a directory" : "path is a directory");
    }
    if (isDirectory && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return fail("path is a reparse point");
    }
    // The socket itself is an AF_UNIX reparse point; only ancestors must be
    // ordinary directories.
    for (std::wstring cur = fs::parentPath(path); !cur.empty();) {
        if (isPathReparsePoint(cur)) return fail("ACL path traverses a reparse point");
        const auto parent = fs::parentPath(cur);
        if (parent.empty() || parent == cur) break;
        cur = parent;
    }
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                              &owner, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS || !sd) {
        return fail("could not query path security");
    }
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } guard{sd};
    if (!isTrustedSid(owner, userSidBytes)) return fail("untrusted path owner");
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(sd, &control, &revision)) return fail("could not query DACL control");
    if (requireProtected && (control & SE_DACL_PROTECTED) == 0) {
        return fail("DACL is not protected");
    }
    if (!dacl) return fail("path has no DACL");
    ACL_SIZE_INFORMATION aclInfo{};
    if (!GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
        return fail("could not read DACL");
    }
    constexpr DWORD kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                 FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER |
                                 DELETE | GENERIC_WRITE | GENERIC_ALL;
    constexpr DWORD kReadMask = FILE_READ_DATA | FILE_LIST_DIRECTORY | FILE_READ_EA |
                                FILE_READ_ATTRIBUTES | READ_CONTROL | GENERIC_READ | GENERIC_ALL;
    const DWORD checkedMask = checkRead ? (kWriteMask | kReadMask) : kWriteMask;
    bool userCanWrite = false;
    bool userCanRead = !checkRead;
    for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
        LPVOID acePtr = nullptr;
        if (!GetAce(dacl, i, &acePtr) || !acePtr) return fail("could not read DACL ACE");
        const auto* hdr = static_cast<const ACE_HEADER*>(acePtr);
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
        const auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(acePtr);
        PSID aceSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allow->SidStart));
        if ((allow->Mask & checkedMask) != 0 && !isTrustedSid(aceSid, userSidBytes)) {
            return fail("untrusted write ACE on path");
        }
        if (EqualSid(aceSid, const_cast<BYTE*>(userSidBytes.data())) &&
            (hdr->AceFlags & INHERIT_ONLY_ACE) == 0) {
            if ((allow->Mask & kWriteMask) != 0) userCanWrite = true;
            if ((allow->Mask & kReadMask) != 0) userCanRead = true;
        }
    }
    if (!userCanWrite) return fail("authorized user lacks write access");
    if (!userCanRead) return fail("authorized user lacks read access");
    return true;
}

namespace {

bool isAbsoluteWindowsPath(const std::wstring& path) {
    if (path.size() >= 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
        const wchar_t c = path[0];
        return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
    }
    return path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\';
}

bool hasRelativePathSegment(const std::wstring& path) {
    size_t start = 0;
    while (start <= path.size()) {
        size_t end = path.find_first_of(L"\\/", start);
        if (end == std::wstring::npos) end = path.size();
        const size_t len = end - start;
        if ((len == 1 && path[start] == L'.') ||
            (len == 2 && path[start] == L'.' && path[start + 1] == L'.')) {
            return true;
        }
        if (end == path.size()) break;
        start = end + 1;
    }
    return false;
}

bool isTrustedAncestorSid(PSID sid, const std::vector<BYTE>& userSidBytes) {
    if (isTrustedSid(sid, userSidBytes)) return true;
    if (!sid || !IsValidSid(sid)) return false;
    // System directories such as C:\ may be owned by NT SERVICE\TrustedInstaller;
    // that identity is not a standard user and cannot be assumed by one.
    return sidToString(sid) ==
           L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
}

// Ancestors of an override parent must not be writable or replaceable by
// another local user. The volume root is special-cased because Windows grants
// Authenticated Users append-data (create directory) there by default; that
// does not allow replacing an existing child component.
bool verifyOverrideAncestors(const std::wstring& parent, const std::vector<BYTE>& userSidBytes,
                             std::string* err) {
    auto fail = [&](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    constexpr DWORD kAncestorReplaceMask = GENERIC_ALL | GENERIC_WRITE | DELETE | WRITE_DAC |
                                           WRITE_OWNER | FILE_DELETE_CHILD;
    constexpr DWORD kAncestorWriteMask = kAncestorReplaceMask | FILE_WRITE_DATA | FILE_APPEND_DATA |
                                         FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
    for (std::wstring cur = fs::parentPath(parent); !cur.empty();) {
        const std::wstring up = fs::parentPath(cur);
        const bool atRoot = up.empty() || up == cur;
        const DWORD checkedMask = atRoot ? kAncestorReplaceMask : kAncestorWriteMask;
        const DWORD attrs = GetFileAttributesW(cur.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) return fail("override ancestor does not exist");
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return fail("override ancestor is not a directory");
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return fail("override ancestor is a reparse point");
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (GetNamedSecurityInfoW(cur.c_str(), SE_FILE_OBJECT,
                                  OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                  &owner, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS || !sd) {
            return fail("could not query override ancestor security");
        }
        struct SdGuard {
            PSECURITY_DESCRIPTOR p;
            ~SdGuard() {
                if (p) LocalFree(p);
            }
        } guard{sd};
        if (!isTrustedAncestorSid(owner, userSidBytes)) {
            return fail("override ancestor has an untrusted owner");
        }
        if (!dacl) return fail("override ancestor has no DACL");
        ACL_SIZE_INFORMATION aclInfo{};
        if (!GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
            return fail("could not read override ancestor DACL");
        }
        for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
            LPVOID acePtr = nullptr;
            if (!GetAce(dacl, i, &acePtr) || !acePtr) return fail("could not read override ancestor ACE");
            const auto* hdr = static_cast<const ACE_HEADER*>(acePtr);
            if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE || (hdr->AceFlags & INHERIT_ONLY_ACE) != 0) continue;
            const auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(acePtr);
            if ((allow->Mask & checkedMask) == 0) continue;
            PSID aceSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allow->SidStart));
            if (!isTrustedAncestorSid(aceSid, userSidBytes)) {
                return fail("override ancestor is writable by an untrusted user");
            }
        }
        if (up.empty() || up == cur) break;
        cur = up;
    }
    return true;
}

} // namespace

bool isAdminSocketOverridePath(const std::wstring& path) {
    wchar_t overridePath[32768]{};
    const DWORD n = GetEnvironmentVariableW(L"TAILREMOTE_ADMIN_SOCKET", overridePath,
                                            ARRAYSIZE(overridePath));
    if (n == 0 || n >= ARRAYSIZE(overridePath)) return false;
    return CompareStringOrdinal(path.c_str(), int(path.size()), overridePath, int(n), TRUE) == CSTR_EQUAL;
}

bool validateAdminSocketOverrideParent(const std::wstring& socketPath,
                                       const std::vector<BYTE>& userSidBytes,
                                       std::string* err) {
    auto fail = [&](const std::string& msg) {
        if (err) *err = msg;
        return false;
    };
    if (!isAdminSocketOverridePath(socketPath)) return true;
    if (userSidBytes.empty()) return fail("authorized user SID is unavailable");
    if (socketPath.empty() || !isAbsoluteWindowsPath(socketPath)) return fail("override path is not absolute");
    if (hasRelativePathSegment(socketPath)) return fail("override path contains a relative segment");
    const std::wstring parent = fs::parentPath(socketPath);
    if (parent.empty() || parent == socketPath) return fail("invalid override parent directory");
    if (fs::parentPath(parent) == parent) return fail("override parent cannot be a filesystem root");
    const DWORD attrs = GetFileAttributesW(parent.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return fail("override parent directory does not exist");
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) return fail("override parent is not a directory");
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return fail("override parent is a reparse point");
    std::string aclErr;
    if (!verifyPathAcl(parent, true, userSidBytes, true, true, &aclErr)) {
        return fail("override parent is not private: " + aclErr);
    }
    return verifyOverrideAncestors(parent, userSidBytes, err);
}

bool removeLegacyLocalKey(std::string* err) {
    if (err) err->clear();
    auto fail = [&](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    std::lock_guard lock(gSettingsMutex);
    const auto dir = resolveDataDirectory();
    if (dir.empty()) return fail("data directory is unavailable");
    const std::wstring path = fs::join(dir, L"local.key");
    const auto sid = authorizedUserSidBytes();
    if (sid.empty()) return fail("authorized user SID is unavailable");
    HANDLE h = CreateFileW(path.c_str(), DELETE | READ_CONTROL,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return true;
        return fail("CreateFileW failed (Win32 error " + std::to_string(e) + ")");
    }
    struct HandleGuard {
        HANDLE h;
        ~HandleGuard() { CloseHandle(h); }
    } guard{h};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info)) {
        return fail("GetFileInformationByHandle failed (Win32 error " +
                    std::to_string(GetLastError()) + ")");
    }
    if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        return fail("legacy key is a directory or reparse point (attributes " +
                    formatHex(info.dwFileAttributes) + ")");
    }
    std::string aclErr;
    if (!verifyHandleSecurity(h, sid, true, false, &aclErr)) {
        return fail("legacy key ACL check failed: " + aclErr);
    }
    // Delete through the verified handle so the object cannot be swapped after
    // the ownership/ACL checks.
    FILE_DISPOSITION_INFO disp{};
    disp.DeleteFile = TRUE;
    if (!SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp))) {
        return fail("SetFileInformationByHandle failed (Win32 error " +
                    std::to_string(GetLastError()) + ")");
    }
    return true;
}

bool preserveServiceUser() {
    std::lock_guard lock(gSettingsMutex);
    const auto path = resolveSettingsPath();
    auto sid = settingsAclUserSid(fs::parentPath(path));
    if (sid.empty()) sid = settingsAclUserSid(path);
    if (sid.empty()) sid = savedServiceUserSid();
    if (sid.empty()) sid = interactiveUserSid();
    if (sid.empty()) sid = authorizedUserSidBytes();
    if (sid.empty()) return false;
    if (IsWellKnownSid(sid.data(), WinLocalSystemSid)) return true;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;KA;;;SY)(A;;KA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HKEY key = nullptr;
    const LONG result = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kServiceUserKey, 0, nullptr, 0,
                                        KEY_SET_VALUE, &sa, &key, nullptr);
    LocalFree(sd);
    if (result != ERROR_SUCCESS) return false;
    const LONG written = RegSetValueExW(key, L"Sid", 0, REG_BINARY, sid.data(), static_cast<DWORD>(sid.size()));
    RegCloseKey(key);
    return written == ERROR_SUCCESS;
}

bool restoreServiceUserAccess() {
    std::lock_guard lock(gSettingsMutex);
    const auto sid = savedServiceUserSid();
    if (sid.empty()) return true;
    const auto path = resolveSettingsPath();
    const auto dir = fs::parentPath(path);
    if (dir.empty()) return false;
    if (GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!securePathHandle(dir, true, true, &sid)) return false;
        for (const auto& file : {path, fs::join(dir, L"direct.key"), fs::join(dir, L"trusted.json"),
                                 fs::join(dir, L"denied.json")}) {
            if (GetFileAttributesW(file.c_str()) != INVALID_FILE_ATTRIBUTES &&
                !securePathHandle(file, false, true, &sid)) return false;
        }
    }
    return RegDeleteKeyW(HKEY_LOCAL_MACHINE, kServiceUserKey) == ERROR_SUCCESS;
}

JsonDoc read() {
    std::lock_guard lock(gSettingsMutex);
    auto path = resolveSettingsPath();
    if (!path.empty()) {
        auto parent = fs::parentPath(path);
        if (isPathReparsePoint(parent) || isPathReparsePoint(path)) {
            return JsonDoc::parse("{}");
        }
        if (GetFileAttributesW(parent.c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (!ensurePrivateMachineDirAcl(parent, path)) {
                return JsonDoc::parse("{}");
            }
        }
    }
    auto text = readSettingsBytes(path);
    auto doc = JsonDoc::parse(text);
    if (doc.isObject()) return doc;
    return JsonDoc::parse("{}");
}

bool writeAtomicNoReparse(const std::wstring& path, std::string_view payload, const char* label, std::string* err) {
    std::wstring tmp;
    HANDLE f = INVALID_HANDLE_VALUE;
    static std::atomic<uint64_t> tmpSeq{0};
    for (int attempt = 0; attempt < 8; ++attempt) {
        const uint64_t seq = tmpSeq.fetch_add(1, std::memory_order_relaxed);
        tmp = path + L"." + std::to_wstring(GetCurrentProcessId()) + L"." +
              std::to_wstring(GetCurrentThreadId()) + L"." + std::to_wstring(seq) + L".tmp";
        f = CreateFileW(
            tmp.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (f != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_FILE_EXISTS) break;
    }
    if (f == INVALID_HANDLE_VALUE) {
        if (err) *err = std::string("Could not create temporary ") + label;
        return false;
    }
    {
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(f, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
            CloseHandle(f);
            fs::removePath(tmp);
            if (err) *err = std::string("Invalid temporary ") + label;
            return false;
        }
        size_t done = 0;
        bool ok = true;
        while (done < payload.size()) {
            DWORD written = 0;
            DWORD want = static_cast<DWORD>(std::min<size_t>(payload.size() - done, 1024u * 1024u));
            if (!WriteFile(f, payload.data() + done, want, &written, nullptr) || written == 0) {
                ok = false;
                break;
            }
            done += written;
        }
        if (ok) {
            FlushFileBuffers(f);
        }
        CloseHandle(f);
        if (!ok) {
            fs::removePath(tmp);
            if (err) *err = std::string("Could not write ") + label;
            return false;
        }
    }
    if (isPathReparsePoint(path)) {
        fs::removePath(tmp);
        if (err) *err = std::string("Invalid ") + label + " path";
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        fs::removePath(tmp);
        if (err) *err = std::string("Could not replace ") + label;
        return false;
    }
    return true;
}

bool update(const std::function<void(MutJsonVal)>& mutate, std::string* err) {
    std::lock_guard lock(gSettingsMutex);
    auto path = resolveSettingsPath();
    if (path.empty()) {
        if (err) *err = "Could not resolve settings directory";
        return false;
    }
    auto parent = fs::parentPath(path);
    if (isPathReparsePoint(parent) || isPathReparsePoint(path)) {
        if (err) *err = "Invalid settings path";
        return false;
    }
    if (!createPrivateDirectory(parent, authorizedUserSidBytes()) || !ensurePrivateMachineDirAcl(parent, path)) {
        if (err) *err = "Could not secure settings directory";
        return false;
    }
    auto doc = MutJsonDoc::parseObjectOrEmpty(readSettingsBytes(path));
    mutate(doc.root());
    std::string payload = doc.dump(true);
    payload.push_back('\n');
    if (!writeAtomicNoReparse(path, payload, "settings file", err)) {
        return false;
    }
    if (!securePathHandle(path, false)) {
        if (err) *err = "Could not secure settings file";
        return false;
    }
    return true;
}

bool readPrivateFile(const std::wstring& path, std::string& data) {
    std::lock_guard lock(gSettingsMutex);
    if (path.empty() || isPathReparsePoint(fs::parentPath(path))) return false;
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES)
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    if (!securePathHandle(path, false, true)) return false;
    data = readFileBytes(path);
    return !data.empty();
}

bool writePrivateFile(const std::wstring& path, std::string_view data) {
    std::lock_guard lock(gSettingsMutex);
    return !path.empty() && !isPathReparsePoint(fs::parentPath(path)) &&
           writeAtomicNoReparse(path, data, "Direct identity", nullptr) && securePathHandle(path, false, true);
}

bool createPrivateExclusiveFile(const std::wstring& path, std::string* err) {
    auto fail = [&](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    std::lock_guard lock(gSettingsMutex);
    if (path.empty() || !fs::isAbsolute(path) || isPathOrAncestorReparsePoint(path))
        return fail("Invalid cookie output path");
    const std::wstring parent = fs::parentPath(path);
    const std::wstring name = fs::filename(path);
    if (parent.empty() || name.empty() || name == L"." || name == L".." ||
        !fs::isDirectory(parent) || isPathOrAncestorReparsePoint(parent))
        return fail("Cookie output directory is unavailable or untrusted");

    const std::wstring sddl = buildPrivateSddl(false, authorizedUserSidBytes());
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd,
                                                              nullptr) ||
        !sd)
        return fail("Could not build the cookie file security descriptor");
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE | READ_CONTROL, 0, &sa, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const DWORD createErr = GetLastError();
    LocalFree(sd);
    if (file == INVALID_HANDLE_VALUE) {
        return fail(createErr == ERROR_FILE_EXISTS || createErr == ERROR_ALREADY_EXISTS
                        ? "Cookie output file already exists; refusing to overwrite"
                        : "Could not create the cookie output file");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileInformationByHandle(file, &info) &&
              (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
              (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
              info.nFileSizeHigh == 0 && info.nFileSizeLow == 0 &&
              verifyHandleSecurity(file, authorizedUserSidBytes(), true);
    CloseHandle(file);
    if (!ok) {
        DeleteFileW(path.c_str());
        return fail("Cookie output file is not a private regular file");
    }
    return true;
}

bool writeCreatedPrivateFile(const std::wstring& path, std::string_view payload,
                             std::string* err) {
    auto fail = [&](const char* msg) {
        if (err) *err = msg;
        return false;
    };
    std::lock_guard lock(gSettingsMutex);
    if (path.empty() || !fs::isAbsolute(path) || isPathOrAncestorReparsePoint(path))
        return fail("Invalid cookie output path");
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE | READ_CONTROL, 0, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return fail("Could not reopen the cookie output file");
    BY_HANDLE_FILE_INFORMATION info{};
    bool ok = GetFileInformationByHandle(file, &info) &&
              (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
              (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
              info.nFileSizeHigh == 0 && info.nFileSizeLow == 0 &&
              verifyHandleSecurity(file, authorizedUserSidBytes(), true);
    if (!ok) {
        CloseHandle(file);
        return fail("Cookie output file is not a private empty regular file");
    }
    size_t written = 0;
    while (written < payload.size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(payload.size() - written, 1024u * 1024u));
        DWORD wrote = 0;
        if (!WriteFile(file, payload.data() + written, chunk, &wrote, nullptr) || wrote == 0) {
            ok = false;
            break;
        }
        written += wrote;
    }
    if (ok && !FlushFileBuffers(file)) ok = false;
    if (!CloseHandle(file)) ok = false;
    if (!ok) return fail("Could not write the cookie output file");
    return true;
}

std::string generateLocalKey() {
    uint8_t bytes[kLocalKeyBytes]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(kLocalKeyHexLen);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

bool isValidLocalKey(std::string_view key) {
    if (key.size() != kLocalKeyHexLen) return false;
    for (unsigned char c : key) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

bool isValidDeviceId(std::string_view id) {
    if (id.size() < 16 || id.size() >= 64) return false;
    for (unsigned char c : id) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                        (c >= 'A' && c <= 'Z') || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::string loadOrCreateDeviceId(const std::wstring& pathOverride) {
    if (!pathOverride.empty()) {
        std::string id;
        if (!readPrivateFile(pathOverride, id)) return {};
        if (id.empty()) {
            id = generateLocalKey().substr(0, 32);
            if (id.empty() || !writePrivateFile(pathOverride, id)) return {};
        }
        return isValidDeviceId(id) ? id : std::string{};
    }
    static std::mutex idMu;
    static std::string cached;
    std::lock_guard lock(idMu);
    if (!cached.empty()) return cached;
    auto doc = read();
    if (doc.isObject()) {
        auto existing = doc.root().str("deviceId");
        if (isValidDeviceId(existing)) {
            cached = std::move(existing);
            return cached;
        }
    }
    std::string created = generateLocalKey().substr(0, 32);
    if (!isValidDeviceId(created)) return {};
    std::string resolved;
    const bool saved = update([&](MutJsonVal root) {
        auto cur = root.view().str("deviceId");
        if (isValidDeviceId(cur)) {
            resolved = std::move(cur);
        } else {
            root.set("deviceId", created);
            resolved = created;
        }
    });
    if (!saved || !isValidDeviceId(resolved)) return {};
    cached = std::move(resolved);
    return cached;
}

} // namespace tv::settings
