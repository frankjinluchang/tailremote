#pragma once
#include "Json.h"
#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace tv::settings {

// Random hex token helpers retained for device/credential identifiers. They
// are no longer used as a loopback admin credential.
inline constexpr size_t kLocalKeyBytes = 32;
inline constexpr size_t kLocalKeyHexLen = kLocalKeyBytes * 2;

bool isValidDeviceId(std::string_view id);
std::string loadOrCreateDeviceId(const std::wstring& pathOverride = {});

// Thread-safe read of %LOCALAPPDATA%\TailRemote\settings.json (returns {} on missing/corrupt).
JsonDoc read();
bool preserveServiceUser();
bool restoreServiceUserAccess();

// Thread-safe atomic read-modify-write of %LOCALAPPDATA%\TailRemote\settings.json.
// Holds a process-wide mutex across read -> mutate -> atomic temp-file replace.
bool update(const std::function<void(MutJsonVal)>& mutate, std::string* err = nullptr);

bool readPrivateFile(const std::wstring& path, std::string& data);
bool writePrivateFile(const std::wstring& path, std::string_view data);
// Creates a new private regular file exclusively (fails if it already exists)
// for CLI cookie output, then writes the payload through the same verified
// handle. Neither operation follows reparse points.
bool createPrivateExclusiveFile(const std::wstring& path, std::string* err = nullptr);
bool writeCreatedPrivateFile(const std::wstring& path, std::string_view payload,
                             std::string* err = nullptr);
std::string generateLocalKey();
bool isValidLocalKey(std::string_view key);

// Directory/ACL helpers for the AF_UNIX admin listener. The socket itself
// inherits its DACL from the protected private directory, so only directories
// require SE_DACL_PROTECTED.
std::vector<unsigned char> authorizedUserSidBytes();
std::wstring buildPrivateSddl(bool isDirectory, const std::vector<unsigned char>& userSidBytes);
bool ensurePrivateDirectory(const std::wstring& dir, const std::vector<unsigned char>& userSidBytes,
                            std::string* err = nullptr);
bool verifyPathAcl(const std::wstring& path, bool isDirectory,
                   const std::vector<unsigned char>& userSidBytes, bool requireProtected,
                   bool checkRead, std::string* err = nullptr);

// Test/isolated-instance override for the data directory (settings.json and
// admin-<port>.sock). Empty restores %ProgramData%\TailRemote.
void setDataDirectoryForTest(const std::wstring& dir);
std::wstring resolveDataDirectory();
std::wstring resolveAdminSocketPath(int port);
// True when TAILREMOTE_ADMIN_SOCKET is active and names `path` (case-insensitive).
bool isAdminSocketOverridePath(const std::wstring& path);
// For an explicit TAILREMOTE_ADMIN_SOCKET override, require the parent to be an
// existing private directory owned by the current user/SYSTEM/Administrators
// (and no ancestor writable by another non-trusted user). Never creates or
// repairs an override parent. Returns true when the path is not an override.
bool validateAdminSocketOverrideParent(const std::wstring& socketPath,
                                       const std::vector<unsigned char>& userSidBytes,
                                       std::string* err = nullptr);

// Best-effort removal of the retired loopback admin key once the AF_UNIX
// socket is live. Only removes an owned private regular file; refuses
// directories, reparse points, untrusted owners, and non-private ACLs.
// Returns true when no legacy key exists or it was removed, false when an
// existing entry was left in place. On failure, `err` (when supplied) receives
// a concise diagnostic naming the failing check.
bool removeLegacyLocalKey(std::string* err = nullptr);

} // namespace tv::settings
