#pragma once
#include "Json.h"
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace tv::settings {

inline constexpr const char* kLocalKeyHeader = "X-TailRemote-Local";
inline constexpr const wchar_t* kLocalKeyHeaderW = L"X-TailRemote-Local";
inline constexpr size_t kLocalKeyBytes = 32;
inline constexpr size_t kLocalKeyHexLen = kLocalKeyBytes * 2;

bool isValidDeviceId(std::string_view id);
std::string loadOrCreateDeviceId();

// Thread-safe read of %LOCALAPPDATA%\TailRemote\settings.json (returns {} on missing/corrupt).
JsonDoc read();
bool preserveServiceUser();
bool restoreServiceUserAccess();

// Thread-safe atomic read-modify-write of %LOCALAPPDATA%\TailRemote\settings.json.
// Holds a process-wide mutex across read -> mutate -> atomic temp-file replace.
bool update(const std::function<void(MutJsonVal)>& mutate, std::string* err = nullptr);

std::string generateLocalKey();
bool isValidLocalKey(std::string_view key);
std::wstring defaultLocalKeyPath();
bool writeLocalKey(std::string_view key, const std::wstring& pathOverride = {}, std::string* err = nullptr);
std::string readLocalKey(const std::wstring& pathOverride = {});
void removeLocalKey(std::string_view expectedKey = {}, const std::wstring& pathOverride = {});
bool refreshLocalKeyAcl(const std::wstring& pathOverride = {}, bool onlyIfUserChanged = false);
bool verifyLocalKeyAcl(const std::wstring& path, bool checkRead = true);

// Process identity checks used by the local admin boundary. The browser
// enrollment page is served only to a loopback peer running as the authorized
// interactive user or as an elevated administrator; the SYSTEM service UID
// itself is not an owner. isRunningAsSystem is exposed for tests/diagnostics.
bool isRunningAsSystem();
bool isAuthorizedLocalOwnerProcess(std::uint32_t processId);
// Pure owner decision used by isAuthorizedLocalOwnerProcess (exposed for
// tests). The SYSTEM SID is never accepted; the authorized interactive user's
// SID is accepted regardless of elevation; any other user is accepted only
// when elevated and a member of Administrators.
bool localOwnerSidAllowed(const std::vector<unsigned char>& userSid,
                          const std::vector<unsigned char>& authorizedUserSid,
                          bool elevated, bool administrator);

// Creates a new cookie/secret file exclusively with a protected owner-only ACL
// (SYSTEM, Administrators, and the authorized user). Fails when the path
// exists or its parent is missing/untrusted. createPrivateExclusiveFile is
// intentionally separate from writing so callers can fail before requesting a
// device/credential from the host.
bool createPrivateExclusiveFile(const std::wstring& path, std::string* err = nullptr);
// Writes the complete payload to a file just created by
// createPrivateExclusiveFile. The file must be a private regular file with no
// existing content. The caller removes the file when this returns false.
bool writeCreatedPrivateFile(const std::wstring& path, std::string_view payload,
                             std::string* err = nullptr);

// Private machine data files live next to settings.json in %ProgramData%\TailRemote.
// Returns an empty path for empty or path-bearing names.
std::wstring defaultDataPath(std::wstring_view name);

// Ensures a directory exists and has a private, protected ACL (SYSTEM,
// Administrators, and the interactive/service user). Refuses reparse points.
bool ensurePrivateDirectory(const std::wstring& path);

// Reads a private data file after validating that it is a regular, non-reparse
// file owned by a trusted principal with a protected DACL granting no access to
// other users. Fails closed on an invalid ACL, oversized file, or I/O error.
bool readPrivateFile(const std::wstring& path, std::string& out, size_t maxBytes,
                     std::string* err = nullptr);

// Atomically replaces a private data file and applies the private ACL to it.
// The default data directory is created and secured; override paths only have
// their existing parent directories created.
bool writePrivateFileAtomic(const std::wstring& path, std::string_view payload,
                            std::string* err = nullptr);

} // namespace tv::settings
