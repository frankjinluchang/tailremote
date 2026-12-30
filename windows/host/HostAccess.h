#pragma once
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

namespace tv {
namespace http {
class Server;
struct Request;
struct Response;
} // namespace http
} // namespace tv

namespace tv::host_detail {

struct HostState;

inline constexpr int64_t kAccessPendingTtlSec = 600;
inline constexpr int kAccessDeviceCookieMaxAge = 31536000;
inline constexpr int kAccessMaxPending = 16;
inline constexpr int kAccessMaxPendingPerIp = 4;
inline constexpr int kAccessMaxDevices = 64;
inline constexpr int kAccessPendingRateMax = 10;
inline constexpr int kAccessPendingRateWindowSec = 60;
inline constexpr int kAccessRateTrack = 64;
inline constexpr size_t kAccessIdMax = 64;
inline constexpr int kAccessPairingCodeLen = 6;
inline constexpr int kAccessTokenBytes = 32;
inline constexpr size_t kAccessTokenHexLen = 64;
inline constexpr size_t kAccessHashLen = 64;
inline constexpr int kAccessIdBytes = 16;
inline constexpr size_t kAccessFileMaxBytes = 512 * 1024;
inline constexpr int64_t kAccessLastSeenPersistSec = 60;

inline constexpr const char* kAccessDeviceCookie = "tr_device";
inline constexpr const char* kAccessClaimPath = "/api/access/claim";
inline constexpr const char* kAccessAdminPrefix = "/api/access";

struct AccessPending {
    bool active = false;
    bool denied = false;
    // Pending request identifiers are independent random values. `id` is the
    // administrator-visible request handle; `deviceId` becomes the approved
    // device identifier after activation.
    std::string id;
    std::string tokenHash;
    std::string deviceId;
    std::string pairingCode;
    std::string login;
    std::string name;
    std::string peer;
    std::string ip;
    std::string userAgent;
    int64_t createdAt = 0;
    int64_t expiresAt = 0;
};

struct AccessDevice {
    bool active = false;
    bool unattended = false;
    std::string id;
    std::string tokenHash;
    std::string login;
    std::string name;
    std::string peer;
    std::string ip;
    std::string userAgent;
    int64_t createdAt = 0;
    int64_t lastSeen = 0;
    int64_t lastSeenPersisted = 0;
};

struct AccessRate {
    std::string ip;
    int64_t windowStart = 0;
    int count = 0;
};

// In-memory device-approval registry. Pending requests are memory-only; only
// active device records (with SHA-256 token hashes, never plaintext tokens) are
// persisted to the private access.json registry.
struct AccessState {
    std::mutex mutex;
    AccessPending pending[kAccessMaxPending];
    AccessDevice devices[kAccessMaxDevices];
    AccessRate rate[kAccessRateTrack];
};

int64_t accessNowSec();
bool accessIsValidId(std::string_view id);
bool accessIsClaimPath(const http::Request& req);
bool accessIsAdminPath(std::string_view path);
bool accessIsTailnetIp(std::string_view ip);

// Unattended device labels are admin-supplied UTF-8: trim outer spaces, reject
// empty/over-128-byte values, control characters, and invalid UTF-8.
bool accessValidateUnattendedLabel(std::string_view raw, std::string& out);

// Loads access.json (if present) and prepares the registry. A failed load
// fails closed with no trusted devices.
bool accessInit(HostState& state);
void accessShutdown(HostState& state);
void accessClearPending(HostState& state);

// Direct Network gate. Returns true when a response has already been written.
// Returns false only for an approved device; req.accessDeviceId is then set.
bool accessGateDirect(HostState& state, http::Request& req, http::Response& res);

// Serve gate for a trusted-Serve request. Creates a pending request or writes
// the waiting/401 response when no approved cookie is present; returns false
// and sets req.accessDeviceId for an approved device.
bool accessGateServe(HostState& state, http::Request& req, http::Response& res);

// GET /api/access/claim. Returns true when the response was handled.
bool accessHandleClaim(HostState& state, const http::Request& req, http::Response& res);

// Writes the 401 body/marker shared with the Linux host.
void accessReplyApprovalRequired(http::Response& res);

// Validates a device id against the live registry. May be called while the
// host session mutex is held (lock order: host mutex -> access mutex).
bool accessDeviceValid(HostState& state, const std::string& deviceId);

// Local-key-only administrator endpoints on the main listener. None of these
// routes are registered on the Direct listener.
void registerAccessRoutes(http::Server& server, HostState& state);

} // namespace tv::host_detail
