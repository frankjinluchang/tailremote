#pragma once
#include "DirectTls.h"
#include "SmallContainers.h"
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace tv::host_detail {
enum class AuthTransport { Serve, Direct };

inline const char* authTransportName(AuthTransport transport) {
    return transport == AuthTransport::Direct ? "direct" : "serve";
}

inline constexpr int kAuthMaxDevices = 64;
inline constexpr int kAuthMaxPending = 16;
inline constexpr int kAuthMaxPendingPerIp = 4;
inline constexpr int kAuthPendingTtlSec = 600;
inline constexpr int kAuthPairRateMax = 10;
inline constexpr int kAuthPairRateWindowSec = 60;
inline constexpr int kAuthFailMax = 5;
inline constexpr int kAuthMaxGrants = 64;
inline constexpr int kAuthCookieMaxAge = 31536000;

struct AuthDenied {
    AuthTransport transport = AuthTransport::Serve;
    std::string ip;
};

struct DirectAuth {
    using Clock = std::chrono::steady_clock;
    struct Credential {
        std::string id, name, platform, digest, cookieDigest, browserDigest;
        std::string transport, ip, login;
        int64_t createdAt = 0, lastSeen = 0;
        bool unattended = false, secure = true, legacyCookie = false;
        int64_t lastSeenPersisted = 0;
    };
    struct Grant {
        std::string credentialId, sessionId;
        AuthTransport transport = AuthTransport::Serve;
        std::string ip;
        bool once = false, secure = true;
    };
    enum class Decision { Pending, Once, Persistent, Deny };
    struct Pending {
        std::string request, ip, name, platform, code, login;
        std::string cookie, secret, deviceId;
        AuthTransport transport = AuthTransport::Serve;
        Clock::time_point created, expiry;
        int64_t createdAt = 0;
        Decision decision = Decision::Pending;
        bool secure = true;
        bool promptDismissed = false;
    };

    http::DirectTls tls;
    std::wstring credentialsPath;
    std::vector<Credential> trusted;
    std::vector<Pending> pending;
    std::vector<AuthDenied> denied;
    FlatMap<std::string, Grant> grants;
    Clock::time_point traySeen{};
    DWORD trayPid = 0;

    bool load(const std::wstring& dir);
    bool save() const;
    bool bind(const std::string& owner, const std::string& sessionId);
    void end(const std::string& owner, const std::string& sessionId);
    void resetSessions();
    void resetTransport(AuthTransport transport);
};
}
