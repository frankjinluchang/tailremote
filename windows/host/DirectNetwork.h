#pragma once
#include <cstdint>
#include "Json.h"
#include <string>
#include <string_view>
#include <vector>

namespace tv {

struct DirectConfig {
    static constexpr uint16_t kDefaultPort = 7444;
    bool enabled = false;
    uint16_t port = kDefaultPort;
};

struct DirectInterface {
    std::string name;
    std::string address;
    std::string label;
};

bool isValidDirectPort(int port);
bool constantTimeEqual(std::string_view a, std::string_view b);

DirectConfig parseDirectConfig(JsonVal root, bool tailscaleInstalled);
DirectConfig loadDirectConfig();
bool saveDirectConfig(const DirectConfig& cfg, std::string* err = nullptr);

bool isExcludedDirectIPv4(std::string_view ip);
bool isLinkLocalDirectIPv4(std::string_view ip);
int directInterfaceRank(const DirectInterface& item, uint32_t ifType, bool isHardware, bool hasGateway);

// Transport scheme for the Direct Network listener. Direct Network is always
// HTTPS with a host-specific self-signed certificate; the URL helpers accept
// the certificate SHA-256 to append the #cert=<fingerprint> fragment.
bool directUsesHttps();
std::string directScheme();
std::string directOriginForHost(const std::string& host);

std::vector<DirectInterface> listDirectInterfaces();
std::string resolveDirectHostIP(const std::string& hostHeader, const std::string& clientIP);
std::string resolveDirectHostIP(const std::string& hostHeader,
                                const std::string& clientIP,
                                const std::vector<DirectInterface>& active,
                                const std::vector<DirectInterface>& linkLocal);
std::string directBaseURL(const std::string& ip, uint16_t port, const std::string& certSha256 = {});
// Approval-only Direct status: always reports approvalRequired:true with base
// https URLs carrying only the non-secret #cert fragment. No token/share URLs.
void writeDirectStatus(MutJsonVal out, const DirectConfig& cfg, const std::string& error,
                       const std::string& certSha256 = {});
MutJsonDoc directStatusDoc(const DirectConfig& cfg, const std::string& error,
                           const std::string& certSha256 = {});

} // namespace tv
