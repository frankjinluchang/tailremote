#include <winsock2.h>
#include <windows.h>
#include "SessionToken.h"
#include <bcrypt.h>

namespace tv::host_detail {

std::string generateControlSessionToken() {
    unsigned char bytes[kControlSessionTokenBytes]{};
    if (BCryptGenRandom(nullptr, bytes, static_cast<ULONG>(sizeof(bytes)),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        SecureZeroMemory(bytes, sizeof(bytes));
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(kControlSessionTokenHex);
    for (size_t i = 0; i < kControlSessionTokenBytes; ++i) {
        out[i * 2] = kHex[bytes[i] >> 4];
        out[i * 2 + 1] = kHex[bytes[i] & 0x0F];
    }
    SecureZeroMemory(bytes, sizeof(bytes));
    return out;
}

bool isControlSessionToken(std::string_view token) {
    if (token.size() != kControlSessionTokenHex) return false;
    for (char c : token) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool controlSessionTokensEqual(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<unsigned char>(diff | (static_cast<unsigned char>(a[i]) ^
                                                   static_cast<unsigned char>(b[i])));
    }
    return diff == 0;
}

void wipeControlSessionToken(std::string& token) {
    if (!token.empty()) {
        SecureZeroMemory(token.data(), token.size());
        token.clear();
    }
}

} // namespace tv::host_detail
