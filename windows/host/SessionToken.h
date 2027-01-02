#pragma once
#include <cstddef>
#include <string>
#include <string_view>

namespace tv::host_detail {

constexpr size_t kControlSessionTokenBytes = 32;
constexpr size_t kControlSessionTokenHex = 64;

// 32 CSPRNG bytes from the OS RNG, encoded as exactly 64 lowercase hex
// characters. Empty on RNG failure. Never derived from a session ID.
std::string generateControlSessionToken();

bool isControlSessionToken(std::string_view token);
bool controlSessionTokensEqual(std::string_view a, std::string_view b);

// Best-effort zeroization before a token's storage is released.
void wipeControlSessionToken(std::string& token);

} // namespace tv::host_detail
