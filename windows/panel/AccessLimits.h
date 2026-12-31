#pragma once
#include <cstddef>

namespace panel {
// Trust/Approve is disabled when the approved-device list has reached the
// server-advertised cap (64 by default). Once and Deny stay available.
inline bool accessAtDeviceLimit(std::size_t devices, int maxDevices) {
    const int limit = maxDevices > 0 ? maxDevices : 64;
    return devices >= static_cast<std::size_t>(limit);
}
} // namespace panel
