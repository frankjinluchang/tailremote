#pragma once
#include "HttpClient.h"
#include <string>

namespace tv::http {

// Minimal raw Winsock HTTP/1.1 client for the AF_UNIX admin listener. It has
// no loopback TCP fallback: a missing or stale socket is reported as a
// transport failure with the Winsock error preserved.
struct AfUnixResponse {
    bool transportOk = false;
    bool truncated = false;
    int status = 0;
    int winError = 0;
    std::string headers;
    std::string body;
    std::string error;
};

AfUnixResponse afUnixRequest(const std::wstring& socketPath, const RequestOptions& opts,
                             int connectTimeoutMs = 1500, int sendTimeoutMs = 3000,
                             int receiveTimeoutMs = 3000);

} // namespace tv::http
