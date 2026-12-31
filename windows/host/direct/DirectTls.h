#pragma once
#include <winsock2.h>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

namespace tv::http {
struct DirectTlsNames {
    std::vector<std::string> dnsNames;
    std::vector<std::string> ipAddresses;
};

class DirectTls {
    struct Identity;
    std::unique_ptr<Identity> identity;
    friend struct ServerStream;
public:
    DirectTls();
    ~DirectTls();
    // Loads (or creates/renews) the self-signed Direct identity. The private
    // key and the resulting hostKey pin are preserved when the certificate is
    // reissued for missing SANs or expiry. nowOverride is a deterministic test
    // seam; zero means the current time.
    std::string load(const std::wstring& path, const DirectTlsNames& names = {},
                     bool* reissued = nullptr, std::time_t nowOverride = 0);
};

struct ServerStream {
    SOCKET fd;
    explicit ServerStream(SOCKET s) : fd(s) {}
    ~ServerStream();
    bool handshake(DirectTls& tls);
    bool secure() const { return ssl != nullptr; }
    int read(char* p, int size);
    int write(const char* p, int size);
    void closeNotify();
private:
    struct Context;
    Context* ssl = nullptr;
};
}
