#pragma once
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <winsock2.h>
#include <windows.h>
#include <security.h>
#include <schnlsp.h>
#include <memory>
#include <string>

#include "TailHTTP.h"
#include "TlsIdentity.h"

namespace tv::tls {

// Owns the SChannel server credential built from a TlsIdentity. The credential
// and the identity must outlive every accepted TLS connection.
struct ServerCredential {
    ServerCredential() = default;
    ~ServerCredential();
    ServerCredential(const ServerCredential &) = delete;
    ServerCredential &operator=(const ServerCredential &) = delete;

    bool acquire(const std::shared_ptr<Identity> &identity, std::string *err);
    bool acquired() const { return acquired_; }
    // SChannel APIs take a non-const PCredHandle and do not modify the handle,
    // but they require an lvalue; return a reference instead of a temporary.
    CredHandle &handle() { return handle_; }

private:
    CredHandle handle_{};
    bool acquired_ = false;
    std::shared_ptr<Identity> identity_;
};

std::shared_ptr<ServerCredential> acquireServerCredential(const std::shared_ptr<Identity> &identity,
                                                           std::string *err);

// Performs the server-side TLS handshake on an already accepted socket. Returns
// nullptr on failure; no HTTP bytes are ever written by this function.
std::unique_ptr<tv::http::Connection> acceptTlsConnection(SOCKET socket,
                                                          const std::shared_ptr<ServerCredential> &credential,
                                                          std::string *err);

} // namespace tv::tls
