#include "SchannelTls.h"
#include <security.h>
#include <schnlsp.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace tv::tls {
namespace {

constexpr size_t kHandshakeMaxBytes = 64 * 1024;
constexpr size_t kEncryptedMaxBytes = 256 * 1024;
constexpr DWORD kHandshakeTimeoutMs = 10000;
constexpr DWORD kIoTimeoutMs = 30000;
constexpr ULONG kAcceptFlags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                               ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

void initBuffer(SecBuffer& buffer, unsigned long type, void* data, unsigned long size) {
    buffer.cbBuffer = size;
    buffer.BufferType = type;
    buffer.pvBuffer = data;
}

void initDesc(SecBufferDesc& desc, SecBuffer* buffers, unsigned long count) {
    desc.ulVersion = SECBUFFER_VERSION;
    desc.pBuffers = buffers;
    desc.cBuffers = count;
}

std::string hexStatus(SECURITY_STATUS status) {
    char buffer[32]{};
    std::snprintf(buffer, sizeof(buffer), "0x%08lX", static_cast<unsigned long>(status));
    return buffer;
}

void setError(std::string* err, std::string message) {
    if (err) *err = std::move(message);
}

bool sendRaw(SOCKET socket, const void* data, size_t len) {
    const char* rest = static_cast<const char*>(data);
    while (len > 0) {
        int n = send(socket, rest, static_cast<int>(std::min<size_t>(65536, len)), 0);
        if (n <= 0) return false;
        rest += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

class TlsConnection final : public tv::http::Connection {
public:
    TlsConnection(SOCKET socket, std::shared_ptr<ServerCredential> credential)
        : socket_(socket), credential_(std::move(credential)) {}

    ~TlsConnection() override {
        if (haveContext_) DeleteSecurityContext(&context_);
    }

    TlsConnection(const TlsConnection&) = delete;
    TlsConnection& operator=(const TlsConnection&) = delete;

    bool handshake(std::string* err) {
        if (!credential_ || !credential_->acquired()) {
            setError(err, "TLS credentials are unavailable.");
            return false;
        }
        setReceiveTimeout(kHandshakeTimeoutMs);

        const ULONGLONG deadline = GetTickCount64() + kHandshakeTimeoutMs;
        std::vector<char> input;
        bool needRead = true;
        bool ok = false;
        for (;;) {
            if (needRead) {
                const ULONGLONG now = GetTickCount64();
                if (now >= deadline) {
                    setError(err, "The TLS handshake timed out.");
                    break;
                }
                const ULONGLONG remaining = deadline - now;
                DWORD timeout = static_cast<DWORD>(
                    std::min<ULONGLONG>(kHandshakeTimeoutMs, remaining));
                setReceiveTimeout(timeout ? timeout : 1);
                char buffer[16384];
                int n = recv(socket_, buffer, sizeof(buffer), 0);
                if (n <= 0) {
                    setError(err, "The TLS handshake ended before it completed.");
                    break;
                }
                if (input.size() + static_cast<size_t>(n) > kHandshakeMaxBytes) {
                    setError(err, "The TLS handshake input exceeded the size limit.");
                    break;
                }
                input.insert(input.end(), buffer, buffer + n);
            }

            SecBuffer inBuffers[2];
            initBuffer(inBuffers[0], SECBUFFER_TOKEN, input.data(), static_cast<unsigned long>(input.size()));
            initBuffer(inBuffers[1], SECBUFFER_EMPTY, nullptr, 0);
            SecBufferDesc inDesc;
            initDesc(inDesc, inBuffers, 2);

            SecBuffer outBuffers[3];
            initBuffer(outBuffers[0], SECBUFFER_TOKEN, nullptr, 0);
            initBuffer(outBuffers[1], SECBUFFER_ALERT, nullptr, 0);
            initBuffer(outBuffers[2], SECBUFFER_EMPTY, nullptr, 0);
            SecBufferDesc outDesc;
            initDesc(outDesc, outBuffers, 3);

            ULONG attributes = 0;
            TimeStamp expiry{};
            const SECURITY_STATUS status =
                AcceptSecurityContext(&credential_->handle(), haveContext_ ? &context_ : nullptr, &inDesc,
                                      kAcceptFlags, 0, &context_, &outDesc, &attributes, &expiry);

            bool sent = true;
            for (auto& out : outBuffers) {
                if (!out.pvBuffer) continue;
                if (out.BufferType == SECBUFFER_TOKEN && out.cbBuffer > 0)
                    sent = sendRaw(socket_, out.pvBuffer, out.cbBuffer) && sent;
                FreeContextBuffer(out.pvBuffer);
                out.pvBuffer = nullptr;
            }

            if (status == SEC_E_INCOMPLETE_MESSAGE) {
                if (!sent) {
                    setError(err, "Could not send the TLS handshake response.");
                    break;
                }
                needRead = true;
                continue;
            }
            if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED) {
                setError(err, "The TLS handshake failed (" + hexStatus(status) + ").");
                break;
            }
            haveContext_ = true;
            if (!sent) {
                setError(err, "Could not send the TLS handshake response.");
                break;
            }

            size_t extra = 0;
            if (inBuffers[1].BufferType == SECBUFFER_EXTRA && inBuffers[1].cbBuffer > 0) {
                extra = inBuffers[1].cbBuffer;
                if (extra >= input.size()) {
                    setError(err, "The TLS handshake did not consume its input.");
                    break;
                }
            }
            if (extra > 0) {
                std::memmove(input.data(), input.data() + input.size() - extra, extra);
                input.resize(extra);
            } else {
                input.clear();
            }

            if (status == SEC_I_CONTINUE_NEEDED) {
                needRead = input.empty();
                continue;
            }

            if (!input.empty()) {
                encrypted_.assign(input.begin(), input.end());
                input.clear();
            }
            ok = true;
            break;
        }

        if (!ok) return false;
        SecPkgContext_StreamSizes sizes{};
        const SECURITY_STATUS sizesStatus =
            QueryContextAttributes(&context_, SECPKG_ATTR_STREAM_SIZES, &sizes);
        if (sizesStatus != SEC_E_OK) {
            setError(err, "Could not query TLS stream sizes (" + hexStatus(sizesStatus) + ").");
            return false;
        }
        sizes_ = sizes;
        sizesValid_ = true;
        setReceiveTimeout(kIoTimeoutMs);
        return true;
    }

    int read(char* out, size_t len) override {
        if (len == 0) return 0;
        for (;;) {
            if (!decrypted_.empty()) {
                const size_t n = std::min(len, decrypted_.size());
                std::memcpy(out, decrypted_.data(), n);
                decrypted_.erase(decrypted_.begin(), decrypted_.begin() + static_cast<std::ptrdiff_t>(n));
                return static_cast<int>(n);
            }
            if (contextExpired_) return 0;
            if (!haveContext_ || !sizesValid_) return -1;

            if (encrypted_.empty()) {
                char buffer[16384];
                int n = recv(socket_, buffer, sizeof(buffer), 0);
                if (n == 0) return 0;
                if (n < 0) return -1;
                encrypted_.insert(encrypted_.end(), buffer, buffer + n);
                if (encrypted_.size() > kEncryptedMaxBytes) return -1;
            }

            SecBuffer inBuffers[4];
            initBuffer(inBuffers[0], SECBUFFER_DATA, encrypted_.data(),
                       static_cast<unsigned long>(encrypted_.size()));
            initBuffer(inBuffers[1], SECBUFFER_EMPTY, nullptr, 0);
            initBuffer(inBuffers[2], SECBUFFER_EMPTY, nullptr, 0);
            initBuffer(inBuffers[3], SECBUFFER_EMPTY, nullptr, 0);
            SecBufferDesc inDesc;
            initDesc(inDesc, inBuffers, 4);

            const SECURITY_STATUS status = DecryptMessage(&context_, &inDesc, 0, nullptr);
            if (status == SEC_E_INCOMPLETE_MESSAGE) {
                // The input holds only part of a TLS record. Keep it intact and
                // append more ciphertext; retrying the same bytes would spin.
                if (encrypted_.size() >= kEncryptedMaxBytes) {
                    contextExpired_ = true;
                    return -1;
                }
                char buffer[16384];
                int n = recv(socket_, buffer, sizeof(buffer), 0);
                if (n <= 0) {
                    contextExpired_ = true;
                    return -1;
                }
                encrypted_.insert(encrypted_.end(), buffer, buffer + n);
                continue;
            }
            if (status == SEC_I_RENEGOTIATE) {
                contextExpired_ = true;
                return -1;
            }
            if (status != SEC_E_OK && status != SEC_I_CONTEXT_EXPIRED) {
                contextExpired_ = true;
                return -1;
            }

            // DecryptMessage decrypts in place and redistributes the decrypted
            // data and any SECBUFFER_EXTRA across the four input/output slots.
            // Depending on the Windows/SChannel version the data can be in
            // slot 0 or 1, so inspect all of them (same pattern as the Win32
            // DecryptMessage sample/WinHTTP).
            size_t extra = 0;
            for (size_t i = 0; i < 4; ++i) {
                const auto& buffer = inBuffers[i];
                if (buffer.BufferType == SECBUFFER_DATA && buffer.cbBuffer > 0 && buffer.pvBuffer) {
                    const auto* first = static_cast<const char*>(buffer.pvBuffer);
                    decrypted_.insert(decrypted_.end(), first, first + buffer.cbBuffer);
                } else if (buffer.BufferType == SECBUFFER_EXTRA && buffer.cbBuffer > 0) {
                    extra += buffer.cbBuffer;
                }
            }

            if (status == SEC_I_CONTEXT_EXPIRED) {
                contextExpired_ = true;
                encrypted_.clear();
            } else if (extra > 0 && extra <= encrypted_.size()) {
                std::memmove(encrypted_.data(), encrypted_.data() + encrypted_.size() - extra, extra);
                encrypted_.resize(extra);
            } else if (extra > encrypted_.size()) {
                contextExpired_ = true;
                encrypted_.clear();
                return -1;
            } else {
                encrypted_.clear();
            }

            // Loop to return any decrypted bytes (or EOF after close_notify).
        }
    }

    bool write(const char* data, size_t len) override {
        if (len == 0) return true;
        if (!haveContext_ || !sizesValid_ || contextExpired_) return false;
        const size_t header = sizes_.cbHeader;
        const size_t trailer = sizes_.cbTrailer;
        if (sizes_.cbMaximumMessage <= header + trailer) return false;
        const size_t maxPayload = sizes_.cbMaximumMessage - header - trailer;

        size_t offset = 0;
        while (offset < len) {
            const size_t chunk = std::min(len - offset, maxPayload);
            std::vector<char> record(header + chunk + trailer);
            SecBuffer outBuffers[4];
            initBuffer(outBuffers[0], SECBUFFER_STREAM_HEADER, record.data(), static_cast<unsigned long>(header));
            initBuffer(outBuffers[1], SECBUFFER_DATA, record.data() + header,
                       static_cast<unsigned long>(chunk));
            initBuffer(outBuffers[2], SECBUFFER_STREAM_TRAILER, record.data() + header + chunk,
                       static_cast<unsigned long>(trailer));
            initBuffer(outBuffers[3], SECBUFFER_EMPTY, nullptr, 0);
            SecBufferDesc outDesc;
            initDesc(outDesc, outBuffers, 4);
            std::memcpy(outBuffers[1].pvBuffer, data + offset, chunk);

            const SECURITY_STATUS status = EncryptMessage(&context_, 0, &outDesc, 0);
            if (status != SEC_E_OK) return false;
            const size_t headerLen = static_cast<size_t>(outBuffers[0].cbBuffer);
            const size_t dataLen = static_cast<size_t>(outBuffers[1].cbBuffer);
            const size_t trailerLen = static_cast<size_t>(outBuffers[2].cbBuffer);
            if (headerLen > header || dataLen > chunk || trailerLen > trailer) return false;
            // Send each output segment at its actual offset instead of assuming
            // Schannel used the full header/trailer sizes in one contiguous run.
            if (headerLen > 0 && !sendRaw(socket_, outBuffers[0].pvBuffer, headerLen)) return false;
            if (dataLen > 0 && !sendRaw(socket_, outBuffers[1].pvBuffer, dataLen)) return false;
            if (trailerLen > 0 && !sendRaw(socket_, outBuffers[2].pvBuffer, trailerLen)) return false;
            offset += chunk;
        }
        return true;
    }

    bool setReceiveTimeout(unsigned long ms) override {
        DWORD value = static_cast<DWORD>(ms);
        return setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&value),
                          sizeof(value)) == 0;
    }

    void lingerClose() override {
        sendCloseNotify();
        shutdown(socket_, SD_SEND);
        setReceiveTimeout(100);
        char buffer[8192];
        const ULONGLONG deadline = GetTickCount64() + 100;
        while (GetTickCount64() < deadline) {
            int n = recv(socket_, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
        }
    }

private:
    void sendCloseNotify() {
        if (!haveContext_ || closeNotifySent_ || contextExpired_) return;
        closeNotifySent_ = true;
        DWORD shutdownFlag = SCHANNEL_SHUTDOWN;
        SecBuffer inBuffer;
        initBuffer(inBuffer, SECBUFFER_TOKEN, &shutdownFlag, sizeof(shutdownFlag));
        SecBufferDesc inDesc;
        initDesc(inDesc, &inBuffer, 1);
        if (ApplyControlToken(&context_, &inDesc) != SEC_E_OK) return;
        for (;;) {
            SecBuffer outBuffer;
            initBuffer(outBuffer, SECBUFFER_TOKEN, nullptr, 0);
            SecBufferDesc outDesc;
            initDesc(outDesc, &outBuffer, 1);
            ULONG attributes = 0;
            TimeStamp expiry{};
            const SECURITY_STATUS status =
                AcceptSecurityContext(&credential_->handle(), &context_, nullptr, kAcceptFlags, 0, &context_,
                                      &outDesc, &attributes, &expiry);
            if (outBuffer.pvBuffer) {
                if (outBuffer.cbBuffer > 0) sendRaw(socket_, outBuffer.pvBuffer, outBuffer.cbBuffer);
                FreeContextBuffer(outBuffer.pvBuffer);
            }
            if (status != SEC_I_CONTINUE_NEEDED) break;
        }
    }

    SOCKET socket_;
    std::shared_ptr<ServerCredential> credential_;
    CtxtHandle context_{};
    bool haveContext_ = false;
    bool closeNotifySent_ = false;
    bool contextExpired_ = false;
    bool sizesValid_ = false;
    SecPkgContext_StreamSizes sizes_{};
    std::vector<char> encrypted_;
    std::vector<char> decrypted_;
};

} // namespace

ServerCredential::~ServerCredential() {
    if (acquired_) {
        FreeCredentialsHandle(&handle_);
        acquired_ = false;
    }
    identity_.reset();
}

bool ServerCredential::acquire(const std::shared_ptr<Identity>& identity, std::string* err) {
    if (acquired_) return true;
    if (!identity) {
        setError(err, "TLS identity is missing.");
        return false;
    }
    PCCERT_CONTEXT cert = identity->certificateContext();
    if (!cert) {
        setError(err, "TLS certificate is unavailable.");
        return false;
    }

    SCHANNEL_CRED cred{};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.dwFlags = SCH_CRED_NO_SYSTEM_MAPPER | SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO;
    cred.cCreds = 1;
    cred.paCred = &cert;
    // TLS 1.2 is the guaranteed baseline with SCHANNEL_CRED. Enabling TLS 1.3
    // requires SCH_CREDENTIALS plus OS-level validation, so it is not
    // negotiated by this legacy credential structure.
    cred.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;

    TimeStamp expiry{};
    SECURITY_STATUS status =
        AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), SECPKG_CRED_INBOUND, nullptr, &cred,
                                 nullptr, nullptr, &handle_, &expiry);
    if (status != SEC_E_OK) {
        setError(err, "Could not acquire the SChannel credential (" + hexStatus(status) + ").");
        return false;
    }
    identity_ = identity;
    acquired_ = true;
    return true;
}

std::shared_ptr<ServerCredential> acquireServerCredential(const std::shared_ptr<Identity>& identity,
                                                           std::string* err) {
    auto credential = std::make_shared<ServerCredential>();
    if (!credential->acquire(identity, err)) return nullptr;
    return credential;
}

std::unique_ptr<tv::http::Connection> acceptTlsConnection(
    SOCKET socket, const std::shared_ptr<ServerCredential>& credential, std::string* err) {
    auto connection = std::make_unique<TlsConnection>(socket, credential);
    if (!connection->handshake(err)) return nullptr;
    return connection;
}

} // namespace tv::tls
