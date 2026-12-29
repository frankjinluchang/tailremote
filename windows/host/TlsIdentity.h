#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace tv::tls {

// RFC 5280 section 4.1.2.2 serial validation over raw DER Certificate bytes:
// the serial must be a positive, minimal DER INTEGER (rejecting negative,
// zero, and redundant leading-zero encodings). Exposed for unit tests.
bool derSerialPositiveMinimal(const unsigned char* der, size_t size);

// Public certificate metadata. The certificate is a self-signed P-256 leaf
// generated per host and stored in the protected tls/ directory.
struct CertMetadata {
    std::string certSha256;         // 64 lowercase hex chars (SHA-256 of the DER)
    std::string certSha256Display;  // uppercase, colon-separated
    std::string shortCode;          // Crockford Base32, XXXX-XXXX
    std::string notAfter;           // UTC ISO-8601, e.g. 2028-01-30T06:22:47Z
    std::string subject;            // O=TailRemote, CN=TailRemote <host>
    std::string issuer;             // identical to subject
    std::string certPem;            // PEM certificate (no private key)
    std::wstring certPath;          // path to cert.der
};

struct IdentityOptions {
    // Sibling tls/ directory of the resolved settings path (or a test override).
    std::wstring directory;
    // The advertised Direct IPv4 addresses and DNS names. The certificate
    // covers exactly this advertised set (plus what the caller puts here).
    std::vector<std::string> ipv4s;
    std::vector<std::string> dnsNames;
    // Empty means settings::loadOrCreateDeviceId().
    std::string deviceId;
    // Explicit certificate rotation.
    bool forceRotate = false;
};

// Owns a CNG P-256 key and the matching Crypt32 certificate context. Keeps
// both alive for the lifetime of the listener credential. The certificate is
// linked to the persisted key by provider/container (CERT_KEY_PROV_INFO);
// Identity exclusively owns the NCrypt handles and deletes the persisted CNG
// key on destruction (the PKCS#8 file remains on disk).
class Identity {
public:
    Identity();
    ~Identity();
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;

    // Loads a valid, host-bound identity from `directory`, or generates and
    // persists a new one. A missing/corrupt/mismatched identity, a changed SAN
    // set, or remaining validity <= 30 days triggers regeneration. Returns
    // nullptr and sets *err on failure; never falls back to plaintext.
    static std::shared_ptr<Identity> loadOrCreate(const IdentityOptions& options,
                                                  std::string* err = nullptr);

    const CertMetadata& metadata() const { return metadata_; }
    PCCERT_CONTEXT certificateContext() const { return cert_; }

    // True when new SAN entries, removed SAN entries, or the expiry threshold
    // require a new certificate. nowUnixSeconds == 0 means "now".
    bool rotationNeeded(const std::vector<std::string>& ipv4s,
                        const std::vector<std::string>& dnsNames,
                        int64_t nowUnixSeconds = 0) const;

    const std::wstring& directory() const { return directory_; }
    const std::wstring& certPath() const { return certPath_; }
    const std::wstring& keyPath() const { return keyPath_; }

    // Fingerprint contract helpers (pure, deterministic, test vectors in
    // tests/test_tls_identity.cpp).
    static std::string sha256Hex(const unsigned char* data, size_t len);
    static std::string shortCodeFromSha256(std::string_view hexDigest);
    static std::string formatSha256Display(std::string_view hexDigest);

    // The exact advertised SAN set for the Windows Direct listener. Both
    // helpers deduplicate, lowercase, canonicalize, and apply the certificate
    // profile caps (16 IPv4 entries, 8 DNS entries).
    static std::vector<std::string> directIPv4Sans();
    static std::vector<std::string> osDnsNames(std::string_view tailnetAuthority);

private:
    bool load(const IdentityOptions& options);
    bool generate(const IdentityOptions& options, std::string* err);
    void destroy();
    bool validateCertificate();
    bool installKeyOnCertificate(const std::wstring& keyName);

    NCRYPT_PROV_HANDLE provider_ = 0;
    NCRYPT_KEY_HANDLE key_ = 0;
    bool ownsProvider_ = false;
    bool ownsKey_ = false;
    PCCERT_CONTEXT cert_ = nullptr;
    std::wstring directory_;
    std::wstring certPath_;
    std::wstring keyPath_;
    std::wstring metaPath_;
    std::wstring keyName_;
    CertMetadata metadata_;
    std::vector<std::string> dnsSans_;
    std::vector<std::string> ipv4Sans_;
    int64_t notAfterUnix_ = 0;
};

namespace testing {
// Test-only failure injection for generation/import paths. Production never
// sets a non-zero mask, so normal behavior is unchanged. Flags are checked at
// the CNG and persistence boundaries to let tests prove cleanup and that an
// existing identity survives a failed rotation before files are replaced.
enum FailureFlag : unsigned {
    FailNone = 0,
    FailImportKeyFinalize = 1u << 0,
    FailGenerateKeyFinalize = 1u << 1,
    FailCreateCertificate = 1u << 2,
    FailInstallKey = 1u << 3,
    FailExportKey = 1u << 4,
    FailWriteCertificate = 1u << 5,
    FailWriteKey = 1u << 6,
    FailWriteMetadata = 1u << 7,
};
void setFailureMask(unsigned mask);
unsigned failureMask();
// Clears the failure mask and the attempted-container-name log.
void clearFailureState();
// Key-container names attempted since the last clearFailureState().
std::vector<std::wstring> attemptedKeyNames();
} // namespace testing

} // namespace tv::tls
