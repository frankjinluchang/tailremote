#include "TlsIdentity.h"
#include "DirectNetwork.h"
#include "Json.h"
#include "ProtectedFs.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <vector>

namespace tv::tls {
namespace {

std::atomic<unsigned> gFailureMask{0};
std::mutex gAttemptedKeyMu;
std::vector<std::wstring> gAttemptedKeyNames;

void recordAttemptedKeyName(const std::wstring& name) {
    std::lock_guard lock(gAttemptedKeyMu);
    gAttemptedKeyNames.push_back(name);
}

bool injectedFailure(testing::FailureFlag flag) {
    return (gFailureMask.load(std::memory_order_relaxed) & static_cast<unsigned>(flag)) != 0;
}

constexpr ULONGLONG kFileTimePerSecond = 10000000ULL;
constexpr ULONGLONG kFileTimeUnixEpoch = 116444736000000000ULL;
constexpr ULONGLONG kFileTimePerDay = 86400ULL * kFileTimePerSecond;
constexpr ULONGLONG kRotateBeforeSeconds = 30ULL * 86400ULL;
constexpr size_t kMaxIpv4Sans = 16;
constexpr size_t kMaxDnsSans = 8;
constexpr size_t kMaxCertDerBytes = 64 * 1024;
constexpr size_t kMaxKeyBytes = 32 * 1024;
constexpr size_t kMaxMetaBytes = 64 * 1024;
constexpr int kMaxSerialAttempts = 64;

constexpr LPCSTR kOidOrganization = "2.5.4.10";
constexpr LPCSTR kOidCommonName = "2.5.4.3";
constexpr LPCSTR kOidEcdsaSha256 = "1.2.840.10045.4.3.2";
constexpr LPCSTR kOidEcPublicKey = "1.2.840.10045.2.1";
constexpr LPCSTR kOidBasicConstraints = "2.5.29.19";
constexpr LPCSTR kOidKeyUsage = "2.5.29.15";
constexpr LPCSTR kOidExtendedKeyUsage = "2.5.29.37";
constexpr LPCSTR kOidSubjectAltName = "2.5.29.17";
constexpr LPCSTR kOidServerAuth = "1.3.6.1.5.5.7.3.1";

constexpr char kShortCodeAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string wideToUtf8(std::wstring_view w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

bool utf8ToWide(const std::string& utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) return true;
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                      static_cast<int>(utf8.size()), nullptr, 0);
    if (n <= 0) return false;
    out.resize(static_cast<size_t>(n));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                               static_cast<int>(utf8.size()), out.data(), n) == n;
}

std::string truncateUtf8(std::string s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t n = maxBytes;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80) --n;
    s.resize(n);
    return s;
}

std::string computerDnsHostnameUtf8() {
    wchar_t buf[256]{};
    DWORD n = static_cast<DWORD>(ARRAYSIZE(buf));
    if (!GetComputerNameExW(ComputerNameDnsHostname, buf, &n) || n == 0) return {};
    // Defense in depth: keep hostname ASCII DNS-safe; the name is placed in a
    // certificate CN and SAN, never in a shell or URL.
    std::string host = wideToUtf8(std::wstring_view(buf, n));
    std::string clean;
    for (unsigned char c : host) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '.') {
            clean.push_back(static_cast<char>(c));
        }
    }
    return clean;
}

std::string certificateSubjectHost() {
    std::string host = computerDnsHostnameUtf8();
    if (host.empty()) host = "Windows";
    return host;
}

std::string subjectStringForHost(const std::string& host) {
    std::string cn = truncateUtf8("TailRemote " + host, 64);
    if (cn.empty()) cn = "TailRemote";
    return "O=TailRemote, CN=" + cn;
}

std::string strippedAuthorityHost(std::string_view authority) {
    if (authority.empty()) return {};
    std::string value(authority);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.pop_back();
    if (value.empty()) return {};
    if (value.front() == '[') {
        const auto end = value.find(']');
        if (end == std::string::npos) return {};
        return value.substr(1, end - 1);
    }
    const auto colon = value.rfind(':');
    if (colon != std::string::npos) {
        bool digits = colon + 1 < value.size();
        for (size_t i = colon + 1; i < value.size(); ++i) {
            if (value[i] < '0' || value[i] > '9') {
                digits = false;
                break;
            }
        }
        if (digits) value.resize(colon);
    }
    return value;
}

bool normalizeIpv4Value(std::string_view input, std::string& out) {
    std::string value(input);
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (std::sscanf(value.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out = std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + "." + std::to_string(d);
    return true;
}

bool normalizeDnsValue(std::string_view input, std::string& out) {
    std::string value = toLowerAscii(std::string(input));
    while (!value.empty() && value.back() == '.') value.pop_back();
    if (value.empty() || value.size() > 253) return false;
    bool labelStart = true;
    size_t labelLen = 0;
    for (unsigned char c : value) {
        if (c == '.') {
            if (labelStart || labelLen == 0 || labelLen > 63) return false;
            labelStart = true;
            labelLen = 0;
            continue;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
        if (labelStart && c == '-') return false;
        labelStart = false;
        ++labelLen;
    }
    if (labelStart || labelLen == 0 || labelLen > 63) return false;
    out = std::move(value);
    return true;
}

std::vector<std::string> normalizeIpv4List(const std::vector<std::string>& input) {
    std::vector<std::string> out;
    out.reserve(std::min<size_t>(input.size(), kMaxIpv4Sans));
    for (const auto& item : input) {
        std::string ip;
        if (!normalizeIpv4Value(item, ip)) continue;
        if (std::find(out.begin(), out.end(), ip) != out.end()) continue;
        out.push_back(std::move(ip));
        if (out.size() >= kMaxIpv4Sans) break;
    }
    return out;
}

std::vector<std::string> normalizeDnsList(const std::vector<std::string>& input) {
    std::vector<std::string> out;
    out.reserve(std::min<size_t>(input.size(), kMaxDnsSans));
    for (const auto& item : input) {
        std::string name;
        if (!normalizeDnsValue(item, name)) continue;
        if (std::find(out.begin(), out.end(), name) != out.end()) continue;
        out.push_back(std::move(name));
        if (out.size() >= kMaxDnsSans) break;
    }
    return out;
}

bool sameSet(std::vector<std::string> a, std::vector<std::string> b) {
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    a.erase(std::unique(a.begin(), a.end()), a.end());
    b.erase(std::unique(b.begin(), b.end()), b.end());
    return a == b;
}

int64_t currentUnixSeconds() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULONGLONG ticks = (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    if (ticks < kFileTimeUnixEpoch) return 0;
    return static_cast<int64_t>((ticks - kFileTimeUnixEpoch) / kFileTimePerSecond);
}

int64_t unixFromFileTime(const FILETIME& ft) {
    ULONGLONG ticks = (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    if (ticks < kFileTimeUnixEpoch) return 0;
    return static_cast<int64_t>((ticks - kFileTimeUnixEpoch) / kFileTimePerSecond);
}

std::string isoUtcFromFileTime(const FILETIME& ft) {
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return {};
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool readDerTlv(const BYTE* data, DWORD size, DWORD& pos, BYTE& tag,
                const BYTE*& content, DWORD& contentLen) {
    if (!data || pos >= size) return false;
    tag = data[pos++];
    if ((tag & 0x1F) == 0x1F) return false;
    if (pos >= size) return false;
    const BYTE first = data[pos++];
    DWORD len = 0;
    if ((first & 0x80) == 0) {
        len = first;
    } else {
        const DWORD count = first & 0x7F;
        if (count == 0 || count > 3 || pos + count > size) return false;
        for (DWORD i = 0; i < count; ++i) len = (len << 8) | data[pos++];
    }
    if (len > size - pos) return false;
    content = data + pos;
    contentLen = len;
    pos += len;
    return true;
}

// RFC 5280 section 4.1.2.2 requires a positive, minimal DER INTEGER serial.
// CryptoAPI exposes CERT_INFO.SerialNumber in little-endian byte order, so the
// raw DER is the authoritative place to check sign, leading zeros and value.
bool derSerialPositiveMinimalImpl(const BYTE* der, DWORD size) {
    DWORD pos = 0;
    BYTE tag = 0;
    const BYTE* content = nullptr;
    DWORD contentLen = 0;
    if (!readDerTlv(der, size, pos, tag, content, contentLen) || tag != 0x30) return false;

    DWORD tbsPos = 0;
    BYTE tbsTag = 0;
    const BYTE* tbs = nullptr;
    DWORD tbsLen = 0;
    if (!readDerTlv(content, contentLen, tbsPos, tbsTag, tbs, tbsLen) || tbsTag != 0x30) return false;

    DWORD fieldPos = 0;
    BYTE fieldTag = 0;
    const BYTE* field = nullptr;
    DWORD fieldLen = 0;
    if (!readDerTlv(tbs, tbsLen, fieldPos, fieldTag, field, fieldLen)) return false;
    if (fieldTag == 0xA0) { // optional [0] EXPLICIT version
        if (!readDerTlv(tbs, tbsLen, fieldPos, fieldTag, field, fieldLen)) return false;
    }
    if (fieldTag != 0x02 || fieldLen == 0) return false;
    if ((field[0] & 0x80) != 0) return false;
    if (fieldLen > 1 && field[0] == 0 && (field[1] & 0x80) == 0) return false;
    for (DWORD i = 0; i < fieldLen; ++i) {
        if (field[i] != 0) return true;
    }
    return false;
}

bool certificateSerialPositiveMinimal(PCCERT_CONTEXT cert) {
    if (!cert || !cert->pbCertEncoded || cert->cbCertEncoded == 0) return false;
    return derSerialPositiveMinimalImpl(cert->pbCertEncoded, cert->cbCertEncoded);
}

std::string pemFromDer(const std::string& der) {
    if (der.empty()) return {};
    DWORD needed = 0;
    // Size query: tolerate either API convention for the NULL output buffer
    // (some Windows versions return FALSE with ERROR_MORE_DATA here).
    (void)CryptBinaryToStringA(reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()),
                               CRYPT_STRING_BASE64HEADER, nullptr, &needed);
    if (needed == 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()),
                              CRYPT_STRING_BASE64HEADER, out.data(), &needed)) {
        return {};
    }
    if (needed < out.size()) out.resize(needed);
    while (!out.empty() && out.back() == '\0') out.pop_back();
    std::string normalized;
    normalized.reserve(out.size());
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == '\r' && i + 1 < out.size() && out[i + 1] == '\n') continue;
        normalized.push_back(out[i]);
    }
    return normalized;
}

std::wstring keyNameForNewKey() {
    return L"TailRemoteTls-" + tv::fs::randomHexNonce(16);
}

bool decodeCertificateSans(PCCERT_CONTEXT cert, std::vector<std::string>& dns,
                           std::vector<std::string>& ipv4) {
    dns.clear();
    ipv4.clear();
    if (!cert || !cert->pCertInfo) return false;
    PCERT_EXTENSION ext = CertFindExtension(kOidSubjectAltName, cert->pCertInfo->cExtension,
                                           cert->pCertInfo->rgExtension);
    if (!ext) return false;
    CERT_ALT_NAME_INFO* info = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, X509_ALTERNATE_NAME,
                             ext->Value.pbData, ext->Value.cbData, CRYPT_DECODE_ALLOC_FLAG,
                             nullptr, &info, &size) ||
        !info) {
        return false;
    }
    struct Guard {
        CERT_ALT_NAME_INFO* p;
        ~Guard() { if (p) LocalFree(p); }
    } guard{info};
    for (DWORD i = 0; i < info->cAltEntry; ++i) {
        const CERT_ALT_NAME_ENTRY& entry = info->rgAltEntry[i];
        if (entry.dwAltNameChoice == CERT_ALT_NAME_DNS_NAME && entry.pwszDNSName) {
            std::string name;
            if (normalizeDnsValue(wideToUtf8(entry.pwszDNSName), name)) dns.push_back(std::move(name));
        } else if (entry.dwAltNameChoice == CERT_ALT_NAME_IP_ADDRESS) {
            const auto& addr = entry.IPAddress;
            if (addr.cbData == 4 && addr.pbData) {
                char buf[32]{};
                std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", addr.pbData[0], addr.pbData[1],
                              addr.pbData[2], addr.pbData[3]);
                std::string ip;
                if (normalizeIpv4Value(buf, ip)) ipv4.push_back(std::move(ip));
            }
        }
    }
    std::sort(dns.begin(), dns.end());
    dns.erase(std::unique(dns.begin(), dns.end()), dns.end());
    std::sort(ipv4.begin(), ipv4.end());
    ipv4.erase(std::unique(ipv4.begin(), ipv4.end()), ipv4.end());
    return !dns.empty() && !ipv4.empty();
}

bool keyMatchesCertificate(PCCERT_CONTEXT cert, NCRYPT_KEY_HANDLE key) {
    if (!cert || !cert->pCertInfo || !key) return false;
    BCRYPT_KEY_HANDLE publicKey = nullptr;
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo,
                                     0, nullptr, &publicKey) ||
        !publicKey) {
        return false;
    }
    BYTE hash[32];
    for (BYTE& b : hash) b = 0x5A;
    BYTE signature[128]{};
    DWORD signatureLen = 0;
    const SECURITY_STATUS signedStatus =
        NCryptSignHash(key, nullptr, hash, sizeof(hash), signature, sizeof(signature), &signatureLen, 0);
    const bool ok = signedStatus == ERROR_SUCCESS && signatureLen > 0 &&
                    signatureLen <= sizeof(signature) &&
                    BCryptVerifySignature(publicKey, nullptr, hash, sizeof(hash),
                                          signature, signatureLen, 0) == 0;
    BCryptDestroyKey(publicKey);
    return ok;
}

bool setDwordProperty(NCRYPT_KEY_HANDLE key, LPCWSTR property, DWORD value) {
    return NCryptSetProperty(key, property, reinterpret_cast<PBYTE>(&value), sizeof(value), 0) ==
           ERROR_SUCCESS;
}

bool importPkcs8(NCRYPT_PROV_HANDLE provider, const std::string& pkcs8,
                 const std::wstring& keyName, NCRYPT_KEY_HANDLE* outKey) {
    if (!outKey) return false;
    *outKey = 0;
    NCryptBuffer nameBuffer{};
    nameBuffer.BufferType = NCRYPTBUFFER_PKCS_KEY_NAME;
    nameBuffer.pvBuffer = const_cast<wchar_t*>(keyName.c_str());
    nameBuffer.cbBuffer = static_cast<ULONG>((keyName.size() + 1) * sizeof(wchar_t));
    NCryptBufferDesc parameters{};
    parameters.ulVersion = NCRYPTBUFFER_VERSION;
    parameters.cBuffers = 1;
    parameters.pBuffers = &nameBuffer;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptImportKey(provider, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &parameters, &key,
                        reinterpret_cast<PBYTE>(const_cast<char*>(pkcs8.data())),
                        static_cast<DWORD>(pkcs8.size()), NCRYPT_DO_NOT_FINALIZE_FLAG) != ERROR_SUCCESS) {
        return false;
    }
    if (!setDwordProperty(key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG)) {
        NCryptFreeObject(key);
        return false;
    }
    if (!setDwordProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, 0)) {
        NCryptFreeObject(key);
        return false;
    }
    if (injectedFailure(testing::FailImportKeyFinalize) ||
        NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
        if (NCryptDeleteKey(key, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) NCryptFreeObject(key);
        return false;
    }
    *outKey = key;
    return true;
}

bool exportPkcs8(NCRYPT_KEY_HANDLE key, std::string& out) {
    out.clear();
    if (injectedFailure(testing::FailExportKey)) return false;
    DWORD needed = 0;
    if (NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, nullptr, nullptr, 0, &needed, 0) !=
        ERROR_SUCCESS) {
        return false;
    }
    if (needed == 0 || needed > kMaxKeyBytes) return false;
    out.resize(needed);
    DWORD written = 0;
    if (NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, nullptr,
                        reinterpret_cast<PBYTE>(out.data()), needed, &written, 0) != ERROR_SUCCESS) {
        out.clear();
        return false;
    }
    out.resize(written);
    return true;
}

bool encodeExtensionValue(LPCSTR structType, const void* info, BYTE** out, DWORD* outLen) {
    *out = nullptr;
    *outLen = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, structType, info, CRYPT_ENCODE_ALLOC_FLAG,
                             nullptr, out, outLen)) {
        if (*out) {
            LocalFree(*out);
            *out = nullptr;
        }
        return false;
    }
    return *out != nullptr && *outLen > 0;
}

bool buildSubject(const std::string& host, std::string& subjectOut, BYTE** encodedOut,
                  DWORD* encodedLenOut) {
    subjectOut = subjectStringForHost(host);
    std::string cnValue = "TailRemote " + host;
    cnValue = truncateUtf8(cnValue, 64);
    if (cnValue.empty()) cnValue = "TailRemote";
    const std::string orgValue = "TailRemote";
    // CERT_RDN_UTF8_STRING takes UTF-16 code units and encodes UTF8String on
    // the wire; it does not accept pre-encoded narrow UTF-8 bytes.
    std::wstring orgWide;
    std::wstring cnWide;
    if (!utf8ToWide(orgValue, orgWide) || !utf8ToWide(cnValue, cnWide)) return false;
    CERT_RDN_ATTR attrs[2]{};
    attrs[0].pszObjId = const_cast<LPSTR>(kOidOrganization);
    attrs[0].dwValueType = CERT_RDN_UTF8_STRING;
    attrs[0].Value.cbData = static_cast<DWORD>(orgWide.size() * sizeof(wchar_t));
    attrs[0].Value.pbData = reinterpret_cast<BYTE*>(orgWide.data());
    attrs[1].pszObjId = const_cast<LPSTR>(kOidCommonName);
    attrs[1].dwValueType = CERT_RDN_UTF8_STRING;
    attrs[1].Value.cbData = static_cast<DWORD>(cnWide.size() * sizeof(wchar_t));
    attrs[1].Value.pbData = reinterpret_cast<BYTE*>(cnWide.data());
    CERT_RDN rdns[2]{};
    rdns[0].cRDNAttr = 1;
    rdns[0].rgRDNAttr = &attrs[0];
    rdns[1].cRDNAttr = 1;
    rdns[1].rgRDNAttr = &attrs[1];
    CERT_NAME_INFO nameInfo{};
    nameInfo.cRDN = 2;
    nameInfo.rgRDN = rdns;
    BYTE* encoded = nullptr;
    DWORD encodedLen = 0;
    if (!encodeExtensionValue(X509_NAME, &nameInfo, &encoded, &encodedLen)) return false;
    *encodedOut = encoded;
    *encodedLenOut = encodedLen;
    return true;
}

struct AllocGuard {
    BYTE* p = nullptr;
    ~AllocGuard() { if (p) LocalFree(p); }
};

} // namespace

namespace testing {
void setFailureMask(unsigned mask) {
    gFailureMask.store(mask, std::memory_order_relaxed);
}
unsigned failureMask() {
    return gFailureMask.load(std::memory_order_relaxed);
}
void clearFailureState() {
    gFailureMask.store(0, std::memory_order_relaxed);
    std::lock_guard lock(gAttemptedKeyMu);
    gAttemptedKeyNames.clear();
}
std::vector<std::wstring> attemptedKeyNames() {
    std::lock_guard lock(gAttemptedKeyMu);
    return gAttemptedKeyNames;
}
} // namespace testing

bool derSerialPositiveMinimal(const unsigned char* der, size_t size) {
    if (!der || size == 0 || size > static_cast<size_t>((std::numeric_limits<DWORD>::max)()))
        return false;
    return derSerialPositiveMinimalImpl(der, static_cast<DWORD>(size));
}

Identity::Identity() = default;
Identity::~Identity() { destroy(); }

void Identity::destroy() {
    // Release the certificate context first, then delete/free the CNG key and
    // provider handles. Identity owns key_ exclusively; the certificate context
    // only references the persisted key by provider/container, and SChannel
    // credentials hold their own references while alive.
    if (cert_) {
        CertFreeCertificateContext(cert_);
        cert_ = nullptr;
    }
    if (key_) {
        if (ownsKey_ && NCryptDeleteKey(key_, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS) {
            key_ = 0;
        } else {
            NCryptFreeObject(key_);
        }
        key_ = 0;
        ownsKey_ = false;
    }
    if (provider_) {
        if (ownsProvider_) NCryptFreeObject(provider_);
        provider_ = 0;
        ownsProvider_ = false;
    }
    keyName_.clear();
    metadata_ = {};
    dnsSans_.clear();
    ipv4Sans_.clear();
    notAfterUnix_ = 0;
}

std::string Identity::sha256Hex(const unsigned char* data, size_t len) {
    if (!data && len != 0) return {};
    BYTE digest[32]{};
    DWORD digestLen = sizeof(digest);
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, data,
                               static_cast<DWORD>(len), digest, &digestLen) ||
        digestLen != sizeof(digest)) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (BYTE b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

namespace {
bool parseSha256Hex(std::string_view input, std::array<BYTE, 32>& out) {
    if (input.size() != 64) return false;
    for (size_t i = 0; i < 64; ++i) {
        const char c = input[i];
        int v = -1;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        if (v < 0) return false;
        if (i % 2 == 0) out[i / 2] = static_cast<BYTE>(v << 4);
        else out[i / 2] = static_cast<BYTE>((out[i / 2] & 0xF0) | v);
    }
    return true;
}
} // namespace

std::string Identity::formatSha256Display(std::string_view hexDigest) {
    std::array<BYTE, 32> bytes{};
    if (!parseSha256Hex(hexDigest, bytes)) return {};
    static constexpr char kUpper[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(95);
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i) out.push_back(':');
        out.push_back(kUpper[bytes[i] >> 4]);
        out.push_back(kUpper[bytes[i] & 0x0F]);
    }
    return out;
}

std::string Identity::shortCodeFromSha256(std::string_view hexDigest) {
    std::array<BYTE, 32> digest{};
    if (!parseSha256Hex(hexDigest, digest)) return {};
    uint64_t value = 0;
    for (size_t i = 0; i < 5; ++i) value = (value << 8) | digest[i];
    std::string code(8, '0');
    for (int i = 7; i >= 0; --i) {
        code[static_cast<size_t>(i)] = kShortCodeAlphabet[value & 31ULL];
        value >>= 5;
    }
    return code.substr(0, 4) + "-" + code.substr(4, 4);
}

bool Identity::rotationNeeded(const std::vector<std::string>& ipv4s,
                              const std::vector<std::string>& dnsNames,
                              int64_t nowUnixSeconds) const {
    // Called by load()/generate() after validateCertificate() but before the
    // public metadata fields are populated, so only the validated certificate
    // and decoded SAN/expiry state may be consulted here.
    if (!cert_ || notAfterUnix_ <= 0) return true;
    if (!sameSet(normalizeIpv4List(ipv4s), ipv4Sans_)) return true;
    if (!sameSet(normalizeDnsList(dnsNames), dnsSans_)) return true;
    const int64_t now = nowUnixSeconds > 0 ? nowUnixSeconds : currentUnixSeconds();
    if (notAfterUnix_ <= now) return true;
    if (static_cast<uint64_t>(notAfterUnix_ - now) <= kRotateBeforeSeconds) return true;
    return false;
}

bool Identity::installKeyOnCertificate(const std::wstring& keyName) {
    if (injectedFailure(testing::FailInstallKey)) return false;
    if (!cert_ || !key_ || keyName.empty()) return false;
    // Link the persisted CNG key to the certificate through its provider and
    // container name. This is the documented link CryptAcquireCertificatePrivateKey
    // (and therefore SChannel's AcquireCredentialsHandle) follows to open the
    // key for signing. We deliberately do not set CERT_NCRYPT_KEY_HANDLE_PROP_ID:
    // the SDK documents pvData as a pointer to the handle, while Crypt32 stores
    // the raw pointer value as the handle, and handle ownership relative to
    // CertFreeCertificateContext is not documented. The Identity remains the
    // sole owner of key_ and releases it in destroy(), after the certificate
    // context. The key is persisted under keyName in MS_KEY_STORAGE_PROVIDER
    // for the whole lifetime of the context, so provider-based lookup is valid.
    CRYPT_KEY_PROV_INFO provInfo{};
    provInfo.pwszContainerName = const_cast<LPWSTR>(keyName.c_str());
    provInfo.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
    provInfo.dwProvType = 0;
    provInfo.dwKeySpec = 0;
    provInfo.dwFlags = CERT_SET_KEY_CONTEXT_PROP_ID;
    return CertSetCertificateContextProperty(cert_, CERT_KEY_PROV_INFO_PROP_ID, 0, &provInfo) !=
           FALSE;
}

bool Identity::validateCertificate() {
    if (!cert_ || !cert_->pCertInfo || !cert_->pbCertEncoded || cert_->cbCertEncoded == 0) return false;
    const CERT_INFO* info = cert_->pCertInfo;
    if (!info->SignatureAlgorithm.pszObjId ||
        std::strcmp(info->SignatureAlgorithm.pszObjId, kOidEcdsaSha256) != 0) {
        return false;
    }
    if (!info->SubjectPublicKeyInfo.Algorithm.pszObjId ||
        std::strcmp(info->SubjectPublicKeyInfo.Algorithm.pszObjId, kOidEcPublicKey) != 0) {
        return false;
    }
    if (!certificateSerialPositiveMinimal(cert_)) return false;
    std::vector<std::string> dns;
    std::vector<std::string> ipv4;
    if (!decodeCertificateSans(cert_, dns, ipv4)) return false;
    if (!keyMatchesCertificate(cert_, key_)) return false;
    dnsSans_ = std::move(dns);
    ipv4Sans_ = std::move(ipv4);
    notAfterUnix_ = unixFromFileTime(info->NotAfter);
    return notAfterUnix_ > 0;
}

bool Identity::load(const IdentityOptions& options) {
    std::string metaText;
    std::string certDer;
    std::string pkcs8;
    if (!tv::settings::readPrivateFile(metaPath_, metaText, kMaxMetaBytes) ||
        !tv::settings::readPrivateFile(certPath_, certDer, kMaxCertDerBytes) ||
        !tv::settings::readPrivateFile(keyPath_, pkcs8, kMaxKeyBytes)) {
        return false;
    }
    JsonDoc metaDoc = JsonDoc::parse(metaText);
    if (!metaDoc.isObject() || !metaDoc.root().isObject()) return false;
    auto metaRoot = metaDoc.root();
    if (metaRoot.str("deviceId") != options.deviceId) return false;
    const std::string expectedSha = sha256Hex(
        reinterpret_cast<const unsigned char*>(certDer.data()), certDer.size());
    if (expectedSha.size() != 64) return false;
    std::string metaSha = metaRoot.str("certSha256");
    if (metaSha.empty()) metaSha = metaRoot.str("sha256");
    if (metaSha != expectedSha) return false;

    if (NCryptOpenStorageProvider(&provider_, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) {
        provider_ = 0;
        return false;
    }
    ownsProvider_ = true;
    keyName_ = keyNameForNewKey();
    recordAttemptedKeyName(keyName_);
    if (!importPkcs8(provider_, pkcs8, keyName_, &key_) || !key_) return false;
    ownsKey_ = true;
    cert_ = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                         reinterpret_cast<const BYTE*>(certDer.data()),
                                         static_cast<DWORD>(certDer.size()));
    if (!cert_) return false;
    if (!installKeyOnCertificate(keyName_)) return false;
    if (!validateCertificate()) return false;
    if (rotationNeeded(options.ipv4s, options.dnsNames)) return false;

    metadata_.certSha256 = expectedSha;
    metadata_.certSha256Display = formatSha256Display(expectedSha);
    metadata_.shortCode = shortCodeFromSha256(expectedSha);
    metadata_.notAfter = isoUtcFromFileTime(cert_->pCertInfo->NotAfter);
    metadata_.subject = metaRoot.str("subject");
    metadata_.issuer = metaRoot.str("issuer");
    if (metadata_.subject.empty()) {
        metadata_.subject = subjectStringForHost(certificateSubjectHost());
        metadata_.issuer = metadata_.subject;
    }
    if (metadata_.issuer.empty()) metadata_.issuer = metadata_.subject;
    metadata_.certPem = pemFromDer(certDer);
    metadata_.certPath = certPath_;
    if (metadata_.certSha256Display.empty() || metadata_.shortCode.empty() || metadata_.certPem.empty()) {
        return false;
    }
    return true;
}

std::shared_ptr<Identity> Identity::loadOrCreate(const IdentityOptions& options, std::string* err) {
    auto fail = [&](const std::string& message) -> std::shared_ptr<Identity> {
        if (err) *err = message;
        return nullptr;
    };
    if (options.directory.empty()) return fail("TLS certificate directory is unavailable");
    std::string deviceId = options.deviceId;
    if (deviceId.empty()) deviceId = tv::settings::loadOrCreateDeviceId();
    if (deviceId.empty() || !tv::settings::isValidDeviceId(deviceId)) {
        return fail("Could not read the host device ID for TLS certificate binding");
    }
    IdentityOptions resolved = options;
    resolved.deviceId = deviceId;
    auto identity = std::shared_ptr<Identity>(new Identity());
    identity->directory_ = resolved.directory;
    identity->certPath_ = tv::fs::join(resolved.directory, L"cert.der");
    identity->keyPath_ = tv::fs::join(resolved.directory, L"key.pkcs8");
    identity->metaPath_ = tv::fs::join(resolved.directory, L"meta.json");

    if (!resolved.forceRotate && identity->load(resolved)) {
        return identity;
    }
    identity->destroy();
    if (!identity->generate(resolved, err)) {
        identity->destroy();
        return nullptr;
    }
    return identity;
}

bool Identity::generate(const IdentityOptions& options, std::string* err) {
    auto fail = [&](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    // A test-only directory (not a child of the settings directory) still
    // receives the same private DACL as %ProgramData%\TailRemote.
    if (!tv::settings::ensurePrivateDirectory(directory_)) {
        return fail("Could not create the protected TLS certificate directory");
    }
    const std::vector<std::string> ipv4s = normalizeIpv4List(options.ipv4s);
    const std::vector<std::string> dnsNames = normalizeDnsList(options.dnsNames);
    if (ipv4s.empty()) return fail("No IPv4 names were provided for the TLS certificate");
    if (dnsNames.empty()) return fail("No DNS names were provided for the TLS certificate");

    if (NCryptOpenStorageProvider(&provider_, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) {
        provider_ = 0;
        return fail("Could not open the Windows key storage provider");
    }
    ownsProvider_ = true;

    keyName_ = keyNameForNewKey();
    recordAttemptedKeyName(keyName_);
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptCreatePersistedKey(provider_, &key, BCRYPT_ECDSA_P256_ALGORITHM,
                                 keyName_.c_str(), 0, 0) != ERROR_SUCCESS ||
        !key) {
        return fail("Could not create the TLS private key");
    }
    key_ = key;
    ownsKey_ = true;
    if (!setDwordProperty(key_, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG) ||
        !setDwordProperty(key_, NCRYPT_EXPORT_POLICY_PROPERTY,
                          NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG)) {
        return fail("Could not configure the TLS private key");
    }
    if (injectedFailure(testing::FailGenerateKeyFinalize) ||
        NCryptFinalizeKey(key_, NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
        return fail("Could not finalize the TLS private key");
    }

    // Subject: O=TailRemote, CN=TailRemote <host> (UTF8String, CN <= 64 bytes).
    const std::string host = certificateSubjectHost();
    std::string subjectString;
    BYTE* subjectBytes = nullptr;
    DWORD subjectLen = 0;
    if (!buildSubject(host, subjectString, &subjectBytes, &subjectLen)) {
        return fail("Could not encode the TLS certificate subject");
    }
    AllocGuard subjectGuard{subjectBytes};
    CERT_NAME_BLOB subjectBlob{};
    subjectBlob.cbData = subjectLen;
    subjectBlob.pbData = subjectBytes;

    // Extensions: BasicConstraints, KeyUsage, ExtendedKeyUsage, SAN.
    AllocGuard bcGuard, kuGuard, ekuGuard, sanGuard;
    CERT_BASIC_CONSTRAINTS2_INFO bc{};
    bc.fCA = FALSE;
    bc.fPathLenConstraint = FALSE;
    DWORD bcLen = 0;
    if (!encodeExtensionValue(X509_BASIC_CONSTRAINTS2, &bc, &bcGuard.p, &bcLen)) {
        return fail("Could not encode BasicConstraints for the TLS certificate");
    }
    BYTE digitalSignatureBits[1] = {0x80};
    CRYPT_BIT_BLOB kuBits{};
    kuBits.cbData = 1;
    kuBits.pbData = digitalSignatureBits;
    kuBits.cUnusedBits = 7;
    DWORD kuLen = 0;
    if (!encodeExtensionValue(X509_BITS, &kuBits, &kuGuard.p, &kuLen)) {
        return fail("Could not encode KeyUsage for the TLS certificate");
    }
    LPSTR serverAuthOid = const_cast<LPSTR>(kOidServerAuth);
    CERT_ENHKEY_USAGE eku{};
    eku.cUsageIdentifier = 1;
    eku.rgpszUsageIdentifier = &serverAuthOid;
    DWORD ekuLen = 0;
    if (!encodeExtensionValue(X509_ENHANCED_KEY_USAGE, &eku, &ekuGuard.p, &ekuLen)) {
        return fail("Could not encode ExtendedKeyUsage for the TLS certificate");
    }

    std::vector<std::wstring> dnsWide;
    dnsWide.reserve(dnsNames.size());
    for (const auto& name : dnsNames) dnsWide.emplace_back(name.begin(), name.end());
    std::vector<std::array<BYTE, 4>> ipBytes;
    ipBytes.reserve(ipv4s.size());
    for (const auto& ip : ipv4s) {
        unsigned int a = 0, b = 0, c = 0, d = 0;
        if (std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
            ipBytes.push_back({static_cast<BYTE>(a), static_cast<BYTE>(b),
                               static_cast<BYTE>(c), static_cast<BYTE>(d)});
        }
    }
    std::vector<CERT_ALT_NAME_ENTRY> entries;
    entries.reserve(dnsWide.size() + ipBytes.size());
    for (auto& name : dnsWide) {
        CERT_ALT_NAME_ENTRY entry{};
        entry.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        entry.pwszDNSName = name.data();
        entries.push_back(entry);
    }
    for (auto& bytes : ipBytes) {
        CERT_ALT_NAME_ENTRY entry{};
        entry.dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
        entry.IPAddress.cbData = static_cast<DWORD>(bytes.size());
        entry.IPAddress.pbData = bytes.data();
        entries.push_back(entry);
    }
    CERT_ALT_NAME_INFO sanInfo{};
    sanInfo.cAltEntry = static_cast<DWORD>(entries.size());
    sanInfo.rgAltEntry = entries.data();
    DWORD sanLen = 0;
    if (!encodeExtensionValue(X509_ALTERNATE_NAME, &sanInfo, &sanGuard.p, &sanLen)) {
        return fail("Could not encode SubjectAltName for the TLS certificate");
    }

    CERT_EXTENSION extensions[4]{};
    extensions[0].pszObjId = const_cast<LPSTR>(kOidBasicConstraints);
    extensions[0].fCritical = TRUE;
    extensions[0].Value.cbData = bcLen;
    extensions[0].Value.pbData = bcGuard.p;
    extensions[1].pszObjId = const_cast<LPSTR>(kOidKeyUsage);
    extensions[1].fCritical = TRUE;
    extensions[1].Value.cbData = kuLen;
    extensions[1].Value.pbData = kuGuard.p;
    extensions[2].pszObjId = const_cast<LPSTR>(kOidExtendedKeyUsage);
    extensions[2].fCritical = FALSE;
    extensions[2].Value.cbData = ekuLen;
    extensions[2].Value.pbData = ekuGuard.p;
    extensions[3].pszObjId = const_cast<LPSTR>(kOidSubjectAltName);
    extensions[3].fCritical = FALSE;
    extensions[3].Value.cbData = sanLen;
    extensions[3].Value.pbData = sanGuard.p;
    CERT_EXTENSIONS certExtensions{};
    certExtensions.cExtension = 4;
    certExtensions.rgExtension = extensions;

    FILETIME nowFileTime{};
    GetSystemTimeAsFileTime(&nowFileTime);
    ULONGLONG nowTicks = (static_cast<ULONGLONG>(nowFileTime.dwHighDateTime) << 32) |
                         nowFileTime.dwLowDateTime;
    const ULONGLONG startTicks = nowTicks > 3600ULL * kFileTimePerSecond
                                     ? nowTicks - 3600ULL * kFileTimePerSecond
                                     : nowTicks;
    const ULONGLONG endTicks = nowTicks + 397ULL * kFileTimePerDay;
    FILETIME startFileTime{static_cast<DWORD>(startTicks), static_cast<DWORD>(startTicks >> 32)};
    FILETIME endFileTime{static_cast<DWORD>(endTicks), static_cast<DWORD>(endTicks >> 32)};
    SYSTEMTIME startTime{};
    SYSTEMTIME endTime{};
    if (!FileTimeToSystemTime(&startFileTime, &startTime) ||
        !FileTimeToSystemTime(&endFileTime, &endTime)) {
        return fail("Could not compute the TLS certificate validity period");
    }

    CRYPT_KEY_PROV_INFO provInfo{};
    provInfo.pwszContainerName = const_cast<LPWSTR>(keyName_.c_str());
    provInfo.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
    provInfo.dwProvType = 0;
    provInfo.dwKeySpec = 0;
    provInfo.dwFlags = CERT_SET_KEY_CONTEXT_PROP_ID;
    CRYPT_ALGORITHM_IDENTIFIER sigAlg{};
    sigAlg.pszObjId = const_cast<LPSTR>(kOidEcdsaSha256);
    // CryptoAPI generates the serial number itself. Reject a negative, zero or
    // non-minimal DER INTEGER instead of persisting it; retry in case the
    // generated random serial was unsuitable.
    for (int attempt = 0; attempt < kMaxSerialAttempts; ++attempt) {
        if (injectedFailure(testing::FailCreateCertificate)) {
            return fail("Could not create the self-signed TLS certificate");
        }
        cert_ = CertCreateSelfSignCertificate(key_, &subjectBlob, 0, &provInfo, &sigAlg,
                                              &startTime, &endTime, &certExtensions);
        if (!cert_) return fail("Could not create the self-signed TLS certificate");
        if (certificateSerialPositiveMinimal(cert_)) break;
        CertFreeCertificateContext(cert_);
        cert_ = nullptr;
    }
    if (!cert_) return fail("Could not create a TLS certificate with a valid serial number");
    if (!installKeyOnCertificate(keyName_)) {
        return fail("Could not attach the TLS private key to the generated certificate");
    }
    if (!validateCertificate()) return fail("The generated TLS certificate failed profile validation");
    if (rotationNeeded(ipv4s, dnsNames)) return fail("The generated TLS certificate is already stale");

    std::string certDer(reinterpret_cast<const char*>(cert_->pbCertEncoded), cert_->cbCertEncoded);
    std::string pkcs8;
    if (!exportPkcs8(key_, pkcs8)) return fail("Could not export the TLS private key");

    metadata_.certSha256 = sha256Hex(
        reinterpret_cast<const unsigned char*>(certDer.data()), certDer.size());
    metadata_.certSha256Display = formatSha256Display(metadata_.certSha256);
    metadata_.shortCode = shortCodeFromSha256(metadata_.certSha256);
    metadata_.notAfter = isoUtcFromFileTime(cert_->pCertInfo->NotAfter);
    metadata_.subject = subjectString;
    metadata_.issuer = subjectString;
    metadata_.certPem = pemFromDer(certDer);
    metadata_.certPath = certPath_;
    if (metadata_.certSha256.size() != 64 || metadata_.certSha256Display.empty() ||
        metadata_.shortCode.empty() || metadata_.certPem.empty()) {
        return fail("The generated TLS certificate fingerprint could not be computed");
    }

    auto metaDoc = MutJsonDoc::object();
    auto metaRoot = metaDoc.root();
    metaRoot.set("deviceId", options.deviceId)
            .set("certSha256", metadata_.certSha256)
            .set("sha256", metadata_.certSha256)
            .set("notAfter", metadata_.notAfter)
            .set("subject", metadata_.subject)
            .set("issuer", metadata_.issuer);
    auto dnsArr = metaRoot.addArr("dns");
    for (const auto& name : dnsSans_) dnsArr.push(name);
    auto ipArr = metaRoot.addArr("ipv4");
    for (const auto& ip : ipv4Sans_) ipArr.push(ip);
    const std::string metaJson = metaDoc.dump();

    if (injectedFailure(testing::FailWriteCertificate) ||
        !tv::settings::writePrivateFileAtomic(certPath_, certDer, err)) {
        return fail(err && !err->empty() ? *err : "Could not persist the TLS certificate");
    }
    if (injectedFailure(testing::FailWriteKey) ||
        !tv::settings::writePrivateFileAtomic(keyPath_, pkcs8, err)) {
        tv::fs::removePath(certPath_);
        return fail(err && !err->empty() ? *err : "Could not persist the TLS private key");
    }
    if (injectedFailure(testing::FailWriteMetadata) ||
        !tv::settings::writePrivateFileAtomic(metaPath_, metaJson, err)) {
        tv::fs::removePath(certPath_);
        tv::fs::removePath(keyPath_);
        return fail(err && !err->empty() ? *err : "Could not persist the TLS certificate metadata");
    }
    return true;
}

std::vector<std::string> Identity::directIPv4Sans() {
    // Loopback is always covered and must never be pushed out by the 16-IP
    // certificate profile cap when a host has many interfaces.
    std::vector<std::string> input{"127.0.0.1"};
    for (const auto& iface : listDirectInterfaces()) input.push_back(iface.address);
    return normalizeIpv4List(input);
}

std::vector<std::string> Identity::osDnsNames(std::string_view tailnetAuthority) {
    std::vector<std::string> input;
    input.push_back("localhost");
    std::string host = computerDnsHostnameUtf8();
    if (!host.empty()) {
        input.push_back(host);
        if (!toLowerAscii(host).ends_with(".local")) input.push_back(host + ".local");
    }
    std::string magic = strippedAuthorityHost(tailnetAuthority);
    if (!magic.empty()) input.push_back(magic);
    return normalizeDnsList(input);
}

} // namespace tv::tls
