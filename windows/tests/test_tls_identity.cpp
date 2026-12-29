#include "I18n.h"
#include "SettingsStore.h"
#include "TlsIdentity.h"
#include "WinFs.h"
#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

using namespace tv;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                            \
        }                                                                        \
    } while (0)

namespace {

constexpr char kFixtureBase64[] =
    "MIICEzCCAbqgAwIBAgIUe7cTjlOFzdtfXvfUGi8eatkM/sQwCgYIKoZIzj0EAwIw"
    "NjETMBEGA1UECgwKVGFpbFJlbW90ZTEfMB0GA1UEAwwWVGFpbFJlbW90ZSB2ZWN0"
    "b3ItaG9zdDAeFw0yNjEyMjkwNjIyNDdaFw0yODAxMzAwNjIyNDdaMDYxEzARBgNV"
    "BAoMClRhaWxSZW1vdGUxHzAdBgNVBAMMFlRhaWxSZW1vdGUgdmVjdG9yLWhvc3Qw"
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARcAmNi+8Pr2rzXlpAmGpdbMgwcRQ/t"
    "/Y//7Q4XyHwAmg6ud49fihyMZFOXHmok/6zLCZOvFCRNmNsslK6nN0dSo4GlMIGi"
    "MB0GA1UdDgQWBBTvui+n8K1tf/otZgSPD1AXWqYgnTAfBgNVHSMEGDAWgBTvui+n"
    "8K1tf/otZgSPD1AXWqYgnTAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAT"
    "BgNVHSUEDDAKBggrBgEFBQcDATAtBgNVHREEJjAkgglsb2NhbGhvc3SCC3ZlY3Rv"
    "ci1ob3N0hwR/AAABhwTAAAIKMAoGCCqGSM49BAMCA0cAMEQCICqTzD6CT0OsdSlh"
    "Muyol12EENiaak7lK0emtm6oCLj3AiA934frtUwJnIKWOx2EV1QtzUVbR8eRcgxr"
    "lwKizZZaGQ==";

constexpr char kFixtureSha[] = "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41";
constexpr char kFixtureDisplay[] =
    "3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41";
constexpr char kFixtureShortCode[] = "7WFX-9CTF";

constexpr char kOidBasicConstraints[] = "2.5.29.19";
constexpr char kOidKeyUsage[] = "2.5.29.15";
constexpr char kOidExtendedKeyUsage[] = "2.5.29.37";
constexpr char kOidSubjectAltName[] = "2.5.29.17";
constexpr char kOidSubjectKeyIdentifier[] = "2.5.29.14";
constexpr char kOidAuthorityKeyIdentifier[] = "2.5.29.35";
constexpr char kOidServerAuth[] = "1.3.6.1.5.5.7.3.1";
constexpr char kOidEcdsaSha256[] = "1.2.840.10045.4.3.2";
constexpr char kOidEcPublicKey[] = "1.2.840.10045.2.1";

bool decodeBase64(std::string_view text, std::vector<BYTE>& out) {
    DWORD needed = 0;
    (void)CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64,
                               nullptr, &needed, nullptr, nullptr);
    if (needed == 0) return false;
    out.resize(needed);
    DWORD got = needed;
    return CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64,
                                out.data(), &got, nullptr, nullptr) != FALSE &&
           got == needed;
}

bool decodeExtension(PCCERT_CONTEXT cert, LPCSTR oid, LPCSTR structType, std::vector<BYTE>& out,
                     bool& critical) {
    out.clear();
    critical = false;
    if (!cert || !oid || !structType) return false;
    const CERT_EXTENSION* ext =
        CertFindExtension(oid, cert->pCertInfo->cExtension, cert->pCertInfo->rgExtension);
    if (!ext || !ext->Value.pbData || ext->Value.cbData == 0) return false;
    critical = ext->fCritical != FALSE;
    DWORD size = 0;
    (void)CryptDecodeObjectEx(X509_ASN_ENCODING, structType, ext->Value.pbData, ext->Value.cbData,
                              0, nullptr, nullptr, &size);
    if (size == 0) return false;
    out.resize(size);
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, structType, ext->Value.pbData, ext->Value.cbData,
                             0, nullptr, out.data(), &size)) {
        out.clear();
        return false;
    }
    out.resize(size);
    return true;
}

bool readDerTlv(const BYTE* data, DWORD size, DWORD& pos, BYTE& tag, const BYTE*& content,
                DWORD& contentLen) {
    if (!data || pos >= size) return false;
    tag = data[pos++];
    if ((tag & 0x1F) == 0x1F || pos >= size) return false;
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

// RFC 5280 section 4.1.2.2: positive, minimal DER INTEGER (no redundant
// leading zero; a 0x00 sign pad is allowed only before a high-bit byte).
bool serialIsPositive(PCCERT_CONTEXT cert) {
    if (!cert || !cert->pbCertEncoded || cert->cbCertEncoded == 0) return false;
    DWORD pos = 0;
    BYTE tag = 0;
    const BYTE* content = nullptr;
    DWORD contentLen = 0;
    if (!readDerTlv(cert->pbCertEncoded, cert->cbCertEncoded, pos, tag, content, contentLen) ||
        tag != 0x30) {
        return false;
    }
    DWORD tbsPos = 0;
    BYTE tbsTag = 0;
    const BYTE* tbs = nullptr;
    DWORD tbsLen = 0;
    if (!readDerTlv(content, contentLen, tbsPos, tbsTag, tbs, tbsLen) || tbsTag != 0x30)
        return false;
    DWORD fieldPos = 0;
    BYTE fieldTag = 0;
    const BYTE* field = nullptr;
    DWORD fieldLen = 0;
    if (!readDerTlv(tbs, tbsLen, fieldPos, fieldTag, field, fieldLen)) return false;
    if (fieldTag == 0xA0 &&
        !readDerTlv(tbs, tbsLen, fieldPos, fieldTag, field, fieldLen)) {
        return false;
    }
    if (fieldTag != 0x02 || fieldLen == 0 || (field[0] & 0x80) != 0) return false;
    if (fieldLen > 1 && field[0] == 0 && (field[1] & 0x80) == 0) return false;
    for (DWORD i = 0; i < fieldLen; ++i) {
        if (field[i] != 0) return true;
    }
    return false;
}

std::string certNameString(PCCERT_CONTEXT cert, const CERT_NAME_BLOB& name) {
    if (!cert) return {};
    // CertNameToStrA takes a non-const pointer but does not modify the blob.
    CERT_NAME_BLOB nameCopy = name;
    DWORD needed = CertNameToStrA(cert->dwCertEncodingType, &nameCopy, CERT_X500_NAME_STR, nullptr, 0);
    if (needed == 0) return {};
    std::vector<char> buffer(needed);
    const DWORD got =
        CertNameToStrA(cert->dwCertEncodingType, &nameCopy, CERT_X500_NAME_STR, buffer.data(), needed);
    if (got == 0 || got > needed) return {};
    std::string out(buffer.data());
    return out;
}

std::string ipv4FromBytes(const BYTE* data, DWORD len) {
    if (!data || len != 4) return {};
    char out[32]{};
    std::snprintf(out, sizeof(out), "%u.%u.%u.%u", unsigned(data[0]), unsigned(data[1]),
                  unsigned(data[2]), unsigned(data[3]));
    return out;
}

bool contains(const std::vector<std::string>& values, std::string_view needle) {
    return std::find(values.begin(), values.end(), needle) != values.end();
}

struct CertInspection {
    bool ok = false;
    bool serialPositive = false;
    bool basicCritical = false;
    bool keyUsageCritical = false;
    bool ekuCritical = true;
    bool sanCritical = true;
    bool basicCa = true;
    bool digitalSignature = false;
    bool serverAuthOnly = false;
    bool hasSki = false;
    bool hasAki = false;
    bool isP256EcdsaSha256 = false;
    ULONGLONG validitySeconds = 0;
    std::vector<std::string> dns;
    std::vector<std::string> ipv4;
    std::string subject;
};

bool inspectCertificate(PCCERT_CONTEXT cert, CertInspection& out) {
    out = {};
    if (!cert || !cert->pCertInfo || !cert->pbCertEncoded) return false;
    const CERT_INFO* info = cert->pCertInfo;
    out.isP256EcdsaSha256 =
        info->SignatureAlgorithm.pszObjId &&
        std::strcmp(info->SignatureAlgorithm.pszObjId, kOidEcdsaSha256) == 0 &&
        info->SubjectPublicKeyInfo.Algorithm.pszObjId &&
        std::strcmp(info->SubjectPublicKeyInfo.Algorithm.pszObjId, kOidEcPublicKey) == 0;
    out.serialPositive = serialIsPositive(cert);
    out.subject = certNameString(cert, info->Subject);
    out.hasSki = CertFindExtension(kOidSubjectKeyIdentifier, info->cExtension, info->rgExtension) != nullptr;
    out.hasAki = CertFindExtension(kOidAuthorityKeyIdentifier, info->cExtension, info->rgExtension) != nullptr;

    const ULONGLONG start = (static_cast<ULONGLONG>(info->NotBefore.dwHighDateTime) << 32) |
                            info->NotBefore.dwLowDateTime;
    const ULONGLONG end = (static_cast<ULONGLONG>(info->NotAfter.dwHighDateTime) << 32) |
                          info->NotAfter.dwLowDateTime;
    out.validitySeconds = end > start ? (end - start) / 10000000ULL : 0;

    std::vector<BYTE> bc;
    if (!decodeExtension(cert, kOidBasicConstraints, X509_BASIC_CONSTRAINTS2, bc, out.basicCritical))
        return false;
    const auto* bcInfo = reinterpret_cast<const CERT_BASIC_CONSTRAINTS2_INFO*>(bc.data());
    out.basicCa = bcInfo->fCA != FALSE;

    std::vector<BYTE> ku;
    if (!decodeExtension(cert, kOidKeyUsage, X509_BITS, ku, out.keyUsageCritical)) return false;
    const auto* kuBits = reinterpret_cast<const CRYPT_BIT_BLOB*>(ku.data());
    if (!kuBits->pbData || kuBits->cbData == 0) return false;
    out.digitalSignature = (kuBits->pbData[0] & 0x80) != 0;

    std::vector<BYTE> eku;
    if (!decodeExtension(cert, kOidExtendedKeyUsage, X509_ENHANCED_KEY_USAGE, eku, out.ekuCritical))
        return false;
    const auto* ekuInfo = reinterpret_cast<const CERT_ENHKEY_USAGE*>(eku.data());
    out.serverAuthOnly = ekuInfo->cUsageIdentifier == 1 && ekuInfo->rgpszUsageIdentifier &&
                         ekuInfo->rgpszUsageIdentifier[0] &&
                         std::strcmp(ekuInfo->rgpszUsageIdentifier[0], kOidServerAuth) == 0;

    std::vector<BYTE> san;
    if (!decodeExtension(cert, kOidSubjectAltName, X509_ALTERNATE_NAME, san, out.sanCritical))
        return false;
    const auto* sanInfo = reinterpret_cast<const CERT_ALT_NAME_INFO*>(san.data());
    for (DWORD i = 0; i < sanInfo->cAltEntry; ++i) {
        const CERT_ALT_NAME_ENTRY& entry = sanInfo->rgAltEntry[i];
        if (entry.dwAltNameChoice == CERT_ALT_NAME_DNS_NAME) {
            if (!entry.pwszDNSName) return false;
            out.dns.push_back(i18n::toUtf8(entry.pwszDNSName));
        } else if (entry.dwAltNameChoice == CERT_ALT_NAME_IP_ADDRESS) {
            const std::string ip = ipv4FromBytes(entry.IPAddress.pbData, entry.IPAddress.cbData);
            if (ip.empty()) return false;
            out.ipv4.push_back(ip);
        }
    }
    out.ok = true;
    return true;
}

std::string pemForDer(const std::vector<BYTE>& der) {
    DWORD needed = 0;
    if (der.empty()) return {};
    (void)CryptBinaryToStringA(der.data(), static_cast<DWORD>(der.size()), CRYPT_STRING_BASE64HEADER,
                               nullptr, &needed);
    if (needed == 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    if (!CryptBinaryToStringA(der.data(), static_cast<DWORD>(der.size()), CRYPT_STRING_BASE64HEADER,
                              out.data(), &needed)) {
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

std::wstring keyNameFromCert(PCCERT_CONTEXT cert) {
    if (!cert) return {};
    DWORD size = 0;
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size) ||
        size == 0) {
        return {};
    }
    std::vector<BYTE> buffer(size);
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, buffer.data(), &size))
        return {};
    const auto* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(buffer.data());
    if (!info || !info->pwszContainerName) return {};
    return std::wstring(info->pwszContainerName);
}

std::wstring keyProviderFromCert(PCCERT_CONTEXT cert) {
    if (!cert) return {};
    DWORD size = 0;
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &size) ||
        size == 0) {
        return {};
    }
    std::vector<BYTE> buffer(size);
    if (!CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, buffer.data(), &size))
        return {};
    const auto* info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(buffer.data());
    if (!info || !info->pwszProvName) return {};
    return std::wstring(info->pwszProvName);
}

// Mirrors how SChannel resolves the private key for a server certificate: the
// persisted CNG key is found through CERT_KEY_PROV_INFO (provider + container).
bool privateKeyResolvable(PCCERT_CONTEXT cert) {
    if (!cert) return false;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key = 0;
    DWORD keySpec = 0;
    BOOL callerFree = FALSE;
    if (!CryptAcquireCertificatePrivateKey(
            cert, CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, nullptr, &key,
            &keySpec, &callerFree) ||
        !key) {
        return false;
    }
    const bool ok = keySpec == CERT_NCRYPT_KEY_SPEC;
    if (callerFree) NCryptFreeObject(static_cast<NCRYPT_KEY_HANDLE>(key));
    return ok;
}

bool hasCertProperty(PCCERT_CONTEXT cert, DWORD propId) {
    if (!cert) return false;
    DWORD size = 0;
    return CertGetCertificateContextProperty(cert, propId, nullptr, &size) != FALSE;
}

std::vector<unsigned char> derWithSerial(const std::vector<unsigned char>& serialTlv,
                                         bool withVersion = false) {
    std::vector<unsigned char> tbs;
    if (withVersion) tbs.insert(tbs.end(), {0xA0, 0x03, 0x02, 0x01, 0x02});
    tbs.insert(tbs.end(), serialTlv.begin(), serialTlv.end());
    std::vector<unsigned char> out{0x30,
                                   static_cast<unsigned char>(tbs.size() + 2),
                                   0x30,
                                   static_cast<unsigned char>(tbs.size())};
    out.insert(out.end(), tbs.begin(), tbs.end());
    return out;
}

bool keyExists(const std::wstring& name) {
    if (name.empty()) return false;
    NCRYPT_PROV_HANDLE provider = 0;
    if (NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS || !provider)
        return true;
    NCRYPT_KEY_HANDLE key = 0;
    const SECURITY_STATUS status = NCryptOpenKey(provider, &key, name.c_str(), 0, 0);
    if (status == ERROR_SUCCESS && key) NCryptFreeObject(key);
    NCryptFreeObject(provider);
    return status == ERROR_SUCCESS;
}

bool normalizedIpv4(std::string_view text) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    char tail = 0;
    if (std::sscanf(std::string(text).c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4)
        return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    char out[32]{};
    std::snprintf(out, sizeof(out), "%u.%u.%u.%u", a, b, c, d);
    return text == out;
}

bool validDnsName(std::string_view name) {
    if (name.empty() || name.size() > 253) return false;
    for (unsigned char c : name) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'))
            return false;
    }
    return name.back() != '.';
}

} // namespace

int main() {
    // 1. Deterministic fingerprint and short-code vectors.
    const std::string vectorInputs[] = {"TailRemote TLS", "tailremote.example", ""};
    const std::string vectorSha[] = {
        "75ab9e768856cb273e61ac7ab2a1e647a8153d6e055330e88a5e226660e35148",
        "aaed2233cab90f081b012e9138b55bca352134f420f37eb7b1255d9757e34cf9",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"};
    const std::string vectorCodes[] = {"EPNS-WXM8", "NBPJ-4CYA", "WERC-8GMR"};
    for (size_t i = 0; i < 3; ++i) {
        const unsigned char* bytes =
            reinterpret_cast<const unsigned char*>(vectorInputs[i].data());
        const std::string sha = tls::Identity::sha256Hex(bytes, vectorInputs[i].size());
        CHECK(sha == vectorSha[i]);
        CHECK(tls::Identity::shortCodeFromSha256(sha) == vectorCodes[i]);
        CHECK(tls::Identity::shortCodeFromSha256(sha).size() == 9);
    }
    CHECK(tls::Identity::formatSha256Display(kFixtureSha) == kFixtureDisplay);
    CHECK(tls::Identity::shortCodeFromSha256(kFixtureSha) == kFixtureShortCode);
    CHECK(tls::Identity::formatSha256Display(kFixtureSha).size() == 95);
    CHECK(tls::Identity::formatSha256Display("not-a-digest").empty());
    CHECK(tls::Identity::shortCodeFromSha256("not-a-digest").empty());

    // 1b. Serial validator: RFC 5280 4.1.2.2 positive, minimal DER INTEGER.
    {
        struct SerialCase {
            std::vector<unsigned char> tlv;
            bool expected;
            bool withVersion;
        };
        const std::vector<SerialCase> cases = {
            {{0x02, 0x01, 0x01}, true, false},
            {{0x02, 0x01, 0x7f}, true, false},
            {{0x02, 0x03, 0x00, 0x80, 0x01}, true, false}, // required sign pad
            {{0x02, 0x02, 0x00, 0x80}, true, false},       // 0x80 needs the pad
            {{0x02, 0x01, 0x05}, true, true},              // [0] version skipped
            {{0x02, 0x01, 0x00}, false, false},            // zero serial
            {{0x02, 0x02, 0x00, 0x00}, false, false},      // zero, non-minimal
            {{0x02, 0x01, 0x80}, false, false},            // negative
            {{0x02, 0x02, 0x80, 0x00}, false, false},      // negative
            {{0x02, 0x02, 0x00, 0x01}, false, false},      // redundant leading zero
            {{0x02, 0x02, 0x00, 0x07}, false, false},      // redundant leading zero
            {{0x02, 0x03, 0x00, 0x00, 0x80}, false, false}, // redundant zero before 0x80
            {{0x04, 0x01, 0x01}, false, false},            // wrong tag
            {{0x02, 0x00}, false, false},                  // empty INTEGER
        };
        for (const auto& c : cases) {
            const auto der = derWithSerial(c.tlv, c.withVersion);
            CHECK(tls::derSerialPositiveMinimal(der.data(), der.size()) == c.expected);
        }
        const std::vector<unsigned char> notSequence{
            0x31, 0x07, 0x30, 0x05, 0x02, 0x03, 0x01, 0x02, 0x03};
        CHECK(!tls::derSerialPositiveMinimal(notSequence.data(), notSequence.size()));
        const std::vector<unsigned char> notTbs{
            0x30, 0x07, 0x31, 0x05, 0x02, 0x03, 0x01, 0x02, 0x03};
        CHECK(!tls::derSerialPositiveMinimal(notTbs.data(), notTbs.size()));
        const std::vector<unsigned char> truncated{
            0x30, 0x07, 0x30, 0x05, 0x02, 0x03, 0x01, 0x02};
        CHECK(!tls::derSerialPositiveMinimal(truncated.data(), truncated.size()));
        const std::vector<unsigned char> versionOnly{
            0x30, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x02, 0x01, 0x02};
        CHECK(!tls::derSerialPositiveMinimal(versionOnly.data(), versionOnly.size()));
        CHECK(!tls::derSerialPositiveMinimal(nullptr, 0));
        const unsigned char one{0x30};
        CHECK(!tls::derSerialPositiveMinimal(&one, 1));
    }

    // 2. Fixture certificate vector and ASN.1/CryptoAPI structure checks.
    std::vector<BYTE> fixtureDer;
    CHECK(decodeBase64(kFixtureBase64, fixtureDer));
    CHECK(fixtureDer.size() == 535);
    CHECK(tls::Identity::sha256Hex(fixtureDer.data(), fixtureDer.size()) == kFixtureSha);
    {
        PCCERT_CONTEXT fixture = CertCreateCertificateContext(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, fixtureDer.data(),
            static_cast<DWORD>(fixtureDer.size()));
        CHECK(fixture != nullptr);
        CertInspection info;
        CHECK(inspectCertificate(fixture, info));
        CHECK(info.ok && info.isP256EcdsaSha256 && info.serialPositive);
        CHECK(info.validitySeconds == 397ULL * 86400ULL);
        CHECK(info.basicCritical && !info.basicCa);
        CHECK(info.keyUsageCritical && info.digitalSignature);
        CHECK(!info.ekuCritical && info.serverAuthOnly);
        CHECK(!info.sanCritical);
        CHECK(info.hasSki && info.hasAki); // the fixture is not a generated-profile sample
        CHECK(info.subject.find("O=TailRemote") != std::string::npos);
        CHECK(info.subject.find("CN=TailRemote vector-host") != std::string::npos);
        CHECK(info.dns.size() == 2 && info.ipv4.size() == 2);
        CHECK(contains(info.dns, "localhost") && contains(info.dns, "vector-host"));
        CHECK(contains(info.ipv4, "127.0.0.1") && contains(info.ipv4, "192.0.2.10"));
        CHECK(pemForDer(fixtureDer).find("BEGIN CERTIFICATE") != std::string::npos);
        CertFreeCertificateContext(fixture);
    }

    // 3. Generated identity: profile, ACLs, protected storage, key binding and cleanup.
    wchar_t tempRoot[MAX_PATH]{};
    const DWORD tempLen = GetTempPathW(ARRAYSIZE(tempRoot), tempRoot);
    CHECK(tempLen > 0 && tempLen < ARRAYSIZE(tempRoot));
    const std::wstring dir =
        fs::join(tempRoot, L"tr-tls-test-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                               std::to_wstring(GetTickCount64()));
    struct Cleanup {
        std::wstring dir;
        ~Cleanup() { fs::removeAll(dir); }
    } cleanup{dir};
    CHECK(settings::ensurePrivateDirectory(dir));
    CHECK(settings::verifyLocalKeyAcl(dir, true));

    tls::IdentityOptions base;
    base.directory = dir;
    base.ipv4s = {"192.0.2.10", "127.0.0.1"};
    base.dnsNames = {"localhost", "vector-host"};
    base.deviceId = "dev-win-0123456789";

    std::string err;
    auto identity = tls::Identity::loadOrCreate(base, &err);
    CHECK(identity != nullptr);
    CHECK(!identity->metadata().certSha256.empty());
    CHECK(identity->metadata().certSha256.size() == 64);
    CHECK(identity->metadata().certSha256Display ==
          tls::Identity::formatSha256Display(identity->metadata().certSha256));
    CHECK(identity->metadata().shortCode ==
          tls::Identity::shortCodeFromSha256(identity->metadata().certSha256));
    CHECK(identity->metadata().certPath == fs::join(dir, L"cert.der"));
    CHECK(identity->certPath() == fs::join(dir, L"cert.der"));
    CHECK(identity->metadata().notAfter.find('T') != std::string::npos);
    CHECK(identity->metadata().notAfter.back() == 'Z');
    CHECK(identity->metadata().subject.find("O=TailRemote, CN=TailRemote ") == 0);

    std::string certDer, keyPkcs8, metaText;
    CHECK(settings::readPrivateFile(fs::join(dir, L"cert.der"), certDer, 64 * 1024));
    CHECK(settings::readPrivateFile(fs::join(dir, L"key.pkcs8"), keyPkcs8, 32 * 1024));
    CHECK(settings::readPrivateFile(fs::join(dir, L"meta.json"), metaText, 64 * 1024));
    CHECK(certDer.size() > 100 && keyPkcs8.size() > 100);
    CHECK(settings::verifyLocalKeyAcl(fs::join(dir, L"cert.der"), true));
    CHECK(settings::verifyLocalKeyAcl(fs::join(dir, L"key.pkcs8"), true));
    CHECK(settings::verifyLocalKeyAcl(fs::join(dir, L"meta.json"), true));

    const std::string firstSha = tls::Identity::sha256Hex(
        reinterpret_cast<const unsigned char*>(certDer.data()), certDer.size());
    CHECK(firstSha == identity->metadata().certSha256);
    CHECK(identity->metadata().certPem == pemForDer(std::vector<BYTE>(certDer.begin(), certDer.end())));
    JsonDoc metaDoc = JsonDoc::parse(metaText);
    CHECK(metaDoc.isObject());
    CHECK(metaDoc.root().str("deviceId") == base.deviceId);
    CHECK(metaDoc.root().str("certSha256") == firstSha);
    CHECK(metaDoc.root().str("sha256") == firstSha);
    CHECK(metaDoc.root().str("notAfter") == identity->metadata().notAfter);
    CHECK(metaDoc.root()["ipv4"].size() == 2);
    CHECK(metaDoc.root()["dns"].size() == 2);

    {
        CertInspection info;
        CHECK(inspectCertificate(identity->certificateContext(), info));
        CHECK(info.isP256EcdsaSha256 && info.serialPositive);
        CHECK(info.validitySeconds >= 397ULL * 86400ULL);
        CHECK(info.validitySeconds <= 397ULL * 86400ULL + 2ULL * 3600ULL);
        CHECK(info.basicCritical && !info.basicCa);
        CHECK(info.keyUsageCritical && info.digitalSignature);
        CHECK(!info.ekuCritical && info.serverAuthOnly);
        CHECK(!info.sanCritical);
        // Subject/Authority Key Identifiers are optional in the profile;
        // CryptoAPI may add them even when not supplied.
        CHECK(info.subject.find("O=TailRemote") != std::string::npos);
        CHECK(info.subject.find("CN=TailRemote") != std::string::npos);
        CHECK(info.dns.size() == 2 && contains(info.dns, "localhost") &&
              contains(info.dns, "vector-host"));
        CHECK(info.ipv4.size() == 2 && contains(info.ipv4, "127.0.0.1") &&
              contains(info.ipv4, "192.0.2.10"));
    }

    // The certificate links the persisted key by provider/container, and that
    // link resolves to a usable CNG key for signing (the SChannel path). The
    // handle is intentionally not stored via CERT_NCRYPT_KEY_HANDLE_PROP_ID.
    {
        CHECK(keyProviderFromCert(identity->certificateContext()) ==
              std::wstring(MS_KEY_STORAGE_PROVIDER));
        CHECK(privateKeyResolvable(identity->certificateContext()));
        CHECK(!hasCertProperty(identity->certificateContext(),
                               CERT_NCRYPT_KEY_HANDLE_PROP_ID));
    }
    const std::wstring firstKeyName = keyNameFromCert(identity->certificateContext());
    CHECK(!firstKeyName.empty());
    CHECK(firstKeyName.rfind(L"TailRemoteTls-", 0) == 0);
    CHECK(keyExists(firstKeyName));

    // Rotation triggers: same set is stable; changed SANs and the 30-day expiry
    // window require renewal.
    CHECK(!identity->rotationNeeded(base.ipv4s, base.dnsNames));
    CHECK(!identity->rotationNeeded({"127.0.0.1", "192.0.2.10"}, {"vector-host", "localhost"}));
    CHECK(identity->rotationNeeded({"127.0.0.1", "192.0.2.10", "192.0.2.11"}, base.dnsNames));
    CHECK(identity->rotationNeeded({"127.0.0.1"}, base.dnsNames));
    CHECK(identity->rotationNeeded(base.ipv4s, {"localhost"}));
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    CHECK(!identity->rotationNeeded(base.ipv4s, base.dnsNames, now + 100LL * 86400LL));
    CHECK(identity->rotationNeeded(base.ipv4s, base.dnsNames, now + 370LL * 86400LL));
    CHECK(identity->rotationNeeded(base.ipv4s, base.dnsNames, now + 400LL * 86400LL));

    // Destroying the identity removes the persisted CNG key.
    identity.reset();
    CHECK(!keyExists(firstKeyName));

    // Reload uses the same certificate while the key is re-imported.
    auto loaded = tls::Identity::loadOrCreate(base, &err);
    CHECK(loaded != nullptr);
    CHECK(loaded->metadata().certSha256 == firstSha);
    const std::wstring loadedKeyName = keyNameFromCert(loaded->certificateContext());
    CHECK(!loadedKeyName.empty());
    CHECK(loadedKeyName != firstKeyName);
    CHECK(keyExists(loadedKeyName));
    CHECK(privateKeyResolvable(loaded->certificateContext()));
    CHECK(!hasCertProperty(loaded->certificateContext(), CERT_NCRYPT_KEY_HANDLE_PROP_ID));

    // Explicit rotation changes the certificate and leaves the SAN/device binding intact.
    tls::IdentityOptions rotate = base;
    rotate.forceRotate = true;
    auto rotated = tls::Identity::loadOrCreate(rotate, &err);
    CHECK(rotated != nullptr);
    CHECK(rotated->metadata().certSha256 != firstSha);
    CHECK(rotated->metadata().shortCode !=
          tls::Identity::shortCodeFromSha256(firstSha));
    CHECK(rotated->metadata().subject.find("O=TailRemote, CN=") == 0);
    loaded.reset();
    CHECK(!keyExists(loadedKeyName));
    CHECK(keyExists(keyNameFromCert(rotated->certificateContext())));
    CHECK(!hasCertProperty(rotated->certificateContext(), CERT_NCRYPT_KEY_HANDLE_PROP_ID));
    const std::wstring rotatedKeyName = keyNameFromCert(rotated->certificateContext());
    CHECK(!rotatedKeyName.empty());
    const std::string secondSha = rotated->metadata().certSha256;

    // A changed host device ID binds a fresh certificate to the new ID.
    tls::IdentityOptions otherHost = base;
    otherHost.deviceId = "dev-win-ffffffffffffffff";
    auto otherIdentity = tls::Identity::loadOrCreate(otherHost, &err);
    CHECK(otherIdentity != nullptr);
    CHECK(otherIdentity->metadata().certSha256 != secondSha);
    const std::wstring otherKeyName = keyNameFromCert(otherIdentity->certificateContext());
    CHECK(!otherKeyName.empty());
    rotated.reset();
    CHECK(!keyExists(rotatedKeyName));
    {
        std::string otherMeta;
        CHECK(settings::readPrivateFile(fs::join(dir, L"meta.json"), otherMeta, 64 * 1024));
        JsonDoc doc = JsonDoc::parse(otherMeta);
        CHECK(doc.isObject() && doc.root().str("deviceId") == otherHost.deviceId);
    }

    // A SAN set change regenerates the leaf.
    tls::IdentityOptions changedSans = otherHost;
    changedSans.ipv4s.push_back("192.0.2.11");
    changedSans.dnsNames.push_back("extra-host");
    const std::string thirdSha = otherIdentity->metadata().certSha256;
    const std::wstring otherIdentityKeyName =
        keyNameFromCert(otherIdentity->certificateContext());
    otherIdentity.reset();
    CHECK(!keyExists(otherIdentityKeyName));
    auto changed = tls::Identity::loadOrCreate(changedSans, &err);
    CHECK(changed != nullptr);
    CHECK(changed->metadata().certSha256 != thirdSha);
    {
        CertInspection info;
        CHECK(inspectCertificate(changed->certificateContext(), info));
        CHECK(info.ok);
        CHECK(info.dns.size() == 3 && contains(info.dns, "extra-host"));
        CHECK(info.ipv4.size() == 3 && contains(info.ipv4, "192.0.2.11"));
    }

    // A corrupt certificate is rejected and safely regenerated. The old
    // on-disk metadata is replaced rather than trusted.
    const std::wstring certFile = fs::join(dir, L"cert.der");
    const std::string changedSha = changed->metadata().certSha256;
    const std::wstring changedKeyName = keyNameFromCert(changed->certificateContext());
    changed.reset();
    CHECK(!keyExists(changedKeyName));
    CHECK(settings::writePrivateFileAtomic(certFile, "not a DER certificate", nullptr));
    auto repaired = tls::Identity::loadOrCreate(changedSans, &err);
    CHECK(repaired != nullptr);
    CHECK(repaired->metadata().certSha256 != changedSha);
    CHECK(repaired->metadata().certSha256.size() == 64);
    {
        CertInspection info;
        CHECK(inspectCertificate(repaired->certificateContext(), info));
        CHECK(info.ok && info.serialPositive);
    }
    const std::wstring repairedKeyName = keyNameFromCert(repaired->certificateContext());
    repaired.reset();
    CHECK(!keyExists(repairedKeyName));

    // 3b. Failure injection: CNG, certificate, and persistence failures must
    //     delete every attempted key container and leave an existing identity
    //     untouched until all generation steps have succeeded.
    {
        const std::wstring failDir =
            fs::join(tempRoot, L"tr-tls-fail-" + std::to_wstring(GetCurrentProcessId()));
        struct FailCleanup {
            std::wstring dir;
            ~FailCleanup() {
                tls::testing::clearFailureState();
                (void)fs::removeAll(dir);
            }
        } failCleanup{failDir};
        (void)fs::removeAll(failDir);
        tls::IdentityOptions seedOptions = base;
        seedOptions.directory = failDir;
        tls::testing::clearFailureState();
        auto seed = tls::Identity::loadOrCreate(seedOptions, &err);
        CHECK(seed != nullptr);
        const std::string seedSha = seed->metadata().certSha256;
        const std::wstring seedKeyName = keyNameFromCert(seed->certificateContext());
        CHECK(!seedKeyName.empty());
        std::string seedCert, seedKey, seedMeta;
        CHECK(settings::readPrivateFile(fs::join(failDir, L"cert.der"), seedCert, 64 * 1024));
        CHECK(settings::readPrivateFile(fs::join(failDir, L"key.pkcs8"), seedKey, 32 * 1024));
        CHECK(settings::readPrivateFile(fs::join(failDir, L"meta.json"), seedMeta, 64 * 1024));
        seed.reset();
        CHECK(!keyExists(seedKeyName));

        auto seedFilesUnchanged = [&]() {
            std::string cert, key, meta;
            if (!settings::readPrivateFile(fs::join(failDir, L"cert.der"), cert, 64 * 1024))
                return false;
            if (!settings::readPrivateFile(fs::join(failDir, L"key.pkcs8"), key, 32 * 1024))
                return false;
            if (!settings::readPrivateFile(fs::join(failDir, L"meta.json"), meta, 64 * 1024))
                return false;
            return cert == seedCert && key == seedKey && meta == seedMeta;
        };

        const unsigned flags[] = {
            tls::testing::FailGenerateKeyFinalize,
            tls::testing::FailCreateCertificate,
            tls::testing::FailInstallKey,
            tls::testing::FailExportKey,
            tls::testing::FailWriteCertificate,
        };
        for (unsigned flag : flags) {
            tls::testing::clearFailureState();
            tls::testing::setFailureMask(flag);
            tls::IdentityOptions rotateFail = seedOptions;
            rotateFail.forceRotate = true;
            std::string failErr;
            auto failed = tls::Identity::loadOrCreate(rotateFail, &failErr);
            CHECK(failed == nullptr);
            CHECK(!failErr.empty());
            CHECK(tls::testing::failureMask() == flag);
            const auto attempted = tls::testing::attemptedKeyNames();
            CHECK(attempted.size() == 1);
            for (const auto& name : attempted) {
                CHECK(name.rfind(L"TailRemoteTls-", 0) == 0);
                CHECK(!keyExists(name));
            }
            CHECK(seedFilesUnchanged());
        }

        // A load-path import finalize failure followed by a generation finalize
        // failure must delete both the imported key and the newly created key.
        tls::testing::clearFailureState();
        tls::testing::setFailureMask(tls::testing::FailImportKeyFinalize |
                                     tls::testing::FailGenerateKeyFinalize);
        std::string importFailErr;
        auto importFailed = tls::Identity::loadOrCreate(seedOptions, &importFailErr);
        CHECK(importFailed == nullptr);
        CHECK(!importFailErr.empty());
        {
            const auto attempted = tls::testing::attemptedKeyNames();
            CHECK(attempted.size() == 2);
            for (const auto& name : attempted) CHECK(!keyExists(name));
        }
        CHECK(seedFilesUnchanged());

        // Clearing the injection reloads the preserved identity and key.
        tls::testing::clearFailureState();
        auto recovered = tls::Identity::loadOrCreate(seedOptions, &err);
        CHECK(recovered != nullptr);
        CHECK(recovered->metadata().certSha256 == seedSha);
        CHECK(!hasCertProperty(recovered->certificateContext(),
                               CERT_NCRYPT_KEY_HANDLE_PROP_ID));
        const std::wstring recoveredKey = keyNameFromCert(recovered->certificateContext());
        recovered.reset();
        CHECK(!keyExists(recoveredKey));

        // Fresh-generation persistence failures remove every file written so
        // far and delete the created CNG container (no partial state).
        for (unsigned flag : {tls::testing::FailWriteKey, tls::testing::FailWriteMetadata}) {
            const std::wstring freshDir =
                fs::join(tempRoot, L"tr-tls-fresh-" + std::to_wstring(flag));
            (void)fs::removeAll(freshDir);
            tls::IdentityOptions fresh = base;
            fresh.directory = freshDir;
            tls::testing::clearFailureState();
            tls::testing::setFailureMask(flag);
            std::string freshErr;
            auto failedFresh = tls::Identity::loadOrCreate(fresh, &freshErr);
            CHECK(failedFresh == nullptr);
            CHECK(!freshErr.empty());
            const auto attempted = tls::testing::attemptedKeyNames();
            CHECK(attempted.size() == 1);
            for (const auto& name : attempted) CHECK(!keyExists(name));
            CHECK(!fs::exists(fs::join(freshDir, L"cert.der")));
            CHECK(!fs::exists(fs::join(freshDir, L"key.pkcs8")));
            CHECK(!fs::exists(fs::join(freshDir, L"meta.json")));
            tls::testing::clearFailureState();
            (void)fs::removeAll(freshDir);
        }
        tls::testing::clearFailureState();
    }

    // 4. Advertised SAN set helpers: canonical IPv4s and DNS caps.
    const std::vector<std::string> directIps = tls::Identity::directIPv4Sans();
    CHECK(!directIps.empty() && directIps.size() <= 16);
    CHECK(contains(directIps, "127.0.0.1"));
    for (size_t i = 0; i < directIps.size(); ++i) {
        CHECK(normalizedIpv4(directIps[i]));
        CHECK(std::find(directIps.begin() + static_cast<std::ptrdiff_t>(i + 1), directIps.end(),
                        directIps[i]) == directIps.end());
    }
    const std::vector<std::string> osDns =
        tls::Identity::osDnsNames("win-box.tail1234.ts.net:7443");
    CHECK(!osDns.empty() && osDns.size() <= 8);
    CHECK(contains(osDns, "localhost"));
    CHECK(contains(osDns, "win-box.tail1234.ts.net"));
    for (const auto& name : osDns) {
        CHECK(validDnsName(name));
        CHECK(name == [&] {
            std::string lower = name;
            for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return lower;
        }());
    }
    CHECK(contains(tls::Identity::osDnsNames(""), "localhost"));
    // Invalid hostnames are dropped by the normalizer instead of being encoded.
    const std::vector<std::string> badDns =
        tls::Identity::osDnsNames("bad host:7443");
    CHECK(contains(badDns, "localhost"));
    CHECK(!contains(badDns, "bad host"));

    std::puts("test_tls_identity: ALL PASSED");
    return 0;
}
