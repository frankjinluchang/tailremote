#include "DirectTls.h"
#include "SettingsStore.h"
#include <bcrypt.h>
#include <wincrypt.h>
#include <ws2tcpip.h>
#include <mbedtls/ssl.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ecdsa.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

namespace tv::http {
namespace {
int randomBytes(void*, unsigned char* bytes, size_t n) {
    return BCryptGenRandom(nullptr, bytes, ULONG(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}

std::string der(unsigned char tag, const std::string& bytes) {
    std::string out(1, char(tag));
    const size_t n = bytes.size();
    if (n < 128) {
        out.push_back(char(n));
    } else if (n <= 0xff) {
        out.push_back(char(0x81));
        out.push_back(char(n));
    } else if (n <= 0xffff) {
        out.push_back(char(0x82));
        out.push_back(char(n >> 8));
        out.push_back(char(n));
    } else {
        out.push_back(char(0x83));
        out.push_back(char(n >> 16));
        out.push_back(char(n >> 8));
        out.push_back(char(n));
    }
    return out + bytes;
}

struct DerReader {
    const unsigned char* p = nullptr;
    const unsigned char* end = nullptr;
    bool next(unsigned char& tag, const unsigned char*& value, size_t& length) {
        if (!p || p >= end) return false;
        tag = *p++;
        if (p >= end) return false;
        size_t n = *p++;
        if (n & 0x80) {
            const unsigned count = static_cast<unsigned>(n & 0x7f);
            if (count == 0 || count > 4 || size_t(end - p) < count) return false;
            n = 0;
            for (unsigned i = 0; i < count; ++i) n = (n << 8) | *p++;
        }
        if (n > size_t(end - p)) return false;
        value = p;
        length = n;
        p += n;
        return true;
    }
};

std::string trimName(std::string s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    s = s.substr(a, b - a);
    if (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

std::string lowerAscii(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string ipBytes(const std::string& text, bool* isV6 = nullptr) {
    in_addr v4{};
    if (inet_pton(AF_INET, text.c_str(), &v4) == 1) {
        if (isV6) *isV6 = false;
        return std::string(reinterpret_cast<const char*>(&v4), sizeof(v4));
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, text.c_str(), &v6) == 1) {
        if (isV6) *isV6 = true;
        return std::string(reinterpret_cast<const char*>(&v6), sizeof(v6));
    }
    return {};
}

// Required certificate SAN set, bounded and deduplicated, always including the
// loopback names. The old fork used at most 8 DNS names and 16 IPs.
struct RequiredNames {
    std::vector<std::string> dns;
    std::vector<std::string> ips;
};

RequiredNames normalizeNames(const DirectTlsNames& in) {
    RequiredNames out;
    out.dns.push_back("localhost");
    auto addDns = [&](std::string value) {
        value = lowerAscii(trimName(std::move(value)));
        if (value.empty() || value.size() > 253 || out.dns.size() >= 8) return;
        for (unsigned char c : value) {
            if (c <= 0x20 || c >= 0x7f) return;
        }
        if (std::find(out.dns.begin(), out.dns.end(), value) == out.dns.end())
            out.dns.push_back(std::move(value));
    };
    for (const auto& name : in.dnsNames) addDns(name);

    auto addIp = [&](const std::string& value) {
        if (out.ips.size() >= 16) return;
        const std::string bytes = ipBytes(value);
        if (bytes.empty()) return;
        for (const auto& existing : out.ips) {
            if (ipBytes(existing) == bytes) return;
        }
        char text[INET6_ADDRSTRLEN]{};
        const bool v6 = bytes.size() == 16;
        if (!inet_ntop(v6 ? AF_INET6 : AF_INET, bytes.data(), text, sizeof(text))) return;
        out.ips.emplace_back(text);
    };
    addIp("127.0.0.1");
    for (const auto& ip : in.ipAddresses) addIp(ip);
    return out;
}

bool encodeGeneralNames(const RequiredNames& names, std::string& out) {
    std::string list;
    for (const auto& dns : names.dns) list += der(0x82, dns);
    for (const auto& ip : names.ips) {
        const std::string bytes = ipBytes(ip);
        if (bytes.empty()) return false;
        list += der(0x87, bytes);
    }
    out = der(0x30, list);
    return true;
}

bool encodeTime(std::time_t value, std::string& out) {
    std::tm tm{};
    if (gmtime_s(&tm, &value) != 0) return false;
    char buf[32]{};
    // 397-day validity stays inside the UTCTime range (1950-2049).
    if (std::strftime(buf, sizeof(buf), "%y%m%d%H%M%SZ", &tm) != 13) return false;
    out = buf;
    return true;
}

std::string extension(const std::string& oid, bool critical, const std::string& value) {
    std::string body = der(0x06, oid);
    if (critical) body += der(0x01, std::string(1, '\xff'));
    body += der(0x04, value);
    return der(0x30, body);
}

bool signCertificate(mbedtls_pk_context& key, const RequiredNames& names, std::string& out,
                     std::time_t now) {
    auto* ec = mbedtls_pk_ec(key);
    if (!ec) return false;
    unsigned char point[65];
    size_t pointLen = 0;
    unsigned char serial[16];
    if (mbedtls_ecp_point_write_binary(&ec->MBEDTLS_PRIVATE(grp), &ec->MBEDTLS_PRIVATE(Q),
                                      MBEDTLS_ECP_PF_UNCOMPRESSED, &pointLen, point, sizeof(point)) ||
        pointLen != sizeof(point) || randomBytes(nullptr, serial, sizeof(serial))) return false;
    // Keep the serial positive and non-zero and emit the minimal INTEGER form.
    serial[0] = static_cast<unsigned char>((serial[0] & 0x7f) | 1);
    size_t serialOff = 0;
    while (serialOff + 1 < sizeof(serial) && serial[serialOff] == 0) ++serialOff;

    const std::string algorithm = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const std::string curve = "\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
                              "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
    const auto name = der(0x30, der(0x31, der(0x30, "\x06\x03\x55\x04\x03" + der(0x0c, "TailRemote"))));

    std::string notBeforeText, notAfterText;
    if (now <= 0 || !encodeTime(now - 3600, notBeforeText) ||
        !encodeTime(now + 397 * 86400, notAfterText)) return false;
    const auto validity = der(0x30, der(0x17, notBeforeText) + der(0x17, notAfterText));
    const auto spki = der(0x30, curve + der(3, std::string(1, '\0') + std::string((char*)point, pointLen)));

    std::string sanValue;
    if (!encodeGeneralNames(names, sanValue)) return false;
    const std::string basicConstraints = extension("\x55\x1d\x13", true, der(0x30, ""));
    const std::string keyUsage = extension("\x55\x1d\x0f", true,
                                           der(0x03, std::string("\x07\x80", 2)));
    const std::string extKeyUsage = extension("\x55\x1d\x25", false,
                                              der(0x30, der(0x06, "\x2b\x06\x01\x05\x05\x07\x03\x01")));
    const std::string subjectAltName = extension("\x55\x1d\x11", false, sanValue);
    const std::string extensions = der(0x30, basicConstraints + keyUsage + extKeyUsage + subjectAltName);
    const std::string tbs = der(0x30, "\xa0\x03\x02\x01\x02" +
                               der(2, std::string(reinterpret_cast<char*>(serial + serialOff),
                                                  sizeof(serial) - serialOff)) +
                               algorithm + name + validity + name + spki + der(0xa3, extensions));
    unsigned char digest[32], signature[MBEDTLS_ECDSA_MAX_LEN];
    size_t signatureLen = 0;
    if (mbedtls_sha256(reinterpret_cast<const unsigned char*>(tbs.data()), tbs.size(), digest, 0) ||
        mbedtls_pk_sign(&key, MBEDTLS_MD_SHA256, digest, sizeof(digest), signature, sizeof(signature),
                        &signatureLen, randomBytes, nullptr)) return false;
    out = der(0x30, tbs + algorithm +
                   der(3, std::string(1, '\0') + std::string(reinterpret_cast<char*>(signature), signatureLen)));
    return true;
}

bool generateKey(mbedtls_pk_context& key, std::string& raw) {
    auto* ec = mbedtls_pk_ec(key);
    unsigned char bytes[32];
    size_t n = 0;
    if (!ec || mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, ec, randomBytes, nullptr) ||
        mbedtls_ecp_write_key_ext(ec, &n, bytes, sizeof(bytes)) || n != sizeof(bytes)) return false;
    raw.assign(reinterpret_cast<char*>(bytes), n);
    SecureZeroMemory(bytes, sizeof(bytes));
    return true;
}

bool parseDigits(const std::string& s, size_t offset, size_t count, int& out) {
    if (offset + count > s.size()) return false;
    int value = 0;
    for (size_t i = 0; i < count; ++i) {
        const unsigned char c = static_cast<unsigned char>(s[offset + i]);
        if (c < '0' || c > '9') return false;
        value = value * 10 + (c - '0');
    }
    out = value;
    return true;
}

bool parseCertTime(unsigned char tag, const unsigned char* value, size_t length, std::time_t& out) {
    const std::string s(reinterpret_cast<const char*>(value), length);
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (tag == 0x17) {
        if (s.size() != 13 || s.back() != 'Z') return false;
        int yy = 0;
        if (!parseDigits(s, 0, 2, yy) || !parseDigits(s, 2, 2, month) ||
            !parseDigits(s, 4, 2, day) || !parseDigits(s, 6, 2, hour) ||
            !parseDigits(s, 8, 2, minute) || !parseDigits(s, 10, 2, second)) return false;
        year = yy >= 50 ? 1900 + yy : 2000 + yy;
    } else if (tag == 0x18) {
        if (s.size() != 15 || s.back() != 'Z') return false;
        if (!parseDigits(s, 0, 4, year) || !parseDigits(s, 4, 2, month) ||
            !parseDigits(s, 6, 2, day) || !parseDigits(s, 8, 2, hour) ||
            !parseDigits(s, 10, 2, minute) || !parseDigits(s, 12, 2, second)) return false;
    } else {
        return false;
    }
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60)
        return false;
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    tm.tm_isdst = 0;
    const __time64_t value64 = _mkgmtime(&tm);
    if (value64 == -1) return false;
    out = static_cast<std::time_t>(value64);
    return true;
}

struct ParsedCert {
    std::time_t notBefore = 0;
    std::time_t notAfter = 0;
    std::vector<std::string> dns;
    std::vector<std::string> ips;
    bool hasSan = false;
};

bool parseExtensions(const unsigned char* value, size_t length, ParsedCert& out) {
    DerReader outer{value, value + length};
    unsigned char tag = 0;
    const unsigned char* seq = nullptr;
    size_t seqLen = 0;
    if (!outer.next(tag, seq, seqLen) || tag != 0x30) return false;
    DerReader list{seq, seq + seqLen};
    for (;;) {
        unsigned char extTag = 0;
        const unsigned char* extVal = nullptr;
        size_t extLen = 0;
        if (!list.next(extTag, extVal, extLen)) break;
        if (extTag != 0x30) continue;
        DerReader fields{extVal, extVal + extLen};
        unsigned char fieldTag = 0;
        const unsigned char* fieldVal = nullptr;
        size_t fieldLen = 0;
        if (!fields.next(fieldTag, fieldVal, fieldLen) || fieldTag != 0x06) return false;
        const std::string oid(reinterpret_cast<const char*>(fieldVal), fieldLen);
        bool critical = false;
        if (!fields.next(fieldTag, fieldVal, fieldLen)) return false;
        if (fieldTag == 0x01) {
            critical = fieldLen > 0 && fieldVal[0] != 0;
            if (!fields.next(fieldTag, fieldVal, fieldLen)) return false;
        }
        (void)critical;
        if (fieldTag != 0x04) return false;
        if (oid != std::string("\x55\x1d\x11", 3)) continue;
        out.hasSan = true;
        DerReader names{fieldVal, fieldVal + fieldLen};
        unsigned char namesTag = 0;
        const unsigned char* namesVal = nullptr;
        size_t namesLen = 0;
        if (!names.next(namesTag, namesVal, namesLen) || namesTag != 0x30) return false;
        DerReader entries{namesVal, namesVal + namesLen};
        for (;;) {
            unsigned char entryTag = 0;
            const unsigned char* entryVal = nullptr;
            size_t entryLen = 0;
            if (!entries.next(entryTag, entryVal, entryLen)) break;
            if (entryTag == 0x82) {
                out.dns.emplace_back(reinterpret_cast<const char*>(entryVal), entryLen);
            } else if (entryTag == 0x87) {
                out.ips.emplace_back(reinterpret_cast<const char*>(entryVal), entryLen);
            }
        }
    }
    return true;
}

bool parseCertificate(const unsigned char* derData, size_t derLen, ParsedCert& out) {
    DerReader outer{derData, derData + derLen};
    unsigned char tag = 0;
    const unsigned char* certVal = nullptr;
    size_t certLen = 0;
    if (!outer.next(tag, certVal, certLen) || tag != 0x30) return false;
    DerReader cert{certVal, certVal + certLen};
    const unsigned char* tbsVal = nullptr;
    size_t tbsLen = 0;
    if (!cert.next(tag, tbsVal, tbsLen) || tag != 0x30) return false;
    DerReader tbs{tbsVal, tbsVal + tbsLen};
    struct Field {
        unsigned char tag;
        const unsigned char* value;
        size_t length;
    };
    std::vector<Field> fields;
    for (;;) {
        Field f{0, nullptr, 0};
        if (!tbs.next(f.tag, f.value, f.length)) break;
        fields.push_back(f);
    }
    // version [0] (optional), serial, signature, issuer, validity, subject, spki, ...
    size_t index = 0;
    if (index < fields.size() && fields[index].tag == 0xa0) ++index;
    if (index + 5 >= fields.size()) return false;
    ++index; // serial
    ++index; // signature AlgorithmIdentifier
    ++index; // issuer
    const Field& validity = fields[index++];
    if (validity.tag != 0x30) return false;
    {
        DerReader times{validity.value, validity.value + validity.length};
        unsigned char timeTag = 0;
        const unsigned char* timeVal = nullptr;
        size_t timeLen = 0;
        if (!times.next(timeTag, timeVal, timeLen) ||
            !parseCertTime(timeTag, timeVal, timeLen, out.notBefore) ||
            !times.next(timeTag, timeVal, timeLen) ||
            !parseCertTime(timeTag, timeVal, timeLen, out.notAfter)) return false;
    }
    ++index; // subject
    ++index; // spki
    for (; index < fields.size(); ++index) {
        if (fields[index].tag != 0xa3) continue;
        if (!parseExtensions(fields[index].value, fields[index].length, out)) return false;
        break;
    }
    return true;
}

bool certificateUsable(const std::string& certDer, const RequiredNames& required,
                       std::time_t now) {
    ParsedCert parsed;
    if (!parseCertificate(reinterpret_cast<const unsigned char*>(certDer.data()), certDer.size(),
                          parsed)) return false;
    if (now <= 0 || parsed.notBefore > now + 300 || parsed.notAfter <= now + 30 * 86400) return false;
    if (!parsed.hasSan) return false;
    auto hasDns = [&](const std::string& want) {
        for (const auto& have : parsed.dns) {
            if (lowerAscii(have) == want) return true;
        }
        return false;
    };
    for (const auto& want : required.dns) {
        if (!hasDns(want)) return false;
    }
    for (const auto& want : required.ips) {
        const std::string bytes = ipBytes(want);
        if (bytes.empty()) return false;
        if (std::find(parsed.ips.begin(), parsed.ips.end(), bytes) == parsed.ips.end()) return false;
    }
    return true;
}

std::string fingerprint(const mbedtls_x509_buf& spki) {
    unsigned char digest[32];
    char result[45];
    DWORD len = sizeof(result);
    if (mbedtls_sha256(spki.p, spki.len, digest, 0) ||
        !CryptBinaryToStringA(digest, sizeof(digest), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              result, &len)) return {};
    std::string key(result, 43);
    for (auto& c : key) {
        if (c == '+') c = '-';
        if (c == '/') c = '_';
    }
    return key;
}
}

struct DirectTls::Identity {
    mbedtls_pk_context key;
    mbedtls_x509_crt cert;
    mbedtls_ssl_config config;
    Identity() {
        mbedtls_pk_init(&key);
        mbedtls_x509_crt_init(&cert);
        mbedtls_ssl_config_init(&config);
    }
    ~Identity() {
        mbedtls_ssl_config_free(&config);
        mbedtls_x509_crt_free(&cert);
        mbedtls_pk_free(&key);
    }
};

DirectTls::DirectTls() = default;
DirectTls::~DirectTls() = default;

std::string DirectTls::load(const std::wstring& path, const DirectTlsNames& names, bool* reissued,
                            std::time_t nowOverride) {
    if (reissued) *reissued = false;
    const std::time_t now = nowOverride > 0 ? nowOverride : std::time(nullptr);
    if (now <= 0) return {};
    auto id = std::make_unique<Identity>();
    auto& [key, cert, config] = *id;
    std::string data;
    struct Wipe { std::string& s; ~Wipe() { if (!s.empty()) SecureZeroMemory(s.data(), s.size()); } } wipe{data};
    if (!settings::readPrivateFile(path, data)) return {};
    const bool existed = !data.empty();

    bool haveKey = false;
    bool haveCert = false;
    std::string keyRaw;
    if (existed && data.size() > 32 && mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0) {
        auto* ec = mbedtls_pk_ec(key);
        if (ec && mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, ec,
                                       reinterpret_cast<const unsigned char*>(data.data()), 32) == 0 &&
            mbedtls_x509_crt_parse_der(&cert, reinterpret_cast<const unsigned char*>(data.data()) + 32,
                                       data.size() - 32) == 0 &&
            mbedtls_pk_check_pair(&cert.pk, &key, randomBytes, nullptr) == 0 &&
            mbedtls_ecp_copy(&ec->MBEDTLS_PRIVATE(Q),
                             &mbedtls_pk_ec(cert.pk)->MBEDTLS_PRIVATE(Q)) == 0) {
            haveKey = true;
            haveCert = true;
            keyRaw = data.substr(0, 32);
        }
    }
    if (!haveKey) {
        mbedtls_pk_free(&key);
        mbedtls_pk_init(&key);
        mbedtls_x509_crt_free(&cert);
        mbedtls_x509_crt_init(&cert);
        if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) ||
            !generateKey(key, keyRaw)) return {};
    }

    const RequiredNames required = normalizeNames(names);
    bool needCert = true;
    if (haveCert) {
        const std::string existingCert(data.data() + 32, data.size() - 32);
        needCert = !certificateUsable(existingCert, required, now);
    }
    std::string next;
    if (needCert) {
        std::string certDer;
        if (!signCertificate(key, required, certDer, now)) return {};
        mbedtls_x509_crt_free(&cert);
        mbedtls_x509_crt_init(&cert);
        if (mbedtls_x509_crt_parse_der(&cert, reinterpret_cast<const unsigned char*>(certDer.data()),
                                       certDer.size())) return {};
        next.reserve(32 + certDer.size());
        next.append(keyRaw);
        next.append(certDer);
        if (!settings::writePrivateFile(path, next)) return {};
        data = next;
        if (reissued) *reissued = true;
    } else if (!existed) {
        return {};
    }

    if (mbedtls_ssl_config_defaults(&config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT)) return {};
    static const int suites[] = {MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0};
    mbedtls_ssl_conf_ciphersuites(&config, suites);
    mbedtls_ssl_conf_min_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_rng(&config, randomBytes, nullptr);
    if (mbedtls_ssl_conf_own_cert(&config, &cert, &key)) return {};
    auto pin = fingerprint(cert.pk_raw);
    if (pin.empty()) return {};
    identity = std::move(id);
    return pin;
}

struct ServerStream::Context : mbedtls_ssl_context {};
ServerStream::~ServerStream() {
    if (ssl) {
        mbedtls_ssl_free(ssl);
        delete ssl;
    }
}
bool ServerStream::handshake(DirectTls& tls) {
    if (!tls.identity) return false;
    ssl = new Context;
    mbedtls_ssl_init(ssl);
    if (mbedtls_ssl_setup(ssl, &tls.identity->config)) return false;
    mbedtls_ssl_set_bio(ssl, &fd,
        [](void* ctx, const unsigned char* p, size_t n) {
            return send(*static_cast<SOCKET*>(ctx), (const char*)p, int(n), 0);
        },
        [](void* ctx, unsigned char* p, size_t n) {
            return recv(*static_cast<SOCKET*>(ctx), (char*)p, int(n), 0);
        }, nullptr);
    return mbedtls_ssl_handshake(ssl) == 0;
}
int ServerStream::read(char* p, int n) {
    return ssl ? mbedtls_ssl_read(ssl, (unsigned char*)p, n) : recv(fd, p, n, 0);
}
int ServerStream::write(const char* p, int n) {
    return ssl ? mbedtls_ssl_write(ssl, (const unsigned char*)p, n) : send(fd, p, n, 0);
}
void ServerStream::closeNotify() {
    if (ssl) mbedtls_ssl_close_notify(ssl);
}
}
