import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Fingerprints

enum HostTLSFingerprint {
    static let shortAlphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(_ string: String) -> String {
        sha256Hex(Data(string.utf8))
    }
}

// MARK: - SAN policy

enum HostTLSPolicy {
    static let maxIPAddresses = 16
    static let maxDNSNames = 8

    static func directIPv4Addresses() -> [String] {
        var candidates = ["127.0.0.1"]
        candidates.append(contentsOf: DirectNetwork.interfaces().map(\.address))
        return normalizeIPv4Addresses(candidates)
    }

    static func directDNSNames(
        hostName: String = ProcessInfo.processInfo.hostName,
        tailscaleHostname: String? = nil
    ) -> [String] {
        let base = normalizeDNSName(hostName)
        var candidates = ["localhost"]
        if !base.isEmpty, canonicalIPv4(base) == nil {
            candidates.append(base)
            if base != "localhost", !base.contains("."), !base.hasSuffix(".local") {
                candidates.append(base + ".local")
            }
        }
        if let tailscaleHostname, !tailscaleHostname.isEmpty,
           canonicalIPv4(normalizeDNSName(tailscaleHostname)) == nil {
            candidates.append(tailscaleHostname)
        }
        return normalizeDNSNames(candidates)
    }

    static func normalizeDNSNames(_ raw: [String]) -> [String] {
        var result: [String] = []
        for entry in raw {
            let name = normalizedDNSName(entry)
            guard !name.isEmpty, !result.contains(name) else { continue }
            result.append(name)
            if result.count >= maxDNSNames { break }
        }
        return result
    }

    static func normalizeIPv4Addresses(_ raw: [String]) -> [String] {
        var result: [String] = []
        for entry in raw {
            guard let address = canonicalIPv4(entry), !result.contains(address) else { continue }
            result.append(address)
            if result.count >= maxIPAddresses { break }
        }
        return result
    }

    static func canonicalSANHash(dnsNames: [String], ipAddresses: [String]) -> String {
        let dns = Array(Set(normalizeDNSNames(dnsNames))).sorted()
        let ips = Array(Set(normalizeIPv4Addresses(ipAddresses))).sorted()
        let material = "dns=" + dns.joined(separator: ",") + "\nip=" + ips.joined(separator: ",")
        return HostTLSFingerprint.sha256Hex(material)
    }

    private static func normalizeDNSName(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while value.hasSuffix(".") { value.removeLast() }
        return value
    }

    private static func normalizedDNSName(_ raw: String) -> String {
        let value = normalizeDNSName(raw)
        guard !value.isEmpty, value.utf8.count <= 253 else { return "" }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty,
              labels.allSatisfy({
                  !$0.isEmpty && $0.count <= 63 && $0.first != "-" && $0.last != "-"
              }) else {
            return ""
        }
        for byte in value.utf8 {
            let ok = (byte >= 0x30 && byte <= 0x39)
                || (byte >= 0x61 && byte <= 0x7A)
                || byte == 0x2D
                || byte == 0x2E
            if !ok { return "" }
        }
        return value
    }

    static func canonicalIPv4(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var numbers: [Int] = []
        for part in parts {
            guard !part.isEmpty,
                  part.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                  let value = Int(part), (0...255).contains(value) else {
                return nil
            }
            numbers.append(value)
        }
        return numbers.map(String.init).joined(separator: ".")
    }
}

enum HostTLSIPv4 {
    static func bytes(_ canonical: String) -> [UInt8]? {
        let parts = canonical.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var output: [UInt8] = []
        for part in parts {
            guard let value = Int(part), (0...255).contains(value) else { return nil }
            output.append(UInt8(value))
        }
        return output
    }
}

// MARK: - Minimal DER writer

enum HostTLSASN1 {
    static let booleanTrue = Data([0x01, 0x01, 0xFF])

    static func length(_ count: Int) -> Data {
        guard count >= 0x80 else { return Data([UInt8(count)]) }
        var value = count
        var bytes: [UInt8] = []
        while value > 0 {
            bytes.append(UInt8(value & 0xFF))
            value >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes.reversed())
    }

    static func element(tag: UInt8, _ content: Data) -> Data {
        var result = Data([tag])
        result.append(length(content.count))
        result.append(content)
        return result
    }

    static func sequence(_ parts: [Data]) -> Data {
        var content = Data()
        for part in parts { content.append(part) }
        return element(tag: 0x30, content)
    }

    static func set(_ parts: [Data]) -> Data {
        var content = Data()
        for part in parts { content.append(part) }
        return element(tag: 0x31, content)
    }

    static func integer(_ raw: Data) -> Data {
        var bytes = Array(raw)
        while bytes.count > 1 && bytes.first == 0 {
            bytes.removeFirst()
        }
        if bytes.isEmpty {
            bytes = [0]
        }
        if (bytes[0] & 0x80) != 0 {
            bytes.insert(0, at: 0)
        }
        return element(tag: 0x02, Data(bytes))
    }

    static func oid(_ content: [UInt8]) -> Data {
        element(tag: 0x06, Data(content))
    }

    static func bitString(_ bytes: Data, unusedBits: UInt8 = 0) -> Data {
        var content = Data([unusedBits])
        content.append(bytes)
        return element(tag: 0x03, content)
    }

    static func octetString(_ bytes: Data) -> Data {
        element(tag: 0x04, bytes)
    }

    static func utf8String(_ string: String) -> Data {
        element(tag: 0x0C, Data(string.utf8))
    }

    static func validityTime(_ date: Date) -> Data {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let components = calendar.dateComponents(
            [.year, .month, .day, .hour, .minute, .second],
            from: date
        )
        let year = components.year ?? 1970
        let month = components.month ?? 1
        let day = components.day ?? 1
        let hour = components.hour ?? 0
        let minute = components.minute ?? 0
        let second = components.second ?? 0
        if (1950...2049).contains(year) {
            let text = String(
                format: "%02d%02d%02d%02d%02d%02dZ",
                Int32(year % 100), Int32(month), Int32(day),
                Int32(hour), Int32(minute), Int32(second)
            )
            return element(tag: 0x17, Data(text.utf8))
        }
        let text = String(
            format: "%04d%02d%02d%02d%02d%02dZ",
            Int32(year), Int32(month), Int32(day),
            Int32(hour), Int32(minute), Int32(second)
        )
        return element(tag: 0x18, Data(text.utf8))
    }
}
