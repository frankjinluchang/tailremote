import Darwin
import Foundation

/// Tailnet address validation used by trusted-Serve request validation.
enum HostAccessSelfSource {
    static func isTailnetIP(_ raw: String) -> Bool {
        guard let normalized = normalizedIP(raw) else { return false }
        let bytes = normalized.bytes
        if normalized.family == AF_INET {
            return bytes.count == 4 && bytes[0] == 100 && (bytes[1] & 0xC0) == 64
        }
        guard normalized.family == AF_INET6, bytes.count == 16 else { return false }
        return bytes[0] == 0xfd && bytes[1] == 0x7a && bytes[2] == 0x11 &&
            bytes[3] == 0x5c && bytes[4] == 0xa1 && bytes[5] == 0xe0
    }

    private static func normalizedIP(_ raw: String) -> (family: Int32, bytes: [UInt8])? {
        let value = DirectNetwork.normalizeMappedIPv4(raw)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }
        var v4 = in_addr()
        if inet_pton(AF_INET, value, &v4) == 1 {
            let bytes = withUnsafeBytes(of: &v4) { Array($0) }
            return (AF_INET, bytes)
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, value, &v6) == 1 {
            let bytes = withUnsafeBytes(of: &v6) { Array($0) }
            return (AF_INET6, bytes)
        }
        return nil
    }
}
