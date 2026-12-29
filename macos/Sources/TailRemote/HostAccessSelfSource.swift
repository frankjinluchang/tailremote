import Darwin
import Foundation

enum HostAccessSelfSourceStatus: Equatable, Sendable {
    case selfSource
    case remote
    case unverified
}

/// Fail-closed self-source classification for Tailscale Serve requests.
///
/// Own IPs are the cached Tailscale self addresses union live interface
/// enumeration filtered to the Tailscale ranges. Live enumeration is always
/// required: a cached address list alone cannot prove that a caller is not
/// this node, and an unavailable/empty/overflowed set rejects the request.
enum HostAccessSelfSource {
    static let maxSelfIPs = 32

    static func liveInterfaceIPs() -> [String]? {
        var pointer: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&pointer) == 0, let first = pointer else { return nil }
        defer { freeifaddrs(first) }
        var result: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let addr = current.pointee.ifa_addr else { continue }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(
                addr,
                socklen_t(addr.pointee.sa_len),
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            ) == 0 else { continue }
            let value = String(cString: hostBuffer)
            if !value.isEmpty { result.append(value) }
        }
        return result
    }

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

    static func classify(
        callerIP: String?,
        cachedSelfIPs: [String],
        liveSelfIPs: [String]?
    ) -> HostAccessSelfSourceStatus {
        guard let callerIP,
              let callerKey = canonicalKey(callerIP),
              isTailnetIP(callerIP) else {
            return .unverified
        }
        guard let selfKeys = collectKeys(cached: cachedSelfIPs, live: liveSelfIPs) else {
            return .unverified
        }
        return selfKeys.contains(callerKey) ? .selfSource : .remote
    }

    static func collectKeys(cached: [String], live: [String]?) -> Set<String>? {
        guard let live else { return nil }
        var keys = Set<String>()
        for raw in cached + live {
            guard isTailnetIP(raw), let key = canonicalKey(raw) else { continue }
            keys.insert(key)
            if keys.count > maxSelfIPs { return nil }
        }
        guard !keys.isEmpty else { return nil }
        return keys
    }

    static func canonicalKey(_ raw: String) -> String? {
        guard let normalized = normalizedIP(raw) else { return nil }
        return "\(normalized.family):\(HostAccessCrypto.hexString(normalized.bytes))"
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

    /// Validate the Serve origin embedded in the enrollment CSP and form
    /// action: a bare https:// authority with no path, query, fragment,
    /// quotes, whitespace, or userinfo.
    static func validServeOrigin(_ raw: String?) -> String? {
        guard let raw, raw.hasPrefix("https://") else { return nil }
        let authority = raw.dropFirst("https://".count)
        guard !authority.isEmpty, authority.utf8.count < 320 else { return nil }
        for scalar in authority.unicodeScalars {
            let value = scalar.value
            let alnum = (value >= 0x30 && value <= 0x39) ||
                (value >= 0x41 && value <= 0x5A) ||
                (value >= 0x61 && value <= 0x7A)
            let allowed = alnum || value == 0x2E || value == 0x2D || value == 0x3A ||
                value == 0x5B || value == 0x5D
            if !allowed { return nil }
        }
        return raw
    }

    /// Only the exact secret-free loopback enrollment page URL may be opened
    /// by the Hub or CLI.
    static func validLoopbackEnrollURL(_ raw: String) -> URL? {
        guard let url = URL(string: raw),
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme == "http",
              components.host == "127.0.0.1",
              let port = components.port,
              (1...65535).contains(port),
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil,
              components.path == "/enroll" else {
            return nil
        }
        return url
    }
}
