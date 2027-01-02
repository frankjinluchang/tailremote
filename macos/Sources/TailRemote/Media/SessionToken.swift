import Foundation
import Security

enum SessionTokenError: Error {
    case randomUnavailable
}

/// Per-session bearer credential. The raw bytes stay in memory and are
/// zeroized when the session is freed; only the hex form is returned once in
/// the offer response.
final class SessionToken: @unchecked Sendable {
    private static let byteCount = 32
    private var bytes: [UInt8]
    private var cleared = false

    init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    static func generate() throws -> SessionToken {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw SessionTokenError.randomUnavailable
        }
        return SessionToken(bytes: bytes)
    }

    var hexString: String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Constant-time comparison over the decoded token bytes. Malformed or
    /// wrong-length candidates never match.
    func matches(_ candidate: String) -> Bool {
        guard !cleared else { return false }
        let utf8 = Array(candidate.utf8)
        guard utf8.count == bytes.count * 2 else { return false }
        var diff: UInt8 = 0
        var valid = true
        for index in 0..<bytes.count {
            let high = Self.nibble(utf8[index * 2])
            let low = Self.nibble(utf8[index * 2 + 1])
            guard let high, let low else {
                valid = false
                continue
            }
            diff |= (high << 4 | low) ^ bytes[index]
        }
        return valid && diff == 0
    }

    func clear() {
        for index in bytes.indices {
            bytes[index] = 0
        }
        cleared = true
    }

    private static func nibble(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x61...0x66: return byte - 0x61 + 10
        default: return nil
        }
    }
}
