import Darwin
import Foundation

struct AdminHTTPResponse: Sendable {
    let status: Int
    let headers: [String: String]
    let body: Data
}

enum AdminHTTPError: Error, LocalizedError, Equatable {
    case invalidRequest(String)
    case invalidPath(String)
    case pathTooLong(Int)
    case insecureOverride(String)
    case unavailable
    case permissionDenied
    case timeout
    case protocolError(String)
    case responseTooLarge
    case ioError(Int32)

    var errorDescription: String? {
        switch self {
        case .invalidRequest(let reason):
            return "Invalid admin API request: \(reason)"
        case .invalidPath(let path):
            return "Invalid admin socket path '\(path)'. Use an absolute path without NUL bytes."
        case .pathTooLong(let maximum):
            return "Admin socket path is too long. macOS allows at most \(maximum - 1) UTF-8 bytes including the terminating NUL."
        case .insecureOverride(let reason):
            return "Refusing to connect to the TailRemote admin socket: \(reason)"
        case .unavailable:
            return "TailRemote is not running (its admin socket is unavailable or stale)."
        case .permissionDenied:
            return "Permission denied connecting to the TailRemote admin socket."
        case .timeout:
            return "Timed out waiting for the TailRemote host."
        case .protocolError(let message):
            return "Invalid response from the TailRemote host: \(message)"
        case .responseTooLarge:
            return "The TailRemote host response is too large."
        case .ioError(let code):
            return "Admin socket error: \(adminClientErrnoString(code))."
        }
    }
}

private func adminClientErrnoString(_ code: Int32) -> String {
    String(cString: strerror(code))
}

enum AdminHTTPClient {
    static let maximumHeaderBytes = 32 * 1024
    static let maximumBodyBytes = 16 * 1024 * 1024

    /// Send one HTTP/1.1 request over the Unix admin socket. The caller supplies
    /// the full path (for example `/api/status`). No Origin, local-key, or
    /// loopback Host authority is used; Host is a placeholder for HTTP/1.1.
    static func request(
        method: String,
        path: String,
        body: Data? = nil,
        timeout: TimeInterval = 5,
        socketPath: String = AdminSocketLocation.clientSocketPath(),
        headers: [String: String] = [:],
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> AdminHTTPResponse {
        let requestMethod = method.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !requestMethod.isEmpty,
              requestMethod.utf8.allSatisfy({ ($0 >= 65 && $0 <= 90) || $0 == 45 }) else {
            throw AdminHTTPError.invalidRequest("invalid HTTP method '\(method)'")
        }
        guard path.hasPrefix("/"),
              !path.contains("\r"),
              !path.contains("\n"),
              !path.contains("\0"),
              !path.contains(" ") else {
            throw AdminHTTPError.invalidRequest("invalid request path '\(path)'")
        }
        do {
            try AdminSocketLocation.validate(socketPath: socketPath)
        } catch let error as AdminSocketError {
            switch error {
            case .pathTooLong(let maximum):
                throw AdminHTTPError.pathTooLong(maximum)
            default:
                throw AdminHTTPError.invalidPath(socketPath)
            }
        }
        do {
            try AdminSocketLocation.validateClientOverride(
                socketPath: socketPath,
                environment: environment
            )
        } catch let error as AdminSocketError {
            if case .insecureDirectory(let reason) = error {
                throw AdminHTTPError.insecureOverride(reason)
            }
            throw AdminHTTPError.invalidPath(socketPath)
        }

        var fields: [(String, String)] = [
            ("Host", "localhost"),
            ("Connection", "close"),
            ("Content-Length", String(body?.count ?? 0))
        ]
        if body != nil {
            fields.append(("Content-Type", "application/json"))
        }
        for (name, value) in headers {
            guard !name.isEmpty,
                  !name.contains(":"),
                  !name.contains("\r"),
                  !name.contains("\n"),
                  !value.contains("\r"),
                  !value.contains("\n"),
                  !value.contains("\0") else {
                throw AdminHTTPError.invalidRequest("invalid request header '\(name)'")
            }
            let lowered = name.lowercased()
            fields.removeAll { $0.0.lowercased() == lowered }
            fields.append((name, value))
        }
        var head = "\(requestMethod) \(path) HTTP/1.1\r\n"
        for (name, value) in fields {
            head += "\(name): \(value)\r\n"
        }
        head += "\r\n"
        var payload = Data(head.utf8)
        if let body {
            payload.append(body)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AdminHTTPError.ioError(errno)
        }
        defer { _ = Darwin.close(fd) }

        var noSignal: Int32 = 1
        _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSignal,
            socklen_t(MemoryLayout<Int32>.size)
        )
        if timeout > 0 {
            let seconds = max(0.001, timeout)
            var tv = timeval(
                tv_sec: Int(seconds),
                tv_usec: Int32((seconds - floor(seconds)) * 1_000_000)
            )
            let size = socklen_t(MemoryLayout<timeval>.size)
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, size)
            _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, size)
        }

        let connected = UnixSocketAddress.withSockaddr(path: socketPath) { address, length in
            Darwin.connect(fd, address, length)
        }
        guard connected == 0 else {
            throw mapConnectError(errno)
        }

        try writeAll(fd: fd, data: payload)
        return try readResponse(fd: fd, method: requestMethod)
    }

    private static func mapConnectError(_ code: Int32) -> AdminHTTPError {
        if code == ENOENT || code == ECONNREFUSED || code == ENOTSOCK || code == ENOTDIR {
            return .unavailable
        }
        if code == EACCES || code == EPERM {
            return .permissionDenied
        }
        if code == EAGAIN || code == EWOULDBLOCK {
            return .timeout
        }
        if code == ENAMETOOLONG {
            return .pathTooLong(AdminSocketLocation.maximumPathBytes)
        }
        return .ioError(code)
    }

    private static func mapIOError(_ code: Int32) -> AdminHTTPError {
        if code == EAGAIN || code == EWOULDBLOCK {
            return .timeout
        }
        if code == EACCES || code == EPERM {
            return .permissionDenied
        }
        return .ioError(code)
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let count = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if count < 0 {
                    let code = errno
                    if code == EINTR { continue }
                    throw mapIOError(code)
                }
                if count == 0 {
                    throw AdminHTTPError.ioError(EPIPE)
                }
                sent += count
            }
        }
    }

    private static func readChunk(fd: Int32, maxLength: Int = 65536) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: maxLength)
        while true {
            let count = bytes.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return Darwin.recv(fd, base, raw.count, 0)
            }
            if count < 0 {
                let code = errno
                if code == EINTR { continue }
                throw mapIOError(code)
            }
            if count == 0 { return Data() }
            return Data(bytes[0..<count])
        }
    }

    private static func readResponse(fd: Int32, method: String) throws -> AdminHTTPResponse {
        var buffer = Data()
        let delimiter = Data("\r\n\r\n".utf8)
        var headerRange: Range<Data.Index>?
        while headerRange == nil {
            if let range = buffer.range(of: delimiter) {
                headerRange = range
                break
            }
            if buffer.count > maximumHeaderBytes {
                throw AdminHTTPError.protocolError("response headers are too large")
            }
            let chunk = try readChunk(fd: fd, maxLength: 4096)
            if chunk.isEmpty {
                throw AdminHTTPError.protocolError("connection closed before response headers")
            }
            buffer.append(chunk)
        }
        guard let range = headerRange else {
            throw AdminHTTPError.protocolError("missing response headers")
        }
        let headerEnd = buffer.distance(from: buffer.startIndex, to: range.lowerBound)
        guard headerEnd + 4 <= maximumHeaderBytes else {
            throw AdminHTTPError.protocolError("response headers are too large")
        }
        let headerData = Data(buffer[..<range.lowerBound])
        let remainder = Data(buffer[range.upperBound...])
        guard let headerText = String(data: headerData, encoding: .utf8) else {
            throw AdminHTTPError.protocolError("response headers are not valid UTF-8")
        }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw AdminHTTPError.protocolError("missing status line")
        }
        let statusParts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard statusParts.count >= 2,
              statusParts[0].hasPrefix("HTTP/1."),
              let status = Int(statusParts[1]),
              (100...599).contains(status) else {
            throw AdminHTTPError.protocolError("invalid status line")
        }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else {
                throw AdminHTTPError.protocolError("malformed response header")
            }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else {
                throw AdminHTTPError.protocolError("empty response header name")
            }
            if let previous = headers[name] {
                headers[name] = previous + ", " + value
            } else {
                headers[name] = value
            }
        }

        if method == "HEAD" || status == 204 || status == 304 || (100...199).contains(status) {
            return AdminHTTPResponse(status: status, headers: headers, body: Data())
        }

        let transferEncoding = headers["transfer-encoding"]?.lowercased() ?? ""
        let isChunked = transferEncoding
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .contains("chunked")
        if isChunked {
            let raw = try readToEOF(
                fd: fd,
                initial: remainder,
                limit: maximumBodyBytes + 1024 * 1024
            )
            let body = try decodeChunked(raw, limit: maximumBodyBytes)
            return AdminHTTPResponse(status: status, headers: headers, body: body)
        }

        if let rawLength = headers["content-length"] {
            guard let length = Int(rawLength), length >= 0 else {
                throw AdminHTTPError.protocolError("invalid Content-Length")
            }
            guard length <= maximumBodyBytes else {
                throw AdminHTTPError.responseTooLarge
            }
            var body = remainder
            if body.count > length {
                body = Data(body.prefix(length))
            }
            while body.count < length {
                let chunk = try readChunk(fd: fd, maxLength: min(65536, length - body.count))
                if chunk.isEmpty {
                    throw AdminHTTPError.protocolError("connection closed before the response body was complete")
                }
                body.append(chunk)
            }
            return AdminHTTPResponse(status: status, headers: headers, body: body)
        }

        let body = try readToEOF(fd: fd, initial: remainder, limit: maximumBodyBytes)
        return AdminHTTPResponse(status: status, headers: headers, body: body)
    }

    private static func readToEOF(fd: Int32, initial: Data, limit: Int) throws -> Data {
        var data = initial
        while true {
            if data.count > limit {
                throw AdminHTTPError.responseTooLarge
            }
            let chunk = try readChunk(fd: fd, maxLength: 65536)
            if chunk.isEmpty { break }
            data.append(chunk)
        }
        guard data.count <= limit else {
            throw AdminHTTPError.responseTooLarge
        }
        return data
    }

    private static func decodeChunked(_ raw: Data, limit: Int) throws -> Data {
        let crlf = Data("\r\n".utf8)
        var output = Data()
        var index = raw.startIndex
        while true {
            guard let lineEnd = raw.range(of: crlf, in: index..<raw.endIndex) else {
                throw AdminHTTPError.protocolError("malformed chunked response")
            }
            let lineData = raw[index..<lineEnd.lowerBound]
            guard let line = String(data: lineData, encoding: .utf8) else {
                throw AdminHTTPError.protocolError("malformed chunk size")
            }
            let rawToken = line.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)
                .first.map(String.init) ?? ""
            let token = rawToken.trimmingCharacters(in: .whitespaces)
            guard let size = Int(token, radix: 16), size >= 0 else {
                throw AdminHTTPError.protocolError("invalid chunk size")
            }
            index = lineEnd.upperBound
            if size == 0 {
                while true {
                    guard let trailerEnd = raw.range(of: crlf, in: index..<raw.endIndex) else {
                        throw AdminHTTPError.protocolError("malformed chunked trailer")
                    }
                    let trailer = raw[index..<trailerEnd.lowerBound]
                    index = trailerEnd.upperBound
                    if trailer.isEmpty { break }
                }
                return output
            }
            guard output.count + size <= limit else {
                throw AdminHTTPError.responseTooLarge
            }
            guard raw.distance(from: index, to: raw.endIndex) >= size + 2 else {
                throw AdminHTTPError.protocolError("truncated chunked response")
            }
            let chunkEnd = raw.index(index, offsetBy: size)
            guard raw[chunkEnd] == 13,
                  raw[raw.index(after: chunkEnd)] == 10 else {
                throw AdminHTTPError.protocolError("malformed chunk terminator")
            }
            output.append(raw[index..<chunkEnd])
            index = raw.index(chunkEnd, offsetBy: 2)
        }
    }
}
