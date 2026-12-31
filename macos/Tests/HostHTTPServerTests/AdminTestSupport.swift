import Darwin
import Foundation
@testable import TailRemote

enum AdminTestSupport {
    struct Endpoint {
        let url: URL
        let directory: URL
    }

    /// macOS `sun_path` is only 104 bytes, so test sockets use a short /tmp path
    /// instead of the long per-test temporary directory.
    static func makeEndpoint() throws -> Endpoint {
        let token = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(12)).lowercased()
        let directory = URL(fileURLWithPath: "/tmp/tr-uds-\(token)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        guard Darwin.chmod(directory.path, 0o700) == 0 else {
            throw SocketFailure("chmod admin socket directory")
        }
        return Endpoint(
            url: directory.appendingPathComponent("admin.sock"),
            directory: directory
        )
    }

    static func remove(_ endpoint: Endpoint) {
        try? FileManager.default.removeItem(at: endpoint.directory)
    }

    static func request(
        socketURL: URL,
        method: String,
        path: String,
        body: Data? = nil,
        headers: [String: String] = [:]
    ) throws -> WireResponse {
        let response = try AdminHTTPClient.request(
            method: method,
            path: path,
            body: body,
            timeout: 5,
            socketPath: socketURL.path,
            headers: headers
        )
        return WireResponse(status: response.status, headers: response.headers, body: response.body)
    }
}
