import Darwin
import Foundation
@testable import TailRemote

final class AccessTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ start: Date = Date(timeIntervalSince1970: 1_700_000_000)) {
        current = start
    }

    var now: Date {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    func advance(_ seconds: TimeInterval) {
        lock.lock()
        current = current.addingTimeInterval(seconds)
        lock.unlock()
    }
}

func accessTestUnusedPort() throws -> UInt16 {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    defer { Darwin.close(fd) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = INADDR_ANY
    addr.sin_port = 0
    let bound = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0 else {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    guard Darwin.listen(fd, 4) == 0 else {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let got = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &len)
        }
    }
    guard got == 0 else {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    return UInt16(bigEndian: addr.sin_port)
}

func accessTestTempDirectory(_ prefix: String) throws -> URL {
    let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("TailRemote-\(prefix)-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(
        at: dir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
    )
    return dir
}

func makeTestAccessStore(in root: URL, filename: String = "access.json") -> HostAccessStore {
    HostAccessStore(
        path: root.appendingPathComponent(filename),
        hostName: { "Test Host" }
    )
}

/// Creates an approved device with a known raw cookie token for HTTP tests.
func addTestApprovedDevice(
    to store: HostAccessStore,
    label: String = "Test browser"
) async throws -> (token: String, device: HostAccessDevice) {
    let result = await store.addUnattendedDevice(label: label)
    switch result {
    case .success(let added):
        return (added.token, added.device)
    case .failure(let error):
        throw NSError(domain: "AccessTestSupport", code: error.status, userInfo: [
            NSLocalizedDescriptionKey: error.message
        ])
    }
}

func testDeviceCookie(_ token: String) -> String {
    "tr_device=\(token)"
}
