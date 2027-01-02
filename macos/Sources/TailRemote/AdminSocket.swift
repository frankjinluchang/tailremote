import Darwin
import Foundation

enum AdminSocketError: Error, LocalizedError, Equatable {
    case invalidPath(String)
    case pathTooLong(Int)
    case insecureDirectory(String)
    case parentMissing(String)
    case lockFailed(String, Int32)
    case alreadyRunning(String)
    case unsafeSocketPath(String)
    case bindFailed(String, Int32)
    case socketFailure(String, Int32)
    case alreadyStarted

    var errorDescription: String? {
        switch self {
        case .invalidPath(let path):
            return "Invalid admin socket path '\(path)'. Use an absolute path without NUL bytes."
        case .pathTooLong(let maximum):
            return "Admin socket path is too long. macOS allows at most \(maximum - 1) UTF-8 bytes including the terminating NUL."
        case .insecureDirectory(let reason):
            return "Admin socket directory is not private: \(reason)"
        case .parentMissing(let path):
            return "Admin socket directory does not exist: \(path)"
        case .lockFailed(let path, let code):
            return "Could not lock admin socket '\(path)': \(adminErrnoString(code))."
        case .alreadyRunning(let path):
            return "Another TailRemote host is already using admin socket '\(path)'."
        case .unsafeSocketPath(let reason):
            return "Refusing to use admin socket path: \(reason)"
        case .bindFailed(let path, let code):
            return "Could not bind admin socket '\(path)': \(adminErrnoString(code))."
        case .socketFailure(let operation, let code):
            return "Admin socket \(operation) failed: \(adminErrnoString(code))."
        case .alreadyStarted:
            return "The admin socket server has already been started."
        }
    }
}

private func adminErrnoString(_ code: Int32) -> String {
    String(cString: strerror(code))
}

enum AdminRoutePolicy {
    /// Exact method + path allowlist for the local admin socket. This is not a
    /// prefix check: a route is admitted only when its decoded path components
    /// match one of the explicit local-admin or local-dual-use endpoints.
    static func allows(method: String, path: String) -> Bool {
        guard let parts = pathComponents(path) else { return false }
        switch method.uppercased() {
        case "GET":
            return parts == ["api", "status"]
                || parts == ["api", "peers"]
                || parts == ["api", "access"]
                || parts == ["api", "direct", "credentials"]
        case "POST":
            if parts == ["api", "direct"]
                || parts == ["api", "update", "check"]
                || parts == ["api", "update", "install"]
                || parts == ["api", "displays"]
                || parts == ["api", "wake"]
                || parts == ["api", "access", "devices"] {
                return true
            }
            if parts == ["api", "access", "denied", "remove"] {
                return true
            }
            if parts.count == 5,
               parts[0] == "api", parts[1] == "access", parts[2] == "pending",
               parts[4] == "approve" || parts[4] == "deny",
               !parts[3].isEmpty {
                return true
            }
            if parts.count == 5,
               parts[0] == "api", parts[1] == "access", parts[2] == "devices",
               parts[4] == "revoke", !parts[3].isEmpty {
                return true
            }
            if parts.count == 4,
               parts[0] == "api", parts[1] == "displays",
               !parts[2].isEmpty, parts[3] == "mode" {
                return true
            }
            return false
        case "DELETE":
            if parts.count == 4,
               parts[0] == "api", parts[1] == "access", parts[2] == "devices",
               !parts[3].isEmpty {
                return true
            }
            if parts.count == 4,
               parts[0] == "api", parts[1] == "direct", parts[2] == "credentials",
               !parts[3].isEmpty {
                return true
            }
            if parts.count == 3,
               parts[0] == "api", parts[1] == "displays", !parts[2].isEmpty {
                return true
            }
            return false
        default:
            return false
        }
    }

    /// Routes that are local-admin-only and must be rejected on every TCP
    /// listener (Serve, web, and Direct), even when a legacy local-key header
    /// is presented.
    static func isAdminOnly(method: String, path: String) -> Bool {
        if path == "/api/access" || path.hasPrefix("/api/access/") { return true }
        if path == "/api/direct" || path.hasPrefix("/api/direct/") { return true }
        if path == "/api/update/check" { return true }
        if method.uppercased() == "POST", path == "/api/update/install" { return true }
        if path == "/api/control-state" || path.hasPrefix("/api/control-state/") { return true }
        return false
    }

    private static func pathComponents(_ path: String) -> [String]? {
        guard path.hasPrefix("/"), !path.isEmpty else { return nil }
        let body = path.dropFirst()
        if body.isEmpty { return [] }
        let parts = body.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty }) else { return nil }
        return parts
    }
}

enum UnixSocketAddress {
    static var maximumPathBytes: Int {
        MemoryLayout.size(ofValue: sockaddr_un().sun_path)
    }

    static func withSockaddr<T>(path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var address = sockaddr_un()
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        address.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: address.sun_path)
        withUnsafeMutablePointer(to: &address.sun_path.0) { pointer in
            path.withCString { cString in
                _ = strncpy(pointer, cString, maxLen - 1)
            }
        }
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketPointer in
                body(socketPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }
}

struct AdminSocketResolution: Sendable {
    let url: URL
    let createDirectoryIfNeeded: Bool
}

enum AdminSocketLocation {
    static let environmentKey = "TAILREMOTE_ADMIN_SOCKET"
    static let legacyKeyName = "local.key"

    static var maximumPathBytes: Int { UnixSocketAddress.maximumPathBytes }

    static func hostSocket(
        port: UInt16,
        settings: URL,
        explicitOverride: URL? = nil,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws -> AdminSocketResolution {
        let path: String
        let createDirectory: Bool
        if let explicitOverride {
            guard explicitOverride.isFileURL else {
                throw AdminSocketError.invalidPath(explicitOverride.absoluteString)
            }
            path = explicitOverride.path
            createDirectory = false
        } else if let raw = environment[environmentKey], !raw.isEmpty {
            path = raw
            createDirectory = false
        } else {
            let directory = settings.deletingLastPathComponent()
            path = directory.appendingPathComponent("admin-\(port).sock").path
            createDirectory = true
        }
        try validate(socketPath: path)
        return AdminSocketResolution(
            url: URL(fileURLWithPath: path),
            createDirectoryIfNeeded: createDirectory
        )
    }

    static func clientSocketPath(
        port: UInt16 = TSAccess.localPort,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
        if let raw = environment[environmentKey], !raw.isEmpty {
            return raw
        }
        return SettingsStore.defaultURL
            .deletingLastPathComponent()
            .appendingPathComponent("admin-\(port).sock")
            .path
    }

    static func validate(socketPath: String) throws {
        guard !socketPath.isEmpty, socketPath.hasPrefix("/"), !socketPath.contains("\0") else {
            throw AdminSocketError.invalidPath(socketPath)
        }
        let maximum = maximumPathBytes
        guard socketPath.utf8.count < maximum else {
            throw AdminSocketError.pathTooLong(maximum)
        }
    }

    /// Validate an explicit `TAILREMOTE_ADMIN_SOCKET` override before a client
    /// connects. Mirrors the host's private-parent check (real directory, owned
    /// by the current user, mode 0700) and also walks every ancestor up to `/`,
    /// failing closed on foreign-owned or group/world-writable directories and
    /// on symlinks owned by another user. Root-owned sticky directories (such
    /// as `/tmp`) and the root-owned system symlinks (`/tmp`, `/var`) are
    /// accepted. Default per-user socket discovery is not affected.
    static func validateClientOverride(
        socketPath: String,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) throws {
        guard let override = environment[environmentKey], !override.isEmpty,
              override == socketPath else {
            return
        }
        guard let components = overrideParentComponents(socketPath) else {
            throw AdminSocketError.insecureDirectory(
                "TAILREMOTE_ADMIN_SOCKET must be an absolute path without relative components, inside a parent directory"
            )
        }
        let uid = geteuid()
        try validateOverrideDirectory(
            "/" + components.joined(separator: "/"),
            uid: uid,
            requirePrivate: true
        )
        var ancestorComponents = components
        while !ancestorComponents.isEmpty {
            ancestorComponents.removeLast()
            let ancestor = ancestorComponents.isEmpty
                ? "/"
                : "/" + ancestorComponents.joined(separator: "/")
            try validateOverrideDirectory(ancestor, uid: uid, requirePrivate: false)
        }
    }

    private static func overrideParentComponents(_ path: String) -> [String]? {
        guard path.hasPrefix("/"), !path.hasSuffix("/") else { return nil }
        let components = path.dropFirst()
            .split(separator: "/", omittingEmptySubsequences: false)
            .map(String.init)
        guard components.count >= 2,
              components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else {
            return nil
        }
        return Array(components.dropLast())
    }

    private static func validateOverrideDirectory(
        _ directory: String,
        uid: uid_t,
        requirePrivate: Bool
    ) throws {
        var info = stat()
        guard Darwin.lstat(directory, &info) == 0 else {
            throw AdminSocketError.insecureDirectory(
                "TAILREMOTE_ADMIN_SOCKET directory '\(directory)' cannot be inspected: \(adminErrnoString(errno))"
            )
        }
        let owner = info.st_uid
        if requirePrivate {
            guard (info.st_mode & S_IFMT) == S_IFDIR else {
                throw AdminSocketError.insecureDirectory(
                    "TAILREMOTE_ADMIN_SOCKET parent '\(directory)' is not a real directory"
                )
            }
            guard owner == uid else {
                throw AdminSocketError.insecureDirectory(
                    "TAILREMOTE_ADMIN_SOCKET parent '\(directory)' is owned by uid \(owner), not \(uid)"
                )
            }
            guard (info.st_mode & 0o777) == 0o700 else {
                throw AdminSocketError.insecureDirectory(
                    "TAILREMOTE_ADMIN_SOCKET parent '\(directory)' has mode \(String(format: "%o", UInt32(info.st_mode & 0o777))); expected 0700"
                )
            }
            return
        }

        let isDirectory = (info.st_mode & S_IFMT) == S_IFDIR
        let isSymlink = (info.st_mode & S_IFMT) == S_IFLNK
        guard isDirectory || isSymlink else {
            throw AdminSocketError.insecureDirectory(
                "TAILREMOTE_ADMIN_SOCKET ancestor '\(directory)' must be a real directory"
            )
        }
        guard owner == uid || owner == 0 else {
            throw AdminSocketError.insecureDirectory(
                "TAILREMOTE_ADMIN_SOCKET ancestor '\(directory)' is owned by uid \(owner)"
            )
        }
        if isSymlink {
            // The current user's own links and root-owned system links
            // (/tmp -> /private/tmp, /var -> /private/var) are trusted; a link
            // owned by another user could redirect the connect path.
            return
        }
        let writable = (info.st_mode & 0o022) != 0
        if writable && !(owner == 0 && (info.st_mode & 0o1000) != 0) {
            throw AdminSocketError.insecureDirectory(
                "TAILREMOTE_ADMIN_SOCKET ancestor '\(directory)' must not be group/world-writable"
            )
        }
    }

    static func removeLegacyLocalKey(inDirectory directory: String) {
        let path = (directory as NSString).appendingPathComponent(legacyKeyName)
        var info = stat()
        guard Darwin.lstat(path, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == geteuid(),
              (info.st_mode & 0o077) == 0 else {
            return
        }
        _ = Darwin.unlink(path)
    }
}

struct AdminSocketIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t
}

@_silgen_name("flock")
private func adminFlock(_ fd: Int32, _ operation: Int32) -> Int32

final class UnixSocketHTTPBackend: HTTPConnectionBackend, @unchecked Sendable {
    private let ioQueue: DispatchQueue
    private let lock = NSLock()
    private var fd: Int32
    let peerHost: String = "unix"
    let peerPort: UInt16 = 0
    let isLoopback: Bool = true
    let channel: HTTPChannel = .adminSocket
    let peerUID: uid_t?

    init(fd: Int32, peerUID: uid_t?, ioQueue: DispatchQueue) {
        self.fd = fd
        self.peerUID = peerUID
        self.ioQueue = ioQueue
    }

    deinit {
        close()
    }

    func receive(maxLength: Int, completion: @escaping @Sendable (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let fd = self.fd
        lock.unlock()
        ioQueue.async {
            guard fd >= 0 else {
                completion(nil, true, nil)
                return
            }
            guard maxLength > 0 else {
                completion(Data(), false, nil)
                return
            }
            var buffer = [UInt8](repeating: 0, count: maxLength)
            while true {
                let count = buffer.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return 0 }
                    return Darwin.recv(fd, base, raw.count, 0)
                }
                if count < 0 {
                    if errno == EINTR { continue }
                    let code = errno
                    completion(nil, true, NSError(domain: NSPOSIXErrorDomain, code: Int(code)))
                    return
                }
                if count == 0 {
                    completion(nil, true, nil)
                    return
                }
                completion(Data(buffer[0..<count]), false, nil)
                return
            }
        }
    }

    func send(_ data: Data?, finalMessage: Bool, completion: @escaping @Sendable (Error?) -> Void) {
        lock.lock()
        let fd = self.fd
        lock.unlock()
        ioQueue.async {
            guard fd >= 0 else {
                completion(NSError(domain: NSPOSIXErrorDomain, code: Int(EBADF)))
                return
            }
            if let data, !data.isEmpty {
                let result: Int32 = data.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return 0 }
                    var sent = 0
                    while sent < raw.count {
                        let count = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                        if count < 0 {
                            if errno == EINTR { continue }
                            return -1
                        }
                        if count == 0 { return -1 }
                        sent += count
                    }
                    return 0
                }
                if result != 0 {
                    let code = errno
                    completion(NSError(domain: NSPOSIXErrorDomain, code: Int(code)))
                    return
                }
            }
            if finalMessage {
                _ = Darwin.shutdown(fd, SHUT_WR)
            }
            completion(nil)
        }
    }

    func cancel() {
        lock.lock()
        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
        }
        lock.unlock()
    }

    func close() {
        lock.lock()
        let descriptor = fd
        fd = -1
        if descriptor >= 0 {
            _ = Darwin.shutdown(descriptor, SHUT_RDWR)
            _ = Darwin.close(descriptor)
        }
        lock.unlock()
    }
}

final class UnixAdminServer: @unchecked Sendable {
    typealias Handler = @Sendable (HTTPRequest) async -> HostResponse

    private struct ActiveConnection {
        let backend: UnixSocketHTTPBackend
        let task: Task<Void, Never>
    }

    private enum StopStartState {
        case finished
        case waitForStop
        case proceed
    }

    private let path: String
    private let createPrivateDirectory: Bool
    private let expectedPeerUID: uid_t
    private let timeout: TimeInterval
    private let maxConnections: Int
    private let pacer: HTTPTransferPacer
    private let lock = NSLock()
    private let ioQueue = DispatchQueue(
        label: "com.reddawn.tailremote.admin.io",
        qos: .userInitiated,
        attributes: .concurrent
    )
    private let timerQueue = DispatchQueue(
        label: "com.reddawn.tailremote.admin.timer",
        qos: .userInitiated
    )
    private let acceptCancelGroup = DispatchGroup()

    private var listenerFD: Int32 = -1
    private var lockFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var socketIdentity: AdminSocketIdentity?
    private var active: [UUID: ActiveConnection] = [:]
    private var stateStarted = false
    private var stopping = false
    private var stopInProgress = false
    private var fullyStopped = false
    private var stopWaiters: [CheckedContinuation<Void, Never>] = []

    init(
        path: String,
        createPrivateDirectory: Bool = false,
        expectedPeerUID: uid_t = geteuid(),
        timeout: TimeInterval = 300,
        maxConnections: Int = 32,
        pacer: HTTPTransferPacer = .shared
    ) {
        self.path = path
        self.createPrivateDirectory = createPrivateDirectory
        self.expectedPeerUID = expectedPeerUID
        self.timeout = timeout
        self.maxConnections = max(1, maxConnections)
        self.pacer = pacer
    }

    deinit {
        source?.cancel()
        if listenerFD >= 0 { _ = Darwin.close(listenerFD) }
        if let identity = socketIdentity {
            Self.unlinkSocketIfIdentityMatches(path: path, identity: identity)
        }
        if lockFD >= 0 { Self.releaseLockFile(lockFD) }
    }

    func start(handler: @escaping Handler) throws {
        lock.lock()
        let alreadyUsed = stateStarted || fullyStopped
        if !alreadyUsed {
            stateStarted = true
        }
        lock.unlock()
        if alreadyUsed { throw AdminSocketError.alreadyStarted }

        var acquiredLock: Int32 = -1
        var listener: Int32 = -1
        var identity: AdminSocketIdentity?
        var bound = false
        do {
            try AdminSocketLocation.validate(socketPath: path)
            let directory = (path as NSString).deletingLastPathComponent
            try Self.ensureDirectory(directory, createIfNeeded: createPrivateDirectory)
            acquiredLock = try Self.acquireLockFile(forSocketPath: path)
            let prepared = try Self.makeListeningSocket(path: path)
            listener = prepared.fd
            identity = prepared.identity
            bound = true

            let queue = DispatchQueue(label: "com.reddawn.tailremote.admin.accept", qos: .userInitiated)
            let readSource = DispatchSource.makeReadSource(fileDescriptor: listener, queue: queue)
            readSource.setEventHandler { [weak self] in
                self?.acceptAvailable(handler: handler)
            }
            readSource.setCancelHandler { [weak self] in
                self?.acceptCancelGroup.leave()
            }

            lock.lock()
            if stopping {
                lock.unlock()
                throw CancellationError()
            }
            self.listenerFD = listener
            self.lockFD = acquiredLock
            self.socketIdentity = identity
            self.source = readSource
            self.acceptCancelGroup.enter()
            lock.unlock()

            listener = -1
            acquiredLock = -1
            readSource.resume()
        } catch {
            if bound {
                if let identity {
                    Self.unlinkSocketIfIdentityMatches(path: path, identity: identity)
                } else {
                    Self.unlinkSocketIfOwned(path: path)
                }
            }
            if listener >= 0 { _ = Darwin.close(listener) }
            if acquiredLock >= 0 { Self.releaseLockFile(acquiredLock) }
            lock.lock()
            if !fullyStopped {
                stopping = true
                fullyStopped = true
                let waiters = stopWaiters
                stopWaiters.removeAll()
                lock.unlock()
                for waiter in waiters { waiter.resume() }
            } else {
                lock.unlock()
            }
            throw error
        }
    }

    func stop() async {
        let (startState, currentSource): (StopStartState, DispatchSourceRead?) = withStateLock { () -> (StopStartState, DispatchSourceRead?) in
            if fullyStopped { return (.finished, nil) }
            if stopInProgress { return (.waitForStop, nil) }
            if !stateStarted {
                stopping = true
                fullyStopped = true
                return (.finished, nil)
            }
            stopInProgress = true
            stopping = true
            return (.proceed, source)
        }
        switch startState {
        case .finished:
            return
        case .waitForStop:
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let resumeNow: Bool = withStateLock {
                    if fullyStopped {
                        return true
                    }
                    stopWaiters.append(continuation)
                    return false
                }
                if resumeNow {
                    continuation.resume()
                }
            }
            return
        case .proceed:
            break
        }

        if let currentSource {
            currentSource.cancel()
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                acceptCancelGroup.notify(queue: DispatchQueue.global(qos: .userInitiated)) {
                    continuation.resume()
                }
            }
        }

        let (listener, heldLock, identity): (Int32, Int32, AdminSocketIdentity?) = withStateLock { () -> (Int32, Int32, AdminSocketIdentity?) in
            let listener = listenerFD
            listenerFD = -1
            source = nil
            let heldLock = lockFD
            lockFD = -1
            let identity = socketIdentity
            socketIdentity = nil
            return (listener, heldLock, identity)
        }

        if listener >= 0 { _ = Darwin.close(listener) }
        if let identity {
            Self.unlinkSocketIfIdentityMatches(path: path, identity: identity)
        }
        if heldLock >= 0 { Self.releaseLockFile(heldLock) }

        let connections = withStateLock { Array(active.values) }
        for connection in connections {
            connection.backend.cancel()
            connection.task.cancel()
        }
        for connection in connections {
            await connection.task.value
        }

        let (remaining, waiters): ([ActiveConnection], [CheckedContinuation<Void, Never>]) = withStateLock { () -> ([ActiveConnection], [CheckedContinuation<Void, Never>]) in
            let remaining = Array(active.values)
            active.removeAll()
            fullyStopped = true
            stopInProgress = false
            let waiters = stopWaiters
            stopWaiters.removeAll()
            return (remaining, waiters)
        }
        for connection in remaining {
            connection.backend.close()
            connection.task.cancel()
        }
        for waiter in waiters { waiter.resume() }
    }

    /// Runs `body` while holding the state lock. Kept synchronous so async
    /// callers use scoped locking instead of `NSLock.lock()`/`unlock()` pairs.
    private func withStateLock<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }

    // MARK: - Accept loop

    private func acceptAvailable(handler: @escaping Handler) {
        while true {
            lock.lock()
            let isStopping = stopping
            let listener = listenerFD
            lock.unlock()
            if isStopping || listener < 0 { return }

            let clientFD = Darwin.accept(listener, nil, nil)
            if clientFD < 0 {
                let code = errno
                if code == EINTR { continue }
                if code == EAGAIN || code == EWOULDBLOCK { return }
                return
            }
            if !Self.configureAcceptedSocket(clientFD) {
                _ = Darwin.close(clientFD)
                continue
            }
            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(clientFD, &peerUID, &peerGID) == 0,
                  peerUID == expectedPeerUID else {
                _ = Darwin.close(clientFD)
                continue
            }
            if !registerConnection(clientFD: clientFD, peerUID: peerUID, handler: handler) {
                _ = Darwin.close(clientFD)
            }
        }
    }

    private func registerConnection(clientFD: Int32, peerUID: uid_t, handler: @escaping Handler) -> Bool {
        lock.lock()
        if stopping || active.count >= maxConnections {
            lock.unlock()
            return false
        }
        let backend = UnixSocketHTTPBackend(fd: clientFD, peerUID: peerUID, ioQueue: ioQueue)
        let id = UUID()
        let timerQueue = self.timerQueue
        let timeout = self.timeout
        let pacer = self.pacer
        let task = Task { [weak self, backend] in
            await TailHTTPConnection(
                backend: backend,
                queue: timerQueue,
                timeout: timeout,
                pacer: pacer
            ).serve(handler)
            self?.connectionFinished(id)
        }
        active[id] = ActiveConnection(backend: backend, task: task)
        lock.unlock()
        return true
    }

    private func connectionFinished(_ id: UUID) {
        lock.lock()
        let connection = active.removeValue(forKey: id)
        lock.unlock()
        connection?.backend.close()
    }

    // MARK: - Socket setup / teardown

    private static func ensureDirectory(_ directory: String, createIfNeeded: Bool) throws {
        guard !directory.isEmpty, directory.hasPrefix("/") else {
            throw AdminSocketError.invalidPath(directory)
        }
        let uid = geteuid()
        if createIfNeeded {
            do {
                try FileManager.default.createDirectory(
                    at: URL(fileURLWithPath: directory, isDirectory: true),
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                throw AdminSocketError.insecureDirectory(
                    "could not create '\(directory)': \(error.localizedDescription)"
                )
            }
            var info = stat()
            guard Darwin.lstat(directory, &info) == 0,
                  (info.st_mode & S_IFMT) == S_IFDIR else {
                throw AdminSocketError.insecureDirectory("'\(directory)' is not a real directory")
            }
            guard info.st_uid == uid else {
                throw AdminSocketError.insecureDirectory(
                    "'\(directory)' is owned by uid \(info.st_uid), not \(uid)"
                )
            }
            if (info.st_mode & 0o777) != 0o700 {
                guard Darwin.chmod(directory, 0o700) == 0 else {
                    throw AdminSocketError.insecureDirectory(
                        "could not set '\(directory)' to 0700: \(adminErrnoString(errno))"
                    )
                }
                guard Darwin.lstat(directory, &info) == 0,
                      (info.st_mode & S_IFMT) == S_IFDIR,
                      info.st_uid == uid,
                      (info.st_mode & 0o777) == 0o700 else {
                    throw AdminSocketError.insecureDirectory("'\(directory)' changed while securing it")
                }
            }
            return
        }

        var info = stat()
        guard Darwin.lstat(directory, &info) == 0 else {
            let code = errno
            if code == ENOENT {
                throw AdminSocketError.parentMissing(directory)
            }
            throw AdminSocketError.insecureDirectory(
                "could not inspect '\(directory)': \(adminErrnoString(code))"
            )
        }
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            throw AdminSocketError.insecureDirectory("'\(directory)' is not a real directory")
        }
        guard info.st_uid == uid else {
            throw AdminSocketError.insecureDirectory(
                "'\(directory)' is owned by uid \(info.st_uid), not \(uid)"
            )
        }
        let mode = info.st_mode & 0o777
        guard mode == 0o700 else {
            throw AdminSocketError.insecureDirectory(
                "'\(directory)' has mode \(String(format: "%o", UInt32(mode))); expected 0700"
            )
        }
    }

    private static func lockPath(forSocketPath path: String) -> String {
        if path.hasSuffix(".sock") {
            return String(path.dropLast(5)) + ".lock"
        }
        return path + ".lock"
    }

    private static func acquireLockFile(forSocketPath path: String) throws -> Int32 {
        let lockPath = lockPath(forSocketPath: path)
        let fd = Darwin.open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            let code = errno
            if code == ELOOP {
                throw AdminSocketError.unsafeSocketPath("lock file '\(lockPath)' is a symbolic link")
            }
            throw AdminSocketError.lockFailed(lockPath, code)
        }
        var info = stat()
        guard Darwin.fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == geteuid() else {
            let code = errno
            _ = Darwin.close(fd)
            throw AdminSocketError.unsafeSocketPath(
                "lock file '\(lockPath)' is not an owned regular file\(code == 0 ? "" : ": \(adminErrnoString(code))")"
            )
        }
        _ = Darwin.fchmod(fd, 0o600)
        while true {
            if adminFlock(fd, LOCK_EX | LOCK_NB) == 0 {
                return fd
            }
            let code = errno
            if code == EINTR { continue }
            _ = Darwin.close(fd)
            if code == EWOULDBLOCK {
                throw AdminSocketError.alreadyRunning(path)
            }
            throw AdminSocketError.lockFailed(lockPath, code)
        }
    }

    private static func releaseLockFile(_ fd: Int32) {
        _ = adminFlock(fd, LOCK_UN)
        _ = Darwin.close(fd)
    }

    private static func configureAcceptedSocket(_ fd: Int32) -> Bool {
        var noSignal: Int32 = 1
        guard setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSignal,
            socklen_t(MemoryLayout<Int32>.size)
        ) == 0 else {
            return false
        }
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0 else { return false }
        guard fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0 else { return false }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        return true
    }

    private static func preparePathForBind(_ path: String) throws {
        var info = stat()
        if Darwin.lstat(path, &info) != 0 {
            if errno == ENOENT { return }
            throw AdminSocketError.unsafeSocketPath(
                "could not inspect '\(path)': \(adminErrnoString(errno))"
            )
        }
        guard (info.st_mode & S_IFMT) == S_IFSOCK else {
            let kind = (info.st_mode & S_IFMT) == S_IFLNK ? "a symbolic link" : "not a Unix domain socket"
            throw AdminSocketError.unsafeSocketPath("'\(path)' exists and is \(kind)")
        }
        guard info.st_uid == geteuid() else {
            throw AdminSocketError.unsafeSocketPath(
                "'\(path)' is owned by uid \(info.st_uid), not \(geteuid())"
            )
        }

        let probe = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probe >= 0 else {
            throw AdminSocketError.socketFailure("socket()", errno)
        }
        defer { _ = Darwin.close(probe) }
        _ = fcntl(probe, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(probe, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(probe, F_SETFL, flags | O_NONBLOCK)
        }
        let connected = UnixSocketAddress.withSockaddr(path: path) { address, length in
            Darwin.connect(probe, address, length)
        }
        if connected == 0 {
            throw AdminSocketError.alreadyRunning(path)
        }
        let code = errno
        if code == EINPROGRESS || code == EAGAIN || code == EWOULDBLOCK {
            throw AdminSocketError.alreadyRunning(path)
        }
        if code == ECONNREFUSED {
            var current = stat()
            guard Darwin.lstat(path, &current) == 0,
                  (current.st_mode & S_IFMT) == S_IFSOCK,
                  current.st_uid == geteuid(),
                  current.st_dev == info.st_dev,
                  current.st_ino == info.st_ino else {
                throw AdminSocketError.unsafeSocketPath(
                    "'\(path)' changed while checking for a stale socket"
                )
            }
            guard Darwin.unlink(path) == 0 else {
                throw AdminSocketError.unsafeSocketPath(
                    "could not remove stale socket '\(path)': \(adminErrnoString(errno))"
                )
            }
            return
        }
        if code == ENOENT { return }
        throw AdminSocketError.unsafeSocketPath(
            "could not probe existing socket '\(path)': \(adminErrnoString(code))"
        )
    }

    private static func makeListeningSocket(path: String) throws -> (fd: Int32, identity: AdminSocketIdentity) {
        try preparePathForBind(path)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AdminSocketError.socketFailure("socket()", errno)
        }
        var didBind = false
        do {
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }
            let bound = UnixSocketAddress.withSockaddr(path: path) { address, length in
                Darwin.bind(fd, address, length)
            }
            guard bound == 0 else {
                let code = errno
                if code == EADDRINUSE {
                    throw AdminSocketError.alreadyRunning(path)
                }
                throw AdminSocketError.bindFailed(path, code)
            }
            didBind = true
            guard Darwin.chmod(path, 0o600) == 0 else {
                throw AdminSocketError.unsafeSocketPath(
                    "could not set socket permissions: \(adminErrnoString(errno))"
                )
            }
            var info = stat()
            guard Darwin.lstat(path, &info) == 0,
                  (info.st_mode & S_IFMT) == S_IFSOCK,
                  info.st_uid == geteuid(),
                  (info.st_mode & 0o777) == 0o600 else {
                throw AdminSocketError.unsafeSocketPath(
                    "socket '\(path)' is not an owned 0600 Unix domain socket after bind"
                )
            }
            guard Darwin.listen(fd, 32) == 0 else {
                throw AdminSocketError.socketFailure("listen()", errno)
            }
            let identity = AdminSocketIdentity(device: info.st_dev, inode: info.st_ino)
            return (fd: fd, identity: identity)
        } catch {
            if didBind {
                Self.unlinkSocketIfOwned(path: path)
            }
            _ = Darwin.close(fd)
            throw error
        }
    }

    private static func unlinkSocketIfOwned(path: String) {
        var info = stat()
        guard Darwin.lstat(path, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFSOCK,
              info.st_uid == geteuid() else {
            return
        }
        _ = Darwin.unlink(path)
    }

    private static func unlinkSocketIfIdentityMatches(path: String, identity: AdminSocketIdentity) {
        var info = stat()
        guard Darwin.lstat(path, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFSOCK,
              info.st_uid == geteuid(),
              info.st_dev == identity.device,
              info.st_ino == identity.inode else {
            return
        }
        _ = Darwin.unlink(path)
    }
}
