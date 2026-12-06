import Foundation

/// Drives tools/e2e-app-harness, which runs a server, an existing client of the account, and the CLI
/// Commands go to its stdin and events come back on its stdout, one JSON object per line
final class Harness: @unchecked Sendable {
    /// Path of the harness binary, from REVAULTER_E2E_HARNESS
    static var binaryPath: String? {
        guard let path = ProcessInfo.processInfo.environment["REVAULTER_E2E_HARNESS"], !path.isEmpty else {
            return nil
        }
        return FileManager.default.isExecutableFile(atPath: path) ? path : nil
    }

    struct Credential: Decodable, Sendable {
        let id: String
        let credentialId: String
        let type: String
        let displayName: String
    }

    /// One event from the harness; fields are set depending on the event
    struct Event: Decodable, Sendable {
        let event: String
        let cmd: String?
        let server: String?
        let userId: String?
        let password: String?
        let anchorFingerprint: String?
        let credentialId: String?
        let payload: String?
        let link: String?
        let code: String?
        let name: String?
        let state: String?
        let codeEmoji: String?
        let status: String?
        let result: [String: String]?
        let verified: Bool?
        let rewrapped: [String]?
        let skipped: [String]?
        let loggedIn: Bool?
        let stale: Bool?
        let credentials: [Credential]?
        let displayName: String?
        let allowedIps: [String]?
        let error: String?
        let errorCode: String?
    }

    enum Failure: Error, CustomStringConvertible {
        case notConfigured
        case timeout(String)
        case exited
        case harnessError(String, code: String)

        var description: String {
            switch self {
            case .notConfigured: "REVAULTER_E2E_HARNESS isn't set to the harness binary"
            case .timeout(let what): "timed out waiting for \(what)"
            case .exited: "the harness exited"
            case .harnessError(let message, let code): "the harness reported an error (\(code)): \(message)"
            }
        }
    }

    private let process: Process
    private let input: FileHandle
    private let events = EventBuffer()
    private var readTask: Task<Void, Never>?

    /// The "ready" event, with the server URL, the user ID, the password, and the anchor fingerprint
    private(set) var ready: Event!

    var server: String { ready.server ?? "" }
    var userID: String { ready.userId ?? "" }
    var anchorFingerprint: String { ready.anchorFingerprint ?? "" }
    /// Credential ID of the harness's own device, which plays the existing client
    var deviceCredentialID: String { ready.credentialId ?? "" }

    private init(process: Process, input: FileHandle) {
        self.process = process
        self.input = input
    }

    // Tests drop the harness when they end, even after a failure, which stops its server
    deinit {
        if process.isRunning {
            process.terminate()
        }
    }

    /// Starts a harness with its own server and user, and waits until it's ready
    static func start(userID: String = "user-e2e", password: String = "") async throws -> Harness {
        guard let path = binaryPath else {
            throw Failure.notConfigured
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["-user-id", userID, "-password", password]
        let stdin = Pipe()
        let stdout = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = FileHandle.standardError
        try process.run()

        let harness = Harness(process: process, input: stdin.fileHandleForWriting)
        let events = harness.events

        // The readability handler runs on a background queue for each chunk, and the stream keeps the events in order
        let (stream, continuation) = AsyncStream<Event>.makeStream()
        let splitter = LineSplitter()
        stdout.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                continuation.finish()
                return
            }
            for line in splitter.append(data) {
                if let event = try? JSONDecoder().decode(Event.self, from: line) {
                    continuation.yield(event)
                }
            }
        }
        harness.readTask = Task.detached {
            for await event in stream {
                await events.push(event)
            }
            await events.close()
        }

        do {
            harness.ready = try await harness.next("ready", timeout: .seconds(60))
        } catch {
            await harness.stop()
            throw error
        }
        return harness
    }

    /// Sends one command
    func send(_ command: [String: String]) throws {
        var line = try JSONSerialization.data(withJSONObject: command, options: [.sortedKeys])
        line.append(UInt8(ascii: "\n"))
        try input.write(contentsOf: line)
    }

    /// Waits for the next event with the given name that matches, failing on any "error" event
    func next(_ name: String, timeout: Duration = .seconds(60), where match: @escaping @Sendable (Event) -> Bool = { _ in true }) async throws -> Event {
        let event = try await events.next(timeout: timeout, description: "harness event \"\(name)\"") { event in
            event.event == "error" || (event.event == name && match(event))
        }
        if event.event == "error" {
            throw Failure.harnessError(event.error ?? "", code: event.errorCode ?? "")
        }
        return event
    }

    /// Waits for the next "error" event, for commands expected to fail
    func nextError(timeout: Duration = .seconds(60)) async throws -> Event {
        try await events.next(timeout: timeout, description: "harness error") { $0.event == "error" }
    }

    /// Sends a request command, and returns its "request" event with the state and the verification code
    func request(_ fields: [String: String]) async throws -> Event {
        var command = fields
        command["cmd"] = "request"
        try send(command)
        return try await next("request")
    }

    /// Waits for the outcome of a request
    func result(of state: String, timeout: Duration = .seconds(90)) async throws -> Event {
        try await next("result", timeout: timeout) { $0.state == state }
    }

    /// Stops the harness and its server
    func stop() async {
        try? send(["cmd": "quit"])
        try? input.close()

        let deadline = ContinuousClock.now + .seconds(20)
        while process.isRunning && ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(100))
        }
        if process.isRunning {
            process.terminate()
        }
        readTask?.cancel()
    }
}

/// Splits the harness's output into lines
private final class LineSplitter: @unchecked Sendable {
    private let lock = NSLock()
    private var pending = Data()

    func append(_ data: Data) -> [Data] {
        lock.withLock {
            pending.append(data)
            var lines: [Data] = []
            while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
                lines.append(Data(pending[pending.startIndex..<newline]))
                pending.removeSubrange(pending.startIndex...newline)
            }
            return lines
        }
    }
}

/// Buffers events until a test waits for them
private actor EventBuffer {
    private struct Waiter {
        let id: UUID
        let match: @Sendable (Harness.Event) -> Bool
        let continuation: CheckedContinuation<Harness.Event, any Error>
    }

    private var buffered: [Harness.Event] = []
    private var waiters: [Waiter] = []
    private var closed = false

    func push(_ event: Harness.Event) {
        if let index = waiters.firstIndex(where: { $0.match(event) }) {
            waiters.remove(at: index).continuation.resume(returning: event)
        } else {
            buffered.append(event)
        }
    }

    func close() {
        closed = true
        for waiter in waiters {
            waiter.continuation.resume(throwing: Harness.Failure.exited)
        }
        waiters.removeAll()
    }

    func next(timeout: Duration, description: String, match: @escaping @Sendable (Harness.Event) -> Bool) async throws -> Harness.Event {
        if let index = buffered.firstIndex(where: match) {
            return buffered.remove(at: index)
        }
        if closed {
            throw Harness.Failure.exited
        }

        let id = UUID()
        return try await withCheckedThrowingContinuation { continuation in
            waiters.append(Waiter(id: id, match: match, continuation: continuation))
            Task {
                try? await Task.sleep(for: timeout)
                self.expire(id, description: description)
            }
        }
    }

    private func expire(_ id: UUID, description: String) {
        if let index = waiters.firstIndex(where: { $0.id == id }) {
            waiters.remove(at: index).continuation.resume(throwing: Harness.Failure.timeout(description))
        }
    }
}
