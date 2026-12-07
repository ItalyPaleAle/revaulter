import Foundation
internal import Revaulter

/// Runs the Go core's HTTP requests on URLSession, so they use the system's proxy settings and post-quantum TLS
/// It never follows redirects, keeps nothing on disk, caps responses at 4 MiB and stream lines at 1 MiB, and honors Cancel even before a request starts
final class URLSessionTransport: NSObject, MobileTransportProtocol, @unchecked Sendable {
    static let maxResponseSize = 4 << 20
    static let maxLineSize = 1 << 20
    // A Cancel for a request that hasn't started yet is remembered this long
    private static let earlyCancelLifetime: TimeInterval = 120

    private let lock = NSLock()
    private var session: URLSession!
    private var byID: [Int64: TaskState] = [:]
    private var byTask: [Int: TaskState] = [:]
    private var earlyCancels: [Int64: Date] = [:]

    init(configuration: URLSessionConfiguration = URLSessionTransport.defaultConfiguration()) {
        super.init()
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = 1
        queue.name = "revaulter.transport"
        session = URLSession(configuration: configuration, delegate: self, delegateQueue: queue)
    }

    static func defaultConfiguration() -> URLSessionConfiguration {
        // Ephemeral sessions keep no cookies, cache, or credentials on disk
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        // The Go core sets its own deadlines, including 5-minute long polls, so these only catch dead connections
        configuration.timeoutIntervalForRequest = 400
        configuration.timeoutIntervalForResource = 7 * 24 * 60 * 60
        configuration.waitsForConnectivity = false
        return configuration
    }

    func `do`(_ request: MobileHTTPRequest?) throws -> MobileHTTPResponse {
        try perform(request, lineHandler: nil)
    }

    func stream(_ request: MobileHTTPRequest?, handler: (any MobileLineHandlerProtocol)?) throws -> MobileHTTPResponse {
        guard let handler else {
            throw TransportError.invalidRequest
        }
        return try perform(request, lineHandler: handler)
    }

    func cancel(_ requestID: Int64) {
        let task: URLSessionTask? = lock.withLock {
            if let state = byID[requestID] {
                state.canceled = true
                return state.task
            }
            pruneEarlyCancelsLocked()
            earlyCancels[requestID] = Date()
            return nil
        }
        task?.cancel()
    }

    private func perform(_ request: MobileHTTPRequest?, lineHandler: (any MobileLineHandlerProtocol)?) throws -> MobileHTTPResponse {
        guard let request else {
            throw TransportError.invalidRequest
        }
        let urlRequest = try Self.urlRequest(for: request)
        let task = session.dataTask(with: urlRequest)
        let state = TaskState(id: request.id_, task: task, lineHandler: lineHandler)

        let canceledEarly = lock.withLock {
            if earlyCancels.removeValue(forKey: state.id) != nil {
                return true
            }
            byID[state.id] = state
            byTask[task.taskIdentifier] = state
            return false
        }
        if canceledEarly {
            throw URLError(.cancelled)
        }

        task.resume()
        state.done.wait()

        lock.withLock {
            byID[state.id] = nil
            byTask[task.taskIdentifier] = nil
        }
        return try state.result()
    }

    private func state(for task: URLSessionTask) -> TaskState? {
        lock.withLock { byTask[task.taskIdentifier] }
    }

    private func pruneEarlyCancelsLocked() {
        let cutoff = Date().addingTimeInterval(-Self.earlyCancelLifetime)
        earlyCancels = earlyCancels.filter { $0.value > cutoff }
    }

    static func urlRequest(for request: MobileHTTPRequest) throws -> URLRequest {
        guard let url = URL(string: request.url), let scheme = url.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            throw TransportError.invalidRequest
        }

        var urlRequest = URLRequest(url: url)
        urlRequest.httpMethod = request.method
        urlRequest.httpShouldHandleCookies = false
        if let body = request.body, !body.isEmpty {
            urlRequest.httpBody = body
        }

        if !request.headersJSON.isEmpty {
            let headers: [String: String]
            do {
                headers = try JSONDecoder().decode([String: String].self, from: Data(request.headersJSON.utf8))
            } catch {
                throw TransportError.invalidRequest
            }
            for (name, value) in headers {
                urlRequest.setValue(value, forHTTPHeaderField: name)
            }
        }
        return urlRequest
    }

    static func headersJSON(_ response: HTTPURLResponse) -> String {
        var headers: [String: String] = [:]
        for (name, value) in response.allHeaderFields {
            if let name = name as? String {
                headers[name] = "\(value)"
            }
        }
        guard let data = try? JSONEncoder().encode(headers) else {
            return "{}"
        }
        return String(decoding: data, as: UTF8.self)
    }
}

extension URLSessionTransport: URLSessionDataDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        // Return the 3xx response itself, so a bearer token never follows a redirect
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        guard let state = state(for: dataTask) else {
            completionHandler(.cancel)
            return
        }
        // A second response, as multipart/x-mixed-replace sends, would change how the body is handled while it's being read
        guard let response = response as? HTTPURLResponse, state.setResponse(response) else {
            state.fail(TransportError.invalidResponse)
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let state = state(for: dataTask) else {
            return
        }
        if state.isStreaming {
            // Deliver streamed lines on the request's own serial queue so a slow or re-entrant handler never stalls other requests
            state.streamQueue.async {
                guard !state.hasFailed else {
                    return
                }
                if !state.appendStreamData(data) {
                    dataTask.cancel()
                }
            }
        } else {
            guard !state.hasFailed else {
                return
            }
            if !state.appendBody(data) {
                dataTask.cancel()
            }
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        guard let state = state(for: task) else {
            return
        }
        let wasCanceled = lock.withLock { state.canceled }
        if state.isStreaming {
            state.streamQueue.async {
                if let error, !state.hasFailed {
                    state.fail(wasCanceled ? URLError(.cancelled) : error)
                }
                if !state.hasFailed {
                    _ = state.flushLastLine()
                }
                state.done.signal()
            }
        } else {
            if let error, !state.hasFailed {
                state.fail(wasCanceled ? URLError(.cancelled) : error)
            }
            state.done.signal()
        }
    }
}

enum TransportError: LocalizedError {
    case invalidRequest
    case invalidResponse
    case responseTooLarge
    case lineTooLarge

    var errorDescription: String? {
        switch self {
        case .invalidRequest: "Invalid HTTP request"
        case .invalidResponse: "The server sent an invalid response"
        case .responseTooLarge: "The server's response is too large"
        case .lineTooLarge: "A line in the server's stream is too large"
        }
    }
}

/// State of one request; stream chunks run on streamQueue in FIFO order while non-streaming requests complete on the delegate queue
private final class TaskState: @unchecked Sendable {
    let id: Int64
    let task: URLSessionDataTask
    let lineHandler: (any MobileLineHandlerProtocol)?
    let done = DispatchSemaphore(value: 0)
    let streamQueue: DispatchQueue

    private let stateLock = NSLock()
    var canceled = false
    private var storedResponse: HTTPURLResponse?
    private var failure: (any Error)?
    private var body = Data()
    private var pending = Data()

    init(id: Int64, task: URLSessionDataTask, lineHandler: (any MobileLineHandlerProtocol)?) {
        self.id = id
        self.task = task
        self.lineHandler = lineHandler
        self.streamQueue = DispatchQueue(label: "revaulter.transport.stream.\(id)")
    }

    var hasFailed: Bool {
        stateLock.withLock { failure != nil }
    }

    var response: HTTPURLResponse? {
        stateLock.withLock { storedResponse }
    }

    /// Records the response, and returns false if one was already received
    func setResponse(_ response: HTTPURLResponse) -> Bool {
        stateLock.withLock {
            guard storedResponse == nil else {
                return false
            }
            storedResponse = response
            return true
        }
    }

    /// Lines go to the handler only for 2xx responses; other responses are returned whole
    var isStreaming: Bool {
        guard lineHandler != nil, let response else {
            return false
        }
        return (200..<300).contains(response.statusCode)
    }

    func fail(_ error: any Error) {
        stateLock.withLock {
            if failure == nil {
                failure = error
            }
        }
    }

    func appendBody(_ data: Data) -> Bool {
        guard body.count + data.count <= URLSessionTransport.maxResponseSize else {
            fail(TransportError.responseTooLarge)
            return false
        }
        body.append(data)
        return true
    }

    func appendStreamData(_ data: Data) -> Bool {
        pending.append(data)
        while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
            let line = pending[pending.startIndex..<newline]
            pending.removeSubrange(pending.startIndex...newline)
            guard deliver(Data(line)) else {
                return false
            }
        }
        guard pending.count <= URLSessionTransport.maxLineSize else {
            fail(TransportError.lineTooLarge)
            return false
        }
        return true
    }

    func flushLastLine() -> Bool {
        let line = pending
        pending = Data()
        return deliver(line)
    }

    private func deliver(_ raw: Data) -> Bool {
        var line = raw
        if line.last == UInt8(ascii: "\r") {
            line.removeLast()
        }
        guard !line.isEmpty else {
            return true
        }
        guard line.count <= URLSessionTransport.maxLineSize else {
            fail(TransportError.lineTooLarge)
            return false
        }
        do {
            try lineHandler?.onLine(line)
            return true
        } catch {
            fail(error)
            return false
        }
    }

    func result() throws -> MobileHTTPResponse {
        let currentFailure = stateLock.withLock { failure }
        if let currentFailure {
            throw currentFailure
        }
        guard let response else {
            throw TransportError.invalidResponse
        }
        let responseBody: Data? = isStreaming ? nil : body
        guard let result = MobileNewHTTPResponse(response.statusCode, URLSessionTransport.headersJSON(response), responseBody) else {
            throw TransportError.invalidResponse
        }
        return result
    }
}
