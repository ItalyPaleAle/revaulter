import Foundation
import Revaulter
import Testing
@testable import RevaulterKit

/// Serves canned responses by URL path, without a network
final class StubURLProtocol: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let url = request.url, let client else {
            return
        }

        func respond(_ status: Int, headers: [String: String] = [:], chunks: [Data]) {
            let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
            client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            for chunk in chunks {
                client.urlProtocol(self, didLoad: chunk)
            }
            client.urlProtocolDidFinishLoading(self)
        }

        switch url.path {
        case "/echo":
            let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
            let method = request.httpMethod ?? ""
            let body = request.httpBodyStream.map(Self.read) ?? request.httpBody ?? Data()
            let echo = "\(method) \(auth) \(String(decoding: body, as: UTF8.self))"
            respond(201, headers: ["Content-Type": "text/plain", "X-Test": "yes"], chunks: [Data(echo.utf8)])
        case "/stream":
            respond(200, headers: ["Content-Type": "application/x-ndjson"], chunks: [
                Data("first\n".utf8),
                Data("{\"x\"".utf8),
                Data(":1}\r\n\n".utf8),
                Data("last".utf8),
            ])
        case "/stream-error":
            respond(500, headers: ["Content-Type": "application/json"], chunks: [Data("{\"error\":\"boom\"}".utf8)])
        case "/big":
            respond(200, chunks: [Data(count: URLSessionTransport.maxResponseSize), Data([1])])
        case "/big-line":
            respond(200, headers: ["Content-Type": "application/x-ndjson"], chunks: [Data(repeating: UInt8(ascii: "a"), count: URLSessionTransport.maxLineSize + 1)])
        case "/two-responses":
            // As multipart/x-mixed-replace does, a second part replaces the response after the first part streamed
            let first = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/x-ndjson"])!
            client.urlProtocol(self, didReceive: first, cacheStoragePolicy: .notAllowed)
            client.urlProtocol(self, didLoad: Data("first\n".utf8))
            let second = HTTPURLResponse(url: url, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
            client.urlProtocol(self, didReceive: second, cacheStoragePolicy: .notAllowed)
            client.urlProtocol(self, didLoad: Data("{\"error\":\"boom\"}".utf8))
            client.urlProtocolDidFinishLoading(self)
        case "/slow":
            // Never answers; the test cancels it
            break
        default:
            respond(404, chunks: [])
        }
    }

    override func stopLoading() {}

    private static func read(_ stream: InputStream) -> Data {
        stream.open()
        defer {
            stream.close()
        }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            guard count > 0 else {
                break
            }
            data.append(buffer, count: count)
        }
        return data
    }
}

final class CollectingLineHandler: NSObject, MobileLineHandlerProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var collected: [String] = []
    var failAfter: Int?

    var lines: [String] {
        lock.withLock { collected }
    }

    func onLine(_ line: Data?) throws {
        try lock.withLock {
            collected.append(String(decoding: line ?? Data(), as: UTF8.self))
            if let failAfter, collected.count >= failAfter {
                throw URLError(.cannotParseResponse)
            }
        }
    }
}

@Suite("URLSession transport")
struct TransportTests {
    let transport: URLSessionTransport = {
        let configuration = URLSessionTransport.defaultConfiguration()
        configuration.protocolClasses = [StubURLProtocol.self]
        return URLSessionTransport(configuration: configuration)
    }()

    private func request(_ path: String, id: Int64 = 1, method: String = "GET", headers: String = "{}", body: Data? = nil) -> MobileHTTPRequest {
        let request = MobileHTTPRequest()
        request.id_ = id
        request.method = method
        request.url = "https://revaulter.test" + path
        request.headersJSON = headers
        request.body = body
        return request
    }

    @Test func sendsHeadersAndBody() throws {
        let response = try transport.do(request("/echo", method: "POST", headers: #"{"Authorization":"Bearer t0k"}"#, body: Data("hello".utf8)))
        #expect(response.statusCode == 201)
        #expect(String(decoding: response.body ?? Data(), as: UTF8.self) == "POST Bearer t0k hello")

        let headers = try JSONDecoder().decode([String: String].self, from: Data(response.headersJSON.utf8))
        #expect(headers["X-Test"] == "yes")
    }

    @Test func streamsLines() throws {
        let handler = CollectingLineHandler()
        let response = try transport.stream(request("/stream"), handler: handler)
        #expect(response.statusCode == 200)
        #expect(response.body == nil || response.body?.isEmpty == true)
        // Lines are split across chunks, CR is dropped, empty lines are skipped, and the last line needs no newline
        #expect(handler.lines == ["first", #"{"x":1}"#, "last"])
    }

    @Test func streamReturnsErrorBodies() throws {
        let handler = CollectingLineHandler()
        let response = try transport.stream(request("/stream-error"), handler: handler)
        #expect(response.statusCode == 500)
        #expect(String(decoding: response.body ?? Data(), as: UTF8.self) == #"{"error":"boom"}"#)
        #expect(handler.lines.isEmpty)
    }

    @Test func handlerErrorsStopTheStream() {
        let handler = CollectingLineHandler()
        handler.failAfter = 1
        #expect(throws: (any Error).self) {
            try transport.stream(request("/stream"), handler: handler)
        }
        #expect(handler.lines == ["first"])
    }

    @Test func failsOnASecondResponse() {
        let handler = CollectingLineHandler()
        #expect(throws: TransportError.self) {
            try transport.stream(request("/two-responses"), handler: handler)
        }
    }

    @Test func capsResponseSize() {
        #expect(throws: TransportError.self) {
            try transport.do(request("/big"))
        }
    }

    @Test func capsStreamLineSize() {
        let handler = CollectingLineHandler()
        #expect(throws: TransportError.self) {
            try transport.stream(request("/big-line"), handler: handler)
        }
        #expect(handler.lines.isEmpty)
    }

    @Test func streamHandlerDoesNotBlockConcurrentRequests() throws {
        final class ReentrantLineHandler: NSObject, MobileLineHandlerProtocol, @unchecked Sendable {
            let transport: URLSessionTransport
            private let lock = NSLock()
            private(set) var nestedStatus = 0

            init(transport: URLSessionTransport) {
                self.transport = transport
            }

            func onLine(_ line: Data?) throws {
                let nested = MobileHTTPRequest()
                nested.id_ = 99
                nested.method = "POST"
                nested.url = "https://revaulter.test/echo"
                nested.headersJSON = "{}"
                nested.body = line
                let response = try transport.do(nested)
                lock.withLock {
                    nestedStatus = response.statusCode
                }
            }
        }

        let handler = ReentrantLineHandler(transport: transport)
        let response = try transport.stream(request("/stream", id: 98), handler: handler)
        #expect(response.statusCode == 200)
        #expect(handler.nestedStatus == 201)
    }

    @Test func cancelBeforeStart() {
        transport.cancel(42)
        #expect(throws: URLError.self) {
            try transport.do(request("/echo", id: 42))
        }
    }

    @Test func cancelInFlight() async throws {
        let transport = self.transport
        let slow = request("/slow", id: 7)
        let task = Task.detached {
            _ = try transport.do(slow)
        }
        try await Task.sleep(for: .milliseconds(200))
        transport.cancel(7)
        await #expect(throws: URLError.self) {
            try await task.value
        }
    }

    @Test func rejectsNonHTTPURLs() {
        let bad = request("/echo")
        bad.url = "file:///etc/passwd"
        #expect(throws: TransportError.self) {
            try transport.do(bad)
        }
    }

    @Test func refusesRedirects() async throws {
        let url = URL(string: "https://revaulter.test/echo")!
        let response = HTTPURLResponse(url: url, statusCode: 302, httpVersion: "HTTP/1.1", headerFields: ["Location": "https://elsewhere.test/"])!
        let session = URLSession(configuration: .ephemeral)
        let task = session.dataTask(with: url)
        let followed = await withCheckedContinuation { continuation in
            transport.urlSession(session, task: task, willPerformHTTPRedirection: response, newRequest: URLRequest(url: URL(string: "https://elsewhere.test/")!)) { request in
                continuation.resume(returning: request != nil)
            }
        }
        #expect(!followed)
    }
}
