import Foundation
import NIOCore
import NIOHTTP1
import NIOPosix
import Rego
import Runtime
import SWCompression
import Testing

// MARK: - Decision Log Ingest Test Server

/// A minimal HTTP server that accepts decision-log uploads (`POST`), gunzips
/// and decodes the JSON event array, and records the request metadata and
/// decision IDs of every upload, plus the events of the accepted ones.
final class TestLogIngestServer: @unchecked Sendable {
    let port: Int
    let baseURL: String

    private let channel: Channel
    private let group: EventLoopGroup
    private let store: IngestStore

    private init(channel: Channel, group: EventLoopGroup, store: IngestStore) {
        self.channel = channel
        self.group = group
        self.store = store
        self.port = channel.localAddress!.port!
        self.baseURL = "http://127.0.0.1:\(self.port)"
    }

    /// All decoded events accepted so far, across all uploads, in order.
    var events: [OPA.DecisionLogEvent] { store.events }

    /// The decision IDs of each upload received, accepted or not.
    var uploadedIDs: [[String]] { store.uploadedIDs }

    /// Number of upload requests received.
    var uploadCount: Int { store.uploadCount }

    /// Captured request metadata (method, uri, headers) per upload.
    var requests: [IngestRequest] { store.requests }

    /// Answers these uploads (1-based) with a 500, to test retries. Unmarked
    /// uploads get a 200.
    func failUploads(_ numbers: some Sequence<Int>) { store.failUploads(numbers) }

    /// While `failing`, answers every upload with a 500.
    func setFailing(_ failing: Bool) { store.setFailing(failing) }

    /// Holds every response until ``releaseResponses()``, so a test can act
    /// while an upload is in flight.
    func holdResponses() { store.holdResponses() }

    /// Sends the held responses and stops holding new ones.
    func releaseResponses() {
        for respond in store.releaseResponses() { respond() }
    }

    /// Delays every response, so a test can act while an upload is in flight.
    /// `nil` (default) responds immediately.
    func setResponseDelay(_ delay: TimeAmount?) { store.responseDelay = delay }

    /// Sends a response body of `chunks` one-byte pieces. We send the first
    /// with the head, then each of the rest `interval` after the one before.
    /// `nil` (default) sends an empty body with the head.
    func setBodyTrickle(_ trickle: (chunks: Int, interval: TimeAmount)?) { store.bodyTrickle = trickle }

    static func start() async throws -> TestLogIngestServer {
        TestLogging.ensureBootstrapped()
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let store = IngestStore()

        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(.backlog, value: 256)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.configureHTTPServerPipeline().flatMap {
                    channel.pipeline.addHandler(IngestHandler(store: store))
                }
            }

        let channel = try await bootstrap.bind(host: "127.0.0.1", port: 0).get()
        return TestLogIngestServer(channel: channel, group: group, store: store)
    }

    func shutdown() async throws {
        try await channel.close()
        try await group.shutdownGracefully()
    }
}

struct IngestRequest: Sendable {
    let method: String
    let headers: [(name: String, value: String)]

    func headerValue(for name: String) -> String? {
        headers.first(where: { $0.name.lowercased() == name.lowercased() })?.value
    }
}

/// Thread-safe capture of received uploads.
final class IngestStore: @unchecked Sendable {
    private let lock = NSLock()
    private var _events: [OPA.DecisionLogEvent] = []
    private var _uploadedIDs: [[String]] = []
    private var _decodeErrors: [any Error] = []
    private var _requests: [IngestRequest] = []
    private var _uploadCount = 0
    private var _failingUploads: Set<Int> = []
    private var _failingAll = false
    /// Held responses, or nil when not holding.
    private var _held: [@Sendable () -> Void]?
    private var _responseDelay: TimeAmount?
    private var _bodyTrickle: (chunks: Int, interval: TimeAmount)?

    var events: [OPA.DecisionLogEvent] { reportingDecodeErrors { _events } }
    var uploadedIDs: [[String]] { reportingDecodeErrors { _uploadedIDs } }
    var requests: [IngestRequest] { reportingDecodeErrors { _requests } }
    var uploadCount: Int { reportingDecodeErrors { _uploadCount } }
    func failUploads(_ numbers: some Sequence<Int>) { lock.withLock { _failingUploads.formUnion(numbers) } }
    func setFailing(_ failing: Bool) { lock.withLock { _failingAll = failing } }
    func holdResponses() { lock.withLock { _held = _held ?? [] } }
    func releaseResponses() -> [@Sendable () -> Void] {
        lock.withLock {
            defer { _held = nil }
            return _held ?? []
        }
    }
    /// Queues `respond` and returns true while responses are held.
    func hold(_ respond: @escaping @Sendable () -> Void) -> Bool {
        lock.withLock {
            guard _held != nil else { return false }
            _held?.append(respond)
            return true
        }
    }
    var responseDelay: TimeAmount? {
        get { lock.withLock { _responseDelay } }
        set { lock.withLock { _responseDelay = newValue } }
    }
    var bodyTrickle: (chunks: Int, interval: TimeAmount)? {
        get { lock.withLock { _bodyTrickle } }
        set { lock.withLock { _bodyTrickle = newValue } }
    }

    /// Reads state under the lock and records pending decode errors as test
    /// issues. `record` runs on an event loop, outside any test, so it can't.
    private func reportingDecodeErrors<T>(_ read: () -> T) -> T {
        let (value, errors) = lock.withLock {
            defer { _decodeErrors.removeAll() }
            return (read(), _decodeErrors)
        }
        for error in errors { Issue.record(error, "upload body failed to decode") }
        return value
    }

    private static let decoder = JSONDecoder()

    /// Records an upload and picks its response status. Gunzips the body when
    /// `content-encoding: gzip`, then decodes the JSON event array, keeping the
    /// events only if the upload is accepted.
    func record(request: IngestRequest, body: Data) -> HTTPResponseStatus {
        let gzip = request.headerValue(for: "content-encoding")?.lowercased() == "gzip"
        let decoded = Result {
            let jsonData = gzip ? try GzipArchive.unarchive(archive: body) : body
            return try Self.decoder.decode([OPA.DecisionLogEvent].self, from: jsonData)
        }
        return lock.withLock {
            _uploadCount += 1
            _requests.append(request)
            let failing = _failingAll || _failingUploads.contains(_uploadCount)
            let status: HTTPResponseStatus = failing ? .internalServerError : .ok
            switch decoded {
            case .success(let events):
                _uploadedIDs.append(events.map(\.decisionID))
                if status == .ok { _events.append(contentsOf: events) }
            case .failure(let error):
                _uploadedIDs.append([])
                _decodeErrors.append(error)
            }
            return status
        }
    }
}

private final class IngestHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    private let store: IngestStore
    private var requestHead: HTTPRequestHead?
    private var bodyBuffer: ByteBuffer?

    init(store: IngestStore) {
        self.store = store
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let part = unwrapInboundIn(data)
        switch part {
        case .head(let head):
            requestHead = head
            bodyBuffer = context.channel.allocator.buffer(capacity: 0)
        case .body(var chunk):
            bodyBuffer?.writeBuffer(&chunk)
        case .end:
            guard let head = requestHead else { return }
            let headers = head.headers.map { (name: $0.name, value: $0.value) }
            let bytes = bodyBuffer.map { Data($0.readableBytesView) } ?? Data()
            let status = store.record(
                request: IngestRequest(method: head.method.rawValue, headers: headers),
                body: bytes)

            let trickle = store.bodyTrickle
            var responseHead = HTTPResponseHead(version: head.version, status: status)
            responseHead.headers.add(name: "content-length", value: "\(trickle?.chunks ?? 0)")
            let bound = NIOLoopBound(context, eventLoop: context.eventLoop)
            let respond: @Sendable () -> Void = { [self, responseHead] in
                bound.value.write(self.wrapOutboundOut(.head(responseHead)), promise: nil)
                self.writeTrickle(bound, pieces: trickle?.chunks ?? 0, interval: trickle?.interval ?? .zero)
            }
            let eventLoop = context.eventLoop
            if store.hold({ eventLoop.execute(respond) }) {
                // Sent by releaseResponses().
            } else if let delay = store.responseDelay {
                context.eventLoop.scheduleTask(in: delay, respond)
            } else {
                respond()
            }

            requestHead = nil
            bodyBuffer = nil
        }
    }

    /// Writes one byte of body now and schedules the other `pieces - 1` one
    /// `interval` apart, then ends the response after the last.
    private func writeTrickle(
        _ bound: NIOLoopBound<ChannelHandlerContext>, pieces: Int, interval: TimeAmount
    ) {
        if pieces > 0 {
            bound.value.write(self.wrapOutboundOut(.body(.byteBuffer(ByteBuffer(string: " ")))), promise: nil)
        }
        guard pieces > 1 else {
            bound.value.writeAndFlush(self.wrapOutboundOut(.end(nil)), promise: nil)
            return
        }
        bound.value.flush()
        bound.value.eventLoop.scheduleTask(in: interval) {
            self.writeTrickle(bound, pieces: pieces - 1, interval: interval)
        }
    }
}
