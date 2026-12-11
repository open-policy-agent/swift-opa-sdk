import AST
import AsyncHTTPClient
import Config
import Foundation
import Logging
import NIOCore
import Rego
import SWCompression
import Testing

@testable import Runtime

// MARK: - Shared helpers

/// Builds a decision log event for tests.
func makeTestEvent(
    _ id: String,
    input: AST.RegoValue = ["x": 1],
    result: AST.RegoValue = ["allowed": true]
) -> OPA.DecisionLogEvent {
    OPA.DecisionLogEvent(
        decisionID: id, input: input, result: result, timestamp: Date(timeIntervalSince1970: 0))
}

/// Builds an event that fails JSON encoding: `JSONEncoder` rejects NaN.
func makeUnencodableEvent(_ id: String) -> OPA.DecisionLogEvent {
    makeTestEvent(id, input: ["x": .number(RegoNumber(Decimal.nan))])
}

func makeServiceConfig(url: String, responseHeaderTimeoutSeconds: Int64? = nil) throws -> OPA.ServiceConfig {
    try OPA.ServiceConfig(url: URL(string: url)!, responseHeaderTimeoutSeconds: responseHeaderTimeoutSeconds)
}

func makeDecisionLogsConfig(
    plugin: String? = nil,
    service: String = "svc",
    bufferType: String = eventBufferType,
    bufferSizeLimitBytes: Int64? = nil,
    bufferSizeLimitEvents: Int64? = nil,
    uploadSizeLimitBytes: Int64? = nil,
    maxDecisionsPerSecond: Double? = nil,
    consoleLogs: Bool = false,
    delaySeconds: Int64 = 1,
    trigger: OPA.TriggerMode? = nil
) throws -> OPA.DecisionLogsConfig {
    let reporting = try OPA.ReportingConfig(
        bufferType: bufferType,
        bufferSizeLimitBytes: bufferSizeLimitBytes,
        bufferSizeLimitEvents: bufferSizeLimitEvents,
        uploadSizeLimitBytes: uploadSizeLimitBytes,
        minDelaySeconds: delaySeconds,
        maxDelaySeconds: delaySeconds,
        maxDecisionsPerSecond: maxDecisionsPerSecond,
        trigger: trigger)
    return try OPA.DecisionLogsConfig(
        plugin: plugin, service: service, reporting: reporting, consoleLogs: consoleLogs,
        resource: defaultResourcePath)
}

/// An uploader to `url`. The default URL is never connected to, for
/// `encodeChunks` alone.
func makeUploader(
    limit: Int64, url: String = "http://127.0.0.1:9", httpClientConfig: OPA.HTTPClientConfigSource? = nil,
    responseHeaderTimeoutSeconds: Int64? = nil
) throws -> OPA.DecisionLogUploader {
    try OPA.DecisionLogUploader(
        service: try makeServiceConfig(url: url, responseHeaderTimeoutSeconds: responseHeaderTimeoutSeconds),
        serviceName: "test-service", resource: "/logs",
        uploadSizeLimitBytes: limit, httpClientConfig: httpClientConfig, httpClientCache: nil,
        logger: Logger(label: "test.uploader"))
}

/// An upload size limit that fits two of `events` per chunk (sized by the
/// first two), checked to split them into `split`, consecutive pairs by default.
func twoPerChunkLimit(_ events: [OPA.DecisionLogEvent], split: [[Int]]? = nil) throws -> Int64 {
    let pair = try makeUploader(limit: maxUploadSizeLimitBytes).encodeChunks(Array(events[0..<2]))
    let limit = Int64(pair[0].body.count)
    let chunks = try makeUploader(limit: limit).encodeChunks(events)
    let pairs = stride(from: 0, to: events.count, by: 2).map { [$0, $0 + 1] }
    try #require(chunks.map(\.eventIndices) == split ?? pairs)
    return limit
}

// MARK: - Uploader

@Suite("DecisionLogUploader")
struct DecisionLogUploaderTests {
    @Test("encodeChunks splits batches exceeding the upload size limit and names each chunk's events")
    func testChunking() throws {
        // Random IDs keep the oversized input from compressing under the limit.
        let big: AST.RegoValue = ["x": .string((0..<50).map { _ in UUID().uuidString }.joined())]
        let events = [
            makeTestEvent("c0"), makeTestEvent("c1"), makeUnencodableEvent("c2"),
            // The first oversized event flushes c1's chunk, the second arrives on an empty one.
            makeTestEvent("c3", input: big), makeTestEvent("c4", input: big),
            makeTestEvent("c5"), makeTestEvent("c6"),
        ]

        // Size a single event's compressed payload, then set the limit to just
        // fit one event so a multi-event batch must split.
        let singleSize = try makeUploader(limit: maxUploadSizeLimitBytes).encodeChunks([events[0]])[0].body.count
        let chunks = try makeUploader(limit: Int64(singleSize)).encodeChunks(events)

        // Each fitting event fills a chunk. The dropped ones are in none.
        try expectChunks(chunks, carry: [[0], [1], [5], [6]], of: events)
        #expect(chunks.allSatisfy { $0.body.count <= singleSize })
    }

    /// The event with ID `bad` fails to encode.
    @Test(
        "encodeChunks keeps a batch that fits in one chunk, minus events that fail to encode",
        arguments: [
            (["c0", "c1", "c2", "c3", "c4"], [[0, 1, 2, 3, 4]]),
            (["ok0", "bad", "ok1"], [[0, 2]]),
        ])
    func testSingleChunk(ids: [String], expected: [[Int]]) throws {
        let events = ids.map { $0 == "bad" ? makeUnencodableEvent($0) : makeTestEvent($0) }
        let chunks = try makeUploader(limit: defaultUploadSizeLimitBytes).encodeChunks(events)
        try expectChunks(chunks, carry: expected, of: events)
    }

    /// Chunk 2 carries u2 and u4, skipping the unencodable u3. The POST of
    /// chunk 2 fails, or else resolving the HTTP client config does.
    @Test(
        "a failed upload reports the unsent events, but not ones dropped while encoding",
        arguments: [
            (false, [["u0", "u1"], ["u2", "u4"]], [2, 4, 5, 6]),
            (true, [], [0, 1, 2, 4, 5, 6]),
        ] as [(Bool, [[String]], [Int])])
    func testUploadFailureUnsent(providerThrows: Bool, uploaded: [[String]], unsent: [Int]) async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        server.failUploads([2])

        let events = (0..<7).map { $0 == 3 ? makeUnencodableEvent("u3") : makeTestEvent("u\($0)") }
        let uploader = try makeUploader(
            limit: try twoPerChunkLimit(events, split: [[0, 1], [2, 4], [5, 6]]), url: server.baseURL,
            httpClientConfig: providerThrows ? .configuration { _ in throw ProviderError() } : nil)
        do {
            try await uploader.uploadReportingUnsent(events)
            Issue.record("the upload should fail")
        } catch {
            #expect(error.unsent == unsent)
        }
        #expect(server.uploadedIDs == uploaded)
    }

    @Test("a cancelled upload posts nothing and reports every event unsent")
    func testCancelledUploadReportsAllUnsent() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        let uploader = try makeUploader(limit: defaultUploadSizeLimitBytes, url: server.baseURL)
        let events = (0..<3).map { makeTestEvent("x\($0)") }

        let unsent = await Task { () -> [Int]? in
            withUnsafeCurrentTask { $0?.cancel() }
            do throws(OPA.DecisionLogUploader.UploadFailure) {
                try await uploader.uploadReportingUnsent(events)
                return nil
            } catch {
                return error.unsent
            }
        }.value
        #expect(unsent == [0, 1, 2])
        #expect(server.uploadCount == 0)
    }

    private struct ProviderError: Error {}

    // MARK: Response timeouts

    /// The server holds back the response head, or sends one body byte and stalls.
    @Test(
        "an upload whose response stalls fails at response_header_timeout_seconds, leaving its events unsent",
        arguments: [false, true])
    func testStalledResponseFails(stalledBody: Bool) async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        if stalledBody {
            server.setBodyTrickle((chunks: 2, interval: .seconds(30)))
        } else {
            server.setResponseDelay(.seconds(60))
        }
        let uploader = try makeUploader(
            limit: defaultUploadSizeLimitBytes, url: server.baseURL, responseHeaderTimeoutSeconds: 1)
        let events = (0..<3).map { makeTestEvent("s\($0)") }

        let start = ContinuousClock.now
        do {
            try await uploader.uploadReportingUnsent(events)
            Issue.record("the upload should fail")
        } catch {
            if stalledBody {
                #expect((error.underlying as? ResponseBodyIdleTimeoutError)?.timeout == .seconds(1))
            } else {
                #expect(error.underlying as? HTTPClientError == .deadlineExceeded)
            }
            #expect(error.unsent == [0, 1, 2])
        }
        #expect(ContinuousClock.now - start < .seconds(5))
        #expect(server.uploadCount == 1)
    }

    @Test("a steady response body that outlasts the header timeout still succeeds")
    func testSlowBodyOutlastsHeaderTimeout() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        // Six 200ms gaps against a 1s timeout, for 1.2s in total.
        server.setBodyTrickle((chunks: 7, interval: .milliseconds(200)))
        let uploader = try makeUploader(
            limit: defaultUploadSizeLimitBytes, url: server.baseURL, responseHeaderTimeoutSeconds: 1)

        let start = ContinuousClock.now
        try await uploader.upload([makeTestEvent("x")])
        #expect(ContinuousClock.now - start >= .milliseconds(1200))
        #expect(server.events.map(\.decisionID) == ["x"])
    }

    /// Expects `chunks` to carry the `expected` indices into `events`, and their
    /// bodies to decode to those events.
    private func expectChunks(
        _ chunks: [OPA.DecisionLogUploader.Chunk], carry expected: [[Int]], of events: [OPA.DecisionLogEvent]
    ) throws {
        #expect(chunks.map(\.eventIndices) == expected)
        for chunk in chunks {
            let decoded = try JSONDecoder().decode(
                [OPA.DecisionLogEvent].self, from: GzipArchive.unarchive(archive: chunk.body))
            #expect(decoded.map(\.decisionID) == chunk.eventIndices.map { events[$0].decisionID })
        }
    }
}

// MARK: - Console

@Suite("ConsoleDecisionLogger")
struct ConsoleDecisionLoggerTests {
    @Test("emit logs \"Decision Log\" with type and the event's JSON as metadata, keeping null values")
    func testEmit() throws {
        let capture = CapturingLogHandler()
        let logger = Logger(label: "test.console") { _ in capture }
        var event = makeTestEvent("con1", input: ["user": .null, "role": "null", "n": 1])
        event.error = .init(code: "eval_cancel_error", message: "m")
        OPA.ConsoleDecisionLogger.emit(event, using: logger)

        #expect(capture.messages(atLeast: .info) == ["Decision Log"])
        #expect(capture.decisionLogLines.first?["type"] == "openpolicyagent.org/decision_logs")
        let json = String(decoding: try OPA.DecisionLogEvent.consoleEncoder.encode(event), as: UTF8.self)
        #expect(capture.decisionLogEvents == [json])
        #expect(json.contains(#""input":{"n":1,"role":"null","user":null}"#))
        #expect(json.contains(#""error":"eval_cancel_error: m""#))
    }
}

// MARK: - Errors

@Suite("DecisionLogEvent errors")
struct DecisionLogEventErrorTests {
    typealias DecisionError = OPA.DecisionLogEvent.DecisionError

    /// A decision's error. RegoError's initializer isn't public, so engine
    /// codes are mapped with the message "m".
    enum Failure: Sendable {
        case rego(RegoError.Code)
        case error(any Error & Sendable)
    }

    private struct OtherError: Error {
        let value = "secret"
    }

    static let undefined = DecisionError(code: "opa_undefined_error", message: "foo/bar decision was undefined")

    @Test(
        "errors map to OPA's codes, keeping only messages known not to carry values",
        arguments: [
            (.rego(.assignOnceError), .init(code: "eval_conflict_error", message: "rule produced conflicting values")),
            (.rego(.objectInsertOnceError), .init(code: "eval_conflict_error", message: "object keys must be unique")),
            (.rego(.argumentCountMismatch), .init(code: "eval_type_error", message: "argument count mismatch")),
            (
                .error(BuiltinError.argumentTypeMismatch(arg: "x", got: "string", want: "number")),
                .init(code: "eval_type_error", message: "argument type mismatch")
            ),
            // The allowlist keeps the engine's message.
            (.rego(.halt), .init(code: "eval_builtin_error", message: "m")),
            (.rego(.unsupportedQuery), .init(code: "eval_internal_error", message: "m")),
            (.rego(.evaluationCancelled), .cancelled),
            (.rego(.unknownQuery), undefined),
            (.error(RuntimeError(code: .bundleUnpreparedError, message: "none")), undefined),
            // Any other code gets a fixed message.
            (.rego(.storePathNotFound), .init(code: "eval_internal_error", message: "path not found")),
            (.rego(.internalError), .init(code: "eval_internal_error", message: "internal error")),
            (.rego(.invalidOperand), .init(code: "eval_internal_error", message: "invalid operand")),
            (.rego(.builtinUndefinedError), .init(code: "eval_internal_error", message: "evaluation error")),
            (.error(OtherError()), .init(code: "internal_error", message: "internal error")),
        ] as [(Failure, DecisionError)])
    func testMapping(failure: Failure, expected: DecisionError) {
        switch failure {
        case .rego(let code):
            #expect(DecisionError(code, message: "m", path: "foo/bar") == expected)
        case .error(let error):
            #expect(DecisionError(error, path: "foo/bar") == expected)
        }
    }

    @Test("an error is coded as an object, for uploads and drop/mask policy input, and as text on the console")
    func testEncoding() throws {
        let event = OPA.DecisionLogEvent(
            decisionID: "e", timestamp: Date(), error: .init(code: "eval_cancel_error", message: "m"))
        let data = try OPA.DecisionLogEvent.jsonEncoder.encode(event)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["error"] as? [String: String] == ["code": "eval_cancel_error", "message": "m"])
        #expect(try JSONDecoder().decode(OPA.DecisionLogEvent.self, from: data).error == event.error)

        guard case .object(let input) = try OPA.Runtime.policyInput(from: event) else {
            Issue.record("policy input is not an object")
            return
        }
        #expect(input[.string("error")] == ["code": "eval_cancel_error", "message": "m"])

        let console = try OPA.DecisionLogEvent.consoleEncoder.encode(event)
        let line = try #require(try JSONSerialization.jsonObject(with: console) as? [String: Any])
        #expect(line["error"] as? String == "eval_cancel_error: m")
    }

    @Test("event JSON leaves slashes unescaped, like OPA")
    func testSlashesUnescaped() throws {
        let event = OPA.DecisionLogEvent(decisionID: "s", path: "applications/demo", timestamp: Date())
        for encoder in [OPA.DecisionLogEvent.jsonEncoder, OPA.DecisionLogEvent.consoleEncoder] {
            let json = String(decoding: try encoder.encode(event), as: UTF8.self)
            #expect(json.contains(#""path":"applications/demo""#))
        }
    }
}

// MARK: - Timestamps

/// 2026-11-02T20:15:03Z as seconds since 2001.
private let tsBase: TimeInterval = 815_343_303

@Suite("DecisionLogEvent timestamps")
struct DecisionLogEventTimestampTests {
    /// Inputs are seconds since 2001. Sub-microsecond rows test our rounding.
    @Test(
        "timestampString formats RFC3339 with trimmed microseconds",
        arguments: [
            (tsBase, "2026-11-02T20:15:03Z"),
            (tsBase + 0.1234, "2026-11-02T20:15:03.1234Z"),
            (tsBase + 0.123456, "2026-11-02T20:15:03.123456Z"),
            (tsBase + 0.9999996, "2026-11-02T20:15:04Z"),
            (-26_481_600, "2000-02-29T12:00:00Z"),
            (-978_307_200.5, "1969-12-31T23:59:59.5Z"),
            (252_423_993_599, "9999-12-31T23:59:59Z"),
            (-63_145_526_401, nil),
            (252_423_993_600, nil),
            (.nan, nil),
        ] as [(TimeInterval, String?)])
    func testFormat(ref: TimeInterval, expected: String?) {
        #expect(OPA.DecisionLogEvent.timestampString(Date(timeIntervalSinceReferenceDate: ref)) == expected)
    }

    @Test("real Date() values format to at most 6 digits that Foundation parses back")
    func testRealDates() throws {
        let style = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
        for _ in 0..<50 {
            let date = Date()
            let s = try #require(OPA.DecisionLogEvent.timestampString(date))
            let fraction = s.split(separator: ".").dropFirst().first?.dropLast() ?? ""
            #expect(fraction.count <= 6, "\(s)")
            #expect(abs(try style.parse(s).timeIntervalSince(date)) < 1e-6, "\(s)")
        }
    }

    /// Expected values are seconds since 2001.
    @Test(
        "decoding accepts fractions, whole seconds and offsets",
        arguments: [
            ("2026-11-02T20:15:03.123456Z", tsBase + 0.123456),
            ("2026-11-02T20:15:03Z", tsBase),
            ("2026-11-02T21:45:03.5+01:30", tsBase + 0.5),
        ])
    func testDecode(timestamp: String, expected: TimeInterval) throws {
        let json = #"{"labels": {}, "decision_id": "d", "timestamp": "\#(timestamp)"}"#
        let event = try JSONDecoder().decode(OPA.DecisionLogEvent.self, from: Data(json.utf8))
        #expect(abs(event.timestamp.timeIntervalSinceReferenceDate - expected) < 1e-6)
    }

    @Test("encoding an event outside years 0-9999 throws")
    func testEncodeOutOfRange() {
        let event = OPA.DecisionLogEvent(
            decisionID: "y", timestamp: Date(timeIntervalSinceReferenceDate: 252_423_993_600))
        #expect(throws: EncodingError.self) { try OPA.DecisionLogEvent.jsonEncoder.encode(event) }
    }

    @Test(
        "an encoded event's timestamp round-trips within a microsecond, and drop/mask policy input carries the same string"
    )
    func testEventRoundTrip() throws {
        let date = Date(timeIntervalSinceReferenceDate: tsBase + 0.123456)
        let event = OPA.DecisionLogEvent(decisionID: "rt", timestamp: date)
        let data = try OPA.DecisionLogEvent.jsonEncoder.encode(event)

        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["timestamp"] as? String == "2026-11-02T20:15:03.123456Z")

        let decoded = try JSONDecoder().decode(OPA.DecisionLogEvent.self, from: data)
        #expect(abs(decoded.timestamp.timeIntervalSince(date)) < 1e-6)

        guard case .object(let input) = try OPA.Runtime.policyInput(from: event) else {
            Issue.record("policy input is not an object")
            return
        }
        #expect(input[.string("timestamp")] == .string("2026-11-02T20:15:03.123456Z"))
    }
}
