import AsyncHTTPClient
import Foundation
import NIOCore
import Rego
import Testing

@testable import Runtime

// MARK: - Response Header Timeout Tests

/// The stall, disabled and read timeout tests go through
/// `response_header_timeout_seconds`, so the config's timeout reaches each
/// bound. The tests that must not trip set a sub-second `responseTimeout` on
/// the loader to run faster.
@Suite("RESTClientBundleLoader response header timeout")
struct RESTClientResponseHeaderTimeoutTests {
    @Test("a long poll held past the header timeout still succeeds")
    func testLongPollOutlastsHeaderTimeout() async throws {
        try await withBundleServer(contentType: "application/vnd.openpolicyagent.bundles") { server in
            var loader = try makeRESTClientBundleLoader(
                configJSON: makeETagTestConfigWithLongPolling(baseURL: server.baseURL, longPollingTimeoutSeconds: 1))
            loader.responseTimeout = OPA.ResponseTimeout(timeout: .milliseconds(250))
            let _ = try requireBundleLoadSuccess(await loader.load(), context: "on first load")
            try #require(loader.isLongPollingEnabled())

            // Held three times the header timeout, and 500ms within the 1s wait
            // plus the header timeout.
            server.state.state(for: "/")?.longPollDelay = .milliseconds(750)
            let second = await loader.load()
            guard case .notModified = second else {
                Issue.record("Expected .notModified from the held long poll, got \(second)")
                return
            }
        }
    }

    @Test("a long poll past AsyncHTTPClient's read timeout raises the client's read timeout")
    func testLongPollRaisesReadTimeout() async throws {
        try await withBundleServer(contentType: "application/vnd.openpolicyagent.bundles") { server in
            var loader = try makeRESTClientBundleLoader(
                configJSON: makeETagTestConfigWithLongPolling(
                    baseURL: server.baseURL, longPollingTimeoutSeconds: 120, responseHeaderTimeoutSeconds: 1))
            let singletonRead = HTTPClient.Configuration.singletonConfiguration.timeout.read
            let _ = try requireBundleLoadSuccess(await loader.load(), context: "on first load")
            try #require(loader.isLongPollingEnabled())
            #expect(loader.httpClientConfig.timeout.read == singletonRead)

            // The server replies at once, so we only check the long poll's client config.
            let second = await loader.load()
            guard case .notModified = second else {
                Issue.record("Expected .notModified from the long poll, got \(second)")
                return
            }
            #expect(loader.httpClientConfig.timeout.read == .seconds(121))
        }
    }

    @Test("a stalled GET fails at the header timeout")
    func testStalledGetFailsAtHeaderTimeout() async throws {
        try await withBundleServer { server in
            server.state.state(for: "/")?.longPollDelay = .seconds(30)
            var loader = try makeRESTClientBundleLoader(
                configJSON: makeETagTestConfig(baseURL: server.baseURL, responseHeaderTimeoutSeconds: 1))

            let start = ContinuousClock.now
            let error = try requireBundleLoadFailure(await loader.load())
            #expect(ContinuousClock.now - start < .seconds(5))
            #expect((error as? BundleFetchError)?.cause as? HTTPClientError == .deadlineExceeded)
        }
    }

    @Test("a body that stalls mid-way fails at the idle timeout")
    func testStalledBodyFailsAtIdleTimeout() async throws {
        try await withBundleServer { server in
            server.state.state(for: "/")?.bodyTrickle = (chunks: 2, interval: .seconds(30))
            var loader = try makeRESTClientBundleLoader(
                configJSON: makeETagTestConfig(baseURL: server.baseURL, responseHeaderTimeoutSeconds: 1))

            let start = ContinuousClock.now
            let error = try requireBundleLoadFailure(await loader.load())
            #expect(ContinuousClock.now - start < .seconds(5))
            let fetchError = try #require(error as? BundleFetchError)
            #expect(fetchError.code == .bundleLoadError)
            #expect(fetchError.httpStatus == 200)
            #expect((fetchError.cause as? ResponseBodyIdleTimeoutError)?.timeout == .seconds(1))
        }
    }

    @Test("a steady body that outlasts the header timeout still succeeds")
    func testSlowBodyOutlastsHeaderTimeout() async throws {
        try await withBundleServer { server in
            // Eight 100ms gaps against a 400ms timeout, for 800ms in total.
            server.state.state(for: "/")?.bodyTrickle = (chunks: 9, interval: .milliseconds(100))
            var loader = try makeRESTClientBundleLoader(configJSON: makeETagTestConfig(baseURL: server.baseURL))
            loader.responseTimeout = OPA.ResponseTimeout(timeout: .milliseconds(400))

            let start = ContinuousClock.now
            let _ = try requireBundleLoadSuccess(await loader.load())
            #expect(ContinuousClock.now - start >= .milliseconds(800))
        }
    }

    @Test("a header timeout of 0 or less lets a body stall", arguments: [0, -1])
    func testZeroHeaderTimeoutAllowsBodyStall(timeout: Int) async throws {
        try await withBundleServer { server in
            // The check below pins the timeout as disabled, and the load waits
            // through a 500ms stall (twice the faster tests' 250ms bound).
            server.state.state(for: "/")?.bodyTrickle = (chunks: 2, interval: .milliseconds(500))
            var loader = try makeRESTClientBundleLoader(
                configJSON: makeETagTestConfig(baseURL: server.baseURL, responseHeaderTimeoutSeconds: timeout))
            #expect(loader.responseTimeout.timeout == nil)

            let start = ContinuousClock.now
            let _ = try requireBundleLoadSuccess(await loader.load())
            #expect(ContinuousClock.now - start >= .milliseconds(500))
        }
    }
}

// MARK: - Body Idle Timeout Tests

@Suite("Response body collection with an idle timeout")
struct ResponseBodyIdleTimeoutTests {
    private static func chunk(_ s: String) -> ByteBuffer { ByteBuffer(string: s) }

    @Test("a stream with no next chunk fails at the idle timeout")
    func testStallFails() async throws {
        let (body, source) = AsyncStream<ByteBuffer>.makeStream()
        source.yield(Self.chunk("a"))
        defer { source.finish() }

        let start = ContinuousClock.now
        await #expect(throws: ResponseBodyIdleTimeoutError(timeout: .milliseconds(100))) {
            _ = try await body.collect(upTo: 1024, idleTimeout: .milliseconds(100))
        }
        #expect(ContinuousClock.now - start < .seconds(2))
    }

    @Test("a steady stream longer than the idle timeout succeeds")
    func testSteadyStreamSucceeds() async throws {
        let (body, source) = AsyncStream<ByteBuffer>.makeStream()
        async let collected = body.collect(upTo: 1024, idleTimeout: .milliseconds(500))
        // 100ms gaps against a 500ms timeout, for 1s in total.
        for i in 0..<10 {
            source.yield(Self.chunk("\(i)"))
            try await Task.sleep(for: .milliseconds(100))
        }
        source.finish()
        #expect(try await String(buffer: collected) == "0123456789")
    }

    @Test(
        "a nil or huge idle timeout waits for a stalled stream without trapping",
        arguments: [nil, Duration.seconds(Int64.max)])
    func testUnboundedIdleTimeoutWaits(idleTimeout: Duration?) async throws {
        let (body, source) = AsyncStream<ByteBuffer>.makeStream()
        async let collected = body.collect(upTo: 1024, idleTimeout: idleTimeout)
        source.yield(Self.chunk("a"))
        // A huge timeout's watchdog sleeps while we wait here.
        try await Task.sleep(for: .milliseconds(100))
        source.yield(Self.chunk("b"))
        source.finish()
        #expect(try await String(buffer: collected) == "ab")
    }

    @Test(
        "a Content-Length within the limit reserves the whole body",
        arguments: [Duration.seconds(5), nil])
    func testContentLengthReservesBody(idleTimeout: Duration?) async throws {
        let (stream, source) = AsyncStream<ByteBuffer>.makeStream()
        for piece in ["abc", "def", "ghi"] { source.yield(Self.chunk(piece)) }
        source.finish()
        let response = HTTPClientResponse(headers: ["content-length": "1000"], body: .stream(stream))
        let body = try await response.collectBody(upTo: 1000, idleTimeout: idleTimeout)
        #expect(String(buffer: body) == "abcdefghi")
        #expect(body.capacity >= 1000)
    }

    @Test("an empty stream collects an empty buffer", arguments: [Duration.seconds(5), nil])
    func testEmptyStream(idleTimeout: Duration?) async throws {
        let (body, source) = AsyncStream<ByteBuffer>.makeStream()
        source.finish()
        #expect(try await body.collect(upTo: 5, idleTimeout: idleTimeout, expectedBytes: 5).readableBytes == 0)
    }

    @Test("bodies past the byte limit fail", arguments: [Duration.seconds(5), nil])
    func testByteLimit(idleTimeout: Duration?) async throws {
        let (body, source) = AsyncStream<ByteBuffer>.makeStream()
        source.yield(Self.chunk("abc"))
        source.yield(Self.chunk("def"))
        source.finish()
        await #expect(throws: NIOTooManyBytesError.self) {
            _ = try await body.collect(upTo: 5, idleTimeout: idleTimeout)
        }
    }

    @Test(
        "a Content-Length over the limit fails before reading the body",
        arguments: [Duration.seconds(5), nil])
    func testContentLengthRejectedEarly(idleTimeout: Duration?) async throws {
        // The body never yields, so only the header check can end this.
        let (stream, source) = AsyncStream<ByteBuffer>.makeStream()
        defer { source.finish() }
        let response = HTTPClientResponse(headers: ["content-length": "6"], body: .stream(stream))
        await #expect(throws: NIOTooManyBytesError.self) {
            _ = try await response.collectBody(upTo: 5, idleTimeout: idleTimeout)
        }
    }

    @Test("a 304 ignores its Content-Length")
    func testNotModifiedIgnoresContentLength() async throws {
        let response = HTTPClientResponse(status: .notModified, headers: ["content-length": "6"], body: .bytes(.init()))
        let body = try await response.collectBody(upTo: 5, idleTimeout: .seconds(5))
        #expect(body.readableBytes == 0)
    }

    @Test("cancellation ends collection with CancellationError")
    func testCancellationPropagates() async throws {
        let (body, source) = AsyncStream<ByteBuffer>.makeStream()
        defer { source.finish() }
        let task = Task { try await body.collect(upTo: 1024, idleTimeout: .seconds(60)) }
        source.yield(Self.chunk("a"))
        try await Task.sleep(for: .milliseconds(100))

        let start = ContinuousClock.now
        task.cancel()
        await #expect(throws: CancellationError.self) { _ = try await task.value }
        #expect(ContinuousClock.now - start < .seconds(2))
    }
}

// MARK: - Response Timeout Bounds Tests

@Suite("Response timeout bounds")
struct ResponseTimeoutBoundsTests {
    @Test(
        "a disabled header timeout leaves regular requests unbounded, and bounds a long poll at its wait time plus 10s",
        arguments: [0, -1] as [Int64])
    func testDisabledTimeoutBoundsLongPoll(seconds: Int64) {
        let timeout = OPA.ResponseTimeout(seconds: seconds)
        #expect(timeout.timeout == nil)
        #expect(timeout.bodyIdleTimeout == nil)
        #expect(timeout.headerDeadline(after: .zero) == .distantFuture)
        #expect(timeout.readTimeout(after: .zero) == nil)

        let before = NIODeadline.now()
        let deadline = timeout.headerDeadline(after: .seconds(30))
        #expect(deadline >= before + .seconds(40))
        #expect(deadline <= .now() + .seconds(40))
        #expect(timeout.readTimeout(after: .seconds(30)) == .seconds(40))
    }

    @Test("an enabled header timeout adds to the long poll wait")
    func testEnabledTimeoutAddsToWait() {
        let timeout = OPA.ResponseTimeout(seconds: 5)
        #expect(timeout.bodyIdleTimeout == .seconds(5))
        #expect(timeout.readTimeout(after: .zero) == .seconds(5))
        #expect(timeout.readTimeout(after: .seconds(30)) == .seconds(35))
        let before = NIODeadline.now()
        let deadline = timeout.headerDeadline(after: .seconds(30))
        #expect(deadline >= before + .seconds(35))
        #expect(deadline <= .now() + .seconds(35))
    }

    @Test("a huge header timeout saturates instead of trapping")
    func testHugeTimeoutSaturates() {
        let timeout = OPA.ResponseTimeout(seconds: .max)
        #expect(timeout.timeout == .nanoseconds(.max))
        #expect(timeout.headerDeadline(after: .zero) == .distantFuture)
        #expect(timeout.headerDeadline(after: .seconds(60)) == .distantFuture)
        #expect(timeout.readTimeout(after: .seconds(60)) == .nanoseconds(.max))
        #expect(timeout.bodyIdleTimeout == .nanoseconds(Int64.max))
    }

    @Test(
        "the service's response_header_timeout_seconds sets the timeout",
        arguments: [(nil, 10), (3, 3), (0, nil)] as [(Int64?, Int64?)])
    func testServiceTimeout(configured: Int64?, expectedSeconds: Int64?) throws {
        let url = try #require(URL(string: "https://example.com"))
        let service = try OPA.ServiceConfig(url: url, responseHeaderTimeoutSeconds: configured)
        #expect(OPA.ResponseTimeout(service: service).timeout == expectedSeconds.map { .seconds($0) })
    }

    /// A configuration with the given read timeout.
    private static func config(read: TimeAmount?) -> HTTPClient.Configuration {
        var config = HTTPClient.Configuration.singletonConfiguration
        config.timeout.read = read
        return config
    }

    /// A source, and whether we own its timeouts. Only a source's case matters
    /// here, not the configuration it carries.
    enum SourceCase: String, CaseIterable, CustomTestStringConvertible {
        case unset, tls, fixed, configuration

        var testDescription: String { rawValue }

        var source: OPA.HTTPClientConfigSource? {
            switch self {
            case .unset: nil
            case .tls: .tls { _ in .makeClientConfiguration() }
            case .fixed: .fixed(HTTPClient.Configuration())
            case .configuration: .configuration { _ in HTTPClient.Configuration() }
            }
        }

        var owned: Bool { self == .unset || self == .tls }
    }

    @Test("a long poll raises the read timeout only when we own the timeouts", arguments: SourceCase.allCases)
    func testLongPollReadTimeout(_ sourceCase: SourceCase) {
        func readTimeout(_ read: TimeAmount?, wait: TimeAmount, timeoutSeconds: Int64 = 10) -> TimeAmount? {
            OPA.HTTPClientConfigSource.raisingReadTimeout(
                of: Self.config(read: read), source: sourceCase.source,
                timeout: OPA.ResponseTimeout(seconds: timeoutSeconds), longPollWait: wait
            ).timeout.read
        }
        #expect(readTimeout(.seconds(90), wait: .seconds(120)) == (sourceCase.owned ? .seconds(130) : .seconds(90)))

        // A disabled header timeout still leaves a long poll 10 seconds past its wait time.
        #expect(
            readTimeout(.seconds(90), wait: .seconds(120), timeoutSeconds: 0)
                == (sourceCase.owned ? .seconds(130) : .seconds(90)))
        #expect(readTimeout(.seconds(90), wait: .zero, timeoutSeconds: 0) == .seconds(90))

        // A read timeout that already covers the wait stays as it is.
        #expect(readTimeout(.seconds(90), wait: .seconds(30)) == .seconds(90))

        // No read timeout means no bound to raise.
        #expect(readTimeout(nil, wait: .seconds(120)) == nil)
    }

    @Test(
        "a long poll gets its own pooled client only when its read timeout is raised",
        arguments: SourceCase.allCases)
    func testLongPollGetsOwnClientOnlyWhenRaised(_ sourceCase: SourceCase) async throws {
        let loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: "https://example.com", responseHeaderTimeoutSeconds: 10),
            httpClientConfig: sourceCase.source)
        let regularPool = OPA.HTTPClientCache.PoolKey(service: "test-svc")

        let regular = try await loader.resolveHTTPClient(longPollWaitSeconds: nil)
        #expect(regular.pool == regularPool)

        // 30s plus the 10s header timeout fits in the singleton's 90s read timeout.
        let short = try await loader.resolveHTTPClient(longPollWaitSeconds: 30)
        #expect(short.pool == regularPool)
        #expect(short.configuration.timeout.read == regular.configuration.timeout.read)

        let long = try await loader.resolveHTTPClient(longPollWaitSeconds: 120)
        if sourceCase.owned {
            #expect(long.pool == OPA.HTTPClientCache.PoolKey(service: "test-svc", longPollWaitSeconds: 120))
            #expect(long.configuration.timeout.read == .seconds(130))
        } else {
            #expect(long.pool == regularPool)
            #expect(long.configuration.timeout.read == regular.configuration.timeout.read)
        }
    }
}
