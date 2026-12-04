import AsyncHTTPClient
import Config
import NIOConcurrencyHelpers  // NIOLockedValueBox
import NIOCore
import NIOHTTP1  // HTTPMethod
import NIOSSL
import Rego

extension OPA {
    /// Supplies a `TLSConfiguration` on demand.
    public typealias TLSConfigurationProvider = @Sendable () async throws -> TLSConfiguration

    /// Supplies a complete `HTTPClient.Configuration` on demand.
    public typealias HTTPClientConfigurationProvider = @Sendable () async throws -> HTTPClient.Configuration

    /// Where an HTTP bundle loader gets its `HTTPClient.Configuration`.
    ///
    /// The closure cases are invoked on every `load()` and make the caller the
    /// sole owner of TLS: nothing from the OPA config contributes to
    /// `tlsConfiguration`.
    ///
    /// Whatever the source, the built-in loaders bound each request by the
    /// service's `response_header_timeout_seconds` (10s by default, 0 or less
    /// disables it). It caps the wait for response headers, and then each wait
    /// for a response body chunk. A long poll gets its wait time on top of the
    /// header bound, or its wait time plus 10 seconds when the bound is disabled.
    public enum HTTPClientConfigSource: Sendable {
        /// A configuration fixed at construction time, timeouts included.
        ///
        /// AsyncHTTPClient's `read` timeout runs while a server holds a long poll,
        /// so set it above the long polling wait time plus `response_header_timeout_seconds`.
        case fixed(HTTPClient.Configuration)

        /// TLS from the provider, and every other field from
        /// `HTTPClient.Configuration.singletonConfiguration`.
        ///
        /// The built-in loaders raise the `read` timeout when a request needs
        /// longer, such as a long poll.
        case tls(TLSConfigurationProvider)

        /// The whole configuration from the provider, timeouts included. The
        /// `response_header_timeout_seconds` bounds still apply on top (0 or less disables them).
        ///
        /// AsyncHTTPClient's `read` timeout runs while a server holds a long poll,
        /// so set it above the long polling wait time plus `response_header_timeout_seconds`.
        case configuration(HTTPClientConfigurationProvider)
    }
}

extension OPA.HTTPClientConfigSource {
    /// Whether we own the resolved configuration's timeouts. We do for `nil`
    /// and ``tls(_:)`` (singleton based), and the caller does for
    /// ``fixed(_:)`` and ``configuration(_:)``.
    static func ownsTimeouts(_ source: Self?) -> Bool {
        switch source {
        case .none, .tls: true
        case .fixed, .configuration: false
        }
    }

    /// Returns `configuration` with its `read` timeout raised to cover the
    /// header wait of a request with long poll `wait`, when we own the timeouts.
    ///
    /// AsyncHTTPClient's read timeout runs from when the request is sent. We
    /// leave a nil read timeout (no bound), a longer one, and an unbounded
    /// header wait alone.
    static func raisingReadTimeout(
        of configuration: HTTPClient.Configuration,
        source: Self?,
        timeout: OPA.ResponseTimeout,
        longPollWait wait: TimeAmount
    ) -> HTTPClient.Configuration {
        guard ownsTimeouts(source), let read = configuration.timeout.read,
            let needed = timeout.readTimeout(after: wait), needed > read
        else { return configuration }
        var raised = configuration
        raised.timeout.read = needed
        return raised
    }
}

extension OPA {
    /// The bounds a service's `response_header_timeout_seconds` puts on a
    /// request. It caps the wait for response headers, and then each wait for
    /// the next response body chunk.
    struct ResponseTimeout: Sendable {
        /// The timeout, or nil when it's disabled.
        let timeout: TimeAmount?

        /// A timeout of `timeout`, or a disabled one when nil.
        init(timeout: TimeAmount?) {
            self.timeout = timeout
        }

        /// A timeout of `seconds`, where 0 or less disables it. Huge values
        /// saturate like NIO's `TimeAmount`.
        init(seconds: Int64) {
            self.init(timeout: seconds > 0 ? .seconds(seconds) : nil)
        }

        /// The service's `response_header_timeout_seconds` (10 seconds when unset).
        init(service: OPA.ServiceConfig) {
            self.init(
                seconds: service.responseHeaderTimeoutSeconds ?? OPA.ServiceConfig.defaultResponseHeaderTimeoutSeconds)
        }

        /// The `execute` deadline, which is `wait` plus the timeout. With the
        /// timeout disabled, a regular request has no deadline, and a long poll
        /// gets its wait time plus 10 seconds.
        ///
        /// AsyncHTTPClient drops the deadline once the response head arrives.
        /// Unlike Go's `ResponseHeaderTimeout`, it also covers connection pool
        /// queueing, connecting, and all redirect hops.
        func headerDeadline(after wait: TimeAmount) -> NIODeadline {
            guard let headerWait = readTimeout(after: wait) else { return .distantFuture }
            // NIODeadline addition saturates at distantFuture.
            return .now() + headerWait
        }

        /// The longest wait for the next response body chunk, or nil when disabled.
        var bodyIdleTimeout: Duration? {
            timeout.map(Duration.init)
        }

        /// The longest wait for response headers, which a request's read timeout
        /// has to cover, or nil when the wait is unbounded. This is `wait` plus
        /// the timeout, saturating at `Int64.max` nanoseconds.
        ///
        /// With the timeout disabled, a long poll gets its wait time plus 10
        /// seconds, so a server that holds it for the full wait time doesn't
        /// race our bound.
        func readTimeout(after wait: TimeAmount) -> TimeAmount? {
            let slack: TimeAmount
            if let timeout {
                slack = timeout
            } else if wait > .zero {
                slack = .seconds(OPA.ServiceConfig.defaultResponseHeaderTimeoutSeconds)
            } else {
                return nil
            }
            let (sum, overflow) = wait.nanoseconds.addingReportingOverflow(slack.nanoseconds)
            return .nanoseconds(overflow ? .max : sum)
        }
    }
}

extension HTTPClient {
    /// Executes `request` within `timeout`, and collects up to `maxBodyBytes`
    /// of the response body.
    func execute(
        _ request: HTTPClientRequest,
        boundedBy timeout: OPA.ResponseTimeout,
        longPollWait: TimeAmount = .zero,
        maxBodyBytes: Int,
        bodyError: (_ cause: any Error, _ response: HTTPClientResponse) -> any Error
    ) async throws -> (response: HTTPClientResponse, body: ByteBuffer) {
        let response = try await self.execute(request, deadline: timeout.headerDeadline(after: longPollWait))
        do {
            let body = try await response.collectBody(upTo: maxBodyBytes, idleTimeout: timeout.bodyIdleTimeout)
            return (response, body)
        } catch {
            throw bodyError(error, response)
        }
    }
}

extension HTTPClientResponse {
    /// Collects the body like `body.collect(upTo:)`, and bounds each wait for
    /// the next chunk by `idleTimeout` (unbounded when nil).
    ///
    /// Like AsyncHTTPClient, we reject a `Content-Length` over `maxBytes` with
    /// `NIOTooManyBytesError` before reading any of the body.
    func collectBody(upTo maxBytes: Int, idleTimeout: Duration?) async throws -> ByteBuffer {
        // This mirrors the Content-Length precheck in AsyncHTTPClient's `collect(upTo:)`,
        // which expects no body for these, whatever the header says.
        let hasBody = self.status != .notModified && self.history.last?.request.method != .HEAD
        let length = hasBody ? self.headers["content-length"].first.flatMap({ Int($0, radix: 10) }) : nil
        if let length, length > maxBytes {
            throw NIOTooManyBytesError(maxBytes: maxBytes)
        }
        return try await self.body.collect(upTo: maxBytes, idleTimeout: idleTimeout, expectedBytes: length)
    }
}

extension AsyncSequence where Self: Sendable, Element == ByteBuffer {
    /// Collects up to `maxBytes`, throwing `NIOTooManyBytesError` past that.
    ///
    /// Each wait for the next chunk is bounded by `idleTimeout` (unbounded when
    /// nil). We throw ``ResponseBodyIdleTimeoutError`` once a wait runs over,
    /// so a slow but steady body still succeeds. Cancellation propagates as `CancellationError`.
    ///
    /// We append to the first chunk's buffer, and reserve `expectedBytes` up
    /// front when it's within `maxBytes`.
    ///
    /// AsyncHTTPClient has no timeout for the gaps between body chunks, so we
    /// race two child tasks. One collects the body and records when each chunk
    /// arrives. The other is a watchdog that sleeps until the current gap would
    /// run over, and throws if no chunk arrived by then. Whichever finishes
    /// first decides the result, and we cancel the other. One watchdog for the
    /// whole body costs less than racing a timer against every chunk.
    func collect(upTo maxBytes: Int, idleTimeout: Duration?, expectedBytes: Int? = nil) async throws -> ByteBuffer {
        guard let idleTimeout else {
            return try await self.collectChunks(upTo: maxBytes, expectedBytes: expectedBytes, onChunk: {})
        }
        let clock = ContinuousClock()
        let lastChunk = NIOLockedValueBox(clock.now)
        return try await withThrowingTaskGroup(of: ByteBuffer.self) { group in
            group.addTask {
                try await self.collectChunks(upTo: maxBytes, expectedBytes: expectedBytes) {
                    lastChunk.withLockedValue { $0 = clock.now }
                }
            }
            group.addTask {
                // We wake when the current gap would run over, and fail if no chunk arrived in it.
                while true {
                    let now = clock.now
                    let deadline = lastChunk.withLockedValue { $0 } + idleTimeout
                    guard deadline > now else { throw ResponseBodyIdleTimeoutError(timeout: idleTimeout) }
                    // A huge timeout's deadline traps `Task.sleep`, so we sleep at most a day per wake.
                    try await Task.sleep(until: Swift.min(deadline, now + longestIdleSleep), clock: clock)
                }
            }
            // The first child to finish decides, and we cancel the other.
            for try await result in group {
                group.cancelAll()
                return result
            }
            throw CancellationError()
        }
    }

    /// Collects every chunk up to `maxBytes`, calling `onChunk` after each one.
    private func collectChunks(
        upTo maxBytes: Int, expectedBytes: Int?, onChunk: () -> Void
    ) async throws -> ByteBuffer {
        var chunks = self.makeAsyncIterator()
        guard var collected = try await chunks.next() else {
            try Task.checkCancellation()
            return ByteBuffer()
        }
        guard collected.readableBytes <= maxBytes else { throw NIOTooManyBytesError(maxBytes: maxBytes) }
        onChunk()
        if let expectedBytes, expectedBytes <= maxBytes, expectedBytes > collected.readableBytes {
            collected.reserveCapacity(minimumWritableBytes: expectedBytes - collected.readableBytes)
        }
        while let chunk = try await chunks.next() {
            guard chunk.readableBytes <= maxBytes - collected.readableBytes else {
                throw NIOTooManyBytesError(maxBytes: maxBytes)
            }
            collected.writeImmutableBuffer(chunk)
            onChunk()
        }
        // Some sequences end early instead of throwing when cancelled.
        try Task.checkCancellation()
        return collected
    }
}

/// The longest single sleep of the body idle watchdog.
private let longestIdleSleep = Duration.seconds(86_400)
