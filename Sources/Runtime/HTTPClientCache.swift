import AsyncHTTPClient
import Logging
import NIOCore  // EventLoopGroup
import NIOSSL  // TLSConfiguration
import Rego
import Synchronization  // Mutex

extension OPA {
    /// A cache of long-lived ``HTTPClient`` instances, one per service, so
    /// that bundle loaders can benefit from connection pooling done by the clients.
    ///
    /// ## Design
    ///
    /// The ``HTTPClientCache`` manages the life cycle of ``HTTPClient``
    /// instances, and ensures that bundle loaders are not setting up and tearing
    /// down clients constantly. Each ``HTTPClient`` manages its own connection
    /// pool, so under normal operation bundle fetches from the same service
    /// should use connections from that pool rather than opening new connections.
    ///
    /// A fundamental limitation of the the AsyncHTTPClient library is that
    /// different TLS configs require different ``HTTPClient`` instances. This
    /// does put an upper limit on how much connection pooling and reuse is
    /// possible, but there is still substantial benefit for ``Runtime``
    /// instances in normal usage.
    ///
    /// ## Cache identity
    ///
    /// Entries are keyed by service name, and validated on every lookup
    /// against the resolved `HTTPClient.Configuration`. When the resolved
    /// configuration changes (e.g. a rotated client certificate), the stale
    /// client is evicted and a new one built. The comparison covers the
    /// fields listed on `configsEquivalentForPooling` and rebuilds
    /// conservatively. A change only in a field it doesn't compare needs a
    /// manual eviction. The built-in loaders pool a long poll apart from
    /// regular requests when they raise its read timeout, with one client per
    /// service and long poll wait.
    ///
    /// ## Concurrency
    ///
    /// State is guarded by a single `Mutex`, which is never held across an
    /// `await`. A lookup compares configurations outside the lock, and only
    /// installs a new client if the entry it compared against is still current.
    /// `HTTPClient.shutdown()` always runs *after* the lock is released.
    public final class HTTPClientCache: Sendable {
        /// Identifies a pooled client.
        struct PoolKey: Hashable, Sendable {
            let service: String

            /// The long poll wait in seconds for a long poll whose read timeout
            /// we raised, or nil for a client shared with regular requests.
            var longPollWaitSeconds: Int64? = nil
        }

        private struct Entry: Sendable {
            let client: HTTPClient
            let configuration: HTTPClient.Configuration
        }

        private let entries = Mutex<[PoolKey: Entry]>([:])
        private let eventLoopGroup: any EventLoopGroup
        private let logger: Logger

        /// Uses the process-wide singleton `EventLoopGroup`. Public so callers
        /// building their own bundle management can share a warm client pool
        /// across loaders without a ``Runtime``.
        public convenience init(logger: Logger? = nil) {
            self.init(eventLoopGroup: .singletonMultiThreadedEventLoopGroup, logger: logger)
        }

        init(eventLoopGroup: any EventLoopGroup, logger: Logger? = nil) {
            self.eventLoopGroup = eventLoopGroup
            self.logger = logger ?? Logger(label: "swift-opa.http-client-cache")
        }

        deinit {
            // Safety net: if the cache is torn down without an explicit
            // `shutdownAll()` (e.g. a loader built for a one-off `load()`
            // outside a running `Runtime`), shut down any remaining clients so
            // they don't trip `HTTPClient`'s "not shut down before deinit"
            // error. The detached task retains the clients until their
            // shutdown completes.
            let remaining: [HTTPClient] = entries.withLock { entries in
                let all = entries.values.map(\.client)
                entries.removeAll()
                return all
            }
            guard !remaining.isEmpty else { return }
            Task {
                for client in remaining {
                    try? await client.shutdown()
                }
            }
        }

        // MARK: - Client usage

        /// Runs `body` with an `HTTPClient` appropriate for `service` and
        /// `configuration`.
        ///
        /// When `cache` is non-nil the client is drawn from (or added to) the
        /// cache and is *not* shut down afterwards. When `cache` is nil (a
        /// loader constructed without a `Runtime` to own client lifecycle),
        /// an ephemeral client is created and shut down around `body`, exactly
        /// as the SDK behaved before client caching existed.
        public static func withClient<T>(
            cache: OPA.HTTPClientCache?,
            service: String,
            configuration: HTTPClient.Configuration,
            backgroundActivityLogger: Logger? = nil,
            isolation: isolated (any Actor)? = #isolation,
            _ body: (HTTPClient) async throws -> sending T
        ) async throws -> T {
            try await withClient(
                cache: cache, pool: PoolKey(service: service), configuration: configuration,
                backgroundActivityLogger: backgroundActivityLogger, isolation: isolation, body)
        }

        /// Runs `body` with an `HTTPClient` for `pool`, like the public
        /// `withClient(cache:service:configuration:)`.
        static func withClient<T>(
            cache: OPA.HTTPClientCache?,
            pool: PoolKey,
            configuration: HTTPClient.Configuration,
            backgroundActivityLogger: Logger?,
            isolation: isolated (any Actor)? = #isolation,
            _ body: (HTTPClient) async throws -> sending T
        ) async throws -> T {
            if let cache {
                let client = cache.client(pool: pool, configuration: configuration)
                return try await body(client)
            }
            return try await HTTPClient.withHTTPClient(
                eventLoopGroup: .singletonMultiThreadedEventLoopGroup,
                configuration: configuration,
                backgroundActivityLogger: backgroundActivityLogger,
                body
            )
        }

        /// Returns the cached client for `service`, rebuilding it when the
        /// resolved configuration has changed since the last call. Any
        /// superseded client is shut down on a detached task. Note that
        /// `HTTPClient.shutdown()` closes the client's connections rather than
        /// draining them, so a request in flight on the superseded client is
        /// interrupted.
        public func client(service: String, configuration: HTTPClient.Configuration) -> HTTPClient {
            self.client(pool: PoolKey(service: service), configuration: configuration)
        }

        /// Returns the cached client for `pool`, like ``client(service:configuration:)``.
        func client(pool: PoolKey, configuration: HTTPClient.Configuration) -> HTTPClient {
            while true {
                // We compare outside the lock, since the TLS comparison uses reflection.
                let existing = entries.withLock { $0[pool] }
                if let existing,
                    Self.configsEquivalentForPooling(existing.configuration, configuration, logger: self.logger)
                {
                    return existing.client
                }
                let replacement: (fresh: HTTPClient, stale: HTTPClient?)? = entries.withLock { entries in
                    // Another caller changed the entry since our snapshot, so we compare again.
                    guard entries[pool]?.client === existing?.client else { return nil }
                    let fresh = HTTPClient(eventLoopGroup: self.eventLoopGroup, configuration: configuration)
                    entries[pool] = Entry(client: fresh, configuration: configuration)
                    return (fresh, existing?.client)
                }
                guard let replacement else { continue }
                if let stale = replacement.stale {
                    self.shutdownDetached(stale)
                }
                return replacement.fresh
            }
        }

        /// The services with a cached client. For tests and diagnostics.
        var cachedServices: Set<String> {
            entries.withLock { Set($0.keys.map(\.service)) }
        }

        // MARK: - Eviction

        /// Evicts and shuts down the cached clients for the given services.
        /// Used when a config generation change drops services from the config.
        public func evict(services: some Sequence<String>) {
            let services = Set(services)
            self.evict { services.contains($0.service) }
        }

        /// Evicts and shuts down every cached client whose service is not in
        /// `services`. Called when a new config generation is applied, so that
        /// clients for services that are no longer referenced are released
        /// promptly rather than lingering until teardown.
        public func retainOnly(services: Set<String>) {
            self.evict { !services.contains($0.service) }
        }

        /// Evicts and shuts down the cached clients whose keys match `isStale`.
        private func evict(where isStale: (PoolKey) -> Bool) {
            let stale: [HTTPClient] = entries.withLock { entries in
                let removed = entries.filter { isStale($0.key) }
                for key in removed.keys {
                    entries.removeValue(forKey: key)
                }
                return removed.values.map(\.client)
            }
            for client in stale {
                self.shutdownDetached(client)
            }
        }

        /// Evicts and shuts down every cached client, leaving the cache usable
        /// (a subsequent lookup builds fresh clients). Unlike ``shutdownAll()``
        /// this does not await the shutdowns, so it is safe to call while the
        /// `Runtime` keeps running. Any request in flight on an evicted client
        /// is interrupted.
        public func evictAll() {
            let stale: [HTTPClient] = entries.withLock { entries in
                let all = entries.values.map(\.client)
                entries.removeAll()
                return all
            }
            for client in stale {
                self.shutdownDetached(client)
            }
        }

        /// Evicts and shuts down every cached client, concurrently. Called on
        /// `Runtime` teardown, after all pollers have stopped using their
        /// clients, so shutdown latency is bounded by the slowest single client.
        public func shutdownAll() async {
            let clients: [HTTPClient] = entries.withLock { entries in
                let all = entries.values.map(\.client)
                entries.removeAll()
                return all
            }
            let logger = self.logger
            await withTaskGroup(of: Void.self) { group in
                for client in clients {
                    group.addTask {
                        do {
                            try await client.shutdown()
                        } catch {
                            logger.debug("HTTPClient shutdown error during shutdownAll: \(error)")
                        }
                    }
                }
            }
        }

        private func shutdownDetached(_ client: HTTPClient) {
            let logger = self.logger
            Task {
                do {
                    try await client.shutdown()
                } catch {
                    logger.debug("HTTPClient shutdown error during eviction: \(error)")
                }
            }
        }

        // MARK: - Configuration equivalence

        /// Equivalence check for pooling: reports `true` only when the fields
        /// compared below all match, so we rebuild conservatively.
        ///
        /// We compare TLS field by field via reflection, in ``tlsFieldsEqual(_:_:)``.
        /// If reflection doesn't show `TLSConfiguration`'s fields, we fall back
        /// to NIOSSL's `bestEffortEquals`, which can only cause rebuilds, and warn
        /// once on `logger`. We also compare the
        /// publicly-comparable fields that affect connection identity or behavior.
        /// We skip fields that are not publicly comparable (`redirectConfiguration`,
        /// `decompression`) and observability hooks (`tracing`, the debug
        /// initializers). A caller who varies only those fields out-of-band can
        /// force a rebuild via the `Runtime`'s manual eviction API.
        ///
        /// If NIOSSL made `TLSConfiguration` `Equatable`, and AsyncHTTPClient did
        /// the same for `HTTPClient.Configuration`, we could drop the reflection
        /// and compare the skipped fields too.
        static func configsEquivalentForPooling(
            _ a: HTTPClient.Configuration,
            _ b: HTTPClient.Configuration,
            logger: Logger? = nil
        ) -> Bool {
            guard Self.tlsConfigsEqual(a.tlsConfiguration, b.tlsConfiguration, logger: logger) else {
                return false
            }
            return a.timeout.connect == b.timeout.connect
                && a.timeout.read == b.timeout.read
                && a.timeout.write == b.timeout.write
                && a.connectionPool == b.connectionPool
                && a.proxy == b.proxy
                && a.httpVersion == b.httpVersion
                && a.dnsOverride == b.dnsOverride
                && a.dnsResolver == b.dnsResolver
                && a.networkFrameworkWaitForConnectivity == b.networkFrameworkWaitForConnectivity
                && a.maximumUsesPerConnection == b.maximumUsesPerConnection
                && a.enableMultipath == b.enableMultipath
                && a.localAddress == b.localAddress
        }

        private static func tlsConfigsEqual(
            _ a: TLSConfiguration?, _ b: TLSConfiguration?, logger: Logger?
        ) -> Bool {
            switch (a, b) {
            case (nil, nil):
                return true
            case (let lhs?, let rhs?):
                if let equal = tlsFieldsEqual(lhs, rhs) { return equal }
                warnFieldWalkUnavailable(logger)
                return lhs.bestEffortEquals(rhs)
            default:
                return false
            }
        }

        /// Whether we've already warned about falling back to `bestEffortEquals`,
        /// so we warn once per process.
        private static let warnedFieldWalkUnavailable = Atomic<Bool>(false)

        /// Warns once that we fell back to `bestEffortEquals`. Its unset-PSK bug
        /// makes equal TLS configurations compare unequal, so without our field
        /// walk the cache may rebuild a client on every request. The warning makes
        /// that visible instead of a silent slowdown.
        private static func warnFieldWalkUnavailable(_ logger: Logger?) {
            guard let logger else { return }
            let (first, _) = warnedFieldWalkUnavailable.compareExchange(
                expected: false, desired: true, ordering: .relaxed)
            guard first else { return }
            logger.warning(
                """
                Reflection doesn't show NIOSSL's TLSConfiguration fields, so we \
                compare TLS configurations with bestEffortEquals. Pooled HTTP \
                clients may be rebuilt on every request.
                """
            )
        }

        /// Whether reflection shows `TLSConfiguration`'s stored fields. We check
        /// once, on a default configuration. Reflection shows none when NIOSSL
        /// was built without reflection metadata, or under Embedded Swift.
        static let tlsFieldWalkAvailable: Bool = {
            let probe = TLSConfiguration.makeClientConfiguration()
            return !(probe is any CustomReflectable) && !Mirror(reflecting: probe).children.isEmpty
        }()

        /// Compares every stored field of `a` and `b`, or returns nil when
        /// reflection doesn't show them (see ``tlsFieldWalkAvailable``).
        ///
        /// NIOSSL's `bestEffortEquals` compares the raw bytes of the PSK provider
        /// optionals, and an unset one can hold stale bytes. So we compare an
        /// `Equatable` field by value. Any other field (closures, and anything
        /// NIOSSL adds that isn't `Equatable`) matches when unset on both sides,
        /// or when its stored bytes match, which only a copy does.
        static func tlsFieldsEqual(_ a: TLSConfiguration, _ b: TLSConfiguration) -> Bool? {
            guard tlsFieldWalkAvailable else { return nil }
            let lhs = Mirror(reflecting: a).children
            let rhs = Mirror(reflecting: b).children
            return zip(lhs, rhs).allSatisfy { l, r in
                if let value = l.value as? any Equatable { return value.isEqual(to: r.value) }
                if isNil(l.value) || isNil(r.value) { return isNil(l.value) && isNil(r.value) }
                return sameBytes(l.value, r.value)
            }
        }

        private static func isNil(_ value: Any) -> Bool {
            let mirror = Mirror(reflecting: value)
            return mirror.displayStyle == .optional && mirror.children.isEmpty
        }

        /// Compares the stored bytes, so closures match only as copies (as in NIOSSL).
        /// We only call this on set values. Bytes that differ only in padding make
        /// equal values compare unequal, which only costs a rebuild.
        ///
        /// We open `a` explicitly, so we compare its payload rather than the
        /// `Any` box around it.
        private static func sameBytes(_ a: Any, _ b: Any) -> Bool {
            func compare<T>(_ a: T) -> Bool {
                guard let b = b as? T else { return false }
                return withUnsafeBytes(of: a) { lhs in
                    withUnsafeBytes(of: b) { lhs.elementsEqual($0) }
                }
            }
            return _openExistential(a, do: compare)
        }
    }
}

extension Equatable {
    fileprivate func isEqual(to other: Any) -> Bool {
        (other as? Self) == self
    }
}
