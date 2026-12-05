import AST
import AsyncHTTPClient
import Config
import Foundation
import Logging
import Rego
import RegoExtensions
import SWCompression
import Synchronization

// TODO: Provide a rough equivalent of hooks.Hooks, once we have appropriate infrastructure to warrant it.
// TODO: Port over the hacky bundle compilation via shell-out-to-OPA approach, and add a CLI flag to force SHA sum check before executing. (Maybe also a compile flag/trait?)

extension OPA {
    /// Runtime represents an instance of a Rego policy engine,
    /// and can be started with several options that control
    /// configuration, logging, and lifecycle.
    ///
    /// It is intended to provide a "policy decision point (PDP)
    /// in a box", and is meant to be embedded into larger Swift
    /// applications. Once configured, the Runtime will
    /// automatically handle applying updates to the underlying
    /// policy and data stores as needed.
    ///
    /// ## Concurrency
    ///
    /// `Runtime` is a `final class` that conforms to `Sendable`. Config state
    /// lives in one `Mutex<State>`, and bundle state lives in its own
    /// `Mutex<BundleStore>`. Neither lock is held
    /// across an `await`, so all long-running async work (bundle/config
    /// fetches, bundle set preparation, evaluation) runs lock-free. The locks
    /// are taken only for short, synchronous critical sections that read or
    /// publish snapshots.
    ///
    /// ## Lifecycle
    ///
    /// After initialization, call ``run()`` to start background workers
    /// (config providers like discovery, bundle polling, etc.). The `run()`
    /// method blocks until the enclosing `Task` is cancelled, at which
    /// point all workers are torn down via structured concurrency.
    ///
    /// ```swift
    /// let runtime = try OPA.Runtime(config: myConfig)
    /// let runtimeTask = Task { try await runtime.run() }
    ///
    /// // Make policy decisions at any time while run() is active:
    /// let result = try await runtime.decision("authz/allow", input: myInput)
    ///
    /// // Shut down when done:
    /// runtimeTask.cancel()
    /// ```
    ///
    /// Bundles are only loaded while `run()` is active, and several `run()`
    /// calls may share one Runtime. One activation task, which lives as long
    /// as the Runtime, enforces each download. A downloaded
    /// bundle set becomes active once it prepares successfully, and the last
    /// good set stays active if a newer one fails.
    public final class Runtime: Sendable {
        // MARK: Immutable state

        /// The immutable boot configuration. Retained for merge precedence
        /// when a config provider produces new configuration.
        public let bootConfig: OPA.Config

        /// The ID this Runtime instance uses to identify itself in logs and traces.
        public let instanceID: String

        /// A set of additional builtins that will be provided to the Engine
        /// when bundles are prepared.
        public let customBuiltins: [String: Rego.BuiltinImpl]

        /// Custom HTTP headers set on every request made by HTTP-based
        /// bundle loaders, including the discovery bundle loader.
        ///
        /// Note: These headers are merged *over* the per-service headers
        /// from the OPA config's `services.<name>.headers`, so an injected
        /// header wins on conflicts. Credential handlers, `ETag` caching,
        /// and long-polling headers are applied afterwards and will
        /// overwrite any conflicting values.
        public let headers: [String: String]?

        /// Where HTTP-based bundle/discovery loader get their
        /// `HTTPClient.Configuration`. Forwarded verbatim.
        public let httpClientConfig: HTTPClientConfigSource?

        /// Cache of long-lived `HTTPClient`s shared by all HTTP-based bundle
        /// loaders (including the discovery loader), so TCP/TLS connections
        /// stay warm across polls. Internal: consumers control it through
        /// ``evictCachedHTTPClient(forService:)`` / ``evictAllCachedHTTPClients()``.
        /// Shut down when `run()` returns.
        let httpClientCache: OPA.HTTPClientCache

        /// Bundle loader type list to use for loading bundles. Ordered by priority.
        private let bundleLoaders: [BundleLoader.Type]

        /// Factory that selects and constructs bundle loaders from the configured
        /// loader-type list and the injected HTTP inputs.
        private let loaderFactory: OPA.BundleLoaderFactory

        public let logger: Logger

        // MARK: Mutable state (guarded by `state`)

        private struct State {
            // --- Configuration ---
            var activeConfig: OPA.Config
            var latestConfig: Result<OPA.Config, any Swift.Error>?
            /// Optional config provider (e.g. discovery) that produces
            /// configuration updates over time. Built at init from the boot
            /// config or injected directly as an init parameter.
            var configProvider: (any OPA.ConfigProvider)?
        }
        private let state: Mutex<State>

        /// The downloaded and enforced bundles. Only the activation task should be
        /// changing what is enforced.
        let bundleStore = Mutex(OPA.BundleStore())
        /// Wakes the activation task. A waiter resumes once the store has no
        /// unhandled changes.
        private let activationWakeups: AsyncStream<CheckedContinuation<Void, Never>?>.Continuation

        // MARK: Public synchronous accessors
        //
        // Each accessor below briefly takes the lock and returns a
        // by-value snapshot.

        /// The active configuration this Runtime is using.
        public var activeConfig: OPA.Config {
            state.withLock { $0.activeConfig }
        }

        /// Result of the last config load attempt.
        public var latestConfig: Result<OPA.Config, any Swift.Error>? {
            state.withLock { $0.latestConfig }
        }

        /// Snapshot of the currently-active (enforced) bundles.
        public var bundles: [String: OPA.Bundle] {
            bundleStore.withLock { $0.bundles }
        }

        /// Snapshot of every configured bundle's status paired with its live
        /// bundle payload.
        public func activeBundles() -> [String: OPA.BundleStatus] {
            bundleStore.withLock { $0.activeBundles() }
        }

        /// Cheaper metadata-only snapshot (no bundle payloads copied), modeled on
        /// OPA's Status API `"bundles"` section.
        public func activeBundleMetadata() -> [String: OPA.BundleStatusMetadata] {
            bundleStore.withLock { $0.activeBundleMetadata() }
        }

        /// Always empty, since every entrypoint is prepared when its bundles activate.
        @available(
            *, deprecated,
            message: "Every entrypoint is prepared when its bundles activate, so queries need no registering."
        )
        public var queries: Set<String> { [] }

        /// The async-only builtins registered with this Runtime, derived from ``customBuiltins``.
        public var customAsyncBuiltins: [String: Rego.AsyncBuiltin] {
            customBuiltins.compactMapValues {
                guard case .asyncOnly(let f) = $0 else { return nil }
                return f
            }
        }

        /// The synchronous builtins registered with this Runtime, derived from ``customBuiltins``.
        public var customSyncBuiltins: [String: Rego.SyncBuiltin] {
            customBuiltins.compactMapValues {
                guard case .sync(let f) = $0 else { return nil }
                return f
            }
        }

        // MARK: Init

        /// Initialize a Runtime with the given boot configuration.
        ///
        /// If the boot config contains a `discovery` section and no explicit
        /// `configProvider` is supplied, a ``DiscoveryConfigProvider`` is
        /// created automatically.
        ///
        /// Note: No bundle fetching occurs until `run()` is called.
        ///
        /// - Parameters:
        ///   - config: The boot configuration.
        ///   - instanceID: An identifier for this Runtime instance.
        ///   - headers: Custom HTTP headers to set on every request made by
        ///     HTTP-based bundle loaders, including the discovery bundle loader.
        ///   - httpClientConfig: Where bundle loaders get their HTTP client configuration.
        ///     Provider closures receive the ``OPA/ServiceInfo`` of each client's service.
        ///   - bundleLoaders: BundleLoader types to use, in priority order.
        ///   - configProvider: An optional config provider. If nil and `config.discovery`
        ///     is set, a ``DiscoveryConfigProvider`` is created automatically.
        ///   - customBuiltins: A dictionary of custom `Rego.BuiltinImpl` implementations
        ///     to use with the `OPA.Engine` when bundles are prepared.
        public init(
            config: OPA.Config,
            instanceID: String = UUID().uuidString,
            headers: [String: String]? = nil,
            httpClientConfig: HTTPClientConfigSource? = nil,
            bundleLoaders: [BundleLoader.Type] = [
                OPA.DiskBasedBundleLoader.self,
                OPA.RESTClientBundleLoader.self,
            ],
            configProvider: (any OPA.ConfigProvider)? = nil,
            customBuiltins: [String: Rego.BuiltinImpl] = [:],
            logger: Logger? = nil
        ) throws {
            self.bootConfig = config
            self.instanceID = instanceID
            self.customBuiltins = SDKBuiltinFuncs.sdkDefaultBuiltins.merging(
                customBuiltins, uniquingKeysWith: { (_, new) in new })
            self.headers = headers
            self.httpClientConfig = httpClientConfig
            self.bundleLoaders = bundleLoaders
            self.logger = logger ?? Logger(label: "swift-opa.runtime:\(instanceID)")
            let (activations, activationWakeups) = AsyncStream.makeStream(
                of: CheckedContinuation<Void, Never>?.self)
            self.activationWakeups = activationWakeups
            self.httpClientCache = OPA.HTTPClientCache(
                logger: self.logger)
            self.loaderFactory = OPA.BundleLoaderFactory(
                loaderTypes: bundleLoaders,
                headers: headers,
                httpClientConfig: self.httpClientConfig,
                httpClientCache: self.httpClientCache,
                logger: self.logger)

            // Build config provider.
            let resolvedProvider: (any OPA.ConfigProvider)?
            if let configProvider {
                self.logger.debug("Using injected config provider.")
                resolvedProvider = configProvider
            } else if config.discovery != nil {
                self.logger.debug("Boot config has a discovery section. Building DiscoveryConfigProvider.")
                do {
                    resolvedProvider = try DiscoveryConfigProvider(
                        bootConfig: config,
                        bundleLoaders: bundleLoaders,
                        headers: headers,
                        httpClientConfig: self.httpClientConfig,
                        httpClientCache: self.httpClientCache,
                        logger: self.logger)
                } catch {
                    self.logger.error("Failed to construct DiscoveryConfigProvider from boot config: \(error)")
                    throw error
                }
            } else {
                resolvedProvider = nil
            }

            self.state = Mutex(
                State(
                    activeConfig: config,
                    latestConfig: nil,
                    configProvider: resolvedProvider))

            // One task runs every activation, so they never overlap. It holds the
            // Runtime only during a pass, so it ends once the Runtime is released.
            Task { [weak self] in
                for await waiter in activations {
                    await self?.runActivation()
                    waiter?.resume()
                }
            }
        }

        deinit {
            activationWakeups.finish()
        }
    }
}

// MARK: - Query & Decision

extension OPA.Runtime {
    /// Does nothing, since every entrypoint is prepared when its bundles activate.
    @available(
        *, deprecated,
        message: "Every entrypoint is prepared when its bundles activate, so queries need no registering."
    )
    public func addQuery(_ query: String) {}

    /// Does nothing, since every entrypoint is prepared when its bundles activate.
    @available(
        *, deprecated,
        message: "Every entrypoint is prepared when its bundles activate, so queries need no registering."
    )
    public func addQueries<S>(_ queries: S) where String == S.Element, S: Sequence {}

    /// Does nothing, since every entrypoint is prepared when its bundles activate.
    @available(
        *, deprecated,
        message: "Every entrypoint is prepared when its bundles activate, so queries need no registering."
    )
    public func removeQuery(_ query: String) {}

    /// Does nothing, since every entrypoint is prepared when its bundles activate.
    @available(
        *, deprecated,
        message: "Every entrypoint is prepared when its bundles activate, so queries need no registering."
    )
    public func removeQueries<S>(_ queries: S) where String == S.Element, S: Sequence {}

    /// `decision` generates a policy decision from a query, using
    /// a provided input value.
    ///
    /// The query is evaluated against the active bundle set, which is
    /// prepared once when it activates.
    ///
    /// - Throws: ``RuntimeError`` with code ``RuntimeError/Code/bundleUnpreparedError``
    ///   when no bundle set is active yet, or a `RegoError` when the query is not
    ///   served by the active bundles (`unknownQuery`), is not a `data` query
    ///   (`unsupportedQuery`), or fails to evaluate.
    public func decision(
        _ query: String,
        input: AST.RegoValue,
        decisionID: String = UUID().uuidString
    ) async throws -> OPA.DecisionResult {
        guard let policySet = bundleStore.withLock({ $0.enforced.policySet }) else {
            self.logger.debug("decision: \(decisionID), error: No bundles are active yet.")
            throw RuntimeError(code: .bundleUnpreparedError, message: "No bundles are active yet.")
        }
        let result = try await policySet.query(query).evaluate(input: input)
        self.logger.info("decision: \(decisionID), result: \(result)")
        return OPA.DecisionResult(id: decisionID, result: result)
    }
}

// MARK: - Lifecycle

extension OPA.Runtime {
    /// Starts the Runtime's background workers and blocks until cancelled.
    ///
    /// This creates a task group containing:
    ///  - A **config provider polling task** (if configured) that repeatedly
    ///    calls ``OPA/ConfigProvider/load()`` and emits results to a stream.
    ///  - A **bundle work group managing task** that consumes configs from
    ///    the stream and (re)spawns bundle polling tasks for configured
    ///    bundle resources.
    ///
    /// The initial active config is always emitted to bootstrap bundle
    /// workers, even if no config provider is present.
    public func run() async throws {
        // Shut down cached HTTP clients on every exit path (normal return,
        // thrown error, or cancellation). `defer` cannot await, so we bracket
        // the worker group explicitly.
        do {
            try await self.runWorkerGroup()
        } catch {
            await self.httpClientCache.shutdownAll()
            throw error
        }
        await self.httpClientCache.shutdownAll()
    }

    /// Runs the config-provider polling task and the bundle-worker managing
    /// task as a group, blocking until the enclosing task is cancelled.
    private func runWorkerGroup() async throws {
        let provider = state.withLock { $0.configProvider }
        let initialConfig = self.bootConfig

        try await withThrowingTaskGroup(of: Void.self) { group in
            let (configStream, configContinuation) = AsyncStream<OPA.Config>.makeStream()

            // Route each config update from the provider into Runtime state,
            // forwarding the config to the bundle manager only when it actually
            // changed. Only successful, changed configs reach the stream.
            let configSink: OPA.ConfigUpdateSink = { update in
                switch update {
                case .updated(let config):
                    if self.updateConfig(result: .success(config)) {
                        configContinuation.yield(config)
                    }
                case .failed(let error):
                    self.logger.error("Config provider load() failed: \(error)")
                    _ = self.updateConfig(result: .failure(error))
                }
            }

            // Emit the initial config first so it is unambiguously the bundle
            // manager's first input, before any config the provider may produce.
            configContinuation.yield(initialConfig)

            // Start the config provider (e.g., discovery) if present. The
            // provider owns its own polling state machine via run(into:).
            if var provider {
                self.logger.info("Starting config provider.")
                group.addTask {
                    await provider.run(into: configSink)
                    configContinuation.finish()
                    self.logger.info("Stopping config provider.")
                }
            } else {
                // No more configs coming — finish the stream so the bundle
                // manager settles into steady state after the initial config.
                configContinuation.finish()
            }

            // Bundle manager: reconciles bundle loaders against each config,
            // starting/stopping only the delta so persistent loaders keep their
            // ETag + last-known-good bundle across config changes.
            let manager = OPA.BundleManager(
                factory: self.loaderFactory,
                httpClientCache: self.httpClientCache,
                sink: { name, update in self.applyBundleUpdate(name: name, update: update) },
                onRemoved: { names in self.pruneBundles(names) },
                logger: self.logger)
            group.addTask {
                await manager.run(configs: configStream)
            }

            // Block until all workers finish (cancellation or error).
            // If a worker throws, the group cancels the siblings.
            for try await _ in group {}
        }
    }
}

// MARK: - Config Loading

extension OPA.Runtime {
    /// Updates the active config under the config lock and tracks the
    /// state of the last config polling attempt.
    ///
    /// Called from the config provider driver after an off-lock fetch
    /// completes. The critical section is short — only dictionary/enum
    /// comparisons and a small struct write.
    ///
    /// - Returns: `true` when the config generation advanced (a new, changed
    ///   config was applied), so the caller knows to forward it to consumers.
    @discardableResult
    private func updateConfig(
        result: Result<OPA.Config, any Swift.Error>
    ) -> Bool {
        state.withLock { state -> Bool in
            // Deduplicate — skip if the result hasn't meaningfully changed.
            switch (state.latestConfig, result) {
            case (.success(let old), .success(let new))
            where old == new:
                self.logger.debug("Config not modified.")
                return false
            case (.failure(let old), .failure(let new))
            where String(describing: old) == String(describing: new):
                self.logger.debug("Config still failed to load with error: \(new).")
                return false
            case (_, .success(let new)):
                self.logger.debug("Config updated.")
                state.activeConfig = new
                state.latestConfig = result
                return true
            default:
                // A new (first or changed) failure. The polling loop already
                // logs load failures at `.error`, so keep this at `.debug`.
                self.logger.debug("Config load failed with a new error.")
                state.latestConfig = result
                return false
            }
        }
    }
}

// MARK: - Bundle Loading

extension OPA.Runtime {
    /// Builds a single bundle loader for `name`, using the same selection policy
    /// as the ``BundleLoaderFactory`` built at init but honoring the caller's
    /// `logger`. Retained for existing callers/tests that inspect a constructed
    /// loader.
    ///
    /// Reads only immutable Runtime state, so it is safe to call from
    /// any thread without locking.
    func getBundleLoader(
        name: String,
        config: OPA.Config,
        logger: Logger
    ) throws -> OPA.BundleLoader {
        let factory = OPA.BundleLoaderFactory(
            loaderTypes: self.bundleLoaders,
            headers: self.headers,
            httpClientConfig: self.httpClientConfig,
            httpClientCache: self.httpClientCache,
            logger: logger)
        return try factory.makeLoader(name: name, config: config)
    }
}

// MARK: - Bundle Activation

extension OPA.Runtime {
    /// Records a bundle poll outcome, and wakes the activation task when a new
    /// bundle awaits it.
    func applyBundleUpdate(name: String, update: OPA.BundleUpdate) {
        let now = Date()
        let (changed, isEnforced) = bundleStore.withLock { store in
            let changed = store.update(name: name, update, now: now)
            return (changed, store.latest[name]?.version == store.enforced.bundles[name]?.version)
        }
        switch update {
        case .downloaded where changed && isEnforced:
            logger.debug("Bundle \(name) downloaded its enforced version again, nothing to activate.")
        case .downloaded:
            logger.debug(
                changed ? "Bundle \(name) downloaded, awaiting activation." : "Bundle \(name) re-downloaded, unchanged."
            )
        case .notModified:
            logger.debug("Bundle \(name) not modified.")
        case .failed(let error):
            logger.debug("Bundle \(name) poll failed: \(error). Keeping last-known-good bundle, if any.")
        }
        if changed {
            activationWakeups.yield(nil)
        }
    }

    /// Forgets the named bundles when their entries are dropped from the
    /// config, and wakes the activation task to enforce the rest. Returns `true`
    /// when a downloaded bundle was dropped.
    @discardableResult
    func pruneBundles(_ names: Set<String>) -> Bool {
        let changed = bundleStore.withLock { $0.remove(names) }
        if changed {
            logger.debug("Pruned removed bundle(s): \(names.sorted().joined(separator: ", ")).")
            activationWakeups.yield(nil)
        }
        return changed
    }

    /// Wakes the activation task, and waits until it has handled every change made so far.
    func activateLatest() async {
        await withCheckedContinuation { activationWakeups.yield($0) }
    }

    private func runActivation() async {
        let customBuiltins = self.customBuiltins
        await OPA.BundleStore.activateLatest(
            in: bundleStore,
            prepare: { try await OPA.BundleStore.prepare($0, customBuiltins: customBuiltins) },
            logger: logger)
    }
}

public typealias DecisionIDGenerator = @Sendable () async throws -> String

// MARK: - HTTP client cache control

extension OPA.Runtime {
    /// Evicts the cached HTTP clients for `service` (its regular and long poll
    /// clients), forcing the next poll to build fresh ones. Useful when a
    /// credential or certificate has rotated out of band in a way the SDK
    /// cannot observe (e.g. an in-memory cert supplied through a
    /// closure-based ``OPA/HTTPClientConfigSource``).
    public func evictCachedHTTPClient(forService service: String) {
        self.httpClientCache.evict(services: [service])
    }

    /// Evicts every cached HTTP client, forcing subsequent polls to rebuild.
    public func evictAllCachedHTTPClients() {
        self.httpClientCache.evictAll()
    }
}

// MARK: - OPA.Runtime convenience initializers

extension OPA.Runtime {
    /// Initializes a Runtime with separate async-only and synchronous builtin dictionaries,
    /// mirroring the typed parameter style used by ``OPA/Engine``.
    ///
    /// Prefer the ``init(config:instanceID:headers:httpClientConfig:bundleLoaders:configProvider:customBuiltins:logger:)``
    /// overload that accepts ``Rego/BuiltinImpl`` values when possible — it carries sync/async
    /// intent in the type and avoids an extra merge step. Use this overload when you already hold
    /// typed dictionaries and don't want to convert them manually.
    ///
    /// - Parameters:
    ///   - customAsyncBuiltins: Async-only builtins. Available on the async VM path only.
    ///   - customSyncBuiltins: Synchronous builtins. Available on both the async and sync VM paths.
    public convenience init(
        config: OPA.Config,
        instanceID: String = UUID().uuidString,
        headers: [String: String]? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        bundleLoaders: [OPA.BundleLoader.Type] = [
            OPA.DiskBasedBundleLoader.self,
            OPA.RESTClientBundleLoader.self,
        ],
        configProvider: (any OPA.ConfigProvider)? = nil,
        customAsyncBuiltins: [String: Rego.AsyncBuiltin] = [:],
        customSyncBuiltins: [String: Rego.SyncBuiltin] = [:],
        logger: Logger? = nil
    ) throws {
        var combined: [String: Rego.BuiltinImpl] = Dictionary(
            minimumCapacity: customAsyncBuiltins.count + customSyncBuiltins.count)
        for (name, f) in customAsyncBuiltins { combined[name] = .asyncOnly(f) }
        for (name, f) in customSyncBuiltins { combined[name] = .sync(f) }
        try self.init(
            config: config,
            instanceID: instanceID,
            headers: headers,
            httpClientConfig: httpClientConfig,
            bundleLoaders: bundleLoaders,
            configProvider: configProvider,
            customBuiltins: combined,
            logger: logger)
    }

    /// Ignores `queries`, since every entrypoint is prepared when its bundles activate.
    @available(*, deprecated, message: "Entrypoints are prepared when bundles activate. Drop the queries argument.")
    public convenience init(
        config: OPA.Config,
        queries: [String]?,
        instanceID: String = UUID().uuidString,
        headers: [String: String]? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        bundleLoaders: [OPA.BundleLoader.Type] = [
            OPA.DiskBasedBundleLoader.self,
            OPA.RESTClientBundleLoader.self,
        ],
        configProvider: (any OPA.ConfigProvider)? = nil,
        customBuiltins: [String: Rego.BuiltinImpl] = [:],
        logger: Logger? = nil
    ) throws {
        try self.init(
            config: config,
            instanceID: instanceID,
            headers: headers,
            httpClientConfig: httpClientConfig,
            bundleLoaders: bundleLoaders,
            configProvider: configProvider,
            customBuiltins: customBuiltins,
            logger: logger)
    }

    /// Ignores `queries`, since every entrypoint is prepared when its bundles activate.
    @available(*, deprecated, message: "Entrypoints are prepared when bundles activate. Drop the queries argument.")
    public convenience init(
        config: OPA.Config,
        queries: [String]?,
        instanceID: String = UUID().uuidString,
        headers: [String: String]? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        bundleLoaders: [OPA.BundleLoader.Type] = [
            OPA.DiskBasedBundleLoader.self,
            OPA.RESTClientBundleLoader.self,
        ],
        configProvider: (any OPA.ConfigProvider)? = nil,
        customAsyncBuiltins: [String: Rego.AsyncBuiltin] = [:],
        customSyncBuiltins: [String: Rego.SyncBuiltin] = [:],
        logger: Logger? = nil
    ) throws {
        try self.init(
            config: config,
            instanceID: instanceID,
            headers: headers,
            httpClientConfig: httpClientConfig,
            bundleLoaders: bundleLoaders,
            configProvider: configProvider,
            customAsyncBuiltins: customAsyncBuiltins,
            customSyncBuiltins: customSyncBuiltins,
            logger: logger)
    }
}
