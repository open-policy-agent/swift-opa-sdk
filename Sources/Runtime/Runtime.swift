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
    /// good set stays active if a newer one fails. The last `run()` to return
    /// shuts down the Runtime's HTTP clients, and a `run()` that starts
    /// meanwhile waits for that shutdown to finish.
    ///
    /// ## Decision logging
    ///
    /// With a `decision_logs` config section, each decision is logged after its
    /// drop and mask policies run, to the console, an upload service, or a sink
    /// passed as one of the `decisionLogPlugins`. We buffer events for the
    /// upload service from init on, and upload them while `run()` is active.
    /// When the last `run()` ends, we let the queued uploads finish and drain
    /// the buffer, all within the `shutdownGracePeriod`.
    ///
    /// In `manual` trigger mode, ``triggerDecisionLogUpload()`` uploads them,
    /// and so does a config change that replaces the buffer or upload service
    /// (one final upload of the old buffer, like OPA). We don't drain the
    /// buffer when the last `run()` ends, but the trigger and config change
    /// uploads already queued still finish within the `shutdownGracePeriod`.
    /// So before stopping, trigger after the last decision until an upload
    /// succeeds.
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

        /// Where HTTP-based bundle/discovery loaders and decision log uploads get
        /// their `HTTPClient.Configuration`. Forwarded verbatim.
        public let httpClientConfig: HTTPClientConfigSource?

        /// Cache of long-lived `HTTPClient`s shared by all HTTP-based bundle
        /// loaders (including the discovery loader) and decision log uploads,
        /// so TCP/TLS connections stay warm across polls and uploads.
        /// Internal: consumers control it through
        /// ``evictCachedHTTPClient(forService:)`` / ``evictAllCachedHTTPClients()``.
        /// Shut down when the last `run()` returns.
        let httpClientCache: OPA.HTTPClientCache

        /// Routes decision log events to their sinks and uploads them.
        let decisionLogs: OPA.DecisionLogPipeline

        /// The `shutdownGracePeriod` the initializers default to.
        public static let defaultShutdownGracePeriod: Duration = .seconds(10)

        /// The `run()` calls in progress, and the shutdown the last one to
        /// return started.
        private struct Runs {
            var count = 0
            /// Drains decision logs, then shuts down the HTTP clients.
            var shutdown: Task<Void, Never>?
        }
        private let runs = Mutex(Runs())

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

            // --- Decision logging ---
            /// The drop/mask policies the active `decision_logs` config names.
            /// Nil when no sink takes events. Written only by the pipeline's commit.
            var decisionLogPolicies: DropMaskPolicies? = nil

            /// What a decision on bundles with `revisions` is logged with. Nil
            /// when no sink takes events.
            func decisionLogContext(revisions: [String: OPA.DecisionLogEvent.BundleInfo]?) -> DecisionLogContext? {
                guard let policies = decisionLogPolicies else { return nil }
                return DecisionLogContext(
                    labels: activeConfig.labels, revisions: revisions, drop: policies.drop, mask: policies.mask)
            }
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
        ///   - instanceID: An identifier for this Runtime instance, sent as the
        ///     decision log `id` label. It defaults to a random lowercase UUID, like OPA.
        ///   - headers: Custom HTTP headers to set on every request made by
        ///     HTTP-based bundle loaders, including the discovery bundle loader.
        ///   - httpClientConfig: Where bundle loaders and decision log uploads get
        ///     their HTTP client configuration. Provider closures receive the
        ///     ``OPA/ServiceInfo`` of each client's service.
        ///   - bundleLoaders: BundleLoader types to use, in priority order.
        ///   - configProvider: An optional config provider. If nil and `config.discovery`
        ///     is set, a ``DiscoveryConfigProvider`` is created automatically.
        ///   - customBuiltins: A dictionary of custom `Rego.BuiltinImpl` implementations
        ///     to use with the `OPA.Engine` when bundles are prepared.
        ///   - decisionLogPlugins: Decision log sinks by name. A `decision_logs.plugin`
        ///     selects one, and also needs a `plugins.<name>` config entry.
        ///   - shutdownGracePeriod: How long the last `run()` to return waits for
        ///     decision log uploads: the upload in flight, the uploads of buffers
        ///     a config change replaced, and the final drain of the buffer. When
        ///     it ends, we cancel what's left. `.zero` cancels the uploads in
        ///     flight and skips the final drain.
        /// - Throws: An error when the boot config's `decision_logs` section is
        ///   invalid or names a plugin missing from `decisionLogPlugins`.
        public init(
            config: OPA.Config,
            instanceID: String = UUID().uuidString.lowercased(),
            headers: [String: String]? = nil,
            httpClientConfig: HTTPClientConfigSource? = nil,
            bundleLoaders: [BundleLoader.Type] = [
                OPA.DiskBasedBundleLoader.self,
                OPA.RESTClientBundleLoader.self,
            ],
            configProvider: (any OPA.ConfigProvider)? = nil,
            customBuiltins: [String: Rego.BuiltinImpl] = [:],
            decisionLogPlugins: [String: any OPA.DecisionLogger] = [:],
            shutdownGracePeriod: Duration = OPA.Runtime.defaultShutdownGracePeriod,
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
            self.decisionLogs = OPA.DecisionLogPipeline(
                plugins: decisionLogPlugins,
                httpClientConfig: self.httpClientConfig,
                httpClientCache: self.httpClientCache,
                logger: self.logger,
                shutdownGracePeriod: shutdownGracePeriod)
            let decisionLogSettings = try Self.stageDecisionLogs(config, in: self.decisionLogs)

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
            self.commitBootDecisionLogs(decisionLogSettings)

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
    ///
    /// Like OPA, failed decisions are logged too, with the error and no result.
    /// Logging runs before this returns or throws, and a cancelled caller still
    /// waits for its drop/mask policies, which then run uncancelled.
    public func decision(
        _ query: String,
        input: AST.RegoValue,
        decisionID: String = UUID().uuidString.lowercased()
    ) async throws -> OPA.DecisionResult {
        // We timestamp the event when the decision starts, before evaluation.
        let timestamp = Date()
        // Each lock is taken once, briefly. Evaluation runs without any lock held.
        let (policySet, revisions) = bundleStore.withLock { ($0.enforced.policySet, $0.enforced.revisions) }
        let context = state.withLock { $0.decisionLogContext(revisions: revisions) }
        let result: Result<Rego.ResultSet, any Swift.Error>
        if let policySet {
            do {
                result = .success(try await policySet.query(query).evaluate(input: input))
            } catch {
                result = .failure(error)
            }
        } else {
            result = .failure(RuntimeError(code: .bundleUnpreparedError, message: "No bundles are active yet."))
        }
        if let context {
            // We log the debug line once the drop and mask policies have run.
            await self.logDecision(
                query: query, input: input, result: result, decisionID: decisionID, timestamp: timestamp,
                policySet: policySet, context: context)
        } else {
            self.logger.debug("decision: \(decisionID), \(Self.describeDecision(result, query: query))")
        }
        return OPA.DecisionResult(id: decisionID, result: try result.get())
    }

    /// A decision's outcome for the debug log, when decision logging is off.
    /// Errors are described as an event would record them, so no input value leaks.
    private static func describeDecision(_ result: Result<Rego.ResultSet, any Swift.Error>, query: String) -> String {
        switch result {
        case .success(let resultSet):
            return "result: \(resultSet)"
        case .failure(let error):
            let path = OPA.DecisionLogMaskDropPolicy.queryToEventPath(query) ?? query
            return "error: \(OPA.DecisionLogEvent.DecisionError(error, path: path).text)"
        }
    }
}

// MARK: - Decision Logging

extension OPA.Runtime {
    /// Validates and resolves the top-level config's `decision_logs` section
    /// (injecting defaults: service defaulting, delay/upload/buffer defaults,
    /// resource path). Returns nil when decision logging isn't configured.
    static func resolveDecisionLogsConfig(_ config: OPA.Config) throws -> OPA.DecisionLogsConfig? {
        let plugins = Array((config.plugins ?? [:]).keys)
        try config.decisionLogs?.validateWithContext(
            serviceNames: Array(config.services.keys), pluginNames: plugins, trigger: nil)
        // Sorted, so the default service (the first one) is stable across
        // config changes. OPA's pick follows Go map order, so it's random.
        return try config.decisionLogs?.resolved(
            services: config.services.keys.sorted(), plugins: plugins, trigger: nil)
    }

    /// Validates `config`'s decision log settings for `pipeline`, without applying them.
    static func stageDecisionLogs(
        _ config: OPA.Config, in pipeline: OPA.DecisionLogPipeline
    ) throws -> OPA.DecisionLogPipeline.Staged {
        try pipeline.stageConfig(resolveDecisionLogsConfig(config), services: config.services)
    }

    /// Applies staged decision log settings for the boot config, and publishes
    /// its drop/mask policies for decisions to read.
    private func commitBootDecisionLogs(_ staged: OPA.DecisionLogPipeline.Staged) {
        decisionLogs.commitConfig(staged) { routesEvents in
            let policies = DropMaskPolicies.published(bootConfig.decisionLogs, routesEvents: routesEvents)
            state.withLock { $0.decisionLogPolicies = policies }
        }
    }

    /// Applies staged decision log settings along with `config`, which must
    /// have staged them. The active config and its drop/mask policies change
    /// in one state update, and we report the new policies the enforced
    /// bundles don't define. Returns `true` when the config changed.
    private func commitConfig(_ staged: OPA.DecisionLogPipeline.Staged, config: OPA.Config) -> Bool {
        var changed = false
        var policiesChanged = false
        decisionLogs.commitConfig(staged) { routesEvents in
            let policies = DropMaskPolicies.published(config.decisionLogs, routesEvents: routesEvents)
            changed = updateConfig(result: .success(config)) {
                policiesChanged = $0.decisionLogPolicies != policies
                $0.decisionLogPolicies = policies
            }
        }
        if policiesChanged {
            reportAbsentPolicies(in: bundleStore.withLock { $0.enforced.policySet })
        }
        return changed
    }

    /// What a decision is logged with, read with its policy set. Like OPA,
    /// which evaluates drop/mask in the decision's read transaction, the
    /// event is filtered and attributed with the bundles the decision was made
    /// on, even if newer ones activate.
    fileprivate struct DecisionLogContext {
        let labels: [String: String]
        /// The revisions of the decision's bundles. Nil when there are none.
        let revisions: [String: OPA.DecisionLogEvent.BundleInfo]?
        /// The policies to evaluate. Nil when disabled.
        let drop: DropMaskPolicy?
        let mask: DropMaskPolicy?
    }

    /// The drop/mask policies a decision log config names. The raw config is
    /// sufficient: the effective paths match resolution, and only the raw
    /// config records whether a path was set explicitly.
    fileprivate struct DropMaskPolicies: Equatable {
        let drop: DropMaskPolicy?
        let mask: DropMaskPolicy?

        /// None when `config` is nil (decision logging not configured).
        init(_ config: OPA.DecisionLogsConfig?) {
            drop = config.flatMap {
                DropMaskPolicy(.drop, path: $0.dropDecision, isExplicit: $0.configuredDropDecision != nil)
            }
            mask = config.flatMap {
                DropMaskPolicy(.mask, path: $0.maskDecision, isExplicit: $0.configuredMaskDecision != nil)
            }
        }

        /// The policies to publish for `config`. Nil when no sink takes events.
        static func published(_ config: OPA.DecisionLogsConfig?, routesEvents: Bool) -> DropMaskPolicies? {
            routesEvents ? DropMaskPolicies(config) : nil
        }
    }

    /// Builds an ``OPA/DecisionLogEvent`` for a decision's result or error, runs
    /// the drop and mask policies on the decision, and hands it to the
    /// decision log pipeline. The decision's debug line shows the masked
    /// result, or that the event was dropped.
    ///
    /// Called off-lock from ``decision(_:input:decisionID:)`` once the decision
    /// is evaluated or fails, with the `policySet` (nil when none was enforced)
    /// and `context` it was made with.
    private func logDecision(
        query: String,
        input: AST.RegoValue,
        result: Result<Rego.ResultSet, any Swift.Error>,
        decisionID: String,
        timestamp: Date,
        policySet: OPA.PreparedPolicySet?,
        context: DecisionLogContext
    ) async {
        // Build the base event. The policies see its error as an object.
        var labels = context.labels
        labels["id"] = self.instanceID
        labels["version"] = OPA.Runtime.decisionLogVersionLabel
        let eventPath = OPA.DecisionLogMaskDropPolicy.queryToEventPath(query)
        var event = OPA.DecisionLogEvent(
            labels: labels,
            decisionID: decisionID,
            path: eventPath,
            query: eventPath == nil ? query : nil,
            input: input,
            timestamp: timestamp,
            bundles: context.revisions)
        switch result {
        case .success(let resultSet):
            event.result = OPA.DecisionLogMaskDropPolicy.decisionValue(from: resultSet)
        case .failure(let error):
            event.error = OPA.DecisionLogEvent.DecisionError(error, path: eventPath ?? query)
        }

        // Like OPA, a policy the decision's bundles don't define is a no-op,
        // so it costs no event encoding. With no enforced set, neither is defined.
        func resolve(_ policy: DropMaskPolicy?) -> ResolvedPolicy? {
            guard let policy, let prepared = try? policySet?.query(policy.query) else { return nil }
            return (policy, prepared)
        }
        let drop = resolve(context.drop)
        let mask = resolve(context.mask)
        if drop != nil || mask != nil {
            let verdict = await applyPoliciesUncancelled(to: event, drop: drop, mask: mask)
            guard let filtered = verdict.event else {
                if let failure = verdict.failure {
                    self.logger.error("decision log \(decisionID) dropped: \(failure)")
                }
                self.logger.debug("decision: \(decisionID), dropped from the decision log")
                return
            }
            event = filtered
        }
        self.logger.debug("decision: \(decisionID), \(Self.describeDecision(event))")

        // Routed at hand-off, so sinks a config change applied while the
        // policies ran get the event.
        await decisionLogs.log(event)
    }

    /// A logged decision's outcome for the debug log, with its result masked.
    /// Errors are described as the event records them, so no input value leaks.
    private static func describeDecision(_ event: OPA.DecisionLogEvent) -> String {
        if let error = event.error { return "error: \(error.text)" }
        guard let result = event.result else { return "no result" }
        guard let encoded = try? OPA.DecisionLogEvent.jsonEncoder.encode(result) else { return "result: \(result)" }
        return "result: \(String(decoding: encoded, as: UTF8.self))"
    }

    /// What the drop/mask policies decided for an event.
    private struct PolicyVerdict {
        /// The event to log, masked, or nil to drop it.
        var event: OPA.DecisionLogEvent?
        /// Why the event was dropped, when a policy couldn't be applied.
        var failure: String? = nil
    }

    /// Runs ``applyPolicies(to:drop:mask:)`` as if the caller weren't
    /// cancelled, so a cancelled caller still filters and logs the decision it
    /// got. Cancellation can cut policy evaluation short (a builtin that throws
    /// on it evaluates to undefined, which could skip a mask rule), so an inline
    /// verdict is only trusted if the caller wasn't cancelled by the time it's
    /// reached. Otherwise the policies rerun in a new task, which the cancelled
    /// caller waits for, so their custom builtins can run twice.
    private func applyPoliciesUncancelled(
        to event: OPA.DecisionLogEvent,
        drop: ResolvedPolicy?,
        mask: ResolvedPolicy?
    ) async -> PolicyVerdict {
        if !Task.isCancelled {
            let verdict = await applyPolicies(to: event, drop: drop, mask: mask)
            if !Task.isCancelled { return verdict }
        }
        return await Task { await self.applyPolicies(to: event, drop: drop, mask: mask) }.value
    }

    /// Runs the `drop` policy, then the `mask` policy, on `event`. Both get the
    /// pre-mask event as `input`. Masking is a data-protection control, so any
    /// failure to apply a policy drops the event.
    private func applyPolicies(
        to event: OPA.DecisionLogEvent,
        drop: ResolvedPolicy?,
        mask: ResolvedPolicy?
    ) async -> PolicyVerdict {
        guard let input = try? Self.policyInput(from: event) else {
            return PolicyVerdict(event: nil, failure: "failed to encode event for drop/mask policy")
        }
        var event = event

        if let drop {
            switch await evaluatePolicy(drop, input: input) {
            case .defined(let dropResult):
                if OPA.DecisionLogMaskDropPolicy.shouldDrop(dropResult) {
                    return PolicyVerdict(event: nil)
                }
            case .failed(let reason):
                return PolicyVerdict(event: nil, failure: "drop policy failed (\(reason))")
            }
        }

        // Populates `erased`/`masked`. A malformed rule drops the event.
        if let mask {
            switch await evaluatePolicy(mask, input: input) {
            case .defined(let maskResult):
                let parsed = OPA.DecisionLogMaskDropPolicy.parseMaskRules(
                    from: OPA.DecisionLogMaskDropPolicy.decisionValue(from: maskResult))
                guard parsed.malformed == 0 else {
                    return PolicyVerdict(event: nil, failure: "\(parsed.malformed) malformed mask rule(s)")
                }
                OPA.DecisionLogMaskDropPolicy.apply(rules: parsed.rules, to: &event)
            case .failed(let reason):
                return PolicyVerdict(event: nil, failure: "mask policy failed (\(reason))")
            }
        }
        return PolicyVerdict(event: event)
    }

    /// Which decision log policy an entrypoint implements.
    fileprivate enum DropMaskPolicyKind: String {
        case drop, mask
    }

    /// A drop/mask policy entrypoint from the decision log config.
    fileprivate struct DropMaskPolicy: Equatable {
        let kind: DropMaskPolicyKind
        /// The engine query, `data/<path>`.
        let query: String
        /// The plan entrypoint `query` resolves to, as `opa build -e` takes it.
        let path: String
        /// Whether the path was configured rather than defaulted.
        let isExplicit: Bool

        /// Nil when `path` is empty, which disables the policy.
        init?(_ kind: DropMaskPolicyKind, path: String, isExplicit: Bool) {
            guard let query = OPA.DecisionLogMaskDropPolicy.configPathToQuery(path),
                let path = try? queryToEntryPoint(query)
            else { return nil }
            self.kind = kind
            self.query = query
            self.path = path
            self.isExplicit = isExplicit
        }
    }

    /// A drop/mask policy and its query, prepared on the decision's policy set.
    private typealias ResolvedPolicy = (policy: DropMaskPolicy, query: OPA.Engine.PreparedQuery)

    /// Reports each published drop/mask policy that `policySet` doesn't
    /// define. We check when the enforced bundles or the published policies
    /// change. With no bundles active, decisions fail with their own error,
    /// so we report nothing.
    private func reportAbsentPolicies(in policySet: OPA.PreparedPolicySet?) {
        guard let policySet, let policies = state.withLock({ $0.decisionLogPolicies }) else { return }
        let absent = [policies.drop, policies.mask].compactMap { $0 }.filter { (try? policySet.query($0.query)) == nil }
        for policy in absent {
            let message =
                "decision log \(policy.kind.rawValue) policy \(policy.path) not found in the active bundles"
            guard policy.isExplicit else {
                self.logger.debug("\(message), skipping it")
                continue
            }
            let effect = policy.kind == .mask ? "events are logged unmasked" : "no events are dropped"
            let hint = "Build the bundle with `opa build -t plan -e \(policy.path)` to include it."
            self.logger.warning("\(message), so \(effect). \(hint)")
        }
    }

    /// Outcome of evaluating a drop/mask policy entrypoint.
    private enum DropMaskPolicyOutcome {
        /// The entrypoint evaluated to this result set.
        case defined(Rego.ResultSet)
        /// The entrypoint couldn't be evaluated, for this reason. Callers
        /// should fail-closed and drop the event.
        case failed(String)
    }

    /// Evaluates a drop/mask policy the decision's bundles define, with the
    /// precomputed policy `input`.
    private func evaluatePolicy(_ resolved: ResolvedPolicy, input: AST.RegoValue) async -> DropMaskPolicyOutcome {
        do {
            return .defined(try await resolved.query.evaluate(input: input))
        } catch {
            // Described as a decision's error would be, so no input value leaks.
            let failure = OPA.DecisionLogEvent.DecisionError(error, path: resolved.policy.path)
            return .failed("\(resolved.policy.query) evaluation failed: \(failure.text)")
        }
    }

    /// Encodes a decision event to the `AST.RegoValue` a drop/mask policy
    /// receives as its `input` document (OPA's `EventV1` JSON shape).
    static func policyInput(from event: OPA.DecisionLogEvent) throws -> AST.RegoValue {
        let data = try OPA.DecisionLogEvent.jsonEncoder.encode(event)
        return try AST.RegoValue(jsonData: data)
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
    ///
    /// While any `run()` is active, buffered decision log events are uploaded.
    /// Only the last `run()` to return, on any path, lets the queued uploads
    /// finish and drains the buffer (except in manual trigger mode) within the
    /// `shutdownGracePeriod`, and then shuts down the cached HTTP clients. So
    /// an earlier return never interrupts the requests of a `run()` still
    /// going. A `run()` that starts during that shutdown waits for it, so it
    /// never draws a client that's about to shut down.
    public func run() async throws {
        let (isFirst, previousShutdown) = runs.withLock { runs in
            runs.count += 1
            return (runs.count == 1, runs.shutdown)
        }
        await previousShutdown?.value
        if isFirst { self.decisionLogs.start() }

        // `defer` can't await, so we bracket the worker group explicitly.
        let result: Result<Void, any Error>
        do {
            try await self.runWorkerGroup()
            result = .success(())
        } catch {
            result = .failure(error)
        }
        await self.runEnded()
        try result.get()
    }

    /// The `run()` calls in progress. For tests and diagnostics.
    var runCount: Int { runs.withLock { $0.count } }

    /// Ends a `run()`. The last one to end starts the shutdown, and every
    /// `run()` that starts before it finishes waits for it.
    private func runEnded() async {
        let shutdown = runs.withLock { runs -> Task<Void, Never>? in
            runs.count -= 1
            guard runs.count == 0 else { return nil }
            let shutdown = Task { [decisionLogs, httpClientCache] in
                await decisionLogs.stop()
                await httpClientCache.shutdownAll()
            }
            runs.shutdown = shutdown
            return shutdown
        }
        await shutdown?.value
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
                    // Like OPA, invalid decision log settings reject the whole config.
                    let decisionLogSettings: OPA.DecisionLogPipeline.Staged
                    do {
                        decisionLogSettings = try Self.stageDecisionLogs(config, in: self.decisionLogs)
                    } catch {
                        self.logger.error("Config rejected, its decision_logs section is invalid: \(error)")
                        _ = self.updateConfig(result: .failure(error))
                        return
                    }
                    if self.commitConfig(decisionLogSettings, config: config) {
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
                // Keep the decision log upload service's HTTP client warm
                // across reloads, alongside the bundle/discovery clients.
                additionalRetainedServices: { self.decisionLogs.retainedServices },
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
    ///   `onChange` updates the rest of the state along with such a config.
    @discardableResult
    private func updateConfig(
        result: Result<OPA.Config, any Swift.Error>,
        onChange: (inout State) -> Void = { _ in }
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
                onChange(&state)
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
            logger: logger, onCommit: reportAbsentPolicies(in:))
    }
}

public typealias DecisionIDGenerator = @Sendable () async throws -> String

// MARK: - Decision log uploads

extension OPA.Runtime {
    /// Uploads the buffered decision log events now, in one attempt, like
    /// OPA's manual trigger. It works in any trigger mode, and returns at once
    /// when no upload service is configured.
    ///
    /// The attempt waits for the uploads already queued, including a config
    /// change's final upload of a replaced buffer, so it also sends what that
    /// upload left. It skips any retry's backoff wait. While ``run()`` is
    /// active it uses the Runtime's pooled HTTP clients, and otherwise an
    /// HTTP client that's shut down afterwards. In `manual` trigger mode, the
    /// only other upload is the one final upload of a buffer that a config
    /// change replaces. When the last ``run()`` ends, we let the uploads
    /// already queued finish within the `shutdownGracePeriod`, but we don't
    /// drain the buffer. So before stopping the Runtime, call this after the
    /// last decision until it succeeds.
    ///
    /// - Throws: ``RuntimeError`` with code ``RuntimeError/Code/decisionLogUploadError``
    ///   when the upload fails, with the unsent events buffered again for the
    ///   next attempt. A cancelled caller gets `CancellationError`.
    public func triggerDecisionLogUpload() async throws {
        try await decisionLogs.trigger()
    }
}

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
    /// Prefer the ``init(config:instanceID:headers:httpClientConfig:bundleLoaders:configProvider:customBuiltins:decisionLogPlugins:shutdownGracePeriod:logger:)``
    /// overload that accepts ``Rego/BuiltinImpl`` values when possible — it carries sync/async
    /// intent in the type and avoids an extra merge step. Use this overload when you already hold
    /// typed dictionaries and don't want to convert them manually.
    ///
    /// - Parameters:
    ///   - customAsyncBuiltins: Async-only builtins. Available on the async VM path only.
    ///   - customSyncBuiltins: Synchronous builtins. Available on both the async and sync VM paths.
    public convenience init(
        config: OPA.Config,
        instanceID: String = UUID().uuidString.lowercased(),
        headers: [String: String]? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        bundleLoaders: [OPA.BundleLoader.Type] = [
            OPA.DiskBasedBundleLoader.self,
            OPA.RESTClientBundleLoader.self,
        ],
        configProvider: (any OPA.ConfigProvider)? = nil,
        customAsyncBuiltins: [String: Rego.AsyncBuiltin] = [:],
        customSyncBuiltins: [String: Rego.SyncBuiltin] = [:],
        decisionLogPlugins: [String: any OPA.DecisionLogger] = [:],
        shutdownGracePeriod: Duration = OPA.Runtime.defaultShutdownGracePeriod,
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
            decisionLogPlugins: decisionLogPlugins,
            shutdownGracePeriod: shutdownGracePeriod,
            logger: logger)
    }

    /// Ignores `queries`, since every entrypoint is prepared when its bundles activate.
    @available(*, deprecated, message: "Entrypoints are prepared when bundles activate. Drop the queries argument.")
    public convenience init(
        config: OPA.Config,
        queries: [String]?,
        instanceID: String = UUID().uuidString.lowercased(),
        headers: [String: String]? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        bundleLoaders: [OPA.BundleLoader.Type] = [
            OPA.DiskBasedBundleLoader.self,
            OPA.RESTClientBundleLoader.self,
        ],
        configProvider: (any OPA.ConfigProvider)? = nil,
        customBuiltins: [String: Rego.BuiltinImpl] = [:],
        decisionLogPlugins: [String: any OPA.DecisionLogger] = [:],
        shutdownGracePeriod: Duration = OPA.Runtime.defaultShutdownGracePeriod,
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
            decisionLogPlugins: decisionLogPlugins,
            shutdownGracePeriod: shutdownGracePeriod,
            logger: logger)
    }

    /// Ignores `queries`, since every entrypoint is prepared when its bundles activate.
    @available(*, deprecated, message: "Entrypoints are prepared when bundles activate. Drop the queries argument.")
    public convenience init(
        config: OPA.Config,
        queries: [String]?,
        instanceID: String = UUID().uuidString.lowercased(),
        headers: [String: String]? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        bundleLoaders: [OPA.BundleLoader.Type] = [
            OPA.DiskBasedBundleLoader.self,
            OPA.RESTClientBundleLoader.self,
        ],
        configProvider: (any OPA.ConfigProvider)? = nil,
        customAsyncBuiltins: [String: Rego.AsyncBuiltin] = [:],
        customSyncBuiltins: [String: Rego.SyncBuiltin] = [:],
        decisionLogPlugins: [String: any OPA.DecisionLogger] = [:],
        shutdownGracePeriod: Duration = OPA.Runtime.defaultShutdownGracePeriod,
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
            decisionLogPlugins: decisionLogPlugins,
            shutdownGracePeriod: shutdownGracePeriod,
            logger: logger)
    }
}
