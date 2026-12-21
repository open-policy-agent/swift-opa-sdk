import AST
import AsyncHTTPClient
import Config
import Foundation
import Logging
import Rego

extension OPA {
    /// A ``ConfigProvider`` that implements OPA's Discovery feature.
    ///
    /// When the boot configuration includes a `discovery` section, this
    /// provider periodically downloads a "discovery bundle" from the
    /// configured service endpoint. The bundle is evaluated to produce
    /// a new OPA configuration. The discovered configuration is then
    /// merged with the boot configuration (boot values take precedence
    /// on conflicts) and returned to the Runtime for consumption.
    ///
    /// ## Merging Discovered Configs
    ///
    /// - **Dictionary fields** (`services`, `bundles`, `labels`, `keys`):
    ///   Boot config entries override on key conflicts.
    /// - **Discovery section**: Always preserved from the boot config.
    ///   Discovered changes are ignored entirely, per the OPA spec, to
    ///   prevent unrecoverable misconfigurations.
    /// - **Scalar / optional fields** (`decisionLogs`, `persistenceDirectory`):
    ///   Boot value wins if non-nil; otherwise the discovered value is used.
    ///
    /// ## Limitations
    ///
    /// - Bundle persistence of the discovery bundle itself is not yet
    ///   implemented. The bundle is re-downloaded on every startup.
    /// - Discovery bundle signature verification is not yet implemented.
    public struct DiscoveryConfigProvider: OPA.HTTPConfigProvider, Sendable {
        /// The immutable boot configuration, retained for merge precedence.
        private let bootConfig: OPA.Config

        /// The resolved discovery configuration, extracted once at init.
        private let discoveryConfig: OPA.DiscoveryConfig

        /// The bundle loader, constructed at init from the boot config.
        /// May mutate over time due to state caching in the loader.
        private var loader: any OPA.BundleLoader

        /// Logger instance to use for log messages.
        private var logger: Logger

        /// The last downloaded discovery bundle and the result of preparing it.
        /// Cached so a `.notModified` (HTTP 304) poll or an identical re-download
        /// re-evaluates the bundle without recompiling it. Failures recur on every
        /// poll, instead of caching the last successful config. We assume that
        /// users will cache the last-known good config themselves. `nil` until the
        /// first successful download.
        private var last: (bundle: OPA.Bundle, prepared: Result<OPA.Engine.PreparedQuery, any Swift.Error>)?

        /// Query string derived from `discoveryConfig.decision` and used to
        /// evaluate the discovery bundle (`data` / `data.<dot.path>`).
        private let discoveryQuery: String

        /// Pre-rendered plan.json ready to slot into ``Rego/BundleFile`` when
        /// a discovery bundle ships with no plan. Generated once at init via
        /// ``MiniPlanner``.
        private let fallbackPlanFile: Rego.BundleFile

        /// Constructs a DiscoveryConfigProvider from the provided boot config.
        public init(config: OPA.Config, logger: Logger? = nil) throws {
            try self.init(bootConfig: config, logger: logger)
        }

        /// Constructs a DiscoveryConfigProvider from the provided boot config.
        ///
        /// Fails immediately if:
        /// - The boot config has no `discovery` section.
        /// - No bundle loader is compatible with the discovery config.
        ///
        /// - Parameters:
        ///   - bootConfig: The boot configuration containing a `discovery` section.
        ///   - bundleLoaders: Bundle loader types to try, in priority order.
        ///   - headers: Custom HTTP headers to set on every discovery bundle
        ///     request. Only reaches loaders that conform to ``OPA/HTTPBundleLoader``.
        ///   - httpClientConfig: Where the discovery bundle loader gets its
        ///     HTTP client configuration. Only reaches loaders that conform to
        ///     ``OPA/HTTPBundleLoader``.
        public init(
            bootConfig: OPA.Config,
            bundleLoaders: [OPA.BundleLoader.Type] = [
                OPA.DiskBasedBundleLoader.self,
                OPA.RESTClientBundleLoader.self,
            ],
            headers: [String: String]? = nil,
            httpClientConfig: HTTPClientConfigSource? = nil,
            httpClientCache: OPA.HTTPClientCache? = nil,
            logger: Logger? = nil
        ) throws {
            guard let discoveryConfig = bootConfig.discovery else {
                throw RuntimeError(
                    code: .internalError,
                    message: "Cannot create DiscoveryConfigProvider: no discovery section in boot config"
                )
            }

            self.bootConfig = bootConfig
            self.discoveryConfig = discoveryConfig

            // Derive the discovery query once, at init time, so every
            // subsequent `load()` uses the same value. If the boot config
            // changes, the Runtime replaces this provider with a fresh instance.
            let query = Self.discoveryQuery(forDecision: discoveryConfig.decision)
            self.discoveryQuery = query

            // Pre-render a fallback plan.json so we can inject it into any
            // data-only discovery bundle without redoing the work per-load.
            let policy = try MiniPlanner.generate(query: query)
            let planData = try JSONEncoder().encode(policy)
            self.fallbackPlanFile = Rego.BundleFile(
                url: URL(string: "/plan.json")!,
                data: planData
            )

            // Select and construct the discovery loader via the shared factory.
            // Resolve the logger first so the loader receives it too.
            let resolvedLogger = logger ?? Logger(label: "swift-opa.config.discovery")
            let factory = OPA.BundleLoaderFactory(
                loaderTypes: bundleLoaders,
                headers: headers,
                httpClientConfig: httpClientConfig,
                httpClientCache: httpClientCache,
                logger: resolvedLogger)
            self.loader = try factory.makeDiscoveryLoader(config: bootConfig)
            self.logger = resolvedLogger
        }

        // MARK: - ConfigProvider

        /// Loads (or re-loads) the discovered configuration once.
        ///
        /// Fetches the discovery bundle via the underlying loader, evaluates
        /// it to produce a config, and merges it with the boot config. Bundles
        /// that ship with no plan get a ``MiniPlanner``-generated data-lookup
        /// plan injected so direct `data.<path>` discovery queries resolve
        /// against the bundle's data tree.
        public mutating func load() async -> Result<OPA.Config, any Swift.Error> {
            switch await self.loader.load() {
            case .downloaded(let bundle, _, _):
                if let last, last.bundle == bundle {
                    return await evaluateToConfig(last.prepared)
                }
                let prepared: Result<OPA.Engine.PreparedQuery, any Swift.Error>
                do {
                    prepared = .success(try await prepareDiscoveryQuery(for: bundle))
                } catch {
                    prepared = .failure(error)
                }
                self.last = (bundle, prepared)
                return await evaluateToConfig(prepared)
            case .notModified:
                // The discovery bundle is unchanged. We re-evaluate the cached
                // query if one exists, and return the result.
                guard let prepared = self.last?.prepared else {
                    return .failure(
                        RuntimeError(
                            code: .bundleLoadError,
                            message:
                                "Discovery source returned 304 Not Modified, but no bundle was previously downloaded."
                        ))
                }
                return await evaluateToConfig(prepared)
            case .failed(let error):
                return .failure(error)
            }
        }

        /// Evaluates a prepared discovery query into a merged config, returning any
        /// preparation, evaluation, or merge error as a `.failure`.
        private func evaluateToConfig(
            _ prepared: Result<OPA.Engine.PreparedQuery, any Swift.Error>
        ) async -> Result<OPA.Config, any Swift.Error> {
            do {
                let preparedQuery = try prepared.get()
                let discoveredConfig = try await Self.evaluateDiscoveryQuery(preparedQuery)
                let mergedConfig = try Self.mergeConfigs(
                    boot: bootConfig,
                    discovered: discoveredConfig
                )
                return .success(mergedConfig)
            } catch {
                return .failure(error)
            }
        }

        // MARK: - Plan Injection / Validation

        /// Prepares the discovery bundle's policy set on each download and derives
        /// the discovery query from it. A bundle with no plan files gets the
        /// ``MiniPlanner``-generated fallback plan attached.
        ///
        /// Throws a descriptive error when the bundle ships with IR plans
        /// but none match the configured `discovery.decision` path.
        private func prepareDiscoveryQuery(for bundle: OPA.Bundle) async throws -> OPA.Engine.PreparedQuery {
            var bundle = bundle
            if bundle.planFiles.isEmpty {
                bundle.planFiles = [fallbackPlanFile]
            }

            let engine = OPA.Engine(
                bundles: ["discovery": bundle],
                capabilities: nil
            )
            let policySet = try await engine.preparePolicySet()

            do {
                return try policySet.query(discoveryQuery)
            } catch {
                // We check the code in a guard, because a `catch ... where` clause
                // on this typed throw crashes the Swift 6.3 compiler.
                guard error.code == .unknownQuery else { throw error }
                let entrypoint = try queryToEntryPoint(discoveryQuery)
                throw RuntimeError(
                    code: .invalidArgumentError,
                    message: """
                        Discovery bundle ships plans \(policySet.entrypoints.sorted()) but none matches the \
                        configured `discovery.decision` entrypoint "\(entrypoint)". \
                        Either remove `discovery.decision` (or change it to match an existing plan), \
                        or rebuild the discovery bundle with a plan at that path.
                        """
                )
            }
        }

        // MARK: - HTTPConfigProvider

        public func isLongPollingEnabled() -> Bool {
            if let httpLoader = loader as? any OPA.HTTPBundleLoader {
                return httpLoader.isLongPollingEnabled()
            }
            return false
        }

        /// Returns the polling configuration for the discovery bundle,
        /// so that the Runtime's polling loop can honor it.
        public func pollingConfig() -> OPA.PollingConfig? {
            return discoveryConfig.downloaderConfig.polling
        }

        // MARK: - Bundle Evaluation

        /// Builds the full query string used to evaluate a discovery bundle
        /// from the `discovery.decision` config value.
        ///
        /// Decision path convention (matches OPA's discovery plugin):
        /// - `nil` / empty / only slashes -> query `data`
        /// - `"example/discovery"` -> query `data.example.discovery`
        /// - `"data/x"` or `"data.x"` -> query `data.data.x` (always prefixed)
        static func discoveryQuery(forDecision decision: String?) -> String {
            guard let trimmed = decision?.trimmingCharacters(in: ["/"]), !trimmed.isEmpty else {
                return "data"
            }
            return "data.\(trimmed.replacingOccurrences(of: "/", with: "."))"
        }

        /// Evaluates the prepared discovery query to produce a configuration.
        ///
        /// The query is evaluated with an empty input. The result is
        /// JSON-round-tripped into an ``OPA.Config``.
        static func evaluateDiscoveryQuery(_ preparedQuery: OPA.Engine.PreparedQuery) async throws -> OPA.Config {
            let resultValue = try await preparedQuery.evaluate(input: .object([:]))

            // The engine returns a Rego result set:
            //   [ { "<binding>": <value> }, ... ]
            // For discovery we expect exactly one result with exactly one binding.
            let unwrapped = try Self.unwrapDiscoveryResult(resultValue)

            // JSON round-trip: RegoValue -> Data -> OPA.Config
            let jsonData = try JSONEncoder().encode(unwrapped)
            let decoder = JSONDecoder()
            decoder.userInfo[.skipValidationOPAConfig] = true
            return try decoder.decode(OPA.Config.self, from: jsonData)
        }

        // MARK: - Config Merging

        /// Merges a boot config with a discovered config.
        ///
        /// For all dictionary-typed fields, we start with the
        /// boot config, and only merge non-conflicting new entries
        /// from the discovered config.
        static func mergeConfigs(
            boot: OPA.Config,
            discovered: OPA.Config
        ) throws -> OPA.Config {
            var mergedServices = boot.services
            mergedServices.merge(discovered.services) { bootValue, _ in bootValue }

            var mergedLabels = boot.labels
            mergedLabels.merge(discovered.labels) { bootValue, _ in bootValue }

            var mergedBundles = boot.bundles
            mergedBundles.merge(discovered.bundles) { bootValue, _ in bootValue }

            var mergedPlugins = boot.plugins ?? [:]
            mergedPlugins.merge(discovered.plugins ?? [:]) { bootValue, _ in bootValue }

            var mergedKeys = boot.keys
            mergedKeys.merge(discovered.keys) { bootValue, _ in bootValue }

            // Scalar / optional fields: boot wins when non-nil.
            return try OPA.Config(
                services: mergedServices,
                labels: mergedLabels,
                discovery: boot.discovery,  // Immutable — never overridden by discovery.
                bundles: mergedBundles,
                decisionLogs: boot.decisionLogs ?? discovered.decisionLogs,
                plugins: mergedPlugins,
                keys: mergedKeys,
                persistenceDirectory: boot.persistenceDirectory ?? discovered.persistenceDirectory
            )
        }

        /// Extracts the single discovery config value from a Rego `ResultSet`.
        ///
        /// Expected shape: a set with exactly one element, where that element is
        /// an object with exactly one binding. Returns the bound value.
        private static func unwrapDiscoveryResult(_ resultSet: Rego.ResultSet) throws -> AST.RegoValue {
            guard resultSet.count == 1, let only = resultSet.first else {
                throw RuntimeError(
                    code: .internalError,
                    message: "Discovery evaluation returned \(resultSet.count) results; expected exactly 1"
                )
            }
            guard case .object(let bindings) = only else {
                throw RuntimeError(
                    code: .internalError,
                    message: "Discovery result entry is not an object"
                )
            }
            guard bindings.count == 1, let value = bindings.first?.value else {
                throw RuntimeError(
                    code: .internalError,
                    message: "Discovery result entry has \(bindings.count) bindings; expected exactly 1"
                )
            }
            return value
        }
    }
}

extension CodingUserInfoKey {
    static let skipValidationOPAConfig = CodingUserInfoKey(rawValue: "skipValidationOPAConfig")!
}
