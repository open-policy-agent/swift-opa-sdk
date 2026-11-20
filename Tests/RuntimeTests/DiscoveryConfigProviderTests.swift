import AST
import Foundation
import Logging
import Rego
import Testing

@testable import Runtime

@Suite("DiscoveryConfigProviderTests")
struct DiscoveryConfigProviderTests {

    // MARK: - Init Tests

    @Suite("Init")
    struct InitTests {

        @Test("Rejects config without discovery section")
        func noDiscoverySection() async throws {
            let configJSON = """
                {
                    "services": {
                        "acmecorp": { "url": "https://example.com" }
                    }
                }
                """
            let config: OPA.Config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))

            #expect(throws: (any Error).self) {
                _ = try OPA.DiscoveryConfigProvider(bootConfig: config)
            }
        }

        @Test("Rejects config without discovery section via init(config:)")
        func noDiscoverySectionViaProtocolInit() async throws {
            let configJSON = """
                {
                    "services": {
                        "acmecorp": { "url": "https://example.com" }
                    }
                }
                """
            let config: OPA.Config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))

            #expect(throws: (any Error).self) {
                _ = try OPA.DiscoveryConfigProvider(config: config)
            }
        }

        @Test("Rejects config without a compatible loader")
        func noCompatibleLoader() async throws {
            // Discovery section references a service with an unsupported scheme
            // (or no matching service entry at all).
            let configJSON = """
                {
                    "services": {},
                    "discovery": {
                        "service": "missing-service",
                        "resource": "/discovery"
                    }
                }
                """
            let config: OPA.Config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))

            #expect(throws: (any Error).self) {
                _ = try OPA.DiscoveryConfigProvider(bootConfig: config)
            }
        }

        @Test("Propagates loader init errors")
        func loaderInitErrorPropagates() async throws {
            // ASSUMPTION: a malformed service URL (or similar) causes the
            // bundle loader's initializer to throw, and that error surfaces here.
            let configJSON = """
                {
                    "services": {
                        "acmecorp": { "url": "not a valid url ::::" }
                    },
                    "discovery": {
                        "service": "acmecorp",
                        "resource": "/discovery"
                    }
                }
                """

            #expect(throws: (any Error).self) {
                let config: OPA.Config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))
                _ = try OPA.DiscoveryConfigProvider(bootConfig: config)
            }
        }

        @Test("Happy-path construction succeeds")
        func happyPath() async throws {
            let configJSON = """
                {
                    "services": {
                        "acmecorp": { "url": "https://example.com" }
                    },
                    "discovery": {
                        "service": "acmecorp",
                        "resource": "/discovery"
                    }
                }
                """
            let config: OPA.Config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))
            _ = try OPA.DiscoveryConfigProvider(bootConfig: config)
        }
    }

    // MARK: - Load Tests

    @Suite("Load")
    struct LoadTests {

        init() {
            // These tests construct a DiscoveryConfigProvider directly
            // and call `.load()` without going through the usual
            // `makeExampleBundle` / `TestBundleServer.start` path that
            // triggers the logging bootstrap, so we install the silent
            // handler here explicitly.
            TestLogging.ensureBootstrapped()
        }

        enum ExpectedResult: Sendable {
            case success(configJSON: String)
            case failure
        }

        enum LoaderAction: Sendable {
            case succeedWithConfigJSON(String)
            case fail
        }

        struct TestCase: Sendable {
            let description: String
            let bootConfigTemplate: String  // contains "__MOCK_ID__" placeholder
            let decisionPath: String
            let loaderActions: [LoaderAction]
            let expectedResults: [ExpectedResult]
        }

        // MARK: Fixtures

        /// Boot config template. `__MOCK_ID__` is substituted per-test.
        static let bootConfigTemplate = """
            {
                "services": {
                    "acmecorp": { "url": "https://example.com" }
                },
                "discovery": {
                    "service": "acmecorp",
                    "resource": "/discovery",
                    "decision": "discovery/config",
                    "polling": {
                        "min_delay_seconds": 1,
                        "max_delay_seconds": 1
                    }
                },
                "plugins": {
                    "mock_loader": { "id": "__MOCK_ID__" }
                }
            }
            """

        static let discoveredConfigA = """
            {
                "services": {
                    "discovered-svc": { "url": "https://discovered.example.com" }
                },
                "labels": { "env": "prod" }
            }
            """

        static let discoveredConfigB = """
            {
                "services": {
                    "another-svc": { "url": "https://another.example.com" }
                },
                "labels": { "env": "staging" }
            }
            """

        /// Boot ⊕ discoveredA. Boot wins on conflicts; discovery section preserved.
        static func mergedConfigA(mockID: String) -> String {
            """
            {
                "services": {
                    "acmecorp": { "url": "https://example.com" },
                    "discovered-svc": { "url": "https://discovered.example.com" }
                },
                "labels": { "env": "prod" },
                "discovery": {
                    "service": "acmecorp",
                    "resource": "/discovery",
                    "decision": "discovery/config",
                    "polling": {
                        "min_delay_seconds": 1,
                        "max_delay_seconds": 1
                    }
                },
                "plugins": {
                    "mock_loader": { "id": "\(mockID)" }
                }
            }
            """
        }

        static func mergedConfigB(mockID: String) -> String {
            """
            {
                "services": {
                    "acmecorp": { "url": "https://example.com" },
                    "another-svc": { "url": "https://another.example.com" }
                },
                "labels": { "env": "staging" },
                "discovery": {
                    "service": "acmecorp",
                    "resource": "/discovery",
                    "decision": "discovery/config",
                    "polling": {
                        "min_delay_seconds": 1,
                        "max_delay_seconds": 1
                    }
                },
                "plugins": {
                    "mock_loader": { "id": "\(mockID)" }
                }
            }
            """
        }

        // MARK: Test Cases

        static let cases: [TestCase] = [
            TestCase(
                description: "Successful load returns merged config",
                bootConfigTemplate: bootConfigTemplate,
                decisionPath: "discovery/config",
                loaderActions: [.succeedWithConfigJSON(discoveredConfigA)],
                expectedResults: [.success(configJSON: "__MERGED_A__")]
            ),
            TestCase(
                description: "Failed load returns failure",
                bootConfigTemplate: bootConfigTemplate,
                decisionPath: "discovery/config",
                loaderActions: [.fail],
                expectedResults: [.failure]
            ),
            TestCase(
                description: "Multiple loads with changing results",
                bootConfigTemplate: bootConfigTemplate,
                decisionPath: "discovery/config",
                loaderActions: [
                    .succeedWithConfigJSON(discoveredConfigA),
                    .fail,
                    .succeedWithConfigJSON(discoveredConfigB),
                ],
                expectedResults: [
                    .success(configJSON: "__MERGED_A__"),
                    .failure,
                    .success(configJSON: "__MERGED_B__"),
                ]
            ),
        ]

        // MARK: Runner

        @Test("Load scenarios", arguments: cases)
        func runScenario(tc: TestCase) async throws {
            // Build scripted bundle results.
            let scripted: [Result<OPA.Bundle, any Error>] = try tc.loaderActions.map { action in
                switch action {
                case .succeedWithConfigJSON(let cfgJSON):
                    let bundle = try makeDiscoveryBundle(
                        decisionPath: tc.decisionPath,
                        configDataPath: "my/discovery/data/path",
                        configJSON: cfgJSON)
                    return .success(bundle)
                case .fail:
                    return .failure(
                        RuntimeError(code: .internalError, message: "scripted loader failure"))
                }
            }

            // Register script in the shared registry; clean up at end.
            let mockID = MockBundleLoaderRegistry.shared.register(scripted: scripted)
            defer { MockBundleLoaderRegistry.shared.unregister(id: mockID) }

            // Substitute the ID into the boot config and into the expected
            // merged-config JSON placeholders.
            let bootConfigJSON = tc.bootConfigTemplate.replacingOccurrences(
                of: "__MOCK_ID__", with: mockID)
            let bootConfig = try JSONDecoder().decode(
                OPA.Config.self, from: Data(bootConfigJSON.utf8))

            // Resolve expected configs (substituting the mock ID).
            let resolvedExpected: [ExpectedResult] = tc.expectedResults.map { y in
                switch y {
                case .success(let configJSON):
                    let resolved =
                        configJSON
                        .replacingOccurrences(of: "__MERGED_A__", with: Self.mergedConfigA(mockID: mockID))
                        .replacingOccurrences(of: "__MERGED_B__", with: Self.mergedConfigB(mockID: mockID))
                    return .success(configJSON: resolved)
                case .failure:
                    return .failure
                }
            }

            // Construct provider via the public init path, forcing our mock loader.
            var provider = try OPA.DiscoveryConfigProvider(
                bootConfig: bootConfig,
                bundleLoaders: [OPA.MockBundleLoader.self]
            )

            // Drive load() once per scripted action. The Runtime's polling
            // loop would do this in production; here we call it directly to
            // validate per-call semantics.
            var received: [Result<OPA.Config, Error>] = []
            for _ in 0..<tc.loaderActions.count {
                let result = await provider.load()
                received.append(result)
            }

            // Assertions.
            #expect(
                received.count == resolvedExpected.count,
                "[\(tc.description)] expected \(resolvedExpected.count) results, got \(received.count)"
            )

            for (idx, (got, want)) in zip(received, resolvedExpected).enumerated() {
                switch (got, want) {
                case (.success(let gotCfg), .success(configJSON: let wantJSON)):
                    let wantCfg = try JSONDecoder().decode(
                        OPA.Config.self, from: Data(wantJSON.utf8))
                    #expect(
                        gotCfg == wantCfg,
                        "[\(tc.description)] result #\(idx) config mismatch")
                case (.failure, .failure):
                    break
                case (.success, .failure):
                    Issue.record("[\(tc.description)] result #\(idx) expected failure, got success")
                case (.failure(let e), .success):
                    Issue.record(
                        "[\(tc.description)] result #\(idx) expected success, got failure: \(e)")
                }
            }
        }

        @Test("isLongPollingEnabled defaults to false for non-HTTP loaders")
        func longPollingDefaultsFalse() async throws {
            let mockID = MockBundleLoaderRegistry.shared.register(scripted: [])
            defer { MockBundleLoaderRegistry.shared.unregister(id: mockID) }

            let bootConfigJSON = Self.bootConfigTemplate.replacingOccurrences(
                of: "__MOCK_ID__", with: mockID)
            let bootConfig = try JSONDecoder().decode(
                OPA.Config.self, from: Data(bootConfigJSON.utf8))

            let provider = try OPA.DiscoveryConfigProvider(
                bootConfig: bootConfig,
                bundleLoaders: [OPA.MockBundleLoader.self]
            )

            #expect(provider.isLongPollingEnabled() == false)
        }
    }

    // MARK: - Discovery Query Tests

    @Suite("DiscoveryQuery")
    struct DiscoveryQueryTests {

        @Test(
            "discoveryQuery maps decisions to data queries",
            arguments: [
                (nil, "data"),
                ("", "data"),
                ("/", "data"),
                ("//", "data"),
                ("example/discovery", "data.example.discovery"),
                ("/example/discovery/", "data.example.discovery"),
                ("data", "data.data"),
                ("data/x", "data.data.x"),
                ("data.x", "data.data.x"),
            ] as [(String?, String)])
        func discoveryQueryForDecision(decision: String?, expected: String) {
            #expect(OPA.DiscoveryConfigProvider.discoveryQuery(forDecision: decision) == expected)
        }
    }

    // MARK: - Plan Injection / Validation Tests

    /// Covers how a discovery bundle can interact with the configured
    /// `discovery.decision` entrypoint:
    ///   (a) plan present + name matches -> load succeeds with the bundle's plan
    ///   (b) plan present + name does not match -> load() fails with a
    ///       descriptive error rather than silently overriding the bundle
    ///   (c) plan present but undecodable -> load() fails while preparing
    ///   (d) no plan present -> a ``MiniPlanner``-generated fallback plan
    ///       is injected so data-only bundles resolve against their data tree
    @Suite("PlanInjection")
    struct PlanInjectionTests {

        init() {
            TestLogging.ensureBootstrapped()
        }

        /// Builds a plan-less discovery bundle whose data tree contains the
        /// intended OPA.Config at the path specified by `discovery.config`.
        /// This is intended for testing the MiniPlanner's data query plans.
        static func makeDataOnlyDiscoveryBundle(configJSON: String) throws -> OPA.Bundle {
            let configValue = try JSONDecoder().decode(AST.RegoValue.self, from: Data(configJSON.utf8))
            let nested: AST.RegoValue = .object([
                .string("discovery"): .object([.string("config"): configValue])
            ])
            let manifest = OPA.Manifest(revision: UUID().uuidString, roots: ["discovery/config"])
            return try OPA.Bundle(
                manifest: manifest,
                planFiles: [],
                regoFiles: [],
                data: nested
            )
        }

        /// Loads `bundle` once through a provider built from the LoadTests boot-config template.
        static func load(_ bundle: OPA.Bundle) async throws -> Result<OPA.Config, any Swift.Error> {
            try await loadSequence([.success(bundle)])[0]
        }

        /// Runs one `load()` per scripted loader result through a single provider.
        static func loadSequence(
            _ scripted: [Result<OPA.Bundle, any Error>]
        ) async throws -> [Result<OPA.Config, any Swift.Error>] {
            let mockID = MockBundleLoaderRegistry.shared.register(scripted: scripted)
            defer { MockBundleLoaderRegistry.shared.unregister(id: mockID) }
            let json = LoadTests.bootConfigTemplate.replacingOccurrences(of: "__MOCK_ID__", with: mockID)
            var provider = try OPA.DiscoveryConfigProvider(
                bootConfig: try JSONDecoder().decode(OPA.Config.self, from: Data(json.utf8)),
                bundleLoaders: [OPA.MockBundleLoader.self]
            )
            var results: [Result<OPA.Config, any Swift.Error>] = []
            for _ in scripted {
                results.append(await provider.load())
            }
            return results
        }

        @Test("304s and identical re-downloads reuse the last prepare, including its failure")
        func notModifiedReusesLastPrepare() async throws {
            let good = try makeDiscoveryBundle(
                decisionPath: "discovery/config",
                configDataPath: "my/discovery/data/path",
                configJSON: #"{ "labels": { "env": "prod" } }"#
            )
            let mismatched = try makeDiscoveryBundle(
                decisionPath: "different/path",
                configDataPath: "some/data/path",
                configJSON: #"{ "labels": { "env": "prod" } }"#
            )

            let results = try await Self.loadSequence([
                .success(good), .failure(MockNotModified()), .success(good),
                .success(mismatched), .failure(MockNotModified()), .success(mismatched),
            ])
            for i in [0, 1, 2] {
                guard case .success(let merged) = results[i] else {
                    Issue.record("load \(i): expected success, got \(results[i])")
                    continue
                }
                #expect(merged.labels["env"] == "prod")
            }
            for i in [3, 4, 5] {
                guard case .failure(let error) = results[i] else {
                    Issue.record("load \(i): expected failure, got \(results[i])")
                    continue
                }
                #expect((error as? RuntimeError)?.code == .invalidArgumentError, "load \(i): \(error)")
            }
        }

        @Test("Plan present + decision matches plan name -> load succeeds")
        func planPresentMatchSucceeds() async throws {
            // decisionPath (plan name) matches the boot config's
            // `discovery.decision` ("discovery/config").
            let bundle = try makeDiscoveryBundle(
                decisionPath: "discovery/config",
                configDataPath: "my/discovery/data/path",
                configJSON: """
                    { "labels": { "env": "prod" } }
                    """
            )

            let result = try await Self.load(bundle)
            guard case .success(let merged) = result else {
                Issue.record("Expected success, got \(result)")
                return
            }
            #expect(merged.labels["env"] == "prod")
        }

        @Test("Plan present + decision does not match plan name -> load fails")
        func planPresentMismatchErrors() async throws {
            // Plan name is `different/path`, but boot config's decision is
            // `discovery/config`. The provider should refuse to silently
            // inject a fallback plan.
            let bundle = try makeDiscoveryBundle(
                decisionPath: "different/path",
                configDataPath: "some/data/path",
                configJSON: """
                    { "labels": { "env": "prod" } }
                    """
            )

            let result = try await Self.load(bundle)
            guard case .failure(let error) = result else {
                Issue.record("Expected failure, got \(result)")
                return
            }
            // The error message should name both the bundle's plan and the
            // expected entrypoint so the operator can diagnose easily.
            let msg = String(describing: error)
            #expect(msg.contains("different/path"), "error should name the bundle's plan: \(msg)")
            #expect(msg.contains("discovery/config"), "error should name the expected entrypoint: \(msg)")
        }

        @Test("Plan present but undecodable -> load fails")
        func planUndecodableErrors() async throws {
            let bundle = try OPA.Bundle(
                manifest: OPA.Manifest(revision: UUID().uuidString, roots: ["discovery"]),
                planFiles: [Rego.BundleFile(url: URL(string: "/plan.json")!, data: Data("{not json".utf8))],
                regoFiles: [],
                data: .object([:])
            )

            let result = try await Self.load(bundle)
            guard case .failure(let error) = result else {
                Issue.record("Expected failure, got \(result)")
                return
            }
            #expect((error as? RegoError)?.code == .bundleInitializationError, "unexpected error: \(error)")
        }

        @Test("Plan missing -> MiniPlanner fallback resolves data-only bundle")
        func planMissingInjectsMiniPlanner() async throws {
            let bundle = try Self.makeDataOnlyDiscoveryBundle(
                configJSON: """
                    { "labels": { "env": "staging" } }
                    """
            )

            let result = try await Self.load(bundle)
            guard case .success(let merged) = result else {
                Issue.record("Expected success, got \(result)")
                return
            }
            #expect(merged.labels["env"] == "staging")
        }
    }

    // MARK: - Polling Config Tests

    /// Covers `pollingConfig()` from the `ConfigProvider` protocol.
    @Suite("PollingConfig")
    struct PollingConfigTests {

        init() {
            TestLogging.ensureBootstrapped()
        }

        static func makeDiscoveryProvider() throws -> OPA.DiscoveryConfigProvider {
            let mockID = MockBundleLoaderRegistry.shared.register(scripted: [])
            // The registry entry outlives this helper intentionally; these
            // tests never call load(), so no scripted results are consumed.
            let json = LoadTests.bootConfigTemplate.replacingOccurrences(
                of: "__MOCK_ID__", with: mockID)
            let bootConfig = try JSONDecoder().decode(OPA.Config.self, from: Data(json.utf8))
            return try OPA.DiscoveryConfigProvider(
                bootConfig: bootConfig,
                bundleLoaders: [OPA.MockBundleLoader.self]
            )
        }

        /// A ConfigProvider that wraps a DiscoveryConfigProvider and forwards
        /// its polling window. Under the original downcast logic, the Runtime
        /// would fail to see this window and fall back to the 60–120s default.
        struct ComposingProvider: OPA.ConfigProvider {
            var inner: OPA.DiscoveryConfigProvider

            init(config: OPA.Config, logger: Logging.Logger?) throws {
                self.inner = try OPA.DiscoveryConfigProvider(config: config, logger: logger)
            }

            init(wrapping inner: OPA.DiscoveryConfigProvider) {
                self.inner = inner
            }

            mutating func load() async -> Result<OPA.Config, any Swift.Error> {
                await inner.load()
            }

            func pollingConfig() -> OPA.PollingConfig? {
                inner.pollingConfig()
            }
        }

        /// A ConfigProvider that overrides nothing, exercising the default.
        struct BareProvider: OPA.ConfigProvider {
            init(config: OPA.Config, logger: Logging.Logger?) throws {}
            mutating func load() async -> Result<OPA.Config, any Swift.Error> {
                .failure(RuntimeError(code: .internalError, message: "unused"))
            }
        }

        @Test("DiscoveryConfigProvider surfaces its configured window")
        func discoverySurfacesWindow() throws {
            let provider = try Self.makeDiscoveryProvider()
            let polling = provider.pollingConfig()
            #expect(polling?.minDelaySeconds == 1)
            #expect(polling?.maxDelaySeconds == 1)
        }

        @Test("Composing provider honors the inner window via protocol dispatch")
        func composingProviderHonorsWindow() throws {
            let inner = try Self.makeDiscoveryProvider()
            let composed: any OPA.ConfigProvider = ComposingProvider(wrapping: inner)
            let polling = composed.pollingConfig()
            #expect(polling?.minDelaySeconds == 1)
            #expect(polling?.maxDelaySeconds == 1)
        }

        @Test("Default pollingConfig returns nil for providers that don't override")
        func defaultReturnsNil() throws {
            let config = try JSONDecoder().decode(
                OPA.Config.self, from: Data("{}".utf8))
            let provider: any OPA.ConfigProvider = try BareProvider(config: config, logger: nil)
            #expect(provider.pollingConfig() == nil)
        }
    }
}
