import AsyncHTTPClient
import Config
import Foundation
import Logging
import NIOConcurrencyHelpers  // Needed for type NIOLockedValueBox
import NIOCore  // Needed for type TimeAmount
import NIOSSL
import Rego
import Testing

@testable import Runtime

// MARK: - Closure-based HTTPClientConfigSource Tests

/// Covers the `.tls` / `.configuration` provider cases of
/// ``OPA/HTTPClientConfigSource``: per-load invocation, rotation, failure
/// handling, precedence over `credentials.client_tls`, and decision log uploads.
@Suite("RuntimeHTTPClientConfigSourceTests")
struct RuntimeHTTPClientConfigSourceTests {

    /// A `connect` timeout no default ever produces, so seeing it on a loader
    /// can only mean the provider's configuration arrived.
    static let marker: TimeAmount = .seconds(19)

    /// Thrown by the deliberately-failing providers.
    enum ProviderFailure: Error, Equatable {
        case identityUnavailable
    }

    // MARK: - Invocation contract

    @Test("a provider is not invoked while constructing the loader")
    func testProviderNotInvokedAtInit() async throws {
        let calls = NIOLockedValueBox(0)
        _ = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: "https://example.com"),
            httpClientConfig: .tls { _ in
                calls.withLockedValue { $0 += 1 }
                return TLSConfiguration.makeClientConfiguration()
            })

        #expect(calls.withLockedValue { $0 } == 0, "construction must not perform I/O")
    }

    @Test("a .tls provider is invoked once per load, with no caching in between")
    func testTLSProviderInvokedOnEveryLoad() async throws {
        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        let calls = NIOLockedValueBox(0)
        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .tls { _ in
                calls.withLockedValue { $0 += 1 }
                return TLSConfiguration.makeClientConfiguration()
            })

        for _ in 0..<3 {
            _ = try requireBundleLoadSuccess(await loader.load())
        }
        #expect(calls.withLockedValue { $0 } == 3)
    }

    @Test("a .configuration provider is invoked once per load, with no caching in between")
    func testConfigurationProviderInvokedOnEveryLoad() async throws {
        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        let calls = NIOLockedValueBox(0)
        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .configuration { _ in
                calls.withLockedValue { $0 += 1 }
                return Self.shortTimeoutConfiguration()
            })

        for _ in 0..<3 {
            _ = try requireBundleLoadSuccess(await loader.load())
        }
        #expect(calls.withLockedValue { $0 } == 3)
    }

    // MARK: - Service context

    @Test("each loader's provider call names that loader's service")
    func testProvidersReceiveTheirService() async throws {
        let seen = NIOLockedValueBox<[OPA.ServiceInfo]>([])
        let source: OPA.HTTPClientConfigSource = .tls { service in
            seen.withLockedValue { $0.append(service) }
            throw ProviderFailure.identityUnavailable
        }
        let configJSON = """
            {
              "services": {
                "a-svc": {"url": "https://a.example.com"},
                "b-svc": {"url": "https://b.example.com"}
              },
              "bundles": {
                "a": {"service": "a-svc", "resource": "/a.tar.gz"},
                "b": {"service": "b-svc", "resource": "/b.tar.gz"}
              }
            }
            """
        for bundle in ["a", "b"] {
            var loader = try makeRESTClientBundleLoader(
                configJSON: configJSON, bundleName: bundle, httpClientConfig: source)
            _ = try requireBundleLoadFailure(await loader.load())
        }

        let services = seen.withLockedValue { $0 }
        #expect(services.map(\.name) == ["a-svc", "b-svc"])
        #expect(services.map(\.config.url.host) == ["a.example.com", "b.example.com"])
    }

    @Test("the discovery loader's provider call names the discovery service")
    func testDiscoveryProviderReceivesItsService() async throws {
        let seen = NIOLockedValueBox<[String]>([])
        let config = try JSONDecoder().decode(
            OPA.Config.self, from: Data(Self.recordingDiscoveryConfigJSON(id: "unused").utf8))
        var loader = try OPA.RESTClientBundleLoader(
            discoveryConfig: config,
            httpClientConfig: .configuration { service in
                seen.withLockedValue { $0.append(service.name) }
                throw ProviderFailure.identityUnavailable
            })

        _ = try requireBundleLoadFailure(await loader.load())
        #expect(seen.withLockedValue { $0 } == ["svc"])
    }

    /// A service named `svc` at `https://example.com`.
    private static func exampleService() throws -> OPA.ServiceInfo {
        OPA.ServiceInfo(
            name: "svc", config: try OPA.ServiceConfig(url: try #require(URL(string: "https://example.com"))))
    }

    @Test("resolve passes the service to the provider and returns its configuration")
    func testResolvePassesService() async throws {
        let service = try Self.exampleService()
        let resolved = try await OPA.HTTPClientConfigSource.resolve(
            .configuration { context in
                var clientConfig = HTTPClient.Configuration()
                clientConfig.dnsOverride = [context.name: context.config.url.host ?? ""]
                return clientConfig
            },
            clientTLS: nil, service: service)
        #expect(resolved.dnsOverride == ["svc": "example.com"])
    }

    /// A header timeout over the singleton's 90s read timeout makes the loader
    /// raise the read timeout, so `resolve` has to raise it the same way.
    @Test(
        "resolve matches the configuration the built-in loader pools for regular requests",
        arguments: [false, true])
    func testResolveMatchesLoaderPooledConfig(tlsProvider: Bool) async throws {
        let configJSON = makeETagTestConfig(baseURL: "https://example.com", responseHeaderTimeoutSeconds: 120)
        let source: OPA.HTTPClientConfigSource? =
            tlsProvider ? .tls { _ in TLSConfiguration.makeClientConfiguration() } : nil
        let loader = try makeRESTClientBundleLoader(configJSON: configJSON, httpClientConfig: source)
        let builtIn = try await loader.resolveHTTPClient(longPollWaitSeconds: nil)

        let config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))
        let service = try #require(config.services["test-svc"])
        let custom = try await OPA.HTTPClientConfigSource.resolve(
            source, clientTLS: nil, service: OPA.ServiceInfo(name: "test-svc", config: service))

        #expect(custom.timeout.read == .seconds(120))
        #expect(builtIn.configuration.timeout.read == .seconds(120))

        // A custom loader's client for the service is the one the built-in loader pooled.
        let cache = OPA.HTTPClientCache()
        let pooled = cache.client(pool: builtIn.pool, configuration: builtIn.configuration)
        #expect(cache.client(service: "test-svc", configuration: custom) === pooled)
        await cache.shutdownAll()
    }

    @Test("resolve abandons a provider that ignores cancellation")
    func testResolveAbandonsProviderOnCancel() async throws {
        let service = try Self.exampleService()
        let started = NIOLockedValueBox(false)
        let release = NIOLockedValueBox(false)
        defer { release.withLockedValue { $0 = true } }
        let resolving = Task {
            try await OPA.HTTPClientConfigSource.resolve(
                .tls { _ in
                    started.withLockedValue { $0 = true }
                    while !release.withLockedValue({ $0 }) { await Task.yield() }
                    return TLSConfiguration.makeClientConfiguration()
                },
                clientTLS: nil, service: service)
        }
        // We cancel only once the provider runs, so resolve has to abandon it.
        let startDeadline = ContinuousClock.now + .seconds(5)
        while !started.withLockedValue({ $0 }), ContinuousClock.now < startDeadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(started.withLockedValue { $0 })

        let start = ContinuousClock.now
        resolving.cancel()
        await #expect(throws: CancellationError.self) { _ = try await resolving.value }
        #expect(ContinuousClock.now - start < .seconds(2))
    }

    // MARK: - Rotation

    @Test("rotating the .tls provider's identity changes the loader's active configuration")
    func testTLSProviderRotationReachesActiveConfig() async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }

        let secondCert = env.tmpDir.appendingPathComponent("second-client.crt").path
        let secondKey = env.tmpDir.appendingPathComponent("second-client.key").path
        try generateTestCertificate(certPath: secondCert, keyPath: secondKey, serialNumber: 51)

        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        let identities = RotatingIdentities([
            (cert: env.clientCert, key: env.clientKey),
            (cert: secondCert, key: secondKey),
        ])
        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .tls { _ in
                let identity = identities.next()
                return try Self.clientTLSConfiguration(
                    certPath: identity.cert, keyPath: identity.key, trusting: env.serverCert)
            })

        _ = try requireBundleLoadSuccess(await loader.load())
        let first = try #require(loader.httpClientConfig.tlsConfiguration?.certificateChain)
        #expect(!first.isEmpty)

        _ = try requireBundleLoadSuccess(await loader.load())
        let second = try #require(loader.httpClientConfig.tlsConfiguration?.certificateChain)

        #expect(first != second, "the rotated identity must reach the active configuration")
    }

    @Test("a rotated .configuration provider recovers on the load after a rejected identity")
    func testConfigurationProviderRotationRecoversOnNextLoad() async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }

        let rogueCert = env.tmpDir.appendingPathComponent("rogue-client.crt").path
        let rogueKey = env.tmpDir.appendingPathComponent("rogue-client.key").path
        try generateTestCertificate(certPath: rogueCert, keyPath: rogueKey, serialNumber: 52)

        let server = try await Self.startMTLSBundleServer(env: env)
        defer { Task { try? await server.shutdown() } }

        let identities = RotatingIdentities([
            (cert: rogueCert, key: rogueKey),
            (cert: env.clientCert, key: env.clientKey),
        ])
        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .configuration { _ in
                let identity = identities.next()
                var clientConfig = Self.shortTimeoutConfiguration()
                clientConfig.tlsConfiguration = try Self.clientTLSConfiguration(
                    certPath: identity.cert, keyPath: identity.key, trusting: env.serverCert)
                return clientConfig
            })

        _ = try requireBundleLoadFailure(
            await loader.load(), context: "the mTLS server does not trust the rogue identity")
        _ = try requireBundleLoadSuccess(
            await loader.load(), context: "the rotated identity is trusted")
    }

    @Test("provider rotation is picked up by the Runtime's polling loop")
    func testProviderRotationThroughRuntimePolling() async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }

        let rogueCert = env.tmpDir.appendingPathComponent("rogue-client.crt").path
        let rogueKey = env.tmpDir.appendingPathComponent("rogue-client.key").path
        try generateTestCertificate(certPath: rogueCert, keyPath: rogueKey, serialNumber: 53)

        let server = try await Self.startMTLSBundleServer(env: env)
        defer { Task { try? await server.shutdown() } }

        let identities = RotatingIdentities([
            (cert: rogueCert, key: rogueKey),
            (cert: env.clientCert, key: env.clientKey),
        ])
        let config = try JSONDecoder().decode(
            OPA.Config.self,
            from: Data(makeETagTestConfigWithPolling(baseURL: server.baseURL).utf8))
        let rt = try OPA.Runtime(
            config: config,
            httpClientConfig: .configuration { _ in
                let identity = identities.next()
                var clientConfig = Self.shortTimeoutConfiguration()
                clientConfig.tlsConfiguration = try Self.clientTLSConfiguration(
                    certPath: identity.cert, keyPath: identity.key, trusting: env.serverCert)
                return clientConfig
            })

        let runTask = Task { try await rt.run() }
        defer { runTask.cancel() }

        let result = try #require(
            await waitForBundleLoad(rt: rt, name: "test", timeout: .seconds(20)) { result in
                if case .downloaded = result { return true }
                return false
            },
            "the rotated identity never produced a successful poll")
        _ = try requireBundleLoadSuccess(result)
    }

    // MARK: - Provider failure

    @Test("a provider throw surfaces as the load failure verbatim")
    func testProviderThrowSurfacesAsLoadFailure() async throws {
        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: "https://example.com"),
            httpClientConfig: .tls { _ in throw ProviderFailure.identityUnavailable })

        let error = try requireBundleLoadFailure(await loader.load())
        #expect(
            error as? ProviderFailure == .identityUnavailable,
            "the provider's error must be neither swallowed nor rewrapped, got \(error)")
    }

    @Test("a throwing provider is retried on the next load")
    func testProviderThrowIsRetriedOnNextLoad() async throws {
        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        let calls = NIOLockedValueBox(0)
        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .tls { _ in
                let call = calls.withLockedValue {
                    $0 += 1
                    return $0
                }
                guard call > 2 else { throw ProviderFailure.identityUnavailable }
                return TLSConfiguration.makeClientConfiguration()
            })

        _ = try requireBundleLoadFailure(await loader.load())
        _ = try requireBundleLoadFailure(await loader.load())
        _ = try requireBundleLoadSuccess(await loader.load())
        #expect(calls.withLockedValue { $0 } == 3)
    }

    @Test("a provider throw short-circuits before any HTTP request is issued")
    func testProviderThrowIssuesNoHTTPRequest() async throws {
        // OAuth2 credentials, so a resolution-after-prepare ordering would leave
        // a token request behind on the wire.
        let servers = try await startOAuth2TestServers()
        defer { servers.shutdown() }

        var loader = try makeRESTClientBundleLoader(
            configJSON: oauth2ConfigJSON(servers: servers, extra: ""),
            httpClientConfig: .configuration { _ in throw ProviderFailure.identityUnavailable })

        _ = try requireBundleLoadFailure(await loader.load())
        #expect(servers.bundle.state.requests.isEmpty, "no bundle request must be issued")
        #expect(
            servers.token.state.requests.isEmpty,
            "configuration resolution must run before the OAuth2 token request")
    }

    // MARK: - What the provider controls

    @Test(".configuration supplies the whole configuration, timeouts included")
    func testConfigurationProviderSuppliesWholeConfiguration() async throws {
        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .configuration { _ in
                var clientConfig = HTTPClient.Configuration()
                clientConfig.timeout = HTTPClient.Configuration.Timeout(
                    connect: Self.marker, read: .seconds(19))
                return clientConfig
            })

        _ = try requireBundleLoadSuccess(await loader.load())
        #expect(loader.httpClientConfig.timeout.connect == Self.marker)
    }

    @Test(".tls uses the provider's TLSConfiguration verbatim, with no minimum-version floor")
    func testTLSProviderConfigurationUsedVerbatim() async throws {
        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        var loader = try makeRESTClientBundleLoader(
            configJSON: makeETagTestConfig(baseURL: server.baseURL),
            httpClientConfig: .tls { _ in
                var tls = TLSConfiguration.makeClientConfiguration()
                tls.minimumTLSVersion = .tlsv1
                tls.certificateVerification = .none
                return tls
            })

        _ = try requireBundleLoadSuccess(await loader.load())
        let active = try #require(loader.httpClientConfig.tlsConfiguration)
        #expect(active.certificateVerification == .none, "this must be the provider's own object")
        #expect(
            active.minimumTLSVersion == .tlsv1,
            "no TLS 1.2 floor is imposed; composing one is the caller's job")
        #expect(
            loader.httpClientConfig.timeout.connect
                == HTTPClient.Configuration.singletonConfiguration.timeout.connect,
            "every non-TLS field comes from the singleton configuration")
    }

    // MARK: - Precedence over credentials.client_tls

    @Test(".tls beats credentials.client_tls on the wire")
    func testTLSProviderOverridesClientTLSOnTheWire() async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }

        // The server trusts only `env.clientCert`, which the provider presents.
        // `credentials.client_tls` points at an identity it rejects.
        let rogueCert = env.tmpDir.appendingPathComponent("rogue-client.crt").path
        let rogueKey = env.tmpDir.appendingPathComponent("rogue-client.key").path
        try generateTestCertificate(certPath: rogueCert, keyPath: rogueKey, serialNumber: 54)

        let server = try await Self.startMTLSBundleServer(env: env)
        defer { Task { try? await server.shutdown() } }

        var loader = try makeRESTClientBundleLoader(
            configJSON: Self.clientTLSConfigJSON(
                baseURL: server.baseURL, cert: rogueCert, privateKey: rogueKey,
                caCert: env.serverCert),
            httpClientConfig: .tls { _ in
                try Self.clientTLSConfiguration(
                    certPath: env.clientCert, keyPath: env.clientKey, trusting: env.serverCert)
            })

        _ = try requireBundleLoadSuccess(
            await loader.load(),
            context: "the provider's identity, not the config file's, must reach the handshake")
    }

    @Test(".tls with credentials.client_tls never reads the configured cert files")
    func testTLSProviderWithClientTLSNeverReadsCertFiles() async throws {
        let server = try await Self.startPlainBundleServer()
        defer { Task { try? await server.shutdown() } }

        let missing = "/tmp/nonexistent-\(UUID().uuidString)"
        var loader = try makeRESTClientBundleLoader(
            configJSON: Self.clientTLSConfigJSON(
                baseURL: server.baseURL, cert: "\(missing).crt", privateKey: "\(missing).key"),
            httpClientConfig: .tls { _ in TLSConfiguration.makeClientConfiguration() })

        _ = try requireBundleLoadSuccess(
            await loader.load(), context: "the client_tls cert paths must never be opened")
    }

    @Test(".tls with credentials.client_tls warns once, naming the ignored cert path")
    func testTLSProviderWarnsWhenOverridingClientTLS() async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }

        let capture = CapturingLogHandler()
        _ = try makeRESTClientBundleLoader(
            configJSON: Self.clientTLSConfigJSON(
                baseURL: "https://example.com", cert: env.clientCert, privateKey: env.clientKey),
            httpClientConfig: .tls { _ in TLSConfiguration.makeClientConfiguration() },
            logger: Logger(label: "test.http-client-config-source") { _ in capture })

        let warnings = capture.messages(atLeast: .warning)
        #expect(warnings.count == 1, "expected exactly one warning, got \(warnings)")
        let warning = try #require(warnings.first)
        #expect(warning.contains("credentials.client_tls"))
        #expect(warning.contains(env.clientCert))
    }

    @Test("credentials.client_tls with a fixed configuration does not warn")
    func testFixedConfigurationWithClientTLSDoesNotWarn() async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }

        let capture = CapturingLogHandler()
        _ = try makeRESTClientBundleLoader(
            configJSON: Self.clientTLSConfigJSON(
                baseURL: "https://example.com", cert: env.clientCert, privateKey: env.clientKey),
            httpClientConfig: .fixed(HTTPClient.Configuration()),
            logger: Logger(label: "test.http-client-config-source") { _ in capture })

        #expect(
            capture.messages(atLeast: .warning).isEmpty,
            "a fixed configuration still lets client_tls supply the TLS settings")
    }

    // MARK: - Decision log uploads

    @Test("a provider throw surfaces from a decision log upload verbatim")
    func testUploaderSurfacesProviderThrow() async throws {
        let uploader = try Self.makeUploader(
            configJSON: makeETagTestConfig(baseURL: "https://example.com"),
            httpClientConfig: .tls { _ in throw ProviderFailure.identityUnavailable })

        do {
            try await uploader.upload([makeTestEvent("d1")])
            Issue.record("expected the provider's error")
        } catch {
            #expect(error as? ProviderFailure == .identityUnavailable, "got \(error)")
        }
    }

    @Test("a .configuration provider's configuration carries decision log uploads end-to-end")
    func testUploaderUsesProviderConfigurationEndToEnd() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }

        // `logs.invalid` only resolves through the provider's DNS override, so
        // an upload can only succeed on the provider's configuration.
        let calls = NIOLockedValueBox<[String]>([])
        let uploader = try Self.makeUploader(
            configJSON: makeETagTestConfig(baseURL: "http://logs.invalid:\(server.port)"),
            httpClientConfig: .configuration { service in
                calls.withLockedValue { $0.append(service.name) }
                var clientConfig = Self.shortTimeoutConfiguration()
                clientConfig.dnsOverride = ["logs.invalid": "127.0.0.1"]
                return clientConfig
            })

        try await uploader.upload([makeTestEvent("d1")])
        try await uploader.upload([makeTestEvent("d2")])

        #expect(calls.withLockedValue { $0 } == ["test-svc", "test-svc"])
        #expect(server.events.map(\.decisionID) == ["d1", "d2"])
    }

    /// How the shared service's configuration is supplied.
    enum SharedClientCase: CaseIterable, Sendable {
        case providerClosure
        case clientTLSCredential
    }

    @Test(
        "a bundle loader and decision log uploader on one service share a cached client",
        arguments: SharedClientCase.allCases)
    func testLoaderAndUploaderShareCachedClient(_ sharedCase: SharedClientCase) async throws {
        let env = try makeClientTLSEnv()
        defer { env.cleanup() }
        let cache = OPA.HTTPClientCache()

        // Nothing listens on the target, so both requests fail fast. Only the
        // cache lookups they make matter here. The client_tls case uses a
        // `.fixed` source because the nil default's 90s connect retries are too slow.
        let configJSON: String
        let source: OPA.HTTPClientConfigSource
        switch sharedCase {
        case .providerClosure:
            configJSON = makeETagTestConfig(baseURL: "http://127.0.0.1:1")
            source = .configuration { _ in
                var clientConfig = Self.fastFailConfiguration()
                clientConfig.tlsConfiguration = TLSConfiguration.makeClientConfiguration()
                return clientConfig
            }
        case .clientTLSCredential:
            configJSON = Self.clientTLSConfigJSON(
                baseURL: "http://127.0.0.1:1", cert: env.clientCert, privateKey: env.clientKey)
            source = .fixed(Self.fastFailConfiguration())
        }
        var loader = try makeRESTClientBundleLoader(
            configJSON: configJSON, httpClientConfig: source, httpClientCache: cache)
        let uploader = try Self.makeUploader(
            configJSON: configJSON, httpClientConfig: source, httpClientCache: cache)

        _ = await loader.load()
        let pooled = cache.client(service: "test-svc", configuration: loader.httpClientConfig)
        _ = try? await uploader.upload([makeTestEvent("d1")])
        let afterUpload = cache.client(service: "test-svc", configuration: loader.httpClientConfig)
        await cache.shutdownAll()

        #expect(
            afterUpload === pooled,
            "the uploader must present the loader's configuration, not evict its client")
    }

    /// A header timeout over AsyncHTTPClient's 90s default read timeout makes
    /// the loader raise the read timeout, so the uploader has to raise it the
    /// same way.
    @Test(
        "a bundle loader and decision log uploader on one service resolve configs that pool together",
        arguments: [false, true])
    func testLoaderAndUploaderResolveEquivalentConfigs(tlsProvider: Bool) async throws {
        let configJSON = makeETagTestConfig(baseURL: "https://example.com", responseHeaderTimeoutSeconds: 120)
        let source: OPA.HTTPClientConfigSource? =
            tlsProvider ? .tls { _ in TLSConfiguration.makeClientConfiguration() } : nil
        let loader = try makeRESTClientBundleLoader(configJSON: configJSON, httpClientConfig: source)
        let uploader = try Self.makeUploader(configJSON: configJSON, httpClientConfig: source)

        let builtIn = try await loader.resolveHTTPClient(longPollWaitSeconds: nil)
        let uploaderConfig = try await uploader.resolveHTTPClientConfig()

        #expect(builtIn.configuration.timeout.read == .seconds(120))
        #expect(uploaderConfig.timeout.read == .seconds(120))

        // The uploader's client for the service is the one the loader pooled.
        let cache = OPA.HTTPClientCache()
        let pooled = cache.client(pool: builtIn.pool, configuration: builtIn.configuration)
        #expect(cache.client(service: "test-svc", configuration: uploaderConfig) === pooled)
        await cache.shutdownAll()
    }

    @Test("DecisionLogUploader with .tls and credentials.client_tls warns once, naming the ignored cert path")
    func testUploaderWarnsWhenTLSProviderOverridesClientTLS() async throws {
        let missing = "/tmp/nonexistent-\(UUID().uuidString)"
        let capture = CapturingLogHandler()
        _ = try Self.makeUploader(
            configJSON: Self.clientTLSConfigJSON(
                baseURL: "https://example.com", cert: "\(missing).crt", privateKey: "\(missing).key"),
            httpClientConfig: .tls { _ in TLSConfiguration.makeClientConfiguration() },
            logger: Logger(label: "test.http-client-config-source") { _ in capture })

        let warnings = capture.messages(atLeast: .warning)
        #expect(warnings.count == 1, "expected exactly one warning, got \(warnings)")
        let warning = try #require(warnings.first)
        #expect(warning.contains("decision log uploads"))
        #expect(warning.contains("\(missing).crt"))
    }

    // MARK: - Discovery

    @Test("DiscoveryConfigProvider forwards a provider source to the discovery loader")
    func testDiscoveryProviderSourceIsForwarded() async throws {
        let id = RecordingHTTPLoaderRegistry.shared.register()
        defer { RecordingHTTPLoaderRegistry.shared.unregister(id: id) }

        let bootConfig = try JSONDecoder().decode(
            OPA.Config.self, from: Data(Self.recordingDiscoveryConfigJSON(id: id).utf8))

        _ = try OPA.DiscoveryConfigProvider(
            bootConfig: bootConfig,
            bundleLoaders: [OPA.RecordingHTTPBundleLoader.self],
            httpClientConfig: .tls { _ in TLSConfiguration.makeClientConfiguration() })

        let observed = try #require(
            RecordingHTTPLoaderRegistry.shared.observation(id: id),
            "recording loader was never constructed")
        guard case .tls = observed.httpClientConfig else {
            Issue.record("expected a .tls source, got \(String(describing: observed.httpClientConfig))")
            return
        }
    }

    @Test("Runtime forwards a provider source to the auto-built DiscoveryConfigProvider")
    func testRuntimeForwardsProviderToAutoBuiltDiscoveryProvider() async throws {
        let id = RecordingHTTPLoaderRegistry.shared.register()
        defer { RecordingHTTPLoaderRegistry.shared.unregister(id: id) }

        let bootConfig = try JSONDecoder().decode(
            OPA.Config.self, from: Data(Self.recordingDiscoveryConfigJSON(id: id).utf8))

        _ = try OPA.Runtime(
            config: bootConfig,
            httpClientConfig: .configuration { _ in Self.shortTimeoutConfiguration() },
            bundleLoaders: [OPA.RecordingHTTPBundleLoader.self])

        let observed = try #require(
            RecordingHTTPLoaderRegistry.shared.observation(id: id),
            "recording loader was never constructed")
        guard case .configuration = observed.httpClientConfig else {
            Issue.record("expected a .configuration source, got \(String(describing: observed.httpClientConfig))")
            return
        }
    }

    // MARK: - Test-Local Helpers

    /// Timeouts short enough that a rejected handshake or an unreachable host
    /// surfaces inside a test's wait periods. The global default uses 90s.
    private static func shortTimeoutConfiguration() -> HTTPClient.Configuration {
        var clientConfig = HTTPClient.Configuration()
        clientConfig.timeout = HTTPClient.Configuration.Timeout(connect: .seconds(5), read: .seconds(5))
        return clientConfig
    }

    /// Fails a request on the first refused connection instead of retrying
    /// until the connect timeout.
    private static func fastFailConfiguration() -> HTTPClient.Configuration {
        var clientConfig = shortTimeoutConfiguration()
        clientConfig.connectionPool.retryConnectionEstablishment = false
        return clientConfig
    }

    private static func clientTLSConfiguration(
        certPath: String,
        keyPath: String,
        trusting caCertPath: String
    ) throws -> TLSConfiguration {
        var tls = TLSConfiguration.makeClientConfiguration()
        tls.minimumTLSVersion = .tlsv12
        tls.certificateChain = try NIOSSLCertificate.fromPEMFile(certPath).map { .certificate($0) }
        tls.privateKey = .privateKey(try NIOSSLPrivateKey(file: keyPath, format: .pem))
        tls.trustRoots = .certificates(try NIOSSLCertificate.fromPEMFile(caCertPath))
        return tls
    }

    private static func testService(_ configJSON: String) throws -> OPA.ServiceConfig {
        let config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))
        return try #require(config.services["test-svc"])
    }

    /// Builds an uploader for the `test-svc` service in `configJSON`.
    private static func makeUploader(
        configJSON: String,
        httpClientConfig: OPA.HTTPClientConfigSource?,
        httpClientCache: OPA.HTTPClientCache? = nil,
        logger: Logger = Logger(label: "test.http-client-config-source.uploader")
    ) throws -> OPA.DecisionLogUploader {
        TestLogging.ensureBootstrapped()
        return try OPA.DecisionLogUploader(
            service: testService(configJSON),
            serviceName: "test-svc",
            resource: defaultResourcePath,
            uploadSizeLimitBytes: defaultUploadSizeLimitBytes,
            httpClientConfig: httpClientConfig,
            httpClientCache: httpClientCache,
            logger: logger)
    }

    private static func startPlainBundleServer() async throws -> TestBundleServer {
        let bundleData = try OPA.Bundle.encodeToTarball(bundle: makeExampleBundle())
        return try await TestBundleServer.start(files: ["/bundles/test.tar.gz": bundleData])
    }

    private static func startMTLSBundleServer(env: ClientTLSEnv) async throws -> TestBundleServer {
        let bundleData = try OPA.Bundle.encodeToTarball(bundle: makeExampleBundle())
        return try await TestBundleServer.start(
            files: ["/bundles/test.tar.gz": bundleData],
            tls: TestBundleServerTLSOptions(
                serverCertPath: env.serverCert,
                serverKeyPath: env.serverKey,
                clientCACertPath: env.clientCert))
    }

    private static func clientTLSConfigJSON(
        baseURL: String,
        cert: String,
        privateKey: String,
        caCert: String? = nil
    ) -> String {
        let tlsBlock = caCert.map { "\"tls\": {\"ca_cert\": \"\($0)\"}," } ?? ""
        return """
            {
              "services": {
                "test-svc": {
                  "url": "\(baseURL)",
                  \(tlsBlock)
                  "credentials": {
                    "client_tls": {
                      "cert": "\(cert)",
                      "private_key": "\(privateKey)"
                    }
                  }
                }
              },
              "bundles": {
                "test": {"service": "test-svc", "resource": "/bundles/test.tar.gz"}
              }
            }
            """
    }

    /// Boot config whose `discovery` section selects
    /// ``OPA/RecordingHTTPBundleLoader`` via `plugins.recording_loader.id`.
    private static func recordingDiscoveryConfigJSON(id: String) -> String {
        """
        {
            "services": {"svc": {"url": "https://example.com"}},
            "discovery": {
                "service": "svc",
                "resource": "/discovery",
                "decision": "discovery/config"
            },
            "plugins": {"recording_loader": {"id": "\(id)"}}
        }
        """
    }
}

// MARK: - Rotating Identities

/// Hands out cert/key path pairs by call index, repeating the last pair once
/// the list is exhausted.
final class RotatingIdentities: @unchecked Sendable {
    private let lock = NSLock()
    private let pairs: [(cert: String, key: String)]
    private var index = 0

    init(_ pairs: [(cert: String, key: String)]) {
        precondition(!pairs.isEmpty)
        self.pairs = pairs
    }

    func next() -> (cert: String, key: String) {
        lock.withLock {
            let pair = pairs[min(index, pairs.count - 1)]
            index += 1
            return pair
        }
    }
}

// MARK: - Capturing Log Handler

/// A `LogHandler` that records everything logged through it, so tests can
/// assert on warnings.
///
/// `LoggingSystem.bootstrap` can only be called once per process (see
/// ``TestLogging``), so this is installed per-`Logger` via
/// `Logger(label:factory:)` rather than registered globally.
final class CapturingLogHandler: LogHandler, @unchecked Sendable {
    struct Entry: Sendable {
        let level: Logger.Level
        let message: String
        let metadata: Logger.Metadata
    }

    private let lock = NSLock()
    private var entries: [Entry] = []

    var metadata: Logger.Metadata = [:]
    var logLevel: Logger.Level = .trace

    subscript(metadataKey key: String) -> Logger.Metadata.Value? {
        get { metadata[key] }
        set { metadata[key] = newValue }
    }

    func log(event: LogEvent) {
        let entry = Entry(level: event.level, message: event.message.description, metadata: event.metadata ?? [:])
        lock.withLock { entries.append(entry) }
    }

    /// Messages logged at or above `level`.
    func messages(atLeast level: Logger.Level) -> [String] {
        lock.withLock { entries.filter { $0.level >= level }.map(\.message) }
    }

    /// The metadata of each "Decision Log" console line.
    var decisionLogLines: [Logger.Metadata] {
        lock.withLock { entries.filter { $0.message == "Decision Log" }.map(\.metadata) }
    }

    /// The `event` JSON of each "Decision Log" console line.
    var decisionLogEvents: [String] {
        decisionLogLines.compactMap { $0["event"].map { "\($0)" } }
    }
}
