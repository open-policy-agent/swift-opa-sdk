import AsyncHTTPClient
import Foundation
import NIOCore  // TimeAmount
import NIOSSL  // TLSConfiguration
import Rego  // OPA namespace
import Testing

@testable import Runtime

// MARK: - HTTPClientCache unit tests
//
// These exercise the cache's identity + eviction logic directly, without any
// network I/O (creating an `HTTPClient` does not open a connection).
// The end-to-end connection-reuse assertions live in the server-based reuse tests.

@Suite("HTTPClientCacheTests")
struct HTTPClientCacheTests {

    private func config(
        connect: TimeAmount = .seconds(10), read: TimeAmount? = .seconds(10)
    ) -> HTTPClient.Configuration {
        var c = HTTPClient.Configuration()
        c.timeout = HTTPClient.Configuration.Timeout(connect: connect, read: read)
        return c
    }

    // MARK: - configsEquivalentForPooling

    @Test("two default configurations are equivalent")
    func defaultsEquivalent() {
        #expect(
            OPA.HTTPClientCache.configsEquivalentForPooling(
                HTTPClient.Configuration(), HTTPClient.Configuration()))
    }

    /// One non-default value per compared field, beyond TLS.
    enum DifferentField: String, CaseIterable, CustomTestStringConvertible {
        case connectTimeout, readTimeout, writeTimeout, connectionPool, proxy, httpVersion
        case dnsResolver, networkFrameworkWaitForConnectivity, dnsOverride, maximumUsesPerConnection
        case enableMultipath, localAddress

        var testDescription: String { rawValue }

        func apply(_ c: inout HTTPClient.Configuration) {
            switch self {
            case .connectTimeout: c.timeout.connect = .seconds(1)
            case .readTimeout: c.timeout.read = .seconds(1)
            case .writeTimeout: c.timeout.write = .seconds(1)
            case .connectionPool: c.connectionPool.retryConnectionEstablishment.toggle()
            case .proxy: c.proxy = .server(host: "proxy.example.com", port: 8080)
            case .httpVersion: c.httpVersion = .http1Only
            case .dnsResolver: c.dnsResolver = .randomized
            case .networkFrameworkWaitForConnectivity: c.networkFrameworkWaitForConnectivity.toggle()
            case .dnsOverride: c.dnsOverride = ["example.com": "127.0.0.1"]
            case .maximumUsesPerConnection: c.maximumUsesPerConnection = 3
            case .enableMultipath: c.enableMultipath.toggle()
            case .localAddress: c.localAddress = "127.0.0.1"
            }
        }
    }

    @Test("a differing pooling field is not equivalent", arguments: DifferentField.allCases)
    func fieldDiffers(_ field: DifferentField) {
        var changed = HTTPClient.Configuration()
        field.apply(&changed)
        #expect(!OPA.HTTPClientCache.configsEquivalentForPooling(HTTPClient.Configuration(), changed))
        #expect(!OPA.HTTPClientCache.configsEquivalentForPooling(changed, HTTPClient.Configuration()))
        #expect(OPA.HTTPClientCache.configsEquivalentForPooling(changed, changed))
    }

    @Test("the TLS field walk sees TLSConfiguration's fields")
    func tlsFieldWalkAvailable() {
        // Without reflection metadata the walk is unavailable, and the cache
        // falls back to `bestEffortEquals` with a one-time warning.
        let plain = tls()
        #expect(OPA.HTTPClientCache.tlsFieldWalkAvailable)
        #expect(OPA.HTTPClientCache.tlsFieldsEqual(plain, plain) == true)
    }

    @Test("equivalent TLS configs pool together", arguments: SameTLS.allCases)
    func sameTLSEquivalent(_ pair: SameTLS) throws {
        let (a, b) = try pair.make()
        #expect(tlsEquivalent(a, b))
        #expect(tlsEquivalent(b, a))
    }

    @Test("differing TLS configs are not equivalent", arguments: DifferentTLS.allCases)
    func differentTLSRebuilds(_ pair: DifferentTLS) throws {
        let (a, b) = try pair.make()
        #expect(!tlsEquivalent(a, b))
        #expect(!tlsEquivalent(b, a))
    }

    @available(*, deprecated)
    @Test("a set deprecated PSK callback is not equivalent to an unset one")
    func deprecatedPSKCallbacksRebuild() {
        let plain = TLSConfiguration.makeClientConfiguration()
        var client = plain
        client.pskClientCallback = { _ in throw NoPSK() }
        var server = plain
        server.pskServerCallback = { _, _ in throw NoPSK() }
        for set in [client, server] {
            #expect(!tlsEquivalent(plain, set))
            #expect(!tlsEquivalent(set, plain))
        }
    }

    /// TLS pairs that must pool together. The cleared PSK cases can leave stale
    /// bytes in an unset PSK slot, which `bestEffortEquals` compares.
    enum SameTLS: String, CaseIterable, Sendable {
        case identical
        case separateSingletonConfigurations
        case clearedPSKProviders
        case clearedServerPSK
        case populatedWithClearedPSK
        case copiedPSKProviders
        case sameCallbacks

        func make() throws -> (TLSConfiguration, TLSConfiguration) {
            switch self {
            case .identical:
                let v12 = { tls { $0.minimumTLSVersion = .tlsv12 } }
                return (v12(), v12())
            case .separateSingletonConfigurations:
                let singleton = { HTTPClient.Configuration.singletonConfiguration.tlsConfiguration }
                return (try #require(singleton()), try #require(singleton()))
            case .clearedPSKProviders:
                return (tls(), tls { clearPSK(&$0, client: true, server: true) })
            case .clearedServerPSK:
                return (tls(), tls { clearPSK(&$0, client: false, server: true) })
            case .populatedWithClearedPSK:
                let identity = try testIdentity()
                let populated = {
                    tls {
                        $0.certificateChain = [.certificate(identity.certificate)]
                        $0.privateKey = .privateKey(identity.key)
                        $0.trustRoots = .certificates([identity.certificate])
                        $0.additionalTrustRoots = [.certificates([identity.certificate])]
                        $0.applicationProtocols = ["h2", "http/1.1"]
                        $0.curves = [.secp256r1]
                        $0.pskHint = "hint"
                    }
                }
                var cleared = populated()
                clearPSK(&cleared, client: true, server: true)
                return (populated(), cleared)
            case .copiedPSKProviders:
                let withPSK = tls {
                    $0.pskClientProvider = clientPSK
                    $0.pskServerProvider = serverPSK
                }
                return (withPSK, withPSK)
            case .sameCallbacks:
                let withCallbacks = {
                    tls {
                        $0.keyLogCallback = keyLog
                        $0.sslContextCallback = sslContext
                    }
                }
                return (withCallbacks(), withCallbacks())
            }
        }
    }

    /// TLS pairs that differ in one setting. Most change it on one copy of a
    /// default config, and the `other...Callback` cases set it on both, to different closures.
    enum DifferentTLS: String, CaseIterable, Sendable {
        case minimumVersion
        case maximumVersion
        case cipherSuites
        case curves
        case verifySignatureAlgorithms
        case signingSignatureAlgorithms
        case certificateVerification
        case trustRoots
        case additionalTrustRoots
        case certificateChain
        case privateKey
        case applicationProtocols
        case shutdownTimeout
        case renegotiationSupport
        case sendCANameList
        case pskHint
        case keyLogCallback
        case otherKeyLogCallback
        case sslContextCallback
        case otherSSLContextCallback
        case pskClientProvider
        case pskServerProvider

        func make() throws -> (TLSConfiguration, TLSConfiguration) {
            var plain = tls()
            var other = plain
            switch self {
            case .minimumVersion: other.minimumTLSVersion = .tlsv13
            case .maximumVersion: other.maximumTLSVersion = .tlsv12
            case .cipherSuites: other.cipherSuites = "AES128-SHA"
            case .curves: other.curves = [.secp384r1]
            case .verifySignatureAlgorithms: other.verifySignatureAlgorithms = [.rsaPkcs1Sha256]
            case .signingSignatureAlgorithms: other.signingSignatureAlgorithms = [.rsaPkcs1Sha256]
            case .certificateVerification: other.certificateVerification = .noHostnameVerification
            case .trustRoots: other.trustRoots = .file("/nonexistent/ca.pem")
            case .additionalTrustRoots: other.additionalTrustRoots = [.file("/nonexistent/ca.pem")]
            case .certificateChain: other.certificateChain = [.certificate(try testIdentity().certificate)]
            case .privateKey: other.privateKey = .privateKey(try testIdentity().key)
            case .applicationProtocols: other.applicationProtocols = ["h2"]
            case .shutdownTimeout: other.shutdownTimeout = .seconds(1)
            case .renegotiationSupport: other.renegotiationSupport = .once
            case .sendCANameList: other.sendCANameList.toggle()
            case .pskHint: other.pskHint = "hint"
            case .keyLogCallback: other.keyLogCallback = keyLog
            case .otherKeyLogCallback:
                plain.keyLogCallback = keyLog
                other.keyLogCallback = { _ in }
            case .sslContextCallback: other.sslContextCallback = sslContext
            case .otherSSLContextCallback:
                plain.sslContextCallback = sslContext
                other.sslContextCallback = { _, promise in promise.fail(NoPSK()) }
            case .pskClientProvider: other.pskClientProvider = clientPSK
            case .pskServerProvider: other.pskServerProvider = serverPSK
            }
            return (plain, other)
        }
    }

    // MARK: - Client reuse / eviction identity

    @Test("same service + equivalent config reuses the same client instance")
    func reuseSameClient() async {
        let cache = OPA.HTTPClientCache()
        let a = cache.client(service: "svc", configuration: config(connect: .seconds(5)))
        let b = cache.client(service: "svc", configuration: config(connect: .seconds(5)))
        #expect(a === b, "an equivalent config must reuse the cached client")
        await cache.shutdownAll()
    }

    @Test("a changed config rebuilds (and evicts) the cached client")
    func rebuildOnChange() async {
        let cache = OPA.HTTPClientCache()
        let a = cache.client(service: "svc", configuration: config(connect: .seconds(5)))
        let b = cache.client(service: "svc", configuration: config(connect: .seconds(9)))
        #expect(a !== b, "a changed config must produce a fresh client")
        await cache.shutdownAll()
    }

    @Test("distinct services get distinct clients")
    func distinctServices() async {
        let cache = OPA.HTTPClientCache()
        let a = cache.client(service: "one", configuration: HTTPClient.Configuration())
        let b = cache.client(service: "two", configuration: HTTPClient.Configuration())
        #expect(a !== b)
        await cache.shutdownAll()
    }

    @Test("evict removes a service's client; a later lookup builds a fresh one")
    func evictThenRebuild() async {
        let cache = OPA.HTTPClientCache()
        let a = cache.client(service: "svc", configuration: HTTPClient.Configuration())
        cache.evict(services: ["svc"])
        let b = cache.client(service: "svc", configuration: HTTPClient.Configuration())
        #expect(a !== b, "after eviction a fresh client must be built")
        await cache.shutdownAll()
    }

    @Test("retainOnly evicts unreferenced services and keeps referenced ones")
    func retainOnlyDropsUnreferenced() async {
        let cache = OPA.HTTPClientCache()
        let keep = cache.client(service: "keep", configuration: HTTPClient.Configuration())
        let drop = cache.client(service: "drop", configuration: HTTPClient.Configuration())

        cache.retainOnly(services: ["keep"])

        // The retained service reuses its client. The dropped one is rebuilt.
        let keepAgain = cache.client(service: "keep", configuration: HTTPClient.Configuration())
        let dropAgain = cache.client(service: "drop", configuration: HTTPClient.Configuration())
        #expect(keepAgain === keep, "retained service should keep its client")
        #expect(dropAgain !== drop, "dropped service should be rebuilt")
        await cache.shutdownAll()
    }

    @Test("long polls get their own pooled client per service and wait time")
    func longPollsGetOwnClients() async {
        let cache = OPA.HTTPClientCache()
        let pool = OPA.HTTPClientCache.PoolKey(service: "svc", longPollWaitSeconds: 120)
        let regularConfig = config(read: .seconds(90))
        let longPollConfig = config(read: .seconds(130))
        let regular = cache.client(service: "svc", configuration: regularConfig)
        let longPoll = cache.client(pool: pool, configuration: longPollConfig)
        #expect(regular !== longPoll)
        #expect(cache.client(service: "svc", configuration: regularConfig) === regular)
        #expect(cache.client(pool: pool, configuration: longPollConfig) === longPoll)

        // Evicting a service drops its long poll clients too.
        cache.evict(services: ["svc"])
        let longPollAgain = cache.client(pool: pool, configuration: longPollConfig)
        #expect(longPollAgain !== longPoll)
        cache.retainOnly(services: [])
        #expect(cache.client(pool: pool, configuration: longPollConfig) !== longPollAgain)
        await cache.shutdownAll()
    }

    @Test("evictAll rebuilds every client on next lookup")
    func evictAllRebuilds() async {
        let cache = OPA.HTTPClientCache()
        let a = cache.client(service: "svc", configuration: HTTPClient.Configuration())
        cache.evictAll()
        let b = cache.client(service: "svc", configuration: HTTPClient.Configuration())
        #expect(a !== b, "evictAll must force a rebuild")
        await cache.shutdownAll()
    }

    @Test("dropping the cache without shutdownAll does not trap on client deinit")
    func deinitSafetyNet() async throws {
        do {
            let cache = OPA.HTTPClientCache()
            _ = cache.client(service: "svc", configuration: HTTPClient.Configuration())
            // No explicit shutdown. The cache goes out of scope here and its
            // deinit must shut the client down rather than tripping HTTPClient's
            // "not shut down before deinit" precondition.
        }
        // Give the detached shutdown a moment to complete.
        try await Task.sleep(for: .milliseconds(200))
    }

    // MARK: - withClient entry point

    @Test("withClient reuses the cached client across calls for the same service")
    func withClientReusesPooledClient() async throws {
        let cache = OPA.HTTPClientCache()
        let first = try await OPA.HTTPClientCache.withClient(
            cache: cache, service: "svc", configuration: config(connect: .seconds(5))
        ) { $0 }
        let second = try await OPA.HTTPClientCache.withClient(
            cache: cache, service: "svc", configuration: config(connect: .seconds(5))
        ) { $0 }
        #expect(first === second, "withClient must reuse the pooled client for a service")
        await cache.shutdownAll()
    }
}

// MARK: - TLS helpers

private struct NoPSK: Error {}
private let clientPSK: NIOPSKClientIdentityProvider = { _ in throw NoPSK() }
private let serverPSK: NIOPSKServerIdentityProvider = { _ in throw NoPSK() }
private let keyLog: NIOSSLKeyLogCallback = { _ in }
private let sslContext: NIOSSLContextCallback = { _, promise in promise.fail(NoPSK()) }

/// A default client TLS config, optionally edited.
private func tls(_ edit: (inout TLSConfiguration) -> Void = { _ in }) -> TLSConfiguration {
    var tls = TLSConfiguration.makeClientConfiguration()
    edit(&tls)
    return tls
}

/// Pooling equivalence of two otherwise default client configs.
private func tlsEquivalent(_ a: TLSConfiguration, _ b: TLSConfiguration) -> Bool {
    var lhs = HTTPClient.Configuration()
    lhs.tlsConfiguration = a
    var rhs = HTTPClient.Configuration()
    rhs.tlsConfiguration = b
    return OPA.HTTPClientCache.configsEquivalentForPooling(lhs, rhs)
}

/// Sets and then clears PSK providers, leaving stale bytes in the unset slots.
private func clearPSK(_ tls: inout TLSConfiguration, client: Bool, server: Bool) {
    if client {
        tls.pskClientProvider = { _ in throw NoPSK() }
        tls.pskClientProvider = nil
    }
    if server {
        tls.pskServerProvider = { _ in throw NoPSK() }
        tls.pskServerProvider = nil
    }
}

/// A freshly generated self-signed certificate and its key.
private func testIdentity() throws -> (certificate: NIOSSLCertificate, key: NIOSSLPrivateKey) {
    let dir = try makeTempDir()
    defer { try? FileManager.default.removeItem(at: dir) }
    let certPath = dir.appendingPathComponent("id.crt").path
    let keyPath = dir.appendingPathComponent("id.key").path
    try generateTestCertificate(certPath: certPath, keyPath: keyPath, serialNumber: 1)
    let certificate = try #require(try NIOSSLCertificate.fromPEMFile(certPath).first)
    return (certificate, try NIOSSLPrivateKey(file: keyPath, format: .pem))
}
