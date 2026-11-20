import Foundation
// Plain (non-@testable) import: this is exactly what an external consumer of
// the `SwiftOPASDK` product sees. It compiles only because the umbrella module
// re-exports `Runtime`, `Config`, `Rego`, and `Logging`.
import SwiftOPASDK
import Testing

// A mock bundle loader that returns a canned in-memory bundle, ensuring the
// `bundleLoaders:` injection route is reachable and usable from the product.
extension OPA {
    struct CannedBundleLoader: OPA.BundleLoader {
        init(config: OPA.Config, bundleResourceName: String, logger: Logger?) throws {}

        /// Plan `test/allow`, which returns an empty object.
        static let plan = #"""
            {"static":{"strings":[{"value":"result"}],"files":[{"value":"test.rego"}]},
            "plans":{"plans":[{"name":"test/allow","blocks":[{"stmts":[
            {"type":"MakeObjectStmt","stmt":{"target":2,"file":0,"col":0,"row":0}},
            {"type":"ResultSetAddStmt","stmt":{"value":2,"file":0,"col":0,"row":0}}]}]}]},
            "funcs":{"funcs":[]}}
            """#

        func load() async -> OPA.BundleUpdate {
            do {
                let bundle = try OPA.Bundle(
                    manifest: OPA.Manifest(revision: "canned", roots: ["test"]),
                    planFiles: [Rego.BundleFile(url: URL(string: "/plan.json")!, data: Data(Self.plan.utf8))],
                    regoFiles: [],
                    data: .object([:]))
                return .downloaded(bundle, etag: nil, size: nil)
            } catch {
                return .failed(error)
            }
        }

        static func compatibleWithConfig(config: OPA.Config, bundleResourceName: String) -> Bool {
            true
        }
    }
}

@Suite("SwiftOPASDK public surface")
struct SwiftOPASDKPublicSurfaceTests {

    @Test("core public types are reachable through the umbrella product")
    func publicTypesAreReachable() {
        // Referencing these compiles only if the re-export exposes them.
        let _: OPA.HTTPClientConfigSource? = nil
        let _: OPA.DiskBasedBundleLoader.Type = OPA.DiskBasedBundleLoader.self
        let _: OPA.RESTClientBundleLoader.Type = OPA.RESTClientBundleLoader.self
        let _: (any OPA.ConfigProvider)? = nil
        // The cache type is referenced only by name (its init/methods are
        // internal; consumers control it via Runtime's evict* methods).
        let _: OPA.HTTPClientCache.Type = OPA.HTTPClientCache.self
        // Bundle status surface (activeBundles / activeBundleMetadata).
        let _: OPA.BundleStatus.Type = OPA.BundleStatus.self
        let _: OPA.BundleStatusMetadata.Type = OPA.BundleStatusMetadata.self
        let _: OPA.StatusError.Type = OPA.StatusError.self
    }

    @Test("a consumer can inject a mock BundleLoader and load a bundle without network")
    func mockLoaderInjection() async throws {
        let configJSON = """
            {
              "services": {"svc": {"url": "https://example.com"}},
              "bundles": {"test": {"service": "svc", "resource": "/bundles/test"}}
            }
            """
        let config = try JSONDecoder().decode(OPA.Config.self, from: Data(configJSON.utf8))

        let runtime = try OPA.Runtime(
            config: config,
            bundleLoaders: [OPA.CannedBundleLoader.self])

        let runTask = Task { try await runtime.run() }

        var loaded = false
        for _ in 0..<100 {
            if runtime.activeBundles()["test"]?.bundle != nil {
                loaded = true
                break
            }
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(loaded, "the injected mock loader's bundle should become active")
        let decision = try await runtime.decision("data.test.allow", input: .object([:]))
        #expect(decision.result.count == 1)

        // Manual cache-control API is reachable too.
        runtime.evictAllCachedHTTPClients()

        // Await teardown so run()'s shutdownAll() completes before the test returns.
        runTask.cancel()
        _ = try? await runTask.value
    }
}
