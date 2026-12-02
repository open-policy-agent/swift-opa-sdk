import Foundation
import Logging
import Rego
import Synchronization
import Testing

@testable import Runtime

// Non-networked, deterministic tests of the bundle store's state transitions.
// We use injected clocks, and emulate how the Runtime's activation task works.

@Suite("BundleStore", .timeLimit(.minutes(1)))
struct BundleStoreTests {
    // Fixed, ascending timestamps for deterministic clock assertions.
    let t0 = Date(timeIntervalSince1970: 1_000_000)
    let t1 = Date(timeIntervalSince1970: 1_000_060)
    let t2 = Date(timeIntervalSince1970: 1_000_120)

    /// Prepares `candidate` like activation does.
    static func prepare(_ candidate: OPA.BundleStore.CandidateBundleSet) async throws -> OPA.PreparedPolicySet {
        try await OPA.Engine(bundles: candidate.bundles.mapValues(\.bundle)).preparePolicySet()
    }

    /// Prepares and commits every latest bundle.
    static func activateAll(_ store: inout OPA.BundleStore, now: Date) async throws {
        let full = store.nextAttempt().candidate
        let committed = store.commit(full, policySet: try await prepare(full), now: now)
        #expect(committed)
    }

    // MARK: - Polls

    @Test("fresh download becomes latest, but isn't enforced until committed")
    func freshDownloadAwaitsActivation() async throws {
        var store = OPA.BundleStore()
        let bundleB = try makeExampleBundle()

        let changed = store.update(name: "x", .downloaded(bundleB, etag: "\"v1\"", size: 42), now: t0)
        #expect(changed)
        #expect(store.generation == 1)
        #expect(store.latest["x"]?.bundle == bundleB)
        #expect(store.bundles["x"] == nil)
        #expect(store.nextAttempt().changed == ["x"])
        let f = store.fetch["x"]
        #expect(f?.lastRequest == t0)
        #expect(f?.lastSuccessfulRequest == t0)
        #expect(f?.lastSuccessfulDownload == t0)
        #expect(f?.etag == "\"v1\"")
        #expect(f?.size == 42)
        #expect(f?.type == "snapshot")
        #expect(f?.code == nil)
        #expect(store.activeBundles()["x"]?.bundle == nil)
        #expect(store.activeBundles()["x"]?.metadata.activeRevision == "")

        try await Self.activateAll(&store, now: t1)

        #expect(store.bundles["x"] == bundleB)
        #expect(store.enforced.policySet != nil)
        #expect(store.nextAttempt().changed.isEmpty)
        let status = store.activeBundles()["x"]
        #expect(status?.bundle == bundleB)
        #expect(status?.metadata.activeRevision == bundleB.manifest.revision)
        #expect(status?.metadata.lastSuccessfulActivation == t1)
    }

    @Test("byte-identical re-download advances the download clock but not generation")
    func sameContentReDownload() async throws {
        var store = OPA.BundleStore()
        let bundleB = try makeExampleBundle()
        store.update(name: "x", .downloaded(bundleB, etag: "\"v1\"", size: 10), now: t0)
        try await Self.activateAll(&store, now: t0)

        let changed = store.update(name: "x", .downloaded(bundleB, etag: "\"v1\"", size: 10), now: t1)
        #expect(!changed)
        #expect(store.generation == 1)
        #expect(store.fetch["x"]?.lastSuccessfulDownload == t1)
        #expect(store.fetch["x"]?.lastSuccessfulRequest == t1)
        #expect(store.enforced.activatedAt["x"] == t0)
        #expect(store.nextAttempt().changed.isEmpty)
    }

    @Test("new content bumps generation, and the old bundle stays enforced until committed")
    func newContentAwaitsActivation() async throws {
        var store = OPA.BundleStore()
        let bundleB1 = try makeExampleBundle()
        let bundleB2 = try makeExampleBundle()
        store.update(name: "x", .downloaded(bundleB1, etag: "\"v1\"", size: 1), now: t0)
        try await Self.activateAll(&store, now: t0)

        let changed = store.update(name: "x", .downloaded(bundleB2, etag: "\"v2\"", size: 2), now: t1)
        #expect(changed)
        #expect(store.generation == 2)
        #expect(store.bundles["x"] == bundleB1)
        #expect(store.nextAttempt().changed == ["x"])
        #expect(store.fetch["x"]?.etag == "\"v2\"")

        try await Self.activateAll(&store, now: t2)
        #expect(store.bundles["x"] == bundleB2)
        #expect(store.enforced.activatedAt["x"] == t2)
    }

    @Test("304 advances the request clock only and keeps the enforced bundle")
    func notModifiedKeepsEnforced() async throws {
        var store = OPA.BundleStore()
        let bundleB = try makeExampleBundle()
        store.update(name: "x", .downloaded(bundleB, etag: "\"v1\"", size: 1), now: t0)
        try await Self.activateAll(&store, now: t0)

        let changed = store.update(name: "x", .notModified(etag: "\"v1\""), now: t1)
        #expect(!changed)
        #expect(store.generation == 1)
        #expect(store.activeBundles()["x"]?.bundle == bundleB)
        let f = store.fetch["x"]
        #expect(f?.lastRequest == t1)
        #expect(f?.lastSuccessfulRequest == t1)
        #expect(f?.lastSuccessfulDownload == t0)
        #expect(store.enforced.activatedAt["x"] == t0)
        #expect(f?.code == nil)
    }

    @Test("304 with nothing downloaded records a defensive error")
    func notModifiedNothingDownloaded() {
        var store = OPA.BundleStore()

        let changed = store.update(name: "x", .notModified(etag: nil), now: t0)
        #expect(!changed)
        #expect(store.generation == 0)
        #expect(store.latest["x"] == nil)
        #expect(store.fetch["x"]?.code != nil)
        #expect(store.fetch["x"]?.httpCode == 304)
        #expect(store.activeBundles()["x"]?.bundle == nil)
    }

    @Test("failure after activation keeps the bundle enforced and records the error")
    func failureKeepsBundleEnforced() async throws {
        var store = OPA.BundleStore()
        let bundleB = try makeExampleBundle()
        store.update(name: "x", .downloaded(bundleB, etag: "\"v1\"", size: 7), now: t0)
        try await Self.activateAll(&store, now: t0)

        let err = BundleFetchError(code: .bundleLoadError, message: "boom", httpStatus: 503, host: "h")
        let changed = store.update(name: "x", .failed(err), now: t1)
        #expect(!changed)
        #expect(store.generation == 1)
        #expect(store.bundles["x"] == bundleB)
        let f = store.fetch["x"]
        #expect(f?.lastRequest == t1)
        #expect(f?.lastSuccessfulRequest == t0)
        #expect(f?.lastSuccessfulDownload == t0)
        #expect(f?.etag == "\"v1\"")
        #expect(f?.code == "bundleLoadError")
        #expect(f?.message == "boom")
        #expect(f?.httpCode == 503)
        let status = store.activeBundles()["x"]
        #expect(status?.bundle == bundleB)
        #expect(status?.metadata.code == "bundleLoadError")
        #expect(status?.metadata.lastRequest == t1)
        #expect(status?.metadata.lastSuccessfulActivation == t0)
    }

    @Test("failure with nothing loaded records the error (never-loaded state)")
    func failureNothingLoaded() {
        var store = OPA.BundleStore()

        let changed = store.update(
            name: "x", .failed(RuntimeError(code: .bundleTransportError, message: "dns")), now: t0)
        #expect(!changed)
        #expect(store.generation == 0)
        #expect(store.latest["x"] == nil)
        let status = store.activeBundles()["x"]
        #expect(status?.bundle == nil)
        #expect(status?.metadata.code == "bundleTransportError")
    }

    @Test("a successful poll clears a previously recorded fetch error")
    func successClearsError() throws {
        var store = OPA.BundleStore()
        store.update(name: "x", .failed(RuntimeError(code: .bundleLoadError, message: "boom")), now: t0)
        #expect(store.fetch["x"]?.code != nil)

        store.update(name: "x", .downloaded(try makeExampleBundle(), etag: "\"v1\"", size: 1), now: t1)

        #expect(store.fetch["x"]?.code == nil)
        #expect(store.activeBundles()["x"]?.metadata.code == nil)
    }

    @Test("an empty etag surfaces as nil in the status metadata")
    func emptyEtagIsNilInMetadata() throws {
        var store = OPA.BundleStore()
        store.update(name: "x", .downloaded(try makeExampleBundle(), etag: nil, size: nil), now: t0)
        #expect(store.activeBundles()["x"]?.metadata.etag == nil)
    }

    // MARK: - Activation

    @Test("commit keeps the activation time of unchanged bundles")
    func commitKeepsUnchangedActivationTimes() async throws {
        var store = OPA.BundleStore()
        store.update(name: "a", .downloaded(try makeExampleBundle(package: "a"), etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)
        store.update(name: "b", .downloaded(try makeExampleBundle(package: "b"), etag: nil, size: nil), now: t1)

        try await Self.activateAll(&store, now: t1)

        #expect(store.enforced.activatedAt == ["a": t0, "b": t1])
    }

    @Test("revisions are nil with nothing enforced, and for a plan-less commit")
    func revisionsNilWithoutActiveBundles() async throws {
        var store = OPA.BundleStore()
        #expect(store.enforced.revisions == nil)

        store.update(name: "d", .downloaded(try makeDataOnlyBundle(), etag: nil, size: nil), now: t0)
        let committed = store.commit(store.nextAttempt().candidate, policySet: nil, now: t0)
        #expect(committed)
        #expect(store.enforced.bundles.keys.sorted() == ["d"])
        #expect(store.enforced.revisions == nil)
    }

    @Test("revisions follow the manifest revision of each active bundle")
    func revisionsMatchManifests() async throws {
        var store = OPA.BundleStore()
        let bundleA = try makeExampleBundle(package: "a")
        let bundleB = try makeExampleBundle(package: "b")
        store.update(name: "a", .downloaded(bundleA, etag: nil, size: nil), now: t0)
        store.update(name: "b", .downloaded(bundleB, etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)

        #expect(
            store.enforced.revisions == [
                "a": .init(revision: bundleA.manifest.revision),
                "b": .init(revision: bundleB.manifest.revision),
            ])

        let bundleA2 = try makeExampleBundle(package: "a")
        store.update(name: "a", .downloaded(bundleA2, etag: nil, size: nil), now: t1)
        try await Self.activateAll(&store, now: t1)

        #expect(store.enforced.revisions?["a"] == .init(revision: bundleA2.manifest.revision))
        #expect(store.enforced.revisions?["b"] == .init(revision: bundleB.manifest.revision))
    }

    @Test("the next attempt brings every change up to date on top of the enforced set")
    func nextAttemptAppliesChanges() async throws {
        var store = OPA.BundleStore()
        let bundleA1 = try makeExampleBundle(package: "a")
        store.update(name: "a", .downloaded(bundleA1, etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)
        let bundleA2 = try makeExampleBundle(package: "a")
        let bundleB1 = try makeExampleBundle(package: "b")
        store.update(name: "a", .downloaded(bundleA2, etag: nil, size: nil), now: t1)
        store.update(name: "b", .downloaded(bundleB1, etag: nil, size: nil), now: t1)

        #expect(store.nextAttempt().changed == ["a", "b"])
        let attempt = store.nextAttempt()
        #expect(attempt.candidate.bundles.mapValues(\.bundle) == ["a": bundleA2, "b": bundleB1])
        #expect(attempt.changed == ["a", "b"])
        #expect(attempt.blocked.isEmpty)
        #expect(!attempt.isEnforced)
    }

    @Test("reject shows an activation error until a new version arrives, and a fetch error wins")
    func rejectRecordsActivationError() async throws {
        var store = OPA.BundleStore()
        store.update(name: "x", .downloaded(try makeBrokenBundle(), etag: nil, size: nil), now: t0)
        let error = RuntimeError(code: .bundleActivationError, message: "nope")
        let version = try #require(store.latest["x"]?.version)

        let staleIsNew = store.reject("x", version: version - 1, error: error, stuck: false)
        #expect(!staleIsNew, "an older version's error isn't recorded")
        #expect(store.activationErrors["x"] == nil)
        let firstIsNew = store.reject("x", version: version, error: error, stuck: false)
        #expect(firstIsNew)
        let repeatIsNew = store.reject("x", version: version, error: error, stuck: false)
        #expect(!repeatIsNew, "the same error again isn't new")
        #expect(store.activeBundles()["x"]?.metadata.code == "bundleActivationError")
        #expect(store.activeBundles()["x"]?.metadata.message == "nope")

        // A 304 for the rejected bundle keeps its error visible.
        store.update(name: "x", .notModified(etag: nil), now: t1)
        #expect(store.activeBundles()["x"]?.metadata.code == "bundleActivationError")

        // A failed poll is newer information, so it shows instead.
        store.update(name: "x", .failed(RuntimeError(code: .bundleTransportError, message: "dns")), now: t1)
        #expect(store.activeBundles()["x"]?.metadata.code == "bundleTransportError")

        // A new version clears the activation error.
        store.update(name: "x", .downloaded(try makeExampleBundle(), etag: nil, size: nil), now: t2)
        #expect(store.activationErrors["x"] == nil)
        #expect(store.activeBundles()["x"]?.metadata.code == nil)
    }

    @Test("a plan-less commit enforces nothing, but keeps its bundles as the base")
    func planLessCommitKeepsBase() async throws {
        var store = OPA.BundleStore()
        store.update(name: "d", .downloaded(try makeDataOnlyBundle(), etag: nil, size: nil), now: t0)
        let committed = store.commit(store.nextAttempt().candidate, policySet: nil, now: t0)
        #expect(committed)
        #expect(store.bundles.isEmpty)
        #expect(store.enforced.policySet == nil)
        #expect(store.activeBundles()["d"]?.metadata.activeRevision == "")
        #expect(store.activeBundles()["d"]?.metadata.code == nil)

        store.update(name: "p", .downloaded(try makeExampleBundle(package: "p"), etag: nil, size: nil), now: t1)
        #expect(store.nextAttempt().candidate.bundles.keys.sorted() == ["d", "p"])
    }

    @Test("a commit is discarded when one of its bundles was removed mid-prepare")
    func commitSkipsRemovedBundles() async throws {
        var store = OPA.BundleStore()
        store.update(name: "x", .downloaded(try makeExampleBundle(), etag: nil, size: nil), now: t0)
        let full = store.nextAttempt().candidate
        let policySet = try await Self.prepare(full)

        store.remove(["x"])

        let committed = store.commit(full, policySet: policySet, now: t1)
        #expect(!committed)
        #expect(store.bundles.isEmpty)
    }

    @Test("remove keeps the bundle enforced until the remaining set is committed")
    func removeAwaitsCommit() async throws {
        var store = OPA.BundleStore()
        store.update(name: "a", .downloaded(try makeExampleBundle(package: "a"), etag: nil, size: nil), now: t0)
        store.update(name: "b", .downloaded(try makeExampleBundle(package: "b"), etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)

        let changed = store.remove(["a"])
        #expect(changed)
        #expect(store.generation == 3)
        #expect(store.fetch["a"] == nil)
        #expect(Set(store.bundles.keys) == ["a", "b"])
        #expect(!store.nextAttempt().isEnforced)
        #expect(store.nextAttempt().candidate.bundles.keys.sorted() == ["b"])

        try await Self.activateAll(&store, now: t1)
        #expect(Set(store.bundles.keys) == ["b"])
        #expect(store.activeBundles()["a"] == nil)
    }

    @Test("a version from before a removal can't be committed after the name is re-added")
    func removalBlocksOlderVersions() async throws {
        var store = OPA.BundleStore()
        store.update(name: "a", .downloaded(try makeExampleBundle(package: "a"), etag: nil, size: nil), now: t0)
        store.update(name: "x", .downloaded(try makeExampleBundle(package: "x"), etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)
        let stale = store.nextAttempt().candidate
        let stalePolicySet = try await Self.prepare(stale)

        store.remove(["x"])
        store.update(name: "x", .downloaded(try makeBrokenBundle(package: "x"), etag: nil, size: nil), now: t1)

        let committed = store.commit(stale, policySet: stalePolicySet, now: t1)
        #expect(!committed)
        #expect(store.nextAttempt().candidate.bundles.keys.sorted() == ["a", "x"])
        #expect(store.nextAttempt().candidate.bundles["x"]?.version == store.latest["x"]?.version)

        // The removal is forgotten once nothing older is enforced.
        let version = try #require(store.latest["x"]?.version)
        store.reject(
            "x", version: version, error: RuntimeError(code: .bundleActivationError, message: "bad"), stuck: true)
        let removal = store.nextAttempt().candidate
        #expect(removal.bundles.keys.sorted() == ["a"])
        let removalCommitted = store.commit(removal, policySet: try await Self.prepare(removal), now: t1)
        #expect(removalCommitted)
        store.settle(store.generation)
        #expect(store.removedAt.isEmpty)
    }

    @Test("remove of a failure-only entry drops its status without changing latest")
    func removeFetchOnly() {
        var store = OPA.BundleStore()
        store.update(name: "x", .failed(RuntimeError(code: .bundleLoadError, message: "boom")), now: t0)

        let changed = store.remove(["x"])
        #expect(!changed)
        #expect(store.generation == 0)
        #expect(store.fetch["x"] == nil)
        #expect(store.activeBundles()["x"] == nil)
    }

    @Test("remove of an unknown name is a no-op")
    func removeUnknown() {
        var store = OPA.BundleStore()
        let changed = store.remove(["nope"])
        #expect(!changed)
        #expect(store.generation == 0)
    }

    @Test("a bundle that fails for its own reasons is stuck until a new version arrives")
    func stuckUntilNewVersion() async throws {
        var store = OPA.BundleStore()
        let bundleX = try makeExampleBundle(package: "x")
        store.update(name: "x", .downloaded(bundleX, etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)
        store.update(name: "x", .downloaded(try makeBrokenBundle(package: "x"), etag: nil, size: nil), now: t1)
        let version = try #require(store.latest["x"]?.version)

        store.reject(
            "x", version: version, error: RuntimeError(code: .bundleActivationError, message: "bad"), stuck: true)

        #expect(store.stuck == ["x"])
        #expect(store.nextAttempt().changed.isEmpty)
        #expect(
            store.nextAttempt().candidate.bundles["x"]?.bundle == bundleX,
            "the full candidate keeps the enforced version")

        store.update(name: "x", .downloaded(try makeExampleBundle(package: "x"), etag: nil, size: nil), now: t2)
        #expect(store.stuck.isEmpty)
        #expect(store.nextAttempt().changed == ["x"])
    }

    @Test("downloading the enforced content again after a rejected version reuses the enforced version")
    func revertReusesEnforcedVersion() async throws {
        var store = OPA.BundleStore()
        let bundleX = try makeExampleBundle(package: "x")
        store.update(name: "x", .downloaded(bundleX, etag: nil, size: nil), now: t0)
        try await Self.activateAll(&store, now: t0)
        store.update(name: "x", .downloaded(try makeBrokenBundle(package: "x"), etag: nil, size: nil), now: t1)
        let broken = try #require(store.latest["x"]?.version)
        store.reject(
            "x", version: broken, error: RuntimeError(code: .bundleActivationError, message: "bad"), stuck: true)

        let changed = store.update(name: "x", .downloaded(bundleX, etag: nil, size: nil), now: t2)

        #expect(changed)
        #expect(store.latest["x"]?.version == store.enforced.bundles["x"]?.version)
        #expect(store.stuck.isEmpty)
        #expect(store.activationErrors["x"] == nil)
        #expect(store.nextAttempt().isEnforced)
        #expect(store.enforced.activatedAt["x"] == t0)
    }

    @Test(
        "bisection finds every broken bundle among the changes in few prepares",
        arguments: [(10, [3]), (10, [0, 7]), (10, [1, 2, 9]), (10, Array(0..<10)), (64, [5]), (64, [3, 40])])
    func bisectionFindsBrokenBundles(count: Int, broken: [Int]) async throws {
        let store = Mutex(OPA.BundleStore())
        for i in 0..<count {
            let bundle =
                broken.contains(i) ? try makeBrokenBundle(package: "b\(i)") : try makeExampleBundle(package: "b\(i)")
            store.withLock { $0.update(name: "b\(i)", .downloaded(bundle, etag: nil, size: nil), now: t0) }
        }
        let prepares = Mutex(0)
        await OPA.BundleStore.activateLatest(
            in: store,
            prepare: { bundles in
                prepares.withLock { $0 += 1 }
                return try await OPA.BundleStore.prepare(bundles, customBuiltins: [:])
            },
            logger: Logger(label: "test"))

        let names = Set(broken.map { "b\($0)" })
        store.withLock { store in
            #expect(store.bundles.count == count - broken.count)
            #expect(store.stuck == names)
            #expect(Set(store.activationErrors.keys) == names)
        }
        // Each broken bundle costs at most two prepares per halving, plus the
        // failed set and the retry.
        let halvings = Int(ceil(log2(Double(count))))
        #expect(prepares.withLock { $0 } <= 2 + 2 * broken.count * halvings)
    }

    @Test("pending work is reported once per generation")
    func settleSkipsHandledGenerations() throws {
        var store = OPA.BundleStore()
        #expect(store.pendingWork() == nil)

        store.update(name: "x", .downloaded(try makeBrokenBundle(), etag: nil, size: nil), now: t0)
        let work = try #require(store.pendingWork())
        #expect(work == 1)

        store.settle(work)
        #expect(store.pendingWork() == nil, "a failed set isn't retried until something changes")

        store.update(name: "y", .downloaded(try makeExampleBundle(package: "y"), etag: nil, size: nil), now: t1)
        #expect(store.pendingWork() != nil)
    }
}

@Suite("BundleStore root overlaps", .timeLimit(.minutes(1)))
struct BundleStoreRootOverlapTests {
    @Test(
        "rootOverlaps finds each bundle's overlapping partners",
        arguments: [
            (["a": ["x"], "b": ["x"]], ["a": ["b"], "b": ["a"]]),
            (["a": ["x"], "b": ["x/y/z"]], ["a": ["b"], "b": ["a"]]),
            (["a": ["x/y"], "b": ["x/yz"]], [:]),
            (["a": [""], "b": ["x"], "c": ["y"]], ["a": ["b", "c"], "b": ["a"], "c": ["a"]]),
            (["a": ["x", "x/y"], "b": ["z"]], [:]),
            (["a": ["x//y/"], "b": ["/x/y"]], ["a": ["b"], "b": ["a"]]),
            (["a": ["x"], "b": ["x/y"], "c": ["x/z"], "d": ["w"]], ["a": ["b", "c"], "b": ["a"], "c": ["a"]]),
        ] as [([String: [String]], [String: Set<String>])])
    func rootOverlaps(roots: [String: [String]], expected: [String: Set<String>]) {
        #expect(OPA.BundleStore.rootOverlaps(roots) == expected)
    }

    @Test("rootOverlaps finds the same overlapping bundles as swift-opa's check")
    func rootOverlapsMatchesUpstream() throws {
        // A fixed-seed LCG, so failures reproduce.
        var seed: UInt64 = 0x5EED
        func next(_ n: Int) -> Int {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int((seed >> 33) % UInt64(n))
        }
        let segments = ["a", "b", "ab", ""]
        var outcomes = (overlapping: 0, clear: 0)
        for _ in 0..<500 {
            var roots: [String: [String]] = [:]
            for bundle in 0..<(1 + next(4)) {
                roots["b\(bundle)"] = (0..<(1 + next(3))).map { _ in
                    (0..<next(4)).map { _ in segments[next(segments.count)] }.joined(separator: "/")
                }
            }
            let bundles = try roots.mapValues {
                try makeExampleBundle(manifest: OPA.Manifest(roots: $0), planFiles: [], regoFiles: [], data: [:])
            }
            let ours = Set(OPA.BundleStore.rootOverlaps(roots).keys)
            do {
                try OPA.Bundle.checkBundlesForOverlap(bundleSet: bundles)
                #expect(ours.isEmpty, "roots: \(roots)")
                outcomes.clear += 1
            } catch let error as RegoError {
                // The message lists the overlapping bundles as "[a, b]".
                let listed = try #require(
                    error.message.split(separator: "[").dropFirst().first?.split(separator: "]").first)
                #expect(ours == Set(listed.split(separator: ", ").map(String.init)), "roots: \(roots)")
                outcomes.overlapping += 1
            }
        }
        #expect(outcomes.overlapping > 50 && outcomes.clear > 50, "\(outcomes)")
    }

    static func store(enforced: [String: OPA.Bundle], latest: [String: OPA.Bundle]) -> OPA.BundleStore {
        var store = OPA.BundleStore()
        let t = Date(timeIntervalSince1970: 0)
        for (name, bundle) in enforced {
            store.update(name: name, .downloaded(bundle, etag: nil, size: nil), now: t)
        }
        store.commit(store.nextAttempt().candidate, policySet: nil, now: t)
        for (name, bundle) in latest {
            store.update(name: name, .downloaded(bundle, etag: nil, size: nil), now: t)
        }
        return store
    }

    @Test("a change overlapping an unchanged bundle is blocked, while a root swap stays together")
    func blocksOverlapWithUnchanged() throws {
        let store = try Self.store(
            enforced: [
                "a": try makeDataOnlyBundle(root: "x"), "b": try makeDataOnlyBundle(root: "y"),
                "w": try makeDataOnlyBundle(root: "w"),
            ],
            latest: [
                "a": try makeDataOnlyBundle(root: "y"), "b": try makeDataOnlyBundle(root: "x"),
                "c": try makeDataOnlyBundle(root: "w"),
            ])
        let attempt = store.nextAttempt()
        #expect(attempt.changed == ["a", "b"])
        #expect(attempt.candidate.bundles.keys.sorted() == ["a", "b", "w"])
        #expect(Array(attempt.blocked.keys) == ["c"])
        #expect((attempt.blocked["c"]?.error as? RuntimeError)?.code == .bundleRootConflictError)
    }

    @Test("of two changes overlapping each other, the first by name goes ahead")
    func mutualOverlapFirstByName() throws {
        let store = try Self.store(
            enforced: [:],
            latest: [
                "d": try makeDataOnlyBundle(root: "x/y"), "c": try makeDataOnlyBundle(root: "x"),
                "e": try makeDataOnlyBundle(root: "x/z"),
            ])
        let attempt = store.nextAttempt()
        #expect(attempt.changed == ["c"])
        #expect(attempt.blocked.keys.sorted() == ["d", "e"])
    }

    @Test("a change that only overlaps a blocked change goes ahead")
    func overlapWithBlockedChange() throws {
        func bundle(_ roots: [String]) throws -> OPA.Bundle {
            try makeExampleBundle(manifest: OPA.Manifest(roots: roots), planFiles: [], regoFiles: [], data: [:])
        }
        // Bundle a overlaps unchanged bundle w, so bundle a is blocked, and bundle b
        // no longer clashes with it.
        let blockedByUnchanged = try Self.store(
            enforced: ["w": try bundle(["q"])], latest: ["a": try bundle(["q", "r"]), "b": try bundle(["r"])]
        ).nextAttempt()
        #expect(blockedByUnchanged.changed == ["b"])
        #expect(Array(blockedByUnchanged.blocked.keys) == ["a"])

        // Bundle c goes ahead of bundle d, so bundle d is blocked, and bundle e no
        // longer clashes with it.
        let chain = try Self.store(
            enforced: [:],
            latest: ["c": try bundle(["x"]), "d": try bundle(["x/1", "y"]), "e": try bundle(["y/1"])]
        ).nextAttempt()
        #expect(chain.changed == ["c", "e"])
        #expect(Array(chain.blocked.keys) == ["d"])
    }

    @Test("putting back a blocked change's old roots can block another change")
    func blockingCascades() throws {
        // Bundle c overlaps unchanged bundle w, so bundle c keeps its old root x,
        // which bundle b now claims.
        let store = try Self.store(
            enforced: ["c": try makeDataOnlyBundle(root: "x"), "w": try makeDataOnlyBundle(root: "w")],
            latest: ["c": try makeDataOnlyBundle(root: "w"), "b": try makeDataOnlyBundle(root: "x")])
        let attempt = store.nextAttempt()
        #expect(attempt.blocked.keys.sorted() == ["b", "c"])
        #expect(attempt.isEnforced)
    }
}

@Suite("BundleStore data-only changes", .timeLimit(.minutes(1)))
struct BundleStoreDataChangeTests {
    /// A store with `bundles` enforced.
    static func enforcing(_ bundles: [String: OPA.Bundle]) async throws -> OPA.BundleStore {
        var store = OPA.BundleStore()
        for (name, bundle) in bundles {
            store.update(name: name, .downloaded(bundle, etag: nil, size: nil), now: .now)
        }
        try await BundleStoreTests.activateAll(&store, now: .now)
        return store
    }

    static func recordDownload(_ store: inout OPA.BundleStore, _ name: String, _ bundle: OPA.Bundle) {
        store.update(name: name, .downloaded(bundle, etag: nil, size: nil), now: .now)
    }

    @Test("nothing enforced has no data-only change")
    func nothingEnforced() throws {
        var store = OPA.BundleStore()
        Self.recordDownload(&store, "p", try makeExampleBundle(package: "p"))
        #expect(store.enforced.dataChange(to: store.nextAttempt().candidate) == nil)
    }

    @Test("new data under the same plans and roots replaces data")
    func sameplansReplaceData() async throws {
        let bundleP1 = try makeExampleBundle(package: "p")
        var store = try await Self.enforcing(["p": bundleP1, "d": try makeDataOnlyBundle(x: 1)])
        var bundleP2 = bundleP1
        bundleP2.data = [:]
        Self.recordDownload(&store, "p", bundleP2)
        Self.recordDownload(&store, "d", try makeDataOnlyBundle(x: 2))

        let change = try #require(store.enforced.dataChange(to: store.nextAttempt().candidate))
        #expect(change.replacing == ["p": [:], "d": ["d": ["x": 2]]])
        #expect(change.adding.isEmpty)
        #expect(change.removing.isEmpty)
    }

    @Test("data-only bundles are added, removed, and re-added when their roots change")
    func dataBundlesAddRemoveReroot() async throws {
        var store = try await Self.enforcing([
            "p": try makeExampleBundle(package: "p"), "d": try makeDataOnlyBundle(root: "d"),
            "e": try makeDataOnlyBundle(root: "e"),
        ])
        store.remove(["d"])
        Self.recordDownload(&store, "e", try makeDataOnlyBundle(root: "e2"))
        let bundleF = try makeDataOnlyBundle(root: "f")
        Self.recordDownload(&store, "f", bundleF)

        let change = try #require(store.enforced.dataChange(to: store.nextAttempt().candidate))
        #expect(change.replacing.isEmpty)
        #expect(change.removing == ["d", "e"])
        #expect(Set(change.adding.keys) == ["e", "f"])
    }

    @Test("a plan change, or adding or removing a plan bundle, needs a full prepare")
    func planChangesNeedFullPrepare() async throws {
        let store = try await Self.enforcing(["p": try makeExampleBundle(package: "p")])

        var changedPlan = store
        Self.recordDownload(&changedPlan, "p", try makeExampleBundle(package: "q"))
        #expect(changedPlan.enforced.dataChange(to: changedPlan.nextAttempt().candidate) == nil)

        var addedPlan = store
        Self.recordDownload(&addedPlan, "q", try makeExampleBundle(package: "q"))
        #expect(addedPlan.enforced.dataChange(to: addedPlan.nextAttempt().candidate) == nil)

        var removedPlan = try await Self.enforcing([
            "p": try makeExampleBundle(package: "p"), "q": try makeExampleBundle(package: "q"),
        ])
        removedPlan.remove(["q"])
        #expect(removedPlan.enforced.dataChange(to: removedPlan.nextAttempt().candidate) == nil)
    }
}
