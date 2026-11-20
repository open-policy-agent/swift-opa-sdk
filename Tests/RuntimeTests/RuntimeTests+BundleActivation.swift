import AST
import Foundation
import Rego
import Testing

@testable import Runtime

// Drives the Runtime's activation directly, without run() or sockets. Each test
// records poll outcomes in the store, wakes the activation task and waits for
// it to settle, then checks what's enforced.

@Suite("Runtime bundle activation", .timeLimit(.minutes(1)))
struct RuntimeBundleActivationTests {
    static func makeRuntime() throws -> OPA.Runtime {
        TestLogging.ensureBootstrapped()
        return try OPA.Runtime(config: try JSONDecoder().decode(OPA.Config.self, from: Data("{}".utf8)))
    }

    /// Records a bundle download without waking the activation task, so all of a
    /// test's downloaded bundles are handled by one activation pass.
    static func recordDownload(_ runtime: OPA.Runtime, _ name: String, _ bundle: OPA.Bundle) {
        runtime.bundleStore.withLock {
            $0.update(name: name, .downloaded(bundle, etag: nil, size: nil), now: Date())
        }
    }

    /// Evaluates `data.<package>.hello`, which example bundles define as 1.
    static func hello(_ runtime: OPA.Runtime, _ package: String) async throws -> AST.RegoValue? {
        try await runtime.decision("data.\(package).hello", input: .object([:])).result.first
    }

    static func code(_ runtime: OPA.Runtime, _ name: String) -> String? {
        runtime.activeBundleMetadata()[name]?.code
    }

    @Test("a decision with nothing active throws bundleUnpreparedError")
    func noBundlesActive() async throws {
        let rt = try Self.makeRuntime()
        do {
            _ = try await Self.hello(rt, "foo")
            Issue.record("expected bundleUnpreparedError")
        } catch let error as RuntimeError {
            #expect(error.code == .bundleUnpreparedError)
        }
    }

    @Test("an unserved query throws unknownQuery")
    func unknownQuery() async throws {
        let rt = try Self.makeRuntime()
        Self.recordDownload(rt, "a", try makeExampleBundle(package: "a"))
        await rt.activateLatest()

        #expect(try await Self.hello(rt, "a") == ["result": 1])
        do {
            _ = try await Self.hello(rt, "nope")
            Issue.record("expected unknownQuery")
        } catch let error as RegoError {
            #expect(error.code == .unknownQuery)
        }
    }

    @Test("a bad bundle keeps the last good one enforced")
    func badBundleKeepsLastGood() async throws {
        let rt = try Self.makeRuntime()
        let good = try makeExampleBundle(package: "a")
        Self.recordDownload(rt, "a", good)
        await rt.activateLatest()

        Self.recordDownload(rt, "a", try makeBrokenBundle(package: "a"))
        await rt.activateLatest()

        #expect(rt.bundles["a"] == good)
        #expect(try await Self.hello(rt, "a") == ["result": 1])
        #expect(rt.activeBundleMetadata()["a"]?.activeRevision == good.manifest.revision)
        #expect(Self.code(rt, "a") == "bundleActivationError")
    }

    @Test("one bad bundle doesn't block another bundle's update")
    func badBundleDoesNotBlockOthers() async throws {
        let rt = try Self.makeRuntime()
        let bundleA1 = try makeExampleBundle(package: "a")
        Self.recordDownload(rt, "a", bundleA1)
        Self.recordDownload(rt, "b", try makeExampleBundle(package: "b"))
        await rt.activateLatest()

        let bundleB2 = try makeExampleBundle(package: "b")
        Self.recordDownload(rt, "a", try makeBrokenBundle(package: "a"))
        Self.recordDownload(rt, "b", bundleB2)
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA1, "b": bundleB2])
        #expect(Self.code(rt, "a") == "bundleActivationError")
        #expect(Self.code(rt, "b") == nil)
    }

    @Test("a conflicting bundle is rejected, then activates once the conflict leaves")
    func conflictResolvesLater() async throws {
        let rt = try Self.makeRuntime()
        let bundleA = try makeExampleBundle(package: "x")
        Self.recordDownload(rt, "a", bundleA)
        await rt.activateLatest()

        let bundleB = try makeExampleBundle(package: "x")
        Self.recordDownload(rt, "b", bundleB)
        await rt.activateLatest()
        #expect(rt.bundles == ["a": bundleA])
        #expect(Self.code(rt, "b") == "bundleActivationError")

        #expect(rt.pruneBundles(["a"]))
        await rt.activateLatest()
        #expect(rt.bundles == ["b": bundleB])
        #expect(Self.code(rt, "b") == nil)
    }

    @Test("a data bundle waits for a plan bundle, without an error")
    func dataBeforePolicy() async throws {
        let rt = try Self.makeRuntime()
        let data = try makeDataOnlyBundle()
        Self.recordDownload(rt, "d", data)
        await rt.activateLatest()

        #expect(rt.bundles.isEmpty)
        #expect(Self.code(rt, "d") == nil)
        await #expect(throws: RuntimeError.self) { try await Self.hello(rt, "p") }

        let policy = try makeExampleBundle(package: "p")
        Self.recordDownload(rt, "p", policy)
        await rt.activateLatest()

        #expect(rt.bundles == ["d": data, "p": policy])
        #expect(try await Self.hello(rt, "p") == ["result": 1])
    }

    @Test("a bad data bundle is rejected even with no plan bundle yet")
    func badDataBundleAlone() async throws {
        let rt = try Self.makeRuntime()
        Self.recordDownload(
            rt, "d",
            try makeBadDataBundle())
        await rt.activateLatest()
        #expect(Self.code(rt, "d") == "bundleActivationError")

        let bundleP = try makeExampleBundle(package: "p")
        Self.recordDownload(rt, "p", bundleP)
        await rt.activateLatest()
        #expect(rt.bundles == ["p": bundleP])
        #expect(Self.code(rt, "d") == "bundleActivationError")
    }

    @Test("removing the only plan bundle leaves nothing enforced")
    func removingPlanBundleEnforcesNothing() async throws {
        let rt = try Self.makeRuntime()
        Self.recordDownload(rt, "d", try makeDataOnlyBundle())
        Self.recordDownload(rt, "p", try makeExampleBundle(package: "p"))
        await rt.activateLatest()
        #expect(rt.bundles.count == 2)

        #expect(rt.pruneBundles(["p"]))
        await rt.activateLatest()

        #expect(rt.bundles.isEmpty)
        await #expect(throws: RuntimeError.self) { try await Self.hello(rt, "p") }
    }

    @Test("removals apply next to a good update, a broken update, and a broken new bundle")
    func removalsWithBrokenChanges() async throws {
        let rt = try Self.makeRuntime()
        let bundleB = try makeExampleBundle(package: "b")
        for (name, bundle) in [
            ("a", try makeExampleBundle(package: "a")), ("b", bundleB), ("r1", try makeExampleBundle(package: "r1")),
            ("r2", try makeExampleBundle(package: "r2")),
        ] {
            Self.recordDownload(rt, name, bundle)
        }
        await rt.activateLatest()

        let bundleA2 = try makeExampleBundle(package: "a")
        Self.recordDownload(rt, "a", bundleA2)
        Self.recordDownload(rt, "b", try makeBrokenBundle(package: "b"))
        Self.recordDownload(rt, "c", try makeBrokenBundle(package: "c"))
        #expect(rt.pruneBundles(["r1", "r2"]))
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA2, "b": bundleB])
        #expect(Self.code(rt, "a") == nil)
        #expect(Self.code(rt, "b") == "bundleActivationError")
        #expect(Self.code(rt, "c") == "bundleActivationError")
    }

    @Test("a plan-less removal result stays the base for later changes in the pass")
    func planLessRemovalKeepsBase() async throws {
        let rt = try Self.makeRuntime()
        let bundleD = try makeDataOnlyBundle()
        Self.recordDownload(rt, "d", bundleD)
        Self.recordDownload(rt, "p", try makeExampleBundle(package: "p"))
        await rt.activateLatest()

        let bundleQ = try makeExampleBundle(package: "q")
        #expect(rt.pruneBundles(["p"]))
        Self.recordDownload(rt, "q", bundleQ)
        Self.recordDownload(
            rt, "d",
            try makeBadDataBundle())
        await rt.activateLatest()

        #expect(rt.bundles == ["d": bundleD, "q": bundleQ])
        #expect(rt.activeBundleMetadata()["d"]?.activeRevision == bundleD.manifest.revision)
        #expect(Self.code(rt, "d") == "bundleActivationError")
    }

    @Test("a removed and re-added bundle doesn't bring back its old version")
    func reAddDoesNotRestoreOldVersion() async throws {
        let rt = try Self.makeRuntime()
        let bundleA = try makeExampleBundle(package: "a")
        Self.recordDownload(rt, "a", bundleA)
        Self.recordDownload(rt, "x", try makeExampleBundle(package: "x"))
        await rt.activateLatest()

        #expect(rt.pruneBundles(["x"]))
        Self.recordDownload(rt, "x", try makeBrokenBundle(package: "x"))
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA])
        #expect(Self.code(rt, "x") == "bundleActivationError")
    }

    @Test("a change rejected for a conflict activates once a later change in the pass clears it")
    func conflictClearedInSamePass() async throws {
        let rt = try Self.makeRuntime()
        let bundleC = try makeExampleBundle(package: "c")
        Self.recordDownload(rt, "a", try makeExampleBundle(package: "z"))
        Self.recordDownload(rt, "b", try makeExampleBundle(package: "x"))
        Self.recordDownload(rt, "c", bundleC)
        await rt.activateLatest()

        // Bundle a moves onto bundle b's root, bundle b moves away, and bundle c
        // breaks, all in one pass.
        let bundleA2 = try makeExampleBundle(package: "x")
        let bundleB2 = try makeExampleBundle(package: "y")
        Self.recordDownload(rt, "a", bundleA2)
        Self.recordDownload(rt, "b", bundleB2)
        Self.recordDownload(rt, "c", try makeBrokenBundle(package: "c"))
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA2, "b": bundleB2, "c": bundleC])
        #expect(Self.code(rt, "a") == nil)
        #expect(Self.code(rt, "c") == "bundleActivationError")
    }

    @Test("a pair of bundles that swap roots activate next to an unrelated broken bundle")
    func rootSwapWithBrokenBundle() async throws {
        let rt = try Self.makeRuntime()
        let bundleC = try makeExampleBundle(package: "c")
        Self.recordDownload(rt, "a", try makeExampleBundle(package: "x"))
        Self.recordDownload(rt, "b", try makeExampleBundle(package: "y"))
        Self.recordDownload(rt, "c", bundleC)
        await rt.activateLatest()

        let bundleA2 = try makeExampleBundle(package: "y")
        let bundleB2 = try makeExampleBundle(package: "x")
        Self.recordDownload(rt, "a", bundleA2)
        Self.recordDownload(rt, "b", bundleB2)
        Self.recordDownload(rt, "c", try makeBrokenBundle(package: "c"))
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA2, "b": bundleB2, "c": bundleC])
        #expect(Self.code(rt, "a") == nil)
        #expect(Self.code(rt, "b") == nil)
        #expect(Self.code(rt, "c") == "bundleActivationError")
    }

    @Test("a plan bundle replaced by a plan-less version is rejected, keeping the last good bundle set")
    func planLessReplacementRejected() async throws {
        let rt = try Self.makeRuntime()
        let bundleP = try makeExampleBundle(package: "p")
        Self.recordDownload(rt, "p", bundleP)
        await rt.activateLatest()

        Self.recordDownload(rt, "p", try makeDataOnlyBundle(root: "p"))
        await rt.activateLatest()

        #expect(rt.bundles == ["p": bundleP])
        #expect(try await Self.hello(rt, "p") == ["result": 1])
        #expect(Self.code(rt, "p") == "bundleActivationError")
    }

    @Test("changes whose plan files hold no plans are rejected, keeping the last good bundle set")
    func emptyPlanFilesRejected() async throws {
        let rt = try Self.makeRuntime()
        let bundleP = try makeExampleBundle(package: "p")
        Self.recordDownload(rt, "p", bundleP)
        await rt.activateLatest()

        Self.recordDownload(rt, "p", try makeEmptyPlanBundle(package: "p"))
        Self.recordDownload(rt, "q", try makeEmptyPlanBundle(package: "q"))
        await rt.activateLatest()

        #expect(rt.bundles == ["p": bundleP])
        #expect(try await Self.hello(rt, "p") == ["result": 1])
        #expect(Self.code(rt, "p") == "bundleActivationError")
        #expect(Self.code(rt, "q") == "bundleActivationError")
    }

    @Test("removing the plan bundle next to a bundle whose plan file holds no plans applies the removal")
    func removalNextToEmptyPlanFile() async throws {
        let rt = try Self.makeRuntime()
        let bundleP = try makeExampleBundle(package: "p")
        let bundleQ = try makeEmptyPlanBundle(package: "q")
        Self.recordDownload(rt, "p", bundleP)
        Self.recordDownload(rt, "q", bundleQ)
        await rt.activateLatest()
        #expect(rt.bundles == ["p": bundleP, "q": bundleQ])

        #expect(rt.pruneBundles(["p"]))
        await rt.activateLatest()

        #expect(rt.bundles.isEmpty)
        #expect(Self.code(rt, "q") == nil)
    }

    @Test("plan-less updates to every plan bundle are all held back")
    func planLessUpdatesAllHeldBack() async throws {
        let rt = try Self.makeRuntime()
        let bundleA = try makeExampleBundle(package: "a")
        let bundleB = try makeExampleBundle(package: "b")
        Self.recordDownload(rt, "a", bundleA)
        Self.recordDownload(rt, "b", bundleB)
        await rt.activateLatest()

        Self.recordDownload(rt, "a", try makeDataOnlyBundle(root: "a"))
        Self.recordDownload(rt, "b", try makeDataOnlyBundle(root: "b"))
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA, "b": bundleB])
        let message = try #require(rt.activeBundleMetadata()["b"]?.message)
        #expect(message.contains("bundle(s) a, b would"), "got: \(message)")
        #expect(Self.code(rt, "a") == "bundleActivationError")
    }

    @Test("a pair of bundles that swap roots activate next to a change that overlaps an unchanged bundle")
    func rootSwapWithBlockedChange() async throws {
        let rt = try Self.makeRuntime()
        let bundleW = try makeExampleBundle(package: "w")
        Self.recordDownload(rt, "a", try makeExampleBundle(package: "x"))
        Self.recordDownload(rt, "b", try makeExampleBundle(package: "y"))
        Self.recordDownload(rt, "w", bundleW)
        await rt.activateLatest()

        let bundleA2 = try makeExampleBundle(package: "y")
        let bundleB2 = try makeExampleBundle(package: "x")
        Self.recordDownload(rt, "a", bundleA2)
        Self.recordDownload(rt, "b", bundleB2)
        Self.recordDownload(rt, "c", try makeExampleBundle(package: "w"))
        await rt.activateLatest()

        #expect(rt.bundles == ["a": bundleA2, "b": bundleB2, "w": bundleW])
        #expect(Self.code(rt, "c") == "bundleActivationError")
    }

    @Test(
        "a pair of bundles that swap roots, one broken, keep their old versions, and the good one waits without being stuck"
    )
    func rootSwapWithBrokenHalf() async throws {
        let rt = try Self.makeRuntime()
        let bundleA = try makeExampleBundle(package: "x")
        let bundleB = try makeExampleBundle(package: "y")
        Self.recordDownload(rt, "a", bundleA)
        Self.recordDownload(rt, "b", bundleB)
        await rt.activateLatest()

        Self.recordDownload(rt, "a", try makeBrokenBundle(package: "y"))
        let bundleB2 = try makeExampleBundle(package: "x")
        Self.recordDownload(rt, "b", bundleB2)
        await rt.activateLatest()
        #expect(rt.bundles == ["a": bundleA, "b": bundleB])
        #expect(Self.code(rt, "a") == "bundleActivationError")
        #expect(Self.code(rt, "b") == "bundleActivationError", "bundle b's new version overlaps bundle a's old root")

        // A fixed version of bundle a lets the swap through.
        let bundleA3 = try makeExampleBundle(package: "y")
        Self.recordDownload(rt, "a", bundleA3)
        await rt.activateLatest()
        #expect(rt.bundles == ["a": bundleA3, "b": bundleB2])
        #expect(Self.code(rt, "b") == nil)
    }

    @Test("a rejected data bundle's error clears once its conflict is removed")
    func planLessCommitClearsStaleError() async throws {
        let rt = try Self.makeRuntime()
        Self.recordDownload(rt, "p", try makeExampleBundle(package: "p"))
        Self.recordDownload(rt, "d", try makeDataOnlyBundle())
        await rt.activateLatest()

        // Bundle d moves under bundle p's root, so it overlaps bundle p and is rejected.
        Self.recordDownload(
            rt, "d",
            try makeExampleBundle(
                manifest: OPA.Manifest(revision: "d2", roots: ["p/sub"]), planFiles: [], regoFiles: [],
                data: ["p": ["sub": 1]]))
        await rt.activateLatest()
        #expect(Self.code(rt, "d") == "bundleActivationError")

        #expect(rt.pruneBundles(["p"]))
        await rt.activateLatest()
        #expect(rt.bundles.isEmpty)
        #expect(Self.code(rt, "d") == nil)
    }

    @Test("a downloaded bundle wakes the activation task without waiting on it")
    func downloadWakesActivator() async throws {
        let rt = try Self.makeRuntime()
        let bundleA = try makeExampleBundle(package: "a")
        rt.applyBundleUpdate(name: "a", update: .downloaded(bundleA, etag: nil, size: nil))

        let deadline = ContinuousClock.now + .seconds(5)
        while rt.bundles.isEmpty, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(rt.bundles == ["a": bundleA])
    }

    @Test("the Runtime is released after activating, which ends the activation task")
    func runtimeReleasedAfterActivating() async throws {
        weak var weakRuntime: OPA.Runtime?
        do {
            let rt = try Self.makeRuntime()
            weakRuntime = rt
            Self.recordDownload(rt, "a", try makeExampleBundle(package: "a"))
            await rt.activateLatest()
            #expect(rt.bundles.keys.sorted() == ["a"])
        }
        #expect(weakRuntime == nil)
    }

    @Test("concurrent bundle activations settle on the latest bundles")
    func concurrentActivations() async throws {
        let rt = try Self.makeRuntime()
        await withTaskGroup(of: Void.self) { group in
            for i in 0..<8 {
                group.addTask {
                    Self.recordDownload(rt, "b\(i)", try! makeExampleBundle(package: "b\(i)"))
                    await rt.activateLatest()
                }
            }
        }
        // One task runs every pass, and each wait ends once its change is handled.
        #expect(rt.bundles.keys.sorted() == (0..<8).map { "b\($0)" })
    }

    @Test("a decision reads one snapshot while a new bundle set activates")
    func decisionsDuringActivation() async throws {
        let rt = try Self.makeRuntime()
        Self.recordDownload(rt, "a", try makeExampleBundle(package: "a"))
        await rt.activateLatest()

        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                for _ in 0..<20 {
                    Self.recordDownload(rt, "a", try makeExampleBundle(package: "a"))
                    await rt.activateLatest()
                }
            }
            for _ in 0..<4 {
                group.addTask {
                    for _ in 0..<50 {
                        let result = try await Self.hello(rt, "a")
                        #expect(result == ["result": 1])
                    }
                }
            }
            try await group.waitForAll()
        }
    }
}

@Suite("Runtime data-only activation", .timeLimit(.minutes(1)))
struct RuntimeDataOnlyActivationTests {
    /// A plan bundle under root `p` whose plan `p/read` returns `data.d.x`.
    static func makeReaderBundle() throws -> OPA.Bundle {
        var policy = try MiniPlanner.generate(query: "data.d.x")
        policy.plans?.plans[0].name = "p/read"
        return try OPA.Bundle(
            manifest: OPA.Manifest(revision: UUID().uuidString, roots: ["p"]),
            planFiles: [Rego.BundleFile(url: URL(string: "/plan.json")!, data: try JSONEncoder().encode(policy))],
            regoFiles: [],
            data: .object([:]))
    }

    static func read(_ runtime: OPA.Runtime) async throws -> AST.RegoValue? {
        try await runtime.decision("data.p.read", input: .object([:])).result.first
    }

    @Test("data-only changes serve the new data")
    func dataOnlyChanges() async throws {
        let rt = try RuntimeBundleActivationTests.makeRuntime()
        let recordDownload = RuntimeBundleActivationTests.recordDownload
        recordDownload(rt, "p", try Self.makeReaderBundle())
        recordDownload(rt, "d", try makeDataOnlyBundle(x: 1))
        await rt.activateLatest()
        #expect(try await Self.read(rt) == ["result": 1])

        recordDownload(rt, "d", try makeDataOnlyBundle(x: 2))
        await rt.activateLatest()
        #expect(try await Self.read(rt) == ["result": 2])

        // Narrower roots, re-added.
        recordDownload(
            rt, "d",
            try makeExampleBundle(
                manifest: OPA.Manifest(revision: "d3", roots: ["d/x"]), planFiles: [], regoFiles: [],
                data: ["d": ["x": 3]]))
        await rt.activateLatest()
        #expect(try await Self.read(rt) == ["result": 3])

        #expect(rt.pruneBundles(["d"]))
        await rt.activateLatest()
        #expect(try await Self.read(rt) == nil, "undefined once the data bundle is gone")
        #expect(rt.bundles.keys.sorted() == ["p"])
    }

    @Test("a broken plan bundle doesn't block data-only updates")
    func brokenPlanBundleDoesNotBlockData() async throws {
        let rt = try RuntimeBundleActivationTests.makeRuntime()
        let recordDownload = RuntimeBundleActivationTests.recordDownload
        recordDownload(rt, "p", try Self.makeReaderBundle())
        recordDownload(rt, "d", try makeDataOnlyBundle(x: 1))
        await rt.activateLatest()

        recordDownload(rt, "q", try makeBrokenBundle(package: "q"))
        await rt.activateLatest()
        #expect(RuntimeBundleActivationTests.code(rt, "q") == "bundleActivationError")

        recordDownload(rt, "d", try makeDataOnlyBundle(x: 2))
        await rt.activateLatest()
        #expect(try await Self.read(rt) == ["result": 2])
        #expect(rt.bundles.keys.sorted() == ["d", "p"])
        #expect(RuntimeBundleActivationTests.code(rt, "q") == "bundleActivationError")
    }

    @Test("data outside its roots is rejected, and the old data stays")
    func badDataKeepsOldData() async throws {
        let rt = try RuntimeBundleActivationTests.makeRuntime()
        let recordDownload = RuntimeBundleActivationTests.recordDownload
        recordDownload(rt, "p", try Self.makeReaderBundle())
        recordDownload(rt, "d", try makeDataOnlyBundle(x: 1))
        await rt.activateLatest()

        recordDownload(
            rt, "d",
            try makeBadDataBundle())
        await rt.activateLatest()

        #expect(try await Self.read(rt) == ["result": 1])
        #expect(RuntimeBundleActivationTests.code(rt, "d") == "bundleActivationError")
    }
}
