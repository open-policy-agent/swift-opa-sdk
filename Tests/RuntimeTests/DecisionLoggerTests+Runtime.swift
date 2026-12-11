import AST
import AsyncHTTPClient
import Config
import Foundation
import Logging
import NIOConcurrencyHelpers
import Rego
import Testing

@testable import Runtime

// MARK: - Runtime integration

@Suite("Runtime decision logging", .serialized)
struct RuntimeDecisionLoggingTests {
    /// The `recorder` plugin sink. Each test gets its own.
    let recorder = RecordingDecisionLogger()
    /// The `other` plugin sink.
    let other = RecordingDecisionLogger()

    private var plugins: [String: any OPA.DecisionLogger] { ["recorder": recorder, "other": other] }

    /// Writes `bundle` (default: the example bundle) to `bundle.tar.gz` in a
    /// temp dir and returns (tempDir, config loading it).
    private func makeBundleAndConfig(
        decisionLogs: String?, bundle: OPA.Bundle? = nil, pollBundle: Bool = false
    ) throws -> (URL, OPA.Config) {
        let tempDir = try makeTempDir()
        let testBundle = try bundle ?? makeExampleBundle()
        let bundleURL = tempDir.appendingPathComponent("bundle.tar.gz")
        try OPA.Bundle.encodeToTarball(bundle: testBundle).write(to: bundleURL)
        return (tempDir, try makeBundleConfig(tempDir: tempDir, decisionLogs: decisionLogs, pollBundle: pollBundle))
    }

    /// A config loading the `test` bundle from `tempDir`, with the given
    /// `decision_logs` section (omitted when nil). `pollBundle` re-reads it
    /// every second.
    private func makeBundleConfig(tempDir: URL, decisionLogs: String?, pollBundle: Bool = false) throws -> OPA.Config {
        let polling = pollBundle ? #", "polling": {"min_delay_seconds": 1, "max_delay_seconds": 1}"# : ""
        let dl = decisionLogs.map { #", "decision_logs": \#($0)"# } ?? ""
        let json = #"""
            {
              "services": {
                "logs": {"url": "http://127.0.0.1:1/"}
              },
              "bundles": {
                "test": {"resource": "file:///{TEMP}/bundle.tar.gz"\#(polling)}
              },
              "plugins": {"recorder": {}, "other": {}}\#(dl)
            }
            """#
            .replacingOccurrences(of: "{TEMP}", with: tempDir.path())
        return try JSONDecoder().decode(OPA.Config.self, from: Data(json.utf8))
    }

    /// Runs a Runtime on `config` with the plugin sinks until `ready` holds. By
    /// default, that's when the `test` bundle is active.
    private func startRuntime(
        _ config: OPA.Config,
        capture: CapturingLogHandler = CapturingLogHandler(),
        configProvider: (any OPA.ConfigProvider)? = nil,
        customBuiltins: [String: Rego.BuiltinImpl] = [:],
        ready: (@Sendable (OPA.Runtime) -> Bool)? = nil
    ) async throws -> (OPA.Runtime, Task<Void, any Error>) {
        let rt = try OPA.Runtime(
            config: config, configProvider: configProvider, customBuiltins: customBuiltins,
            decisionLogPlugins: plugins, logger: Logger(label: "test.rt.dl") { _ in capture })
        let runTask = Task { try await rt.run() }
        do {
            if let ready {
                try #require(await waitUntil { ready(rt) })
            } else {
                try #require(await waitForBundleLoad(rt: rt, name: "test") != nil)
            }
        } catch {
            runTask.cancel()
            throw error
        }
        return (rt, runTask)
    }

    @Test("the plugin sink that decision_logs.plugin names receives decision events")
    func testPluginSink() async throws {
        let (tempDir, config) = try makeBundleAndConfig(decisionLogs: #"{"plugin": "recorder"}"#)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let (rt, runTask) = try await startRuntime(config)
        defer { runTask.cancel() }

        let result = try await rt.decision("data/foo/hello", input: ["user": "bob"])

        let event = recorder.events.first
        #expect(recorder.events.count == 1)
        // Generated IDs are lowercase UUIDs, like OPA's.
        #expect(event?.decisionID == result.id)
        #expect(UUID(uuidString: result.id)?.uuidString.lowercased() == result.id)
        #expect(UUID(uuidString: rt.instanceID)?.uuidString.lowercased() == rt.instanceID)
        #expect(event?.labels["id"] == rt.instanceID)
        #expect(event?.labels["version"] == "swift-opa-sdk-\(OPA.Runtime.sdkVersion)")
        #expect(event?.path == "foo/hello")
        #expect(event?.input == ["user": "bob"])
        #expect(event?.result == 1)  // {"result": 1} unwrapped
        // Bundle revision should be captured.
        #expect(event?.bundles?["test"] != nil)
        #expect(other.events.isEmpty)
    }

    // MARK: Drop/mask policies

    @Test(
        "an absent drop/mask policy keeps events unmasked and is reported on activation, warning only when configured",
        arguments: [false, true])
    func testAbsentPolicyKeepsEvents(explicit: Bool) async throws {
        let capture = CapturingLogHandler()
        // The dotted mask path is reported as the plan name it resolves to.
        let decisionLogs =
            explicit
            ? #"{"plugin": "recorder", "mask_decision": "/custom.mask", "drop_decision": "/custom/drop"}"#
            : #"{"plugin": "recorder"}"#
        // The example bundle only defines `foo/hello`.
        let (tempDir, config) = try makeBundleAndConfig(decisionLogs: decisionLogs)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }
        await rt.activateLatest()

        // Decisions don't report absent policies.
        for id in ["d1", "d2"] {
            _ = try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: id)
        }

        let events = recorder.events
        #expect(events.map(\.decisionID) == ["d1", "d2"])
        #expect(events.allSatisfy { $0.input == ["password": "pw"] && $0.erased == nil })
        #expect(!capture.messages(atLeast: .error).contains { $0.contains("dropped") })
        let reports = capture.messages(atLeast: .debug).filter { $0.contains("not found in the active bundles") }
        let warnings = capture.messages(atLeast: .warning).filter { $0.contains("not found in the active bundles") }
        #expect(reports.count == 2)  // once per policy
        if explicit {
            #expect(warnings.count == 2)
            #expect(warnings.contains { $0.contains("mask policy custom/mask") && $0.contains("-e custom/mask") })
            #expect(warnings.contains { $0.contains("drop policy custom/drop") && $0.contains("-e custom/drop") })
        } else {
            #expect(warnings.isEmpty)
        }
    }

    /// Serves whatever config `current` holds, polled every second.
    private struct SwitchableConfigProvider: OPA.ConfigProvider {
        let current: NIOLockedValueBox<OPA.Config>

        init(config: OPA.Config, logger: Logger?) {
            self.current = NIOLockedValueBox(config)
        }

        func load() async -> Result<OPA.Config, any Swift.Error> { .success(current.withLockedValue { $0 }) }
        func pollingConfig() -> OPA.PollingConfig? { try? OPA.PollingConfig(minDelaySeconds: 1, maxDelaySeconds: 1) }
    }

    @Test(
        "a config change applies its policy paths from the next decision and reports absent ones again, but an unchanged config doesn't"
    )
    func testPolicyConfigChange() async throws {
        let capture = CapturingLogHandler()
        // The bundle defines the default mask policy, but not custom/mask or custom/drop.
        let decisionLogs = { (mask: String) in
            #"{"plugin": "recorder", "mask_decision": "\#(mask)", "drop_decision": "/custom/drop"}"#
        }
        let masks = ["/system/log/mask", "/custom/mask", ""]
        let (tempDir, first) = try makeBundleAndConfig(
            decisionLogs: decisionLogs(masks[0]), bundle: makeMaskDropBundle())
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let configs = try masks.map { try makeBundleConfig(tempDir: tempDir, decisionLogs: decisionLogs($0)) }
        let provider = SwitchableConfigProvider(config: first, logger: nil)
        let (rt, runTask) = try await startRuntime(first, capture: capture, configProvider: provider)
        defer { runTask.cancel() }
        await rt.activateLatest()

        for (i, config) in configs.enumerated() {
            provider.current.withLockedValue { $0 = config }
            try #require(await waitUntil { rt.activeConfig.decisionLogs == config.decisionLogs })
            _ = try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: "d\(i)")
        }
        // A poll that finds the same config reports nothing.
        let unchanged: @Sendable () -> Int = {
            capture.messages(atLeast: .debug).filter { $0 == "Config not modified." }.count
        }
        let polls = unchanged()
        try #require(await waitUntil { unchanged() > polls })

        #expect(recorder.events.map(\.erased) == [["/input/password"], nil, nil])
        let warnings = capture.messages(atLeast: .warning).filter { $0.contains("not found in the active bundles") }
        // Each config reports the absent drop policy, and only the second has an absent mask policy.
        #expect(warnings.filter { $0.contains("drop policy custom/drop") }.count == 3)
        #expect(warnings.filter { $0.contains("mask policy") }.count == 1)
        #expect(warnings.contains { $0.contains("mask policy custom/mask") })
    }

    @Test("a new bundle activation reports an absent policy again")
    func testNewBundleReportsAgain() async throws {
        let capture = CapturingLogHandler()
        // The mask path is the default. The explicit drop path is absent from both bundles.
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "drop_decision": "/custom/drop"}"#, pollBundle: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }

        _ = try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: "d1")
        try await activate(makeMaskDropBundle(), in: tempDir, on: rt)
        _ = try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: "d2")

        let events = recorder.events
        #expect(events.map(\.decisionID) == ["d1", "d2"])
        #expect(events.map(\.erased) == [nil, ["/input/password"]])
        let warnings = capture.messages(atLeast: .warning).filter { $0.contains("drop policy custom/drop not found") }
        #expect(warnings.count == 2)
    }

    /// Replaces the polled `test` bundle with `bundle` and waits until it's active.
    private func activate(_ bundle: OPA.Bundle, in tempDir: URL, on rt: OPA.Runtime) async throws {
        try OPA.Bundle.encodeToTarball(bundle: bundle).write(
            to: tempDir.appendingPathComponent("bundle.tar.gz"), options: .atomic)
        let revision = bundle.manifest.revision
        try #require(await waitUntil { rt.bundles["test"]?.manifest.revision == revision })
        await rt.activateLatest()
    }

    @Test("a decision cancelled while its policies run is masked and attributed per its own bundles")
    func testDecisionLoggedAgainstItsBundles() async throws {
        let capture = CapturingLogHandler()
        let gate = DecisionGate()
        defer { gate.open() }
        let decided = try makeMaskDropBundle(planFiles: [makeGatePlanFile()])
        // The drop policy holds in the gate, then drops the event if its task is cancelled.
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "drop_decision": "/foo/gated"}"#, bundle: decided,
            pollBundle: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture, customBuiltins: gate.builtins)
        defer { runTask.cancel() }

        // Cancel the decision while its drop policy holds, and activate a bundle without the mask policy.
        let decision = Task { try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: "d1") }
        try #require(await waitUntil { gate.waiting == 1 })
        decision.cancel()
        try await activate(makeExampleBundle(), in: tempDir, on: rt)
        gate.open()

        #expect(try await decision.value.result.first == ["result": 1])
        let events = recorder.events.filter { $0.decisionID == "d1" }
        try #require(events.count == 1)
        #expect(events[0].erased == ["/input/password"])
        #expect(events[0].bundles == ["test": .init(revision: decided.manifest.revision)])
        #expect(!capture.messages(atLeast: .error).contains { $0.contains("dropped") })
    }

    @Test("a plugin switched to while a decision's policies run receives its event")
    func testPluginSwitchedMidDecisionReceivesEvent() async throws {
        let gate = DecisionGate()
        defer { gate.open() }
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "drop_decision": "/foo/gated"}"#,
            bundle: makeMaskDropBundle(planFiles: [makeGatePlanFile()]))
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let next = try makeBundleConfig(
            tempDir: tempDir, decisionLogs: #"{"plugin": "other", "drop_decision": "/foo/gated"}"#)
        let provider = SwitchableConfigProvider(config: config, logger: nil)
        let (rt, runTask) = try await startRuntime(config, configProvider: provider, customBuiltins: gate.builtins)
        defer { runTask.cancel() }

        // Hold the decision in its drop policy while a config change switches the plugin.
        let decision = Task { try await rt.decision("data/foo/hello", input: [:], decisionID: "d1") }
        try #require(await waitUntil { gate.waiting == 1 })
        provider.current.withLockedValue { $0 = next }
        try #require(await waitUntil { rt.activeConfig.decisionLogs == next.decisionLogs })
        gate.open()
        _ = try await decision.value

        #expect(recorder.ids.isEmpty)
        #expect(other.ids == ["d1"])
    }

    @Test("a decision held on older bundles doesn't affect the mask of a later decision on newer bundles")
    func testHeldDecisionKeepsNewerMask() async throws {
        let gate = DecisionGate()
        defer { gate.open() }
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder"}"#,
            bundle: makeExampleBundle(planFiles: [makeExamplePlanFile(), makeGatePlanFile()]), pollBundle: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, customBuiltins: gate.builtins)
        defer { runTask.cancel() }

        // Hold a decision on bundles without a mask policy while bundles with one activate.
        let decision = Task { try await rt.decision("data/foo/gated", input: ["password": "pw"], decisionID: "d1") }
        try #require(await waitUntil { gate.waiting == 1 })
        try await activate(makeMaskDropBundle(), in: tempDir, on: rt)
        gate.open()
        _ = try await decision.value
        _ = try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: "d2")

        let events = recorder.events
        #expect(events.map(\.decisionID) == ["d1", "d2"])
        #expect(events.map(\.erased) == [nil, ["/input/password"]])
    }

    enum MaskDropOutcome: Sendable {
        case kept(erased: [String]?)
        /// Dropped, logging an error containing the given text (none when nil).
        case dropped(error: String?)
    }

    @Test(
        "drop/mask policies from a bundle drop, mask, or keep the event",
        arguments: [
            ("", "/system/log/drop", ["drop_me": true], .dropped(error: nil)),
            // The drop policy is undefined, so the mask applies.
            ("/system/log/mask", "/system/log/drop", ["password": "pw"], .kept(erased: ["/input/password"])),
            ("/system/log/mask", "", [:], .kept(erased: nil)),  // empty mask set
            ("/system/log/nullmask", "", [:], .dropped(error: "malformed mask rule")),
            ("/system/log/conflict", "", [:], .dropped(error: "mask policy failed")),  // eval error
            ("", "/system/log/conflict", [:], .dropped(error: "drop policy failed")),  // eval error
        ] as [(String, String, AST.RegoValue, MaskDropOutcome)])
    func testBundleMaskDropPolicies(
        maskDecision: String, dropDecision: String, input: AST.RegoValue, outcome: MaskDropOutcome
    ) async throws {
        let capture = CapturingLogHandler()
        let decisionLogs =
            #"{"plugin": "recorder", "mask_decision": "\#(maskDecision)", "drop_decision": "\#(dropDecision)"}"#
        let (tempDir, config) = try makeBundleAndConfig(decisionLogs: decisionLogs, bundle: makeMaskDropBundle())
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }

        _ = try await rt.decision("data/foo/hello", input: input, decisionID: "d1")

        let events = recorder.events
        let errors = capture.messages(atLeast: .error).filter { $0.contains("d1 dropped") }
        switch outcome {
        case .kept(let erased):
            #expect(events.map(\.decisionID) == ["d1"])
            #expect(events.first?.erased == erased)
            #expect(events.first?.input == (erased == nil ? input : [:]))
            #expect(errors.isEmpty)
        case .dropped(let error):
            #expect(events.isEmpty)
            #expect(errors.count == (error == nil ? 0 : 1))
            #expect(errors.allSatisfy { $0.contains(error ?? "") })
        }
    }

    @Test(
        "a decision's debug line shows its result after the mask policy, or that its event was dropped",
        arguments: [
            (
                #"{"plugin": "recorder", "mask_decision": "/system/log/result_mask"}"#, [:],
                #"decision: d1, result: "***""#
            ),
            (
                #"{"plugin": "recorder", "drop_decision": "/system/log/drop"}"#, ["drop_me": true],
                "decision: d1, dropped"
            ),
            // With no decision logging, the line shows the raw result.
            (nil, [:], "decision: d1, result: "),
        ] as [(String?, AST.RegoValue, String)])
    func testDebugLineAfterPolicies(decisionLogs: String?, input: AST.RegoValue, expected: String) async throws {
        let capture = CapturingLogHandler()
        var bundle = try makeMaskDropBundle()
        bundle.planFiles.append(makeResultMaskPlanFile())
        let (tempDir, config) = try makeBundleAndConfig(decisionLogs: decisionLogs, bundle: bundle)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }

        _ = try await rt.decision("data/foo/hello", input: input, decisionID: "d1")

        let lines = capture.messages(atLeast: .debug).filter { $0.hasPrefix("decision: d1,") }
        try #require(lines.count == 1)
        #expect(lines[0].hasPrefix(expected))
        #expect(lines[0].contains("***") == expected.contains("***"))
    }

    @Test("a decision's event is timestamped when the decision starts")
    func testTimestampAtDecisionStart() async throws {
        let gate = DecisionGate()
        defer { gate.open() }
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder"}"#,
            bundle: makeExampleBundle(planFiles: [makeExamplePlanFile(), makeGatePlanFile()]))
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, customBuiltins: gate.builtins)
        defer { runTask.cancel() }

        // Hold the decision in evaluation, and note the time before releasing it.
        let decision = Task { try await rt.decision("data/foo/gated", input: [:], decisionID: "d1") }
        try #require(await waitUntil { gate.waiting == 1 })
        let released = Date()
        gate.open()
        _ = try await decision.value

        let event = try #require(recorder.events.first)
        #expect(event.timestamp < released)
    }

    // MARK: Failed decisions

    @Test("a failed evaluation is logged with its error, masked, and rethrown")
    func testEvalFailureLogged() async throws {
        let capture = CapturingLogHandler()
        let bundle = try makeMaskDropBundle()
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "console": true}"#, bundle: bundle)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }

        let thrown = await #expect(throws: RegoError.self) {
            _ = try await rt.decision("data/system/log/conflict", input: ["password": "pw"], decisionID: "d1")
        }

        #expect(thrown?.code == .assignOnceError)
        let events = recorder.events
        try #require(events.map(\.decisionID) == ["d1"])
        #expect(events[0].error == .init(code: "eval_conflict_error", message: "rule produced conflicting values"))
        #expect(events[0].result == nil)
        #expect(events[0].erased == ["/input/password"])
        #expect(events[0].bundles == ["test": .init(revision: bundle.manifest.revision)])
        // The console writes the error as text, like OPA's.
        #expect(
            capture.decisionLogEvents.contains {
                $0.contains(#""error":"eval_conflict_error: rule produced conflicting values""#)
            })
    }

    @Test("a drop policy matches on a failed decision's error code, and undefined decisions carry no error")
    func testDropOnErrorCode() async throws {
        var bundle = try makeMaskDropBundle()
        bundle.planFiles.append(makeErrorDropPlanFile())
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "drop_decision": "/system/log/error_drop"}"#, bundle: bundle)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config)
        defer { runTask.cancel() }

        await #expect(throws: RegoError.self) {
            _ = try await rt.decision("data/system/log/conflict", input: [:], decisionID: "conflict")
        }
        let thrown = await #expect(throws: RegoError.self) {
            _ = try await rt.decision("data/foo/missing", input: [:], decisionID: "missing")
        }
        #expect(thrown?.code == .unknownQuery)
        #expect(try await rt.decision("data/system/log/drop", input: [:], decisionID: "undefined").result.isEmpty)

        let events = recorder.events
        try #require(events.map(\.decisionID) == ["missing", "undefined"])
        #expect(events[0].error == .undefined("foo/missing"))
        #expect(events[0].bundles == ["test": .init(revision: bundle.manifest.revision)])
        #expect(events[1].result == nil && events[1].error == nil)
    }

    @Test("a decision with no enforced bundles is logged as undefined, and its policies aren't reported")
    func testNoPolicySetLogged() async throws {
        let capture = CapturingLogHandler()
        // A data-only bundle waits for a plan bundle, so nothing is enforced.
        let dataOnly = try makeDataOnlyBundle(root: "cfg", revision: UUID().uuidString)
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "mask_decision": "/custom/mask"}"#, bundle: dataOnly)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(
            config, capture: capture, ready: { $0.activeBundleMetadata()["test"]?.lastSuccessfulDownload != nil })
        defer { runTask.cancel() }
        await rt.activateLatest()

        for id in ["d1", "d2"] {
            let thrown = await #expect(throws: RuntimeError.self) {
                _ = try await rt.decision("data/foo/hello", input: ["password": "pw"], decisionID: id)
            }
            #expect(thrown?.code == .bundleUnpreparedError)
        }

        let events = recorder.events
        try #require(events.map(\.decisionID) == ["d1", "d2"])
        #expect(events.allSatisfy { $0.error == .undefined("foo/hello") && $0.bundles == nil })
        #expect(events.allSatisfy { $0.input == ["password": "pw"] && $0.erased == nil })
        #expect(!capture.messages(atLeast: .debug).contains { $0.contains("not found in the active bundles") })
    }

    @Test("an engine error that interpolates an input value is logged without it")
    func testNoInputInErrorMessage() async throws {
        let capture = CapturingLogHandler()
        let bundle = try makeExampleBundle(planFiles: [makeExamplePlanFile(), makeLeakPlanFile()])
        let (tempDir, config) = try makeBundleAndConfig(decisionLogs: #"{"plugin": "recorder"}"#, bundle: bundle)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }

        let thrown = await #expect(throws: RegoError.self) {
            _ = try await rt.decision("data/foo/leak", input: ["k": "s3cret"], decisionID: "d1")
        }
        // The caller gets the engine's message, which names the key.
        #expect(thrown?.code == .objectInsertOnceError)
        #expect(thrown?.message.contains("s3cret") == true)

        let events = recorder.events
        try #require(events.map(\.decisionID) == ["d1"])
        #expect(events[0].error == .init(code: "eval_conflict_error", message: "object keys must be unique"))
        #expect(events[0].bundles == ["test": .init(revision: bundle.manifest.revision)])
        let encoded = try OPA.DecisionLogEvent.jsonEncoder.encode(events[0].error)
        #expect(!String(decoding: encoded, as: UTF8.self).contains("s3cret"))
        let logged = capture.messages(atLeast: .debug)
        #expect(logged.contains { $0.contains("decision: d1, error: eval_conflict_error: object keys must be unique") })
        #expect(!logged.contains { $0.contains("s3cret") })
    }

    @Test("a mask policy error that interpolates an input value is reported without it")
    func testNoInputInPolicyFailure() async throws {
        let capture = CapturingLogHandler()
        let bundle = try makeExampleBundle(planFiles: [makeExamplePlanFile(), makeLeakPlanFile()])
        let (tempDir, config) = try makeBundleAndConfig(
            decisionLogs: #"{"plugin": "recorder", "mask_decision": "/foo/mask_leak"}"#, bundle: bundle)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let (rt, runTask) = try await startRuntime(config, capture: capture)
        defer { runTask.cancel() }

        _ = try await rt.decision("data/foo/hello", input: ["k": "s3cret"], decisionID: "d1")

        #expect(recorder.events.isEmpty)
        let errors = capture.messages(atLeast: .error).filter { $0.contains("d1 dropped") }
        #expect(errors.count == 1)
        #expect(errors.allSatisfy { $0.contains("mask policy failed") && $0.contains("object keys must be unique") })
        #expect(!capture.messages(atLeast: .debug).contains { $0.contains("s3cret") })
    }

    // MARK: Reconfiguring

    /// A config with one upload service and the given `decision_logs` section
    /// (omitted when nil).
    private func makeSwapConfig(
        decisionLogs: String?,
        serviceURL: String = "http://127.0.0.1:1/",
        responseHeaderTimeoutSeconds: Int? = nil
    ) throws -> OPA.Config {
        let dl = decisionLogs.map { #", "decision_logs": \#($0)"# } ?? ""
        let timeout = responseHeaderTimeoutSeconds.map { #", "response_header_timeout_seconds": \#($0)"# } ?? ""
        let json = #"""
            {"services": {"logs": {"url": "\#(serviceURL)"\#(timeout)}},
             "plugins": {"recorder": {}, "other": {}, "ghost": {}}\#(dl)}
            """#
        return try JSONDecoder().decode(OPA.Config.self, from: Data(json.utf8))
    }

    /// A Runtime on `config` with the plugin sinks, whose config `provider` serves.
    private func makeSwapRuntime(
        _ config: OPA.Config,
        provider: SwitchableConfigProvider? = nil,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        shutdownGracePeriod: Duration = OPA.Runtime.defaultShutdownGracePeriod,
        capture: CapturingLogHandler = CapturingLogHandler()
    ) throws -> OPA.Runtime {
        try OPA.Runtime(
            config: config, httpClientConfig: httpClientConfig, configProvider: provider,
            decisionLogPlugins: plugins, shutdownGracePeriod: shutdownGracePeriod,
            logger: Logger(label: "test.rt.reconfigure") { _ in capture })
    }

    /// Makes a decision, which with no bundles is logged as undefined.
    private func logDecision(_ rt: OPA.Runtime, _ id: String) async {
        _ = try? await rt.decision("data/foo/hello", input: [:], decisionID: id)
    }

    /// Switches `provider` to `config`, and waits until `rt` applies it.
    private func switchConfig(
        _ provider: SwitchableConfigProvider, to config: OPA.Config, on rt: OPA.Runtime
    ) async throws {
        provider.current.withLockedValue { $0 = config }
        try #require(await waitUntil { rt.activeConfig == config })
    }

    /// Cancels `runTask` and waits for its final drain and client shutdown.
    private func stop(_ runTask: Task<Void, any Error>) async {
        runTask.cancel()
        _ = try? await runTask.value
    }

    @Test("a discovered config naming a plugin that isn't injected is rejected whole")
    func testUnknownPluginRejectsConfig() async throws {
        let capture = CapturingLogHandler()
        let good = try makeSwapConfig(decisionLogs: #"{"plugin": "recorder"}"#)
        let bad = try makeSwapConfig(decisionLogs: #"{"plugin": "ghost"}"#)
        let provider = SwitchableConfigProvider(config: good, logger: nil)
        let rt = try makeSwapRuntime(good, provider: provider, capture: capture)
        let runTask = Task { try await rt.run() }

        provider.current.withLockedValue { $0 = bad }
        try #require(
            await waitUntil {
                if case .failure = rt.latestConfig { return true }
                return false
            })

        #expect(rt.activeConfig == good)
        guard case .failure(let error) = rt.latestConfig else { return }
        #expect(error is DecisionLogsConfigError)
        #expect(capture.messages(atLeast: .error).contains { $0.contains("Config rejected") })
        // Decisions keep going to the applied plugin.
        await logDecision(rt, "d1")
        #expect(recorder.ids == ["d1"])
        await stop(runTask)
    }

    @Test("init throws when the boot config names a decision log plugin that isn't injected")
    func testUnknownPluginFailsInit() throws {
        let config = try makeSwapConfig(decisionLogs: #"{"plugin": "ghost"}"#)
        #expect(throws: DecisionLogsConfigError.self) { _ = try makeSwapRuntime(config) }
    }

    @Test("the default upload service is the first one in sorted order")
    func testDefaultServiceIsSorted() throws {
        let json = #"""
            {
              "services": {
                "b": {"url": "http://127.0.0.1:1/"},
                "a": {"url": "http://127.0.0.1:1/"},
                "c": {"url": "http://127.0.0.1:1/"}
              },
              "decision_logs": {}
            }
            """#
        let config = try JSONDecoder().decode(OPA.Config.self, from: Data(json.utf8))
        #expect(try OPA.Runtime.resolveDecisionLogsConfig(config)?.service == "a")
    }

    // MARK: Uploads

    @Test("decisions made before run() are uploaded once it runs", .timeLimit(.minutes(1)))
    func testPreRunDecisionsUploaded() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        let rt = try makeSwapRuntime(
            try makeSwapConfig(
                decisionLogs: #"{"service": "logs", "reporting": {"min_delay_seconds": 60, "max_delay_seconds": 60}}"#,
                serviceURL: server.baseURL))

        await logDecision(rt, "early")
        try? await Task.sleep(for: .milliseconds(100))
        #expect(server.uploadCount == 0)

        let runTask = Task { try await rt.run() }
        #expect(await waitUntil { server.events.map(\.decisionID) == ["early"] })
        await stop(runTask)
    }

    @Test(
        "the last run's end waits out shutdownGracePeriod for a stalled upload, then cancels it",
        .timeLimit(.minutes(1)))
    func testShutdownGracePeriod() async throws {
        let held = HeldClientConfig()
        defer { held.release() }
        let capture = CapturingLogHandler()
        let rt = try makeSwapRuntime(
            try makeSwapConfig(
                decisionLogs: #"{"service": "logs", "reporting": {"min_delay_seconds": 60, "max_delay_seconds": 60}}"#),
            httpClientConfig: held.source, shutdownGracePeriod: .milliseconds(200), capture: capture)
        await logDecision(rt, "d1")
        let runTask = Task { try await rt.run() }

        // The provider holds the run's upload past the grace period.
        try #require(await waitUntil { held.entered == 1 })
        let start = ContinuousClock.now
        await stop(runTask)

        #expect(ContinuousClock.now - start < .seconds(5))
        #expect(rt.decisionLogs.currentBuffer?.count == 1)
        let gaveUp = "grace period ended with 1 event(s) buffered"
        #expect(capture.messages(atLeast: .warning).contains { $0.contains(gaveUp) })
    }

    @Test(
        "concurrent runs drain when the last ends, before the HTTP clients shut down, and a restarted run pumps again",
        .timeLimit(.minutes(1)))
    func testConcurrentAndRestartedRuns() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        let rt = try makeSwapRuntime(
            try makeSwapConfig(
                decisionLogs:
                    #"{"service": "logs", "reporting": {"trigger": "immediate", "min_delay_seconds": 60, "max_delay_seconds": 60}}"#,
                serviceURL: server.baseURL))

        let first = Task { try await rt.run() }
        let second = Task { try await rt.run() }
        defer {
            first.cancel()
            second.cancel()
        }
        try #require(await waitUntil { rt.runCount == 2 })
        await stop(first)
        await logDecision(rt, "x")
        #expect(await waitUntil { server.events.map(\.decisionID) == ["x"] })

        // The last run's end lets the held upload finish, and doesn't resend it.
        server.holdResponses()
        await logDecision(rt, "y")
        try #require(await waitUntil { server.uploadCount == 2 })
        async let stopped: Void = stop(second)
        try #require(await waitUntil { !rt.decisionLogs.isRunning })
        server.releaseResponses()
        await stopped
        #expect(server.uploadedIDs == [["x"], ["y"]])
        #expect(rt.decisionLogs.currentBuffer?.isEmpty == true)
        // A drain after shutdownAll() would leave a fresh client behind.
        #expect(rt.httpClientCache.cachedServices.isEmpty)

        let restarted = Task { try await rt.run() }
        defer { restarted.cancel() }
        await logDecision(rt, "z")
        #expect(await waitUntil { server.events.contains { $0.decisionID == "z" } })
        await stop(restarted)
    }

    /// Counts the runs that started and stopped it, and reports no configs.
    private struct StartCountingConfigProvider: OPA.ConfigProvider {
        let config: OPA.Config
        let counts = NIOLockedValueBox((starts: 0, stops: 0))

        init(config: OPA.Config, logger: Logger?) {
            self.config = config
        }

        var starts: Int { counts.withLockedValue { $0.starts } }
        var stops: Int { counts.withLockedValue { $0.stops } }

        func load() async -> Result<OPA.Config, any Swift.Error> { .success(config) }

        func run(into sink: @escaping OPA.ConfigUpdateSink) async {
            counts.withLockedValue { $0.starts += 1 }
            try? await Task.sleep(for: .seconds(3600))
            counts.withLockedValue { $0.stops += 1 }
        }
    }

    @Test("an earlier run's return leaves the HTTP clients of a run still going alone", .timeLimit(.minutes(1)))
    func testEarlierRunKeepsClients() async throws {
        let rt = try makeSwapRuntime(
            try makeSwapConfig(decisionLogs: #"{"service": "logs", "reporting": {"trigger": "manual"}}"#))
        let first = Task { try await rt.run() }
        let second = Task { try await rt.run() }
        defer {
            first.cancel()
            second.cancel()
        }
        try #require(await waitUntil { rt.runCount == 2 })

        let configuration = HTTPClient.Configuration.singletonConfiguration
        let client = rt.httpClientCache.client(service: "logs", configuration: configuration)
        await stop(first)
        #expect(rt.httpClientCache.client(service: "logs", configuration: configuration) === client)

        await stop(second)
        #expect(rt.httpClientCache.cachedServices.isEmpty)
    }

    @Test("a run started while the last run shuts down waits for the shutdown", .timeLimit(.minutes(1)))
    func testRunWaitsForShutdown() async throws {
        let held = HeldClientConfig()
        let config = try makeSwapConfig(decisionLogs: #"{"service": "logs", "reporting": {"trigger": "manual"}}"#)
        let provider = StartCountingConfigProvider(config: config, logger: nil)
        let rt = try OPA.Runtime(
            config: config, httpClientConfig: held.source, configProvider: provider, decisionLogPlugins: plugins)
        let first = Task { try await rt.run() }
        try #require(await waitUntil { provider.starts == 1 })
        await logDecision(rt, "x")

        // A new buffer limit starts a migration, whose final upload the provider
        // holds. The run's shutdown waits for it.
        let resized = try makeDecisionLogsConfig(service: "logs", bufferSizeLimitEvents: 5, trigger: .manual)
        rt.decisionLogs.commitConfig(try rt.decisionLogs.stageConfig(resized, services: config.services)) { _ in }
        try #require(await waitUntil { held.entered == 1 })
        first.cancel()
        try #require(await waitUntil { provider.stops == 1 })
        try? await Task.sleep(for: .milliseconds(200))

        let second = Task { try await rt.run() }
        try? await Task.sleep(for: .milliseconds(200))
        #expect(provider.starts == 1)
        held.release()
        _ = try? await first.value
        #expect(await waitUntil { provider.starts == 2 })

        // The second run's clients outlive the first run's shutdown.
        let configuration = HTTPClient.Configuration.singletonConfiguration
        let client = rt.httpClientCache.client(service: "logs", configuration: configuration)
        try? await Task.sleep(for: .milliseconds(100))
        #expect(rt.httpClientCache.client(service: "logs", configuration: configuration) === client)
        #expect(rt.decisionLogs.currentBuffer?.count == 1)
        await stop(second)
    }

    /// Two ingest servers, and a config with the `trigger` mode for each.
    private func withTwoServers(
        trigger: OPA.TriggerMode,
        responseHeaderTimeoutSeconds: Int? = nil,
        _ body: (TestLogIngestServer, TestLogIngestServer, OPA.Config, OPA.Config) async throws -> Void
    ) async throws {
        let first = try await TestLogIngestServer.start()
        let second = try await TestLogIngestServer.start()
        defer {
            Task {
                try? await first.shutdown()
                try? await second.shutdown()
            }
        }
        let decisionLogs = #"{"service": "logs", "reporting": {"trigger": "\#(trigger.rawValue)"}}"#
        let configs = try [first, second].map {
            try makeSwapConfig(
                decisionLogs: decisionLogs, serviceURL: $0.baseURL,
                responseHeaderTimeoutSeconds: responseHeaderTimeoutSeconds)
        }
        try await body(first, second, configs[0], configs[1])
    }

    @Test(
        "a service switch makes a final upload to the old service, and sends later events to the new one",
        .timeLimit(.minutes(1)))
    func testServiceSwitchFinalUpload() async throws {
        try await withTwoServers(trigger: .manual) { first, second, firstConfig, secondConfig in
            let provider = SwitchableConfigProvider(config: firstConfig, logger: nil)
            let rt = try makeSwapRuntime(firstConfig, provider: provider)
            for i in 0..<3 { await logDecision(rt, "d\(i)") }
            let runTask = Task { try await rt.run() }

            try await switchConfig(provider, to: secondConfig, on: rt)
            await rt.decisionLogs.uploadsSettled()
            #expect(first.events.map(\.decisionID) == ["d0", "d1", "d2"])

            for i in 3..<5 { await logDecision(rt, "d\(i)") }
            try await rt.triggerDecisionLogUpload()
            #expect(second.events.map(\.decisionID) == ["d3", "d4"])
            await stop(runTask)
        }
    }

    @Test("an upload stalled at a service switch reaches the new service", .timeLimit(.minutes(1)))
    func testStalledUploadAtSwitch() async throws {
        // The header timeout outlasts the 1s config poll, so the switch lands while the POST stalls.
        try await withTwoServers(trigger: .immediate, responseHeaderTimeoutSeconds: 3) {
            first, second, firstConfig, secondConfig in
            first.setResponseDelay(.seconds(60))
            let provider = SwitchableConfigProvider(config: firstConfig, logger: nil)
            let rt = try makeSwapRuntime(firstConfig, provider: provider)
            let runTask = Task { try await rt.run() }
            await logDecision(rt, "stalled")
            try #require(await waitUntil { first.uploadCount == 1 })

            // The old service now fails at once, so the migration's final upload
            // to it fails without another header timeout. The stalled POST fails
            // at its header deadline, and then the migration moves the event to
            // the new buffer.
            try await switchConfig(provider, to: secondConfig, on: rt)
            first.setResponseDelay(nil)
            first.setFailing(true)
            #expect(await waitUntil(timeout: .seconds(15)) { second.events.map(\.decisionID) == ["stalled"] })
            await stop(runTask)
        }
    }
}
