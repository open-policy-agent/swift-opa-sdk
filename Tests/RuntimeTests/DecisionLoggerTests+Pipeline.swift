import AsyncHTTPClient
import Config
import Foundation
import Logging
import NIOConcurrencyHelpers
import Rego
import Testing

@testable import Runtime

// MARK: - Shared helpers

/// A plugin sink that records the events it receives, in order.
final class RecordingDecisionLogger: OPA.DecisionLogger {
    private let received = NIOLockedValueBox<[OPA.DecisionLogEvent]>([])

    var events: [OPA.DecisionLogEvent] { received.withLockedValue { $0 } }
    var ids: [String] { events.map(\.decisionID) }

    func log(_ event: OPA.DecisionLogEvent) async { received.withLockedValue { $0.append(event) } }
}

/// A service URL for pipelines that never reach a server.
let unreachableURL = "http://127.0.0.1:1/"

/// Fails each upload before it connects, so an offline upload fails at once.
let offlineClientConfig: OPA.HTTPClientConfigSource = .configuration { _ in throw OfflineError() }
struct OfflineError: Error {}

/// A client config source whose provider holds each call until released, and
/// then fails it, so an upload waits without a server. Created `released`, it
/// fails each call at once, and counts them.
final class HeldClientConfig: Sendable {
    struct Released: Error {}

    private let state: NIOLockedValueBox<(entered: Int, released: Bool)>

    init(released: Bool = false) {
        state = NIOLockedValueBox((entered: 0, released: released))
    }

    /// The provider calls so far.
    var entered: Int { state.withLockedValue { $0.entered } }

    func release() { state.withLockedValue { $0.released = true } }

    var source: OPA.HTTPClientConfigSource {
        .configuration { [state] _ in
            state.withLockedValue { $0.entered += 1 }
            while !state.withLockedValue({ $0.released }) { try await Task.sleep(for: .milliseconds(10)) }
            throw Released()
        }
    }
}

/// A pipeline configured with `dl`, whose upload service `svc` is at `url`.
/// With no `url` and no `httpClientConfig`, every upload fails before
/// connecting.
private func makePipeline(
    _ dl: OPA.DecisionLogsConfig?,
    url: String? = nil,
    httpClientConfig: OPA.HTTPClientConfigSource? = nil,
    plugins: [String: any OPA.DecisionLogger] = [:],
    httpClientCache: OPA.HTTPClientCache? = nil,
    gracePeriod: Duration = .seconds(10),
    migrationUploadLimit: Duration = .seconds(10),
    minRetrySeconds: Double = 0.1,
    capture: CapturingLogHandler = CapturingLogHandler()
) throws -> OPA.DecisionLogPipeline {
    let pipeline = OPA.DecisionLogPipeline(
        plugins: plugins, httpClientConfig: httpClientConfig ?? (url == nil ? offlineClientConfig : nil),
        httpClientCache: httpClientCache, logger: Logger(label: "test.pipeline") { _ in capture },
        shutdownGracePeriod: gracePeriod, migrationUploadLimit: migrationUploadLimit,
        minRetrySeconds: minRetrySeconds, finalDrainRetryInterval: .milliseconds(50))
    try apply(dl, url: url ?? unreachableURL, to: pipeline)
    return pipeline
}

/// Stages and commits `dl` on `pipeline`, with service `svc` at `url`.
private func apply(
    _ dl: OPA.DecisionLogsConfig?, url: String = unreachableURL, to pipeline: OPA.DecisionLogPipeline
) throws {
    let service = try makeServiceConfig(url: url)
    let staged = try pipeline.stageConfig(dl, services: ["svc": service])
    pipeline.commitConfig(staged) { _ in }
}

/// Takes the buffered events out of `pipeline`'s upload buffer and returns their IDs.
private func takeBufferedIDs(_ pipeline: OPA.DecisionLogPipeline) -> [String] {
    pipeline.currentBuffer.map(takeIDs) ?? []
}

/// Runs `body` while `pipeline` uploads, stopping it even if `body` throws.
private func withRun(_ pipeline: OPA.DecisionLogPipeline, _ body: () async throws -> Void) async throws {
    try await withStarted(pipeline) {
        try await body()
        await pipeline.stop()
    }
}

/// Runs `body` while `pipeline` uploads when `running`, and otherwise without a run.
private func withRun(
    _ pipeline: OPA.DecisionLogPipeline, if running: Bool, _ body: () async throws -> Void
) async throws {
    if running { try await withRun(pipeline, body) } else { try await body() }
}

/// Runs `body` on a started `pipeline`, which `body` must stop. When `body`
/// throws, we stop the pipeline before rethrowing.
private func withStarted(_ pipeline: OPA.DecisionLogPipeline, _ body: () async throws -> Void) async throws {
    pipeline.start()
    do {
        try await body()
    } catch {
        await pipeline.stop()
        throw error
    }
}

// MARK: - Uploads

@Suite("DecisionLogPipeline uploads")
struct DecisionLogPipelineUploadTests {
    @Test(
        "a running pipeline uploads logged events, and one that fails to encode doesn't block them",
        arguments: [eventBufferType, sizeBufferType])
    func testUploads(bufferType: String) async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(bufferType: bufferType, trigger: .immediate), url: server.baseURL)

        try await withRun(pipeline) {
            await pipeline.log(makeTestEvent("d1"))
            await pipeline.log(makeUnencodableEvent("bad"))
            await pipeline.log(makeTestEvent("d2"))
            let first = await waitUntil { Set(server.events.map(\.decisionID)) == ["d1", "d2"] }
            #expect(first, "got \(server.events.map(\.decisionID))")

            // Later events still go through, so the pump isn't stuck retrying.
            await pipeline.log(makeTestEvent("d3"))
            let second = await waitUntil { server.events.contains { $0.decisionID == "d3" } }
            #expect(second, "got \(server.events.map(\.decisionID))")
        }

        #expect(Set(server.events.map(\.decisionID)) == ["d1", "d2", "d3"])
        // Uploads should be gzip-encoded JSON.
        #expect(server.requests.allSatisfy { $0.headerValue(for: "content-encoding") == "gzip" })
        #expect(server.requests.allSatisfy { $0.method == "POST" })
    }

    @Test(
        "a failed chunk is retried when its backoff ends, without the chunks before it",
        .timeLimit(.minutes(1)))
    func testFailedChunkRetry() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        // The second chunk fails, then so do its first two retries.
        server.failUploads(2...4)

        let events = (0..<6).map { makeTestEvent("p\($0)") }
        // Ticks are a minute apart, so only the backoff wait can time the retries.
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(uploadSizeLimitBytes: try twoPerChunkLimit(events), delaySeconds: 60),
            url: server.baseURL)
        // Buffer everything before the run starts, so it goes up as one batch.
        for event in events { await pipeline.log(event) }

        try await withRun(pipeline) {
            let ok = await waitUntil { server.uploadCount >= 6 }
            #expect(ok, "got \(server.uploadedIDs)")
            let expected = [["p0", "p1"], ["p2", "p3"], ["p2", "p3"], ["p2", "p3"], ["p2", "p3"], ["p4", "p5"]]
            #expect(server.uploadedIDs == expected)
            #expect(server.events.map(\.decisionID) == events.map(\.decisionID))
        }
    }

    @Test("max_decisions_per_second drops events beyond the rate")
    func testRateLimit() async throws {
        // Rate of 2/sec, no run. A tight burst of 10 should mostly drop.
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(bufferType: sizeBufferType, maxDecisionsPerSecond: 2))

        for i in 0..<10 {
            await pipeline.log(makeTestEvent("r\(i)"))
        }
        // Token bucket starts full at `rate` (2), so at most ~2 are accepted
        // in an instantaneous burst. The rest are dropped.
        let buffer = try #require(pipeline.currentBuffer)
        #expect(buffer.count <= 2)
        #expect(buffer.count + buffer.droppedCount == 10)
    }

    @Test(
        "a stop with a zero grace period, or a cancelled stop, cancels the upload in flight and skips the final drain",
        .timeLimit(.minutes(1)), arguments: [false, true])
    func testHardStop(cancelled: Bool) async throws {
        let held = HeldClientConfig()
        defer { held.release() }
        let capture = CapturingLogHandler()
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60), httpClientConfig: held.source,
            gracePeriod: cancelled ? .seconds(10) : .zero, capture: capture)
        await pipeline.log(makeTestEvent("a"))

        try await withStarted(pipeline) {
            // The provider holds the loop's upload.
            try #require(await waitUntil { held.entered == 1 })
            let stopping = Task { await pipeline.stop() }
            if cancelled {
                try #require(await waitUntil { !pipeline.isRunning })
                stopping.cancel()
            }
            await stopping.value
        }

        // The cancelled upload puts its event back, and no final drain sends it.
        #expect(pipeline.currentBuffer?.count == 1)
        #expect(held.entered == 1)
        #expect(capture.messages(atLeast: .info).contains { $0.contains("hard stop left 1 event(s) buffered") })
        #expect(!capture.messages(atLeast: .warning).contains { $0.contains("grace period") })
    }

    @Test("each failed upload doubles the retry backoff wait, and a stop resets it")
    func testBackoffGrowsAndStopResets() async throws {
        // Uploads fail offline, and the first failure backs off for 0.1s.
        let pipeline = try makePipeline(try makeDecisionLogsConfig(delaySeconds: 60), gracePeriod: .zero)
        await pipeline.log(makeTestEvent("a"))

        let seen = NIOLockedValueBox<[Double]>([])
        try await withRun(pipeline) {
            try #require(
                await waitUntil {
                    let seconds = pipeline.backoffSeconds
                    seen.withLockedValue { if $0.last != seconds { $0.append(seconds) } }
                    return seconds >= 0.4
                })
        }
        // A short wait can end between our polls, but the longer ones can't.
        #expect(seen.withLockedValue { $0 }.suffix(2) == [0.2, 0.4])
        #expect(pipeline.backoffSeconds == 0)
    }

    @Test("a switch to manual mode during a retry backoff wait cancels the retry", .timeLimit(.minutes(1)))
    func testManualSwitchCancelsRetry() async throws {
        let offline = HeldClientConfig(released: true)
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60), httpClientConfig: offline.source, minRetrySeconds: 0.2)
        await pipeline.log(makeTestEvent("a"))

        try await withRun(pipeline) {
            try #require(await waitUntil { pipeline.backoffSeconds > 0 })
            try apply(try makeDecisionLogsConfig(delaySeconds: 60, trigger: .manual), to: pipeline)
            // The backoff wait ends meanwhile.
            try? await Task.sleep(for: .milliseconds(400))
            #expect(offline.entered == 1)
        }
        #expect(pipeline.currentBuffer?.count == 1)
    }

    @Test("in periodic mode an append doesn't start an upload", .timeLimit(.minutes(1)))
    func testPeriodicAppendWaits() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60, trigger: .periodic), url: server.baseURL)
        await pipeline.log(makeTestEvent("before"))

        try await withRun(pipeline) {
            // The run's first wake uploads what was buffered before it.
            try #require(await waitUntil { server.uploadCount == 1 })
            await pipeline.log(makeTestEvent("after"))
            try? await Task.sleep(for: .milliseconds(200))
            #expect(server.uploadCount == 1)
            try await pipeline.trigger()
        }
        #expect(server.uploadedIDs == [["before"], ["after"]])
    }
}

// MARK: - Trigger

@Suite("DecisionLogPipeline trigger")
struct DecisionLogPipelineTriggerTests {
    @Test("a trigger with no upload service returns at once")
    func testNoService() async throws {
        let recorder = RecordingDecisionLogger()
        let pluginOnly = try makePipeline(
            try makeDecisionLogsConfig(plugin: "rec", service: ""), plugins: ["rec": recorder])
        try await pluginOnly.trigger()
        try await makePipeline(nil).trigger()
    }

    @Test("with no run, a trigger uploads through its own client and leaves the shared cache empty")
    func testTriggerWithoutRun() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        let cache = OPA.HTTPClientCache()
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(trigger: .manual), url: server.baseURL, httpClientCache: cache)

        await pipeline.log(makeTestEvent("t1"))
        try await pipeline.trigger()

        #expect(server.events.map(\.decisionID) == ["t1"])
        #expect(cache.cachedServices.isEmpty)
        await cache.shutdownAll()
    }

    @Test(
        "a failed trigger throws decisionLogUploadError, and only the next trigger retries",
        arguments: [false, true])
    func testFailedTrigger(running: Bool) async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        server.failUploads([1])
        let pipeline = try makePipeline(try makeDecisionLogsConfig(trigger: .manual), url: server.baseURL)
        await pipeline.log(makeTestEvent("f1"))

        try await withRun(pipeline, if: running) {
            let thrown = await #expect(throws: RuntimeError.self) { try await pipeline.trigger() }
            #expect(thrown?.code == .decisionLogUploadError)
            #expect(thrown?.cause != nil)
            // Manual mode makes no retry of its own.
            try? await Task.sleep(for: .milliseconds(300))
            #expect(server.uploadCount == 1)
            #expect(pipeline.currentBuffer?.count == 1)

            try await pipeline.trigger()
            #expect(server.events.map(\.decisionID) == ["f1"])
        }
    }

    @Test("in manual mode a run uploads only on trigger, and doesn't drain when it ends")
    func testManualMode() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        // A 0s delay would tick every 100ms in periodic mode.
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 0, trigger: .manual), url: server.baseURL)

        try await withStarted(pipeline) {
            await pipeline.log(makeTestEvent("m1"))
            try? await Task.sleep(for: .milliseconds(300))
            #expect(server.uploadCount == 0)
            try await pipeline.trigger()
            #expect(server.events.map(\.decisionID) == ["m1"])

            await pipeline.log(makeTestEvent("m2"))
            await pipeline.stop()
        }
        #expect(server.uploadCount == 1)
        #expect(pipeline.currentBuffer?.count == 1)
    }

    @Test(
        "a trigger skips a retry backoff wait, and its success ends the wait, so the loop uploads again at once",
        .timeLimit(.minutes(1)))
    func testTriggerEndsBackoff() async throws {
        let offline = HeldClientConfig(released: true)
        // The failed upload backs off for a minute.
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60, trigger: .immediate), httpClientConfig: offline.source,
            gracePeriod: .zero, minRetrySeconds: 60)
        await pipeline.log(makeTestEvent("a"))

        try await withRun(pipeline) {
            try #require(await waitUntil { pipeline.backoffSeconds == 60 })
            // The trigger makes its own attempt during the backoff wait.
            await #expect(throws: RuntimeError.self) { try await pipeline.trigger() }
            #expect(offline.entered == 2)
            // With the buffer empty, the trigger succeeds without a request.
            #expect(takeBufferedIDs(pipeline) == ["a"])
            try await pipeline.trigger()
            #expect(pipeline.backoffSeconds == 0)
            await pipeline.log(makeTestEvent("b"))
            #expect(await waitUntil { offline.entered == 3 })
        }
        #expect(takeBufferedIDs(pipeline) == ["b"])
    }

    @Test("a cancelled trigger stops waiting, and the uploads go on", .timeLimit(.minutes(1)))
    func testCancelledTrigger() async throws {
        let held = HeldClientConfig()
        defer { held.release() }
        // Once released, the loop's failed upload backs off for a minute.
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60), httpClientConfig: held.source, gracePeriod: .zero,
            minRetrySeconds: 60)
        await pipeline.log(makeTestEvent("c0"))

        try await withRun(pipeline) {
            // The provider holds the loop's upload.
            try #require(await waitUntil { held.entered == 1 })
            // Both triggers wait behind the held upload.
            let first = Task { try await pipeline.trigger() }
            let second = Task { try await pipeline.trigger() }
            try #require(await waitUntil { pipeline.queuedUploadCount == 3 })
            second.cancel()
            await #expect(throws: CancellationError.self) { try await second.value }

            held.release()
            await #expect(throws: RuntimeError.self) { try await first.value }
            // The cancelled trigger's upload goes on too.
            await pipeline.uploadsSettled()
            #expect(held.entered == 3)
        }
        #expect(takeBufferedIDs(pipeline) == ["c0"])
    }

    @Test("with no run, a trigger behind another trigger's upload makes its own attempt", .timeLimit(.minutes(1)))
    func testTriggersTakeTurns() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        server.holdResponses()
        server.failUploads([1])
        let pipeline = try makePipeline(try makeDecisionLogsConfig(trigger: .manual), url: server.baseURL)
        await pipeline.log(makeTestEvent("t1"))

        let first = Task { try await pipeline.trigger() }
        try #require(await waitUntil { server.uploadCount == 1 })
        let second = Task { try await pipeline.trigger() }
        try #require(await waitUntil { pipeline.queuedUploadCount == 2 })
        server.releaseResponses()

        await #expect(throws: RuntimeError.self) { try await first.value }
        try await second.value
        #expect(server.uploadedIDs == [["t1"], ["t1"]])
        #expect(server.events.map(\.decisionID) == ["t1"])
    }

    @Test(
        "a trigger queued before a buffer change uploads the old buffer, and one queued after uploads the leftovers",
        .timeLimit(.minutes(1)))
    func testTriggerAcrossBufferChange() async throws {
        let held = HeldClientConfig()
        let pipeline = try makePipeline(try makeDecisionLogsConfig(trigger: .manual), httpClientConfig: held.source)
        await pipeline.log(makeTestEvent("a"))
        defer { held.release() }

        // The provider holds the first trigger's upload of the old buffer.
        let first = Task { try await pipeline.trigger() }
        try #require(await waitUntil { held.entered == 1 })
        try apply(try makeDecisionLogsConfig(bufferSizeLimitEvents: 5, trigger: .manual), to: pipeline)
        let second = Task { try await pipeline.trigger() }
        try #require(await waitUntil { pipeline.queuedUploadCount == 3 })
        held.release()

        // Each upload fails once released: the first trigger's, the migration's,
        // and then the second trigger's, which finds the event in the new buffer.
        await #expect(throws: RuntimeError.self) { try await first.value }
        await #expect(throws: RuntimeError.self) { try await second.value }
        #expect(held.entered == 3)
        #expect(takeBufferedIDs(pipeline) == ["a"])
    }

    @Test("a trigger during the final drain gets its own answer without waiting out the drain", .timeLimit(.minutes(1)))
    func testTriggerDuringDrain() async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        server.setFailing(true)
        let pipeline = try makePipeline(try makeDecisionLogsConfig(delaySeconds: 60), url: server.baseURL)
        await pipeline.log(makeTestEvent("d1"))

        try await withStarted(pipeline) {
            try #require(await waitUntil { server.uploadCount >= 1 })
            let uploads = server.uploadCount
            let stopped = NIOLockedValueBox(false)
            let stopping = Task {
                await pipeline.stop()
                stopped.withLockedValue { $0 = true }
            }
            // At most one more is the loop's, so the final drain has begun.
            try #require(await waitUntil { server.uploadCount >= uploads + 2 })

            let thrown = await #expect(throws: RuntimeError.self) { try await pipeline.trigger() }
            #expect(thrown?.code == .decisionLogUploadError)
            #expect(!stopped.withLockedValue { $0 })

            server.setFailing(false)
            await stopping.value
        }
        #expect(server.events.map(\.decisionID) == ["d1"])
    }
}

// MARK: - Reconfigure

@Suite("DecisionLogPipeline reconfigure")
struct DecisionLogPipelineReconfigureTests {
    @Test("a new buffer takes the old buffer's leftovers ahead of newer events")
    func testLeftoversGoFirst() async throws {
        // The old buffer's final upload fails, so both events are left over.
        let pipeline = try makePipeline(try makeDecisionLogsConfig(trigger: .manual))
        await pipeline.log(makeTestEvent("a"))
        await pipeline.log(makeTestEvent("b"))
        let old = try #require(pipeline.currentBuffer)

        try apply(try makeDecisionLogsConfig(bufferSizeLimitEvents: 100, trigger: .manual), to: pipeline)
        await pipeline.log(makeTestEvent("n0"))
        await pipeline.uploadsSettled()
        await pipeline.log(makeTestEvent("late"))

        #expect(pipeline.currentBuffer !== old)
        #expect(old.isEmpty)
        #expect(takeBufferedIDs(pipeline) == ["a", "b", "n0", "late"])
    }

    @Test("a migration keeps the newest events that fit the new limits, across buffer types")
    func testMigrationLimits() async throws {
        let pipeline = try makePipeline(try makeDecisionLogsConfig(bufferSizeLimitEvents: 10, trigger: .manual))
        for i in 0..<5 { await pipeline.log(makeTestEvent("e\(i)")) }

        try apply(try makeDecisionLogsConfig(bufferSizeLimitEvents: 2, trigger: .manual), to: pipeline)
        await pipeline.uploadsSettled()
        #expect(pipeline.currentBuffer?.count == 2)
        #expect(pipeline.currentBuffer?.droppedCount == 3)

        try apply(try makeDecisionLogsConfig(bufferType: sizeBufferType, trigger: .manual), to: pipeline)
        await pipeline.uploadsSettled()
        #expect(takeBufferedIDs(pipeline) == ["e3", "e4"])
    }

    @Test("a new upload service gets what the old one's final upload didn't take", .timeLimit(.minutes(1)))
    func testFinalUploadThenMigrate() async throws {
        let first = try await TestLogIngestServer.start()
        let second = try await TestLogIngestServer.start()
        defer {
            Task {
                try? await first.shutdown()
                try? await second.shutdown()
            }
        }
        // The final upload's second chunk fails.
        first.failUploads([2])
        let events = (0..<4).map { makeTestEvent("f\($0)") }
        let dl = try makeDecisionLogsConfig(uploadSizeLimitBytes: try twoPerChunkLimit(events), trigger: .manual)
        let pipeline = try makePipeline(dl, url: first.baseURL)
        for event in events { await pipeline.log(event) }

        try apply(dl, url: second.baseURL, to: pipeline)
        await pipeline.log(makeTestEvent("new"))
        await pipeline.uploadsSettled()
        #expect(first.events.map(\.decisionID) == ["f0", "f1"])

        try await pipeline.trigger()
        #expect(second.events.map(\.decisionID) == ["f2", "f3", "new"])
        #expect(first.uploadCount == 2)
    }

    enum Waiter: CaseIterable, Sendable {
        case stop, trigger, runningTrigger
    }

    @Test(
        "a stop or a trigger waits for a migration in flight, so its leftovers go up",
        .timeLimit(.minutes(1)), arguments: Waiter.allCases)
    func testWaitsForMigration(waiter: Waiter) async throws {
        // The old service holds its responses and fails the migration's upload.
        let slow = try await TestLogIngestServer.start()
        let fast = try await TestLogIngestServer.start()
        defer {
            Task {
                try? await slow.shutdown()
                try? await fast.shutdown()
            }
        }
        slow.holdResponses()
        slow.failUploads([1])
        // Manual mode would skip the stop's final drain.
        let dl = try makeDecisionLogsConfig(delaySeconds: 60, trigger: waiter == .stop ? .periodic : .manual)
        let pipeline = try makePipeline(dl, url: slow.baseURL)
        await pipeline.log(makeTestEvent("a"))
        await pipeline.log(makeTestEvent("b"))

        try apply(dl, url: fast.baseURL, to: pipeline)
        try #require(await waitUntil { slow.uploadCount == 1 })
        switch waiter {
        case .stop:
            try await withStarted(pipeline) {
                let stopping = Task { await pipeline.stop() }
                try #require(await waitUntil { !pipeline.isRunning })
                slow.releaseResponses()
                await stopping.value
            }
        case .trigger, .runningTrigger:
            try await withRun(pipeline, if: waiter == .runningTrigger) {
                async let triggered: Void = pipeline.trigger()
                // The trigger queues behind the migration.
                try #require(await waitUntil { pipeline.queuedUploadCount == 2 })
                slow.releaseResponses()
                try await triggered
            }
        }

        #expect(fast.events.map(\.decisionID) == ["a", "b"])
        #expect(pipeline.currentBuffer?.isEmpty == true)
    }

    @Test(
        "a migration cancels its upload of the old buffer at its time limit with a warning, and moves the leftovers",
        .timeLimit(.minutes(1)))
    func testMigrationUploadLimit() async throws {
        let held = HeldClientConfig()
        let capture = CapturingLogHandler()
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(trigger: .manual), httpClientConfig: held.source,
            migrationUploadLimit: .milliseconds(200), capture: capture)
        await pipeline.log(makeTestEvent("a"))
        defer { held.release() }

        // The provider holds the migration's upload past its time limit.
        try apply(try makeDecisionLogsConfig(bufferSizeLimitEvents: 5, trigger: .manual), to: pipeline)
        let start = ContinuousClock.now
        await pipeline.uploadsSettled()

        #expect(ContinuousClock.now - start < .seconds(5))
        #expect(held.entered == 1)
        #expect(takeBufferedIDs(pipeline) == ["a"])
        #expect(capture.messages(atLeast: .warning).contains { $0.contains("hit its time limit: 1 event(s) left") })
    }

    @Test(
        "a migration to disabled uploads puts its leftovers in the buffer of uploads re-enabled meanwhile",
        .timeLimit(.minutes(1)))
    func testLeftoversReachReenabledBuffer() async throws {
        let held = HeldClientConfig()
        let pipeline = OPA.DecisionLogPipeline(
            plugins: [:], httpClientConfig: held.source, httpClientCache: nil, logger: Logger(label: "test.pipeline"))
        let dl = try makeDecisionLogsConfig(trigger: .manual)
        try apply(dl, to: pipeline)
        await pipeline.log(makeTestEvent("a"))
        await pipeline.log(makeTestEvent("b"))

        // Disabling starts a migration, whose final upload the provider holds.
        try apply(nil, to: pipeline)
        try #require(await waitUntil { held.entered == 1 })
        try apply(dl, to: pipeline)
        let reenabled = try #require(pipeline.currentBuffer)
        held.release()
        await pipeline.uploadsSettled()

        #expect(pipeline.currentBuffer === reenabled)
        #expect(takeBufferedIDs(pipeline) == ["a", "b"])
    }

    @Test("logs racing reconfigures land in the buffers exactly once")
    func testLogRacingReconfigure() async throws {
        let producers = 8
        let perProducer = 50
        let total = producers * perProducer
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(bufferSizeLimitEvents: Int64(total), trigger: .manual))

        await withTaskGroup(of: Void.self) { group in
            for p in 0..<producers {
                group.addTask {
                    for i in 0..<perProducer { await pipeline.log(makeTestEvent("p\(p)-\(i)")) }
                }
            }
            group.addTask {
                // Each change of limit replaces the buffer.
                for extra in 1...4 {
                    while (pipeline.currentBuffer?.count ?? 0) < total * extra / 8 { await Task.yield() }
                    try? apply(
                        try makeDecisionLogsConfig(bufferSizeLimitEvents: Int64(total + extra), trigger: .manual),
                        to: pipeline)
                }
            }
        }
        await pipeline.uploadsSettled()

        let ids = takeBufferedIDs(pipeline)
        #expect(ids.count == total)
        #expect(Set(ids).count == total)
    }

    enum Change: CaseIterable, Sendable {
        case none, delays, trigger, console, plugin, limit, service
    }

    @Test("a reconfigure keeps the buffer unless its policy or upload service changes", arguments: Change.allCases)
    func testBufferKept(change: Change) async throws {
        let base = try makeDecisionLogsConfig(trigger: .manual)
        let pipeline = try makePipeline(base, plugins: ["rec": RecordingDecisionLogger()])
        let buffer = try #require(pipeline.currentBuffer)

        var url = unreachableURL
        let next: OPA.DecisionLogsConfig
        switch change {
        case .none: next = base
        case .delays: next = try makeDecisionLogsConfig(delaySeconds: 5, trigger: .manual)
        case .trigger: next = try makeDecisionLogsConfig(trigger: .periodic)
        case .console: next = try makeDecisionLogsConfig(consoleLogs: true, trigger: .manual)
        case .plugin: next = try makeDecisionLogsConfig(plugin: "rec", trigger: .manual)
        case .limit: next = try makeDecisionLogsConfig(bufferSizeLimitEvents: 5, trigger: .manual)
        case .service:
            next = base
            url = "http://127.0.0.1:2/"
        }
        try apply(next, url: url, to: pipeline)

        let replaced = change == .limit || change == .service
        #expect((pipeline.currentBuffer !== buffer) == replaced)
        #expect(pipeline.retainedServices == ["svc"])
    }

    @Test("a config the pipeline can't apply fails to stage and changes nothing")
    func testFailedStage() async throws {
        let dl = try makeDecisionLogsConfig(trigger: .manual)
        let pipeline = try makePipeline(dl)
        let buffer = try #require(pipeline.currentBuffer)

        #expect(throws: DecisionLogsConfigError.self) {
            try apply(try makeDecisionLogsConfig(plugin: "missing", trigger: .manual), to: pipeline)
        }
        // An unsupported credential type fails the uploader's build.
        let service = try OPA.ServiceConfig(url: URL(string: "http://127.0.0.1:2/")!, credentials: .custom("x"))
        #expect(throws: RuntimeError.self) { _ = try pipeline.stageConfig(dl, services: ["svc": service]) }
        #expect(pipeline.currentBuffer === buffer)
    }

    @Test("each event goes to the console, the upload buffer and the plugin sink")
    func testAllSinks() async throws {
        let recorder = RecordingDecisionLogger()
        let capture = CapturingLogHandler()
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(plugin: "rec", consoleLogs: true, trigger: .manual),
            plugins: ["rec": recorder], capture: capture)

        await pipeline.log(makeTestEvent("x"))

        #expect(recorder.ids == ["x"])
        #expect(takeBufferedIDs(pipeline) == ["x"])
        #expect(capture.messages(atLeast: .info).contains { $0.contains(#""decision_id":"x""#) })
    }

    @Test(
        "a change to no upload service drops the leftovers with a warning giving the count, and a plugin sink doesn't get them",
        arguments: [false, true])
    func testNoBufferDropsLeftovers(toPlugin: Bool) async throws {
        let capture = CapturingLogHandler()
        let recorder = RecordingDecisionLogger()
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(trigger: .manual), plugins: ["rec": recorder], capture: capture)
        for i in 0..<3 { await pipeline.log(makeTestEvent("d\(i)")) }

        try apply(toPlugin ? try makeDecisionLogsConfig(plugin: "rec", service: "") : nil, to: pipeline)
        await pipeline.uploadsSettled()

        #expect(
            capture.messages(atLeast: .warning).contains { $0.contains("dropped 3 buffered decision log event(s)") })
        #expect(recorder.ids.isEmpty)
        #expect(pipeline.currentBuffer == nil)
        #expect(pipeline.retainedServices.isEmpty)
    }

    @Test("a change to a new buffer cuts a retry backoff wait short", .timeLimit(.minutes(1)))
    func testNewBufferCutsBackoff() async throws {
        let offline = HeldClientConfig(released: true)
        // The failed upload backs off for a minute.
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60), httpClientConfig: offline.source, gracePeriod: .zero,
            minRetrySeconds: 60)
        await pipeline.log(makeTestEvent("a"))

        try await withRun(pipeline) {
            try #require(await waitUntil { pipeline.backoffSeconds == 60 })
            try apply(try makeDecisionLogsConfig(bufferSizeLimitEvents: 5, delaySeconds: 60), to: pipeline)
            // The migration's upload fails, and then the loop uploads the new buffer.
            #expect(await waitUntil { offline.entered == 3 })
        }
        #expect(takeBufferedIDs(pipeline) == ["a"])
    }

    @Test(
        "the replaced upload service stays retained until the uploads queued before its migration finish",
        .timeLimit(.minutes(1)))
    func testRetainedUntilMigrationStarts() async throws {
        // The provider holds each upload until the test opens its gate, and then fails it.
        let gate = NIOLockedValueBox((entered: 0, opened: 0))
        let source: OPA.HTTPClientConfigSource = .configuration { _ in
            let call = gate.withLockedValue { gate in
                gate.entered += 1
                return gate.entered
            }
            while gate.withLockedValue({ $0.opened < call }) { try await Task.sleep(for: .milliseconds(10)) }
            throw OfflineError()
        }
        func open() { gate.withLockedValue { $0.opened += 1 } }
        let pipeline = OPA.DecisionLogPipeline(
            plugins: [:], httpClientConfig: source, httpClientCache: nil, logger: Logger(label: "test.pipeline"))
        let service = try makeServiceConfig(url: unreachableURL)
        let services = ["a": service, "b": service]
        func apply(_ name: String) throws {
            let staged = try pipeline.stageConfig(
                try makeDecisionLogsConfig(service: name, trigger: .manual), services: services)
            pipeline.commitConfig(staged) { _ in }
        }
        try apply("a")
        await pipeline.log(makeTestEvent("e"))
        defer { gate.withLockedValue { $0.opened = .max } }

        try await withRun(pipeline) {
            // A running trigger's upload draws pooled clients for `a`.
            let trigger = Task { try await pipeline.trigger() }
            try #require(await waitUntil { gate.withLockedValue { $0.entered } == 1 })
            try apply("b")
            #expect(pipeline.retainedServices == ["a", "b"])

            // Once the trigger's upload ends, the migration's upload to `a` starts.
            open()
            try #require(await waitUntil { gate.withLockedValue { $0.entered } == 2 })
            #expect(pipeline.retainedServices == ["b"])
            open()
            await #expect(throws: RuntimeError.self) { try await trigger.value }
            await pipeline.uploadsSettled()
        }
        #expect(pipeline.retainedServices == ["b"])
        #expect(takeBufferedIDs(pipeline) == ["e"])
    }

    @Test("an upload service that names no defined service warns, and uploads nothing")
    func testUndefinedServiceWarns() async throws {
        let capture = CapturingLogHandler()
        let dl = try makeDecisionLogsConfig(plugin: "rec", service: "typo")
        let pipeline = try makePipeline(dl, plugins: ["rec": RecordingDecisionLogger()], capture: capture)
        // An unchanged config doesn't warn again.
        try apply(dl, to: pipeline)

        #expect(pipeline.currentBuffer == nil)
        #expect(capture.messages(atLeast: .warning).filter { $0.contains("decision_logs.service typo") }.count == 1)
    }
}

// MARK: - Final drain

@Suite("DecisionLogPipeline final drain")
struct DecisionLogPipelineFinalDrainTests {
    /// A pipeline holding one event, whose timer never fires during a test.
    private static func makeDrainPipeline(
        url: String,
        httpClientConfig: OPA.HTTPClientConfigSource? = nil,
        gracePeriod: Duration = .seconds(10),
        capture: CapturingLogHandler = CapturingLogHandler()
    ) async throws -> OPA.DecisionLogPipeline {
        let pipeline = try makePipeline(
            try makeDecisionLogsConfig(delaySeconds: 60), url: url, httpClientConfig: httpClientConfig,
            gracePeriod: gracePeriod, capture: capture)
        await pipeline.log(makeTestEvent("a"))
        return pipeline
    }

    /// Starts `pipeline` and stops it at once. The loop may make the first
    /// upload before it stops, and the final drain makes the rest.
    private static func drain(_ pipeline: OPA.DecisionLogPipeline) async {
        pipeline.start()
        await pipeline.stop()
    }

    @Test(
        "an event accepted during the final drain goes up in a later attempt, after a failed or a successful one",
        .timeLimit(.minutes(1)), arguments: [true, false])
    func testLaterAttemptTakesNewEvents(firstFails: Bool) async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        if firstFails { server.setFailing(true) } else { server.holdResponses() }
        let capture = CapturingLogHandler()
        let pipeline = try await Self.makeDrainPipeline(url: server.baseURL, capture: capture)

        async let drained: Void = Self.drain(pipeline)
        try #require(await waitUntil { server.uploadCount >= 1 })
        // Accepted during the drain, so only a later attempt can carry it.
        await pipeline.log(makeTestEvent("b"))
        if firstFails { server.setFailing(false) } else { server.releaseResponses() }
        await drained

        // Each event goes up once, within the grace period.
        #expect(server.events.map(\.decisionID) == ["a", "b"])
        #expect(!capture.messages(atLeast: .warning).contains { $0.contains("grace period") })
    }

    /// The upload counts don't depend on how many retries fit in the grace period.
    enum Stall: CaseIterable, Sendable {
        case stalledServer, failingServer, hungProvider

        var expectedUploads: ClosedRange<Int> {
            switch self {
            case .stalledServer: 1...1
            case .failingServer: 1...Int.max
            case .hungProvider: 0...0
            }
        }
    }

    @Test(
        "a stop gives up at the grace period, keeping the unsent event buffered",
        .timeLimit(.minutes(1)), arguments: Stall.allCases)
    func testGivesUpAtGracePeriod(stall: Stall) async throws {
        let server = try await TestLogIngestServer.start()
        defer { Task { try? await server.shutdown() } }
        var httpClientConfig: OPA.HTTPClientConfigSource? = nil
        switch stall {
        case .stalledServer:
            server.setResponseDelay(.seconds(60))
        case .failingServer:
            server.setFailing(true)
        case .hungProvider:
            // Awaiting a detached task's value doesn't forward cancellation.
            httpClientConfig = .configuration { _ in
                await Task.detached { try? await Task.sleep(for: .seconds(10)) }.value
                return HTTPClient.Configuration()
            }
        }
        let capture = CapturingLogHandler()
        let gracePeriod: Duration = .milliseconds(300)
        let pipeline = try await Self.makeDrainPipeline(
            url: server.baseURL, httpClientConfig: httpClientConfig, gracePeriod: gracePeriod, capture: capture)

        let start = ContinuousClock.now
        await Self.drain(pipeline)
        let elapsed = ContinuousClock.now - start

        #expect(elapsed >= gracePeriod && elapsed < gracePeriod + .seconds(2), "took \(elapsed)")
        #expect(stall.expectedUploads.contains(server.uploadCount), "got \(server.uploadCount) uploads")
        // The cancelled upload puts its event back.
        #expect(pipeline.currentBuffer?.count == 1)
        let gaveUp = "grace period ended with 1 event(s) buffered"
        #expect(capture.messages(atLeast: .warning).contains { $0.contains(gaveUp) })
    }
}
