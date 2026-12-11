import Foundation
import Logging
import Rego
import Testing

@testable import Runtime

/// Takes the buffered events out of `buffer` and returns their IDs.
func takeIDs(_ buffer: OPA.DecisionLogBuffer) -> [String] {
    buffer.events(in: buffer.takeBatch()).map(\.decisionID)
}

/// Events carried over from a buffer that didn't measure them.
private func carried(_ events: [OPA.DecisionLogEvent]) -> OPA.DecisionLogBuffer.Batch {
    OPA.DecisionLogBuffer.Batch(events.map { OPA.DecisionLogBuffer.StoredEvent(event: $0, bytes: 0) })
}

// MARK: - Event policy (count-bounded)

@Suite("DecisionLogBuffer (event policy)")
struct DecisionLogBufferEventTests {
    private func makeBuffer(maxEvents: Int) -> OPA.DecisionLogBuffer {
        OPA.DecisionLogBuffer(policy: .event(maxEvents: maxEvents), logger: Logger(label: "test.eventbuffer"))
    }

    @Test("appends in FIFO order and drains empty")
    func testFIFO() {
        let buffer = makeBuffer(maxEvents: 8)
        for i in 0..<4 { _ = buffer.append(makeTestEvent("e\(i)")) }

        #expect(buffer.count == 4)
        #expect(!buffer.isEmpty)
        #expect(takeIDs(buffer) == ["e0", "e1", "e2", "e3"])
        #expect(buffer.isEmpty)
        #expect(buffer.count == 0)
        #expect(buffer.takeBatch().isEmpty)
    }

    @Test("evicts the oldest event once at the limit")
    func testOverflowDropsOldest() {
        let buffer = makeBuffer(maxEvents: 3)
        for i in 0..<10 { _ = buffer.append(makeTestEvent("e\(i)")) }

        #expect(buffer.count == 3)
        #expect(buffer.droppedCount == 7)
        #expect(takeIDs(buffer) == ["e7", "e8", "e9"])
    }

    @Test("prepend admits carried events ahead of newer ones, evicting the oldest on overflow")
    func testPrepend() {
        let buffer = makeBuffer(maxEvents: 4)
        _ = buffer.append(makeTestEvent("new0"))

        let events = (0..<5).map { makeTestEvent("c\($0)") }
        buffer.prepend(carried(events))

        #expect(buffer.count == 4)
        #expect(buffer.droppedCount == 2)
        #expect(takeIDs(buffer) == ["c2", "c3", "c4", "new0"])
    }

    @Test("retire takes everything and refuses later events")
    func testRetire() {
        let buffer = makeBuffer(maxEvents: 8)
        for i in 0..<3 { _ = buffer.append(makeTestEvent("e\(i)")) }

        #expect(buffer.retire().map(\.event.decisionID) == ["e0", "e1", "e2"])
        #expect(buffer.append(makeTestEvent("late")) == .retired)
        #expect(buffer.isEmpty)
        #expect(buffer.droppedCount == 0)
    }

    @Test("restore re-admits a failed batch ahead of newer events, dropping the newest on overflow")
    func testRestore() {
        let buffer = makeBuffer(maxEvents: 4)
        for i in 0..<3 { _ = buffer.append(makeTestEvent("old\(i)")) }
        let batch = buffer.takeBatch()
        // Newer events arrive while the upload is in flight.
        for i in 0..<3 { _ = buffer.append(makeTestEvent("new\(i)")) }

        buffer.restore(batch)

        #expect(buffer.count == 4)
        #expect(buffer.droppedCount == 2)
        #expect(takeIDs(buffer) == ["old0", "old1", "old2", "new0"])
    }

    @Test("sustained overflow stays fast", .timeLimit(.minutes(1)))
    func testSustainedOverflowThroughput() {
        // With an Array-backed buffer this is O(n^2): 200k appends each
        // memmoving a full 10k-event buffer. A Deque keeps it O(1) per append.
        let buffer = makeBuffer(maxEvents: 10_000)
        for i in 0..<200_000 { _ = buffer.append(makeTestEvent("e\(i)")) }

        #expect(buffer.count == 10_000)
        #expect(buffer.droppedCount == 190_000)
    }

    @Test("concurrent producers all land in the buffer")
    func testConcurrentProducers() async {
        let producers = 8
        let perProducer = 500
        let buffer = makeBuffer(maxEvents: producers * perProducer)

        await withTaskGroup(of: Void.self) { group in
            for p in 0..<producers {
                group.addTask {
                    for i in 0..<perProducer {
                        _ = buffer.append(makeTestEvent("p\(p)-\(i)"))
                    }
                }
            }
        }

        #expect(buffer.count == producers * perProducer)
        #expect(buffer.droppedCount == 0)

        // Every producer's events keep their relative order.
        let drained = takeIDs(buffer)
        for p in 0..<producers {
            let mine = drained.filter { $0.hasPrefix("p\(p)-") }
            #expect(mine == (0..<perProducer).map { "p\(p)-\($0)" })
        }
    }
}

// MARK: - Size policy (byte-bounded)

@Suite("DecisionLogBuffer (size policy)")
struct DecisionLogBufferSizeTests {
    private func makeBuffer(maxBytes: Int64, ratePerSecond: Double? = nil) -> OPA.DecisionLogBuffer {
        OPA.DecisionLogBuffer(
            policy: .size(maxBytes: maxBytes, maxDecisionsPerSecond: ratePerSecond),
            logger: Logger(label: "test.sizebuffer"))
    }

    /// Measured size of a single test event, per the buffer's own accounting.
    /// Note that this varies with the decision ID's length, so tests that size a
    /// limit in multiples of it should probe with an equal-width ID.
    private func eventSize(_ event: OPA.DecisionLogEvent) -> Int {
        let probe = makeBuffer(maxBytes: 1 << 30)
        _ = probe.append(event)
        return probe.bufferedBytes
    }

    @Test("unlimited buffer never measures or evicts")
    func testUnlimited() {
        let buffer = makeBuffer(maxBytes: 0)
        for i in 0..<100 { _ = buffer.append(makeTestEvent("u\(i)")) }

        #expect(buffer.count == 100)
        #expect(buffer.droppedCount == 0)
        // Nothing is serialized when the limit is unlimited, so there is no
        // byte total to report.
        #expect(buffer.bufferedBytes == 0)
    }

    @Test("evicts oldest events to stay within buffer_size_limit_bytes")
    func testByteLimitEvictsOldest() {
        let unit = eventSize(makeTestEvent("x0"))
        #expect(unit > 0)

        // Room for three events, but not four.
        let buffer = makeBuffer(maxBytes: Int64(unit * 3))
        for i in 0..<10 { _ = buffer.append(makeTestEvent("b\(i)")) }

        #expect(buffer.count == 3)
        #expect(buffer.droppedCount == 7)
        #expect(buffer.bufferedBytes <= unit * 3)
        #expect(takeIDs(buffer) == ["b7", "b8", "b9"])
    }

    @Test("an event larger than the whole limit is still buffered")
    func testOversizedEventKept() {
        let buffer = makeBuffer(maxBytes: 1)
        _ = buffer.append(makeTestEvent("big"))

        #expect(buffer.count == 1)
        #expect(buffer.droppedCount == 0)
    }

    /// `sent` events were accepted by a partial upload, so only the rest are restored.
    @Test(
        "takeBatch resets the byte total, and restore adds back the bytes of what it restores",
        arguments: [(0, ["r0", "r1", "r2"]), (2, ["r2"])])
    func testByteAccountingRoundTrip(sent: Int, restored: [String]) {
        let unit = eventSize(makeTestEvent("x0"))
        let buffer = makeBuffer(maxBytes: Int64(unit * 10))
        for i in 0..<3 { _ = buffer.append(makeTestEvent("r\(i)")) }
        let before = buffer.bufferedBytes

        let batch = buffer.takeBatch()
        #expect(buffer.bufferedBytes == 0)

        buffer.restore(OPA.DecisionLogBuffer.Batch(batch.dropFirst(sent)))
        #expect(buffer.bufferedBytes == before - batch.prefix(sent).reduce(0) { $0 + eventSize($1.event) })
        #expect(buffer.count == restored.count)
        #expect(takeIDs(buffer) == restored)
    }

    @Test("restore re-admits ahead of newer events and drops the newest on overflow")
    func testRestoreOverflow() {
        // Probe with an equal-width decision ID so three events fit exactly.
        let unit = eventSize(makeTestEvent("old0"))
        let buffer = makeBuffer(maxBytes: Int64(unit * 3))
        for i in 0..<3 { _ = buffer.append(makeTestEvent("old\(i)")) }
        let batch = buffer.takeBatch()
        for i in 0..<3 { _ = buffer.append(makeTestEvent("new\(i)")) }

        buffer.restore(batch)

        #expect(buffer.count == 3)
        #expect(takeIDs(buffer) == ["old0", "old1", "old2"])
    }

    @Test("prepend measures carried events and evicts the oldest past the byte limit")
    func testPrependByteLimit() {
        // Equal-width IDs, so each event is exactly one unit.
        let unit = eventSize(makeTestEvent("c0"))
        let buffer = makeBuffer(maxBytes: Int64(unit * 3))
        _ = buffer.append(makeTestEvent("n0"))

        buffer.prepend(carried((0..<3).map { makeTestEvent("c\($0)") }))

        #expect(buffer.bufferedBytes == unit * 3)
        #expect(buffer.droppedCount == 1)
        #expect(takeIDs(buffer) == ["c1", "c2", "n0"])
        #expect(buffer.bufferedBytes == 0)
    }

    @Test("prepend keeps the sizes a measuring buffer recorded")
    func testPrependKeepsSizes() {
        let unit = eventSize(makeTestEvent("c0"))
        let buffer = makeBuffer(maxBytes: Int64(unit * 10))
        let measured = OPA.DecisionLogBuffer.StoredEvent(event: makeTestEvent("c0"), bytes: unit + 1)

        buffer.prepend([measured])

        #expect(buffer.bufferedBytes == unit + 1)
    }

    @Test("prepend bypasses the rate limiter")
    func testPrependBypassesRateLimit() {
        // A rate of 1/sec would reject all but the first event on ingest, but
        // carried events were already admitted by the retired buffer.
        let buffer = makeBuffer(maxBytes: 0, ratePerSecond: 1)
        #expect(buffer.append(makeTestEvent("new0")) == .accepted)
        buffer.prepend(carried((0..<5).map { makeTestEvent("c\($0)") }))

        #expect(buffer.count == 6)
        #expect(buffer.droppedCount == 0)
        #expect(takeIDs(buffer) == ["c0", "c1", "c2", "c3", "c4", "new0"])
    }

    @Test("a sub-1 rate still admits events rather than dropping everything")
    func testFractionalRateAdmits() {
        // Token-bucket capacity is max(rate, 1), so a rate below 1 can still
        // accumulate a whole token. Capping capacity at `rate` (0.5) would keep
        // tokens under the acceptance threshold and drop every event forever.
        let buffer = makeBuffer(maxBytes: 0, ratePerSecond: 0.5)
        #expect(buffer.append(makeTestEvent("r0")) == .accepted)
        #expect(buffer.count == 1)
        #expect(buffer.droppedCount == 0)
    }
}
