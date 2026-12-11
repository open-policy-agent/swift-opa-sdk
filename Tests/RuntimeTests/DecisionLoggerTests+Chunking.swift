import AST
import Config
import Foundation
import NIOConcurrencyHelpers
import Rego
import SWCompression
import Testing

@testable import Runtime

// MARK: - Workload

/// A seeded generator, so the workloads are the same on every run.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// Builds decision log events from several rules with distinct output shapes.
/// Rules are sampled per event with Zipf-like weights, and hot rules include
/// both tiny and large outputs. Values are random, so events compress more
/// like real traffic than like repeated templates.
struct ChunkingWorkload {
    var rng: SplitMix64
    /// Divides the length of every list, for smaller events under a smaller limit.
    var scale: Int

    init(seed: UInt64, scale: Int = 1) {
        rng = SplitMix64(state: seed)
        self.scale = scale
    }

    private static let hexDigits = Array("0123456789abcdef".utf8)
    private static let letters = Array("abcdefghijklmnopqrstuvwxyz".utf8)

    mutating func int(_ range: ClosedRange<Int>) -> Int { Int.random(in: range, using: &rng) }
    mutating func number(_ range: ClosedRange<Int>) -> AST.RegoValue { .number(RegoNumber(value: int(range))) }
    mutating func length(_ range: ClosedRange<Int>) -> Int {
        int((range.lowerBound / scale)...(range.upperBound / scale))
    }

    mutating func hex(_ bytes: Int) -> String {
        var out: [UInt8] = []
        out.reserveCapacity(bytes * 2)
        for _ in 0..<bytes {
            let b = Int(UInt8.random(in: 0...255, using: &rng))
            out.append(Self.hexDigits[b >> 4])
            out.append(Self.hexDigits[b & 15])
        }
        return String(decoding: out, as: UTF8.self)
    }

    mutating func word() -> String {
        String(decoding: (0..<int(3...10)).map { _ in Self.letters[int(0...25)] }, as: UTF8.self)
    }

    mutating func user() -> String { "\(word()).\(word())\(int(0...9999))" }

    mutating func input(heavy: Bool) -> AST.RegoValue {
        var o: [AST.RegoValue: AST.RegoValue] = [
            "method": .string(["GET", "GET", "POST", "PUT", "DELETE"][int(0...4)]),
            "path": .string("/api/v\(int(1...3))/\(word())/\(int(0...999_999))"),
            "user": .string(user()),
            "client_ip": .string("\(int(1...223)).\(int(0...255)).\(int(0...255)).\(int(0...255))"),
            "request_id": .string(hex(16)),
        ]
        if heavy {
            o["headers"] = [
                "authorization": .string("Bearer " + hex(int(60...160))),
                "user-agent": .string("\(word())/\(int(1...20)).\(int(0...99)) (\(word()))"),
                "traceparent": .string("00-\(hex(16))-\(hex(8))-01"),
                "x-\(word())": .string(word()),
            ]
        }
        return .object(o)
    }

    /// Rule paths with their weights out of 100.
    static let rules: [(path: String, weight: Int)] = [
        ("authz/allow", 50), ("authz/filter", 18), ("authz/decision", 10), ("rbac/role_bindings", 8),
        ("quota/check", 8), ("audit/report", 3), ("data/user_profile", 3),
    ]

    mutating func event(_ id: Int) -> OPA.DecisionLogEvent {
        var pick = int(0...99)
        var rule = 0
        while pick >= Self.rules[rule].weight {
            pick -= Self.rules[rule].weight
            rule += 1
        }
        let result: AST.RegoValue
        var heavy = false
        switch rule {
        case 0:
            result = .boolean(int(0...9) != 0)
            heavy = int(0...2) == 0
        case 1:
            result = .array(
                (0..<length(20...120)).map { _ in
                    [
                        "id": .string(hex(16)), "name": .string("\(word()) \(word())"), "owner": .string(user()),
                        "score": number(0...10_000), "tags": .array((0..<int(1...4)).map { _ in .string(word()) }),
                        "created": number(1_700_000_000...1_770_000_000),
                    ]
                })
            heavy = true
        case 2:
            result = [
                "allow": .boolean(int(0...3) != 0), "ttl_s": number(0...3600),
                "reasons": .array(
                    (0..<int(0...3)).map { _ in .string((0..<int(4...10)).map { _ in word() }.joined(separator: " ")) }),
            ]
            heavy = true
        case 3:
            result = .array((0..<length(0...200)).map { _ in .string("role:\(word())-\(word()):\(int(0...99_999))") })
        case 4:
            let limit = 100 * int(1...100)
            result = ["allow": true, "remaining": number(0...limit), "limit": .number(RegoNumber(value: limit))]
        case 5:
            result = .array(
                (0..<length(100...300)).map { _ in
                    [number(1_764_000_000...1_765_000_000), .string(user()), .string(word()), number(0...99_999)]
                })
        default:
            var attrs: [AST.RegoValue: AST.RegoValue] = [:]
            for _ in 0..<length(20...40) {
                attrs[.string(word())] = int(0...1) == 0 ? .string(hex(8)) : number(0...999_999)
            }
            result = ["user": .string(user()), "attributes": .object(attrs)]
        }
        return OPA.DecisionLogEvent(
            labels: ["id": "4b1e6c1a", "version": "1.11.0"], decisionID: hex(16), path: Self.rules[rule].path,
            input: input(heavy: heavy), result: result,
            timestamp: Date(timeIntervalSince1970: 1_764_000_000 + Double(id) * 0.001),
            bundles: ["authz": .init(revision: "7f3e9a1c")])
    }

    static func events(_ count: Int, seed: UInt64, scale: Int = 1) -> [OPA.DecisionLogEvent] {
        var workload = ChunkingWorkload(seed: seed, scale: scale)
        return (0..<count).map { workload.event($0) }
    }

    /// An event with no input or result, about 100 bytes.
    static func tiny(_ id: String) -> OPA.DecisionLogEvent {
        OPA.DecisionLogEvent(decisionID: id, timestamp: Date(timeIntervalSince1970: 0))
    }

    /// An event carrying `bytes` of random hex, which compresses poorly.
    mutating func huge(_ id: String, bytes: Int) -> OPA.DecisionLogEvent {
        OPA.DecisionLogEvent(
            decisionID: id, input: ["blob": .string(hex(bytes / 2))], timestamp: Date(timeIntervalSince1970: 0))
    }
}

// MARK: - Packing

/// Packing holds a thread while it compresses, so we run one test at a time
/// to leave the other suites' threads free.
@Suite("Decision log chunk packing", .serialized)
struct DecisionLogChunkingTests {
    typealias Packer = OPA.DecisionLogUploader.ChunkPacker
    typealias Estimator = OPA.DecisionLogUploader.ChunkSizeEstimator

    /// A quarter of the default limit, for less compression time. A workload at
    /// scale 4 keeps about as many events per chunk under it as the full
    /// workload does under the default limit.
    static let limit = 8 * 1024

    /// Counts what a packer compresses.
    final class Meter: @unchecked Sendable {
        var calls = 0
        var bytes = 0
    }

    static func encode(_ events: [OPA.DecisionLogEvent]) throws -> [(index: Int, encoded: Data)] {
        try events.enumerated().map { ($0.offset, try OPA.DecisionLogEvent.jsonEncoder.encode($0.element)) }
    }

    static func packer(limit: Int = limit, meter: Meter, onCompress: @escaping () -> Void = {}) -> Packer {
        Packer(limit: limit, estimator: NIOLockedValueBox(Estimator())) { json in
            meter.calls += 1
            meter.bytes += json.count
            onCompress()
            return try GzipArchive.archive(data: json)
        }
    }

    /// Expects `chunks` to hold `events` in order, minus `dropped`, each within the limit.
    static func expectRoundTrip(
        _ chunks: [OPA.DecisionLogUploader.Chunk], of events: [OPA.DecisionLogEvent], limit: Int = limit,
        dropped: Set<Int> = []
    ) throws {
        #expect(chunks.allSatisfy { $0.body.count <= limit })
        var ids: [String] = []
        for chunk in chunks {
            let decoded = try JSONDecoder().decode(
                [OPA.DecisionLogEvent].self, from: GzipArchive.unarchive(archive: chunk.body))
            #expect(decoded.map(\.decisionID) == chunk.eventIndices.map { events[$0].decisionID })
            ids += decoded.map(\.decisionID)
        }
        let expected = events.indices.filter { !dropped.contains($0) }.map { events[$0].decisionID }
        #expect(ids == expected)
    }

    @Test(
        "encodeChunks round-trips a mixed workload in order within the limit, dropping an event over the limit on its own"
    )
    func testRoundTrip() throws {
        var workload = ChunkingWorkload(seed: 5)
        var events = ChunkingWorkload.events(80, seed: 7, scale: 4)
        events.insert(workload.huge("oversized", bytes: 24_000), at: 40)
        let chunks = try makeUploader(limit: Int64(Self.limit)).encodeChunks(events)
        #expect(chunks.count > 5)
        try Self.expectRoundTrip(chunks, of: events, dropped: [40])
    }

    @Test("cancelling mid-pack stops before the next compression")
    func testCancellationMidPack() async throws {
        let encoded = try Self.encode(ChunkingWorkload.events(100, seed: 2, scale: 4))
        let meter = Meter()
        let result = await Task {
            let packer = Self.packer(meter: meter) {
                if meter.calls == 3 { withUnsafeCurrentTask { $0?.cancel() } }
            }
            return Result(catching: { try packer.pack(encoded) { _ in } })
        }.value
        #expect(throws: CancellationError.self) { try result.get() }
        #expect(meter.calls == 3)
    }

    @Test("the estimate persists across encodeChunks calls, shared by the uploader's copies")
    func testEstimatorPersists() throws {
        let uploader = try makeUploader(limit: Int64(Self.limit))
        let events = ChunkingWorkload.events(60, seed: 11, scale: 4)
        // A cold estimate assumes no compression, so the first chunk regrows.
        let first = try uploader.encodeChunks(events)
        #expect(first[0].compressions >= 2)
        let ratio = uploader.chunkSizeEstimator.withLockedValue { $0.ratio }
        #expect(ratio < 0.9)

        let second = try uploader.drawingClients(from: nil)
            .encodeChunks(ChunkingWorkload.events(60, seed: 12, scale: 4))
        #expect(second[0].compressions < first[0].compressions)
        let mean = { (chunks: [OPA.DecisionLogUploader.Chunk]) in
            Double(chunks.map(\.compressions).reduce(0, +)) / Double(chunks.count)
        }
        #expect(mean(second) <= mean(first))
    }

    @Test("a warm uploader repacks a retried suffix into the same pairs")
    func testRetryKeepsPairs() throws {
        let events = (0..<6).map { makeTestEvent("p\($0)") }
        let uploader = try makeUploader(limit: try twoPerChunkLimit(events))
        #expect(try uploader.encodeChunks(events).map(\.eventIndices) == [[0, 1], [2, 3], [4, 5]])
        #expect(try uploader.encodeChunks(Array(events[2...])).map(\.eventIndices) == [[0, 1], [2, 3]])
    }

    @Test("the estimator takes its first sample whole, then smooths later ones")
    func testEstimatorSmoothing() {
        var estimator = Estimator()
        #expect(estimator.ratio == 1)
        estimator.observe(compressedBytes: 400, rawBytes: 1000)
        #expect(estimator.ratio == 0.4)
        estimator.observe(compressedBytes: 200, rawBytes: 1000)
        #expect(abs(estimator.ratio - (0.4 + Estimator.smoothing * (0.2 - 0.4))) < 1e-12)
    }
}

/// Returns true when the chunk packing quality tests should run. Set
/// `SWIFT_OPA_CHUNKING_TESTS` to `1` to enable them.
func chunkingQualityTestsEnabled() -> Bool {
    ProcessInfo.processInfo.environment["SWIFT_OPA_CHUNKING_TESTS"] == "1"
}

/// Compares packing against exact packing, which compresses each workload many
/// times over. That costs seconds of CPU in a debug build, so we run these on
/// demand, one at a time.
@Suite("Decision log chunk packing quality", .serialized, .enabled(if: chunkingQualityTestsEnabled()))
struct DecisionLogChunkQualityTests {
    typealias Base = DecisionLogChunkingTests

    /// The raw size of the JSON arrays the events make, one event per array.
    static func rawBytes(_ encoded: [(index: Int, encoded: Data)]) -> Int {
        encoded.reduce(1) { $0 + $1.encoded.count + 1 }
    }

    /// Exact greedy packing, which fills each chunk with as many events as fit.
    /// We double from the previous chunk's count until a count doesn't fit,
    /// then bisect.
    static func exactChunkCount(_ encoded: [(index: Int, encoded: Data)], limit: Int) throws -> Int {
        var start = 0
        func fits(_ count: Int) throws -> Bool {
            var json = Data("[".utf8)
            for (i, e) in encoded[start..<(start + count)].enumerated() {
                if i > 0 { json.append(UInt8(ascii: ",")) }
                json.append(e.encoded)
            }
            json.append(UInt8(ascii: "]"))
            return try GzipArchive.archive(data: json).count <= limit
        }
        var chunks = 0
        var hint = 1
        while start < encoded.count {
            let available = encoded.count - start
            // The largest count known to fit, and the smallest known not to.
            var lo = 0
            var hi = min(hint, available)
            while try fits(hi) {
                lo = hi
                guard hi < available else {
                    hi += 1
                    break
                }
                hi = min(hi * 2, available)
            }
            while hi - lo > 1 {
                let mid = (lo + hi) / 2
                if try fits(mid) { lo = mid } else { hi = mid }
            }
            if lo == 0 {
                start += 1  // Too large on its own.
                continue
            }
            chunks += 1
            start += lo
            hint = lo
        }
        return chunks
    }

    /// The most compressions we allow for a chunk of `count` events: the first
    /// guess, one regrow, two aimed trims, and a bisection.
    static func compressionBound(_ count: Int) -> Int {
        4 + Int(log2(Double(max(count, 1))).rounded(.up))
    }

    /// Expects packing within `slack` of exact packing, compressing at most
    /// `maxWork` times the raw bytes.
    static func expectEfficientPacking(
        _ events: [OPA.DecisionLogEvent], limit: Int, slack: Double, maxWork: Double
    ) throws {
        let encoded = try Base.encode(events)
        let meter = Base.Meter()
        let chunks = try Base.packer(limit: limit, meter: meter).pack(encoded) { _ in
            Issue.record("no event should be dropped")
        }
        try Base.expectRoundTrip(chunks, of: events, limit: limit)

        let exact = try exactChunkCount(encoded, limit: limit)
        #expect(Double(chunks.count) <= Double(exact) * (1 + slack) + 1, "\(chunks.count) chunks vs \(exact) exact")
        let work = Double(meter.bytes) / Double(rawBytes(encoded))
        #expect(work <= maxWork, "compressed \(work)x the raw bytes")
        for chunk in chunks {
            let count = chunk.eventIndices.count
            #expect(
                chunk.compressions <= compressionBound(count), "\(chunk.compressions) compressions for \(count) events")
        }
    }

    /// Smaller events under an 8KB limit keep about as many events per chunk
    /// as the full workload at 32KB, for less compression time.
    @Test("packing a mixed workload comes within a few percent of exact packing, at bounded work")
    func testPackingQuality() throws {
        try Self.expectEfficientPacking(
            ChunkingWorkload.events(400, seed: 1, scale: 4), limit: 8 * 1024, slack: 0.03, maxWork: 2)
    }

    /// An abrupt shift costs some extra work: the first chunk after it is
    /// sized at the old ratio, and the average takes a few chunks to catch up.
    @Test(
        "packing stays near exact when sizes alternate or shift abruptly",
        arguments: ["alternating", "shift"])
    func testAdversarial(shape: String) throws {
        var workload = ChunkingWorkload(seed: 3)
        let events: [OPA.DecisionLogEvent] =
            switch shape {
            case "alternating":
                (0..<80).map {
                    $0.isMultiple(of: 2) ? ChunkingWorkload.tiny("t\($0)") : workload.huge("h\($0)", bytes: 5_000)
                }
            default:
                (0..<300).map { ChunkingWorkload.tiny("t\($0)") }
                    + (0..<20).map { workload.huge("h\($0)", bytes: 5_000) }
                    + (0..<300).map { ChunkingWorkload.tiny("u\($0)") }
            }
        try Self.expectEfficientPacking(events, limit: 8 * 1024, slack: 0.05, maxWork: 3)
    }
}
