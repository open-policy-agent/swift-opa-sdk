import Foundation
import NIOConcurrencyHelpers
import Rego

extension OPA.DecisionLogUploader {
    /// Predicts a chunk's compressed size from its raw JSON size, with an
    /// exponentially weighted moving average of compressed bytes per raw byte.
    struct ChunkSizeEstimator: Sendable {
        /// We start by assuming no compression, so a cold first chunk comes out
        /// small and regrows once. Its first sample replaces this seed.
        private(set) var ratio = 1.0
        /// Whether we've taken a sample yet.
        private(set) var sampled = false

        /// The weight of each new sample. On steady traffic, packing is near
        /// exact at any weight, so this only sets how fast we follow a shift in
        /// the event mix. Lighter weights take several times as many chunks to
        /// settle after a shift, and heavier ones overreact to short bursts,
        /// costing more compression work.
        static let smoothing = 0.3

        mutating func observe(compressedBytes: Int, rawBytes: Int) {
            let sample = Double(compressedBytes) / Double(rawBytes)
            ratio = sampled ? ratio + Self.smoothing * (sample - ratio) : sample
            sampled = true
        }
    }

    /// Packs encoded events, in order, into gzip-compressed JSON arrays within
    /// `limit` bytes, compressing each chunk a few times at most.
    struct ChunkPacker {
        let limit: Int
        /// Shared across packs, so later uploads start from a warm estimate.
        let estimator: NIOLockedValueBox<ChunkSizeEstimator>
        let compress: (Data) throws -> Data

        /// We fill each chunk to at least this share of the limit when more
        /// events are waiting and the search allows.
        static let fullShare = 0.95

        /// The most a regrow multiplies a chunk's raw size by. Realistic
        /// decision event mixes never reach it. It limits the work of a regrow
        /// that runs past a compressible run into incompressible events, at the
        /// cost of a few underfilled chunks after the compression ratio drops
        /// by more than 4x.
        static let maxGrowth = 4.0

        /// Packs `events`, calling `drop` with the compressed size of each
        /// event that exceeds the limit on its own.
        func pack(_ events: [(index: Int, encoded: Data)], drop: (_ size: Int) -> Void) throws -> [Chunk] {
            // offsets[i] is the raw size of the events before i, with a separator each.
            var offsets = [0]
            offsets.reserveCapacity(events.count + 1)
            for event in events { offsets.append(offsets.last! + event.encoded.count + 1) }
            func rawSize(_ start: Int, _ count: Int) -> Int { offsets[start + count] - offsets[start] + 1 }

            /// The most events from `start`, and at least one, predicted to fit at
            /// `ratio`. We allow for rounding, so a ratio taken from a chunk of
            /// the same size predicts that size again.
            func fit(_ start: Int, ratio: Double) -> Int {
                let budget = Double(limit) * (1 + 1e-9)
                var lo = 1
                var hi = events.count - start
                while lo < hi {
                    let mid = (lo + hi + 1) / 2
                    if ratio * Double(rawSize(start, mid)) <= budget { lo = mid } else { hi = mid - 1 }
                }
                return lo
            }

            func compressed(_ start: Int, _ count: Int) throws -> Data {
                var json = Data(capacity: rawSize(start, count))
                json.append(UInt8(ascii: "["))
                for i in start..<(start + count) {
                    if i > start { json.append(UInt8(ascii: ",")) }
                    json.append(events[i].encoded)
                }
                json.append(UInt8(ascii: "]"))
                return try compress(json)
            }

            var chunks: [Chunk] = []
            var start = 0
            while start < events.count {
                let available = events.count - start
                let (predicted, warm) = estimator.withLockedValue { ($0.ratio, $0.sampled) }
                var count = fit(start, ratio: predicted)
                // The largest count known to fit, and the smallest known not to.
                var good: (count: Int, body: Data)? = nil
                var bad = available + 1
                var regrown = false
                var trims = 0
                var compressions = 0
                var lastSize = 0
                while true {
                    try Task.checkCancellation()
                    let body = try compressed(start, count)
                    compressions += 1
                    lastSize = body.count
                    let ratio = Double(body.count) / Double(rawSize(start, count))
                    if body.count <= limit {
                        good = (count, body)
                        if count == available || Double(body.count) >= Self.fullShare * Double(limit) { break }
                        if bad > available {
                            // We regrow once at this chunk's own ratio, to at most
                            // maxGrowth times its raw size, so a shift in later events
                            // can't make a far guess costly. A lone event carries the
                            // shared JSON keys by itself and overstates what later events
                            // cost, so with no sample yet we also try one more.
                            guard !regrown else { break }
                            regrown = true
                            let floor = Double(limit) / (Self.maxGrowth * Double(rawSize(start, count)))
                            let estimate = fit(start, ratio: max(ratio, floor))
                            guard estimate > count || (count == 1 && !warm) else { break }
                            count = max(estimate, count + 1)
                            continue
                        }
                    } else {
                        bad = count
                    }
                    let fitting = good?.count ?? 0
                    guard bad - fitting > 1 else { break }
                    // We aim with this chunk's own ratio twice, then bisect.
                    var next = (fitting + bad) / 2
                    if trims < 2 {
                        trims += 1
                        let estimate = fit(start, ratio: ratio)
                        if fitting < estimate && estimate < bad { next = estimate }
                    }
                    count = next
                }

                guard let (count, body) = good else {
                    drop(lastSize)
                    start += 1
                    continue
                }
                // A batch's last chunk ends with the input, not near the limit,
                // so we only learn from the others.
                if start + count < events.count {
                    let raw = rawSize(start, count)
                    estimator.withLockedValue { $0.observe(compressedBytes: body.count, rawBytes: raw) }
                }
                chunks.append(
                    Chunk(
                        body: body, eventIndices: events[start..<(start + count)].map(\.index),
                        compressions: compressions))
                start += count
            }
            return chunks
        }
    }
}
