import DequeModule
import Foundation
import Logging
import Rego
import Synchronization

extension OPA {
    /// How a ``DecisionLogBuffer`` bounds itself, chosen at init time.
    ///
    /// These map to OPA's `buffer_type`:
    ///  - ``event(maxEvents:)`` is the "as-fast-as-possible" mode: a
    ///    count-bounded FIFO with O(1) enqueue, no per-event measurement and no
    ///    rate limiting.
    ///  - ``size(maxBytes:maxDecisionsPerSecond:)`` is the "bounded memory"
    ///    mode: the buffer holds at most `maxBytes` of serialized events
    ///    (0 = unlimited, the default) and optionally rate-limits ingestion
    ///    via a token bucket.
    enum BufferingPolicy: Sendable, Equatable {
        case event(maxEvents: Int)
        case size(maxBytes: Int64, maxDecisionsPerSecond: Double?)
    }

    /// A single MPSC buffer of decision log events, bounded by its
    /// ``BufferingPolicy``. Backing storage is a `Deque`, so enqueue and
    /// oldest-eviction are O(1).
    ///
    /// `append(_:)` may be called concurrently from any number of tasks.
    /// `takeBatch()`/`restore(_:)` are only ever called by an upload, and
    /// `prepend(_:)`/`retire()` when a migration moves events
    /// between buffers. Nothing is logged while the lock is held, so a slow
    /// log handler can't stall producers.
    final class DecisionLogBuffer: Sendable {
        /// A buffered event plus its measured serialized size. Sizes travel with
        /// the batch so a retried upload never re-encodes to re-measure.
        struct StoredEvent: Sendable {
            let event: OPA.DecisionLogEvent
            let bytes: Int
        }

        typealias Batch = Deque<StoredEvent>

        /// What ``append(_:)`` did with an event.
        enum AppendResult {
            case accepted
            case rateLimited
            /// The buffer is retired. The caller must route the event elsewhere.
            case retired
        }

        private struct State {
            var events: Deque<StoredEvent> = []
            var totalBytes: Int = 0
            var dropped: Int = 0
            /// Token bucket for `max_decisions_per_second` (size mode only).
            var tokens: Double
            var lastRefill: ContinuousClock.Instant
            /// Set by ``retire()``. Once set, nothing is admitted again.
            var retired = false
        }

        private let policy: BufferingPolicy
        private let logger: Logger
        private let state: Mutex<State>

        init(policy: BufferingPolicy, logger: Logger) {
            self.policy = policy
            self.logger = logger
            // Token-bucket capacity is at least 1 so a sub-1 rate can still
            // accumulate a whole token over time. Capping at `rate` alone would
            // strand rates < 1 below the acceptance threshold and drop everything
            // forever.
            let initialTokens: Double
            if case .size(_, let rate?) = policy { initialTokens = max(rate, 1) } else { initialTokens = 0 }
            self.state = Mutex(State(tokens: initialTokens, lastRefill: ContinuousClock().now))
        }

        /// Appends `event` unless the buffer is retired or the rate limiter
        /// rejects it (size mode), then evicts the oldest events until the
        /// buffer is back within its bound.
        func append(_ event: OPA.DecisionLogEvent) -> AppendResult {
            // Measurement and the clock read happen before the lock is taken.
            let bytes = measure(event)
            let now = ContinuousClock().now

            let (result, evicted) = state.withLock { state -> (AppendResult, Int) in
                if state.retired { return (.retired, 0) }
                if case .size(_, let rate?) = policy, rate > 0 {
                    refillTokens(&state, rate: rate, now: now)
                    if state.tokens < 1 {
                        state.dropped += 1
                        return (.rateLimited, 0)
                    }
                    state.tokens -= 1
                }
                state.events.append(StoredEvent(event: event, bytes: bytes))
                state.totalBytes += bytes
                return (.accepted, evictFromOldest(&state))
            }

            if result == .rateLimited {
                logger.debug("decision log event dropped: rate limit exceeded")
            }
            reportBufferDrops(evicted)
            return result
        }

        /// Admits events carried over from a retired buffer ahead of everything
        /// buffered, bypassing the rate limiter and evicting the oldest on
        /// overflow. We keep each event's measured size, and measure only the
        /// events the retired buffer didn't. This buffer must not be retired.
        func prepend(_ batch: Batch) {
            let carried = Batch(batch.lazy.map { StoredEvent(event: $0.event, bytes: self.size(of: $0)) })
            admitAhead(carried, evict: evictFromOldest)
        }

        /// Takes everything buffered and refuses all later events, atomically.
        func retire() -> Batch { takeAll(retiring: true) }

        /// Removes and returns everything currently buffered.
        func takeBatch() -> Batch { takeAll(retiring: false) }

        func events(in batch: Batch) -> [OPA.DecisionLogEvent] { batch.map(\.event) }

        /// Re-admits `batch` ahead of everything buffered, dropping the newest
        /// events if that would exceed the bound. When two uploads fail, the batch
        /// restored last goes first, even if it's newer. This buffer must not
        /// be retired.
        func restore(_ batch: Batch) {
            admitAhead(batch, evict: evictFromNewest)
        }

        var isEmpty: Bool { state.withLock { $0.events.isEmpty } }
        var count: Int { state.withLock { $0.events.count } }
        /// The events dropped by the bound or rate limit so far. For tests and diagnostics.
        var droppedCount: Int { state.withLock { $0.dropped } }
        /// The serialized size of the buffered events. For tests and diagnostics.
        var bufferedBytes: Int { state.withLock { $0.totalBytes } }

        // MARK: - Private

        /// Hands the storage out and resets under the lock, in O(1).
        private func takeAll(retiring: Bool) -> Batch {
            state.withLock { state -> Batch in
                if retiring { state.retired = true }
                let events = state.events
                state.events = []
                state.totalBytes = 0
                return events
            }
        }

        /// Puts `batch` ahead of everything buffered, then restores the bound
        /// with `evict`. A retired buffer drops `batch` with a warning.
        private func admitAhead(_ batch: Batch, evict: (inout State) -> Int) {
            let bytes = batch.reduce(0) { $0 + $1.bytes }
            let evicted = state.withLock { state -> Int? in
                guard !state.retired else { return nil }
                if state.events.isEmpty {
                    state.events = batch
                } else {
                    state.events.prepend(contentsOf: batch)
                }
                state.totalBytes += bytes
                return evict(&state)
            }
            guard let evicted else {
                assertionFailure("a retired decision log buffer admitted events")
                logger.warning("dropped \(batch.count) decision log event(s): their buffer was retired")
                return
            }
            reportBufferDrops(evicted)
        }

        /// Evicts from the front (oldest) until the bound is satisfied, counting
        /// the drops. Returns how many events were evicted.
        ///
        /// In size mode at least one event is always kept, so an event larger
        /// than the whole limit still gets a chance to upload rather than being
        /// dropped on arrival.
        private func evictFromOldest(_ state: inout State) -> Int {
            var evicted = 0
            switch policy {
            case .event(let maxEvents):
                while state.events.count > max(1, maxEvents) {
                    state.totalBytes -= state.events.removeFirst().bytes
                    evicted += 1
                }
            case .size(let maxBytes, _):
                if maxBytes > 0 {
                    while state.totalBytes > Int(maxBytes), state.events.count > 1 {
                        state.totalBytes -= state.events.removeFirst().bytes
                        evicted += 1
                    }
                }
            }
            state.dropped += evicted
            return evicted
        }

        /// Evicts from the back (newest) until the bound is satisfied. Used by
        /// ``restore(_:)`` so a re-admitted batch wins over events that arrived
        /// while the upload was in flight.
        private func evictFromNewest(_ state: inout State) -> Int {
            var dropped = 0
            switch policy {
            case .event(let maxEvents):
                while state.events.count > max(1, maxEvents) {
                    state.totalBytes -= state.events.removeLast().bytes
                    dropped += 1
                }
            case .size(let maxBytes, _):
                if maxBytes > 0 {
                    while state.totalBytes > Int(maxBytes), state.events.count > 1 {
                        state.totalBytes -= state.events.removeLast().bytes
                        dropped += 1
                    }
                }
            }
            state.dropped += dropped
            return dropped
        }

        /// Whether the policy bounds the buffered bytes, so events need measuring.
        private var measures: Bool {
            guard case .size(let maxBytes, _) = policy else { return false }
            return maxBytes > 0
        }

        /// Serialized size of `event`, or 0 when the policy doesn't measure
        /// (event mode, or an unlimited size buffer) so the number goes unused.
        /// Uses the upload encoder so the measured size tracks the uploaded size.
        private func measure(_ event: OPA.DecisionLogEvent) -> Int {
            guard measures else { return 0 }
            return (try? OPA.DecisionLogEvent.jsonEncoder.encode(event).count) ?? 0
        }

        /// The size of an event carried over from another buffer. That buffer
        /// left it at 0 when it didn't measure, so we measure it then.
        private func size(of carried: StoredEvent) -> Int {
            guard measures else { return 0 }
            return carried.bytes > 0 ? carried.bytes : measure(carried.event)
        }

        /// Refills the token bucket for `max_decisions_per_second`: we add `rate`
        /// tokens per elapsed second, up to `max(rate, 1)`. Each admitted event
        /// spends one token.
        private func refillTokens(_ state: inout State, rate: Double, now: ContinuousClock.Instant) {
            let capacity = max(rate, 1)
            let elapsed = state.lastRefill.duration(to: now)
            let seconds =
                Double(elapsed.components.seconds)
                + Double(elapsed.components.attoseconds) / 1e18
            if seconds > 0 {
                state.tokens = min(capacity, state.tokens + seconds * rate)
                state.lastRefill = now
            }
        }

        /// Logs buffer-overflow drops. Never called inside `withLock`.
        private func reportBufferDrops(_ dropped: Int) {
            guard dropped > 0 else { return }
            let limitName: String
            if case .event = policy {
                limitName = "buffer_size_limit_events"
            } else {
                limitName = "buffer_size_limit_bytes"
            }
            logger.debug("dropped \(dropped) decision log event(s): \(limitName) exceeded")
        }
    }
}
