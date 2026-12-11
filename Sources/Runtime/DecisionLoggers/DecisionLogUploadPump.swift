import Config
import Foundation
import Logging
import Rego
import Synchronization

extension OPA {
    /// The upload half of decision logging. It uploads a ``DecisionLogBuffer``
    /// through a ``DecisionLogUploader`` on the schedule of its ``Settings``,
    /// retrying after an exponentially growing backoff wait.
    ///
    /// A pump lives as long as its Runtime, and holds the decision logging
    /// settings, which ``reconfigure(_:migration:)`` replaces at once. Between
    /// ``start()`` and ``stop()``, its loop uploads when woken by:
    ///
    /// - a randomized periodic timer bounded by `min_delay_seconds` and
    ///   `max_delay_seconds`,
    /// - ``signal()``, which we call after each logged event in immediate mode,
    /// - the end of a failed upload's backoff wait, to retry.
    ///
    /// Manual mode has no timer and no retries, and the loop ignores its
    /// wakes, so only ``trigger()`` and migrations upload.
    ///
    /// The loop, ``trigger()``, ``finalDrain()`` and the migrations of
    /// ``reconfigure(_:migration:)`` queue their work, which runs one at a
    /// time. Each upload sends the buffer current when it was queued. Failed
    /// batches go back ahead of whatever the buffer holds then, so order
    /// across failed uploads is best effort, like OPA's.
    final class DecisionLogUploadPump: Sendable {
        /// An upload buffer and the uploader we send it through.
        struct Upload: Sendable {
            let buffer: DecisionLogBuffer
            let uploader: OPA.DecisionLogUploader
        }

        /// Where we send logged events, and how often we upload the buffer.
        struct Settings: Sendable {
            var console = false
            /// Nil with no upload service.
            var upload: Upload?
            var plugin: (any OPA.DecisionLogger)?
            var minDelaySeconds: Int64 = defaultMinDelaySeconds
            var maxDelaySeconds: Int64 = defaultMaxDelaySeconds
            var trigger: OPA.TriggerMode = .default

            var buffer: DecisionLogBuffer? { upload?.buffer }
            var isManual: Bool { trigger == .manual }
            /// Whether a logged event wakes the loop, which it does only in immediate mode.
            var signalsOnAppend: Bool { trigger == .immediate }
            /// Whether any sink takes events.
            var routesEvents: Bool { console || upload != nil || plugin != nil }
        }

        /// How one upload attempt went.
        enum UploadOutcome: Sendable {
            case sent
            /// The unsent events are back in `buffer`.
            case failed(any Error, buffer: DecisionLogBuffer)
        }

        /// The shortest timer tick, so a 0 delay config can't busy-spin.
        private static var minTickSeconds: Double { 0.1 }

        private struct State {
            var settings = Settings()
            /// The running loop's wakes. Nil with no loop running, and once ``stop()`` begins.
            var wakes: AsyncStream<Void>.Continuation?
            /// The last loop started.
            var loop: Task<Void, Never>?
            /// The running loop's periodic timer.
            var timer: Task<Void, Never>?
            /// The running loop's backoff wait after a failed upload.
            var backoff: Task<Void, Never>?
            /// The length of the last backoff wait. It doubles per consecutive
            /// failure, up to `max_delay_seconds`. It resets, cutting the wait
            /// short, at ``stop()``, with a new buffer, and when a queued upload of
            /// the current buffer succeeds.
            var backoffSeconds: Double = 0
            /// The last upload or migration queued, which the next one waits for.
            var upload: Task<UploadOutcome, Never>?
            /// The queued uploads and migrations that haven't ended.
            var queuedUploads = 0
        }
        private let state = Mutex(State())
        private let logger: Logger
        /// The first backoff wait after a failure, and the shortest one.
        private let minRetrySeconds: Double
        private let finalDrainRetryInterval: Duration

        init(logger: Logger, minRetrySeconds: Double, finalDrainRetryInterval: Duration) {
            self.logger = logger
            self.minRetrySeconds = minRetrySeconds
            self.finalDrainRetryInterval = finalDrainRetryInterval
        }

        /// The current settings.
        var settings: Settings { state.withLock { $0.settings } }

        /// Replaces the settings, restarting a running loop's timer. A new
        /// buffer (which a new uploader always comes with) also cuts a backoff
        /// wait short and resets it.
        ///
        /// We queue `migration` behind the uploads queued so far. Those uploads
        /// finish before it starts, and the uploads queued after it see the
        /// events it moves.
        func reconfigure(_ settings: Settings, migration: (@Sendable () async -> Void)?) {
            state.withLock { state in
                if settings.buffer !== state.settings.buffer {
                    state.backoff?.cancel()
                    state.backoffSeconds = 0
                }
                state.settings = settings
                restartTimer(&state)
                if let migration {
                    _ = enqueue(&state) {
                        await migration()
                        return .sent
                    }
                }
            }
        }

        /// Wakes the running loop to upload. Wakes coalesce while one is
        /// pending, and do nothing with no loop running.
        func signal() {
            state.withLock { $0.wakes }?.yield()
        }

        // MARK: - Running

        /// Starts the loop. It uploads the events buffered before it at once,
        /// except in manual mode. Each call needs ``stop()`` to return before
        /// the next.
        func start() {
            state.withLock { state in
                precondition(state.wakes == nil, "the decision log upload pump started twice without a stop")
                let (wakes, continuation) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
                continuation.yield()
                state.wakes = continuation
                restartTimer(&state)
                state.loop = Task { [self] in
                    for await _ in wakes {
                        // We leave a wake still pending at a stop to the final drain.
                        guard !Task.isCancelled, isRunning else { break }
                        await uploadForWake()
                    }
                }
            }
        }

        /// Ends the loop, cancelling its timer and backoff wait, and resets the
        /// backoff wait. Then we wait for the loop and the queued uploads and
        /// migrations to end. If the caller is cancelled, we cancel the loop
        /// and that queued work too.
        func stop() async {
            let loop = state.withLock { state in
                state.wakes?.finish()
                state.wakes = nil
                state.timer?.cancel()
                state.timer = nil
                state.backoff?.cancel()
                state.backoffSeconds = 0
                return state.loop
            }
            await loop?.valueForwardingCancellation()
            _ = await state.withLock { $0.upload }?.valueForwardingCancellation()
        }

        /// Whether the loop runs, from ``start()`` until a ``stop()`` begins.
        var isRunning: Bool { state.withLock { $0.wakes != nil } }

        /// Uploads everything buffered in one attempt, after the work queued
        /// before it, and throws the attempt's error with the unsent events
        /// buffered again. Returns at once with no upload service.
        ///
        /// While the loop runs, we draw HTTP clients from the uploader's cache,
        /// and otherwise from a throwaway cache, so no client outlives the
        /// call. A cancelled trigger stops waiting, and its upload goes on.
        func trigger() async throws {
            let upload = state.withLock { state in queueUpload(&state, pooled: state.wakes != nil) }
            guard let upload else { return }
            if case .failed(let error, _) = try await abandoningOnCancel({ await upload.value }) {
                throw error
            }
        }

        /// Uploads what's left at shutdown like OPA's `flushDecisions`, retrying
        /// until the buffer is empty or we're cancelled. Manual mode leaves
        /// emptying the buffer up to future trigger calls.
        func finalDrain() async {
            while !Task.isCancelled {
                guard let upload = queueAutomaticUpload() else { return }
                if case .failed = await upload.valueForwardingCancellation() {
                    try? await Task.sleep(for: finalDrainRetryInterval)
                } else if settings.buffer?.isEmpty ?? true {
                    return
                }
            }
        }

        /// Uploads `buffer` once through `uploader`, drawing HTTP clients from a
        /// throwaway cache.
        func uploadOnce(_ buffer: DecisionLogBuffer, through uploader: OPA.DecisionLogUploader) async -> UploadOutcome {
            let cache = OPA.HTTPClientCache(logger: logger)
            let outcome = await send(buffer, through: uploader.drawingClients(from: cache))
            await cache.shutdownAll()
            return outcome
        }

        /// Waits for the work queued so far to end. For tests and diagnostics.
        func uploadsSettled() async {
            _ = await state.withLock { $0.upload }?.value
        }

        /// The queued uploads and migrations that haven't ended. For tests and diagnostics.
        var queuedUploadCount: Int { state.withLock { $0.queuedUploads } }

        /// The length of the last backoff wait after a failed upload, 0 once
        /// reset. For tests and diagnostics.
        var backoffSeconds: Double { state.withLock { $0.backoffSeconds } }

        // MARK: - Uploading

        /// Queues `work` to run once the work queued before it ends.
        private func enqueue(
            _ state: inout State, _ work: @escaping @Sendable () async -> UploadOutcome
        ) -> Task<UploadOutcome, Never> {
            let previous = state.upload
            state.queuedUploads += 1
            let next = Task { [self] in
                _ = await previous?.valueForwardingCancellation()
                let outcome = await work()
                self.state.withLock { $0.queuedUploads -= 1 }
                return outcome
            }
            state.upload = next
            return next
        }

        /// Queues an upload of the current buffer, or returns nil with no
        /// upload service. A `pooled` upload draws HTTP clients from the
        /// uploader's cache, and otherwise we use a throwaway cache. A success
        /// resets the backoff wait and cuts it short, unless a reconfigure
        /// replaced the buffer meanwhile.
        private func queueUpload(_ state: inout State, pooled: Bool) -> Task<UploadOutcome, Never>? {
            guard let upload = state.settings.upload else { return nil }
            return enqueue(&state) { [self] in
                let (buffer, uploader) = (upload.buffer, upload.uploader)
                let outcome =
                    pooled ? await send(buffer, through: uploader) : await uploadOnce(buffer, through: uploader)
                if case .sent = outcome {
                    self.state.withLock { state in
                        guard state.settings.buffer === buffer else { return }
                        state.backoff?.cancel()
                        state.backoffSeconds = 0
                    }
                }
                return outcome
            }
        }

        /// Queues a pooled upload of the current buffer, except in manual mode,
        /// where only triggers and migrations upload.
        private func queueAutomaticUpload() -> Task<UploadOutcome, Never>? {
            state.withLock { state in state.settings.isManual ? nil : queueUpload(&state, pooled: true) }
        }

        /// Uploads for one wake, except in manual mode. A failure backs off and
        /// then retries.
        private func uploadForWake() async {
            guard let upload = queueAutomaticUpload() else { return }
            let outcome = await upload.valueForwardingCancellation()
            // We retry when the backoff wait ends, like OPA, not at the next tick.
            if case .failed(_, let buffer) = outcome, await backOff(after: buffer) {
                signal()
            }
        }

        /// ``backOff(after:)`` waits after a failed upload of `buffer`, and
        /// returns whether to retry. Each consecutive failure doubles the wait,
        /// up to `max_delay_seconds`. We don't wait when the pump stops or a
        /// reconfigure replaces the buffer, since that reconfigure's migration
        /// wakes the loop for the leftovers. A ``stop()``, such a reconfigure,
        /// or a successful upload of `buffer` cuts the wait short.
        private func backOff(after buffer: DecisionLogBuffer) async -> Bool {
            func retries(_ state: State) -> Bool {
                state.wakes != nil && state.settings.buffer === buffer
            }
            let sleep = state.withLock { state -> Task<Void, Never>? in
                guard retries(state) else { return nil }
                let next = state.backoffSeconds == 0 ? minRetrySeconds : state.backoffSeconds * 2
                // We floor the backoff wait, so a 0 max_delay_seconds can't drive a retry storm.
                state.backoffSeconds = max(minRetrySeconds, min(next, Double(state.settings.maxDelaySeconds)))
                let seconds = state.backoffSeconds
                let sleep = Task { _ = try? await Task.sleep(for: .seconds(seconds)) }
                state.backoff = sleep
                return sleep
            }
            guard let sleep else { return false }
            await sleep.valueForwardingCancellation()
            return state.withLock { retries($0) }
        }

        /// Takes a batch from `buffer` and uploads it. On failure we put back
        /// the events the server didn't accept.
        private func send(
            _ buffer: DecisionLogBuffer, through uploader: OPA.DecisionLogUploader
        ) async -> UploadOutcome {
            let batch = buffer.takeBatch()
            guard !batch.isEmpty else { return .sent }
            do {
                try await uploader.uploadReportingUnsent(buffer.events(in: batch))
                return .sent
            } catch {
                let message: Logger.Message =
                    "decision log upload failed with \(error.unsent.count) event(s) unsent: \(error.underlying)"
                // An upload we cancelled at shutdown isn't a server problem.
                if Task.isCancelled { logger.debug(message) } else { logger.warning(message) }
                buffer.restore(DecisionLogBuffer.Batch(error.unsent.lazy.map { batch[$0] }))
                return .failed(error.underlying, buffer: buffer)
            }
        }

        /// Starts a running loop's timer for the current settings, replacing any
        /// previous one. Manual mode and a pump with no upload service get none.
        private func restartTimer(_ state: inout State) {
            state.timer?.cancel()
            state.timer = nil
            let settings = state.settings
            guard state.wakes != nil, !settings.isManual, settings.upload != nil else { return }
            state.timer = Task { [self, minDelay = settings.minDelaySeconds, maxDelay = settings.maxDelaySeconds] in
                while true {
                    let delay = OPA.Polling.randomDelaySeconds(min: minDelay, max: maxDelay)
                    do {
                        try await Task.sleep(for: .seconds(max(Self.minTickSeconds, Double(delay))))
                    } catch {
                        return
                    }
                    signal()
                }
            }
        }
    }
}
