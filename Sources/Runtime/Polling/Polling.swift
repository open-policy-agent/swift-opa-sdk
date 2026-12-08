import Config
import Rego

extension OPA {
    /// One outcome of a single poll, emitted by a self-driving bundle loader.
    public enum BundleUpdate: Sendable {
        /// A fresh bundle was fetched and parsed (HTTP 200 with new bytes, or a
        /// disk read). May be byte-identical to the previously activated one.
        /// Carries the source `etag` and downloaded `size` in bytes when known.
        case downloaded(OPA.Bundle, etag: String?, size: Int?)
        /// The source confirmed the current bundle is unchanged (HTTP 304). No
        /// bundle is carried. The runtime keeps enforcing the last-known-good one.
        case notModified(etag: String?)
        /// The fetch or parse failed.
        case failed(any Swift.Error)
    }

    /// One outcome of a single config-provider poll.
    public enum ConfigUpdate: Sendable {
        /// A configuration was produced.
        case updated(OPA.Config)
        /// The load failed.
        case failed(any Swift.Error)
    }

    /// Sink a self-driving bundle loader reports each poll into.
    ///
    /// `Sendable` so it can be captured by a per-loader `Task`. Implementations
    /// route into a short synchronous critical section and must not hold a lock
    /// across an `await`.
    public typealias BundleUpdateSink = @Sendable (_ name: String, _ update: OPA.BundleUpdate) -> Void

    /// Sink a self-driving config provider reports each poll into. Same
    /// concurrency contract as ``BundleUpdateSink``.
    public typealias ConfigUpdateSink = @Sendable (_ update: OPA.ConfigUpdate) -> Void

    /// Shared helpers for the self-driving polling loops.
    public enum Polling {
        /// Picks a random inter-poll delay (jitter) within the configured
        /// window, falling back to the ``OPA/PollingConfig`` defaults.
        public static func nextDelaySeconds(_ polling: OPA.PollingConfig?) -> Int64 {
            randomDelaySeconds(
                min: polling?.minDelaySeconds ?? OPA.PollingConfig.defaultMinDelaySeconds,
                max: polling?.maxDelaySeconds ?? OPA.PollingConfig.defaultMaxDelaySeconds)
        }

        /// Picks a random delay between `min` and `max` seconds. We treat a
        /// negative bound as 0, and a `max` below `min` as `min`.
        static func randomDelaySeconds(min: Int64, max: Int64) -> Int64 {
            let lower = Swift.max(0, min)
            return Int64.random(in: lower...Swift.max(lower, max))
        }

        /// Drives a bundle loader's polling loop over an exclusively-held loader
        /// until the enclosing `Task` is cancelled, reporting each poll to `sink`.
        ///
        /// `wait` is injectable so tests can run the loop with zero delay and
        /// drive termination via cancellation. Long-polling loaders skip the
        /// inter-poll wait after a successful poll (the wait already happened
        /// inside `load()`). After a failed poll we always wait, like OPA.
        public static func runBundleLoop<L: OPA.BundleLoader>(
            _ loader: inout L,
            name: String,
            into sink: @escaping OPA.BundleUpdateSink,
            wait: @Sendable (Int64) async throws -> Void = { try await Task.sleep(for: .seconds($0)) }
        ) async {
            while !Task.isCancelled {
                let update = await loader.load()
                if Task.isCancelled { break }  // don't report a poll that raced cancellation
                sink(name, update)
                // A long poll already waited inside `load()`, so after a successful
                // one we poll again at once. After a failure we wait out the polling
                // delay, so an unreachable server doesn't get a tight retry loop.
                let failed = if case .failed = update { true } else { false }
                let longPoll = (loader as? any OPA.HTTPBundleLoader)?.isLongPollingEnabled() ?? false
                if longPoll && !failed { continue }
                do { try await wait(nextDelaySeconds(loader.pollingConfig)) } catch { break }
            }
        }

        /// Config-provider analogue of ``runBundleLoop(_:name:into:wait:)``.
        public static func runConfigLoop<P: OPA.ConfigProvider>(
            _ provider: inout P,
            into sink: @escaping OPA.ConfigUpdateSink,
            wait: @Sendable (Int64) async throws -> Void = { try await Task.sleep(for: .seconds($0)) }
        ) async {
            while !Task.isCancelled {
                let result = await provider.load()
                if Task.isCancelled { break }
                let succeeded: Bool
                switch result {
                case .success(let config):
                    sink(.updated(config))
                    succeeded = true
                case .failure(let error):
                    sink(.failed(error))
                    succeeded = false
                }
                // As in the bundle loop, only a successful long poll skips the delay.
                let longPoll = (provider as? any OPA.HTTPConfigProvider)?.isLongPollingEnabled() ?? false
                if longPoll && succeeded { continue }
                do { try await wait(nextDelaySeconds(provider.pollingConfig())) } catch { break }
            }
        }
    }
}
