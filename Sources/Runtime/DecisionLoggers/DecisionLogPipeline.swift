import Config
import Foundation
import Logging
import Rego
import Synchronization

extension OPA {
    /// Sends each masked decision log event to the console, the upload buffer
    /// and the plugin ``DecisionLogger`` sink specified in its config, and then
    /// drives the uploads.
    ///
    /// The Runtime owns one decision logging pipeline for its whole lifetime. We
    /// stage a config change with ``stageConfig(_:services:)``, which can fail,
    /// then apply it with ``commitConfig(_:publish:)``, which can't. We buffer
    /// events whether or not the pump runs, and the pump uploads them between
    /// ``start()`` and ``stop()``.
    ///
    /// Upload order is best effort, like OPA's. A failed upload or a migration
    /// can put older events behind newer ones. When that overfills the buffer,
    /// a failed upload's restore drops the newest events, and a migration drops
    /// the oldest.
    ///
    /// Locks are taken in this order: `applied`, then the pump's, then
    /// whatever `publish` takes, since ``commitConfig(_:publish:)`` calls
    /// `publish` while holding `applied`.
    final class DecisionLogPipeline: Sendable {
        /// What the uploader is built from.
        fileprivate struct UploaderInputs: Equatable, Sendable {
            let service: OPA.ServiceConfig
            let serviceName: String
            let resource: String
            let uploadSizeLimitBytes: Int64
        }

        /// Construction parameters for the upload buffer and its uploader.
        fileprivate struct UploadInputs: Equatable, Sendable {
            let uploader: UploaderInputs
            let policy: BufferingPolicy
        }

        /// What a resolved `decision_logs` config means for the pipeline.
        /// Disabled decision logging is the default value.
        fileprivate struct Inputs: Equatable, Sendable {
            var console = false
            var plugin: String?
            /// Nil with no upload service.
            var upload: UploadInputs?
            var minDelaySeconds = defaultMinDelaySeconds
            var maxDelaySeconds = defaultMaxDelaySeconds
            var trigger = OPA.TriggerMode.default
            /// The `service` name when it names no defined service.
            var undefinedService: String?
        }

        /// A validated config, ready for ``commitConfig(_:publish:)``.
        struct Staged: Sendable {
            fileprivate let inputs: Inputs
            /// The uploader for `inputs.upload`, either new or the applied one.
            fileprivate let uploader: OPA.DecisionLogUploader?
        }

        /// Tracks the last commit's inputs, and the migrations in flight.
        private struct Applied {
            var inputs = Inputs()
            /// The upload services replaced by migrations that haven't started,
            /// with how many migrations each. The uploads of the old buffer
            /// queued before a migration draw pooled clients for its service,
            /// and they finish before the migration starts.
            var migratingServices: [String: Int] = [:]
        }

        private let plugins: [String: any OPA.DecisionLogger]
        private let httpClientConfig: OPA.HTTPClientConfigSource?
        private let httpClientCache: OPA.HTTPClientCache?
        private let logger: Logger
        private let shutdownGracePeriod: Duration
        /// How long a migration's upload of the old buffer may take before we
        /// cancel it.
        private let migrationUploadLimit: Duration
        private let pump: DecisionLogUploadPump
        private let applied = Mutex(Applied())

        init(
            plugins: [String: any OPA.DecisionLogger],
            httpClientConfig: OPA.HTTPClientConfigSource?,
            httpClientCache: OPA.HTTPClientCache?,
            logger: Logger,
            shutdownGracePeriod: Duration = OPA.Runtime.defaultShutdownGracePeriod,
            migrationUploadLimit: Duration = OPA.Runtime.defaultShutdownGracePeriod,
            minRetrySeconds: Double = 0.1,
            finalDrainRetryInterval: Duration = .seconds(1)
        ) {
            self.plugins = plugins
            self.httpClientConfig = httpClientConfig
            self.httpClientCache = httpClientCache
            self.logger = logger
            self.shutdownGracePeriod = shutdownGracePeriod
            self.migrationUploadLimit = migrationUploadLimit
            self.pump = DecisionLogUploadPump(
                logger: logger, minRetrySeconds: minRetrySeconds, finalDrainRetryInterval: finalDrainRetryInterval)
        }

        // MARK: - Configuration

        /// Validates a resolved `decision_logs` config (nil disables decision
        /// logging), building its uploader when the upload inputs changed.
        ///
        /// - Throws: ``DecisionLogsConfigError/invalidPluginName(_:)`` when no
        ///   injected sink has the `plugin` name, or the uploader's build error.
        func stageConfig(_ config: OPA.DecisionLogsConfig?, services: [String: OPA.ServiceConfig]) throws -> Staged {
            guard let config else { return Staged(inputs: Inputs(), uploader: nil) }
            if let name = config.plugin, plugins[name] == nil {
                throw DecisionLogsConfigError.invalidPluginName(name)
            }
            let reporting = config.reporting
            var inputs = Inputs(
                console: config.consoleLogs,
                plugin: config.plugin,
                minDelaySeconds: reporting.minDelaySeconds ?? defaultMinDelaySeconds,
                maxDelaySeconds: reporting.maxDelaySeconds ?? defaultMaxDelaySeconds,
                trigger: reporting.trigger ?? .default)
            guard !config.service.isEmpty else { return Staged(inputs: inputs, uploader: nil) }
            guard let service = services[config.service] else {
                // Validation allows this only with a plugin set, like OPA.
                inputs.undefinedService = config.service
                return Staged(inputs: inputs, uploader: nil)
            }
            let upload = UploaderInputs(
                service: service,
                serviceName: config.service,
                resource: config.resource ?? defaultResourcePath,
                uploadSizeLimitBytes: reporting.uploadSizeLimitBytes ?? defaultUploadSizeLimitBytes)
            inputs.upload = UploadInputs(uploader: upload, policy: Self.bufferingPolicy(from: reporting))

            // An unchanged uploader keeps its credential caches (OAuth2 token, client-TLS cert).
            if let current = applied.withLock({
                $0.inputs.upload?.uploader == upload ? pump.settings.upload?.uploader : nil
            }) {
                return Staged(inputs: inputs, uploader: current)
            }
            let uploader = try OPA.DecisionLogUploader(
                service: service,
                serviceName: upload.serviceName,
                resource: upload.resource,
                uploadSizeLimitBytes: upload.uploadSizeLimitBytes,
                httpClientConfig: httpClientConfig,
                httpClientCache: httpClientCache,
                logger: logger)
            return Staged(inputs: inputs, uploader: uploader)
        }

        /// Applies `staged`, then calls `publish` with whether any sink takes
        /// events.
        ///
        /// New events reach the new sinks at once. When the buffer or upload
        /// service changes, we queue a migration behind the uploads queued so
        /// far. It uploads the old buffer once through its own uploader (in
        /// manual mode too, like OPA), and cancels that upload once it outlasts
        /// ``migrationUploadLimit``. By default, that's the Runtime's default
        /// shutdown grace period. Then it moves what's left to the new buffer,
        /// ahead of what it holds. With no buffer by then, we drop the leftovers
        /// with a warning. The plugin ``DecisionLogger`` sink only gets events as
        /// they're logged, like OPA's.
        func commitConfig(_ staged: Staged, publish: (_ routesEvents: Bool) -> Void) {
            applied.withLock { applied in
                defer { publish(pump.settings.routesEvents) }
                let inputs = staged.inputs
                guard inputs != applied.inputs else { return }
                if let name = inputs.undefinedService {
                    logger.warning("decision log uploads are off: decision_logs.service \(name) isn't defined")
                }

                let current = pump.settings.upload
                var upload: DecisionLogUploadPump.Upload? = nil
                if let next = inputs.upload, let uploader = staged.uploader {
                    let previous = applied.inputs.upload
                    let kept = next.uploader == previous?.uploader ? current : nil
                    // A new upload service gets a new buffer too, so the old buffer's
                    // final upload only sends events logged before the change.
                    let buffer = next.policy == previous?.policy ? kept?.buffer : nil
                    upload = DecisionLogUploadPump.Upload(
                        buffer: buffer ?? DecisionLogBuffer(policy: next.policy, logger: logger),
                        uploader: kept?.uploader ?? uploader)
                }

                var migration: (@Sendable () async -> Void)? = nil
                if let current, current.buffer !== upload?.buffer {
                    applied.migratingServices[current.uploader.serviceName, default: 0] += 1
                    migration = { [destination = upload?.buffer] in await self.migrate(current, to: destination) }
                }
                pump.reconfigure(
                    DecisionLogUploadPump.Settings(
                        console: inputs.console, upload: upload, plugin: inputs.plugin.flatMap { plugins[$0] },
                        minDelaySeconds: inputs.minDelaySeconds, maxDelaySeconds: inputs.maxDelaySeconds,
                        trigger: inputs.trigger),
                    migration: migration)
                applied.inputs = inputs
            }
        }

        /// The upload services whose pooled HTTP clients we keep across config
        /// changes: the current one, and each replaced one until its migration
        /// starts, so the uploads queued before that change keep their clients.
        var retainedServices: Set<String> {
            applied.withLock { applied in
                Set(applied.migratingServices.keys).union(applied.inputs.upload.map { [$0.uploader.serviceName] } ?? [])
            }
        }

        // MARK: - Logging

        /// Sends `event` to each enabled sink. Never performs network I/O itself.
        func log(_ event: OPA.DecisionLogEvent) async {
            var settings = pump.settings
            if settings.console {
                OPA.ConsoleDecisionLogger.emit(event, using: logger)
            }
            appending: while let buffer = settings.buffer {
                switch buffer.append(event) {
                case .accepted:
                    if settings.signalsOnAppend { pump.signal() }
                    break appending
                case .rateLimited:
                    break appending
                case .retired:
                    // A migration retired it, so the current settings have its successor.
                    settings = pump.settings
                }
            }
            if let plugin = settings.plugin {
                await plugin.log(event)
            }
        }

        // MARK: - Uploading

        /// Starts the pump's upload loop, for the first run to start.
        func start() { pump.start() }

        /// Stops uploading, for the last run to end. The queued uploads and
        /// migrations finish, so the final drain sends their leftovers, and
        /// then we drain the buffer, unless in manual mode. The shutdown grace
        /// period bounds how long we wait for this process to wind down, and
        /// when it ends we cancel what's left. A
        /// `.zero` grace period, or a cancelled caller, makes a hard stop: we
        /// cancel the uploads in flight and skip the drain. Either way, we
        /// return once the cancelled work unwinds.
        func stop() async {
            let gaveUp = await withTimeLimit(shutdownGracePeriod) {
                await self.pump.stop()
                await self.pump.finalDrain()
            }
            let hardStop = shutdownGracePeriod <= .zero || Task.isCancelled

            // Manual mode leaves the buffer to triggers.
            let settings = pump.settings
            guard !settings.isManual, let buffer = settings.buffer, !buffer.isEmpty else { return }
            if hardStop {
                logger.info("decision log hard stop left \(buffer.count) event(s) buffered")
            } else if gaveUp {
                logger.warning("decision log shutdown grace period ended with \(buffer.count) event(s) buffered")
            }
        }

        /// Whether the pump's loop runs, from ``start()`` until a ``stop()``
        /// begins. For tests and diagnostics.
        var isRunning: Bool { pump.isRunning }

        /// The pump's queued uploads and migrations that haven't ended. For
        /// tests and diagnostics.
        var queuedUploadCount: Int { pump.queuedUploadCount }

        /// The length of the pump's last backoff wait after a failed upload, 0
        /// once reset. For tests and diagnostics.
        var backoffSeconds: Double { pump.backoffSeconds }

        /// Waits for the uploads and migrations queued so far to end. For tests
        /// and diagnostics.
        func uploadsSettled() async { await pump.uploadsSettled() }

        /// Uploads everything buffered now in one attempt, after the uploads
        /// and migrations queued before it. So when a config change replaced
        /// the buffer, we also send what its migration moved to the new one.
        /// Returns at once with no upload service.
        ///
        /// - Throws: ``RuntimeError`` with code
        ///   ``RuntimeError/Code/decisionLogUploadError`` when the attempt
        ///   fails, with the unsent events buffered again, or
        ///   `CancellationError`.
        func trigger() async throws {
            do {
                try await pump.trigger()
            } catch {
                if Task.isCancelled { throw CancellationError() }
                throw RuntimeError(
                    code: .decisionLogUploadError, message: "Decision log upload failed: \(error)", cause: error)
            }
        }

        /// The current upload buffer, if any. For tests and diagnostics.
        var currentBuffer: DecisionLogBuffer? { pump.settings.buffer }

        /// Migrates away from `old`. We stop retaining its upload service, since
        /// the uploads queued before us have finished, and upload its buffer
        /// once through a throwaway client, cancelling that upload once it
        /// outlasts ``migrationUploadLimit``. Then we move the leftovers.
        private func migrate(_ old: DecisionLogUploadPump.Upload, to destination: DecisionLogBuffer?) async {
            applied.withLock { applied in
                let service = old.uploader.serviceName
                applied.migratingServices[service]? -= 1
                if applied.migratingServices[service] == 0 { applied.migratingServices[service] = nil }
            }
            let timedOut = await withTimeLimit(migrationUploadLimit) {
                _ = await self.pump.uploadOnce(old.buffer, through: old.uploader)
            }
            let leftovers = old.buffer.retire()
            if timedOut, !leftovers.isEmpty {
                logger.warning(
                    "the old decision log buffer's final upload hit its time limit: \(leftovers.count) event(s) left")
            }
            moveLeftovers(leftovers, to: destination)
        }

        /// Moves the leftovers of a replaced buffer ahead of what `destination`
        /// holds, or else the current buffer, which a later commit may have
        /// added. With neither, we drop them with a warning.
        private func moveLeftovers(_ leftovers: DecisionLogBuffer.Batch, to destination: DecisionLogBuffer?) {
            guard !leftovers.isEmpty else { return }
            guard let buffer = destination ?? pump.settings.buffer else {
                logger.warning(
                    "dropped \(leftovers.count) buffered decision log event(s): no upload service is configured")
                return
            }
            buffer.prepend(leftovers)
            pump.signal()
        }

        /// Derives the buffering policy from the resolved reporting config.
        private static func bufferingPolicy(from reporting: OPA.ReportingConfig) -> BufferingPolicy {
            if reporting.bufferType == sizeBufferType {
                return .size(
                    maxBytes: reporting.bufferSizeLimitBytes ?? defaultBufferSizeLimitBytes,
                    maxDecisionsPerSecond: reporting.maxDecisionsPerSecond)
            }
            return .event(maxEvents: Int(reporting.bufferSizeLimitEvents ?? defaultBufferSizeLimitEvents))
        }
    }
}
