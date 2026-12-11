import Foundation
import Logging
import Rego

extension OPA {
    /// Console decision logging, like OPA's `console` output.
    enum ConsoleDecisionLogger {
        /// The `type` field of every console line, like OPA's.
        static let eventType = "openpolicyagent.org/decision_logs"

        /// Logs a single event at info level as the message "Decision Log",
        /// with `type` and the event's JSON as `event` in the metadata. The
        /// JSON writes `error` as a `"<code>: <message>"` string, like OPA's
        /// console logger.
        static func emit(_ event: OPA.DecisionLogEvent, using logger: Logger) {
            guard logger.logLevel <= .info else { return }
            let json: String
            do {
                json = String(decoding: try OPA.DecisionLogEvent.consoleEncoder.encode(event), as: UTF8.self)
            } catch {
                logger.error("failed to encode decision log event \(event.decisionID): \(error)")
                return
            }
            logger.info("Decision Log", metadata: ["type": .string(eventType), "event": .string(json)])
        }
    }
}
