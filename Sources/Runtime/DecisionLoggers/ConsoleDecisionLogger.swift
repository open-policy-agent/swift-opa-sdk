import Foundation
import Logging
import Rego

extension OPA {
    /// Console decision logging, mirroring OPA's `console` output.
    enum ConsoleDecisionLogger {
        /// Emits a single event as a JSON line via `logger` at info level, with
        /// `error` as a `"<code>: <message>"` string like OPA's console logger.
        static func emit(_ event: OPA.DecisionLogEvent, using logger: Logger) {
            let line: String
            do {
                let data = try OPA.DecisionLogEvent.consoleEncoder.encode(event)
                line = String(decoding: data, as: UTF8.self)
            } catch {
                logger.error("failed to encode decision log event \(event.decisionID): \(error)")
                return
            }
            logger.info("\(line)")
        }
    }
}
