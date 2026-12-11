import Rego

extension OPA {
    /// A sink for decision log events, like an OPA decision log plugin.
    ///
    /// Pass named sinks to the ``OPA/Runtime`` initializer's
    /// `decisionLogPlugins` argument. When a config's `decision_logs.plugin`
    /// field explicitly names one of these sinks (which needs a matching
    /// `plugins.<name>` config entry), the Runtime sends each event to that
    /// ``DecisionLogger``, after the drop and mask policies run. Console output
    /// and service uploads stay independent of the sink.
    public protocol DecisionLogger: Sendable {
        /// Receives one event. Decisions await this call, so keep it short.
        func log(_ event: OPA.DecisionLogEvent) async
    }
}
