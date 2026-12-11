import Rego

extension OPA.Runtime {
    /// The SDK release version.
    static let sdkVersion = "0.0.5"

    /// The decision log `version` label, like OPA's `labels.version`.
    static let decisionLogVersionLabel = "swift-opa-sdk-\(sdkVersion)"
}
