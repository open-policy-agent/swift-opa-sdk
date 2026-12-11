import AST
import Foundation
import Rego

extension OPA {
    /// A single decision log event.
    ///
    /// This is the Swift equivalent of OPA's `EventV1`. It captures the state
    /// of a single policy decision: what was asked (`path`/`query`), the
    /// `input` provided, the `result` produced, and bookkeeping metadata
    /// (`labels`, bundle revisions, timestamp, and any masking that was
    /// applied).
    ///
    /// Events are built in ``OPA/Runtime/decision(_:input:decisionID:)`` after
    /// a decision is evaluated (or fails), and run through the drop/mask
    /// policies. The decision log pipeline then sends each one to the console,
    /// the upload buffer and the plugin ``DecisionLogger`` sink specified in
    /// its config.
    ///
    /// ## v1 scope
    ///
    /// The following OPA `EventV1` fields are intentionally omitted for now:
    /// `metrics`, `nd_builtin_cache`, and `request_context`.
    public struct DecisionLogEvent: Codable, Sendable, Equatable {
        /// Deployment labels, sourced from `config.labels` plus SDK-provided
        /// identifiers (`id`, `version`).
        public var labels: [String: String]

        /// The unique identifier for this decision.
        public var decisionID: String

        /// The OPA-style policy path that was queried (e.g. `authz/allow`).
        /// Used when the query is a plain data-document lookup.
        public var path: String?

        /// The raw query string, retained when it isn't a plain data path.
        public var query: String?

        /// The input document provided to the decision.
        public var input: AST.RegoValue?

        /// The (possibly masked) result of the decision.
        public var result: AST.RegoValue?

        /// When the decision was made. Coded as an RFC3339 string with up to
        /// microsecond precision, like OPA.
        public var timestamp: Date {
            get { _timestamp.date }
            set { _timestamp.date = newValue }
        }

        // Stored behind a wrapper so `Codable` can still be synthesized. A
        // property wrapper would have to be public.
        private var _timestamp: RFC3339Timestamp

        /// Revisions of the bundles that were active at decision time,
        /// keyed by bundle name.
        public var bundles: [String: BundleInfo]?

        /// JSON pointer paths removed by the mask policy (`op: remove`).
        public var erased: [String]?

        /// JSON pointer paths modified by the mask policy (`op: upsert`).
        public var masked: [String]?

        /// Why the decision failed, with no `result`. An empty result has no
        /// error (like OPA's server), but an unserved query is `opa_undefined_error`.
        public var error: DecisionError?

        /// Per-bundle revision info.
        public struct BundleInfo: Codable, Sendable, Equatable {
            public var revision: String

            public init(revision: String) {
                self.revision = revision
            }
        }

        /// A failed decision's error, coded as `{"code", "message"}` like OPA's
        /// `topdown.Error` (without its `location`). Console lines write it as
        /// `"<code>: <message>"`, like OPA's console logger.
        public struct DecisionError: Codable, Sendable, Equatable {
            /// An OPA error code, e.g. `eval_conflict_error`.
            public var code: String
            public var message: String

            public init(code: String, message: String) {
                self.code = code
                self.message = message
            }

            private enum CodingKeys: String, CodingKey {
                case code, message
            }

            public func encode(to encoder: any Encoder) throws {
                if encoder.userInfo[DecisionError.asText] as? Bool == true {
                    var container = encoder.singleValueContainer()
                    try container.encode(text)
                    return
                }
                var container = encoder.container(keyedBy: CodingKeys.self)
                try container.encode(code, forKey: .code)
                try container.encode(message, forKey: .message)
            }
        }

        public init(
            labels: [String: String] = [:],
            decisionID: String,
            path: String? = nil,
            query: String? = nil,
            input: AST.RegoValue? = nil,
            result: AST.RegoValue? = nil,
            timestamp: Date,
            bundles: [String: BundleInfo]? = nil,
            erased: [String]? = nil,
            masked: [String]? = nil,
            error: DecisionError? = nil
        ) {
            self.labels = labels
            self.decisionID = decisionID
            self.path = path
            self.query = query
            self.input = input
            self.result = result
            self._timestamp = RFC3339Timestamp(date: timestamp)
            self.bundles = bundles
            self.erased = erased
            self.masked = masked
            self.error = error
        }

        enum CodingKeys: String, CodingKey {
            case labels
            case decisionID = "decision_id"
            case path
            case query
            case input
            case result
            case _timestamp = "timestamp"
            case bundles
            case erased
            case masked
            case error
        }
    }
}

extension OPA.DecisionLogEvent.DecisionError {
    /// An encoder `userInfo` key that codes the error as its ``text``.
    static let asText = CodingUserInfoKey(rawValue: "swift-opa.decisionError.asText")!

    /// `"<code>: <message>"`, like a `topdown.Error`'s `Error()` method.
    var text: String { "\(code): \(message)" }

    /// Generic OPA error for a cancelled caller.
    static let cancelled = Self(code: "eval_cancel_error", message: "caller cancelled query execution")

    /// OPA SDK's error for an undefined decision on `path`.
    static func undefined(_ path: String) -> Self {
        Self(code: "opa_undefined_error", message: "\(path) decision was undefined")
    }

    /// Maps the error of a decision on `path` to the appropriate OPA error code.
    /// A decision with no enforced bundles is undefined, and other non-engine
    /// errors are `internal_error` (as in OPA's server).
    init(_ error: any Swift.Error, path: String) {
        switch error {
        case let error as RegoError:
            self.init(error.code, message: error.message, path: path)
        case let error as RuntimeError where error.code == .bundleUnpreparedError:
            self = .undefined(path)
        default:
            // Its description may carry evaluated values.
            self.init(code: "internal_error", message: "internal error")
        }
    }

    /// Maps an engine error to OPA's error codes. Masks don't apply to errors,
    /// so we only keep messages that can't contain input or data values, and
    /// replace the rest with fixed ones (OPA's, where it has one).
    init(_ code: RegoError.Code, message: String, path: String) {
        switch code {
        // Kept messages. Halts have fixed reasons.
        case .halt:
            self.init(code: "eval_builtin_error", message: message)
        // Names the caller's query, which the event already holds.
        case .unsupportedQuery:
            self.init(code: "eval_internal_error", message: message)

        // Fixed messages.
        case .assignOnceError:
            self.init(code: "eval_conflict_error", message: "rule produced conflicting values")
        case .objectInsertOnceError:
            self.init(code: "eval_conflict_error", message: "object keys must be unique")
        // Only surface with strict builtins.
        case .argumentCountMismatch:
            self.init(code: "eval_type_error", message: "argument count mismatch")
        case .argumentTypeMismatch:
            self.init(code: "eval_type_error", message: "argument type mismatch")
        case .evaluationCancelled:
            self = .cancelled
        // An unserved query, like OPA's SDK's undefined decision.
        case .unknownQuery:
            self = .undefined(path)
        default:
            self.init(code: "eval_internal_error", message: Self.fixedMessage(code))
        }
    }

    /// A short description of an engine error `code`.
    private static func fixedMessage(_ code: RegoError.Code) -> String {
        switch code {
        case .internalError: return "internal error"
        case .storePathNotFound: return "path not found"
        case .storeSyncNotSupported: return "store does not support synchronous reads"
        case .maxCallDepthExceeded: return "max call depth exceeded"
        case .invalidDataType: return "invalid data type"
        case .invalidOperand: return "invalid operand"
        case .invalidArgumentError: return "invalid argument"
        case .requiresAsyncEvaluation: return "plan requires async evaluation"
        case .unknownDynamicFunction: return "unknown dynamic function"
        default: return "evaluation error"
        }
    }
}

/// Codes a `Date` as an OPA-style RFC3339 string, so the wire format doesn't
/// depend on the caller's `JSONEncoder.dateEncodingStrategy`.
private struct RFC3339Timestamp: Codable, Sendable, Equatable {
    var date: Date

    init(date: Date) {
        self.date = date
    }

    /// Foundation's parser is lenient (Feb 29 rolls over, Julian dates before
    /// 1582), which doesn't matter for decoding logs.
    private static let parseStyle = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let s = try container.decode(String.self)
        guard let date = try? Self.parseStyle.parse(s) else {
            throw DecodingError.dataCorruptedError(
                in: container, debugDescription: "invalid RFC3339 timestamp: \(s)")
        }
        self.date = date
    }

    func encode(to encoder: Encoder) throws {
        guard let s = OPA.DecisionLogEvent.timestampString(date) else {
            throw EncodingError.invalidValue(
                date,
                .init(
                    codingPath: encoder.codingPath,
                    debugDescription: "timestamp not representable as RFC3339 (years 0-9999)"))
        }
        var container = encoder.singleValueContainer()
        try container.encode(s)
    }
}

extension OPA.DecisionLogEvent {
    /// Encoder for event JSON.
    static let jsonEncoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }()

    /// Encoder for console lines, which write `error` as a string like OPA's
    /// console logger.
    static let consoleEncoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        e.userInfo[DecisionError.asText] = true
        return e
    }()

    /// Formats the whole seconds of a timestamp, in UTC.
    private static let secondsStyle = Date.ISO8601FormatStyle()

    /// Seconds since 2001 from 0000-01-01T00:00:00Z up to 10000-01-01T00:00:00Z,
    /// the years RFC3339 can write.
    private static let representableSeconds: Range<TimeInterval> = -63_145_526_400..<252_423_993_600

    /// Formats `date` in UTC as RFC3339, to microseconds (finer digits of a
    /// `Date` are float noise) with trailing zeros trimmed. Nil for NaN,
    /// infinities, and dates outside years 0-9999.
    static func timestampString(_ date: Date) -> String? {
        let ref = date.timeIntervalSinceReferenceDate
        guard representableSeconds.contains(ref) else { return nil }
        var seconds = ref.rounded(.down)
        var micros = Int(((ref - seconds) * 1_000_000).rounded())
        if micros == 1_000_000 {
            seconds += 1
            micros = 0
        }
        guard representableSeconds.contains(seconds) else { return nil }

        let whole = Date(timeIntervalSinceReferenceDate: seconds).formatted(secondsStyle)
        guard micros > 0 else { return whole }
        var fraction = String(micros)
        fraction = String(repeating: "0", count: 6 - fraction.count) + fraction
        while fraction.last == "0" { fraction.removeLast() }
        return whole.dropLast() + "." + fraction + "Z"
    }
}
