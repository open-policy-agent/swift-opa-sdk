import AST
import Foundation
import Rego

// MARK: - BundleStore

extension OPA {
    /// This type tracks the latest downloaded version of each configured bundle,
    /// the enforced bundle set, and the last recorded fetch attempts for each.
    ///
    /// Polls only update ``latest``. Activation (``activateLatest(in:prepare:logger:onCommit:)``)
    /// prepares candidate bundle sets off-lock, and ``commit(_:policySet:now:)`` swaps
    /// the enforced bundle set when one prepares, so the last good bundles stay
    /// enforced when a new bundle version fails.
    ///
    /// It is not thread safe on its own, so users must guard access with a
    /// mutex around it.
    struct BundleStore: Sendable {
        /// A downloaded bundle, tagged with the store ``generation`` it arrived at.
        struct Versioned: Sendable {
            var bundle: OPA.Bundle
            var version: UInt64
        }

        /// The enforced bundles and their compiled policy set.
        struct EnforcedBundleSet: Sendable {
            /// The last committed bundles. With no policy set, they are the base
            /// for later candidate bundle sets, but are not active.
            var bundles: [String: Versioned] = [:]
            var activatedAt: [String: Date] = [:]
            /// `nil` when no plans are active.
            var policySet: OPA.PreparedPolicySet?
            /// The revision of each active bundle, `nil` when none are active.
            fileprivate(set) var revisions: [String: OPA.DecisionLogEvent.BundleInfo]?

            /// The bundles that decisions run against.
            var active: [String: Versioned] {
                policySet == nil ? [:] : bundles
            }

            /// Whether moving from these bundles to `candidate` only changes data,
            /// so we can patch the active policy set instead of recompiling it.
            ///
            /// We classify each bundle that differs between the two bundle sets as
            /// replaced, added, or removed data. Any other difference (a plan file
            /// changes, or a plan bundle's roots change) needs a recompile, so we
            /// return `nil`. We also return `nil` when no policy set is active.
            func dataChange(to candidate: CandidateBundleSet) -> DataChange? {
                guard let base = policySet else { return nil }
                var change = DataChange(base: base)
                // We check every bundle in either bundle set, skipping unchanged versions.
                for name in Set(candidate.bundles.keys).union(bundles.keys) {
                    let old = bundles[name]
                    let new = candidate.bundles[name]
                    guard old?.version != new?.version else { continue }
                    switch (old?.bundle, new?.bundle) {
                    case (let old?, let new?)
                    where old.planFiles == new.planFiles && old.manifest.roots == new.manifest.roots:
                        // Same plans and roots, so we only swap in the new data.
                        change.replacing[name] = new.data
                    case (let old?, let new?) where old.planFiles.isEmpty && new.planFiles.isEmpty:
                        // A data-only bundle whose roots changed is removed and re-added.
                        change.removing.insert(name)
                        change.adding[name] = new
                    case (nil, let new?) where new.planFiles.isEmpty:
                        // A new data-only bundle.
                        change.adding[name] = new
                    case (let old?, nil) where old.planFiles.isEmpty:
                        // A removed data-only bundle.
                        change.removing.insert(name)
                    default:
                        return nil
                    }
                }
                return change
            }
        }

        /// A candidate bundle set for activation to prepare.
        struct CandidateBundleSet: Sendable {
            var bundles: [String: Versioned]

            /// Each bundle's version, which identifies the candidate bundle set.
            var versions: [String: UInt64] {
                bundles.mapValues(\.version)
            }
        }

        /// The candidate bundle set activation tries next, with the changes it leaves out.
        struct Attempt {
            var candidate: CandidateBundleSet
            /// Bundle names whose version in the candidate isn't the enforced one. Sorted.
            var changed: [String]
            /// Changes left out because they clash with other bundles, with the
            /// latest version and why. We check them again on every pass.
            var blocked: [String: (version: UInt64, error: any Swift.Error)]
            /// Whether the candidate is the enforced bundle set, so there's nothing to prepare.
            var isEnforced: Bool
        }

        /// A change from the enforced bundle set to a candidate that only touches data,
        /// so ``OPA/PreparedPolicySet/replacingData(bundles:addingBundles:removingBundles:)``
        /// can apply it without recompiling.
        struct DataChange: Sendable {
            var base: OPA.PreparedPolicySet
            var replacing: [String: AST.RegoValue] = [:]
            var adding: [String: OPA.Bundle] = [:]
            var removing: Set<String> = []
        }

        /// The last observed fetch state for a bundle (whether or not anything
        /// is enforced for it).
        struct Fetch: Sendable, Equatable {
            var lastRequest: Date?
            var lastSuccessfulRequest: Date?
            var lastSuccessfulDownload: Date?
            var etag: String = ""
            var size: Int?
            var type: String?
            var code: String?
            var message: String?
            var httpCode: Int?
            var errors: [OPA.StatusError]?

            mutating func clearError() {
                code = nil
                message = nil
                httpCode = nil
                errors = nil
            }

            mutating func recordError(code: String, message: String, httpCode: Int? = nil) {
                self.code = code
                self.message = message
                self.httpCode = httpCode
                self.errors = [OPA.StatusError(message: message)]
            }

            /// Extracts `code`/`message`/`httpCode` from the SDK's structured
            /// error types without parsing message strings. Uses the
            /// ``RuntimeError/Code`` vocabulary for `code` throughout, so the
            /// surfaced codes stay consistent across error kinds.
            mutating func recordError(from error: any Swift.Error) {
                let code: String
                let message: String
                if let failure = error as? any RuntimeFailure {
                    code = failure.code.description
                    message = failure.message
                } else {
                    code = RuntimeError.Code.internalError.description
                    message = String(describing: error)
                }
                let httpCode = (error as? BundleFetchError)?.httpStatus
                recordError(code: code, message: message, httpCode: httpCode)
            }
        }

        /// The newest downloaded version of each configured bundle, enforced or not.
        private(set) var latest: [String: Versioned] = [:]
        private(set) var enforced = EnforcedBundleSet()
        private(set) var fetch: [String: Fetch] = [:]
        /// Why the latest version of a bundle failed to activate. Cleared when
        /// a new version arrives or the bundle activates.
        private(set) var activationErrors: [String: RuntimeError] = [:]
        /// Bundle names whose latest version failed to prepare, so retrying the
        /// bundle can't help until a new version arrives.
        private(set) var stuck: Set<String> = []
        /// The ``generation`` each bundle name was last removed at. A bundle version
        /// from before its removal can't be committed. Pruned once nothing older is enforced.
        private(set) var removedAt: [String: UInt64] = [:]
        /// Incremented whenever ``latest`` changes.
        private(set) var generation: UInt64 = 0
        /// The ``generation`` activation last finished with.
        private(set) var settledGeneration: UInt64 = 0

        /// The active bundles, keyed by name.
        var bundles: [String: OPA.Bundle] {
            enforced.active.mapValues(\.bundle)
        }

        /// Whether `versioned` may be committed for bundle `name`: still configured,
        /// and not from before a removal of that bundle name.
        func isCurrent(_ name: String, _ versioned: Versioned) -> Bool {
            latest[name] != nil && versioned.version > removedAt[name, default: 0]
        }

        /// The enforced bundles that are still current. Candidate bundle sets build on this,
        /// so a removed bundle never comes back with a later change.
        private var base: [String: Versioned] {
            enforced.bundles.filter { isCurrent($0.key, $0.value) }
        }

        /// Updates the store with the results of a bundle poll attempt. Returns
        /// `true` when ``latest`` changed, so activation has work to do.
        @discardableResult
        mutating func update(name: String, _ event: OPA.BundleUpdate, now: Date) -> Bool {
            var f = fetch[name] ?? Fetch()
            f.lastRequest = now
            var changed = false

            switch event {
            case .downloaded(let bundle, let etag, let size):
                // Bundle source provided a full bundle download. New content
                // becomes the latest version, and waits for activation.
                f.lastSuccessfulRequest = now
                f.lastSuccessfulDownload = now
                f.etag = etag ?? ""
                f.size = size
                f.type = "snapshot"
                f.clearError()
                if latest[name]?.bundle != bundle {
                    generation &+= 1
                    // When a download matches the enforced version after a rejected version
                    // was loaded, we reuse the enforced version, so there's nothing to prepare.
                    if let current = enforced.bundles[name], isCurrent(name, current), current.bundle == bundle {
                        latest[name] = current
                    } else {
                        latest[name] = Versioned(bundle: bundle, version: generation)
                    }
                    activationErrors[name] = nil
                    stuck.remove(name)
                    changed = true
                }

            case .notModified(let etag):
                // Bundle source confirms we have the latest bundle. Update the
                // request clock, leave the others alone. ETag can change
                // (RFC 7232), so we update that if needed.
                f.lastSuccessfulRequest = now
                if let etag, !etag.isEmpty { f.etag = etag }
                if latest[name] == nil {
                    // Defensive: a 304 with nothing downloaded should not happen
                    // (If-None-Match is only sent after a success). Record it
                    // rather than silently succeeding.
                    f.recordError(
                        from: BundleFetchError(
                            code: .bundleLoadError,
                            message: "Source returned 304 Not Modified, but no bundle was downloaded.",
                            httpStatus: 304))
                } else {
                    f.clearError()
                }

            case .failed(let error):
                // We record a failed poll. The last-known-good bundle stays enforced.
                f.recordError(from: error)
            }

            fetch[name] = f
            return changed
        }

        /// Forgets the named bundles. An enforced bundle stays enforced until the
        /// remaining bundle set is committed. Returns `true` when ``latest``
        /// changed, so activation has work to do.
        @discardableResult
        mutating func remove(_ names: Set<String>) -> Bool {
            let dropped = names.filter { latest[$0] != nil }
            for name in names {
                latest[name] = nil
                fetch[name] = nil
                activationErrors[name] = nil
                stuck.remove(name)
            }
            guard !dropped.isEmpty else { return false }
            generation &+= 1
            for name in dropped {
                removedAt[name] = generation
            }
            return true
        }

        // MARK: Activation

        /// The ``generation`` activation should handle next, or nil when activation has
        /// already settled the current generation.
        func pendingWork() -> UInt64? {
            generation == settledGeneration ? nil : generation
        }

        /// All latest bundles, less the changes that can't activate yet. A stuck
        /// bundle keeps its enforced version. So does a change whose roots overlap
        /// an unchanged bundle, the later by name of two overlapping changes, and
        /// a plan-less change that would switch off the active policies.
        ///
        /// Activation calls this before each prepare, and prepares the attempt's candidate.
        func nextAttempt() -> Attempt {
            let base = base
            var bundles = latest
            for name in stuck {
                bundles[name] = base[name]
            }
            var blocked: [String: (version: UInt64, error: any Swift.Error)] = [:]
            func isChanged(_ name: String) -> Bool {
                bundles[name]?.version != base[name]?.version
            }
            func block(_ errors: [String: any Swift.Error]) {
                for (name, error) in errors {
                    // Only changes are blocked, so each still holds its latest version.
                    blocked[name] = (bundles[name]!.version, error)
                    bundles[name] = base[name]
                }
            }
            // The base never overlaps itself, so every clash involves a change. Putting
            // back a change's enforced version can expose a new clash, so we repeat.
            while true {
                let overlaps = Self.rootOverlaps(bundles.mapValues(\.bundle.manifest.roots)).filter {
                    isChanged($0.key)
                }
                if !overlaps.isEmpty {
                    // We block changes that overlap unchanged bundles first, since putting
                    // them back can clear their clashes with other changes.
                    var losing = overlaps.filter { $0.value.contains { !isChanged($0) } }
                    if losing.isEmpty {
                        // Only changes overlap, so we let them through by name, each
                        // unless it overlaps one already let through.
                        var ahead: Set<String> = []
                        for (name, partners) in overlaps.sorted(by: { $0.key < $1.key }) {
                            if partners.isDisjoint(with: ahead) {
                                ahead.insert(name)
                            } else {
                                losing[name] = partners
                            }
                        }
                    }
                    block(
                        losing.mapValues { partners in
                            RuntimeError(
                                code: .bundleRootConflictError,
                                message: "roots overlap bundle(s) \(partners.sorted().joined(separator: ", "))")
                        })
                    continue
                }
                guard !bundles.values.contains(where: { !$0.bundle.planFiles.isEmpty }) else { break }
                let dropping = bundles.keys.filter {
                    isChanged($0) && !(enforced.active[$0]?.bundle.planFiles.isEmpty ?? true)
                }.sorted()
                guard !dropping.isEmpty else { break }
                let error = RuntimeError(
                    code: .bundleActivationError,
                    message: "bundle(s) \(dropping.joined(separator: ", ")) would leave the bundle set with no IR plans"
                )
                block(Dictionary(uniqueKeysWithValues: dropping.map { ($0, error) }))
            }
            let candidate = CandidateBundleSet(bundles: bundles)
            return Attempt(
                candidate: candidate, changed: bundles.keys.filter(isChanged).sorted(), blocked: blocked,
                isEnforced: candidate.versions == enforced.bundles.mapValues(\.version))
        }

        /// Each bundle's partners whose roots overlap one of its own, keyed by
        /// bundle name. A bundle's own roots may overlap each other.
        ///
        /// We put roots in `/a/b/` form (dropping empty segments), so a string
        /// prefix is a path prefix, then sort them. Each root's descendants then
        /// follow it directly, so we only scan forward while the prefix matches.
        ///
        /// FUTURE: Use swift-opa's root overlap check here if its public API ever
        /// reports the overlapping bundles.
        static func rootOverlaps(_ roots: [String: [String]]) -> [String: Set<String>] {
            let entries = roots.flatMap { name, roots in
                roots.map { root -> (bundle: String, path: String) in
                    let trimmed = root.split(separator: "/").joined(separator: "/")
                    return (name, trimmed.isEmpty ? "/" : "/\(trimmed)/")
                }
            }.sorted { $0.path < $1.path }

            var overlaps: [String: Set<String>] = [:]
            func link(_ a: String, _ b: String) {
                guard a != b else { return }
                overlaps[a, default: []].insert(b)
                overlaps[b, default: []].insert(a)
            }
            var start = 0
            while start < entries.count {
                // A group of entries with the same root.
                var end = start + 1
                while end < entries.count, entries[end].path == entries[start].path {
                    end += 1
                }
                let group = Set(entries[start..<end].map(\.bundle))
                for a in group {
                    for b in group {
                        link(a, b)
                    }
                }
                for descendant in entries[end...] {
                    guard descendant.path.hasPrefix(entries[start].path) else { break }
                    for ancestor in group {
                        link(ancestor, descendant.bundle)
                    }
                }
                start = end
            }
            return overlaps
        }

        /// Enforces `candidate` with its policy set. A `nil` policy set keeps the
        /// bundles as the base for later candidate bundle sets, but none are active. Skipped
        /// (returns `false`) when one of its bundles was removed while it was being prepared.
        @discardableResult
        mutating func commit(_ candidate: CandidateBundleSet, policySet: OPA.PreparedPolicySet?, now: Date) -> Bool {
            guard candidate.bundles.allSatisfy({ isCurrent($0.key, $0.value) }) else { return false }
            var next = EnforcedBundleSet(bundles: candidate.bundles, policySet: policySet)
            for (name, versioned) in candidate.bundles {
                if policySet != nil {
                    let unchanged = enforced.active[name]?.version == versioned.version
                    next.activatedAt[name] = unchanged ? enforced.activatedAt[name] : now
                }
                // An older version staying enforced keeps the latest version's error.
                if latest[name]?.version == versioned.version {
                    activationErrors[name] = nil
                }
            }
            next.revisions =
                next.active.isEmpty ? nil : next.active.mapValues { .init(revision: $0.bundle.manifest.revision) }
            enforced = next
            return true
        }

        /// Records why `version` of bundle `name` failed to activate, if it's still the
        /// latest. A `stuck` bundle is left out until a new version arrives.
        /// Returns `true` when the error is new, so the caller can log it once.
        @discardableResult
        mutating func reject(_ name: String, version: UInt64, error: RuntimeError, stuck: Bool) -> Bool {
            guard latest[name]?.version == version else { return false }
            let isNew = activationErrors[name]?.message != error.message
            activationErrors[name] = error
            if stuck {
                self.stuck.insert(name)
            }
            return isNew
        }

        /// Marks `generation` as handled, so ``pendingWork()`` skips it, and
        /// forgets removals that no enforced bundle predates.
        mutating func settle(_ generation: UInt64) {
            settledGeneration = generation
            removedAt = removedAt.filter { name, removed in
                enforced.bundles[name].map { $0.version < removed } ?? false
            }
        }

        // MARK: Status

        /// Snapshot of every configured bundle's status plus the actual
        /// enforced `OPA.Bundle` values for each.
        func activeBundles() -> [String: OPA.BundleStatus] {
            var out: [String: OPA.BundleStatus] = [:]
            let names = Set(enforced.active.keys).union(fetch.keys)
            out.reserveCapacity(names.count)
            for name in names {
                out[name] = OPA.BundleStatus(
                    metadata: metadata(for: name), bundle: enforced.active[name]?.bundle)
            }
            return out
        }

        /// Snapshot of every configured bundle's status metadata. For this info
        /// plus the bundle contents, see ``activeBundles``.
        func activeBundleMetadata() -> [String: OPA.BundleStatusMetadata] {
            var out: [String: OPA.BundleStatusMetadata] = [:]
            let names = Set(enforced.active.keys).union(fetch.keys)
            out.reserveCapacity(names.count)
            for name in names {
                out[name] = metadata(for: name)
            }
            return out
        }

        /// Builds a bundle's status metadata. It returns the fetch error for a
        /// failed poll, and otherwise the activation error for a failed activation.
        private func metadata(for name: String) -> OPA.BundleStatusMetadata {
            var f = fetch[name]
            if f?.code == nil, let activationError = activationErrors[name] {
                f?.recordError(from: activationError)
            }
            let etag = f?.etag
            return OPA.BundleStatusMetadata(
                name: name,
                activeRevision: enforced.active[name]?.bundle.manifest.revision ?? "",
                etag: (etag?.isEmpty ?? true) ? nil : etag,
                size: f?.size,
                type: f?.type,
                lastRequest: f?.lastRequest,
                lastSuccessfulRequest: f?.lastSuccessfulRequest,
                lastSuccessfulDownload: f?.lastSuccessfulDownload,
                lastSuccessfulActivation: enforced.activatedAt[name],
                code: f?.code,
                message: f?.message,
                httpCode: f?.httpCode,
                errors: f?.errors)
        }
    }
}
