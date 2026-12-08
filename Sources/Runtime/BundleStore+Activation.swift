import Foundation
import Logging
import Rego
import Synchronization

// MARK: - Activation

extension OPA.BundleStore {
    /// Compiles bundles into a policy set, or `nil` when they have no plans.
    typealias Prepare = @Sendable ([String: OPA.Bundle]) async throws -> OPA.PreparedPolicySet?

    /// Prepares and enforces the latest bundles in `store` until it has no
    /// unhandled changes, calling `onCommit` with each policy set we enforce.
    /// Callers run one activation at a time.
    ///
    /// We only take the lock for short reads and writes, never across an `await`.
    /// Bundles only affect each other through overlapping roots, which
    /// ``nextAttempt()`` leaves out before we compile. So when a bundle set fails to
    /// prepare, one of its changed bundles is broken on its own. We find which by
    /// bisecting the changes, and hold those back until their next version.
    static func activateLatest(
        in store: borrowing Mutex<Self>, prepare: Prepare, logger: Logger,
        onCommit: (OPA.PreparedPolicySet?) -> Void = { _ in }
    ) async {
        while let generation = store.withLock({ $0.pendingWork() }) {
            await activate(in: store, prepare: prepare, logger: logger, onCommit: onCommit)
            store.withLock { $0.settle(generation) }
        }
    }

    /// An activation pass over the latest bundles. We prepare each attempt from
    /// ``nextAttempt()``, rejecting the changes that fail, until one commits or
    /// nothing is left to prepare. ``activateLatest(in:prepare:logger:onCommit:)``
    /// runs another pass when new changes arrive during this one.
    private static func activate(
        in store: borrowing Mutex<Self>, prepare: Prepare, logger: Logger,
        onCommit: (OPA.PreparedPolicySet?) -> Void
    ) async {
        // The versions that prepared without the other bundles in this pass.
        var preparedAlone: [String: UInt64] = [:]
        while true {
            let snapshot = store.withLock { $0 }
            let attempt = snapshot.nextAttempt()
            for (name, blocked) in attempt.blocked.sorted(by: { $0.key < $1.key }) {
                reject(name, version: blocked.version, error: blocked.error, stuck: false, in: store, logger: logger)
            }
            guard !attempt.isEnforced else { return }
            let changed = attempt.changed.map { (key: $0, value: attempt.candidate.bundles[$0]!) }
            var failures: [String: any Swift.Error]
            switch await preparePolicySet(
                attempt.candidate, enforced: snapshot.enforced, prepare: prepare, logger: logger)
            {
            case .success(nil)
            where snapshot.enforced.policySet != nil && changed.contains(where: { !$0.value.bundle.planFiles.isEmpty }):
                // The bundle set prepared to nil, so the changed plan files hold no plans,
                // and would switch off the active policies.
                let error = RuntimeError(code: .bundleActivationError, message: "the bundle set would have no IR plans")
                failures = Dictionary(
                    uniqueKeysWithValues: changed.filter { !$0.value.bundle.planFiles.isEmpty }.map { ($0.key, error) })
            case .success(let policySet):
                commit(attempt.candidate, policySet: policySet, in: store, logger: logger, onCommit: onCommit)
                return
            case .failure(let error):
                guard !changed.isEmpty else {
                    logger.error("Failed to apply bundle removals: \(describe(error))")
                    return
                }
                let unchecked = changed.filter { preparedAlone[$0.key] != $0.value.version }
                failures = await broken(unchecked[...], failing: error, preparedAlone: &preparedAlone, prepare: prepare)
                // When no change fails alone, they only fail together, so we hold them all back.
                if failures.isEmpty {
                    failures = Dictionary(uniqueKeysWithValues: changed.map { ($0.key, error) })
                }
            }
            // Each failure above blames at least one change, so this should be impossible.
            // We return anyway, since a pass that blames nothing would retry the same attempt forever.
            guard !failures.isEmpty else {
                logger.error("Bundle activation failed without a change to blame, stopping this pass.")
                return
            }
            for (name, versioned) in changed {
                if let error = failures[name] {
                    reject(name, version: versioned.version, error: error, stuck: true, in: store, logger: logger)
                }
            }
        }
    }

    /// The bundles in `group` that fail to prepare without the other bundles.
    /// We prepare the group, and when it fails, recurse into each half. A group
    /// that prepares is recorded in `preparedAlone`. With a `failing` error, we
    /// skip preparing the whole group, since we know it fails.
    static func broken(
        _ group: ArraySlice<(key: String, value: Versioned)>,
        failing: (any Swift.Error)? = nil,
        preparedAlone: inout [String: UInt64],
        prepare: Prepare
    ) async -> [String: any Swift.Error] {
        let error: any Swift.Error
        if let failing {
            error = failing
        } else {
            do {
                _ = try await prepare(Dictionary(uniqueKeysWithValues: group.map { ($0.key, $0.value.bundle) }))
                for (name, versioned) in group {
                    preparedAlone[name] = versioned.version
                }
                return [:]
            } catch let failure {
                error = failure
            }
        }
        guard group.count > 1 else {
            return Dictionary(uniqueKeysWithValues: group.map { ($0.key, error) })
        }
        let middle = group.startIndex + group.count / 2
        let left = await broken(group[..<middle], preparedAlone: &preparedAlone, prepare: prepare)
        let right = await broken(group[middle...], preparedAlone: &preparedAlone, prepare: prepare)
        return left.merging(right) { first, _ in first }
    }

    /// Compiles `bundles` with `customBuiltins`. A bundle set with no plans is only
    /// validated, and prepares to `nil`, which enforces nothing.
    static func prepare(
        _ bundles: [String: OPA.Bundle], customBuiltins: [String: Rego.BuiltinImpl]
    ) async throws -> OPA.PreparedPolicySet? {
        let engine = OPA.Engine(bundles: bundles, capabilities: nil, customBuiltins: customBuiltins)
        do {
            let policySet = try await engine.preparePolicySet()
            return policySet.entrypoints.isEmpty ? nil : policySet
        } catch let error as RegoError where error.code == .noPlansFoundError {
            // The engine validates the bundles before finding there are no plans.
            return nil
        }
    }

    /// Prepares `candidate`. When only data changed from `enforced`, we reuse
    /// its compiled policies.
    private static func preparePolicySet(
        _ candidate: CandidateBundleSet, enforced: EnforcedBundleSet, prepare: Prepare, logger: Logger
    ) async -> Result<OPA.PreparedPolicySet?, any Swift.Error> {
        do {
            if let change = enforced.dataChange(to: candidate) {
                logger.debug("Only bundle data changed, reusing the compiled policies.")
                return .success(
                    try await change.base.replacingData(
                        bundles: change.replacing, addingBundles: change.adding, removingBundles: change.removing))
            }
            return .success(try await prepare(candidate.bundles.mapValues(\.bundle)))
        } catch {
            return .failure(error)
        }
    }

    /// Enforces a prepared candidate bundle set, swapping in its policy set under
    /// the lock, logs the outcome, and calls `onCommit`. We discard the result
    /// when one of its bundles was removed while it was being prepared.
    private static func commit(
        _ candidate: CandidateBundleSet, policySet: OPA.PreparedPolicySet?, in store: borrowing Mutex<Self>,
        logger: Logger, onCommit: (OPA.PreparedPolicySet?) -> Void
    ) {
        let now = Date()
        guard store.withLock({ $0.commit(candidate, policySet: policySet, now: now) }) else {
            logger.debug("Discarded a prepared bundle set, since one of its bundles was removed.")
            return
        }
        let names = candidate.bundles.keys.sorted().joined(separator: ", ")
        if policySet != nil {
            logger.info("Activated bundle set: \(names).")
        } else if candidate.bundles.isEmpty {
            logger.info("No bundles are configured, so no bundles are active.")
        } else {
            logger.info("Bundle(s) \(names) have no IR plans, waiting for a bundle with plans before activating.")
        }
        onCommit(policySet)
    }

    /// Records that `version` of bundle `name` failed to activate, wrapping the
    /// error as a ``RuntimeError/Code/bundleActivationError`` for its status, and
    /// logs it. A `stuck` bundle stays out until a new version arrives. Otherwise
    /// we check it again on the next attempt. We log a repeated error at debug level.
    private static func reject(
        _ name: String, version: UInt64, error: any Swift.Error, stuck: Bool, in store: borrowing Mutex<Self>,
        logger: Logger
    ) {
        // The status message only names the cause, so it stays the same while the cause does.
        let message = "Bundle \(name) failed to activate: \(describe(error))"
        let failure = RuntimeError(code: .bundleActivationError, message: message, cause: error)
        let (isNew, hasSet) = store.withLock {
            ($0.reject(name, version: version, error: failure, stuck: stuck), $0.enforced.policySet != nil)
        }
        let kept = hasSet ? "Keeping the previous bundles." : "No bundles are active."
        if isNew {
            logger.error("\(message) \(kept)")
        } else {
            logger.debug("\(message) \(kept)")
        }
    }

    /// A RegoError's or RuntimeFailure's message and cause, or the error itself.
    private static func describe(_ error: any Swift.Error) -> String {
        if let rego = error as? RegoError {
            return rego.cause.map { "\(rego.message): \($0)" } ?? rego.message
        }
        if let failure = error as? any RuntimeFailure {
            return failure.cause.map { "\(failure.message): \($0)" } ?? failure.message
        }
        return String(describing: error)
    }
}
