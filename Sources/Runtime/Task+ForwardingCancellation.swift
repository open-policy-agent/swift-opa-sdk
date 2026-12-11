extension Task where Failure == Never {
    /// Awaits the task's value, cancelling the task if the awaiting task is cancelled.
    func valueForwardingCancellation() async -> Success {
        await withTaskCancellationHandler {
            await self.value
        } onCancel: {
            self.cancel()
        }
    }
}

/// Returns `operation`'s result, or throws `CancellationError` once this task
/// is cancelled, without waiting for an operation that ignores cancellation.
func abandoningOnCancel<T: Sendable>(
    _ operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    try Task.checkCancellation()
    let (results, continuation) = AsyncThrowingStream<T, any Error>.makeStream()
    let task = Task {
        do {
            continuation.yield(try await operation())
            continuation.finish()
        } catch {
            continuation.finish(throwing: error)
        }
    }
    // Iteration ends on cancellation, which also cancels the operation.
    continuation.onTermination = { _ in task.cancel() }
    for try await result in results { return result }
    throw CancellationError()
}

/// Runs `operation`, cancelling it once it outlasts `limit`, and returns
/// whether we did. We cancel it at once for a `limit` of zero or less, and
/// when this task is cancelled. We return once the operation unwinds.
func withTimeLimit(_ limit: Duration, _ operation: @escaping @Sendable () async -> Void) async -> Bool {
    await withTaskGroup(of: Bool.self) { group in
        group.addTask {
            await operation()
            return false
        }
        guard limit > .zero else {
            group.cancelAll()
            return true
        }
        group.addTask {
            do { try await Task.sleep(for: limit) } catch { return false }
            return true
        }
        let timedOut = await group.next() ?? false
        group.cancelAll()
        return timedOut
    }
}
