import Foundation
import Pnp
#if canImport(UIKit)
import UIKit

/// The prover's pause in the background (`TransactionProver.pauseInBackground`),
/// the counterpart of React Native's `autoPauseInBackground`: a proof in flight
/// is parked (`pnp_pause(0)`) when the app enters the background, and released
/// (`pnp_resume(0)`) when it becomes active again.
///
/// - Only the proof of this prover counts: a transition with no call in flight
///   does nothing, and a call that begins while the app is already in the
///   background is not paused (a proof an app runs under a background task is
///   its own to keep running).
/// - `inactive` (a call, the app switcher) is left alone, as React Native
///   leaves it: it is short, and the next transition is one of the two.
/// - A proof the app parked itself (`pause()`, which tells ``pausedByApp()``) is not
///   released by the app becoming active: only a park made here is released here. An app's
///   pause that comes after the park made here takes it over, so the release does not undo
///   it, and one that comes before it (the proof not yet parked) is not parked over.
/// - The library parks nothing before a job exists: while the call is still in
///   the accelerator's probe or its set-up `pnp_pause(0)` is refused with
///   `PNP_ERR_HANDLE`, and the park is asked again shortly until the job is
///   there, the call ends or the app is active again.
///
/// The notifications are observed on the posting thread, so a test can post
/// them by hand.
final class BackgroundPause: @unchecked Sendable {
    private let lock = NSLock()
    private let center: NotificationCenter
    private var observers: [NSObjectProtocol] = []
    /// Calls of the prover between `begin()` and `end()`.
    private var proving = 0
    /// The app entered the background while a call was in flight and no park is
    /// in place yet.
    private var wantPause = false
    /// The proof is parked by this object.
    private var pausedByUs = false
    /// The app parked the proof itself (`TransactionProver.pause()`): this object neither
    /// takes that pause over nor releases it, whether it came before or after a park made here.
    private var byApp = false
    /// A retry of the park is scheduled.
    private var retrying = false

    static let retry = DispatchTimeInterval.milliseconds(20)

    init(center: NotificationCenter = .default) {
        self.center = center
        observers = [
            center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil) {
                [weak self] _ in self?.didEnterBackground()
            },
            center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) {
                [weak self] _ in self?.didBecomeActive()
            },
        ]
    }

    deinit {
        observers.forEach(center.removeObserver)
    }

    /// A proof of the prover begins.
    func begin() {
        lock.lock()
        proving += 1
        lock.unlock()
    }

    /// A proof of the prover ended. The runtime clears a pause at the end of
    /// every job, so nothing is left to release.
    func end() {
        lock.lock()
        proving -= 1
        if proving == 0 {
            wantPause = false
            pausedByUs = false
            byApp = false
        }
        lock.unlock()
    }

    /// The app's `pause()` succeeded: a park made here that it covers is the app's from now on,
    /// and the app releases it.
    func pausedByApp() {
        lock.lock()
        byApp = true
        pausedByUs = false
        wantPause = false
        lock.unlock()
    }

    /// The app's `resume()` succeeded.
    func resumedByApp() {
        lock.lock()
        byApp = false
        pausedByUs = false
        wantPause = false
        lock.unlock()
    }

    /// True while this object holds a proof parked.
    var isPaused: Bool {
        lock.lock()
        defer { lock.unlock() }
        return pausedByUs
    }

    private func didEnterBackground() {
        lock.lock()
        if proving > 0 && !byApp { wantPause = true }
        park()
        lock.unlock()
    }

    private func didBecomeActive() {
        lock.lock()
        wantPause = false
        if pausedByUs {
            // PNP_ERR_HANDLE: the job ended meanwhile; there is nothing to release.
            let rc = pnp_resume(0)
            if rc == PNP_OK || rc == PNP_ERR_HANDLE { pausedByUs = false }
        }
        lock.unlock()
    }

    /// Parks the proof when the app is in the background and a call wants it,
    /// under `lock`.
    private func park() {
        guard wantPause, !pausedByUs, !byApp, proving > 0 else { return }
        var snapshot = PnpProgress()
        if pnp_progress(0, &snapshot) == PNP_OK, snapshot.state == UInt64(PNP_PROGRESS_PAUSED) {
            // The app parked it already, and releases it itself.
            wantPause = false
            return
        }
        switch pnp_pause(0) {
        case PNP_OK:
            pausedByUs = true
            wantPause = false
        default:
            guard !retrying else { return }
            retrying = true
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + Self.retry) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                self.retrying = false
                self.park()
                self.lock.unlock()
            }
        }
    }
}
#else
/// Without UIKit there is no lifecycle to follow: `pauseInBackground` has no effect.
final class BackgroundPause: @unchecked Sendable {
    func begin() {}
    func end() {}
    func pausedByApp() {}
    func resumedByApp() {}
    var isPaused: Bool { false }
}
#endif
