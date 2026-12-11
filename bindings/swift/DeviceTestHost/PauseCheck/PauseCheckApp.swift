import CryptoKit
import PartyNightProver
import SwiftUI
import UIKit
import os

/// A small app for checking the prover's pause in the background on a real
/// iPhone (scripts/test-swift-package.sh --device --pause-check drives it from
/// the UI test beside it). "Start proof" proves an embedded fixture at seed 42
/// again and again through the async API, and the app records what the library
/// reports while the app is sent to the background and brought back: the
/// progress state, sampled every 50 ms from a thread of its own, against the
/// two lifecycle notifications. The `state` label shows the library's state, the
/// `report` label the verdict (`RESULT PASS` or `RESULT FAIL`) and the `log`
/// label the timeline; the same text goes to the device log (subsystem
/// `com.cardananium.prover.pausecheck`) and to `Documents/pnp-swift-tests/pause-check.txt`.
@main
struct PauseCheckApp: App {
    var body: some Scene {
        WindowGroup { PauseCheckView() }
    }
}

struct PauseCheckView: View {
    @StateObject private var check = PauseCheck()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button("Start proof") { check.start() }
                .accessibilityIdentifier("start")
            Text(check.state).accessibilityIdentifier("state")
            Text(check.report).accessibilityIdentifier("report")
            ScrollView {
                Text(check.log)
                    .font(.system(size: 9, design: .monospaced))
                    .accessibilityIdentifier("log")
            }
        }
        .padding()
    }
}

/// The golden digest of an embedded fixture at seed 42
/// (rust/crates/test/pnp-conformance/goldens/tx.txt).
private let fixture = "fallible-transfer"
private let golden = "c9db04cebd1b81098cef11c9ac314a1a6e327e589d0da4e81adf6cb931ea0775"

final class PauseCheck: ObservableObject {
    @Published var state = "NOT STARTED"
    @Published var report = "NOT STARTED"
    @Published var log = ""

    private let recorder = Recorder()
    private let logger = Logger(subsystem: "com.cardananium.prover.pausecheck", category: "check")
    private var started = false
    private var timer: DispatchSourceTimer?
    private var observers: [NSObjectProtocol] = []
    private var backgroundTask = UIBackgroundTaskIdentifier.invalid

    func start() {
        guard !started else { return }
        started = true
        UIApplication.shared.isIdleTimerDisabled = true
        let asked = UserDefaults.standard.integer(forKey: "iterations")
        let iterations = asked > 0 ? asked : 12
        recorder.onLine = { [weak self] line in
            self?.logger.notice("\(line, privacy: .public)")
        }
        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: nil) { [weak self] _ in
                guard let self else { return }
                // Time to keep sampling while the app is in the background.
                self.backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "pause-check") { [weak self] in
                    self?.endBackgroundTask()
                }
                self.recorder.enteredBackground()
            },
            center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: nil) { [weak self] _ in
                self?.recorder.becameActive()
                self?.endBackgroundTask()
            },
        ]
        report = "RUNNING"
        Task.detached { [self] in await run(iterations) }
    }

    private func endBackgroundTask() {
        if backgroundTask != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTask)
            backgroundTask = .invalid
        }
    }

    private func run(_ iterations: Int) async {
        do {
            let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            let cache = caches.appendingPathComponent("pnp-pause-check/zk-params", isDirectory: true)
            let scratch = caches.appendingPathComponent("pnp-pause-check/scratch", isDirectory: true)
            try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
            let source = Bundle.main.url(forResource: "Artefacts", withExtension: nil)?.path
            recorder.note("artefacts from \(source ?? "the network")")
            try await onThread { try ArtefactFetch.fetch(network: .testnet02, into: cache, source: source) }
            let prover = TransactionProver(network: .testnet02, artefactDir: cache, scratchDir: scratch)
            recorder.note("pauseInBackground \(prover.pauseInBackground), \(iterations) x \(fixture)")
            startSampling(prover)
            for index in 1...iterations {
                recorder.proving(index)
                let proven = try await prover.proveFixture(fixture, seed: 42)
                let digest = SHA256.hash(data: proven).map { String(format: "%02x", $0) }.joined()
                recorder.proved(index, matches: digest == golden)
            }
            timer?.cancel()
            let verdict = recorder.verdict(iterations: iterations)
            publish(verdict)
        } catch {
            timer?.cancel()
            publish("RESULT FAIL\nerror: \(error)\n" + recorder.text())
        }
    }

    private func startSampling(_ prover: TransactionProver) {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "pause-check.sampler", qos: .userInitiated))
        timer.schedule(deadline: .now(), repeating: .milliseconds(50))
        timer.setEventHandler { [weak self] in
            guard let self, let snapshot = try? prover.progress() else { return }
            let name = self.recorder.sample(snapshot)
            DispatchQueue.main.async { if self.state != name { self.state = name } }
        }
        timer.resume()
        self.timer = timer
    }

    private func publish(_ verdict: String) {
        let text = recorder.text()
        // Where scripts/test-swift-package.sh copies a device run's files from.
        let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("pnp-swift-tests", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try? (verdict + "\n" + text).write(to: directory.appendingPathComponent("pause-check.txt"),
                                          atomically: true, encoding: .utf8)
        logger.notice("\(verdict, privacy: .public)")
        DispatchQueue.main.async {
            self.report = verdict
            self.log = text
            UIApplication.shared.isIdleTimerDisabled = false
        }
    }

    private func onThread<T>(_ work: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            Thread.detachNewThread { continuation.resume(with: Result { try work() }) }
        }
    }
}

/// What the check saw, from any thread.
final class Recorder: @unchecked Sendable {
    private let lock = NSLock()
    private let origin = Date()
    private var lines: [String] = []
    var onLine: ((String) -> Void)?

    private var lastState = ""
    private var inBackground = false
    private var cycles = 0
    private var enteredAt = Date.distantPast
    /// A `proveFixture` call is in flight (the library's own state is IDLE
    /// for a moment between the proofs of one transaction).
    private var inFlight = false
    private var inFlightAtEnter = false
    private var windowMs = 0.0
    private var pausedSamples = 0
    private var firstPausedMs = -1.0
    /// A thread inside a block when the pause is raised finishes it, so the
    /// byte count settles a moment after the first PAUSED sample; it must not
    /// move after that.
    static let settleMs = 500.0
    private var settledBytes: UInt64?
    private var lastPausedBytes: UInt64 = 0
    private var runningAfterResume = false
    private var maxMsPausedSinceEnter: UInt64 = 0
    private var proofsMatching = 0
    private var proofsMade = 0
    private var latest = PnpProgress()

    private func stamp() -> String { String(format: "%8.0f ms", Date().timeIntervalSince(origin) * 1000) }

    private func add(_ line: String) {
        let full = "\(stamp())  \(line)"
        lines.append(full)
        onLine?(full)
    }

    func note(_ line: String) {
        lock.lock(); defer { lock.unlock() }
        add(line)
    }

    func enteredBackground() {
        lock.lock(); defer { lock.unlock() }
        inBackground = true
        cycles += 1
        enteredAt = Date()
        inFlightAtEnter = inFlight
        pausedSamples = 0
        settledBytes = nil
        maxMsPausedSinceEnter = 0
        runningAfterResume = false
        add("didEnterBackground (a call is \(inFlight ? "in flight" : "not in flight"); library state \(lastState), proofs_done \(latest.proofs_done), bytes_done \(latest.bytes_done))")
    }

    func becameActive() {
        lock.lock(); defer { lock.unlock() }
        guard inBackground else { add("didBecomeActive"); return }
        inBackground = false
        windowMs = Date().timeIntervalSince(enteredAt) * 1000
        add("didBecomeActive after \(Int(windowMs)) ms in the background (library state \(lastState), proofs_done \(latest.proofs_done), bytes_done \(latest.bytes_done))")
    }

    /// The state's name; a line when it changes.
    func sample(_ p: PnpProgress) -> String {
        lock.lock(); defer { lock.unlock() }
        let name = Self.name(p.state)
        latest = p
        if name != lastState {
            add("state \(lastState.isEmpty ? "-" : lastState) -> \(name): proofs_done \(p.proofs_done)/\(p.proofs_total), bytes_done \(p.bytes_done), ms_paused \(p.ms_paused)")
            lastState = name
        }
        if cycles > 0 { maxMsPausedSinceEnter = max(maxMsPausedSinceEnter, p.ms_paused) }
        if inBackground, p.state == UInt64(PNP_PROGRESS_PAUSED) {
            let sinceEnter = Date().timeIntervalSince(enteredAt) * 1000
            if pausedSamples == 0 { firstPausedMs = sinceEnter }
            if settledBytes == nil, sinceEnter - firstPausedMs >= Self.settleMs { settledBytes = p.bytes_done }
            if settledBytes != nil { lastPausedBytes = p.bytes_done }
            pausedSamples += 1
        }
        if !inBackground, cycles > 0, p.state == UInt64(PNP_PROGRESS_RUNNING) { runningAfterResume = true }
        return name
    }

    func proving(_ index: Int) {
        lock.lock(); defer { lock.unlock() }
        inFlight = true
    }

    func proved(_ index: Int, matches: Bool) {
        lock.lock(); defer { lock.unlock() }
        inFlight = false
        proofsMade += 1
        if matches { proofsMatching += 1 }
        add("proof \(index): digest \(matches ? "is the golden" : "DIFFERS")")
    }

    func text() -> String {
        lock.lock(); defer { lock.unlock() }
        return lines.joined(separator: "\n")
    }

    func verdict(iterations: Int) -> String {
        lock.lock(); defer { lock.unlock() }
        var failures: [String] = []
        if cycles == 0 { failures.append("the app never entered the background") }
        if !inFlightAtEnter { failures.append("no proof call was in flight at the background") }
        if pausedSamples == 0 { failures.append("the library never reported PAUSED in the background") }
        if settledBytes == nil { failures.append("the park did not last \(Int(Self.settleMs)) ms") }
        if let settled = settledBytes, settled != lastPausedBytes {
            failures.append("bytes_done moved while parked (\(settled) -> \(lastPausedBytes))")
        }
        if firstPausedMs > 3000 { failures.append("the park took \(Int(firstPausedMs)) ms") }
        if !runningAfterResume { failures.append("no RUNNING sample after the app was active again") }
        if Double(maxMsPausedSinceEnter) < windowMs * 0.5 { failures.append("ms_paused \(maxMsPausedSinceEnter) is under half of the \(Int(windowMs)) ms window") }
        if proofsMade != iterations { failures.append("\(proofsMade) of \(iterations) proofs finished") }
        if proofsMatching != iterations { failures.append("\(iterations - proofsMatching) proofs differ from the golden digest") }
        let facts = "background window \(Int(windowMs)) ms, PAUSED sampled \(pausedSamples) times, first at \(Int(firstPausedMs)) ms, bytes_done once settled \(settledBytes.map(String.init) ?? "-") -> \(lastPausedBytes), largest ms_paused \(maxMsPausedSinceEnter), proofs \(proofsMade)/\(iterations), golden \(proofsMatching)"
        return failures.isEmpty ? "RESULT PASS\n\(facts)" : "RESULT FAIL\n\(failures.joined(separator: "; "))\n\(facts)"
    }

    private static func name(_ state: UInt64) -> String {
        switch state {
        case UInt64(PNP_PROGRESS_RUNNING): return "RUNNING"
        case UInt64(PNP_PROGRESS_PAUSED): return "PAUSED"
        default: return "IDLE"
        }
    }
}
