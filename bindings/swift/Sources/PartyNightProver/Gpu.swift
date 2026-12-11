import Foundation
import Pnp

/// An accelerator policy of `pnp_gpu_auto`.
public enum GpuMode: UInt32, Sendable, CaseIterable {
    /// Every multi-scalar multiplication on the CPU.
    case cpu = 0
    /// The device's probe decides: on an iPhone, Metal when a bounded probe
    /// (the same multi-scalar multiplication on the CPU and on the GPU,
    /// compared) finds the GPU correct and faster, the CPU otherwise. A GPU
    /// that fails during a proof hands its work back to the CPU, the proof's
    /// bytes unchanged, and later `auto` selections stay on the CPU (reason 8).
    case auto = 1
    /// The GPU whenever it is available and correct, without the speed
    /// comparison.
    case gpu = 2
}

/// What a `TransactionProver` does about the accelerator before it proves.
public enum GpuSelection: Sendable, Equatable {
    /// The default: the process's choice. The first proof of a process asks
    /// the device's probe (`GpuMode.auto`) unless the app has already chosen
    /// with `Gpu.select`; after that every prover keeps whatever was chosen,
    /// and no proof probes again.
    case processDefault
    /// This mode, asked for before each of this prover's proofs. It replaces
    /// the process's choice, the app's `Gpu.select` included, and two provers
    /// with different modes replace each other's.
    case mode(GpuMode)
    /// Nothing: the process's selection stays as it is (the CPU when nothing
    /// selected one). For a host that selects the accelerator by other means.
    case unchanged

    /// `.mode(.cpu)`: every proof of this prover on the CPU.
    public static let cpu = GpuSelection.mode(.cpu)
    /// `.mode(.auto)`: the probe's answer for this prover's memory budget, asked
    /// before each proof. The policy keys its answer by the memory budget, and a
    /// memory budget of 0 is what the device reads at the time, so under memory
    /// pressure a later proof can probe again; `.processDefault` does not.
    public static let auto = GpuSelection.mode(.auto)
    /// `.mode(.gpu)`.
    public static let gpu = GpuSelection.mode(.gpu)
}

/// The accelerator, process-wide: its selection, its status and where its
/// precompiled Metal libraries come from.
///
/// `PnpGpuStatus` fields: `mode` (the `GpuMode` asked for), `backend` (what is
/// selected: `PNP_BACKEND_CPU`, `PNP_BACKEND_METAL`), `reason` (0 disabled, 1
/// enabled, 2 not compiled, 3 insufficient memory, 4 initialization failed,
/// 5 CPU faster, 6 GPU refused, 7 incorrect answer, 8 GPU failed during
/// proving), the memory budget it was decided under (`total_bytes`, `gpu_bytes`,
/// `threads`), the probe (`probe_points`, `cpu_ms`, `gpu_ms`, `cached`) and
/// the calls since (`gpu_calls`, `cpu_calls`, `recovered_calls`).
///
/// The package carries the Metal libraries prebuilt for iPhones (the
/// `MetalProfiles` resource, built by `scripts/build-xcframework.sh
/// --metallibs`) and points the library at them before the first selection,
/// so that a device need not compile the shaders. `setMetalLibraryDirectory`
/// replaces them. Where a library does not load (the simulator, another GPU
/// family) the shaders are compiled from source, with the same bytes.
public enum Gpu {
    public typealias Failure = NativeProver.Failure

    private final class State: @unchecked Sendable {
        let lock = NSLock()
        /// The app chose with `select`, or the process default has probed.
        var chosen = false
        /// The app named a Metal library directory.
        var directorySet = false
        /// The bundled libraries were handed to the library.
        var bundledInstalled = false
    }
    private static let state = State()

    /// The last selection and the backend's counters (`pnp_gpu_status`).
    /// `PNP_ERR_BUSY` while a proof owns the runtime.
    public static func status() throws -> PnpGpuStatus {
        var status = PnpGpuStatus()
        let rc = pnp_gpu_status(&status)
        guard rc == PNP_OK else { throw Failure(code: rc) }
        return status
    }

    /// Choose the accelerator for the process now (`pnp_gpu_auto`):
    /// `memoryBytes` is the whole memory budget (0 = the device's reading less the
    /// policy's reserve), `gpuBytes` the accelerator's share (0 = the default,
    /// at most a quarter of the memory budget), `threads` the CPU pool the
    /// comparison runs against (0 = the runtime's). The first `auto` in a
    /// process runs the probe; later calls with the same arguments return its
    /// answer. Provers with the default `GpuSelection.processDefault` keep
    /// this choice. Blocks: call it off the main thread.
    @discardableResult
    public static func select(_ mode: GpuMode = .auto, memoryBytes: UInt64 = 0, gpuBytes: UInt64 = 0,
                              threads: UInt32 = 0) throws -> PnpGpuStatus {
        state.lock.lock()
        defer { state.lock.unlock() }
        let status = try selectLocked(mode, memoryBytes: memoryBytes, gpuBytes: gpuBytes, threads: threads)
        state.chosen = true
        return status
    }

    /// The directory of precompiled Metal libraries (`*.pnpmetallib`, built by
    /// `rust/crates/gpu/pnp-metal/tools/build_metallibs.py` for the app's SDK)
    /// in place of the ones the package carries. A library built from other
    /// shader sources than the linked library's is refused by its fingerprint
    /// and the source is compiled instead. Set it before the first proof that
    /// may select Metal.
    public static func setMetalLibraryDirectory(_ directory: URL) throws {
        state.lock.lock()
        defer { state.lock.unlock() }
        let rc = directory.path.withCString { pnp_set_metal_library_dir($0) }
        guard rc == PNP_OK else { throw Failure(code: rc) }
        state.directorySet = true
    }

    /// The Metal libraries the package carries; nil outside the Swift package
    /// (a host that compiles these sources into its own target).
    public static var bundledLibraryDirectory: URL? {
        #if SWIFT_PACKAGE
        return Bundle.module.url(forResource: "MetalProfiles", withExtension: nil)
        #else
        return nil
        #endif
    }

    /// For the package's tests: forget that the process chose an accelerator,
    /// as a process that just started has not (the C library's own policy is
    /// left as it is). Not part of the API.
    static func resetProcessChoiceForTesting() {
        state.lock.lock()
        defer { state.lock.unlock() }
        state.chosen = false
    }

    /// Before a proof: what `selection` asks of the accelerator. Throws what
    /// `pnp_gpu_auto` answered when it refused.
    static func beforeProof(_ selection: GpuSelection, memoryBytes: UInt64, gpuBytes: UInt64,
                            threads: UInt32) throws {
        state.lock.lock()
        defer { state.lock.unlock() }
        switch selection {
        case .unchanged:
            return
        case .mode(let mode):
            _ = try selectLocked(mode, memoryBytes: memoryBytes, gpuBytes: gpuBytes, threads: threads)
        case .processDefault:
            guard !state.chosen else { return }
            _ = try selectLocked(.auto, memoryBytes: memoryBytes, gpuBytes: gpuBytes, threads: threads)
            state.chosen = true
        }
    }

    /// `pnp_gpu_auto`, the bundled Metal libraries handed over first. Called
    /// with `state.lock` held.
    private static func selectLocked(_ mode: GpuMode, memoryBytes: UInt64, gpuBytes: UInt64,
                                     threads: UInt32) throws -> PnpGpuStatus {
        if !state.directorySet && !state.bundledInstalled {
            if let directory = bundledLibraryDirectory {
                // Installed once it is: PNP_OK, or PNP_ERR_UNSUPPORTED_BACKEND where
                // the library has no Metal and the shaders are never needed. A
                // busy runtime (PNP_ERR_BUSY) is asked again at the next selection.
                let rc = directory.path.withCString { pnp_set_metal_library_dir($0) }
                state.bundledInstalled = rc == PNP_OK || rc == PNP_ERR_UNSUPPORTED_BACKEND
            } else {
                state.bundledInstalled = true
            }
        }
        var status = PnpGpuStatus()
        let rc = pnp_gpu_auto(mode.rawValue, memoryBytes, gpuBytes, threads, &status)
        guard rc == PNP_OK else {
            throw Failure(code: rc, what: "selecting the accelerator (pnp_gpu_auto, mode \(mode.rawValue))")
        }
        return status
    }
}
