//! Cooperative cancel on the browser host: one checkpoint, everywhere it
//! is cheap (ABI 6).
//!
//! A proof is one synchronous wasm call, and the worker's message queue does
//! not turn until it returns — so the only thing a page can do to a running
//! proof is write to memory the module polls. That memory is one `Int32` in a
//! `SharedArrayBuffer` the page owns, and the module reaches it through one
//! host import, `pnpw_host.pnpw_cancelled() -> i32`: the loader answers
//! `Atomics.load(cell, 0)` when it has shared memory (`crossOriginIsolated`,
//! or Node) and `0` when it has not. The seam's checkpoint
//! (`pnp_accel::execution::checkpoint`, once per store block and at every
//! phase boundary) asks through [`probe`], which this module registers with
//! `pnp_accel::execution::set_cancel_check` — the seam itself is host-free
//! and is linked into modules with other glue (the GPU agent), so the import
//! is named here and nowhere below.
//!
//! What "cancelled" is on this target: there is no unwinding on
//! `wasm32-unknown-unknown`, so a checkpoint that finds the cell set aborts
//! the instance — `unreachable`, a `RuntimeError` out of the proving call.
//! The instance is then condemned (locks held by the aborted frame stay
//! held); the loader reads its own cell to tell a cancel from a crash,
//! reports `reason: "cancelled"`, skips every further call into the instance
//! and closes the store's handles itself. The key index and the scratch are
//! reopenable afterwards (`e2e/node/tests/cancel.test.mjs`): every column of
//! the scratch is released on the next open, and the index's columns were
//! never being written.
//!
//! The threads build: the static the hook lives in is in the shared linear
//! memory, and a spawned thread's instance resolves the same function index,
//! so a rayon worker's checkpoint calls *its* instance's `pnpw_cancelled` —
//! which the loader gave the same cell (`runThread`).

/// Install the probe. Idempotent and cheap after the first call; done by
/// `pnpw_abi_version` (the first export every loader calls) and by each
/// proving entry, so a host that instantiates the module itself and skips
/// the version check is armed too.
pub fn arm() {
    #[cfg(target_arch = "wasm32")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static ARMED: AtomicBool = AtomicBool::new(false);
        if !ARMED.swap(true, Ordering::AcqRel) {
            pnp_accel::execution::set_cancel_check(Some(imp::probe));
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
    #[link(wasm_import_module = "pnpw_host")]
    extern "C" {
        /// Non-zero once the page has asked the proof to stop. Read at every
        /// checkpoint; the loader's import is one `Atomics.load`.
        fn pnpw_cancelled() -> i32;
    }

    pub fn probe() -> bool {
        // SAFETY: a host import with no arguments and no memory access.
        unsafe { pnpw_cancelled() != 0 }
    }
}
