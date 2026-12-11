//! A rayon pool on Web Workers, over one shared linear memory.
//!
//! The 6.0x: the browser's handicap is 6.7x (blst's portable C, no assembly)
//! times 6.0x (no threads), and this module is the second factor. Everything
//! the prover parallelises already goes through rayon — the seam's tiled MSM,
//! the domain's FFTs, the quotient's classes — so the whole change is to give
//! rayon a way to spawn a thread on a host that has no `std::thread::spawn`.
//!
//! # How a thread is spawned here
//!
//! `std::thread::spawn` on `wasm32-unknown-unknown` returns `Unsupported`,
//! with or without the `atomics` target feature. What the platform has instead
//! is `new Worker(...)`: a second agent that can instantiate the SAME module on
//! the SAME `WebAssembly.Memory` — a shared memory, imported rather than
//! exported so every instance is handed the one buffer. So rayon's
//! [`spawn_handler`](rayon::ThreadPoolBuilder::spawn_handler) is pointed at one
//! host import, [`pnpw_spawn`], which is handed a pointer to the boxed
//! [`rayon::ThreadBuilder`]; the host spawns a worker, the worker instantiates
//! the module on the shared memory and calls [`pnpw_worker_entry`] with that
//! pointer, and the entry runs rayon's main loop on that worker forever.
//!
//! # What a worker needs that the main instance got for free
//!
//! Instances share MEMORY, not globals. Each instance has its own
//! `__stack_pointer` and its own `__tls_base`, both initialised to the values
//! the linker computed for the FIRST instance. Two instances on the default
//! values would run on the same shadow stack and the same thread-local block,
//! which is memory corruption rather than a slowdown. So before a worker calls
//! anything else it must be given:
//!
//! 1. **a stack** — `__stack_pointer` is exported from the threads build
//!    (`--export=__stack_pointer`) and the host sets it to the top of a block
//!    it allocated with [`pnpw_alloc`]. The stack grows downwards;
//! 2. **a TLS block** — `__wasm_init_tls(ptr)`, which the linker emits for a
//!    shared-memory build, copies the TLS template into `ptr` and points
//!    `__tls_base` at it. `__tls_size` and `__tls_align` say how much. rayon's
//!    "which worker am I" is a `thread_local!`, so this is not optional.
//!
//! Both are done from JavaScript, in the worker, before its first call into
//! the instance: `packages/core/src/pnp-loader.mjs` is the reference. Doing the stack
//! switch from inside a wasm function would mean running that function on the
//! WRONG stack until the switch, which works only until the compiler spills.
//!
//! The main instance keeps the linker's defaults: its stack is the module's
//! own, and the linker's `__wasm_init_memory` initialises the first thread's
//! TLS at the static `__tls_base`.
//!
//! # Bytes
//!
//! Nothing here touches what is computed, only where. The native prover runs
//! these same rayon reductions on twelve threads and reproduces the goldens,
//! which is the existing evidence that the parallel code is deterministic;
//! `e2e/node/threads-gate.mjs` re-asserts it for 1 and 4 threads in wasm.
//!
//! # What is compiled where
//!
//! Only a build with the `atomics` target feature can do any of this — a
//! shared memory needs it, and a std built without it has no working locks.
//! In the default (single-threaded) build [`pnpw_threads_start`] returns
//! [`err::NO_THREADS`](crate::err::NO_THREADS) and imports nothing new, so an
//! existing host sees one more export and no other change.

/// Errors this module returns across the boundary. Kept beside the crate's
/// other codes; see [`crate::err`].
pub mod codes {
    /// This build has no `atomics` target feature; there is nothing to start.
    pub const NO_THREADS: i32 = -6;
    /// A global rayon pool already exists. Something parallel ran before this
    /// was called — the pool's size is fixed at first use, so this must be
    /// the first thing a host does after instantiation.
    pub const POOL_EXISTS: i32 = -7;
    /// The host's `pnpw_spawn` refused or failed to start a worker.
    pub const SPAWN_FAILED: i32 = -8;
}

/// Reserve `size` bytes at `align` from the module's allocator, for the host.
///
/// A worker's stack and TLS block live in linear memory, and the host is the
/// one that knows their sizes (`__tls_size` and `__tls_align` are exported
/// globals it can read; the stack size is its policy). Allocating through the
/// module rather than at a fixed offset keeps them out of the way of everything
/// else the allocator hands out, and — under `track-alloc` — counted.
///
/// Never freed: a worker lives as long as the instance.
#[no_mangle]
pub extern "C" fn pnpw_alloc(size: u32, align: u32) -> u32 {
    let layout = match std::alloc::Layout::from_size_align((size as usize).max(1), align as usize) {
        Ok(l) => l,
        Err(_) => return 0,
    };
    // SAFETY: the layout has non-zero size.
    let p = unsafe { std::alloc::alloc(layout) };
    p as usize as u32
}

#[cfg(all(target_arch = "wasm32", target_feature = "atomics"))]
mod imp {
    use std::io;

    #[link(wasm_import_module = "pnpw_host")]
    extern "C" {
        /// Start a worker that will call `pnpw_worker_entry(thread)` once it is
        /// instantiated on the shared memory. Returns 0 if a worker was
        /// started (asynchronously — the call must NOT wait for it, because
        /// the pool is being built on this thread and the worker may need
        /// this thread to turn its event loop before it exists).
        fn pnpw_spawn(thread: u32) -> i32;
    }

    pub fn start(n: usize) -> i32 {
        let built = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            // The calling thread is worker 0. So `n = 1` spawns nothing and
            // runs every job on this thread, which is the single-threaded
            // module's behaviour exactly, and `n` is the number of threads
            // COMPUTING rather than the number of workers plus one blocked
            // caller.
            .use_current_thread()
            .thread_name(|i| format!("pnp-{i}"))
            .spawn_handler(|thread| {
                let ptr = Box::into_raw(Box::new(thread));
                // SAFETY: a host import; the pointer is reclaimed by
                // `pnpw_worker_entry` in the worker, or here if no worker
                // will ever run.
                let rc = unsafe { pnpw_spawn(ptr as usize as u32) };
                if rc == 0 {
                    Ok(())
                } else {
                    // SAFETY: the host did not take it.
                    drop(unsafe { Box::from_raw(ptr) });
                    Err(io::Error::other(format!("pnpw_spawn returned {rc}")))
                }
            })
            .build_global();
        match built {
            Ok(()) => {}
            Err(e) => {
                let s = e.to_string();
                return if s.contains("already been initialized") {
                    super::codes::POOL_EXISTS
                } else {
                    super::codes::SPAWN_FAILED
                };
            }
        }
        // The MSM seam's tile grid runs on OUR pool only when it is given a
        // cap; with none it hands the whole MSM to blst, which is compiled with
        // no threads on this target and would run it serially on the caller.
        // At `n = 1` the cap is left alone: the seam's serial path and blst's
        // are the same routine, and leaving it unset keeps that arm identical
        // to the single-threaded module rather than merely equivalent.
        if n >= 2 {
            pnp_accel::set_thread_cap(Some(n));
        }
        rayon::current_num_threads() as i32
    }

    /// The worker's whole life: run rayon's main loop until the pool dies,
    /// which for the global pool is never.
    pub unsafe fn worker_entry(thread: u32) {
        let thread: Box<rayon::ThreadBuilder> = Box::from_raw(thread as usize as *mut _);
        thread.run();
    }
}

/// Build the global rayon pool with `n` threads — this one plus `n - 1`
/// Web Workers the host spawns through `pnpw_spawn`.
///
/// Must be the first thing a host does after instantiation: any parallel work
/// before it (a proof, a setup) builds rayon's own single-thread fallback pool
/// and the size can no longer be changed — [`codes::POOL_EXISTS`].
///
/// Returns the pool size, or a negative code from [`codes`]. `n = 0` is
/// treated as 1: the module cannot read `hardwareConcurrency`, so the host
/// decides.
#[no_mangle]
pub extern "C" fn pnpw_threads_start(n: u32) -> i32 {
    let n = (n as usize).max(1);
    #[cfg(all(target_arch = "wasm32", target_feature = "atomics"))]
    {
        imp::start(n)
    }
    #[cfg(not(all(target_arch = "wasm32", target_feature = "atomics")))]
    {
        let _ = n;
        codes::NO_THREADS
    }
}

/// A spawned worker's entry point. `thread` is the pointer `pnpw_spawn` was
/// handed. Never returns.
///
/// The worker must have been given its own stack and TLS block first — see
/// the module documentation. In a build without threads this is a no-op, so
/// a stale loader that calls it cannot corrupt anything.
#[no_mangle]
pub extern "C" fn pnpw_worker_entry(thread: u32) {
    #[cfg(all(target_arch = "wasm32", target_feature = "atomics"))]
    // SAFETY: the pointer came from `pnpw_spawn`, which was given a
    // `Box<ThreadBuilder>` it has not reclaimed.
    unsafe {
        imp::worker_entry(thread)
    }
    #[cfg(not(all(target_arch = "wasm32", target_feature = "atomics")))]
    {
        let _ = thread;
    }
}

/// Threads in the pool that will run the next proof. 1 when no pool has
/// been built, which is also what the proof will get.
#[no_mangle]
pub extern "C" fn pnpw_threads() -> u32 {
    #[cfg(all(target_arch = "wasm32", target_feature = "atomics"))]
    {
        rayon::current_num_threads() as u32
    }
    #[cfg(not(all(target_arch = "wasm32", target_feature = "atomics")))]
    {
        1
    }
}
