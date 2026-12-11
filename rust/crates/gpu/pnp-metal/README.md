# Metal runtime controls

`SortedBackend::with_config_and_limits(window, signed, memory_bytes,
scratch_bytes, submission_ms)` applies application limits before launch warm-up.
`with_config` preserves the desktop defaults: no additional explicit memory cap,
64 MiB retained scratch, and temporal sizing disabled (`submission_ms = 0`).

The memory cap covers all device-visible scratch, including retained buffers.
The unified-memory planner credits retained allocations that the next request
can reuse. Replacement buffers are released before allocating larger buffers;
one single/batch layout holds at most eight batch slots. Input bytes are always
rewritten, so changing SRS/scalars never relies on pointer identity. There is no
persistent base-table identity cache in this implementation.

Call `set_memory_budget(bytes)` or `set_scratch_limit(bytes)` on application
pressure changes. `trim()` waits for the current command buffer and its
Objective-C autorelease pool to finish before releasing retained scratch.
`scratch_stats()` exposes retained/peak bytes, allocation/reuse counts and trims.
The byte counters cover Metal buffers, not whole-process RSS or shader objects.

`set_submission_budget_ms(ms)` adjusts the wall-clock estimator. Samples include
conversion, buffer preparation, encoding, GPU completion, host reduction and
autorelease-pool drain. The planner limits both single chunks and fused batches,
preserves the conservative window/chunk guard, and can choose CPU when a valid
GPU chunk cannot fit. This is an estimate, not a hard command-buffer deadline.
`timing_stats()` reports sample count, maximum duration and budget overruns.

Use the `pnp_accel_core::execution::Executor` and `CancelToken` to cancel a proof.
Checkpoints precede submission and follow actual GPU completion; an in-flight
command is awaited before cancellation unwinds. Cancellation discards the result
and does not count as a device fault or start a CPU retry. A fresh token may reuse
the same backend. `submission_in_flight()` and `submitted_count()` are diagnostic
observations and do not cancel or synchronize work themselves.

## Optional application-bundled shaders

Build a bounded set for an application resource directory:

```sh
python3 rust/crates/gpu/pnp-metal/tools/build_metallibs.py \
  --sdk iphoneos --output App/MetalProfiles --windows 4 8 --scan 512 1024
```

The generator discovers full Xcode when CLT is selected. With newer Xcode it can
select an already installed official Apple Metal toolchain through `xcrun` if
the SDK proxy cannot resolve it. It never downloads a compiler. The optional
component can be installed with Xcode's `xcodebuild -downloadComponent MetalToolchain`.
`--deployment-target` or `IPHONEOS_DEPLOYMENT_TARGET` controls the minimum OS;
the defaults are iOS 16/macOS 13. All compiler/linker failures stop generation.

Include the `.pnpmetallib` files in the application bundle, then call
`shader_cache::set_library_directory(Some(resource_path))` before constructing a
backend. Profiles contain a versioned header and SHA-256 of the complete MSL
source. Missing, stale, corrupt or unsupported files fall back to runtime source
compilation. `cache_info()` records the origin and fallback reason. The in-process
cache retains at most two immutable library/pipeline sets; existing backend
owners keep their own references. `shader_cache::clear_program_cache()` releases
the global cache's references without invalidating live backends.

`tests/mobile_runtime.rs` exercises real Metal scratch reuse, changed inputs,
pressure, wall-clock planning, in-flight cancellation and corrupt-bundle fallback.
Its explicit ignored test verifies a generated macOS bundle:

```sh
PNP_TEST_METALLIB_DIR=/path/to/macos/profiles cargo test --release -p pnp-metal \
  --test mobile_runtime bundled_library_executes_the_same_msm -- --ignored
```

macOS GPU results and iOS artifact compilation do not establish physical-iPhone
performance or UI responsiveness.
