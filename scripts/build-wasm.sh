#!/usr/bin/env bash
#
# Build the prover for the browser.
#
#   ./scripts/build-wasm.sh                 the host module (rust/crates/web/pnp-wasm)
#   ./scripts/build-wasm.sh host            the same, named
#   ./scripts/build-wasm.sh threads         the host module with a rayon pool on
#                                           Web Workers (nightly, shared memory)
#   ./scripts/build-wasm.sh stand           the host module with the `stand` feature
#   ./scripts/build-wasm.sh stand-threads   the threads module with the `stand` feature
#   ./scripts/build-wasm.sh gpu             the GPU agent (wasm-bindgen)
#   ./scripts/build-wasm.sh tx              an old spelling of `host` (see below)
#   ./scripts/build-wasm.sh --check         report the toolchain and exit
#
# THE PRODUCT MODULES AND THE STAND MODULES
#
# `host` and `threads` build what a wallet loads: the transaction prover with
# the journal, the GPU bridge, admission, planning, progress, cancel and the
# thread pool, and none of the exports that only a conformance gate, a
# measurement or a test uses. Their outputs, in web/out/:
#
#     pnp_wasm.wasm                 pnp_wasm_simd.wasm
#     pnp_wasm_threads.wasm         pnp_wasm_threads_simd.wasm
#
# (the `_simd` file seals the scratch on simd128 and loads where the engine
# validates WebAssembly SIMD; PNP_SEAL_SIMD=0 builds the plain ones alone).
# These are what packages/scripts/sync-artefacts.mjs copies into the packages,
# and what `node --test packages/web/test` and the page and extension gates
# that prove without a seed run on.
#
# `stand` and `stand-threads` build the same modules with pnp-wasm's `stand`
# feature: the golden, synthetic and production-shaped circuits, the paged
# prover over a key handle, the prepared keys and the SRS cache, the seeded
# transaction entry point, and the A/B and diagnostic switches (the
# `pnpw_prove*`, `pnpw_synthetic_*`, `pnpw_real_*`, `pnpw_prepare*` ... exports).
# They link pnp-conformance and pnp-workload, which the product modules do not.
# Their outputs, beside the others and never packaged:
#
#     pnp_wasm_stand.wasm           pnp_wasm_stand_simd.wasm
#     pnp_wasm_threads_stand.wasm   pnp_wasm_threads_stand_simd.wasm
#
# They are what e2e/node/gate.mjs, threads-gate.mjs, ledger9-threads-gate.mjs
# and the tests that drive a golden or a seeded proof load, and — `stand`
# packages them into web/ext under the same names — what the reference
# extension in web/ext loads. `e2e/browser/run-ext.mjs` and
# `run-web.mjs` stage them under the packages' file names (a seeded proof is
# how the browser's bytes are held against the goldens).
#
#   PNP_XLTO=1          cross-language LTO: blst's C compiled to bitcode (-flto)
#                       and linked through `-C linker-plugin-lto`, so a field
#                       operation from Rust can inline into blst instead of
#                       being a call (estimated -1..-5 %, risk of zero; not
#                       measured).
#                       Needs clang's LLVM major to equal rustc's (the script
#                       prints both; LLVM 22 for rustc 1.98). Off by default:
#                       the gate (e2e/node/gate.mjs) must run on the result.
#
# The host module and the threads module CARRY the transaction exports
# (`pnpw_prove_tx` and its companions over `pnp_tx::Prover` on the module's
# OpfsHost, the ledger epoch their first argument): there is one module,
# `pnp_wasm.wasm`, and one threads build of it, `pnp_wasm_threads.wasm`.
# `./scripts/build-wasm.sh tx` — a separate `pnp_wasm_tx.wasm`, the interim
# provider — is gone; the spelling is kept as an alias of `host` so an old
# invocation builds the right thing and says so.
#
# WHY THIS SCRIPT EXISTS AT ALL
#
# Apple clang has no WebAssembly backend. Not "an old one", not "one that needs
# a flag" — the target is absent from the binary:
#
#   $ clang --target=wasm32-unknown-unknown -c x.c
#   error: unable to create target: 'No available targets are compatible with
#          triple "wasm32-unknown-unknown"'
#
# Pure-Rust crates do not care, because rustc carries its own LLVM. blst does:
# it is C and assembly compiled by the `cc` crate, which shells out to whatever
# `CC_wasm32_unknown_unknown` names, and which defaults to the host `cc`. So on
# a stock macOS box every wasm build of anything that links blst fails, and it
# fails inside a build script where the error is easy to misread.
#
# The fix is one line of environment. Hard-coding /opt/homebrew/opt/llvm is what
# the prototypes did and it is wrong for Intel Macs (/usr/local), for versioned
# formulae (llvm@19), for Linux (/usr/lib/llvm-N) and for anyone whose LLVM came
# from somewhere else. So this discovers it the way scripts/build-rust.sh discovers
# Xcode and rust/crates/gpu/pnp-vulkan/android-build.sh discovers the NDK: look in the
# places it lives, in an order, and let the environment override.
#
# The last step of discovery is not a path test. It COMPILES A C FILE for
# wasm32 with the candidate. A clang that exists is not a clang that can do
# this, and that is exactly the distinction that costs an hour otherwise.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
WHAT="${1:-host}"

# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

# Does this clang actually have the WebAssembly backend? Executed, not assumed.
can_target_wasm() {
    local cc="$1"
    [ -x "$cc" ] || return 1
    printf 'int f(void){return 0;}\n' \
      | "$cc" --target=wasm32-unknown-unknown -c -x c - -o /dev/null 2>/dev/null
}

# Every LLVM bin directory worth trying, most specific first.
llvm_candidates() {
    # 1. Told explicitly. Two spellings: the toolchain root, or the compiler.
    [ -n "${PNP_WASM_LLVM:-}" ] && echo "$PNP_WASM_LLVM/bin"
    [ -n "${LLVM_PREFIX:-}" ]   && echo "$LLVM_PREFIX/bin"

    # 2. Homebrew, asked rather than guessed — this is the one that works on
    #    both Apple Silicon (/opt/homebrew) and Intel (/usr/local) without the
    #    script knowing which it is on.
    if command -v brew >/dev/null 2>&1; then
        local f
        for f in llvm $(brew formulae 2>/dev/null | grep -E '^llvm@[0-9]+$' | sort -Vr); do
            brew --prefix "$f" 2>/dev/null | sed 's|$|/bin|'
        done
    fi

    # 3. Homebrew's usual prefixes, for a box where `brew` is not on this PATH
    #    (a CI runner that installed it and did not shellenv, most often).
    local p
    for p in /opt/homebrew/opt/llvm /usr/local/opt/llvm; do
        [ -d "$p/bin" ] && echo "$p/bin"
    done
    # shellcheck disable=SC2012  # our own install prefixes, and `sort -V` needs them as a list
    for p in $(ls -d /opt/homebrew/opt/llvm@* /usr/local/opt/llvm@* 2>/dev/null | sort -Vr); do
        [ -d "$p/bin" ] && echo "$p/bin"
    done

    # 4. Linux distributions, newest first.
    # shellcheck disable=SC2012  # the distribution's own install prefixes, and `sort -V` needs them as a list
    for p in $(ls -d /usr/lib/llvm-* 2>/dev/null | sort -Vr); do
        [ -d "$p/bin" ] && echo "$p/bin"
    done

    # 5. Whatever is on PATH. On Linux the system clang usually CAN target
    #    wasm32, so this is a real answer there and simply fails the test on
    #    macOS.
    command -v clang >/dev/null 2>&1 && dirname "$(command -v clang)"
}

discover_llvm() {
    local bin
    while IFS= read -r bin; do
        [ -n "$bin" ] || continue
        if can_target_wasm "$bin/clang"; then
            echo "$bin"
            return 0
        fi
    done < <(llvm_candidates)
    return 1
}

# An explicit CC wins outright, and is still tested — being told the wrong
# thing should fail here with a clear message rather than inside a build script.
if [ -n "${CC_wasm32_unknown_unknown:-}" ]; then
    if ! can_target_wasm "$CC_wasm32_unknown_unknown"; then
        echo "error: CC_wasm32_unknown_unknown=$CC_wasm32_unknown_unknown cannot target wasm32" >&2
        exit 1
    fi
    LLVM_BIN="$(dirname "$CC_wasm32_unknown_unknown")"
else
    LLVM_BIN="$(discover_llvm)" || {
        cat >&2 <<'EOF'
error: no clang with a WebAssembly backend was found.

  Apple clang does not have one, so on macOS this needs Homebrew LLVM:

      brew install llvm

  If LLVM is installed somewhere this script did not look, point it there:

      export PNP_WASM_LLVM=/path/to/llvm          # the prefix, not the bin dir
      # or, to name the compiler outright:
      export CC_wasm32_unknown_unknown=/path/to/clang
      export AR_wasm32_unknown_unknown=/path/to/llvm-ar

EOF
        exit 1
    }
    export CC_wasm32_unknown_unknown="$LLVM_BIN/clang"
fi

# llvm-ar, not ar. Apple's ar cannot read a wasm object file's symbol table and
# the failure surfaces at link time as undefined blst symbols, which reads like
# a Rust problem and is not one.
if [ -z "${AR_wasm32_unknown_unknown:-}" ]; then
    if [ -x "$LLVM_BIN/llvm-ar" ]; then
        export AR_wasm32_unknown_unknown="$LLVM_BIN/llvm-ar"
    elif [ -x "$LLVM_BIN/ar" ]; then
        export AR_wasm32_unknown_unknown="$LLVM_BIN/ar"
    else
        echo "error: found $CC_wasm32_unknown_unknown but no llvm-ar beside it" >&2
        exit 1
    fi
fi

CLANG_V="$("$CC_wasm32_unknown_unknown" --version | head -1)"
echo "clang      $CC_wasm32_unknown_unknown"
echo "           $CLANG_V"
echo "ar         $AR_wasm32_unknown_unknown"

if ! grep -qx wasm32-unknown-unknown < <(rustup target list --installed 2>/dev/null); then
    echo "rust target wasm32-unknown-unknown: installing"
    rustup target add wasm32-unknown-unknown
fi
echo "rust       $(rustc --version)"

if [ "$WHAT" = "--check" ]; then
    echo
    echo "toolchain OK — a C file compiles for wasm32 with this clang."
    exit 0
fi

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

OUT="$ROOT/web/out"
mkdir -p "$OUT"

# A target directory of its own. Sharing `target/` with the host build means
# every switch between `cargo test` and this script invalidates the other's
# artefacts, which on this workspace is a 15-minute rebuild each way.
export CARGO_TARGET_DIR="${PNP_WASM_TARGET_DIR:-$RUST/target-wasm}"

# The workspace release profile carries `debug = 1`, which is right for a
# native profile and catastrophic here: DWARF goes into the `.wasm` and the
# browser downloads it. Measured on crates/pnp-wasm, this exact tree:
#
#   debug = 1 (the workspace default)   62 296 821 bytes   59.41 MiB
#   debug = false                        3 779 610 bytes    3.60 MiB
#
# 16.5x, for information no browser reads. Overridden per-build rather than by
# adding a profile to the workspace manifest, so the native build keeps the
# symbols the profiler needs.
export CARGO_PROFILE_RELEASE_DEBUG=false
#
# `strip = true` drops the custom sections (`name`, `producers`, target
# features) that `debug = false` leaves behind: 891 981 of 4 470 737 bytes
# on this tree, for information no browser reads either. The
# code and data sections are untouched, so the proof bytes cannot move; the
# gate (e2e/node/gate.mjs) says so after every build.
# `PNP_WASM_KEEP_NAMES=1` keeps the name section (a CPU profile in Chrome is
# unreadable without it); the shipped module is stripped.
if [ -n "${PNP_WASM_KEEP_NAMES:-}" ]; then
    export CARGO_PROFILE_RELEASE_STRIP=false
else
    export CARGO_PROFILE_RELEASE_STRIP=true
fi
#
# `panic = "abort"` is deliberately NOT set. It looks like the obvious next
# saving — there is no unwinding on this target anyway — and it is worth
# 70 bytes: 3 779 680 with it against 3 779 610 without, i.e. slightly LARGER,
# measured on this tree. Priced by building the variant; not carried.

# PNP_XLTO=1 (header): the Rust side emits bitcode for the linker
# (`-C linker-plugin-lto`), the C side (blst through the `cc` crate) is
# compiled with `-flto`, and rust-lld merges the two. That only works when
# the bitcode writer and reader are the same LLVM major, so both versions
# are printed and a mismatch is a warning here and a link error later.
# Appended to the flags a build composes for itself (the threads build sets
# its own), never replacing them.
XLTO_RUSTFLAGS=""
XLTO_CFLAGS=""
if [ "${PNP_XLTO:-0}" = "1" ]; then
    XLTO_RUSTFLAGS="-C linker-plugin-lto"
    XLTO_CFLAGS="-flto"
    clang_major="$(echo "$CLANG_V" | sed -n 's/.*version \([0-9]*\).*/\1/p')"
    rustc_llvm="$(rustc -vV | sed -n 's/^LLVM version: \([0-9]*\).*/\1/p')"
    echo "xlto       on: clang LLVM $clang_major, rustc LLVM $rustc_llvm"
    if [ -n "$clang_major" ] && [ -n "$rustc_llvm" ] && [ "$clang_major" != "$rustc_llvm" ]; then
        echo "warning: PNP_XLTO=1 needs clang's LLVM major to equal rustc's ($clang_major vs $rustc_llvm); the link will likely reject the bitcode" >&2
    fi
fi
# The build machine's paths out of the modules (panic locations of the
# registry's crates, the forks, std's sources): scripts/path-remap.sh, for the
# stable toolchain here and for the nightly in build_threads, and its --cflags
# pairs for the C objects (blst), whose __FILE__ and debug information would
# carry them too. Checked after each build by
# packages/scripts/check-no-home-paths.mjs. The `cc` crate takes the first of
# CFLAGS_<target>, TARGET_CFLAGS and CFLAGS that is set, so the one a caller
# set is carried into the CFLAGS_<target> set here (the threads build's too).
REMAP_RUSTFLAGS="$("$ROOT/scripts/path-remap.sh")"
REMAP_CFLAGS="$("$ROOT/scripts/path-remap.sh" --cflags)"
base_cflags="${CFLAGS_wasm32_unknown_unknown:-${TARGET_CFLAGS:-${CFLAGS:-}}}"
export CFLAGS_wasm32_unknown_unknown="${base_cflags:+$base_cflags }$REMAP_CFLAGS${XLTO_CFLAGS:+ $XLTO_CFLAGS}"
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="${CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS:+$CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS }$REMAP_RUSTFLAGS${XLTO_RUSTFLAGS:+ $XLTO_RUSTFLAGS}"

# Capture Cargo itself, not the presentation filter's status. In particular,
# an artifact left by an earlier build is not evidence that this build passed.
run_cargo() {
    local log status
    log="$(mktemp)"
    if cargo "$@" >"$log" 2>&1; then
        grep -Ev '^\s+Compiling|^warning|^\s+\||^\s+=|^\s*$|^note:|^help:' "$log" || true
        rm -f "$log"
    else
        status=$?
        cat "$log" >&2
        rm -f "$log"
        return "$status"
    fi
}

# `cargo rustc --lib --crate-type cdylib`, not `cargo build`: every wasm
# crate here declares `["cdylib", "rlib"]` (the rlib is for the unit tests),
# and with an rlib among the crate types cargo does not apply the release
# profile's fat LTO to the cdylib — scripts/build-rust.sh measured the same on
# the staticlib (658 objects instead of one). Restricting the crate type on
# the command line lets LTO run; the file name and the exports are the same.
# Without it the shipped modules would carry no LTO; the effect on the proof
# is bounded by this tree's own share of the module (under 3 % of the
# time is Rust outside blst) and is not measured — the gate says whether the
# bytes moved, the harness whether the time did.
#
# A fourth argument names a variant: `build pnp-wasm pnp_wasm.wasm "…" simd`
# builds the same crate with `pnp-wasm/seal-simd` and ships it as
# `pnp_wasm_simd.wasm` beside the plain module (the loader's `pickModule`
# chooses between them by what the engine validates). A fifth, `stand`, builds
# it with `pnp-wasm/stand` and ships it under a name with `_stand` after the
# module's stem (`pnp_wasm_stand.wasm`, `pnp_wasm_stand_simd.wasm`): the stand
# modules, which the packages never carry.
# The module builds run cargo `--offline`, so the crates they need, the two forks
# among them (git dependencies), are fetched once first. A fetch that fails (no
# network) is not fatal: the offline build then says what is missing.
FETCHED=0
fetch_once() {
    [ "$FETCHED" = 1 ] && return 0
    FETCHED=1
    cargo fetch --locked --manifest-path "$RUST/Cargo.toml" >/dev/null 2>&1 ||
        echo "warning: cargo fetch failed; building from the local cache" >&2
}

build() {
    local pkg="$1" artefact="$2" label="$3" variant="${4:-}" flavour="${5:-}"
    local stem="${artefact%.wasm}" shipped variant_features=()
    [ "$flavour" != stand ] || { stem="${stem}_stand"; variant_features+=(--features pnp-wasm/stand); }
    shipped="$stem.wasm"
    if [ "$variant" = simd ]; then
        shipped="${stem}_simd.wasm"
        variant_features+=(--features pnp-wasm/seal-simd)
    fi
    echo
    echo "==> $label  ($pkg${variant:+, $variant}${flavour:+, $flavour})"
    fetch_once
    run_cargo rustc --release --offline --target wasm32-unknown-unknown \
        --manifest-path "$RUST/Cargo.toml" -p "$pkg" --lib \
        ${variant_features[@]+"${variant_features[@]}"} --crate-type cdylib || return $?
    local built="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/$artefact"
    [ -f "$built" ] || { echo "error: $built was not produced" >&2; exit 1; }
    cp "$built" "$OUT/$shipped"
    node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$OUT/$shipped" >/dev/null || exit 1
    printf '    %-24s %8.2f MiB\n' "$shipped" \
        "$(echo "scale=2; $(wc -c < "$built") / 1048576" | bc)"
    # Opt-in size pass: `PNP_WASM_OPT=1` runs binaryen's -Oz over
    # the host module and ships the result in place — 16.4 % smaller, gate
    # green, no measurable time change. Off by default because it needs
    # binaryen (fetched through npx or web/node_modules, never brew) and
    # changes the code the goldens are recorded through, so a build that
    # turns it on re-runs `node e2e/node/gate.mjs` afterwards.
    if [ -n "${PNP_WASM_OPT:-}" ] && [ "$artefact" = "pnp_wasm.wasm" ] && [ -z "$variant" ] && [ -z "$flavour" ]; then
        "$ROOT/scripts/wasm-opt.sh" --arms Oz "$OUT/pnp_wasm.wasm" \
            && mv "$OUT/pnp_wasm.opt.wasm" "$OUT/pnp_wasm.wasm" \
            && printf '    %-24s %8.2f MiB  (after wasm-opt -Oz)\n' "$artefact" \
                "$(echo "scale=2; $(wc -c < "$OUT/pnp_wasm.wasm") / 1048576" | bc)"
    fi
}

# The reference extension (web/ext) is a directory Chrome loads whole, and MV3
# forbids reaching outside it — no imports from packages/core, no fetch of a file
# that is not in the bundle. So the shared artefacts are COPIED in, and the copy
# is part of the build rather than a step someone remembers. `web/ext/*.wasm`,
# `web/ext/pnp-loader.mjs`, `web/ext/pnp-ring.mjs` and `web/ext/goldens.txt`
# are build outputs, and .gitignore says so. The extension runs the golden
# circuits and the seeded transaction leg, so the modules it carries are the
# STAND builds (`stand` calls this; `host` does not).
package_ext() {
    set -e
    cp "$OUT/pnp_wasm_stand.wasm"                             "$ROOT/web/ext/"
    [ ! -f "$OUT/pnp_wasm_stand_simd.wasm" ] || cp "$OUT/pnp_wasm_stand_simd.wasm" "$ROOT/web/ext/"
    cp "$ROOT/packages/core/src/pnp-loader.mjs" "$ROOT/packages/core/src/sha256.mjs" "$ROOT/packages/core/src/manifests.mjs" "$ROOT/web/ext/"
    # The loader imports the ring protocol, and MV3 forbids reaching outside the
    # bundle — an import of packages/core/src/pnp-ring.mjs from inside the
    # extension is not a slow path, it is a module that does not load.
    cp "$ROOT/packages/core/src/pnp-ring.mjs"    "$ROOT/web/ext/"
    # The GPU half of the bridge. Built separately by
    # `./scripts/build-wasm.sh gpu`, because it is a wasm-bindgen module and the
    # rest of this script is raw wasm32 with no bindgen at all.
    if [ -f "$ROOT/web/out/pnp_gpu_agent.js" ]; then
        cp "$ROOT/packages/web/src/gpu-agent.js"   "$ROOT/web/ext/"
        cp "$ROOT/web/out/pnp_gpu_agent.js"        "$ROOT/web/ext/"
        cp "$ROOT/web/out/pnp_gpu_agent_bg.wasm"   "$ROOT/web/ext/"
        # Worker-local monotonic clock is emitted as a wasm-bindgen snippet.
        if [ -d "$ROOT/web/out/snippets" ]; then
            cp -R "$ROOT/web/out/snippets" "$ROOT/web/ext/"
        fi
        echo "    GPU agent packaged too"
    else
        echo "    NOTE: no GPU agent in web/out — the extension will prove on"
        echo "          blst. Build it with ./scripts/build-wasm.sh gpu."
    fi
    # Located, not hard-coded: a `cp` that fails after the build has already
    # printed its size line is easy to miss.
    local goldens
    goldens="$(find "$RUST/crates" -path '*/pnp-conformance/goldens/proofs.txt' | head -1)"
    [ -n "$goldens" ] || { echo "error: goldens/proofs.txt not found under rust/crates/" >&2; exit 1; }
    cp "$goldens"                                             "$ROOT/web/ext/goldens.txt"
    # The transaction fixtures and their goldens, for the extension's
    # transaction leg (web/ext/offscreen.js reads tx.json; the transaction
    # exports are in pnp_wasm.wasm itself). The fixtures are Midnight-derived:
    # the fixture cache's (ci/fetch-fixtures.sh), never the tree's.
    local txdir
    if [ -n "${PNP_FIXTURES:-}" ]; then txdir="$PNP_FIXTURES/conformance/tx"
    elif [ -n "${XDG_CACHE_HOME:-}" ]; then txdir="$XDG_CACHE_HOME/party-night/fixtures/conformance/tx"
    else txdir="$HOME/.cache/party-night/fixtures/conformance/tx"; fi
    if [ -d "$txdir" ]; then
        mkdir -p "$ROOT/web/ext/tx"
        cp "$txdir"/*.unproven "$ROOT/web/ext/tx/" 2>/dev/null || true
        [ -f "$(dirname "$goldens")/tx.txt" ] && cp "$(dirname "$goldens")/tx.txt" "$ROOT/web/ext/tx/goldens.txt"
        echo "    tx fixtures packaged into web/ext/tx/"
    fi
    echo "    packaged into web/ext/ (the stand module + loader + the goldens it checks against)"
}

# The threads build: the same host module, with a rayon pool on Web Workers.
#
# Five things differ from `host`, and every one is forced:
#
# * NIGHTLY, with `-Zbuild-std=std,panic_abort`. The shipped `std` for
#   wasm32-unknown-unknown is built without the `atomics` target feature, so its
#   locks are no-ops and its allocator is unguarded; a second thread on that
#   std is memory corruption. std has to be rebuilt with the feature on, and
#   only nightly's cargo can do that. `panic_abort` because build-std needs a
#   panic runtime to match the profile, and `abort` is the only one there is
#   on this target anyway.
# * `+atomics,+bulk-memory,+mutable-globals`. Shared memory is an atomics
#   feature; passive data segments (bulk-memory) are how the linker initialises
#   a memory that several instances share — once, guarded by a flag, instead
#   of every instance overwriting it; mutable-globals is what lets
#   `__stack_pointer` be exported so a worker can be given its own stack.
# * The memory is IMPORTED (`--import-memory --shared-memory`), so N workers
#   can instantiate the same module on one buffer. `--max-memory` is the
#   reservation ceiling a host may ask for; the loader asks for 2 GiB by
#   default and may ask for less, never more.
# * `__stack_pointer`, `__wasm_init_tls`, `__tls_size`, `__tls_align` are
#   exported: a worker's instance starts with the FIRST instance's stack
#   pointer and TLS base, and would run on the main thread's stack. The loader
#   sets both before the worker's first call (packages/core/src/pnp-loader.mjs,
#   `runThread`).
# * blst's C is compiled with the same features (`CFLAGS_wasm32_unknown_unknown`).
#   wasm-ld refuses `--shared-memory` if any object in the link was compiled
#   without atomics and bulk-memory, and blst's objects come from clang, not
#   rustc, so rustc's target features do not reach them.
#
# A target directory of its own again, for the same reason `target-wasm` is:
# every switch of target features and of `panic` invalidates the other build.
# Its artefact is `pnp_wasm_threads.wasm`, beside `pnp_wasm.wasm`, not instead
# of it — the single-threaded module is what every existing gate and every
# measurement in web/README.md is about, and it is unchanged by this.
#
# `build_threads stand` builds the same with pnp-wasm's `stand` feature, under
# `pnp_wasm_threads_stand.wasm` and `pnp_wasm_threads_stand_simd.wasm` (and
# packages them into web/ext, which is the stand extension); without it, the
# product modules, which nothing here copies into web/ext.
build_threads() {
    local flavour="${1:-}"
    # A dated nightly, not the moving channel: build-std builds std from that
    # nightly's sources, so the module is the same only with the same nightly.
    # release.yml and nightly.yml name the same one (docs/building.md).
    local toolchain="${PNP_WASM_NIGHTLY:-nightly-2026-11-01}"
    echo
    echo "==> the host module, threaded${flavour:+, $flavour}  (pnp-wasm, $toolchain, -Zbuild-std)"
    rustup run "$toolchain" rustc --version >/dev/null 2>&1 || {
        echo "error: toolchain '$toolchain' is not installed (rustup toolchain install $toolchain --component rust-src --target wasm32-unknown-unknown)" >&2
        exit 1; }
    echo "rust       $(rustup run "$toolchain" rustc --version)"
    grep -q '^rust-src' < <(rustup component list --toolchain "$toolchain" --installed 2>/dev/null) || {
        echo "error: $toolchain has no rust-src (rustup component add rust-src --toolchain $toolchain)" >&2
        exit 1; }
    grep -qx wasm32-unknown-unknown < <(rustup target list --toolchain "$toolchain" --installed 2>/dev/null) || {
        echo "error: $toolchain has no wasm32-unknown-unknown target" >&2
        exit 1; }

    export CARGO_TARGET_DIR="${PNP_WASM_THREADS_TARGET_DIR:-$RUST/target-wasm-threads}"
    export CARGO_PROFILE_RELEASE_PANIC=abort
    local max_pages="${PNP_WASM_MAX_PAGES:-65536}"
    local flags="-C target-feature=+atomics,+bulk-memory,+mutable-globals"
    flags="$flags -C link-arg=--shared-memory -C link-arg=--import-memory"
    flags="$flags -C link-arg=--max-memory=$(( max_pages * 65536 ))"
    flags="$flags -C link-arg=--export=__stack_pointer -C link-arg=--export=__wasm_init_tls"
    flags="$flags -C link-arg=--export=__tls_size -C link-arg=--export=__tls_align"
    flags="$flags $("$ROOT/scripts/path-remap.sh" "$toolchain")"
    export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="$flags${XLTO_RUSTFLAGS:+ $XLTO_RUSTFLAGS}"
    export CFLAGS_wasm32_unknown_unknown="${base_cflags:+$base_cflags }-matomics -mbulk-memory -mmutable-globals $REMAP_CFLAGS${XLTO_CFLAGS:+ $XLTO_CFLAGS}"

    # Two variants, the plain module last so the target directory is left
    # holding it: `pnp_wasm_threads_simd.wasm` seals the scratch on simd128
    # (pnp-store's `seal-simd`) and `pnp_wasm_threads.wasm` does not; the
    # loader's `pickModule` loads the first where WebAssembly SIMD validates.
    # PNP_SEAL_SIMD=0 builds the plain module alone.
    local variant features shipped stem="pnp_wasm_threads"
    [ "$flavour" != stand ] || stem="${stem}_stand"
    for variant in simd plain; do
        features=()
        [ "$flavour" != stand ] || features+=(--features pnp-wasm/stand)
        shipped="$stem.wasm"
        if [ "$variant" = simd ]; then
            [ "${PNP_SEAL_SIMD:-1}" != 0 ] || continue
            features+=(--features pnp-wasm/seal-simd)
            shipped="${stem}_simd.wasm"
        fi
        # Not `--offline`: build-std resolves std's own dependencies from the
        # registry, and they are not in this workspace's lock file.
        # `rustc --crate-type cdylib`: fat LTO on the module (the note at `build`).
        run_cargo +"$toolchain" rustc --release --target wasm32-unknown-unknown \
            -Zbuild-std=std,panic_abort \
            --manifest-path "$RUST/Cargo.toml" -p pnp-wasm --lib \
            ${features[@]+"${features[@]}"} --crate-type cdylib || return $?
        local built="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/pnp_wasm.wasm"
        [ -f "$built" ] || { echo "error: $built was not produced" >&2; exit 1; }
        cp "$built" "$OUT/$shipped"
        node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$OUT/$shipped" >/dev/null || exit 1
        printf '    %-28s %8.2f MiB\n' "$shipped" \
            "$(echo "scale=2; $(wc -c < "$built") / 1048576" | bc)"
        # The stand modules go into the reference extension's bundle beside the
        # single-threaded one, with the loader that knows how to instantiate
        # them; the product modules stay in web/out.
        [ "$flavour" != stand ] || cp "$OUT/$shipped" "$ROOT/web/ext/"
    done
    if [ "$flavour" = stand ]; then
        cp "$ROOT/packages/core/src/pnp-loader.mjs" "$ROOT/packages/core/src/sha256.mjs" "$ROOT/packages/core/src/manifests.mjs" "$ROOT/web/ext/"
        cp "$ROOT/packages/core/src/pnp-ring.mjs"    "$ROOT/web/ext/"
        echo "    -> web/out/${stem}{,_simd}.wasm, web/ext/ (modules + loader)"
        echo "    gate: node e2e/node/threads-gate.mjs"
    else
        echo "    -> web/out/${stem}{,_simd}.wasm"
    fi
}

case "$WHAT" in
    host)   [ "${PNP_SEAL_SIMD:-1}" = 0 ] || build pnp-wasm pnp_wasm.wasm "the host module, the scratch cipher on simd128" simd
            build pnp-wasm       pnp_wasm.wasm       "the host module: the transaction prover + metrics + journal + policy" ;;
    stand)  [ "${PNP_SEAL_SIMD:-1}" = 0 ] || build pnp-wasm pnp_wasm.wasm "the stand host module, the scratch cipher on simd128" simd stand
            build pnp-wasm       pnp_wasm.wasm       "the stand host module: the product's exports + the golden, synthetic and production-shaped circuits, the seeded transaction and the A/B switches" "" stand
            package_ext ;;
    threads) build_threads ;;
    stand-threads) build_threads stand ;;
    # The transaction is in the host module; `tx` builds it and removes the
    # file of the old interim provider so nothing loads it.
    tx)
        echo "note: the host module carries the transaction; building it (pnp_wasm_tx.wasm is gone)"
        build pnp-wasm       pnp_wasm.wasm       "the host module: the transaction prover + metrics + journal + policy"
        rm -f "$OUT/pnp_wasm_tx.wasm" "$ROOT/web/ext/pnp_wasm_tx.wasm"
        ;;
    gpu)
        # wasm-bindgen, unlike everything else here: the GPU agent reaches
        # WebGPU through wgpu, which needs the JS glue. The prover module
        # deliberately has none, because MV3 reviews every byte of a bundle and
        # a loader that is one file of plain ES modules is one that can be read.
        #
        # Two steps rather than `wasm-pack`, and that is not a preference.
        # wasm-pack ships as an x86_64 binary; on an Apple Silicon Mac it runs
        # under Rosetta and so does the cargo it spawns, so any HOST build
        # script it has to rebuild is compiled x86_64 and the link dies inside
        # xcrun:
        #
        #   libxcrun.dylib (fat file, but missing compatible architecture
        #    (have 'arm64,arm64e', need 'x86_64'))
        #
        # It only shows up when something forces those build scripts to rebuild
        # — this script's own CARGO_PROFILE_RELEASE_DEBUG=false does — which is
        # why it looks intermittent. `cargo` and `wasm-bindgen` are both native.
        command -v wasm-bindgen >/dev/null || {
            echo "error: wasm-bindgen CLI not installed." >&2
            echo "       cargo install wasm-bindgen-cli --version \$(\
                     grep -m1 '^wasm-bindgen' rust/crates/web/pnp-gpu-agent/Cargo.toml)" >&2
            exit 1; }
        echo
        echo "==> the GPU agent  (pnp-gpu-agent)"
        fetch_once
        # `rustc --crate-type cdylib`: fat LTO on the agent too (the note at `build`).
        run_cargo rustc --release --offline --target wasm32-unknown-unknown \
            --manifest-path "$RUST/Cargo.toml" -p pnp-gpu-agent --lib --crate-type cdylib
        AGENT="$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/pnp_gpu_agent.wasm"
        [ -f "$AGENT" ] || { echo "error: $AGENT was not produced" >&2; exit 1; }
        wasm-bindgen --target web --no-typescript --out-dir "$OUT" "$AGENT"
        node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$OUT/pnp_gpu_agent_bg.wasm" "$OUT/pnp_gpu_agent.js" >/dev/null || exit 1
        # The worker script and the protocol, beside the glue and the module
        # they drive. gpu-agent.js (packages/web/src) imports "./pnp-ring.mjs"
        # and "./pnp_gpu_agent.js" so that the SAME file works inside an MV3
        # bundle, where climbing out of the directory is not allowed.
        cp "$ROOT/packages/web/src/gpu-agent.js" "$OUT/"
        cp "$ROOT/packages/core/src/pnp-ring.mjs" "$OUT/"
        printf '    %-24s %8.2f MiB\n' "pnp_gpu_agent_bg.wasm" \
            "$(echo "scale=2; $(wc -c < "$OUT/pnp_gpu_agent_bg.wasm") / 1048576" | bc)"
        echo "    -> web/out/ (package it with: ./scripts/build-wasm.sh stand)"
        ;;
    *) echo "usage: $0 [host|threads|stand|stand-threads|tx|gpu|--check]" >&2; exit 2 ;;
esac

echo
echo "out: $OUT"
