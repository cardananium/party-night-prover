#!/usr/bin/env bash
#
# The rustc flags that keep the build machine's paths out of a shipped binary.
#
#   scripts/path-remap.sh [toolchain]      prints --remap-path-prefix=FROM=TO ...
#   scripts/path-remap.sh --cflags [toolchain]
#                                          the same pairs as -ffile-prefix-map=FROM=TO,
#                                          for the C compiler (the `cc` crate reads
#                                          CFLAGS_<target>): __FILE__ and the C and
#                                          assembly objects' debug information, which a
#                                          static library keeps (ring's objects carried
#                                          the registry's path in an iOS archive)
#   scripts/path-remap.sh --encoded [toolchain]
#                                          the rustc flags joined by the unit separator
#                                          (0x1f) instead of spaces, for
#                                          CARGO_ENCODED_RUSTFLAGS, which takes a path
#                                          with whitespace
#   scripts/path-remap.sh --cflags-shell [toolchain]
#                                          the C flags as shell words, a word with
#                                          whitespace or a quote in single quotes, for
#                                          the `cc` crate with CC_SHELL_ESCAPED_FLAGS=1;
#                                          without such a path the output is --cflags'
#                                          own, so a caller sets CC_SHELL_ESCAPED_FLAGS
#                                          only when the output has a quote in it
#
# A release build has no debug information, but panic locations (file!() in
# every crate's panics, std's included) are strings in the binary, and rustc
# writes them as absolute paths for every crate outside the workspace: the
# cargo registry, the forks (cargo's git checkouts lie in $CARGO_HOME too) and,
# when the toolchain has rust-src, std's own sources. They would carry the builder's
# user name and directory layout, and a build in another checkout could not
# reproduce the release's bytes. Cargo's `trim-paths` profile option would do
# this, but it is not stable in the pinned toolchain (1.99.1), so the build
# scripts add these flags to the target's RUSTFLAGS:
#
#   $CARGO_HOME                               -> /cargo, the registry's crates and
#                                                the two forks' git checkouts
#   <sysroot>/lib/rustlib/src/rust            -> /rustc/<commit>, what a toolchain
#                                                without rust-src writes anyway
#   the repository                            -> /pnp
#   $CARGO_TARGET_DIR (generated sources)     -> /pnp/target
#   each [patch.crates-io] path dependency's  -> /<its directory's name>
#     root: the directory beside the            (none while both forks are git
#     repository that holds it (a path          dependencies)
#     ../../x/... from rust/ is ../x), else
#     its git toplevel, else the path
#
# A path fork's root is read from where it lies beside the repository before git
# is asked, so a copy that is no git checkout of its own (the sources the React
# Native -src package carries, inside an application's own repository) maps to
# the same /<name> as the checkout a release is built from.
#
# `toolchain` is the rustup toolchain the build uses (the threads modules build
# with a nightly, whose sysroot differs); the default is the active one. The
# target-specific RUSTFLAGS only reach the target's crates, never build scripts.
# rustc applies the last matching prefix, so the most specific comes last.
# A path with whitespace cannot pass through a space-separated RUSTFLAGS and is
# refused by the two plain forms; --encoded and --cflags-shell take it (a newline
# in a path is refused by all).

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FLAG="--remap-path-prefix"
FORM=plain
case "${1:-}" in
    --cflags) FLAG="-ffile-prefix-map"; shift ;;
    --encoded) FORM=encoded; shift ;;
    --cflags-shell) FLAG="-ffile-prefix-map"; FORM=shell; shift ;;
esac
TOOLCHAIN="${1:-}"

rustc_() { if [ -n "$TOOLCHAIN" ]; then rustup run "$TOOLCHAIN" rustc "$@"; else rustc "$@"; fi; }

cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$(rustc_ --print sysroot)"
commit="$(rustc_ -vV | sed -n 's/^commit-hash: //p')"
target_dir="${CARGO_TARGET_DIR:-$ROOT/rust/target}"

maps=()
NL='
'
add() {
    case "$1$2" in *"$NL"*) echo "error: path-remap.sh: '$1' has a newline" >&2; exit 1 ;; esac
    case "$1$2" in *$'\x1f'*) echo "error: path-remap.sh: '$1' has a 0x1f byte, the separator of CARGO_ENCODED_RUSTFLAGS" >&2; exit 1 ;; esac
    if [ "$FORM" = plain ]; then
        case "$1$2" in *[[:space:]]*) echo "error: path-remap.sh: '$1' has whitespace; it cannot pass through a space-separated RUSTFLAGS (use --encoded or --cflags-shell)" >&2; exit 1 ;; esac
    fi
    maps+=("$FLAG=$1=$2")
}

add "$cargo_home" /cargo
add "$sysroot/lib/rustlib/src/rust" "/rustc/${commit:-unknown}"
add "$ROOT" /pnp
# The path dependencies the workspace patches in from outside the repository.
while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    dir="$(cd "$ROOT/rust/$rel" 2>/dev/null && pwd)" || continue
    parent="$(dirname "$ROOT")"
    case "$dir" in
        "$ROOT"|"$ROOT"/*) top="$dir" ;;
        "$parent"/*) rest="${dir#"$parent"/}"; top="$parent/${rest%%/*}" ;;
        *) top="$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null || echo "$dir")" ;;
    esac
    case "$top" in "$ROOT"|"$ROOT"/*) continue ;; esac
    add "$top" "/$(basename "$top")"
done < <(awk '/^\[patch\./ { on = 1; next } /^\[/ { on = 0 } on && /path *= *"/ { sub(/.*path *= *"/, ""); sub(/".*/, ""); print }' "$ROOT/rust/Cargo.toml")
add "$target_dir" /pnp/target

case "$FORM" in
    plain) echo "${maps[*]}" ;;
    encoded) (IFS=$'\x1f'; printf '%s\n' "${maps[*]}") ;;
    shell)
        # A word with whitespace or a shell-special character in single quotes, a
        # single quote in it as '\''; the rest as they are.
        quote() {
            local s="$1" out=""
            while :; do
                case "$s" in
                    *"'"*) out="$out${s%%"'"*}'\\''"; s="${s#*"'"}" ;;
                    *) break ;;
                esac
            done
            printf "'%s%s'" "$out" "$s"
        }
        words=()
        for m in "${maps[@]}"; do
            case "$m" in
                *[[:space:]\'\"\\\$\`]*) words+=("$(quote "$m")") ;;
                *) words+=("$m") ;;
            esac
        done
        echo "${words[*]}" ;;
esac
