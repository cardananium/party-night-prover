#!/usr/bin/env bash
#
# Check a prover-android AAR the way a release ships it.
#
#   scripts/ci/check-aar.sh <prover-android-<version>.aar> [--abis arm64-v8a,x86_64]
#
# Refused unless:
#   * it holds AndroidManifest.xml, the prefab package (prefab.json, module.json,
#     include/pnp.h) and, for every ABI, jni/<abi>/libpnp.so and the prefab
#     library with its abi.json, the two libraries byte for byte the same;
#   * a release AAR (not prover-android-<version>-bench.aar) carries no
#     pnp_bench.h and its libraries export none of the functions pnp_bench.h
#     adds to pnp.h;
#   * each libpnp.so is stripped (no symbol table, no debug section), has every
#     LOAD segment aligned to 16 KiB, the soname libpnp.so and a GNU build ID
#     (the NDK's llvm-readelf and llvm-nm, found the way the build finds the
#     NDK), and no path of the build machine (/Users/, /home/) in it;
#   * the Kotlin API is there: classes.jar holds com.cardananium.prover (the
#     public classes, the internal ones the JNI layer names) and nothing else,
#     in particular no copy of the Kotlin standard library or of coroutines
#     (they are dependencies, not shaded); proguard.txt keeps the JNI layer; and
#     for every ABI jni/<abi>/libpnp_jni.so, the shim over libpnp.so, passes the
#     same checks as libpnp.so (stripped, 16 KiB, soname libpnp_jni.so, build ID,
#     no paths), needs libpnp.so, exports only JNI_OnLoad and one Java_ function
#     per native method of com.cardananium.prover.internal.Native (read with
#     javap, when the JDK is there), and imports no function that pnp_bench.h adds
#     to pnp.h, so a release AAR's shim carries no measurement symbol either;
#   * the <aar>.pom beside it, when there is one, names the three dependencies of
#     the Kotlin API (kotlin-stdlib, kotlinx-coroutines-android,
#     androidx.lifecycle:lifecycle-process);
#   * the <aar>.sha256 beside it, when there is one, matches.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AAR="${1:?usage: check-aar.sh <aar> [--abis arm64-v8a,x86_64]}"
shift
ABIS="arm64-v8a,x86_64"
while [ $# -gt 0 ]; do
    case "$1" in
        --abis) ABIS="${2:?--abis needs a list}"; shift 2 ;;
        *) echo "usage: check-aar.sh <aar> [--abis arm64-v8a,x86_64]" >&2; exit 2 ;;
    esac
done
[ -f "$AAR" ] || { echo "error: $AAR does not exist" >&2; exit 1; }

eval "$("$ROOT/rust/crates/gpu/pnp-vulkan/android-build.sh" --env aarch64-linux-android)"
# shellcheck disable=SC2154  # CC_aarch64_linux_android is one of the exports the eval above defines
READELF="$(dirname "$CC_aarch64_linux_android")/llvm-readelf"
NM="$(dirname "$CC_aarch64_linux_android")/llvm-nm"
fn_names() { grep -oE '\bpnp_[a-z0-9_]+[[:space:]]*\(' "$1" | tr -d ' (\t' | sort -u; }
INCLUDE="$ROOT/rust/crates/host/pnp-ffi/include"
# javap reads the native methods of the Kotlin class (the JDK is there wherever Gradle built the AAR).
JAVAP=""
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javap" ]; then JAVAP="$JAVA_HOME/bin/javap"
elif command -v javap >/dev/null; then JAVAP="$(command -v javap)"; fi
BENCH_ONLY="$(comm -23 <(fn_names "$INCLUDE/pnp_bench.h") <(fn_names "$INCLUDE/pnp.h"))"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
unzip -q "$AAR" -d "$work"

status=0
bad() { echo "error: $AAR: $*" >&2; status=1; }
need() { [ -f "$work/$1" ] || bad "no $1"; }

need AndroidManifest.xml
need classes.jar
need proguard.txt
need prefab/prefab.json
need prefab/modules/pnp/module.json
need prefab/modules/pnp/include/pnp.h
release=1
case "$(basename "$AAR")" in
    *-bench.aar) release=0 ;;
    *) [ ! -e "$work/prefab/modules/pnp/include/pnp_bench.h" ] || bad "a release AAR carries pnp_bench.h" ;;
esac

IFS=', ' read -ra abis <<< "$ABIS"
for abi in "${abis[@]}"; do
    so="$work/jni/$abi/libpnp.so"
    need "jni/$abi/libpnp.so"
    need "prefab/modules/pnp/libs/android.$abi/libpnp.so"
    need "prefab/modules/pnp/libs/android.$abi/abi.json"
    [ -f "$so" ] || continue
    cmp -s "$so" "$work/prefab/modules/pnp/libs/android.$abi/libpnp.so" || bad "jni/$abi and the prefab library differ"
    while read -r align; do
        (( align % 16384 == 0 )) || bad "jni/$abi/libpnp.so: a LOAD segment is aligned to $align, not 16 KiB"
    done < <("$READELF" -lW "$so" | awk '$1 == "LOAD" { print $NF }')
    if grep -Eq '\.(symtab|debug_[a-z_]+)[[:space:]]' <<< "$("$READELF" -SW "$so")"; then
        bad "jni/$abi/libpnp.so keeps a symbol table or debug sections"
    fi
    soname="$("$READELF" -dW "$so" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')"
    [ "$soname" = "libpnp.so" ] || bad "jni/$abi/libpnp.so has the soname '$soname'"
    grep -q "Build ID" <<< "$("$READELF" -nW "$so")" || bad "jni/$abi/libpnp.so has no GNU build ID"
    if [ "$release" = 1 ]; then
        leaked="$(comm -12 <(echo "$BENCH_ONLY") <("$NM" -D --defined-only "$so" | awk '{ print $NF }' | sort -u))"
        [ -z "$leaked" ] || bad "jni/$abi/libpnp.so is a measurement build: it exports $(echo "$leaked" | tr '\n' ' ')"
    fi
    node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$so" >/dev/null || bad "jni/$abi/libpnp.so carries the build machine's paths"
    printf '    %-10s libpnp.so %10d bytes\n' "$abi" "$(wc -c < "$so")"

    jni="$work/jni/$abi/libpnp_jni.so"
    need "jni/$abi/libpnp_jni.so"
    [ -f "$jni" ] || continue
    while read -r align; do
        (( align % 16384 == 0 )) || bad "jni/$abi/libpnp_jni.so: a LOAD segment is aligned to $align, not 16 KiB"
    done < <("$READELF" -lW "$jni" | awk '$1 == "LOAD" { print $NF }')
    if grep -Eq '\.(symtab|debug_[a-z_]+)[[:space:]]' <<< "$("$READELF" -SW "$jni")"; then
        bad "jni/$abi/libpnp_jni.so keeps a symbol table or debug sections"
    fi
    soname="$("$READELF" -dW "$jni" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')"
    [ "$soname" = "libpnp_jni.so" ] || bad "jni/$abi/libpnp_jni.so has the soname '$soname'"
    grep -q "Build ID" <<< "$("$READELF" -nW "$jni")" || bad "jni/$abi/libpnp_jni.so has no GNU build ID"
    grep -q '(NEEDED).*\[libpnp\.so\]' <<< "$("$READELF" -dW "$jni")" || bad "jni/$abi/libpnp_jni.so does not need libpnp.so"
    node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$jni" >/dev/null || bad "jni/$abi/libpnp_jni.so carries the build machine's paths"
    # The exports are the JNI entry points and nothing else; the imports from libpnp.so
    # are ones pnp.h declares, never a measurement entry (the shim finds
    # pnp_fixture_prove_tx by name at run time).
    exported="$("$NM" -D --defined-only "$jni" | awk '{ print $NF }' | sort -u)"
    stray="$(grep -vE '^(JNI_OnLoad|Java_com_cardananium_prover_internal_Native_[A-Za-z0-9]+)$' <<< "$exported" || true)"
    [ -z "$stray" ] || bad "jni/$abi/libpnp_jni.so exports $(echo "$stray" | tr '\n' ' ')"
    imported="$("$NM" -D --undefined-only "$jni" | awk '{ print $NF }' | sed 's/@.*//' | grep '^pnp_' | sort -u || true)"
    bad_imports="$(comm -23 <(echo "$imported") <(fn_names "$INCLUDE/pnp.h"))"
    [ -z "$bad_imports" ] || bad "jni/$abi/libpnp_jni.so imports $(echo "$bad_imports" | tr '\n' ' '), which pnp.h does not declare"
    if [ "$release" = 1 ]; then
        leaked="$(comm -12 <(echo "$BENCH_ONLY") <(echo "$imported"))"
        [ -z "$leaked" ] || bad "jni/$abi/libpnp_jni.so imports a measurement entry: $(echo "$leaked" | tr '\n' ' ')"
    fi
    # Every native method of the Kotlin class has its Java_ function, and the reverse.
    if [ -n "${JAVAP:-}" ] && [ -f "$work/classes.jar" ]; then
        natives="$("$JAVAP" -p -cp "$work/classes.jar" com.cardananium.prover.internal.Native | sed -n 's/.* native .* \([A-Za-z0-9]*\)(.*/\1/p' | sort -u)"
        wanted="$(sed 's/^/Java_com_cardananium_prover_internal_Native_/' <<< "$natives")"
        have="$(grep '^Java_' <<< "$exported" || true)"
        [ "$wanted" = "$have" ] || bad "jni/$abi/libpnp_jni.so does not export one function per native method of Native: wants $(echo "$wanted" | tr '\n' ' '), has $(echo "$have" | tr '\n' ' ')"
    fi
    printf '    %-10s libpnp_jni.so %6d bytes\n' "$abi" "$(wc -c < "$jni")"
done

# The Kotlin API: classes.jar holds this package and nothing else.
if [ -f "$work/classes.jar" ]; then
    classes="$(unzip -Z1 "$work/classes.jar" | grep '\.class$' || true)"
    for needed in TransactionProver ArtefactFetch Gpu ProverException Network ProvingKeyFiles internal/Native internal/NativeFailure internal/FetchSink; do
        grep -qx "com/cardananium/prover/$needed.class" <<< "$classes" || bad "classes.jar has no com/cardananium/prover/$needed.class"
    done
    foreign="$(grep -v '^com/cardananium/prover/' <<< "$classes" || true)"
    [ -z "$foreign" ] || bad "classes.jar holds classes outside com.cardananium.prover (shaded dependencies?): $(echo "$foreign" | head -3 | tr '\n' ' ')"
fi
if [ -f "$work/proguard.txt" ]; then
    grep -q 'com.cardananium.prover.internal.Native' "$work/proguard.txt" || bad "proguard.txt does not keep the JNI layer (com.cardananium.prover.internal.Native)"
fi
grep -q 'android.permission.INTERNET' "$work/AndroidManifest.xml" 2>/dev/null || bad "AndroidManifest.xml lacks android.permission.INTERNET (the artefact fetch needs it)"

# The POM beside the AAR names the dependencies of the Kotlin API.
POM="${AAR%.aar}.pom"
if [ -f "$POM" ]; then
    for dependency in org.jetbrains.kotlin:kotlin-stdlib org.jetbrains.kotlinx:kotlinx-coroutines-android androidx.lifecycle:lifecycle-process; do
        group="${dependency%%:*}"
        artifact="${dependency##*:}"
        tr -d '\n ' < "$POM" | grep -q "<groupId>$group</groupId><artifactId>$artifact</artifactId><version>[^<]*</version>" || bad "$(basename "$POM") does not declare $dependency"
    done
fi

if [ -f "$AAR.sha256" ]; then
    expected="$(cut -d' ' -f1 < "$AAR.sha256")"
    if command -v sha256sum >/dev/null; then got="$(sha256sum "$AAR" | cut -d' ' -f1)"; else got="$(shasum -a 256 "$AAR" | cut -d' ' -f1)"; fi
    [ "$got" = "$expected" ] || bad "sha256 $got, the .sha256 beside it says $expected"
fi

[ "$status" = 0 ] || exit 1
[ -n "$JAVAP" ] || echo "note: no javap (JAVA_HOME or PATH): the JNI exports were not matched against the Kotlin class's native methods" >&2
echo "ok: $AAR ($(( $(wc -c < "$AAR") )) bytes; ${abis[*]})"
