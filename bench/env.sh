#!/bin/bash
# Record the environment of a benchmark run as one JSON object:
#
#   bench/env.sh > $BENCH_WORK/results/<date>/env.json
#
# CPU, cores, memory, OS, the Rust toolchains, Node, Chrome, the git revision, the lock
# files' hashes, the proof-server image's digest and Docker's VM limits (CPUs, memory).
set -uo pipefail
source "$(dirname "$0")/lib.sh"
sha() { shasum -a 256 "$1" 2>/dev/null | cut -c1-64; }
chrome_bin="${CHROME:-}"
if [ -z "$chrome_bin" ]; then
  for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" /usr/bin/google-chrome /usr/bin/chromium; do [ -x "$c" ] && { chrome_bin="$c"; break; }; done
fi
image="${BENCH_CONTAINER_IMAGE:-midnightntwrk/proof-server:9.0.2}"
node - "$@" <<NODE
const { execSync } = require("child_process");
const run = (c) => { try { return execSync(c, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { return null; } };
const mac = process.platform === "darwin";
const env = {
  recordedAt: new Date().toISOString(),
  host: {
    cpu: mac ? run("sysctl -n machdep.cpu.brand_string") : run("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"),
    logicalCpus: Number(run(mac ? "sysctl -n hw.logicalcpu" : "nproc")),
    performanceCores: mac ? Number(run("sysctl -n hw.perflevel0.physicalcpu")) : null,
    efficiencyCores: mac ? Number(run("sysctl -n hw.perflevel1.physicalcpu")) : null,
    memoryBytes: Number(mac ? run("sysctl -n hw.memsize") : Number(run("awk '/MemTotal/{print \$2}' /proc/meminfo")) * 1024),
    os: mac ? run("sw_vers -productName") + " " + run("sw_vers -productVersion") + " (" + run("sw_vers -buildVersion") + ")" : run("uname -sr"),
    kernel: run("uname -r"),
    load: run("uptime"),
    dataVolumeFree: run("df -h \"$BENCH_WORK\" | tail -1"),
  },
  toolchains: {
    rustcWorkspace: run("cd \"$REPO_ROOT/rust\" && rustc -V"),
    rustcUpstream: run("cd \"$BENCH_ROOT/upstream\" && rustc -V"),
    rustcWasmThreads: run("rustc +${PNP_WASM_NIGHTLY:-nightly-2026-11-01} -V"),
    node: process.version,
    chrome: run('"$chrome_bin" --version'),
    docker: run("docker version --format '{{.Server.Version}}'"),
  },
  repo: {
    gitRev: run("git -C \"$REPO_ROOT\" rev-parse HEAD"),
    gitDirty: run("git -C \"$REPO_ROOT\" status --porcelain | wc -l"),
    cargoLock: "$(sha "$REPO_ROOT/rust/Cargo.lock")",
    upstreamCargoLock: "$(sha "$BENCH_ROOT/upstream/Cargo.lock")",
    packagesLock: "$(sha "$REPO_ROOT/packages/package-lock.json")",
    benchWebLock: "$(sha "$BENCH_ROOT/web/package-lock.json")",
  },
  container: {
    image: "$image",
    digest: run("docker image inspect '$image' --format '{{index .RepoDigests 0}}'"),
    arch: run("docker image inspect '$image' --format '{{.Architecture}}'"),
    vmCpus: Number(run("docker info --format '{{.NCPU}}'")),
    vmMemoryBytes: Number(run("docker info --format '{{.MemTotal}}'")),
    vmKernel: run("docker info --format '{{.KernelVersion}}'"),
    vmOs: run("docker info --format '{{.OperatingSystem}}'"),
    containersRunning: run("docker ps --format '{{.Image}}' | sort | uniq -c | tr -s ' ' | tr '\\\\n' ';'"),
  },
  paramCache: process.env.MIDNIGHT_PP ? "MIDNIGHT_PP" : "~/.cache/midnight/zk-params",
};
console.log(JSON.stringify(env, null, 2));
NODE
