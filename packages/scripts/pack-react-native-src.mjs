#!/usr/bin/env node
// pack-react-native-src.mjs: @cardananium/prover-react-native-src, the variant of
// @cardananium/prover-react-native that builds libpnp from the Rust sources while
// the app builds, packed from this checkout.
//
//   node packages/scripts/pack-react-native-src.mjs [--out DIR] [--bench] [--stage-only] [--json]
//
//   --out DIR      where the tarball goes (default: the current directory); the
//                  staged package is DIR/react-native-src-stage, removed after a pack
//   --bench        also carry the sources of the measurement build (pnp-ffi's `bench`
//                  feature: pnp-workload, pnp-fixtures and the pins it compiles in),
//                  for the example's golden smoke. The fixtures themselves are not in
//                  it: the build embeds them from the building machine's fixture cache
//                  (ci/fetch-fixtures.sh). That tarball is a local or CI artefact only
//                  and is NEVER published: a library built from it with the cache
//                  present carries Midnight's fixtures, which are not redistributed, and
//                  the release packs without --bench (release.yml refuses a -src
//                  tarball that carries the measurement sources)
//   --stage-only   stage the package, do not pack it (the stage is kept)
//   --json         print one JSON line with the result on stdout (the rest goes to stderr)
//
// WHAT IT IS
//
// One package, two forms. The JavaScript, the TypeScript, the C++ module, the podspec
// and the Gradle module are packages/react-native's own files, taken as `npm pack`
// lists them (so whatever that package publishes, this one publishes too), and the
// podspec and android/build.gradle choose the build by package.json's
// "partyNightProver": { "build": "source" }, which only this script writes. What this
// package adds is prover-src/: the part of the repository that libpnp is built from,
// laid out as the repository is, so the build scripts run unchanged and
// scripts/path-remap.sh maps every path to the release's (the same /pnp, and
// /cargo for the registry's crates and the forks' git checkouts):
//
//   prover-src/pnp/                 the repository's root (-> /pnp)
//     rust-toolchain.toml, LICENSE, NOTICE
//     rust/Cargo.toml               the workspace, its members cut to pnp-ffi's closure
//     rust/Cargo.lock               the repository's lock, cut to that closure (cargo's
//                                   own resolve of it, checked to be a subset with the
//                                   same versions and checksums, and --locked to hold)
//     rust/crates/<crate>/          pnp-ffi and the workspace crates it depends on
//                                   (normal and build dependencies, every target):
//                                   Cargo.toml, build.rs, src/, and the data the build
//                                   reads (include/, manifests/, shaders/ without the
//                                   desktop-only shaders/prebuilt/fast/); no tests,
//                                   examples, benches or tools; dev-dependencies and
//                                   [[test]]/[[example]]/[[bench]] tables are removed
//                                   from the manifests, and a dependency on a crate
//                                   left out (pnp-workload, without --bench) is removed
//                                   with the features that name it
//     scripts/path-remap.sh, scripts/build-android.sh, scripts/build-ios-staticlib.sh,
//     ci/cross-build.sh, packages/scripts/check-{native-exports,no-home-paths}.mjs
//                                   the release's build of the library, unchanged
//   prover-src/<fork>/              each fork rust/Cargo.toml's [patch.crates-io] names
//                                   by path (a checkout beside the repository), the files
//                                   its build reads; a fork named by git
//                                   (git = "...", rev = "...") is not copied: cargo
//                                   fetches it at the revision Cargo.lock records, like
//                                   any crate of crates.io (both forks are git today,
//                                   so none is copied)
//   prover-src/forks.json           each fork: by path, the revision of the checkout the
//                                   copy was taken from and whether a copied file differs
//                                   from it; by git, its URL and revision
//
// crates.io dependencies are not carried: cargo downloads them on the first build, at
// the versions of the lock (or uses its cache; CARGO_NET_OFFLINE for a machine with
// no network that has them).
//
// Checks: the staged package's own Cargo.lock resolves with --locked; no file names a
// path of this machine (check-no-home-paths.mjs); the packed file list is the staged
// one. Needs node, npm, git and cargo (the pinned toolchain; the lock is cut with
// cargo metadata, offline when the crates are in cargo's cache).
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { checkNoHomePaths } from "./check-no-home-paths.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const PKG = join(ROOT, "packages", "react-native");
const RUST = join(ROOT, "rust");
const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const opt = (name) => {
  const i = args.indexOf(name);
  return i === -1 ? null : args[i + 1];
};
const BENCH = flag("--bench");
const STAGE_ONLY = flag("--stage-only");
const JSON_OUT = flag("--json");
const OUT = resolve(opt("--out") ?? process.cwd());
const STAGE = join(OUT, "react-native-src-stage");
const SRC = join(STAGE, "prover-src");
const SRC_ROOT = join(SRC, "pnp");
const NAME = "@cardananium/prover-react-native-src";
const log = (s) => process.stderr.write(`${s}\n`);
const die = (s) => {
  log(`error: ${s}`);
  process.exit(1);
};

function run(cmd, argv, opts = {}) {
  const r = spawnSync(cmd, argv, { encoding: "utf8", maxBuffer: 1 << 28, ...opts });
  if (r.error) die(`${cmd}: ${r.error.message}`);
  if (r.status !== 0 && !opts.allowFail) die(`${cmd} ${argv.join(" ")} -> exit ${r.status}\n${r.stdout ?? ""}${r.stderr ?? ""}`);
  return r;
}

/** Tracked files under `paths` of the git repository at `repo`, relative to `repo`. */
function tracked(repo, paths) {
  const r = run("git", ["-C", repo, "ls-files", "-z", "--", ...paths]);
  return r.stdout.split("\0").filter(Boolean);
}

function copyFile(from, to) {
  mkdirSync(dirname(to), { recursive: true });
  cpSync(from, to);
  chmodSync(to, statSync(from).mode & 0o777);
}

// ---- 1. what packages/react-native publishes ----------------------------------
const pkg = JSON.parse(readFileSync(join(PKG, "package.json"), "utf8"));
if (!existsSync(join(PKG, "dist", "index.js"))) {
  die(`${PKG}/dist is not built: npm run build --prefix packages --workspace @cardananium/prover-core --workspace @cardananium/prover-react-native`);
}
const listed = JSON.parse(run("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: PKG }).stdout)[0].files.map((f) => f.path);
// The download's files: the release's checksums, the prebuilt helper and the
// checkout's own xcframework build. A -src package downloads nothing.
const DOWNLOAD_ONLY = new Set(["android/prover-android.aar.sha256", "ios/Pnp.xcframework.zip.sha256", "ios/pnp-prebuilt.rb", "ios/build-rust.sh"]);
const shared = listed.filter((f) => !DOWNLOAD_ONLY.has(f) && f !== "package.json" && f !== "README.md");
for (const need of ["ios/pnp-source.rb", "ios/pnp-source-build.sh", "android/build.gradle", "PartyNightProver.podspec", "dist/index.js"]) {
  if (!shared.includes(need)) die(`packages/react-native does not publish ${need}; the -src package needs it`);
}

rmSync(STAGE, { recursive: true, force: true });
mkdirSync(STAGE, { recursive: true });
for (const f of shared) copyFile(join(PKG, f), join(STAGE, f));

// ---- 2. the crates libpnp is built from -----------------------------------------
const meta = JSON.parse(run("cargo", ["metadata", "--format-version", "1", "--no-deps", "--offline"], { cwd: RUST }).stdout);
const members = new Map(meta.packages.map((p) => [p.name, p]));
const crateDir = (p) => relative(ROOT, dirname(p.manifest_path)).split(sep).join("/");
const closure = new Map();
const stack = ["pnp-ffi"];
while (stack.length) {
  const name = stack.pop();
  if (closure.has(name)) continue;
  const p = members.get(name);
  if (!p) die(`${name} is not a member of the workspace`);
  closure.set(name, p);
  for (const d of p.dependencies) {
    if (d.kind === "dev" || !d.path || !members.has(d.name)) continue;
    // The measurement build's crate, only with --bench.
    if (d.name === "pnp-workload" && !BENCH) continue;
    stack.push(d.name);
  }
}
const dropped = new Set([...members.keys()].filter((n) => !closure.has(n)));
log(`crates: ${closure.size} of ${members.size} workspace members (${[...closure.keys()].sort().join(", ")})`);

const DATA_DIRS = ["include", "manifests", "shaders"];
// Files of the release's build that lie in a crate but outside the dirs above.
const EXTRA = ["rust/crates/gpu/pnp-vulkan/android-build.sh"];
// The desktop-only SPIR-V set (pnp-vulkan's `fast-spirv` feature, which pnp-ffi turns
// on for Linux, macOS and Windows only): about 2.3 MB, never built for a phone.
const SKIP = [/^rust\/crates\/gpu\/pnp-vulkan\/shaders\/prebuilt\/fast\//];
const crateFiles = [];
for (const p of closure.values()) {
  const dir = crateDir(p);
  const wanted = ["Cargo.toml", "build.rs", "src", ...DATA_DIRS].map((x) => `${dir}/${x}`);
  for (const f of tracked(ROOT, wanted)) if (!SKIP.some((re) => re.test(f))) crateFiles.push(f);
}
for (const f of EXTRA) if (closure.has(f.split("/")[3])) crateFiles.push(f);

// Files a crate embeds from outside its directory (include_bytes!/include_str!),
// carried with --bench only, since only the `bench` feature brings these crates in:
// pnp-workload's deployed goldens, and the pins of the Midnight-derived test fixtures
// that pnp-fixtures (pnp-workload's dependency and build-dependency) compiles in
// (pnp-conformance/fixtures/*/manifest.txt, pnp-ledger9-fixtures/fixtures/manifest.json:
// sizes and digests, no fixture bytes). The fixtures themselves are not in git:
// pnp-workload's build script embeds them from the fixture cache of the machine that
// builds the app (PNP_FIXTURES, else $XDG_CACHE_HOME/party-night/fixtures, else
// ~/.cache/party-night/fixtures; ci/fetch-fixtures.sh fills it) when it holds them,
// and without them the library reads that cache at run time (pnp_fixture_prove_tx
// answers PNP_ERR_ARTEFACTS on a device that has none). So a measurement build of the
// example embeds what ci/fetch-fixtures.sh put in the cache before it, and this
// tarball carries no fixture.
const outside = new Set();
if (BENCH) {
  for (const f of crateFiles.filter((x) => x.endsWith(".rs"))) {
    const text = readFileSync(join(ROOT, f), "utf8");
    for (const m of text.matchAll(/include_(?:bytes|str)!\(\s*"([^"]+)"\s*\)/g)) {
      const target = relative(ROOT, resolve(ROOT, dirname(f), m[1])).split(sep).join("/");
      const owner = [...closure.values()].map(crateDir).find((d) => target.startsWith(`${d}/`));
      if (!owner && !target.startsWith("..") && existsSync(join(ROOT, target))) outside.add(target);
    }
  }
}

const TOOLS = [
  "rust-toolchain.toml", "LICENSE", "NOTICE",
  "scripts/path-remap.sh", "scripts/build-android.sh", "scripts/build-ios-staticlib.sh", "ci/cross-build.sh",
  "packages/scripts/check-native-exports.mjs", "packages/scripts/check-no-home-paths.mjs",
];
for (const f of [...TOOLS, ...crateFiles, ...outside]) copyFile(join(ROOT, f), join(SRC_ROOT, f));
log(`files: ${crateFiles.length} of the crates, ${outside.size} they embed from outside (--bench), ${TOOLS.length} of the build`);

// ---- 3. the manifests ---------------------------------------------------------
/**
 * A crate's manifest without what an application's build never reads: dev-dependencies
 * (they name crates that are not carried), [[test]]/[[example]]/[[bench]] tables (their
 * files are not carried), and dependencies on crates left out, with the features that
 * name them. Line-based, like the export's rewrite; anything it cannot remove cleanly
 * is refused rather than guessed.
 */
function cutManifest(text, drop, file) {
  const out = [];
  const droppedFeatures = [];
  // Removing an entry removes the comment block right above it, which describes it.
  const dropComments = () => {
    while (out.length && /^\s*#/.test(out[out.length - 1])) out.pop();
  };
  let section = "";
  let skipping = false;
  let feature = null; // a feature whose [...] spans several lines: { name, lines }
  for (const line of text.split("\n")) {
    if (feature) {
      feature.lines.push(line);
      if (!/\]\s*(#.*)?$/.test(line)) continue;
      const items = [...feature.lines.join("\n").matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      if (items.some((i) => drop.has(i.replace(/^dep:/, "").replace(/\?$/, "").split("/")[0]))) {
        droppedFeatures.push(feature.name);
        dropComments();
      } else {
        out.push(...feature.lines);
      }
      feature = null;
      continue;
    }
    const header = /^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/.exec(line);
    if (header) {
      const array = header[1] === "[[";
      section = header[2];
      const dotted = /^(?:target\..+\.)?(?:dependencies|build-dependencies)\.("?)([A-Za-z0-9_-]+)\1$/.exec(section);
      skipping = (array && ["test", "example", "bench"].includes(section)) ||
        (!array && /(^|\.)dev-dependencies(\.|$)/.test(section)) ||
        (!array && dotted !== null && drop.has(dotted[2]));
      if (skipping) dropComments();
      else out.push(line);
      continue;
    }
    if (skipping) continue;
    if (/(^|\.)(dependencies|build-dependencies)$/.test(section)) {
      const dep = /^\s*([A-Za-z0-9_-]+)\s*=(.*)$/.exec(line);
      if (dep && drop.has(dep[1])) {
        if ((dep[2].match(/\{/g) ?? []).length !== (dep[2].match(/\}/g) ?? []).length) die(`${file}: cannot remove the multi-line dependency ${dep[1]}`);
        dropComments();
        continue;
      }
    }
    if (section === "features") {
      const feat = /^\s*([A-Za-z0-9_-]+)\s*=\s*\[/.exec(line);
      if (feat) {
        feature = { name: feat[1], lines: [] };
        // Handled above, on this line or the ones that follow.
        feature.lines.push(line);
        if (!/\]\s*(#.*)?$/.test(line)) continue;
        const items = [...line.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
        if (items.some((i) => drop.has(i.replace(/^dep:/, "").replace(/\?$/, "").split("/")[0]))) {
          droppedFeatures.push(feature.name);
          dropComments();
        } else {
          out.push(line);
        }
        feature = null;
        continue;
      }
    }
    out.push(line);
  }
  if (feature) die(`${file}: the feature ${feature.name} has no closing bracket`);
  while (out.length && out[out.length - 1].trim() === "") out.pop();
  const result = `${out.join("\n")}\n`;
  for (const f of droppedFeatures) {
    if (new RegExp(`"${f}"|"[^"]*/${f}"`).test(result.slice(result.indexOf("[features]")))) die(`${file}: the feature ${f} is removed but another feature names it`);
  }
  return { text: result, droppedFeatures };
}

for (const p of closure.values()) {
  const rel = `${crateDir(p)}/Cargo.toml`;
  const { text, droppedFeatures } = cutManifest(readFileSync(join(ROOT, rel), "utf8"), dropped, rel);
  writeFileSync(join(SRC_ROOT, rel), text);
  if (droppedFeatures.length) log(`${rel}: features removed with their crates: ${droppedFeatures.join(", ")}`);
}

// The workspace: members cut to the closure, [workspace.dependencies] path entries to
// crates left out removed, [patch] and the profiles as they are.
{
  const lines = readFileSync(join(RUST, "Cargo.toml"), "utf8").split("\n");
  const keep = new Set([...closure.values()].map((p) => crateDir(p).replace(/^rust\//, "")));
  const out = [
    "# The workspace @cardananium/prover-react-native-src builds libpnp from: the",
    "# repository's rust/Cargo.toml with its members cut to pnp-ffi and the crates it",
    "# depends on (packages/scripts/pack-react-native-src.mjs). [patch.crates-io] and",
    "# the profiles are the repository's.",
  ];
  let section = "";
  let inMembers = false;
  for (const line of lines) {
    if (/^\[/.test(line)) section = line.replace(/\s*(#.*)?$/, "");
    if (section === "[workspace]" && /^\s*members\s*=\s*\[/.test(line)) {
      inMembers = !/\]/.test(line);
      out.push("members = [");
      for (const k of [...keep].sort()) out.push(`  "${k}",`);
      out.push("]");
      continue;
    }
    if (inMembers) {
      if (/^\s*\]/.test(line)) inMembers = false;
      continue;
    }
    if (section === "[workspace.dependencies]") {
      const m = /^([A-Za-z0-9_-]+)\s*=.*path\s*=\s*"([^"]+)"/.exec(line);
      if (m && !keep.has(m[2])) continue;
    }
    out.push(line);
  }
  writeFileSync(join(SRC_ROOT, "rust", "Cargo.toml"), out.join("\n"));
  copyFile(join(RUST, "Cargo.lock"), join(SRC_ROOT, "rust", "Cargo.lock"));
}

// ---- 4. the forks ---------------------------------------------------------------
// The C and assembly sources blst's build.rs reads from ../.. of its Rust bindings
// (what its crates.io package carries under blst/, less the Windows and CHERI
// assembly), its licence and the fork's notice of what it changes.
const FORK_FILES = {
  blst: (sub) => [`${sub}/Cargo.toml`, `${sub}/build.rs`, `${sub}/src`, `${sub}/benches`, "src/*.c", "src/*.h",
    "build/assembly.S", "build/elf", "build/mach-o", "bindings/blst.h", "bindings/blst_aux.h", "bindings/blst.hpp", "LICENSE", "CHANGES-*.md"],
};
const forkDefault = (sub) => [`${sub}/Cargo.toml`, `${sub}/build.rs`, `${sub}/src`, `${sub}/benches`, "LICENSE*", "NOTICE*", "COPYRIGHT*", "CHANGES*"];
const forks = [];
{
  let inPatch = false;
  for (const line of readFileSync(join(RUST, "Cargo.toml"), "utf8").split("\n")) {
    if (/^\[/.test(line)) inPatch = /^\[patch\./.test(line);
    if (!inPatch) continue;
    const m = /^([A-Za-z0-9_-]+)\s*=\s*\{(.*)\}/.exec(line);
    if (!m) continue;
    const path = /path\s*=\s*"([^"]+)"/.exec(m[2]);
    const git = /git\s*=\s*"([^"]+)"/.exec(m[2]);
    if (git) {
      forks.push({ crate: m[1], form: "git", url: git[1], rev: /rev\s*=\s*"([^"]+)"/.exec(m[2])?.[1] ?? null });
      continue;
    }
    if (!path) continue;
    const abs = resolve(RUST, path[1]);
    const parent = dirname(ROOT);
    if (!abs.startsWith(parent + sep) || abs.startsWith(ROOT + sep)) die(`[patch] ${m[1]} = ${path[1]}: a fork by path must lie beside the repository (../../<name>/...)`);
    const name = relative(parent, abs).split(sep)[0];
    const forkRoot = join(parent, name);
    const sub = relative(forkRoot, abs).split(sep).join("/") || ".";
    const patterns = (FORK_FILES[name] ?? forkDefault)(sub).map((x) => x.replace(/^\.\//, ""));
    const files = tracked(forkRoot, patterns);
    if (!files.length) die(`${forkRoot}: no tracked files for [patch] ${m[1]} (is it a git checkout?)`);
    for (const f of files) copyFile(join(forkRoot, f), join(SRC, name, f));
    // The revision the copy is of, and whether a copied file differs from it: a
    // path fork names none in Cargo.lock, so the tarball says which one it carries.
    const rev = run("git", ["-C", forkRoot, "rev-parse", "HEAD"], { allowFail: true }).stdout?.trim() || null;
    const changed = rev ? run("git", ["-C", forkRoot, "status", "--porcelain", "--", ...patterns], { allowFail: true }).stdout.trim() : "";
    forks.push({ crate: m[1], form: "path", dir: name, path: path[1], rev, modified: changed !== "", files: files.length });
    if (changed) log(`warning: the copy of ${name} has changes against ${rev}:\n${changed}`);
  }
}
for (const f of forks) log(f.form === "git" ? `fork ${f.crate}: by git (${f.url}${f.rev ? ` at ${f.rev}` : ""}), fetched by cargo at the locked revision` : `fork ${f.crate}: by path, ${f.files} files in prover-src/${f.dir} at ${f.rev ?? "no git revision"}${f.modified ? " (modified)" : ""}`);
// prover-src/forks.json: the forks the tarball carries and the revision of each, for
// whoever reproduces or audits the build (a git fork's revision is Cargo.lock's).
writeFileSync(join(SRC, "forks.json"), `${JSON.stringify(forks.map(({ crate, form, dir, path, rev, modified, url }) =>
  form === "path" ? { crate, form, dir, patch: path, rev, modified } : { crate, form, url, rev }), null, 2)}\n`);

// ---- 5. the lock, cut by cargo and checked --------------------------------------
{
  const cwd = join(SRC_ROOT, "rust");
  const env = { ...process.env };
  delete env.CARGO_TARGET_DIR;
  let r = run("cargo", ["metadata", "--format-version", "1", "--offline"], { cwd, env, allowFail: true });
  if (r.status !== 0) {
    log("cargo metadata --offline could not resolve from the cache; resolving online");
    r = run("cargo", ["metadata", "--format-version", "1"], { cwd, env });
  }
  const parse = (text) => {
    const pkgs = new Map();
    for (const block of text.split("[[package]]").slice(1)) {
      const field = (k) => new RegExp(`^${k} = "([^"]*)"`, "m").exec(block)?.[1] ?? "";
      pkgs.set(`${field("name")} ${field("version")} ${field("source")}`, field("checksum"));
    }
    return pkgs;
  };
  const full = parse(readFileSync(join(RUST, "Cargo.lock"), "utf8"));
  const cut = parse(readFileSync(join(cwd, "Cargo.lock"), "utf8"));
  for (const [id, sum] of cut) {
    if (!full.has(id)) die(`the cut Cargo.lock has ${id}, which the repository's does not: cargo resolved something anew`);
    if (full.get(id) !== sum) die(`the cut Cargo.lock's checksum of ${id} is not the repository's`);
  }
  run("cargo", ["metadata", "--format-version", "1", "--locked", "--offline"], { cwd, env, allowFail: true }).status === 0 ||
    run("cargo", ["metadata", "--format-version", "1", "--locked"], { cwd, env });
  log(`Cargo.lock: ${cut.size} of the repository's ${full.size} packages, every one at its locked version`);
}

// ---- 6. package.json, README ------------------------------------------------------
{
  const src = { ...pkg };
  src.name = NAME;
  src.description = "@cardananium/prover-react-native with the prover built from source: the Rust sources of libpnp, built while the app builds (an Xcode build phase of the pod, a Gradle task), instead of the release's prebuilt libraries.";
  src.files = [...pkg.files.filter((f) => !DOWNLOAD_ONLY.has(f)), "prover-src"];
  delete src.scripts;
  delete src.devDependencies;
  src.partyNightProver = { build: "source", bench: BENCH };
  writeFileSync(join(STAGE, "package.json"), `${JSON.stringify(src, null, 2)}\n`);
  const readme = readFileSync(join(PKG, "README.md"), "utf8");
  const intro = [
    `# \`${NAME}\``,
    "",
    "`@cardananium/prover-react-native` with the prover built from source. This package carries",
    "the Rust sources of `libpnp` (in `prover-src/`) instead of downloading the release's",
    "prebuilt libraries, and builds them while the app builds: on iOS a script phase of the",
    "`PartyNightProver` pod, on Android the Gradle task `pnpProverSource`. The JavaScript,",
    "TypeScript and C++ are the same files and the API is the same; import it by this name, or",
    "install it under the other one (`\"@cardananium/prover-react-native\": \"npm:" + NAME + "@" + pkg.version + "\"`).",
    "What the build needs and how it behaves is under",
    "[Building the prover from source](#building-the-prover-from-source) below; everything",
    "else in this README applies, except what it says about downloading the libraries.",
    "",
    "---",
    "",
  ].join("\n");
  writeFileSync(join(STAGE, "README.md"), intro + readme.replace(/^# .*\n/, ""));
}

// ---- 7. checks, pack ----------------------------------------------------------------
function walk(dir, base = dir, acc = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, base, acc);
    else acc.push(relative(base, p).split(sep).join("/"));
  }
  return acc;
}
const staged = walk(STAGE).sort();
// The published form carries no fixture and no measurement source: whatever the
// closure turns out to be, a file of the conformance crate or pnp-workload, or a
// preimage, is refused without --bench.
if (!BENCH) {
  const fixtures = staged.filter((f) => /\/pnp-conformance\/|\/pnp-workload\/|\.preimage$|\.unproven$/.test(f));
  if (fixtures.length) die(`the package without --bench carries fixtures or measurement sources: ${fixtures.slice(0, 5).join(", ")}`);
}
// No path of this machine. check-no-home-paths.mjs reads every file outside
// prover-src/ (what packages/react-native publishes, and the generated package.json and
// README) and the files this script writes into prover-src/ (the manifests and the
// lock); the sources copied there unchanged are the repository's and the forks' tracked
// files, whose comments name paths of their own (/var/mobile/..., the needles of
// check-no-home-paths.mjs itself) that are no path of this machine. Then every staged
// file is searched for the roots of this machine: the home directory, the checkout, the
// directory the forks lie in, the output directory and cargo's home.
const generated = new Set(["prover-src/pnp/rust/Cargo.toml", "prover-src/pnp/rust/Cargo.lock", "prover-src/forks.json",
  ...[...closure.values()].map((p) => `prover-src/pnp/${crateDir(p)}/Cargo.toml`)]);
const homes = checkNoHomePaths(staged.filter((f) => !f.startsWith("prover-src/") || generated.has(f)).map((f) => join(STAGE, f)));
if (homes.length) die(`paths of this machine in the staged package:\n${homes.map((h) => `  ${h.file}: ${h.strings.slice(0, 3).join(", ")}`).join("\n")}`);
{
  const { realpathSync } = await import("node:fs");
  const { homedir } = await import("node:os");
  const roots = new Set();
  for (const r of [homedir(), ROOT, dirname(ROOT), OUT, process.env.CARGO_HOME, process.env.TMPDIR].filter(Boolean)) {
    for (const form of [r, existsSync(r) ? realpathSync(r) : r]) if (form.length > 1) roots.add(form.replace(/\/+$/, "") + "/");
  }
  const needles = [...roots].map((r) => Buffer.from(r));
  const found = [];
  for (const f of staged) {
    const bytes = readFileSync(join(STAGE, f));
    const hit = needles.find((n) => bytes.includes(n));
    if (hit) found.push(`${f}: ${hit}`);
  }
  if (found.length) die(`the staged package names a path of this machine:\n  ${found.slice(0, 20).join("\n  ")}`);
}
const result = { name: NAME, version: pkg.version, bench: BENCH, crates: closure.size, forks, stagedFiles: staged.length };
if (STAGE_ONLY) {
  result.stage = STAGE;
} else {
  const packed = JSON.parse(run("npm", ["pack", STAGE, "--json", "--ignore-scripts", "--pack-destination", OUT], { cwd: OUT }).stdout)[0];
  const names = packed.files.map((f) => f.path).sort();
  const missing = staged.filter((f) => !names.includes(f));
  const extra = names.filter((f) => !staged.includes(f));
  if (missing.length || extra.length) die(`npm packed another file list than the stage: missing ${missing.slice(0, 10).join(", ")}; extra ${extra.slice(0, 10).join(", ")}`);
  Object.assign(result, { tarball: join(OUT, packed.filename), size: packed.size, unpackedSize: packed.unpackedSize, files: packed.entryCount });
  rmSync(STAGE, { recursive: true, force: true });
  log(`${packed.filename}: ${packed.entryCount} files, ${(packed.size / 1048576).toFixed(2)} MiB packed, ${(packed.unpackedSize / 1048576).toFixed(2)} MiB unpacked`);
}
if (JSON_OUT) process.stdout.write(`${JSON.stringify(result)}\n`);
