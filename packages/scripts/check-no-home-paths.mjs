#!/usr/bin/env node
/**
 * Refuse a shipped file that carries a path of the build machine.
 *
 *   node packages/scripts/check-no-home-paths.mjs <file or directory>...
 *
 * Every file (directories are walked) is read as bytes. Three things are
 * refused:
 *
 *   1. `/Users/` or `/home/` anywhere, what `strings -a <file> | grep` finds,
 *      except, in a text file, as a segment of an http(s) URL (the URL's own
 *      extent: `http(s)://host` and whole segments, back to a quote, comma,
 *      bracket or whitespace); a binary (ELF, Mach-O, ar, wasm, by magic)
 *      never takes that exception;
 *   2. a root where builds and their caches live on a build machine (/root,
 *      /Volumes, /private, /tmp, /var, /mnt, /workspace, /github, /runner,
 *      /nix, /srv, /opt/build) anywhere, glued to text or to another path as
 *      well (`assertion failed/private/var/...`, `lib.rs/root/...`), except
 *      inside a path that starts with a run-time directory (/data, /system,
 *      /vendor, /apex, /proc, /dev, /sys, /etc), as a directory of a remapped
 *      tree (a crate's own `src/private/`, right after a segment that is no
 *      source file) or, in text, as a segment of an http(s) URL;
 *   3. an absolute path to a source file (.rs, .c, .h, .cc, .cpp, .S, ...)
 *      outside the roots scripts/path-remap.sh maps a build's paths to:
 *      /cargo (the registry's crates and the checkouts of the two forks,
 *      which [patch.crates-io] names by git revision), /rustc, /pnp, a fork
 *      [patch.crates-io] names by path (by its directory's name), and the
 *      roots the toolchain and the C libraries already write (/rust/deps for
 *      std's dependencies, /aws-lc).
 *
 * An absolute path here is a run of path characters with at least two
 * segments, after a character that cannot be part of a path (so the "/" of
 * `application/json` and the ones of `https://...` are not one). Paths a
 * library opens at run time (/proc, /dev, /sys, /data/local/tmp, /etc/ssl) are
 * neither a build root nor a source file, and pass; so do the short runs of
 * path characters that occur in any binary by chance. A path of the build
 * machine publishes the builder's user name and directory layout, and keeps a
 * build elsewhere from reproducing the release's bytes. Prints each offending
 * file with a count and the first few paths; exits 1 when any file has one.
 *
 * The interface stays: the CLI, findHomePaths(bytes) and checkNoHomePaths(paths).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const NEEDLES = ['/Users/', '/home/'].map((s) => Buffer.from(s));
const BUILD_ROOTS = ['root', 'Volumes', 'private', 'tmp', 'var', 'mnt', 'workspace', 'github', 'runner', 'nix', 'srv'];
const BUILD_PREFIXES = ['/opt/build/'];
const SOURCE = /\.(rs|c|h|cc|cpp|cxx|hpp|hh|S|s|asm|inc|m|mm|swift|go|zig)$/;

/** The directories the forks of [patch.crates-io] are remapped to (scripts/path-remap.sh). */
function forkRoots() {
  const manifest = path.join(ROOT, 'rust/Cargo.toml');
  if (!existsSync(manifest)) return [];
  const roots = [];
  let inPatch = false;
  for (const line of readFileSync(manifest, 'utf8').split('\n')) {
    if (/^\[/.test(line)) inPatch = /^\[patch\./.test(line);
    const m = inPatch && /path\s*=\s*"([^"]+)"/.exec(line);
    if (m) {
      const first = m[1].split('/').find((s) => s && s !== '..' && s !== '.');
      if (first) roots.push(`/${first}/`);
    }
  }
  return roots;
}

/** Where scripts/path-remap.sh puts a build's paths, and the roots the toolchain and aws-lc write. */
export const REMAPPED_ROOTS = Object.freeze(['/cargo/', '/rustc/', '/pnp/', '/rust/deps/', '/aws-lc/', ...forkRoots()]);
const PATH = /(?<![A-Za-z0-9_.~:/\\@+-])\/[A-Za-z0-9_.@+-]+(?:\/[A-Za-z0-9_.@+-]+)+/g;

/** The printable string around `at` in `bytes`. */
function around(bytes, at, length) {
  let start = at;
  while (start > 0 && bytes[start - 1] >= 0x20 && bytes[start - 1] < 0x7f) start--;
  let end = at + length;
  while (end < bytes.length && bytes[end] >= 0x20 && bytes[end] < 0x7f) end++;
  return bytes.subarray(start, end).toString('latin1');
}

const isPathByte = (b) => (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)
  || b === 0x5f || b === 0x2e || b === 0x7e || b === 0x40 || b === 0x2b || b === 0x2f || b === 0x2d;
const isWordByte = (b) => b > 0x20 && b < 0x7f;

// What a URL may contain up to a path segment: no quote, comma, bracket or
// whitespace, which end the URL's extent in JSON, a source map or prose.
const isUrlByte = (b) => b > 0x20 && b < 0x7f && !'"\'`,()[]{}<>|\\^'.includes(String.fromCharCode(b));
const HTTP_URL = /^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]+)?(?:\/[^/]+)*$/;

/**
 * Whether the occurrence at `at` is a path segment of an http(s) URL: the URL
 * characters before it, back to a quote, comma, bracket or whitespace, are
 * `http(s)://host[:port]` and whole segments, with no empty segment (`//`) right
 * before it. Only text has URLs; a binary never takes this exception.
 */
function inUrl(text, at) {
  let start = at;
  while (start > 0 && isUrlByte(text.charCodeAt(start - 1))) start--;
  return HTTP_URL.test(text.slice(start, at));
}

/** ELF, Mach-O (thin or fat), an ar archive or a WebAssembly module, by its magic. */
function isBinary(bytes) {
  const b = bytes.subarray(0, 8);
  const hex = b.toString('hex');
  return hex.startsWith('7f454c46') // ELF
    || ['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe', 'bebafeca'].some((m) => hex.startsWith(m)) // Mach-O
    || b.toString('latin1') === '!<arch>\n' // ar (a static library)
    || hex.startsWith('0061736d'); // \0asm
}

// A build root is passed over inside a longer path only under these, the
// directories a library opens at run time.
const RUNTIME_PREFIXES = ['/data/', '/system/', '/vendor/', '/apex/', '/proc/', '/dev/', '/sys/', '/etc/'];

/** The path run that ends after `at`, and what of the run comes before `at`. */
function pathAt(text, at) {
  let start = at;
  while (start > 0 && isPathByte(text.charCodeAt(start - 1))) start--;
  let end = at + 1;
  while (end < text.length && isPathByte(text.charCodeAt(end))) end++;
  return { before: text.slice(start, at), path: text.slice(at, end) };
}

const BUILD_ROOT = new RegExp(`/(?:${BUILD_ROOTS.join('|')})/(?=[A-Za-z0-9_.@+-])|${BUILD_PREFIXES.map((p) => p.replace(/\//g, '\\/')).join('|')}`, 'g');

/** Every path of the build machine in `bytes` (the rules in the header), as strings. */
export function findHomePaths(bytes) {
  const found = [];
  const text = bytes.toString('latin1');
  const url = isBinary(bytes) ? () => false : (at) => inUrl(text, at);
  // Rule 1: anywhere, glued to text or not, but not as a segment of an http(s) URL in text.
  for (const needle of NEEDLES) {
    let at = bytes.indexOf(needle);
    while (at !== -1) {
      if (!url(at)) found.push(around(bytes, at, needle.length));
      at = bytes.indexOf(needle, at + needle.length);
    }
  }
  // Rule 2: a build root anywhere, glued to text or to another path too
  // ("failed/private/var/...", "lib.rs/root/..."). Passed over only inside a
  // path that starts with a run-time directory (/data/local/tmp/x), as a
  // directory of a remapped tree (serde's /cargo/.../src/private/de.rs: the
  // segment before it is no source file, which "lib.rs/root/..." has), or as
  // a segment of an http(s) URL in text.
  for (const m of text.matchAll(BUILD_ROOT)) {
    const { before, path: p } = pathAt(text, m.index);
    const whole = before + p;
    const runtime = before.startsWith('/') && RUNTIME_PREFIXES.some((r) => whole.startsWith(r));
    const lastSegment = before.slice(before.lastIndexOf('/') + 1);
    const remappedDir = before.startsWith('/') && REMAPPED_ROOTS.some((r) => whole.startsWith(r)) && !SOURCE.test(lastSegment);
    if (!runtime && !remappedDir && !url(m.index)) found.push(p);
  }
  // Rule 3: a source file outside the remapped roots.
  for (const m of text.matchAll(PATH)) {
    const p = m[0];
    const root = p.split('/')[1];
    if (root === 'Users' || root === 'home' || BUILD_ROOTS.includes(root) || BUILD_PREFIXES.some((x) => p.startsWith(x))) continue; // rules 1 and 2
    if (SOURCE.test(p) && !REMAPPED_ROOTS.some((r) => p.startsWith(r))) found.push(p);
  }
  return found;
}

function* files(p) {
  const st = statSync(p);
  if (st.isDirectory()) {
    for (const entry of readdirSync(p)) yield* files(path.join(p, entry));
  } else if (st.isFile()) {
    yield p;
  }
}

/** [{ file, strings }] for every file under `paths` that carries a path of the build machine. */
export function checkNoHomePaths(paths) {
  const bad = [];
  for (const p of paths) {
    for (const file of files(p)) {
      const strings = findHomePaths(readFileSync(file));
      if (strings.length) bad.push({ file, strings });
    }
  }
  return bad;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const paths = process.argv.slice(2);
  if (!paths.length) {
    console.error('usage: check-no-home-paths.mjs <file or directory>...');
    process.exit(2);
  }
  const bad = checkNoHomePaths(paths);
  for (const { file, strings } of bad) {
    console.error(`${file}: ${strings.length} path(s) of the build machine, e.g. ${strings.slice(0, 3).map((s) => JSON.stringify(s.slice(0, 120))).join(', ')}`);
  }
  if (bad.length) {
    console.error(`error: ${bad.length} file(s) carry the build machine's paths; build with scripts/path-remap.sh's flags`);
    process.exit(1);
  }
  console.log(`no paths of the build machine in ${paths.join(' ')}`);
}
