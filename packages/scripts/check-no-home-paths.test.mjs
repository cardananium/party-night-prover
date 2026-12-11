import assert from 'node:assert/strict';
import test from 'node:test';
import { findHomePaths, REMAPPED_ROOTS } from './check-no-home-paths.mjs';

const bytes = (...strings) => Buffer.from(['x', ...strings, ''].join('\0'), 'latin1');
// Joined at run time, so that this file does not itself read as a home path to
// the publication scan.
const under = (root, ...rest) => ['', root, ...rest].join('/');

test('paths of a build machine are found', () => {
  const bad = [
    under('Users', 'someone', '.cargo/registry/src/x/lib.rs'),
    under('home', 'runner', 'work/x/y'),
    '/root/.cargo/registry/src/x/lib.rs',
    '/Volumes/build/pnp/src/a.rs',
    '/private/var/folders/xy/T/cargo/z',
    '/tmp/cargo-install/src/z.rs',
    '/opt/build/src/x.c',
    '/srv/ci/a.c',
    '/somewhere/else/src/a.rs',
  ];
  for (const p of bad) {
    assert.ok(findHomePaths(bytes(p)).length > 0, p);
  }
});

test('a build root glued to text is found', () => {
  for (const s of [
    'assertion failed/private/var/folders/q1/T/target/out/gen.rs',
    'len is 0/root/.cargo/registry/src/x/lib.rs',
    'x/opt/build/y',
  ]) {
    assert.ok(findHomePaths(bytes(s)).length > 0, s);
  }
});

test('a home path or build root next to a URL, a file URL or another path is found', () => {
  const home = under('Users', 'someone', 'svc/pnp/src/index.ts');
  for (const s of [
    `{"u":"https://a.b","p":"${home}"}`,
    `{"sources":["file:///x/a.ts","${under('Users', 'someone', 'svc/b.ts')}"]}`,
    `file://${home}`,
    `https://srs.midnight.network/${under('root', '.cargo/registry/src/x/lib.rs')}`,
    `/cargo/registry/src/a/lib.rs${under('root', '.cargo/registry/src/b/lib.rs')}`,
    `/rustc/abc/library/core/src/x.rs${under('tmp', 'build/out/gen.rs')}`,
  ]) {
    assert.ok(findHomePaths(bytes(s)).length > 0, s);
  }
});

test('a binary never takes the URL exception', () => {
  const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), bytes(`https://x.y${under('Users', 'z', 'a')}`)]);
  assert.ok(findHomePaths(elf).length > 0);
  const wasm = Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), bytes(`https://x.y${under('home', 'z', 'a')}`)]);
  assert.ok(findHomePaths(wasm).length > 0);
});

test('a home directory inside a URL is not the build machine', () => {
  assert.deepEqual(findHomePaths(bytes(`see https://example.com${under('home', 'docs')}`, `https://x.y${under('Users', 'z')}`)), []);
});

test('remapped roots, run-time paths and chance runs pass', () => {
  const good = [
    '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/x-1.0.0/src/lib.rs',
    '/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library/core/src/a.rs',
    '/pnp/rust/crates/host/pnp-ffi/src/lib.rs',
    '/cargo/git/checkouts/blst-ef38fd0cccc8414e/75b2d6a/bindings/rust/src/lib.rs',
    '/cargo/git/checkouts/midnight-zk-72a12eb74505364e/1083c7f/curves/src/bls12_381/fq.rs',
    '/rust/deps/hashbrown-0.17.1/src/raw.rs',
    '/aws-lc/crypto/fipsmodule/hmac/hmac.c',
    '/proc/self/status',
    '/dev/urandom',
    '/sys/fs/cgroup/memory.max',
    '/data/local/tmp/pnp',
    '/etc/ssl/certs',
    '/data/local/tmp/pnp/scratch',
    '/cargo/registry/src/x/src/var/y.rs',
    '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.229/src/private/de.rs',
    '/opt/homebrew/opt/llvm/bin/llvm-strip',
    'application/octet-stream',
    'https://srs.midnight.network/a/b.rs',
    '/P/uM',
  ];
  assert.deepEqual(findHomePaths(bytes(...good)), []);
});

test('the forks of [patch.crates-io] are git checkouts under the remapped /cargo', () => {
  assert.ok(REMAPPED_ROOTS.includes('/cargo/'));
  assert.deepEqual(findHomePaths(bytes('/cargo/git/checkouts/blst-ef38fd0cccc8414e/75b2d6a/bindings/rust/src/lib.rs')), []);
  // a fork checkout that was not remapped carries the builder's home directory
  assert.ok(findHomePaths(bytes(`${under('Users', 'someone')}/.cargo/git/checkouts/blst-ef38fd0cccc8414e/75b2d6a/bindings/rust/src/lib.rs`)).length > 0);
});
