import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { load } from '../../../packages/core/src/pnp-loader.mjs';

// The SRS comes from the zk-params cache ci/fetch-artefacts.sh fills: the same
// directory `pnp_zk_params::cache_dir()` uses, and the same env override.
const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME
    ? join(process.env.XDG_CACHE_HOME, 'midnight', 'zk-params')
    : join(homedir(), '.cache', 'midnight', 'zk-params'));

test('wasm SRS cache reuses exact parameters after key release and trims its lease', {timeout:120000}, async () => {
  const bytes = await readFile(new URL('../../../web/out/pnp_wasm_stand.wasm',import.meta.url));
  const srs = await readFile(join(cacheDir(), 'bls_midnight_2p15'));
  const pnp = await load(bytes);
  assert.equal(pnp.configureSrsCache(32*1048576),true);
  const first=pnp.prepareWithSrs(srs,{witnessBytes:24,seed:7});
  assert.throws(()=>pnp.configureSrsCache(0),/configuration failed/);
  first.release();
  const a=pnp.srsCacheStats();
  assert.equal(a.misses,1); assert.ok(a.retainedBytes>0);
  const second=pnp.prepareWithSrs(srs,{witnessBytes:24,seed:7});
  assert.equal(pnp.srsCacheStats().hits,1);
  pnp.trimSrsCache();
  assert.equal(pnp.srsCacheStats().retainedBytes,0);
  assert.ok(pnp.srsCacheStats().liveBytes>0,'active key owns a charged lease');
  second.release();
  assert.equal(pnp.srsCacheStats().liveBytes,0);
  assert.equal(pnp.configureSrsCache(0),true);
});
