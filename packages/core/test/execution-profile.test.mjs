import test from 'node:test';
import assert from 'node:assert/strict';
import { executionProfile, interactiveThreads } from '@cardananium/prover-core';
import { ringBytes } from '@cardananium/prover-core/ring';
const browser = {cross_origin_isolated:true, shared_array_buffer:true, worker_constructor:true,hardware_concurrency:8,device_memory_gib:8};
test('profile reserves ring, resident host copy and GPU before prover ceiling', () => {
  for (const mode of ['interactive','sustained']) {
    const p=executionProfile(browser,{mode});
    assert.equal(p.ringBytes,ringBytes(p.maxN,p.maxBatch));
    assert.ok(p.maxPages*65536+p.reserveBytes+p.gpuMemoryBytes+p.baseCacheBytes+p.ringBytes+p.agentInputBytes<=p.memoryBudgetBytes);
    // The pool is policy (pnp-loader.mjs THREADS_*): on eight cores 8 interactive, 4 sustained.
    assert.equal(p.threads,mode==='sustained'?4:8);
  }
  // Interactive: min(hc, max(8, hc - 4), 12) — eight up to twelve cores, then all but four, up to twelve.
  for (const [hc,want] of [[1,1],[2,2],[4,4],[6,6],[8,8],[10,8],[12,8],[14,10],[16,12],[24,12],[32,12]]) {
    assert.equal(interactiveThreads(hc),want,`hc=${hc}`);
    assert.equal(executionProfile({...browser,hardware_concurrency:hc}).threads,want,`profile, hc=${hc}`);
    assert.equal(executionProfile({...browser,hardware_concurrency:hc},{mode:'sustained'}).threads,Math.min(hc,4));
  }
  // A host that knows its machine says so.
  assert.equal(executionProfile({...browser,hardware_concurrency:16},{threads:16}).threads,16);
  assert.equal(executionProfile({...browser,device_memory_gib:2}).memoryBudgetBytes,executionProfile(browser).memoryBudgetBytes);
  assert.equal(executionProfile({...browser,cross_origin_isolated:false}).threads,1);
  assert.throws(()=>executionProfile(browser,{memoryBudgetBytes:64*1048576}),/insufficient|invalid/);
  assert.throws(()=>executionProfile(browser,{maxBatch:5}),/invalid/);
  assert.throws(()=>executionProfile(browser,{maxN:1<<22,maxBatch:4,memoryBudgetBytes:1800*1024**2}),/insufficient/);
  assert.throws(()=>executionProfile(browser,{threads:16}),/invalid/);
});
