// The loader's switch over the paged prover's product streams
// (`productStreams`, `pnpw_product_streams`): on and off reach the module
// as 1 and 0, and a module from before the switch answers false instead of
// leaving an A/B's arm believing it ran what it asked for. A stand-in
// module that records what it was given.
import assert from "node:assert/strict";
import { test } from "node:test";
import { Pnp } from "@cardananium/prover-core";
import { productStreams } from "@cardananium/prover-core/unstable";

test("on and off reach the module", () => {
  const given = [];
  const pnp = new Pnp({ exports: { pnpw_abi_version: () => 7, pnpw_product_streams: (on) => void given.push(on) } }, null);
  assert.equal(productStreams(pnp, false), true);
  assert.equal(productStreams(pnp, true), true);
  assert.deepEqual(given, [0, 1]);
});

test("a module without the switch says so", () => {
  const pnp = new Pnp({ exports: { pnpw_abi_version: () => 7 } }, null);
  assert.equal(productStreams(pnp, false), false);
  assert.equal(productStreams(pnp, true), false);
});
