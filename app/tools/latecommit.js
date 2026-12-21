'use strict';
/**
 * A distant small validator's precommits in the next block's lastCommit.
 * Four large validators close together, one 2,000 UMB validator whose messages each way
 * take DELAY ms (a 115-380 ms round trip, like a validator on another continent).
 * Prints how many of the blocks list the small validator as a signer.
 *   node tools/latecommit.js [blocks] [delayMs]
 */
if (require.main === module) process.env.UMBRA_TEST_CRYPTO = process.env.UMBRA_TEST_CRYPTO || '1';
const C = require('../src/core/crypto');
const { Chain, MemoryStore, DECIMALS } = require('../src/core/chain');
const { newKeypair } = require('../src/core/wallet');
const { Tendermint } = require('../src/consensus/tendermint');

async function run(blocks = 12, delay = 300, { commitDelayMs = 700 } = {}) {
  await C.init();
  const UMB = (n) => Math.round(n * DECIMALS);
  const ks = Array.from({ length: 5 }, () => newKeypair());
  const stakes = [UMB(9_999_500), UMB(9_999_500), UMB(9_999_500), UMB(9_999_500), UMB(2_000)]; // 40,000,000 in all
  const g = Chain.buildGenesis({
    chainId: 'late-commit',
    timestamp: Date.now() - 1000,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k, i) => ({ address: k.address, pubKey: C.toHex(k.publicKey), stake: stakes[i] })),
    sites: [],
    params: { minValidatorStake: UMB(2_000), maxValidators: 100 },
  });
  const far = ks[4].address;
  const nodes = ks.map((k) => {
    const chain = new Chain(g, { store: new MemoryStore() });
    const t = new Tendermint({
      chain,
      signer: k,
      send: (m) => deliver(k.address, m),
      timeouts: { propose: 1500, prevote: 800, precommit: 800, delta: 300 },
      commitDelayMs,
      resendMs: 1000,
    });
    t.on('behind', () => {});
    return { k, chain, t };
  });
  function deliver(from, msg) {
    const copy = JSON.parse(JSON.stringify(msg));
    for (const n of nodes) {
      if (n.k.address === from) continue;
      const d = from === far || n.k.address === far ? delay : 5; // the far one is far from everyone
      setTimeout(() => n.t.handle(copy), d);
    }
  }
  if (!nodes[4].t.chain.state.validators().some(([a]) => a === far)) throw new Error('small validator not in the set');
  nodes.forEach((n) => n.t.start());
  const near = nodes[0].chain;
  await new Promise((res, rej) => {
    const t0 = Date.now();
    const iv = setInterval(() => {
      if (near.height >= blocks + 1) {
        clearInterval(iv);
        res();
      }
      if (Date.now() - t0 > 120_000) {
        clearInterval(iv);
        rej(new Error('stalled at #' + near.height));
      }
    }, 50);
  });
  nodes.forEach((n) => n.t.stop());
  let listed = 0,
    counted = 0;
  for (let h = 2; h <= blocks + 1; h++) {
    const b = near.getBlock(h);
    counted++;
    if (((b.lastCommit && b.lastCommit.sigs) || []).some((e) => e.v === far)) listed++;
  }
  const missed = near.state.missed.get(far) || 0;
  console.log(
    JSON.stringify({ delayMs: delay, blocks: counted, smallValidatorInLastCommit: listed, missedCounter: missed }),
  );
  return { listed, counted, missed };
}
module.exports = { run };
if (require.main === module)
  run(+process.argv[2] || 12, +process.argv[3] || 300).then(
    () => process.exit(0),
    (e) => {
      console.error(e);
      process.exit(1);
    },
  );
