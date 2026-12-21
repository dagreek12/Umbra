'use strict';
/**
 * The umbra-5 stop and its recovery, on a small copy (core/recovery.js).
 *
 * Seven validators: three large, four small. Blocks are signed by the three large ones
 * only (the small ones' precommits "came too late"), so at the end of a liveness window
 * the four small ones are jailed. Then one large validator goes offline: the two left
 * hold 2/3 of the set exactly, not more, and no block can be made. A node with the
 * recovery point for the last block makes the next one with the jailed validators back,
 * and a light wallet follows it. Also checks the jailing limit after a recovery.
 */
if (require.main === module) process.env.UMBRA_TEST_CRYPTO = process.env.UMBRA_TEST_CRYPTO || '1';
const assert = require('assert');
const C = require('../src/core/crypto');
const { Chain, MemoryStore, DECIMALS } = require('../src/core/chain');
const { newKeypair } = require('../src/core/wallet');
const { LightClient } = require('../src/light/client');
const Rec = require('../src/core/recovery');

const WINDOW = 10;

async function run() {
  await C.init();
  const UMB = (n) => Math.round(n * DECIMALS);
  const ks = Array.from({ length: 7 }, () => newKeypair());
  // 3 x 12M + 4 x 1M = 40M: the three large ones sign 90%, two of them exactly 60%... of 40M
  const stakes = [12, 12, 12, 1, 1, 1, 1].map((m) => UMB(m * 1_000_000));
  let t = Date.now() - 3_600_000;
  const g = Chain.buildGenesis({
    chainId: 'recovery-sim',
    timestamp: t,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k, i) => ({ address: k.address, pubKey: C.toHex(k.publicKey), stake: stakes[i] })),
    sites: [],
    params: { livenessWindow: WINDOW, minSignedPercent: 50, jailBlocks: 1000, minValidatorStake: UMB(2_000) },
  });
  const store = new MemoryStore();
  let chain = new Chain(g, { store });
  const light = new LightClient(g, null, { windowMs: 365 * 86_400_000 });
  const byAddr = new Map(ks.map((k) => [k.address, k]));
  const follow = () => {
    for (let h = light.trusted.height + 1; h <= chain.height; h++) {
      const b = chain.getBlock(h);
      const { txs: _t, commit, sig, vals, ...header } = b;
      light.apply({ header: { ...header, txCount: b.txs.length }, hash: b.hash, sig, commit, vals: vals || undefined });
    }
  };
  // one block, signed by the validators listed (by index) that are in the set
  const step = (online) => {
    const proposer = byAddr.get(chain.expectedProposer(0));
    t += 4000;
    return chain.produceBlock(
      proposer,
      online.map((i) => ks[i]),
      t,
    );
  };
  const jailedNow = () => ks.filter((k) => chain.state.jailed.has(k.address)).length;

  // 1. the small four are jailed at the end of the window: they're never in a commit
  for (let i = 0; i < WINDOW; i++) step([0, 1, 2]);
  assert.equal(jailedNow(), 4, 'the four small validators are jailed');
  assert.equal(chain.state.validators().length, 3);
  follow();
  // 2. one large one goes offline: two of three is 2/3 exactly, not more; no block
  assert.throws(() => step([0, 1, 3, 4, 5, 6]), /2\/3/);
  const stopped = { height: chain.height, hash: chain.state.lastHash };

  // 3. the recovery release: every node restarts with the recovery point for the last block
  Rec.POINTS.push({ chainId: g.chainId, height: stopped.height, hash: stopped.hash });
  try {
    chain = new Chain(g, { store });
    chain.replayStored();
    assert.equal(chain.height, stopped.height);
    assert.equal(chain.state.validators().length, 7, 'the next block is signed with nobody jailed');
    const { res } = step([0, 1, 3, 4, 5, 6]); // 28M of 40M: more than 2/3
    assert.ok(res, 'the chain goes on');
    assert.equal(jailedNow(), 0, 'every jail is cleared');
    assert.equal(chain.state.validators().length, 7);
    for (let i = 0; i < 3; i++) step([0, 1, 3, 4, 5, 6]);
    follow(); // the light wallet takes the recovery block, from the keys it knew at genesis
    assert.equal(light.trusted.height, chain.height);

    // 4. a light wallet refuses a recovery block whose signers it never knew
    const fake = new LightClient(g, null, { windowMs: 365 * 86_400_000 });
    for (let h = 1; h <= stopped.height; h++) {
      const b = chain.getBlock(h);
      const { txs: _t, commit, sig, vals, ...header } = b;
      fake.apply({ header: { ...header, txCount: b.txs.length }, hash: b.hash, sig, commit, vals: vals || undefined });
    }
    const next = chain.getBlock(stopped.height + 1);
    const stranger = newKeypair();
    const forgedVals = [[stranger.address, UMB(40_000_000), C.toHex(stranger.publicKey)]];
    const { txs: _t2, commit: _c, sig: _s, vals: _v, ...nh } = next;
    assert.throws(
      () =>
        fake.apply({
          header: { ...nh, txCount: next.txs.length },
          hash: next.hash,
          sig: next.sig,
          commit: next.commit,
          vals: forgedVals,
        }),
      /validator set|2\/3|signature|hash/,
    );

    return { stoppedAt: stopped.height, resumedTo: chain.height, lightAt: light.trusted.height };
  } finally {
    Rec.POINTS.splice(Rec.POINTS.length - 1, 1);
  }
}

/**
 * The jailing limit: seven equal validators, each block signed by five (the most a commit
 * cut at 2/3 lists), the two left out rotating among three of them. Each of the three
 * misses two thirds of the window: jailed together they are 3/7 of the stake. Without a
 * recovery they are jailed (so it went on umbra-5); after one they aren't.
 */
async function jailLimit(recovered) {
  await C.init();
  const UMB = (n) => Math.round(n * DECIMALS);
  const ks = Array.from({ length: 7 }, () => newKeypair());
  let t = Date.now() - 3_600_000;
  const g = Chain.buildGenesis({
    chainId: recovered ? 'jail-limit-after' : 'jail-limit-before',
    timestamp: t,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
    sites: [],
    params: { livenessWindow: WINDOW, minSignedPercent: 50, jailBlocks: 1000, minValidatorStake: UMB(2_000) },
  });
  if (recovered) Rec.POINTS.push({ chainId: g.chainId, height: 0, hash: g.hash });
  try {
    const chain = new Chain(g, { store: new MemoryStore() });
    const byAddr = new Map(ks.map((k) => [k.address, k]));
    const pairs = [
      [4, 5],
      [5, 6],
      [4, 6],
    ];
    for (let i = 0; i < WINDOW * 2; i++) {
      const out = pairs[i % 3];
      t += 4000;
      chain.produceBlock(
        byAddr.get(chain.expectedProposer(0)),
        ks.filter((_, j) => !out.includes(j)),
        t,
      );
    }
    return ks.filter((k) => chain.state.jailed.has(k.address)).length;
  } finally {
    if (recovered) Rec.POINTS.splice(Rec.POINTS.length - 1, 1);
  }
}

module.exports = { run, jailLimit };
if (require.main === module)
  (async () => ({
    ...(await run()),
    jailedWithoutLimit: await jailLimit(false),
    jailedWithLimit: await jailLimit(true),
  }))().then(
    (r) => {
      console.log(JSON.stringify(r));
      process.exit(0);
    },
    (e) => {
      console.error(e);
      process.exit(1);
    },
  );
