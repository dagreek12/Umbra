'use strict';
// The recovery through real consensus (Tendermint), not the devnet helper: 7 validators,
// the 4 small ones jailed by a window of commits without them, then a stall; every node
// "restarts" with the recovery point and the network must make the next blocks by voting.
process.env.UMBRA_TEST_CRYPTO = process.env.UMBRA_TEST_CRYPTO || '1';
const C = require('../src/core/crypto');
const { Chain, MemoryStore, DECIMALS } = require('../src/core/chain');
const { newKeypair } = require('../src/core/wallet');
const { Tendermint } = require('../src/consensus/tendermint');
const Rec = require('../src/core/recovery');
(async () => {
  await C.init();
  const UMB = (n) => Math.round(n * DECIMALS);
  const ks = Array.from({ length: 7 }, () => newKeypair());
  const stakes = [12, 12, 12, 1, 1, 1, 1].map((m) => UMB(m * 1e6));
  let t = Date.now() - 3_600_000;
  const g = Chain.buildGenesis({
    chainId: 'rec-live',
    timestamp: t,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k, i) => ({ address: k.address, pubKey: C.toHex(k.publicKey), stake: stakes[i] })),
    sites: [],
    params: { livenessWindow: 10, minSignedPercent: 50, jailBlocks: 1000, minValidatorStake: UMB(2000) },
  });
  const store = new MemoryStore();
  const c0 = new Chain(g, { store });
  const byAddr = new Map(ks.map((k) => [k.address, k]));
  for (let i = 0; i < 10; i++) {
    t += 4000;
    c0.produceBlock(byAddr.get(c0.expectedProposer(0)), [ks[0], ks[1], ks[2]], t);
  }
  const H = c0.height,
    jailed = ks.filter((k) => c0.state.jailed.has(k.address)).length;
  Rec.POINTS.push({ chainId: g.chainId, height: H, hash: null });
  // every node restarts from the same blocks; validator 2 (a large one) stays offline
  // offline: a large validator (2 by default), or OFF=proposer: the one whose turn the next block is
  const c1 = new Chain(g, { store }); // (a node with the recovery point, to see whose turn it is)
  const turn = ks.findIndex((k) => k.address === c1.expectedProposer(0));
  const off = process.env.OFF === 'proposer' ? turn : 2;
  const online = [0, 1, 2, 3, 4, 5, 6].filter((i) => i !== off);
  const nodes = online.map((i) => {
    const s = new MemoryStore();
    const chain = new Chain(g, { store: s });
    for (let h = 1; h <= H; h++) s.append(store.get(h));
    chain.replayStored();
    const tm = new Tendermint({
      chain,
      signer: ks[i],
      send: (m) => bus(i, m),
      timeouts: { propose: 800, prevote: 400, precommit: 400, delta: 200 },
      commitDelayMs: 300,
      resendMs: 700,
    });
    tm.on('behind', () => {});
    return { i, chain, tm };
  });
  function bus(from, m) {
    const c = JSON.parse(JSON.stringify(m));
    for (const n of nodes) if (n.i !== from) setTimeout(() => n.tm.handle(c), 5);
  }
  console.log(
    'stopped at',
    H,
    'jailed',
    jailed,
    'set after restart',
    nodes[0].chain.state.validators().length,
    'proposer of next',
    ks.findIndex((k) => k.address === nodes[0].chain.expectedProposer(0)),
  );
  nodes.forEach((n) => n.tm.start());
  const t0 = Date.now();
  while (nodes[0].chain.height < H + 5 && Date.now() - t0 < 60000)
    await new Promise((r) => {
      setTimeout(r, 100);
    });
  nodes.forEach((n) => n.tm.stop());
  console.log(
    JSON.stringify({
      reached: nodes.map((n) => n.chain.height),
      jailedAfter: ks.filter((k) => nodes[0].chain.state.jailed.has(k.address)).length,
      seconds: (Date.now() - t0) / 1000,
    }),
  );
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
