'use strict';
/*
 * A rehearsal of the vote that switches private payments on, on a network like mainnet.
 *
 *   1. The whole vote on mainnet's own numbers: seven validators of equal stake, the features
 *      mainnet has, windows of 1,000 blocks, 80%, 21,600 blocks from lock-in to the switch.
 *      Every block is made and checked by the real chain rules; only the clock is the test's.
 *   2. Validators as they run (their own nodes, links and consensus), with short windows:
 *      too few vote and nothing locks in; one more votes and it does; the first payments; the
 *      ceiling; operators stop private payments with a third of the stake, blocks go on, and
 *      they start them again; a validator that joins with an empty folder gets there too.
 *      With --old <app folder of the release before>, one validator runs that release's own
 *      code: it follows the chain through the vote, says that it must be updated, stops where
 *      the first of the two upgrades switches on, and goes on from there on this release.
 *
 *   node scripts/privatevotetest.js [--old ../umbra-1.11.0/app] [--only 1|2]
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { Chain, MemoryStore, PARAMS, DECIMALS, signVote } = require('../src/core/chain');
const U = require('../src/core/upgrades');
const SH = require('../src/core/shielded');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { UmbraEngine } = require('../src/core/engine');

const arg = (name) => {
  const i = process.argv.indexOf('--' + name);
  return i > 0 ? process.argv[i + 1] : null;
};
const OLD_APP = arg('old') && path.resolve(arg('old'));
const only = arg('only');
// what mainnet (umbra-5) switched on in its genesis
const MAINNET = [
  'pay-holders',
  'shared-accounts',
  'memos',
  'strict-blocks',
  'proposer-rotation',
  'key-leaves',
  'pay-leaves',
  'fee-by-size',
  'faster-proofs',
  'unstake-wait',
];
// upgrades every validator votes for by itself: agreed on mainnet on the way, and here too
const DECLINE = 'webhost-stake-2k,webhost-stake-10k';
// from 1.15.1 a validator votes for these by default; one that should not names them in --no-signal
const PRIVATE = 'private-limit,private-expiry,shielded,private-room';
const PASS = 'vote test passphrase';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-vote-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await sleep(50);
  }
  throw new Error('timed out waiting for: ' + what);
}

function wholeVote() {
  const ks = Array.from({ length: 7 }, () => newKeypair());
  const g = Chain.buildGenesis({
    chainId: 'umbra-vote',
    timestamp: 1_797_552_000_000,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    bootstrap: ks.map((k) => ({ address: k.address, pubKey: C.toHex(k.publicKey) })),
    sites: [],
    params: { stateTreeBits: 20, maxShieldedPerBlock: 32, unbondingBlocks: 453_600, features: MAINNET },
  });
  const ch = new Chain(g, { store: new MemoryStore() });
  assert.deepEqual([ch.params.upgradeWindow, ch.params.upgradeThreshold, ch.params.upgradeDelay], [1000, 80, 21_600]);
  let votes = 0; // of the seven, how many ask for private payments
  // Seven signatures a block would be most of the work, and they are not what is looked at
  // here: five are more than two thirds.
  const step = () => {
    const who = ks.findIndex((k) => k.address === ch.expectedProposer(0));
    ch.setSignal(who < votes ? DECLINE : `${DECLINE},${PRIVATE}`, '');
    const b = ch.buildProposal(ks[who], 0, ch.tip.timestamp + 4000);
    b.commit = {
      round: 0,
      sigs: Array.from({ length: 5 }, (_, i) => ks[(b.height + i) % 7]).map((k) => ({
        v: k.address,
        s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig,
      })),
    };
    ch.addBlock(b);
    return b;
  };
  const to = (h) => {
    while (ch.height < h) step();
  };
  const of = (name) => ch.upgradeStatus().features.find((f) => f.name === name);
  to(1500);
  votes = 5; // in the middle of a window: 5 of 7 is 71%
  to(3000);
  assert.equal(of('private-limit').state, 'signaling', 'five of seven is under 80%');
  to(3200);
  votes = 6; // 86%
  to(4000);
  assert.equal(of('private-limit').state, 'locked-in', '200 blocks at 71% and 800 at 86% make 83%');
  assert.equal(of('private-limit').activatesAt, 25_600);
  assert.equal(of('shielded').state, 'signaling');
  to(5000);
  assert.deepEqual([of('private-expiry').state, of('private-expiry').activatesAt], ['locked-in', 26_600]);
  assert.equal(of('shielded').state, 'signaling');
  to(6000);
  assert.deepEqual([of('shielded').state, of('shielded').activatesAt], ['locked-in', 27_600]);
  to(25_599);
  assert.ok(ch.state.upgrades.active['private-limit'] === undefined);
  step();
  assert.equal(ch.state.upgrades.active['private-limit'], 25_600);
  assert.ok(!ch.featureOn('shielded'));
  to(26_600);
  assert.equal(ch.state.upgrades.active['private-expiry'], 26_600);
  assert.ok(!ch.featureOn('shielded'));
  to(27_599);
  assert.ok(ch.featureOn('shielded') && ch.state.upgrades.active.shielded === undefined, 'from the next block on');
  step();
  assert.equal(ch.state.upgrades.active.shielded, 27_600);
  // then twice the room for them (1.15.1): locked in a window after private payments (block 7,000)
  assert.deepEqual([of('private-room').state, of('private-room').activatesAt], ['locked-in', 28_600]);
  to(28_598);
  assert.equal(ch.shieldedRoom, SH.UNIT * 32, 'the room of block 28,599');
  step();
  assert.equal(ch.shieldedRoom, 2 * SH.UNIT * 32, 'twice the room from block 28,600');
  assert.equal(ch.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
  ok(
    `the vote on mainnet's own numbers, block by block (${ch.height.toLocaleString('en-US')} of them): 5 of 7 validators are not enough, 6 are; the ceiling locks in at the end of that window, the last block of a payment one window (67 minutes) later and private payments one more; each switches on 21,600 blocks (a day) after its lock-in, the ceiling first`,
  );
}

async function realNodes() {
  const { UmbraEngine: OldEngine } = OLD_APP ? require(path.join(OLD_APP, 'src/core/engine')) : {};
  const OldU = OLD_APP ? require(path.join(OLD_APP, 'src/core/upgrades')) : null;
  if (OLD_APP) await require(path.join(OLD_APP, 'src/core/crypto')).init();
  const base = 28_600 + Math.floor(Math.random() * 300);
  const W = 20;
  const DELAY = 30;
  const ops = Array.from({ length: 7 }, (_, i) => {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    return { dir, address: kp.address, pubKey: JSON.parse(fs.readFileSync(ks.file, 'utf8')).publicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-vote-live',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, features: MAINNET, upgradeWindow: W, upgradeDelay: DELAY },
  });
  const nodes = [];
  const logs = ops.map(() => []);
  const start = async (i, more = {}, Engine = UmbraEngine) => {
    const e = new Engine(ops[i].dir, {
      mode: 'network',
      blockMs: 700,
      network: {
        genesis,
        port: base + i,
        host: '127.0.0.1',
        seeds: ops.map((_, j) => `127.0.0.1:${base + j}`).filter((_, j) => j !== i),
        timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
        blockMs: 700,
        cover: 'off',
        noSignal: DECLINE,
        ...more,
      },
    });
    e.on('event', (x) => logs[i].push(String(x.text || '')));
    await e.init();
    e.unlock(PASS);
    nodes[i] = e;
    return e;
  };
  const again = async (i, more, Engine) => {
    await nodes[i].stop();
    nodes[i] = null;
    await start(i, more, Engine);
    await waitFor(
      () => nodes[i].chain && nodes[i].chain.height >= Math.max(...up().map((e) => e.chain.height)) - 1,
      60_000,
      `validator ${i} to be back`,
    );
  };
  const up = () => nodes.filter((e) => e && e.running);
  const height = () => Math.max(...up().map((e) => e.chain.height));
  const passes = (h) => waitFor(() => height() >= h, Math.max(0, h - height()) * 8000 + 60_000, `block ${h}`);
  const of = (name, i = 0) => nodes[i].upgrades().features.find((f) => f.name === name);
  const blocks = (from, to) => {
    const out = [];
    for (let h = from; h <= to; h++) out.push(nodes[0].chain.getBlock(h));
    return out;
  };
  const priv = (b) => b.txs.filter((t) => t.type === 'shielded').length;
  const allAt = (h, who = up()) => {
    const hash = who[0].chain.getHeader(h).hash;
    for (const e of who) assert.equal(e.chain.getHeader(h).hash, hash, `block ${h} differs`);
  };
  try {
    // 0 to 4 vote for private payments (this release does so by default), 5 leaves them out for
    // now; 6 runs the release before, which votes for them only when asked
    const vote = {};
    const notYet = { noSignal: `${DECLINE},${PRIVATE}` };
    for (let i = 0; i < 7; i++)
      await start(i, i < 5 ? vote : i === 6 && OldEngine ? {} : notYet, i === 6 && OldEngine ? OldEngine : UmbraEngine);
    await waitFor(() => up().every((e) => e.p2p.peers.size >= 6), 60_000, 'every validator linked to every other');
    await passes(2 * W + 1);
    assert.equal(of('private-limit').state, 'signaling', 'five of seven votes (71%) lock nothing in');
    assert.deepEqual(
      [of('private-limit').thisNodeSignals, of('shielded').thisNodeSignals, of('shielded').waitsFor],
      [true, false, 'private-expiry'],
    );
    assert.throws(() => nodes[0].shield({ amount: '1' }), /not switched on|private payments/i);
    ok('five of seven validators vote (71%): nothing locks in, and wallets say that private payments are not on');

    await again(5, vote);
    await waitFor(() => of('private-limit').state === 'locked-in', 180_000, 'the ceiling to lock in with six votes');
    const limitAt = of('private-limit').activatesAt;
    await waitFor(() => of('shielded').state === 'locked-in', 120_000, 'private payments to lock in');
    const openAt = of('shielded').activatesAt;
    const expiryAt = of('private-expiry').activatesAt;
    assert.ok(expiryAt >= limitAt + W && openAt >= expiryAt + W, 'and only after it, and after payments expire');
    allAt(limitAt - DELAY);
    ok(
      `a sixth validator votes (86%): the ceiling locks in for block ${limitAt}, the expiry for ${expiryAt}, then private payments for ${openAt}`,
    );

    if (OldEngine) {
      const seen = nodes[6].upgrades().unknownLockedIn;
      // (the first rule it does not know: 1.11.0 does not know the ceiling, 1.12.0 not the expiry)
      const news = ['private-limit', 'private-expiry'].filter((f) => !OldU.FEATURES[f]);
      const newAt = of(news[0]).activatesAt || of(news[0]).since;
      assert.deepEqual(
        seen.map((x) => x.bit).sort(),
        news.map((f) => U.FEATURES[f].bit).sort(),
        'the older release sees that rules it does not know were agreed on',
      );
      await passes(newAt + 2);
      await sleep(1500);
      assert.equal(nodes[6].chain.height, newAt - 1, 'and stops at the last block it can check');
      allAt(newAt - 1);
      await again(6, {});
      await passes(newAt + 4);
      allAt(newAt + 1);
      ok(
        'a validator on the release before follows until the first new rule, says so, stops there, and goes on updated',
      );
    }

    await passes(openAt + 1);
    await nodes[0].shield({ amount: '500' });
    await waitFor(() => nodes[0].shieldedOverview().balance === 500, 60_000, 'the first private coins');
    const dest = nodes[1].shieldedOverview().address;
    const sent = async (amount) => {
      const before = nodes[1].shieldedOverview().balance;
      const h = height();
      const r = await nodes[0].sendShielded({ to: dest, amount: String(amount) });
      return { r, h, before, arrived: () => Math.abs(nodes[1].shieldedOverview().balance - before - amount) < 1e-9 };
    };
    await waitFor((await sent(120)).arrived, 60_000, 'a private payment');
    const o = nodes[1].shieldedOverview();
    const inBlock = blocks(openAt, nodes[0].chain.height).flatMap((b) => b.txs.filter((t) => t.type === 'shielded'));
    assert.ok(
      inBlock.length >= 2 && inBlock.every((t) => t.data.exp === SH.expiryFor(openAt)),
      'each names its last block',
    );
    assert.deepEqual([o.pool.limit, o.proofForm], [SH.POOL_LIMIT / DECIMALS, 2]);
    assert.throws(
      () => nodes[0].shield({ amount: '1000000' }),
      /private notes hold at most 1,000,000 UMB on this network for now/,
    );
    ok('switched on: coins move in, a payment between notes arrives, and a wallet refuses to go over the ceiling');

    // a fault is found: three of seven operators restart with --pause-private
    for (const i of [2, 3, 4]) await again(i, { ...vote, pausePrivate: true });
    const from = height() + 1;
    const p = await sent(30);
    await passes(from + 14); // (two turns of every validator, the ones that are not paused too)
    assert.equal(
      blocks(from, from + 13).reduce((a, b) => a + priv(b), 0),
      0,
      'none gets into a block',
    );
    assert.ok(!p.arrived());
    const held = [2, 3, 4].reduce((a, i) => a + logs[i].filter((x) => /not voting for/.test(x)).length, 0);
    assert.ok(held > 0, 'their votes were held back');
    allAt(from + 10);
    ok(
      `three of seven validators pause private payments: in 14 blocks not one gets in, ordinary blocks go on (${held} votes held back), nobody parts ways`,
    );

    for (const i of [2, 3, 4]) await again(i, vote);
    await waitFor(p.arrived, 90_000, 'the payment that waited');
    const after = nodes[0].chain.height;
    await passes(after + 3);
    allAt(after + 1);
    for (const e of up()) assert.equal(e.chain.state.totalSupply(), PARAMS.TOTAL_SUPPLY);
    assert.equal(new Set(up().map((e) => e.chain.state.zk.count)).size, 1);
    ok('started again: the payment that waited arrives by itself, and every validator holds the same chain');

    // one begins with nothing: it goes through the vote and the private payments from block 1
    await nodes[5].stop();
    nodes[5] = null;
    for (const f of fs.readdirSync(ops[5].dir))
      if (!/keystore/.test(f)) fs.rmSync(path.join(ops[5].dir, f), { recursive: true, force: true });
    await start(5, vote);
    await waitFor(() => nodes[5].chain && nodes[5].chain.height >= height() - 1, 120_000, 'a new node to catch up');
    assert.deepEqual(nodes[5].chain.state.upgrades.active, nodes[0].chain.state.upgrades.active);
    allAt(after + 1);
    ok('a node that starts from nothing goes through the vote and the private payments, and ends on the same chain');
  } finally {
    for (const e of up())
      try {
        await e.stop();
      } catch (_) {
        /* stopping */
      }
  }
}

(async () => {
  await C.init();
  if (!only || only === '1') wholeVote();
  if (!only || only === '2') await realNodes();
  console.log(`\nAll ${n} checks of the vote passed.`);
  fs.rmSync(root, { recursive: true, force: true });
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e);
  process.exit(1);
});
