#!/usr/bin/env node
'use strict';
/*
 * How a light wallet follows the chain (src/light/engine.js, "Following the chain"): one node sends
 * it the blocks while it is used, none while it rests.
 *
 *   node scripts/resttest.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const { Chain } = require('../src/core/chain');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');

const PASS = 'a-passphrase-123';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-rest-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
let why = () => ''; // (what the wallet was doing, shown when a wait runs out)
async function waitFor(f, ms, what) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(30)) if (f()) return;
  throw new Error(`timed out waiting for ${what}${why()}`);
}

(async () => {
  await C.init();
  const base = 30_800 + Math.floor(Math.random() * 300);
  const ops = Array.from({ length: 4 }, (_, i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-rest-test',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: { endpoint: `127.0.0.1:${base + i}`, kemPub: o.kemPub },
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  const nodes = [];
  for (const [i, o] of ops.entries()) {
    const e = new UmbraEngine(o.dir, {
      mode: 'network',
      blockMs: 1000,
      network: {
        genesis,
        port: base + i,
        host: '127.0.0.1',
        seeds: Array.from({ length: i }, (_, k) => `127.0.0.1:${base + k}`),
        timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
        blockMs: 1000,
        cover: 'off',
        routeSameHost: true,
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  let idle = false;
  const lw = new LightEngine(path.join(root, 'light'), {
    idle: () => idle,
    standIn: false,
    network: {
      genesis,
      seeds: ops.map((_, i) => `127.0.0.1:${base + i}`),
      lightPollMs: 300,
      routeSameHost: true,
    },
  });
  await lw.init();
  await lw.setup(PASS);
  let lastLoop = 0;
  const loop = lw._loop.bind(lw);
  lw._loop = () => {
    lastLoop = Date.now();
    return loop();
  };
  why = () => {
    const peers = [...lw.p2p.peers.values()];
    return (
      `\n  wallet: ${peers.length} connections (${peers.filter((p) => p.ready).length} ready, ` +
      `${peers.filter((p) => p.caps && p.caps.has('quiet1')).length} quiet1), following ${lw._leader ? 'one' : 'none'}` +
      `${lw._leader && !peers.includes(lw._leader) ? ' no longer connected' : ''}; resting ${lw._resting()}, ` +
      `idle ${idle}, height ${lw.lc.height}, account at ${lw.accountHeight}, payments waiting ${lw.pendingTx.size}, ` +
      `last look ${lastLoop ? Date.now() - lastLoop + ' ms ago' : 'never'}, running ${!!lw.running}, timer ${!!lw.timer}`
    );
  };
  const pushed = [];
  lw.p2p.on('gossip', (k, b, p) => k === 'block' && pushed.push({ from: p.id, h: b.height }));
  const top = () => Math.max(...nodes.map((e) => e.chain.height));
  await waitFor(() => lw.p2p.peers.size === 4 && lw.accountHeight > 3, 60_000, 'the wallet to follow');
  const from = async (ms) => {
    pushed.length = 0;
    await sleep(ms);
    return new Set(pushed.map((x) => x.from)).size;
  };
  await sleep(1500);
  assert.equal(await from(6000), 1, 'one node sends the blocks');
  assert.ok(pushed.length >= 4 && top() - lw.lc.height <= 1 && lw.lc.height - lw.accountHeight <= 2);
  nodes[0].send({ to: lw.wallet.address, amount: 50 });
  await waitFor(() => lw.account.b === 50e6 || lw.overview().balance === 50, 15_000, 'coins');
  ok('used: every block from one node, not from each of four; coins show at once');

  // that node goes on saying how high it is and sends nothing
  const first = lw._leader;
  const bad = nodes.find((e) => [...e.p2p.peers.values()].some((p) => p.id === lw.p2p.id && p.follow));
  for (const p of bad.p2p.peers.values()) if (p.id === lw.p2p.id) p.sendPlain = () => {};
  await waitFor(() => lw._leader && lw._leader !== first, 15_000, 'another node to take over');
  await sleep(2500);
  assert.ok(top() - lw.lc.height <= 2, 'and the wallet is where the chain is');
  ok('a node that sends no blocks and says it has them is replaced');

  // nobody uses it
  idle = true;
  await waitFor(() => !lw._leader, 5000, 'it to rest');
  await waitFor(() => !lw._awakeUntil, 30_000, 'the first look');
  assert.equal(await from(8000), 0, 'nothing is sent');
  const h = lw.lc.height;
  nodes[0].send({ to: lw.wallet.address, amount: 7 });
  await sleep(3000);
  assert.equal(lw.lc.height, h);
  lw._nextLook = 0; // (the next look, about a minute later)
  await waitFor(() => lw.overview().balance === 57 || lw.account.b === 57e6, 25_000, 'the coins at the next look');
  assert.ok(lw.lc.height > h + 5, 'in one step');
  await waitFor(() => !lw._awakeUntil, 26_000, 'it to rest again');
  // it pays: awake until that is settled, though nobody looks
  await lw.send({ to: ops[1].address, amount: 5 });
  await waitFor(() => lw._leader, 5000, 'it to follow again');
  await waitFor(() => !lw.pendingTx.size, 60_000, 'the payment to settle');
  await waitFor(() => !lw._leader, 5000, 'it to rest again');
  idle = false;
  await waitFor(() => lw._leader && top() - lw.lc.height <= 1, 10_000, 'it to be up to date');
  ok(
    'resting: no block is sent; coins are found at the next look; a payment keeps it awake; up to date again within seconds of use',
  );
  lw.stop();
  for (const e of nodes) await e.stop();
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
