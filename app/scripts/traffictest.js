#!/usr/bin/env node
'use strict';
/** Traffic reports for the website map:  UMBRA_TEST_CRYPTO=1 node scripts/traffictest.js */
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert');
const C = require('../src/core/crypto');
const { Chain } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { UmbraEngine } = require('../src/core/engine');
const { checkReport, Reporter } = require('../src/network/traffic');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  await C.init();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-traffic-')); const PASS = 'traffic test pass 1';
  const BASE = 29600 + Math.floor(Math.random() * 300);
  const ops = [0, 1, 2, 3].map((i) => { const dir = path.join(tmp, 'v' + i); const kp = new Keystore(dir).create(PASS); const rec = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json'))); return { dir, address: kp.address, pubKey: rec.publicKey }; });
  const genesis = Chain.buildGenesis({ chainId: 'umbra-traffic', timestamp: Date.now(), founder: ops[0].address, founderPubKey: ops[0].pubKey, bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })), sites: [] });
  const regions = ['DE', 'US', 'SG', null];
  const nodes = [];
  for (let i = 0; i < 4; i++) {
    const e = new UmbraEngine(ops[i].dir, { mode: 'network', blockMs: 800, network: { genesis, port: BASE + i, host: '127.0.0.1', seeds: i ? [`127.0.0.1:${BASE}`] : [], region: regions[i], trafficEveryMs: 2000, blockMs: 800, timeouts: { propose: 1200, prevote: 600, precommit: 600, delta: 300 }, api: i === 0 ? { port: BASE + 50, host: '127.0.0.1' } : undefined } });
    await e.init(); e.unlock(PASS); nodes.push(e);
  }
  const api = () => fetch(`http://127.0.0.1:${BASE + 50}/api/traffic`).then((r) => r.json());
  let t;
  for (let k = 0; k < 60; k++) { await sleep(500); try { t = await api(); if (t.totals.nodes === 4 && t.links.length >= 3) break; } catch (_) { /* starting */ } }
  assert.equal(t.totals.nodes, 4, JSON.stringify(t.totals));
  assert.equal(t.totals.placed, 3); assert.equal(t.totals.unplaced, 1);
  assert.deepEqual(t.regions.map((r) => r.cc).sort(), ['DE', 'SG', 'US']);
  assert.ok(t.totals.bps > 0 && t.regions.every((r) => r.upBps > 0));
  const pairs = t.links.map((l) => l.a + '-' + l.b).sort();
  assert.deepEqual(pairs, ['DE-SG', 'DE-US', 'SG-US'], pairs.join());
  assert.ok(t.history.length >= 1);
  console.log('  ✓ /api/traffic: 4 nodes reporting, 3 on the map (one set no region), links DE-SG, DE-US, SG-US,', Math.round(t.totals.bps / 1024), 'KB/s');

  // a forged or unstaked report is ignored
  const st = nodes[0].chain.state;
  const fake = { p2p: { id: 'x', peers: new Map(), identity: newKeypair() }, wallet: newKeypair() };
  fake.p2p.id = fake.p2p.identity.address;
  const r1 = new Reporter({ chainId: genesis.chainId, p2p: fake.p2p, wallet: fake.wallet, region: 'FR' }).report();
  assert.equal(checkReport(r1, { chainId: genesis.chainId, state: st }), false);
  const real = new Reporter({ chainId: genesis.chainId, p2p: nodes[1].p2p, wallet: nodes[1].wallet, region: 'US' }).report();
  assert.equal(checkReport(real, { chainId: genesis.chainId, state: st }), true);
  assert.equal(checkReport({ ...real, up: real.up + 1e9 }, { chainId: genesis.chainId, state: st }), false);
  assert.equal(checkReport({ ...real, region: 'France' }, { chainId: genesis.chainId, state: st }), false);
  console.log('  ✓ reports from unstaked wallets, and edited reports, are refused');
  for (const e of nodes) e.stop();
  console.log('\nAll traffic checks passed.');
  setTimeout(() => process.exit(0), 300);
})().catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
