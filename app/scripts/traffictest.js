#!/usr/bin/env node
'use strict';
/** Traffic reports for the website map:  UMBRA_TEST_CRYPTO=1 node scripts/traffictest.js */
const fs = require('fs'),
  os = require('os'),
  path = require('path'),
  assert = require('assert');
const C = require('../src/core/crypto');
const { Chain } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { UmbraEngine } = require('../src/core/engine');
const { checkReport, Reporter } = require('../src/network/traffic');
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
(async () => {
  await C.init();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-traffic-'));
  const PASS = 'traffic test pass 1';
  const BASE = 29600 + Math.floor(Math.random() * 300);
  const ops = [0, 1, 2, 3].map((i) => {
    const dir = path.join(tmp, 'v' + i);
    const kp = new Keystore(dir).create(PASS);
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json')));
    return { dir, address: kp.address, pubKey: rec.publicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-traffic',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })),
    sites: [],
  });
  const regions = ['DE', 'US', 'SG', null];
  const nodes = [];
  for (let i = 0; i < 4; i++) {
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: 800,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i ? [`127.0.0.1:${BASE}`] : [],
        region: regions[i],
        trafficEveryMs: 2000,
        blockMs: 800,
        timeouts: { propose: 1200, prevote: 600, precommit: 600, delta: 300 },
        api: i === 0 ? { port: BASE + 50, host: '127.0.0.1' } : undefined,
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  const api = () => fetch(`http://127.0.0.1:${BASE + 50}/api/traffic`).then((r) => r.json());
  let t;
  // (up to 60 s: on a busy machine the four nodes take a while to all link up)
  for (let k = 0; k < 120; k++) {
    await sleep(500);
    try {
      t = await api();
      if (t.totals.nodes === 4 && t.links.length >= 3) break;
    } catch (_) {
      /* starting */
    }
  }
  assert.equal(t.totals.nodes, 4, JSON.stringify(t.totals));
  assert.equal(t.totals.placed, 3);
  assert.equal(t.totals.unplaced, 1);
  assert.deepEqual(t.regions.map((r) => r.cc).sort(), ['DE', 'SG', 'US']);
  assert.ok(t.totals.bps > 0 && t.regions.every((r) => r.upBps > 0));
  const pairs = t.links.map((l) => l.a + '-' + l.b).sort();
  assert.deepEqual(pairs, ['DE-SG', 'DE-US', 'SG-US'], pairs.join());
  assert.ok(t.history.length >= 1);
  console.log(
    '  ✓ /api/traffic: 4 nodes reporting, 3 on the map (one set no region), links DE-SG, DE-US, SG-US,',
    Math.round(t.totals.bps / 1024),
    'KB/s',
  );

  // a forged or unstaked report is ignored
  const st = nodes[0].chain.state;
  const fake = { p2p: { id: 'x', peers: new Map(), identity: newKeypair() }, wallet: newKeypair() };
  fake.p2p.id = fake.p2p.identity.address;
  const r1 = new Reporter({ chainId: genesis.chainId, p2p: fake.p2p, wallet: fake.wallet, region: 'FR' }).report();
  assert.equal(checkReport(r1, { chainId: genesis.chainId, state: st }), false);
  const real = new Reporter({
    chainId: genesis.chainId,
    p2p: nodes[1].p2p,
    wallet: nodes[1].wallet,
    region: 'US',
  }).report();
  assert.equal(checkReport(real, { chainId: genesis.chainId, state: st }), true);
  assert.equal(checkReport({ ...real, up: real.up + 1e9 }, { chainId: genesis.chainId, state: st }), false);
  assert.equal(checkReport({ ...real, region: 'France' }, { chainId: genesis.chainId, state: st }), false);
  console.log('  ✓ reports from unstaked wallets, and edited reports, are refused');

  // cover figures: signed like everything else, split into cover / private / chain, and
  // reports from older nodes (version 1, no cover) still count
  {
    const { TrafficBook, msgOf } = require('../src/network/traffic');
    const chk = (r) => checkReport(r, { chainId: genesis.chainId, state: st });
    let decoys = 0;
    const cov = new Reporter({
      chainId: genesis.chainId,
      p2p: nodes[2].p2p,
      wallet: nodes[2].wallet,
      region: 'SG',
      coverBytes: () => decoys,
    });
    decoys = 5_000_000; // 5 MB of decoy website visits since the last report
    const rc = cov.report();
    assert.equal(rc.v, 3);
    assert.equal(rc.cover, 5_000_000);
    assert.equal(chk(rc), true);
    assert.equal(chk({ ...rc, cover: 1 }), false, 'an edited cover figure breaks the signature');
    assert.equal(chk({ ...rc, chaff: rc.up + 1 }), false, 'chaff cannot exceed what the node sent');
    const { cover: _c, chaff: _h, sig: _s, via: _v, ...v1 } = { ...rc, v: 1 };
    const { dsaPub: _d, walletSig: _w, ...v1body } = v1;
    const old = {
      ...v1,
      sig: Buffer.from(C.provider().dsa.sign(nodes[2].p2p.identity.secretKey, msgOf(v1body))).toString('base64'),
    };
    assert.equal(chk(old), true, 'a version 1 report from an older node is still accepted');
    {
      const { sig: _s2, via: _v2, dsaPub: _d2, walletSig: _w2, ...v2body } = { ...rc, v: 2 };
      const v2 = { ...rc, v: 2, sig: Buffer.from(C.provider().dsa.sign(nodes[2].p2p.identity.secretKey, msgOf(v2body))).toString('base64') };
      delete v2.via;
      assert.equal(chk(v2), true, 'a version 2 report (1.4.7 and older) is still accepted');
    }
    const book = new TrafficBook();
    const now = Date.now();
    const rep = (node, up, tunnel, cover, chaff) => ({
      v: 2,
      chainId: 'x',
      node,
      wallet: node,
      region: null,
      t: now,
      window: 60,
      up,
      down: up,
      tunnel,
      tunnels: 0,
      peers: 1,
      links: {},
      cover,
      chaff,
    });
    book.add(rep('a', 6_000_000, 0, 3_000_000, 600_000));
    assert.equal(book.snapshot(now).cover.status, 'covered', 'cover and no private traffic');
    book.add(rep('b', 6_000_000, 2 * 3_000_000, 0, 0)); // 3 MB of private (tunnel) traffic each way
    let c = book.snapshot(now).cover;
    assert.equal(c.status, 'covered');
    assert.ok(c.coverBps >= c.privateBps && c.share > 0 && c.share < 1);
    book.add(rep('c', 30_000_000, 2 * 9_000_000, 0, 0));
    assert.equal(book.snapshot(now).cover.status, 'partly');
    book.add(rep('d', 90_000_000, 2 * 40_000_000, 0, 0));
    c = book.snapshot(now).cover;
    assert.equal(c.status, 'uncovered');
    assert.equal(c.reporting, 4);
    const t2 = await api();
    assert.ok(
      t2.cover &&
        typeof t2.cover.share === 'number' &&
        ['covered', 'partly', 'uncovered', 'idle'].includes(t2.cover.status),
    );
    console.log(
      `  ✓ cover figures are signed (an edited one is refused), split into cover / private / chain traffic, rated covered / partly / uncovered, and old reports still count; live API: ${t2.cover.status}`,
    );
  }
  // links between countries without a country database on the reporting node (version 3):
  // bytes to a peer whose country it doesn't know are listed by that peer's node ID when the
  // peer is a staked operator, and the API node places both ends; a customer is never named
  {
    const { TrafficBook } = require('../src/network/traffic');
    const chk = (r) => checkReport(r, { chainId: genesis.chainId, state: st });
    const op = nodes[1]; // a staked validator, reporting as itself
    const customer = newKeypair(); // a wallet app: no stake
    const custNode = newKeypair();
    const peers = new Map([
      [op.p2p.id, { id: op.p2p.id, wallet: op.wallet.address, bytesIn: 0, bytesOut: 4_000_000, tunnelIn: 0, tunnelOut: 0 }],
      [custNode.address, { id: custNode.address, wallet: customer.address, bytesIn: 0, bytesOut: 1_000_000, tunnelIn: 0, tunnelOut: 0 }],
      ['x3', { id: 'x3', country: 'FR', bytesIn: 0, bytesOut: 2_000_000, tunnelIn: 0, tunnelOut: 0 }],
    ]);
    const me = nodes[2];
    const rep = new Reporter({
      chainId: genesis.chainId,
      p2p: { id: me.p2p.id, identity: me.p2p.identity, peers },
      wallet: me.wallet,
      region: null,
      isOperator: (w) => st.stake(w) >= st.minStake || st.webhosts.has(w),
    });
    const r = rep.report();
    assert.equal(r.v, 3);
    assert.deepEqual(r.via, { [op.p2p.id]: 4_000_000 }, 'only the operator is named');
    assert.equal(r.links['??'], 1_000_000, "the customer's bytes stay unplaced, unnamed");
    assert.equal(r.links.FR, 2_000_000);
    assert.ok(!JSON.stringify(r).includes(custNode.address) && !JSON.stringify(r).includes(customer.address));
    assert.equal(chk(r), true);
    assert.equal(chk({ ...r, via: { [op.p2p.id]: 9_000_000 } }), false, 'an edited peer list breaks the signature');
    assert.equal(chk({ ...r, via: { [r.node]: 1 } }), false, 'a report cannot name its own node');
    assert.equal(chk({ ...r, via: { 'not-a-node': 1 } }), false);
    const many = Object.fromEntries(Array.from({ length: 81 }, () => [newKeypair().address, 1]));
    assert.equal(chk({ ...r, via: many }), false, 'at most 80 named peers');

    const book = new TrafficBook();
    const now = Date.now();
    book.add({ ...r, t: now });
    book.add({ v: 3, chainId: 'x', node: op.p2p.id, wallet: op.wallet.address, region: 'JP', t: now, window: 60, up: 1, down: 1, tunnel: 0, tunnels: 0, peers: 1, links: {}, cover: 0, chaff: 0, via: {} });
    // the API node places the reporter by its link address (geoip); it never needed a database
    const snap = book.snapshot(now, (id) => (id === me.p2p.id ? 'BR' : null));
    const got = Object.fromEntries(snap.links.map((l) => [l.a + '-' + l.b, l.bps]));
    assert.equal(got['BR-JP'], Math.round(4_000_000 / r.window), 'the named operator becomes a BR-JP link');
    assert.equal(got['BR-FR'], Math.round(2_000_000 / r.window));
    assert.equal(Object.keys(got).length, 2, 'the customer adds no link');
    assert.equal(book.snapshot(now).links.filter((l) => l.a === 'JP' || l.b === 'JP').length, 0, 'an unplaced reporter draws no link');
    console.log('  ✓ version 3: bytes to staked operators are named by node ID and placed by the API node (BR-JP); customers are never named; edited or oversized lists are refused; version 2 reports still count');
  }
  for (const e of nodes) e.stop();
  console.log('\nAll traffic checks passed.');
  setTimeout(() => process.exit(0), 300);
})().catch((e) => {
  console.error('FAILED:', e.message);
  process.exit(1);
});
