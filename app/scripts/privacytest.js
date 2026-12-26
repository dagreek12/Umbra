'use strict';
/*
 * What other nodes learn of a wallet (1.10.0).
 *
 *   1. fresh keys on long-lived links (p2p/node.js, rekey1): both sides go over to new keys
 *      again and again while messages run both ways, none is lost, the old keys are gone;
 *      a key change nobody asked for ends the link; a release without it is left alone
 *   2. a light wallet's lookups by themselves (light/lookups.js)
 *   3. a real network: nodes are told the wallet of validators and webhosts and of nobody else,
 *      also when a node becomes a validator later; a light wallet's addresses are spread over
 *      the nodes, among others', and it still sees all it owns
 *   4. decoy visits: habits of each wallet's own, sittings of a few pages (network/browsing.js)
 *   6. questions through one webhost to another (network/ask.js): the sealed boxes, and a network
 *      on which no node sees both where a question comes from and what it is
 *   5. receipts: one per webhost and pay period, none from a wallet that would not count
 *
 * Run: npm run test:privacy
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { Lookups, DECOYS, DECOYS_MAX } = require('../src/light/lookups');
const A = require('../src/network/ask');
const { NetMesh } = require('../src/network/net-mesh');
const { CoverTraffic } = require('../src/network/cover-traffic');
const { Browsing, SITES, sameSiteLinks, HABITS } = require('../src/network/browsing');
const { P2PNode } = require('../src/p2p/node');
const { Chain } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');

const PASS = 'privacy test passphrase';
const BASE = 28600 + Math.floor(Math.random() * 300);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-priv-'));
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
const addr = (i) => 'umb1' + i.toString(16).padStart(40, '0');

async function links() {
  const make = (port, opts = {}) => {
    const p = new P2PNode({
      chainId: 'umbra-privacy',
      genesisHash: '00'.repeat(32),
      identity: newKeypair(),
      port,
      host: '127.0.0.1',
      seeds: [],
      ...opts,
    });
    p.rekeyMs = 60;
    return p;
  };
  const a = make(BASE + 50);
  const b = make(BASE + 51);
  const pair = async (x, y, port) => {
    x.dial(`127.0.0.1:${port}`);
    await waitFor(() => x.peers.has(y.id) && y.peers.has(x.id), 10000, 'a link');
    return [x.peers.get(y.id), y.peers.get(x.id)];
  };
  await a.start();
  await b.start();
  const [pa, pb] = await pair(a, b, BASE + 51);
  const first = [pa.sendKey, pa.recvKey, pa.chainSecret];
  const firstWas = Buffer.from(pa.sendKey);
  assert.ok(pa.sendKey.equals(pb.recvKey) && pa.recvKey.equals(pb.sendKey) && pa.chainSecret.equals(pb.chainSecret));
  const got = [[], []];
  a.on('direct', (t, d) => t === 'x' && got[0].push(d.i));
  b.on('direct', (t, d) => t === 'x' && got[1].push(d.i));
  const cells = [0, 0];
  a.on('binary', () => cells[0]++);
  b.on('binary', () => cells[1]++);
  let sent = 0;
  while (pa.rekeys < 12) {
    // (big and small, both ways, without a pause that a key change could hide in)
    for (let k = 0; k < 5; k++) {
      pa.send('x', { i: sent, pad: 'x'.repeat(k === 0 ? 200_000 : 10) });
      pb.send('x', { i: sent, pad: 'y'.repeat(k === 1 ? 200_000 : 10) });
      pa.sendBinary(Buffer.alloc(100));
      pb.sendBinary(Buffer.alloc(100));
      sent++;
    }
    await sleep(2);
    assert.ok(!pa.closed && !pb.closed, 'the link stands');
  }
  await waitFor(() => got[0].length === sent && got[1].length === sent, 10000, 'every message to arrive');
  for (const g of got)
    assert.ok(
      g.every((v, i) => v === i),
      'in order',
    );
  assert.deepEqual(cells, [sent, sent]);
  await waitFor(
    () => !pa.rekeyEph && !pb.nextRecv && pa.sendKey.equals(pb.recvKey) && pa.recvKey.equals(pb.sendKey),
    5000,
    'one set of keys',
  );
  assert.ok(!pa.sendKey.equals(firstWas));
  assert.ok(
    first.every((k) => k.every((x) => x === 0)),
    'the first keys are overwritten',
  );
  const changes = pa.rekeys;
  // key changes that fit nothing end the link
  for (const [side, t, d] of [
    ['answerer', 'rk1', { k: 'AAAA' }],
    ['answerer', 'rk2', { c: 'AAAA' }],
    ['opener', 'rk1', { k: Buffer.from(newKem()).toString('base64') }],
    ['opener', 'rk3', {}],
  ]) {
    await sleep(120);
    a.rekeyMs = b.rekeyMs = 1e6;
    for (const p of [...a.peers.values()]) p.close('next');
    await waitFor(() => !b.peers.size, 5000, 'the link to close');
    const [qa, qb] = await pair(a, b, BASE + 51);
    (side === 'answerer' ? qa : qb).send(t, d);
    const other = side === 'answerer' ? qb : qa;
    await waitFor(() => other.closed, 5000, `${t} to the ${side} to end the link`);
  }
  // a node that does not know of it is never sent one
  const old = make(BASE + 52, { caps: ['txrelay2', 'blocks2', 'shape1'] });
  await old.start();
  a.rekeyMs = 60;
  const [qa] = await pair(a, old, BASE + 52);
  await sleep(400);
  assert.ok(!qa.closed && qa.rekeys === 0 && !qa.rekeyTimer);
  for (const x of [a, b, old]) x.stop();
  ok(
    `fresh keys: a link changed its keys ${changes} times while ${2 * sent} messages and ${2 * sent} packets ran over it, none lost or out of order; the keys before are overwritten; a change nobody asked for ends the link; a release that doesn't know of it is left alone`,
  );
}
const newKem = () => C.provider().kem.keygen().publicKey;

function lookups() {
  const file = path.join(root, 'lookups.json');
  const L = new Lookups({ file, secret: Buffer.alloc(32, 7) });
  const own = new Set(Array.from({ length: 40 }, (_, i) => addr(i + 1)));
  const spare = Array.from({ length: 7 }, (_, i) => addr(1000 + i));
  const me = addr(1);
  // before any block is read: validators to make do with; with accounts known: real ones, the first ones stay
  const early = L.decoysFor(me, { used: true, own, spare });
  assert.ok(early.length === DECOYS && early.every((a) => spare.includes(a)));
  L.learn([...own, ...Array.from({ length: 50 }, (_, i) => addr(2000 + i)), 'nonsense']);
  const later = L.decoysFor(me, { used: true, own, spare });
  assert.ok(later.length === DECOYS_MAX && early.every((a) => later.includes(a)), 'none that was used is dropped');
  assert.ok(
    later.every((a) => !own.has(a)),
    "never one of the wallet's own",
  );
  // a fresh address gets made-up ones, and keeps them once it is used
  const fresh = L.decoysFor(addr(2), { used: false, own, spare });
  assert.ok(fresh.length === DECOYS && fresh.every((a) => !L.pool.has(a) && !spare.includes(a)));
  assert.ok(fresh.every((a) => L.decoysFor(addr(2), { used: true, own, spare }).includes(a)));
  for (let i = 0; i < 20; i++) assert.deepEqual(L.decoysFor(me, { used: true, own, spare }), later, 'always the same');
  // after a restart too, and the file names none of the wallet's addresses
  const again = new Lookups({ file, secret: Buffer.alloc(32, 7) });
  assert.deepEqual(again.decoysFor(me, { used: true, own, spare }), later);
  const text = fs.readFileSync(file, 'utf8');
  assert.ok(![...own].some((a) => text.includes(a)));
  // a damaged file is as none
  fs.writeFileSync(file, '{"sets":[["x",{"real":5}],[1]]}');
  assert.equal(new Lookups({ file, secret: 'k' }).decoysFor(me, { used: true, own, spare }).length, DECOYS);
  // nodes: spread evenly, the same as long as it is there, and only its addresses move when it goes
  const peers = Array.from({ length: 8 }, (_, i) => ({ id: 'node' + i }));
  const at = new Map();
  for (let i = 0; i < 4000; i++) at.set(addr(i), L.nodeFor(addr(i), peers));
  assert.ok(
    [...at].every(([a, p]) => L.nodeFor(a, [...peers, { id: 'new' }]) === p),
    'a new node gets none of them',
  );
  const counts = peers.map((p) => [...at.values()].filter((x) => x === p).length);
  assert.ok(
    counts.every((c) => c > 380 && c < 620),
    `evenly: ${counts}`,
  );
  const left = peers.slice(1);
  for (const [a, p] of at) if (p !== peers[0]) assert.equal(L.nodeFor(a, left), p);
  assert.ok(
    [...at].some(([a, p]) => again.nodeFor(a, peers) !== p),
    'drawn anew when the wallet opens',
  );
  ok(
    'lookups: an address keeps its decoys (also after a restart, in a file that does not name it) and its node; when a node goes only its addresses move',
  );
}

async function network() {
  const ops = [];
  for (let i = 0; i < 5; i++) {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-privtest',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.slice(0, 4).map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: i === 1 ? { endpoint: `127.0.0.1:${BASE + i}`, kemPub: o.kemPub } : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  const nodes = [];
  const asked = []; // per node: every question of a light wallet
  for (let i = 0; i < 5; i++) {
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: 400,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i === 0 ? [] : Array.from({ length: i }, (_, k) => `127.0.0.1:${BASE + k}`),
        timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
        blockMs: 400,
        cover: 'off',
        rekeyMs: 700, // (every node changes its links' keys all the while)
      },
    });
    await e.init();
    e.unlock(PASS);
    asked.push([]);
    e.p2p.on('direct', (t, d, p) => t === 'getproof' && asked[i].push({ keys: d.keys, from: p.id }));
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 4 && e.chain.height >= 3), 60000, 'five nodes, blocks');
  const seesOf = (e, i) => [...e.p2p.peers.values()].find((p) => p.id === nodes[i].p2p.id);
  for (const e of nodes.slice(0, 4)) {
    for (const i of [0, 1, 2, 3])
      if (nodes[i] !== e) assert.equal(seesOf(e, i).wallet, ops[i].address, 'validators are known');
    const p = seesOf(e, 4);
    assert.equal(p.wallet, null, "the fifth node's wallet is not told");
    assert.ok(!JSON.stringify(p.peerHello).includes(ops[4].address));
  }
  // it stakes: its peers are told over the links they have
  const linkIds = nodes.slice(0, 4).map((e) => seesOf(e, 4));
  nodes[0].send({ to: ops[4].address, amount: 250000 });
  await waitFor(() => nodes[4].chain.state.bal(ops[4].address) > 0, 20000, 'the coins');
  nodes[4].stake({ amount: 200000 });
  await waitFor(
    () => nodes.slice(0, 4).every((e) => seesOf(e, 4).wallet === ops[4].address),
    20000,
    'its peers to be told',
  );
  assert.ok(nodes.slice(0, 4).every((e, i) => seesOf(e, 4) === linkIds[i] && !linkIds[i].closed));

  // other people's payments, so that there are accounts to be found in blocks
  const others = Array.from({ length: 12 }, () => newKeypair().address);
  for (const o of others) nodes[0].send({ to: o, amount: 3 });
  const lw = new LightEngine(path.join(root, 'light'), {
    network: {
      genesis,
      seeds: nodes.map((_, i) => `127.0.0.1:${BASE + i}`),
      lightPollMs: 200,
      meshTickMs: 1e6,
      learnMs: 200,
      rekeyMs: 700,
    },
  });
  await lw.init();
  await lw.setup(PASS);
  await waitFor(() => lw.p2p.peers.size === 5 && lw.accountHeight > 0, 30000, 'the light wallet to be connected');
  await waitFor(() => lw.lookups.pool.size >= 10, 30000, 'accounts read from blocks');
  const nodeId = lw.p2p.id;
  for (const e of nodes) {
    const p = e.p2p.peers.get(nodeId);
    assert.equal(p.wallet, null);
    assert.ok(!JSON.stringify(p.peerHello).includes(lw.wallet.address.slice(4)));
  }
  const mine = [lw.wallet.address];
  for (let i = 0; i < 6; i++) mine.push(lw.newReceiveAddress({ label: 'r' + i }).address);
  for (const [i, a] of mine.entries()) nodes[0].send({ to: a, amount: 10 + i });
  await waitFor(
    () => lw.account.b === 10e6 && mine.slice(1).every((a, i) => (lw.others.get(a) || {}).b === (11 + i) * 1e6),
    30000,
    'the wallet to see every payment, with proof',
  );
  assert.ok(
    [...lw.others.keys()].every((a) => mine.includes(a)),
    'decoys are not taken for its own',
  );
  await sleep(4000);
  const seen = asked.map((l) => new Set(l.filter((q) => q.from === nodeId).flatMap((q) => q.keys)));
  const nodesOf = (a) => seen.filter((s) => s.has('a:' + a)).length;
  for (const a of mine) assert.equal(nodesOf(a), 1, 'each address is asked about at one node');
  const parts = seen.map((s) => mine.filter((a) => s.has('a:' + a)).length);
  assert.ok(Math.max(...parts) < mine.length, `no node saw them all (${parts})`);
  // every question about an address has its decoys in it, in the same form
  for (const l of asked)
    for (const { keys, from } of l) {
      if (from !== nodeId) continue;
      const own = mine.filter((a) => keys.includes('a:' + a));
      const all = keys.filter((k) => k.startsWith('a:')).length;
      if (own.length) assert.ok(all >= own.length * (1 + DECOYS), `${own.length} of its own among ${all}`);
      if (own.includes(mine[0])) {
        const form = (x) =>
          keys
            .filter((k) => k.endsWith(x))
            .map((k) => k[0])
            .sort()
            .join('');
        const f = form(mine[0]);
        const same = new Set(keys.filter((k) => k.startsWith('u:')).map((k) => form(k.slice(2))));
        assert.ok(same.size === 1 && same.has(f), 'asked in the same form as the decoys');
      }
    }
  // its payments still go out; opened again it is another node to the others
  lw.send({ to: others[0], amount: 1 });
  await waitFor(() => nodes[0].chain.state.bal(others[0]) === 4e6, 20000, "the light wallet's payment");
  lw.stop();
  await waitFor(() => !nodes[0].p2p.peers.has(nodeId), 10000, 'it to leave');
  lw.unlock(PASS);
  await waitFor(() => lw.p2p.peers.size === 5, 20000, 'it to be back');
  assert.notEqual(lw.p2p.id, nodeId);
  const changed = nodes.flatMap((e) => [...e.p2p.peers.values()].map((p) => p.rekeys)).reduce((x, y) => x + y, 0);
  assert.ok(changed > 20, `links changed keys (${changed})`);
  lw.stop();
  for (const e of nodes) e.stop();
  ok(
    `a network of five nodes: validators and webhosts show their wallets, a node that is neither does not until it stakes; a light wallet shows none and comes back under another node ID; its ${mine.length} addresses went to the nodes as ${parts.join(', ')}, each at one node and among at least ${DECOYS} others, and it saw every coin; ${changed} key changes meanwhile`,
  );
}

function boxes() {
  const kem = C.provider().kem.keygen();
  const me = { kemSecret: kem.secretKey, kemPub: kem.publicKey, chainId: 'c' };
  const q = A.sealQuestion(kem.publicKey, 'c', ['a:' + addr(1), 'a:' + addr(2)]);
  const long = A.sealQuestion(
    kem.publicKey,
    'c',
    Array.from({ length: 64 }, (_, i) => 'a:' + addr(i)),
  );
  assert.ok(q.box.length === A.QUESTION && long.box.length === A.QUESTION, 'every question is the same size');
  assert.ok(!q.box.includes(Buffer.from(addr(1))));
  const o = A.openQuestion(q.box, me);
  assert.deepEqual(o.keys, ['a:' + addr(1), 'a:' + addr(2)]);
  // the answer, twice: never the same bytes, both open, sizes in steps
  const [x, y] = [o.answer({ height: 5 }), o.answer({ height: 5 })];
  assert.ok(!x.equals(y) && !x.subarray(0, 16).equals(y.subarray(0, 16)));
  assert.deepEqual([q.open(x), q.open(y)], [{ height: 5 }, { height: 5 }]);
  assert.equal(x.length, 16 + 16 + A.STEP);
  assert.equal(o.answer({ x: Buffer.from(newKeypair().secretKey).toString('hex') }).length % A.STEP, 32);
  // any change to either is noticed, and neither opens with another question's or another webhost's key
  for (let i = 0; i < 120; i++) {
    const at = Math.floor(Math.random() * q.box.length);
    const bad = Buffer.from(q.box);
    bad[at] ^= 1 << (i % 8);
    assert.throws(() => A.openQuestion(bad, me));
    const wrong = Buffer.from(x);
    wrong[Math.floor(Math.random() * x.length)] ^= 1 << (i % 8);
    assert.throws(() => q.open(wrong));
  }
  assert.throws(() => long.open(x));
  const other = C.provider().kem.keygen();
  assert.throws(() => A.openQuestion(q.box, { ...me, kemSecret: other.secretKey, kemPub: other.publicKey }));
  assert.throws(() => A.openQuestion(q.box, { ...me, chainId: 'd' }), 'made for another chain');
  assert.throws(() => A.openQuestion(q.box.subarray(1), me));
  assert.throws(() => q.open(Buffer.alloc(0)));
  assert.throws(() => A.sealQuestion(kem.publicKey, 'c', []));
  assert.throws(() => A.sealQuestion(kem.publicKey, 'c', Array(65).fill('a')));
  // an answer that would unpack to gigabytes is not unpacked
  const bomb = o.answer({ x: 'a'.repeat(5 * 1024 * 1024) });
  assert.ok(bomb.length < 20_000);
  assert.throws(() => q.open(bomb));
  ok(
    'sealed questions: one size whatever is asked, an answer in steps of 4 KB; nothing opens after a change of one bit, for another webhost, another chain or another question; two answers to one question share nothing',
  );
}

async function asking() {
  const base = BASE + 80;
  const ops = [];
  for (let i = 0; i < 5; i++) {
    const dir = path.join(root, 'w' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-asktest',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    // (0 to 3 are webhosts, 4 is not)
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: i < 4 ? { endpoint: `127.0.0.1:${base + i}`, kemPub: o.kemPub } : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  const nodes = [];
  const straight = []; // questions asked straight at a node
  const served = []; // what each webhost opened, and who handed it over
  const carried = []; // what went through each webhost for others
  for (let i = 0; i < 5; i++) {
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: 500,
      network: {
        genesis,
        port: base + i,
        host: '127.0.0.1',
        seeds: Array.from({ length: i }, (_, k) => `127.0.0.1:${base + k}`),
        timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
        blockMs: 500,
        cover: 'off',
      },
    });
    await e.init();
    e.unlock(PASS);
    e.p2p.on('direct', (t, d, p) => t === 'getproof' && straight.push({ i, keys: d.keys, from: p.id }));
    e.p2p.prependListener('cell', (p, buf) => {
      if (buf[0] === A.ASK) carried.push({ i, from: p.id, buf: Buffer.from(buf) });
      if (buf[0] === A.HOP) served.push({ i, from: p.id, wallet: p.wallet });
    });
    const answer = e.asker.answer;
    e.asker.answer = (keys) => {
      served[served.length - 1].keys = keys;
      return answer(keys);
    };
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 4 && e.chain.height >= 3), 60000, 'five nodes, blocks');
  const light = (name, more) =>
    new LightEngine(path.join(root, name), {
      network: {
        genesis,
        seeds: nodes.map((_, i) => `127.0.0.1:${base + i}`),
        lightPollMs: 200,
        meshTickMs: 1e6,
        learnMs: 200,
        routeSameHost: true,
        ...more,
      },
    });
  const lw = light('asker', { privateLookups: 'require' });
  await lw.init();
  await lw.setup(PASS);
  const id = lw.p2p.id;
  await waitFor(() => lw.accountHeight > 0, 30000, 'its balance, asked for privately');
  const mine = [lw.wallet.address];
  for (let i = 0; i < 4; i++) mine.push(lw.newReceiveAddress({ label: 'r' + i }).address);
  for (const [i, a] of mine.entries()) nodes[0].send({ to: a, amount: 10 + i });
  await waitFor(
    () => lw.account.b === 10e6 && mine.slice(1).every((a, i) => (lw.others.get(a) || {}).b === (11 + i) * 1e6),
    40000,
    'every payment, with proof',
  );
  await sleep(3000);
  const ids = nodes.map((e) => e.p2p.id);
  const names = (keys) => mine.filter((a) => (keys || []).some((k) => k.endsWith(a)));
  assert.ok(straight.some((q) => q.from === id));
  assert.equal(straight.filter((q) => q.from === id && names(q.keys).length).length, 0, 'never straight at a node');
  const own = served.filter((s) => names(s.keys).length);
  assert.ok(own.length > 10);
  for (const s of own) {
    assert.ok(s.from !== id && ids.includes(s.from), 'who answers is asked by a webhost, not by the wallet');
    assert.equal(names(s.keys).length, 1, 'one address to a question');
    assert.ok(s.keys.filter((k) => k.startsWith('a:')).length > DECOYS, 'among others');
    assert.ok(s.i < 4);
  }
  for (const a of mine)
    assert.equal(new Set(own.filter((s) => names(s.keys)[0] === a).map((s) => s.i)).size, 1, 'each at one webhost');
  const through = carried.filter((c) => c.from === id);
  assert.ok(through.length >= own.length - 2);
  assert.ok(through.every((c) => c.buf.length === 25 + A.QUESTION && !mine.some((a) => c.buf.includes(a))));
  // a webhost that was asked through never answers: the two are different ones
  assert.ok(through.every((c) => 'umb1' + c.buf.subarray(5, 25).toString('hex') !== ops[c.i].address));
  const st = lw.overview().lookups;
  assert.ok(st.ready && st.answered > 10 && st.mode === 'require');

  // what a webhost does not do for anyone: reach out to an address that is no webhost, or to itself
  {
    const p = [...lw.p2p.peers.values()].find((x) => x.wallet === ops[0].address);
    const seen = [];
    const on = (peer, buf) =>
      peer === p && buf[0] === A.ANSWER && buf.readUInt32BE(1) > 4e9 && seen.push([buf.readUInt32BE(1), buf.length]);
    lw.p2p.on('cell', on);
    const q = A.sealQuestion(C.fromHex(ops[1].kemPub), 'umbra-asktest', ['a:' + addr(1)]).box;
    const say = (num, to, box) => {
      const h = Buffer.alloc(5);
      h[0] = A.ASK;
      h.writeUInt32BE(num, 1);
      p.sendCell(Buffer.concat([h, Buffer.from(to.slice(4), 'hex'), box]));
    };
    const passed = nodes[0].asker.stats.passed;
    say(4e9 + 1, ops[4].address, q);
    say(4e9 + 2, ops[0].address, q);
    say(4e9 + 3, ops[1].address, q.subarray(1));
    await waitFor(() => seen.length >= 3, 5000, 'the refusals');
    assert.ok(seen.every(([, n]) => n === 5));
    const before = nodes[1].asker.stats.served;
    // (a wallet that plays the first webhost itself gets nothing: it is none)
    const b = [...lw.p2p.peers.values()].find((x) => x.wallet === ops[1].address);
    const h = Buffer.alloc(5);
    h[0] = A.HOP;
    b.sendCell(Buffer.concat([h, q]));
    await sleep(500);
    assert.ok(nodes[0].asker.stats.passed - passed < 20 && nodes[1].asker.stats.served - before < 20);
    assert.ok(!served.some((s) => s.i === 1 && s.from === id && s.keys));
    lw.p2p.off('cell', on);
  }

  // webhosts that let questions drop. "require": the wallet waits rather than ask straight
  for (const e of nodes) e.asker.answer = () => assert.fail('dropped');
  const n0 = straight.length;
  await sleep(4000);
  assert.equal(straight.slice(n0).filter((q) => q.from === id && names(q.keys).length).length, 0);
  lw.stop();
  // "prefer": after a few tries it asks a node, as wallets always did
  const lp = light('asker2', { privateLookups: 'prefer' });
  await lp.init();
  await lp.setup(PASS);
  await waitFor(() => lp.accountHeight > 0, 60000, 'a balance without the webhosts');
  assert.ok(lp.asker.stats.failed > 0 && lp.asker.stats.answered === 0);
  assert.ok(straight.some((q) => q.from === lp.p2p.id && q.keys.includes('a:' + lp.wallet.address)));
  // the choice is kept with the wallet
  lp.setPrivateLookups({ mode: 'off' });
  assert.throws(() => lp.setPrivateLookups({ mode: 'sometimes' }), /prefer/);
  lp.stop();
  lp.unlock(PASS);
  assert.equal(lp.asker.mode, 'off');
  lp.stop();
  for (const e of nodes) e.stop();
  const kb = own.length ? Math.round(through.reduce((x, c) => x + c.buf.length, 0) / through.length / 102.4) / 10 : 0;
  ok(
    `private lookups on five nodes, four of them webhosts: ${own.length} questions about a wallet's ${mine.length} addresses, none of them at a node that saw the wallet; the webhost asked through saw a sealed box of ${kb} KB; a webhost reaches out to registered webhosts only; when they drop questions a wallet waits ("require") or asks a node ("prefer")`,
  );
}

function receipts() {
  const me = newKeypair();
  const host = { id: 'h', remoteHost: '192.0.2.1', send() {} };
  const p2p = new (require('events').EventEmitter)();
  const got = [];
  Object.assign(p2p, {
    peers: new Map([['h', host]]),
    sendTo: (_id, t, d) => (t === 'tun-receipt' && got.push(d.receipt), true),
    netOut: 0,
    peerList: () => [],
  });
  const info = { chainId: 'c', epoch: 5, counts: false };
  const m = new NetMesh({ p2p, wallet: me, getWebhosts: () => new Map(), receiptInfo: () => ({ ...info }) });
  const end = (hostAddr) => {
    m.tunnel = { sid: 'ab'.repeat(16), peerId: 'h', hostAddr, ok: true, opened: 0, expires: 0, bytes: 5, label: 'x' };
    m.tick();
  };
  end(addr(1));
  assert.equal(got.length, 0, 'a wallet that would not count signs nothing');
  info.counts = true;
  end(addr(1));
  end(addr(1));
  assert.equal(got.length, 1, 'one for a webhost and period');
  end(addr(2));
  info.epoch = 6;
  end(addr(1));
  assert.deepEqual(
    got.map((r) => [r.host, r.epoch]),
    [
      [addr(1), 5],
      [addr(2), 5],
      [addr(1), 6],
    ],
  );
  ok('receipts: one for each webhost and pay period, and none from a wallet that holds too little to count');
}

async function decoys() {
  const chain = ['https://www.gnu.org', 'https://www.wikipedia.org/'];
  let now = 1.8e12;
  const people = Array.from({ length: 12 }, (_, i) => new Browsing(Buffer.alloc(32, i), { now: () => now }));
  const lists = people.map((p) => p.habits(chain));
  assert.ok(
    SITES.length > 120 && new Set(SITES).size === SITES.length && SITES.every((u) => new URL(u).protocol === 'https:'),
  );
  assert.ok(lists.every((l) => l.length === HABITS && new Set(l).size === HABITS));
  const share = (a, b) => a.filter((u) => b.includes(u)).length / a.length;
  for (let i = 1; i < lists.length; i++) assert.ok(share(lists[0], lists[i]) < 0.6, 'people differ');
  assert.deepEqual(
    new Browsing(Buffer.alloc(32, 3), { now: () => now }).habits(chain),
    lists[3],
    'the same after a restart',
  );
  now += 7 * 86_400_000;
  const kept = share(lists[0], people[0].habits(chain));
  assert.ok(kept >= 0.65 && kept < 1, `a third may change in a week (${kept} kept)`);
  // a few sites often, most seldom; and the rate comes out as chosen
  const hits = new Map();
  for (let i = 0; i < 20000; i++) {
    const u = people[0].site(chain);
    hits.set(u, (hits.get(u) || 0) + 1);
  }
  const top = [...hits.values()].sort((a, b) => b - a);
  assert.ok(top[0] > 8 * top[top.length - 1] && hits.size === HABITS);
  let t = 0;
  let pages = 0;
  while (pages < 60000) {
    const more = people[0].pages();
    pages += 1 + more;
    for (let i = 0; i < more; i++) t += people[0].gap(30, true);
    t += people[0].gap(30, false);
  }
  assert.ok(Math.abs(t / pages / 30 - 1) < 0.06, `the mean gap is what was chosen (${(t / pages / 30).toFixed(3)})`);
  // links: pages of the same site, nothing that acts
  const html = `<a href="/a">1</a><a class=x href='https://site.test/b/c.html'>2</a><a href="http://site.test/plain">3</a>
    <a href="https://other.test/z">4</a><a href="/logout">5</a><a href="/file.zip">6</a><a href="mailto:x@y">7</a><a href="/cart/add?id=1">8</a><a href="//">9</a>`;
  assert.deepEqual(sameSiteLinks(html, 'https://site.test/'), ['https://site.test/a', 'https://site.test/b/c.html']);
  // a sitting stays on its site and ends
  const ct = new CoverTraffic(() => chain, people[0]);
  const went = [];
  ct._get = async (url) => (went.push(url), { status: 200, bytes: 10, html: '<a href="/p' + went.length + '">', url });
  let sitting = null;
  let longest = 0;
  for (let i = 0, run = 1; i < 200; i++) {
    const was = sitting;
    ct.siteHits.clear();
    sitting = await ct._visit(sitting);
    if (was) assert.equal(went[went.length - 1], was.url);
    run = sitting ? run + 1 : 1;
    longest = Math.max(longest, run);
    if (sitting) assert.equal(new URL(sitting.url).host, new URL(went[went.length - 1]).host);
  }
  assert.ok(longest >= 3 && longest <= 16);
  ok(
    `decoy visits: ${SITES.length} sites besides the chain's; each wallet its own ${HABITS}, some often and most seldom, ${Math.round(kept * 100)}% the same a week later; sittings of a few pages on one site; as many pages an hour as chosen`,
  );
}

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);
  await links();
  lookups();
  receipts();
  await decoys();
  await network();
  boxes();
  await asking();
  console.log(`\nAll ${n} privacy checks passed.`);
  fs.rmSync(root, { recursive: true, force: true });
  setTimeout(() => process.exit(0), 200);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
