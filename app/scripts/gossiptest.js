'use strict';
/*
 * Gossip passed on by telling who has it (lazy1, src/p2p/node.js), on real nodes: validators on
 * this machine, each its own node with TCP links and real signatures.
 *
 *   1. IDs: a message sent again has the ID of the message; nothing else shares an ID
 *   2. what a node is told and asked by a peer is taken with care (junk, floods of IDs)
 *   3. a vote that comes round again is told again to the peers that have not shown they
 *      have it, and sent whole again to peers that flood
 *   4. a peer that tells and does not send is asked last from then on, a validator's node
 *      or not; a message that is arriving is waited for and not fetched twice, within bounds
 *   5. a decided block is told of, and handed out, only by a node whose own chain has it,
 *      and then in that node's own copy: a bad copy under a good block's name goes nowhere
 *   6. seven validators, every node linked to every other: a block costs a fraction of what
 *      it costs when everything is flooded, no node gets a vote twice, blocks come as fast
 *   7. part of the network floods as older releases do, part tells: one chain, all signing
 *   8. a ring (every node linked to two): votes cross it by telling and asking
 *   9. a node in the ring that tells and never sends: the others get the message elsewhere
 *  10. a node without stake follows the chain, gets each block once
 *  11. a chain that stands still: votes sent again are not fetched again by those that have them
 *  12. a validator that is stopped and started again signs again
 *  13. (with --old <app folder of an older release>) validators running that release's own
 *      code beside validators of this one: one chain, all signing; then each is stopped and
 *      started on this release, one after the other, as an upgrade goes; then one is put
 *      back on the older release
 *
 * Run: npm run test:gossip        (--only 6,8 runs those parts)
 *      node scripts/gossiptest.js --old ../umbra-1.7.2/app
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const nodeCrypto = require('crypto');
const C = require('../src/core/crypto');
const { UmbraEngine } = require('../src/core/engine');
const { Chain } = require('../src/core/chain');
const { Keystore } = require('../src/core/wallet');
const P2P = require('../src/p2p/node');
const { consId, blockId, blockHeightOf } = require('../src/network/gossip-ids');

const oldAt = process.argv.indexOf('--old');
const OLD_APP = oldAt > 0 ? path.resolve(process.argv[oldAt + 1]) : null;
let OLD = null; // the older release's own modules

const PASS = 'gossip test passphrase';
let BASE = 29440 + Math.floor(Math.random() * 300);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-gossip-'));
const only = (() => {
  const i = process.argv.indexOf('--only');
  return i < 0
    ? null
    : new Set(
        String(process.argv[i + 1])
          .split(',')
          .map(Number),
      );
})();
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

// ---- what goes over the links, by kind (the frame's plaintext says what it is) ----
const sent = new Map(); // kind -> { frames, bytes }
const toFlooders = { gh: 0, gw: 0 }; // tellings sent to a peer that does not understand them
const fromOld = { gh: 0, gw: 0 }; // tellings sent by a node of the older release (it knows none)
function countFrames(PeerClass, old) {
  const realSend = PeerClass.prototype._sendEncrypted;
  PeerClass.prototype._sendEncrypted = function (kind, ...pts) {
    const before = this.bytesOut;
    const r = realSend.call(this, kind, ...pts);
    const wire = this.bytesOut - before;
    if (wire > 0 && kind === null) {
      const head = pts[0].subarray(0, 90).toString('latin1');
      const g = /^\{"t":"gossip","d":\{"kind":"([a-z0-9-]+)"/.exec(head);
      const t = g ? 'gossip ' + g[1] : (/^\{"t":"([a-z0-9-]+)"/.exec(head) || [0, '?'])[1];
      const e = sent.get(t) || { frames: 0, bytes: 0 };
      e.frames++;
      e.bytes += wire;
      sent.set(t, e);
      if (t === 'gh' || t === 'gw') {
        if (old) fromOld[t]++;
        else if (!this.caps.has('lazy1')) toFlooders[t]++;
      }
    }
    return r;
  };
}
countFrames(P2P.Peer, false);

const FAST = { propose: 1500, prevote: 700, precommit: 700, delta: 300 };

/**
 * A network of `count` validators. opts(i): what node i gets in its network settings.
 * ring: every node keeps links to its two neighbours only. extra: nodes without stake.
 */
async function network(
  name,
  count,
  { opts = () => ({}), ring = false, blockMs = 500, extra = 0, engineOf = () => UmbraEngine } = {},
) {
  const base = BASE;
  BASE += count + extra + 5;
  const dir = path.join(root, name);
  const ops = [];
  for (let i = 0; i < count + extra; i++) {
    const d = path.join(dir, 'v' + i);
    const ks = new Keystore(d);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir: d, address: kp.address, pubKey: rec.publicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-gossip-' + name,
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.slice(0, count).map((o) => ({ address: o.address, pubKey: o.pubKey })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20 },
  });
  const port = (i) => base + i;
  const neighbours = (i) => (ring && i < count ? [port((i + count - 1) % count), port((i + 1) % count)] : null);
  const nodes = [];
  const start = async (i, Engine = engineOf(i)) => {
    const nb = neighbours(i);
    const seeds =
      i >= count
        ? [0, 1, 2].map((j) => `127.0.0.1:${port(j)}`) // a node without stake: linked to three validators
        : nb
          ? nb.map((p) => `127.0.0.1:${p}`)
          : ops.map((_, j) => `127.0.0.1:${port(j)}`).filter((_, j) => j !== i && j < count);
    const e = new Engine(ops[i].dir, {
      mode: 'network',
      blockMs,
      network: {
        genesis,
        port: port(i),
        host: '127.0.0.1',
        seeds,
        timeouts: FAST,
        blockMs,
        cover: 'off',
        ...(nb ? { maxPeers: 2 } : i >= count ? { maxPeers: 3 } : {}),
        ...opts(i),
      },
    });
    await e.init();
    e.unlock(PASS);
    if (nb || i >= count) {
      // (a link from this machine is always let in, so the test itself keeps the shape)
      const allowed = new Set(nb || [0, 1, 2].map(port));
      const others = ring ? new Set() : new Set(ops.map((_, j) => port(j)).filter((_, j) => j >= count));
      e.p2p.on('peer', (p) => {
        if (!allowed.has(p.listenPort) && !others.has(p.listenPort)) p.close('not a neighbour in this test');
      });
    }
    nodes[i] = e;
    return e;
  };
  for (let i = 0; i < count + extra; i++) await start(i);
  const vals = () => nodes.slice(0, count).filter((e) => e && e.running);
  const net = {
    name,
    nodes,
    ops,
    count,
    start,
    vals,
    height: () => Math.max(...vals().map((e) => e.chain.height)),
    lowest: () => Math.min(...vals().map((e) => e.chain.height)),
    async stop() {
      for (const e of nodes)
        if (e && e.running) {
          try {
            await e.stop();
          } catch (_) {
            /* stopping */
          }
        }
    },
    /** Run `blocks` blocks and report what they cost. */
    async measure(blocks) {
      const h0 = net.height();
      await waitFor(() => net.lowest() >= h0 + 1, 60000, `${name}: a block boundary`);
      const from = net.lowest();
      sent.clear();
      const t0 = Date.now();
      const out0 = nodes.map((e) => e.p2p.byteTotals().bytesOut);
      const dup0 = nodes.map((e) => e.p2p.dupIn || 0);
      const lz0 = nodes.map((e) => ({ ...e.p2p.lazyStats }));
      await waitFor(() => net.lowest() >= from + blocks, blocks * blockMs * 8 + 60000, `${name}: ${blocks} blocks`);
      const to = net.lowest();
      const secs = (Date.now() - t0) / 1000;
      const out = nodes.map((e, i) => e.p2p.byteTotals().bytesOut - out0[i]);
      const lz = (k) => nodes.reduce((a, e, i) => a + ((e.p2p.lazyStats || {})[k] || 0) - (lz0[i][k] || 0), 0);
      return {
        blocks: to - from,
        from,
        to,
        perBlock: secs / (to - from),
        bytesPerNodeBlock: out.reduce((a, b) => a + b, 0) / nodes.length / (to - from),
        dups: nodes.map((e, i) => (e.p2p.dupIn || 0) - dup0[i]),
        told: lz('told'),
        asked: lz('asked'),
        served: lz('served'),
        again: lz('again'),
        byKind: new Map([...sent.entries()].map(([k, v]) => [k, { ...v }])),
      };
    },
    /** Every node has the same blocks, and each block's certificate holds more than 2/3 of the stake. */
    sameChain(from, to) {
      for (let h = from; h <= to; h++) {
        const b = vals()[0].chain.getBlock(h);
        for (const e of vals()) assert.strictEqual(e.chain.getBlock(h).hash, b.hash, `${name}: block ${h} differs`);
        assert.ok(b.commit.sigs.length * 3 > vals().length * 2, `${name}: block ${h} lacks signatures`);
      }
    },
  };
  await waitFor(
    () => nodes.every((e) => e.p2p.peers.size >= (ring ? 2 : Math.min(3, count - 1))),
    60000,
    `${name}: links`,
  );
  if (!ring)
    await waitFor(
      () => vals().every((e) => e.p2p.peers.size >= count - 1),
      60000,
      `${name}: every node linked to every other`,
    );
  await waitFor(() => net.lowest() >= 2, 120000, `${name}: the first blocks`);
  return net;
}
const kb = (x) => `${(x / 1024).toFixed(0)} KB`;

/** A node with no links of its own, and stand-ins for links that record what they are sent. */
function bench() {
  const k = C.provider().dsa.keygen();
  const kp = { address: C.addressFromPub(k.publicKey), publicKey: k.publicKey, secretKey: k.secretKey };
  const node = new P2P.P2PNode({ chainId: 'x', genesisHash: 'y', identity: kp, listen: false });
  const peer = (caps = ['lazy1']) => {
    const p = {
      id: 'umb1' + nodeCrypto.randomBytes(20).toString('hex'),
      caps: new Set(caps),
      closed: false,
      ready: true,
      have: 0, // (bytes here of the frame that is arriving, and its length: none)
      need: -1,
      lazyKnows: new Set(),
      lazyTold: new Set(),
      lazySent: new Set(),
      lazyMiss: 0,
      lazyMissAt: 0,
      lazyOut: null,
      lazyTimer: null,
      got: [], // what this node sent it: ['gh' | 'gw', d] or ['frame', bytes]
      heavyOk: () => true,
      close() {},
    };
    // (the link's own code, with its bounds)
    for (const m of ['_knows', '_tell', '_tellNow', '_misses', '_missed']) p[m] = P2P.Peer.prototype[m];
    p.send = (t, d) => p.got.push([t, d]);
    p.sendPlain = (pt) => p.got.push(['frame', pt]);
    p.told = () => p.got.filter((x) => x[0] === 'gh').flatMap((x) => x[1].ids);
    p.asked = () => p.got.filter((x) => x[0] === 'gw').flatMap((x) => x[1].ids);
    p.frames = () => p.got.filter((x) => x[0] === 'frame').map((x) => x[1]);
    node.peers.set(p.id, p);
    return p;
  };
  /** A frame of gossip as it comes off a link. */
  const arrive = (from, pt) => node._onMessage(from, JSON.parse(pt.toString('utf8')), pt);
  return { node, peer, arrive };
}
const consFrame = (body) => Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'cons', body } }));
const sha = (pt) => nodeCrypto.createHash('sha256').update(pt).digest('base64');

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);
  const run = (k) => !only || only.has(k);

  // ---------------------------------------------------------------------------------------
  if (run(1)) {
    const frame = (body) => Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'cons', body } }));
    const gidOf = (pt) => nodeCrypto.createHash('sha256').update(pt).digest('base64');
    const vote = {
      kind: 'vote',
      type: 'prevote',
      height: 7,
      round: 0,
      hash: 'ab'.repeat(32),
      validator: 'umb1' + '0'.repeat(40),
      sig: 'cd'.repeat(3309),
    };
    const a = frame(vote);
    const idA = consId(vote, a, gidOf(a));
    assert.strictEqual(idA, gidOf(a).slice(0, 22), 'a message has the ID of its bytes');
    for (const r of [0.123456789, 1e-7, 0, 0.9999999999999999, 5e-324]) {
      const again = { ...vote, resend: r };
      const b = frame(again);
      assert.notStrictEqual(gidOf(b), gidOf(a));
      assert.strictEqual(consId(again, b, gidOf(b)), idA, `sent again (${r}): the same ID`);
    }
    const other = { ...vote, hash: 'ef'.repeat(32) };
    assert.notStrictEqual(consId(other, frame(other), gidOf(frame(other))), idA, 'another vote: another ID');
    // the number is only left out where a message sent again has it: last, and nothing after it
    const early = { resend: 0.5, ...vote };
    assert.strictEqual(consId(early, frame(early), gidOf(frame(early))), gidOf(frame(early)).slice(0, 22));
    const junk = { ...vote, resend: 'x"}}}' };
    assert.strictEqual(consId(junk, frame(junk), gidOf(frame(junk))), gidOf(frame(junk)).slice(0, 22));
    const tail = { ...vote, resend: 0.5, more: 1 };
    assert.strictEqual(consId(tail, frame(tail), gidOf(frame(tail))), gidOf(frame(tail)).slice(0, 22));
    // two different messages cannot be given one ID by what is put where the number goes
    const forged = Buffer.from(a.toString('latin1').replace(/\}\}\}$/, ',"resend":1}}},"resend":2}}}'), 'latin1');
    assert.notStrictEqual(consId({ resend: 2 }, forged, gidOf(forged)), idA);
    assert.strictEqual(blockId({ height: 12, hash: 'ab'.repeat(32) }), '12:' + 'ab'.repeat(32));
    assert.strictEqual(blockHeightOf('12:' + 'ab'.repeat(32)), 12);
    for (const bad of [
      null,
      {},
      { height: -1, hash: 'ab'.repeat(32) },
      { height: 1.5, hash: 'ab'.repeat(32) },
      { height: 2, hash: 'AB'.repeat(32) },
      { height: 2, hash: 'ab' },
      { height: '2', hash: 'ab'.repeat(32) },
    ])
      assert.strictEqual(blockId(bad), null);
    ok(
      "IDs: a vote sent again has the vote's ID whatever the number; another vote, or bytes after the number, another ID; a block by height and hash",
    );
  }

  // ---------------------------------------------------------------------------------------
  if (run(2)) {
    const { node, peer } = bench();
    node.lazy.set('cons', { push: true });
    node.lazy.set('block', { push: false, id: blockId, has: () => false });
    const p = peer();
    const sentTo = p.got;
    const good = 'A'.repeat(22);
    for (const junk of [
      null,
      undefined,
      7,
      'x',
      [],
      {},
      { k: 'cons' },
      { k: 'cons', ids: 'x' },
      { k: 7, ids: [good] },
      { k: 'nope', ids: [good] },
      { k: 'cons', ids: new Array(401).fill(good) },
      { k: 'cons', ids: [], n: 'x' },
      { k: 'cons', ids: [], n: [1, 2, 3] },
    ]) {
      node._onHave(p, junk);
      node._onWant(p, junk);
    }
    assert.strictEqual(node.lazyWant.size, 0, 'junk starts no wait');
    node._onHave(p, {
      k: 'cons',
      ids: [null, 5, '', 'short', 'bad id with spaces........', 'x'.repeat(101), {}, good],
    });
    assert.deepStrictEqual([...node.lazyWant.keys()], [good], 'only a well-formed ID is waited for');
    // what a peer says of a message's size is taken only if it is a size, and matched to its ID
    for (const [i, n] of [
      [1, [7000]],
      [2, ['big']],
      [3, [-5]],
      [4, [1e12]],
      [5, [1.5]],
      [6, [7000, 8000]],
      [7, null],
    ].entries()) {
      const id = `size${String(i).padStart(18, '0')}`;
      node._onHave(p, n[1] === null ? { k: 'cons', ids: [id] } : { k: 'cons', ids: [id], n: n[1] });
      assert.strictEqual(node.lazyWant.get(id).size, i === 0 ? 7000 : 0, `a size of ${JSON.stringify(n[1])}`);
      clearTimeout(node.lazyWant.get(id).timer);
      node.lazyWant.delete(id);
    }
    // a peer that does not understand telling is not listened to on it
    const old = peer([]);
    node._onHave(old, { k: 'cons', ids: ['B'.repeat(22)] });
    assert.strictEqual(node.lazyWant.size, 1);
    // a flood of IDs: the node waits for a bounded number of messages
    for (let i = 0; i < 30; i++)
      node._onHave(p, {
        k: 'cons',
        ids: Array.from({ length: 400 }, (_, j) => `id${String(i * 400 + j).padStart(20, '0')}`),
      });
    assert.ok(node.lazyWant.size <= 8192, `waits are bounded (${node.lazyWant.size})`);
    assert.ok(p.lazyKnows.size <= 8192, 'and so is what is remembered for a link');
    // asked for a message: sent once to that peer, never for another kind, never what it does not have
    const pt = Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'cons', body: { n: 1 } } }));
    node._lazyKeep('cons', 'C'.repeat(22), pt);
    sentTo.length = 0;
    node._onWant(p, { k: 'cons', ids: ['C'.repeat(22), 'C'.repeat(22), 'D'.repeat(22)] });
    node._onWant(p, { k: 'cons', ids: ['C'.repeat(22)] });
    node._onWant(p, { k: 'block', ids: ['C'.repeat(22)] });
    assert.strictEqual(sentTo.filter((x) => x[0] === 'frame').length, 1, 'one copy to a peer that asks, however often');
    node._onWant(old, { k: 'cons', ids: ['C'.repeat(22)] });
    assert.strictEqual(old.frames().length, 0, 'and none to a peer that cannot have been told');
    // kept for a while and within a size
    const big = Buffer.alloc(8 * 1024 * 1024, 0x20);
    for (let i = 0; i < 20; i++) node._lazyKeep('cons', `big${String(i).padStart(19, '0')}`, big);
    assert.ok(
      node.lazyBytes <= 96 * 1024 * 1024 && node.lazyStore.size <= 13,
      `what is kept for others is bounded (${(node.lazyBytes / 1e6).toFixed(0)} MB)`,
    );
    node.stop();
    ok(
      'what a peer tells and asks is taken with care: junk and malformed IDs start nothing, waits and memory are bounded, a message is sent once to a peer that asks',
    );
  }

  // ---------------------------------------------------------------------------------------
  if (run(3)) {
    const { node, peer, arrive } = bench();
    node.lazy.set('cons', { push: true, id: consId });
    const from = peer(); // brings the vote
    const quiet = peer(); // is told, and never shows it has the vote
    const has = peer(); // has told this node of the vote itself
    const old = peer([]); // floods, as releases before 1.8.0 do
    const vote = { kind: 'vote', type: 'prevote', height: 9, round: 0, hash: 'ab'.repeat(32), sig: 'cd'.repeat(600) };
    const first = consFrame(vote);
    const id = consId(vote, first, sha(first));
    node._onHave(has, { k: 'cons', ids: [id] });
    arrive(from, first);
    await sleep(60);
    assert.deepStrictEqual(quiet.told(), [id], 'a peer is told of a vote that came');
    assert.ok(
      quiet.got.filter((x) => x[0] === 'gh').every((x) => x[1].n === undefined),
      'of a small message without its size',
    );
    assert.deepStrictEqual(has.told(), [], 'not one that has it');
    assert.deepStrictEqual(from.told(), [], 'nor the one that brought it');
    assert.strictEqual(old.frames().length, 1, 'a peer that floods is sent it whole');
    assert.strictEqual(node.lazyWant.size, 0, 'and the wait for it is over');
    // the same bytes once more: nothing (as ever)
    arrive(has, first);
    await sleep(60);
    assert.strictEqual(quiet.told().length + has.told().length, 1);
    assert.strictEqual(old.frames().length, 1);
    // its maker sends it again: other bytes, the same ID
    const second = consFrame({ ...vote, resend: 0.25 });
    assert.strictEqual(consId({ ...vote, resend: 0.25 }, second, sha(second)), id);
    arrive(from, second);
    arrive(from, second);
    await sleep(60);
    assert.deepStrictEqual(quiet.told(), [id, id], 'the peer that never showed it has the vote is told again, once');
    assert.deepStrictEqual(has.told(), [], 'the one that has it is not');
    assert.strictEqual(old.frames().length, 2, 'and a peer that floods is sent the copy whole, as before');
    assert.strictEqual(node.lazyStats.retold, 1);
    // it asks at last, gets the vote, and is not told a third time
    node._onWant(quiet, { k: 'cons', ids: [id] });
    assert.strictEqual(quiet.frames().length, 1, 'asked, it is sent the vote');
    const third = consFrame({ ...vote, resend: 0.5 });
    arrive(from, third);
    await sleep(60);
    assert.strictEqual(quiet.told().length, 2, 'and then it is told no more');
    // of a large message a peer is told the size too (it may be arriving from its maker)
    const bigBody = { kind: 'proposal', height: 9, block: 'x'.repeat(50_000) };
    const bigFrame = consFrame(bigBody);
    arrive(from, bigFrame);
    arrive(from, consFrame({ ...vote, height: 10 }));
    await sleep(60);
    const lastTold = quiet.got.filter((x) => x[0] === 'gh').pop()[1];
    assert.deepStrictEqual(
      lastTold.n,
      [bigFrame.length, 0],
      'a proposal with its size, a vote in the same telling without',
    );
    assert.strictEqual(lastTold.ids.length, 2);
    // many copies at once are one telling
    const quiet2 = peer();
    for (let i = 0; i < 50; i++) arrive(from, consFrame({ ...vote, resend: 0.6 + i / 1000 }));
    await sleep(60);
    assert.deepStrictEqual(quiet2.told(), [id], '50 copies within a moment: told once');
    node.stop();
    ok(
      'a vote that comes round again: told once more to a peer that was told and never showed it has it, not to peers that have it, sent whole to a peer that floods; 50 copies at once are one telling',
    );
  }

  // ---------------------------------------------------------------------------------------
  if (run(4)) {
    const { node, peer, arrive } = bench();
    node.lazy.set('cons', { push: true, id: consId });
    const liar = peer(); // a validator's node that tells and never sends
    const plain = peer(); // no validator's node; sends what it is asked for
    node.lazyPrefer = (p) => p === liar;
    const make = (i) => {
      const body = { kind: 'vote', n: i, sig: 'ef'.repeat(300) };
      const pt = consFrame(body);
      return { pt, id: consId(body, pt, sha(pt)) };
    };
    const msgs = Array.from({ length: 8 }, (_, i) => make(i));
    const byId = new Map(msgs.map((m) => [m.id, m]));
    // the one that keeps its word answers as soon as it is asked
    plain.send = (t, d) => {
      plain.got.push([t, d]);
      if (t === 'gw') for (const id of d.ids) setTimeout(() => arrive(plain, byId.get(id).pt), 5);
    };
    const tellBoth = (m) => {
      node._onHave(liar, { k: 'cons', ids: [m.id] });
      node._onHave(plain, { k: 'cons', ids: [m.id] });
    };
    // the first message: both are equal, the validator's node is asked first and sends nothing
    let t0 = Date.now();
    tellBoth(msgs[0]);
    await waitFor(() => node.lazyHave.has(msgs[0].id), 3000, 'the first message');
    const firstMs = Date.now() - t0;
    assert.deepStrictEqual(liar.asked(), [msgs[0].id], 'the validator node was asked first');
    assert.deepStrictEqual(plain.asked(), [msgs[0].id], 'then the other, which sent it');
    assert.ok(firstMs >= 400, `that cost a wait (${firstMs} ms)`);
    assert.ok(liar.lazyMiss >= 1.9 && plain.lazyMiss === 0 && node.lazyStats.missed === 1, 'and is counted against it');
    // from then on the one that keeps its word is asked first, validator's node or not
    t0 = Date.now();
    for (const m of msgs.slice(1)) tellBoth(m);
    await waitFor(() => msgs.every((m) => node.lazyHave.has(m.id)), 3000, 'the other messages');
    const restMs = Date.now() - t0;
    assert.strictEqual(
      liar.asked().length,
      1,
      'the one that broke its word is not asked again while another has the message',
    );
    assert.strictEqual(plain.asked().length, 8);
    assert.ok(restMs < 350, `seven messages without a wait (${restMs} ms)`);
    assert.strictEqual(node.lazyWant.size, 0);
    // what is counted against a peer halves every minute, and is taken back as it sends
    const now = Date.now();
    assert.ok(liar._misses(now + 60_000) < liar.lazyMiss + 0.01 && liar._misses(now + 60_000) <= 1.01);
    assert.strictEqual(liar._misses(now + 600_000), 0, 'after ten minutes nothing is left of it');
    plain._missed(2);
    const late = make(100);
    byId.set(late.id, late);
    node._onHave(plain, { k: 'cons', ids: [late.id] });
    await waitFor(() => node.lazyHave.has(late.id), 3000, 'one more message');
    assert.ok(plain.lazyMiss <= 1.01, 'sending what it is asked for takes it back');
    // a message still arriving from the peer asked, and half here, is waited for
    const slow = peer();
    const other = peer();
    const bigMsg = make(200);
    byId.set(bigMsg.id, bigMsg);
    node.lazyPrefer = (p) => p === slow;
    plain.closed = true;
    liar.closed = true;
    node._onHave(slow, { k: 'cons', ids: [bigMsg.id] });
    node._onHave(other, { k: 'cons', ids: [bigMsg.id] });
    await waitFor(() => slow.asked().length === 1, 1000, 'the slow peer to be asked');
    slow.need = 150_000; // (a frame from it is two thirds here)
    slow.have = 100_000;
    await sleep(650);
    assert.strictEqual(other.asked().length, 0, 'while its frame is arriving nobody else is asked');
    assert.strictEqual(slow.lazyMiss, 0);
    slow.need = -1;
    slow.have = 0;
    arrive(slow, bigMsg.pt);
    assert.ok(node.lazyHave.has(bigMsg.id) && node.lazyWant.size === 0);
    // but not for long: a frame that never ends is given up after two waits
    const never = make(300);
    node._onHave(slow, { k: 'cons', ids: [never.id] });
    node._onHave(other, { k: 'cons', ids: [never.id] });
    await waitFor(() => slow.asked().length === 2, 1000, 'the slow peer to be asked again');
    const askedAt = Date.now();
    slow.need = 150_000;
    slow.have = 100_000;
    await waitFor(() => other.asked().length === 1, 6000, 'the other peer to be asked in the end');
    const heldFor = Date.now() - askedAt;
    assert.ok(heldFor >= 1000 && heldFor < 1700, `after three waits in all (${heldFor} ms)`);
    assert.ok(slow.lazyMiss >= 1.9, 'and that is counted against the slow one');
    // nor at all for a frame that has hardly begun
    const begun = make(400);
    slow.lazyMiss = 0;
    slow.have = 10_000;
    node._onHave(slow, { k: 'cons', ids: [begun.id] });
    node._onHave(other, { k: 'cons', ids: [begun.id] });
    await waitFor(() => slow.asked().length === 3, 1000, 'the slow peer to be asked a third time');
    const t1 = Date.now();
    await waitFor(() => other.asked().length === 2, 3000, 'the other peer to be asked');
    assert.ok(Date.now() - t1 < 700, 'a frame of which a fifteenth is here is not waited for');
    slow.need = -1;
    slow.have = 0;

    // a large message that is on its way from its maker is not fetched a second time
    const maker = peer(); // sends the proposal whole, over a slow line
    const near = peer(); // has it already and tells of it
    const proposal = (i) => {
      const body = { kind: 'proposal', n: i, block: 'x'.repeat(200_000) };
      const pt = consFrame(body);
      return { pt, id: consId(body, pt, sha(pt)) };
    };
    const p1 = proposal(1);
    maker.need = p1.pt.length + 16; // (the frame is the message and its tag)
    maker.have = Math.round(maker.need * 0.6);
    node._onHave(near, { k: 'cons', ids: [p1.id], n: [p1.pt.length] });
    await sleep(500);
    assert.strictEqual(near.asked().length, 0, 'a proposal that is arriving from its maker is not asked for elsewhere');
    maker.need = -1;
    maker.have = 0;
    arrive(maker, p1.pt);
    assert.ok(node.lazyHave.has(p1.id) && !node.lazyWant.has(p1.id));
    await sleep(500);
    assert.strictEqual(near.asked().length, 0, 'nor afterwards');
    // on a disguised link the frame is padded to the next 16 KB: still known for what it is
    const p2 = proposal(2);
    maker.need = Math.ceil((p2.pt.length + 5) / 16384) * 16384 + 16;
    maker.have = maker.need - 1000;
    node._onHave(near, { k: 'cons', ids: [p2.id], n: [p2.pt.length] });
    await sleep(350);
    assert.strictEqual(near.asked().length, 0);
    maker.need = -1;
    maker.have = 0;
    arrive(maker, p2.pt);
    assert.ok(!node.lazyWant.has(p2.id));
    // a frame of another size, one that has hardly begun, or no size told: asked for at once
    const p3 = proposal(3);
    maker.need = 40_000;
    maker.have = 39_000;
    node._onHave(near, { k: 'cons', ids: [p3.id], n: [p3.pt.length] });
    await waitFor(
      () => near.asked().includes(p3.id),
      400,
      'a proposal to be asked for when the frame arriving is of another size',
    );
    const p4 = proposal(4);
    maker.need = p4.pt.length + 16;
    maker.have = 20_000;
    node._onHave(near, { k: 'cons', ids: [p4.id], n: [p4.pt.length] });
    await waitFor(
      () => near.asked().includes(p4.id),
      400,
      'a proposal to be asked for when its frame has hardly begun',
    );
    const p5 = proposal(5);
    maker.need = p5.pt.length + 16;
    maker.have = maker.need - 1000;
    node._onHave(near, { k: 'cons', ids: [p5.id] });
    await waitFor(() => near.asked().includes(p5.id), 400, 'a message of unknown size to be asked for');
    // and a frame that never ends holds a node up for two waits, no more
    const p6 = proposal(6);
    maker.need = p6.pt.length + 16;
    maker.have = maker.need - 1000;
    const toldAt = Date.now();
    node._onHave(near, { k: 'cons', ids: [p6.id], n: [p6.pt.length] });
    await waitFor(() => near.asked().includes(p6.id), 3000, 'the proposal to be asked for when its frame did not end');
    const waited = Date.now() - toldAt;
    assert.ok(waited >= 800 && waited < 1500, `it is asked for after two waits (${waited} ms)`);
    maker.need = -1;
    maker.have = 0;
    node.stop();
    ok(
      `a peer that tells and does not send: asked first once (a validator's node, ${firstMs} ms lost), then last: the next seven messages came in ${restMs} ms from the peer that keeps its word; a message that is arriving and half here is waited for (a large one also when it comes from its maker and another peer tells of it), a frame that never ends for ${heldFor} ms and no longer`,
    );
  }

  // ---------------------------------------------------------------------------------------
  if (run(5)) {
    const { node, peer, arrive } = bench();
    const taken = new Set(); // what this node's chain has
    node.lazy.set('block', { push: false, id: blockId, has: (id) => taken.has(id) });
    const from = peer(); // brings a copy
    const told = peer(); // is told of blocks
    const old = peer([]); // floods
    const blockFrame = (body) => Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'block', body } }));
    const hash = 'ab'.repeat(32);
    const id = '7:' + hash;
    // a copy arrives that is no block at all, under the name of block 7
    const bad = blockFrame({ height: 7, hash, txIds: ['junk'], commit: { sigs: [] } });
    arrive(from, bad);
    await sleep(60);
    assert.deepStrictEqual(told.told(), [], 'a copy that is passing through is not told of');
    assert.strictEqual(node.lazyStore.size, 0, 'nor kept');
    assert.strictEqual(
      old.frames().length,
      1,
      'a peer that floods is sent it as before (it checks it itself, as ever)',
    );
    node._onWant(told, { k: 'block', ids: [id] });
    assert.strictEqual(told.frames().length, 0, 'asked for the block, the node has nothing to give');
    // the node is told of the block by another peer and asks; the wait is over only when the chain has it
    node._onHave(told, { k: 'block', ids: [id] });
    assert.strictEqual(node.lazyWant.size, 1, 'it still wants the block');
    // its chain takes the block (from a good copy, or by deciding it): now it offers its own copy
    taken.add(id);
    const own = { height: 7, hash, txIds: [], commit: { sigs: ['mine'] } };
    node.offer('block', own);
    await sleep(60);
    const third = peer();
    assert.deepStrictEqual(told.told(), [], 'the peer that told of the block is not told');
    node.offer('block', own);
    await sleep(60);
    assert.deepStrictEqual(third.told(), [id], 'a peer is told once the chain has the block');
    assert.strictEqual(old.frames().length, 1, 'an offer sends nothing to a peer that floods');
    node._onWant(third, { k: 'block', ids: [id] });
    assert.strictEqual(third.frames().length, 1);
    assert.ok(
      third.frames()[0].equals(blockFrame(own)),
      "what it hands out is its own copy, not the one that came under the block's name",
    );
    // and a bad copy that comes afterwards changes nothing
    arrive(from, blockFrame({ height: 7, hash, txIds: ['other junk'] }));
    assert.ok(node.lazyStore.get(id).pt.equals(blockFrame(own)));
    // a node that floods (--flood-gossip) offers nothing
    const flood = bench();
    flood.node.lazyOn = false;
    flood.node.lazy.set('block', { push: false, id: blockId, has: () => true });
    const fp = flood.peer();
    flood.node.offer('block', own);
    await sleep(60);
    assert.ok(fp.got.length === 0 && flood.node.lazyStore.size === 0);
    node.stop();
    flood.node.stop();
    ok(
      "a decided block: a copy passing through is neither kept nor told of (peers that flood get it as before); once the node's chain has the block it tells the peers that lack it and hands out its own copy; a bad copy under the block's name is never handed on",
    );
  }

  // ---------------------------------------------------------------------------------------
  let lazyCost = null;
  if (run(6)) {
    const flood = await network('flood', 7, { opts: () => ({ floodGossip: true }) });
    const f = await flood.measure(12);
    flood.sameChain(f.from + 1, f.to);
    await flood.stop();
    const lazy = await network('lazy', 7);
    const l = await lazy.measure(12);
    lazy.sameChain(l.from + 1, l.to);
    lazyCost = l;
    const votes = (m) => (m.byKind.get('gossip cons') || { frames: 0 }).frames / m.blocks / 7;
    assert.ok(f.told === 0 && f.asked === 0 && !f.byKind.has('gh'), 'nodes told to flood tell nothing');
    assert.ok(
      l.bytesPerNodeBlock * 4 < f.bytesPerNodeBlock,
      `a block costs less than a quarter (${kb(l.bytesPerNodeBlock)} against ${kb(f.bytesPerNodeBlock)})`,
    );
    const dups = l.dups.reduce((a, b) => a + b, 0);
    assert.ok(
      dups <= l.blocks * 7,
      `hardly a frame arrives twice (${dups} in ${l.blocks} blocks; flooding: ${f.dups.reduce((a, b) => a + b, 0)})`,
    );
    assert.ok(
      !l.byKind.has('gossip block') || l.byKind.get('gossip block').frames <= l.blocks,
      'validators that decide a block themselves are not sent it',
    );
    assert.ok(l.asked <= l.blocks * 7, `and hardly anything has to be asked for (${l.asked})`);
    assert.ok(
      l.perBlock < f.perBlock * 1.25 + 0.1,
      `blocks come as fast (${l.perBlock.toFixed(2)} s against ${f.perBlock.toFixed(2)} s)`,
    );
    ok(
      `7 validators, all linked: a block costs each node ${kb(l.bytesPerNodeBlock)} instead of ${kb(f.bytesPerNodeBlock)} (${(f.bytesPerNodeBlock / l.bytesPerNodeBlock).toFixed(1)} times less), ` +
        `${votes(l).toFixed(0)} vote and proposal frames sent per node instead of ${votes(f).toFixed(0)}, ${dups} frames arrived twice instead of ${f.dups.reduce((a, b) => a + b, 0)}, a block every ${l.perBlock.toFixed(2)} s as before (${f.perBlock.toFixed(2)} s)`,
    );
    await lazy.stop();
  }

  // ---------------------------------------------------------------------------------------
  if (run(7)) {
    toFlooders.gh = toFlooders.gw = 0;
    const mixed = await network('mixed', 7, { opts: (i) => (i % 2 ? { floodGossip: true } : {}) });
    const m = await mixed.measure(12);
    mixed.sameChain(m.from + 1, m.to);
    const signers = new Set();
    for (let h = m.from + 1; h <= m.to; h++)
      for (const s of mixed.nodes[0].chain.getBlock(h).commit.sigs) signers.add(s.v);
    assert.strictEqual(signers.size, 7, 'validators of both kinds sign');
    assert.ok(mixed.nodes.every((e, i) => e.p2p.caps.includes('lazy1') === !(i % 2)));
    assert.strictEqual(toFlooders.gh + toFlooders.gw, 0, 'a node that floods is never told or asked');
    assert.ok(m.told > 0, 'the others tell each other');
    if (lazyCost)
      assert.ok(m.bytesPerNodeBlock > lazyCost.bytesPerNodeBlock, 'and it costs more than a network that all tells');
    ok(
      `3 validators that flood as older releases do and 4 that tell: one chain, ${m.blocks} blocks signed by all 7, a block every ${m.perBlock.toFixed(2)} s, ${kb(m.bytesPerNodeBlock)} per node and block`,
    );
    await mixed.stop();
  }

  // ---------------------------------------------------------------------------------------
  if (run(8)) {
    const ring = await network('ring', 8, { ring: true, blockMs: 1000 });
    assert.ok(
      ring.nodes.every((e) => e.p2p.peers.size === 2),
      'every node has two links',
    );
    const r = await ring.measure(10);
    ring.sameChain(r.from + 1, r.to);
    assert.ok(
      r.asked > r.blocks * 8 && r.served > r.blocks * 8,
      `votes cross the ring by being asked for (${r.asked} asked, ${r.served} sent)`,
    );
    assert.ok(r.perBlock < 3, `blocks still come (${r.perBlock.toFixed(2)} s each at 1 s)`);
    const rounds = [];
    for (let h = r.from + 1; h <= r.to; h++) rounds.push(ring.nodes[0].chain.getBlock(h).commit.round || 0);
    ok(
      `a ring of 8 (two links each, up to four hops): a block every ${r.perBlock.toFixed(2)} s at 1 s, ${rounds.filter((x) => x > 0).length} of ${r.blocks} needed a second round, ${r.asked} messages asked for and ${r.served} sent, ${kb(r.bytesPerNodeBlock)} per node and block`,
    );

    // -------------------------------------------------------------------------------------
    if (run(9)) {
      // node 3 goes on telling what it has and sends nothing it is asked for
      ring.nodes[3].p2p._onWant = () => {};
      const before = ring.lowest();
      const again0 = ring.nodes.reduce((a, e) => a + e.p2p.lazyStats.again, 0);
      await waitFor(() => ring.lowest() >= before + 8, 120000, 'blocks with a node that never sends');
      const again = ring.nodes.reduce((a, e) => a + e.p2p.lazyStats.again, 0) - again0;
      ring.sameChain(before + 1, before + 8);
      const signers = new Set();
      for (let h = before + 1; h <= before + 8; h++)
        for (const s of ring.nodes[0].chain.getBlock(h).commit.sigs) signers.add(s.v);
      assert.ok(again > 0, 'its neighbours asked someone else');
      assert.ok(signers.size >= 6, `the validators beside it still sign (${signers.size} of 8 signed)`);
      ok(
        `a node in the ring that tells and never sends: 8 more blocks, its neighbours asked the next peer ${again} times, ${signers.size} of 8 validators in the certificates`,
      );
    }
    await ring.stop();
  }

  // ---------------------------------------------------------------------------------------
  if (run(10)) {
    const net = await network('follower', 5, { extra: 1 });
    const f = net.nodes[5];
    await waitFor(
      () => f.chain.height >= net.height() - 1 && f.chain.height >= 3,
      60000,
      'the node without stake to follow',
    );
    const h0 = f.chain.height;
    const d0 = f.p2p.dupIn;
    sent.clear();
    await waitFor(() => f.chain.height >= h0 + 10, 60000, '10 more blocks on the node without stake');
    assert.ok(net.height() - f.chain.height <= 1, 'it keeps up');
    for (let h = h0 + 1; h <= h0 + 10; h++)
      assert.strictEqual(f.chain.getBlock(h).hash, net.nodes[0].chain.getBlock(h).hash);
    const dups = f.p2p.dupIn - d0;
    const blocksSent = (sent.get('gossip block') || { frames: 0 }).frames;
    assert.ok(dups <= 20, `hardly a frame reaches it twice (${dups})`);
    // (it is told of the votes, asks for those it lacks and decides each block from them as the
    // validators do: so the decided block itself rarely has to be sent to it)
    assert.ok(blocksSent <= 25, `decided blocks are not sent round as well (${blocksSent} for 10 blocks)`);
    assert.ok(f.p2p.lazyStats.asked > 0, 'it asked for votes of validators it is not linked to');
    ok(
      `a node without stake, linked to three of five validators: it follows the chain block for block, asked for the votes it was only told of (${f.p2p.lazyStats.asked}), ${dups} frames reached it twice in 10 blocks, ${blocksSent} decided blocks had to be sent in the whole network`,
    );
    await net.stop();
  }

  // ---------------------------------------------------------------------------------------
  if (run(11) || run(12)) {
    const net = await network('stall', 4, { blockMs: 500 });
    if (run(11)) {
      // two of four stop: the other two cannot decide, and send their votes again and again
      await net.nodes[2].stop();
      await net.nodes[3].stop();
      await sleep(1500);
      const h = net.vals().map((e) => e.chain.height);
      const served0 = net.vals().reduce((a, e) => a + e.p2p.lazyStats.served, 0);
      sent.clear();
      await sleep(9000);
      assert.deepStrictEqual(
        net.vals().map((e) => e.chain.height),
        h,
        'the chain stands still',
      );
      const cons = sent.get('gossip cons') || { frames: 0, bytes: 0 };
      const served = net.vals().reduce((a, e) => a + e.p2p.lazyStats.served, 0) - served0;
      assert.ok(cons.frames >= 2, `votes are sent again while it stands (${cons.frames} frames)`);
      assert.strictEqual(served, 0, 'and nobody fetches a copy of a vote it has');
      // back: the chain goes on
      await net.start(2);
      await net.start(3);
      await waitFor(() => net.lowest() >= Math.max(...h) + 3, 90000, 'blocks after the two came back');
      ok(
        `a chain that stands still (2 of 4 stopped, 9 s): the two left sent their votes again ${cons.frames} times, ${kb(cons.bytes)} in all, and nothing was fetched a second time; with the two back the chain went on`,
      );
    }
    if (run(12)) {
      const who = net.nodes[1];
      const addr = who.wallet.address;
      await who.stop();
      const h = net.height();
      await waitFor(() => net.height() >= h + 4, 60000, 'blocks without the stopped validator');
      await net.start(1);
      const back = net.height();
      await waitFor(
        () => {
          const top = net.nodes[0].chain.height;
          for (let x = back + 1; x <= top; x++)
            if (net.nodes[0].chain.getBlock(x).commit.sigs.some((s) => s.v === addr)) return true;
          return false;
        },
        90000,
        'a block signed by the validator that came back',
      );
      await waitFor(() => net.nodes[1].chain.height >= net.height() - 1, 30000, 'it to be level with the others');
      ok('a validator that is stopped and started again catches up and signs again');
    }
    await net.stop();
  }

  // ---------------------------------------------------------------------------------------
  if (OLD_APP && run(13)) {
    OLD = {
      name: 'release ' + JSON.parse(fs.readFileSync(path.join(OLD_APP, 'package.json'), 'utf8')).version,
      C: require(path.join(OLD_APP, 'src/core/crypto')),
      UmbraEngine: require(path.join(OLD_APP, 'src/core/engine')).UmbraEngine,
      P2P: require(path.join(OLD_APP, 'src/p2p/node')),
    };
    await OLD.C.init();
    assert.ok(
      !(OLD.P2P.DEFAULT_CAPS || OLD.P2P.CAPS || []).includes('lazy1'),
      `${OLD.name} does not know telling (or this test shows nothing)`,
    );
    countFrames(OLD.P2P.Peer, true);
    toFlooders.gh = toFlooders.gw = 0;
    const isOld = [true, true, true, false, false, false];
    const net = await network('versions', 6, { engineOf: (i) => (isOld[i] ? OLD.UmbraEngine : UmbraEngine) });
    const signedBy = (from, to) => {
      const who = new Set();
      for (let h = from; h <= to; h++) for (const sg of net.vals()[0].chain.getBlock(h).commit.sigs) who.add(sg.v);
      return who;
    };
    const stage = async (what, blocks) => {
      const m = await net.measure(blocks);
      net.sameChain(m.from + 1, m.to);
      assert.strictEqual(signedBy(m.from + 1, m.to).size, 6, `${what}: all six validators sign`);
      assert.ok(m.perBlock < 1.5, `${what}: blocks come (${m.perBlock.toFixed(2)} s each at 0.5 s)`);
      return m;
    };
    /** Stop validator i and start it on the other release, on the folder it had. */
    const change = async (i, Engine, old) => {
      await net.nodes[i].stop();
      await sleep(400);
      isOld[i] = old;
      await net.start(i, Engine);
      const addr = net.ops[i].address;
      const back = net.height();
      await waitFor(
        () => {
          const top = net.vals()[0].chain.height;
          for (let h = back + 1; h <= top; h++)
            if (
              net
                .vals()[0]
                .chain.getBlock(h)
                .commit.sigs.some((sg) => sg.v === addr)
            )
              return true;
          return false;
        },
        90000,
        `validator ${i} to sign again on the ${old ? 'older' : 'new'} release`,
      );
      await waitFor(() => net.vals().every((e) => e.p2p.peers.size >= 5), 60000, 'all links again');
    };
    const costs = [];
    costs.push(await stage('three old, three new', 10));
    assert.ok(net.nodes.every((e, i) => e.p2p.caps.includes('lazy1') === !isOld[i]));
    for (let i = 0; i < 3; i++) {
      await change(i, UmbraEngine, false);
      costs.push(await stage(`${2 - i} old, ${4 + i} new`, 6));
    }
    assert.strictEqual(toFlooders.gh + toFlooders.gw, 0, 'a node of the older release is never told or asked');
    assert.strictEqual(fromOld.gh + fromOld.gw, 0);
    const kbs = costs.map((m) => m.bytesPerNodeBlock);
    // (how much a mixed network costs depends on the older release and on the moment: an old
    // node floods, and since 1.7.1 a node sends its votes again to a validator that connects.
    // What must hold: with all six on this release it is a fraction of any mix.)
    assert.ok(
      kbs[3] * 2 < Math.min(kbs[0], kbs[1], kbs[2]),
      `with all six on this release a block costs a fraction of what it costs in any mix (${kbs.map(kb).join(', ')})`,
    );
    const dupsAll = costs[3].dups.reduce((a, b) => a + b, 0);
    assert.ok(dupsAll <= costs[3].blocks * 6, `then hardly a frame arrives twice (${dupsAll})`);
    // and back: a validator put back on the older release, on the same folder
    await change(4, OLD.UmbraEngine, true);
    const backCost = await stage('one put back on the older release', 6);
    assert.ok(!net.nodes[4].p2p.caps.includes('lazy1'));
    assert.strictEqual(toFlooders.gh + toFlooders.gw + fromOld.gh + fromOld.gw, 0);
    ok(
      `${OLD.name} and this release as validators of one network (real code of both): one chain, all six signing at every step. ` +
        `Per node and block: ${kb(kbs[0])} with three on each, then ${kb(kbs[1])}, ${kb(kbs[2])} and ${kb(kbs[3])} as the three old ones were stopped and started on this release one after the other; ` +
        `${kb(backCost.bytesPerNodeBlock)} with one put back on ${OLD.name}. No node of the older release was told or asked anything`,
    );
    await net.stop();
  }

  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} gossip checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e && e.stack ? e.stack : e);
  process.exit(1);
});
