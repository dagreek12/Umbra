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
 *  14. a node behind one link is handed every vote it was told of, however many at once
 *  15. packed frames (pack1): votes, proposals and traffic reports go out as a fraction of their
 *      text and come out byte for byte; a frame that copies from a message the taker lacks is
 *      asked for whole; peers that did not ask for packed frames get none; bounds
 *  16. telling held back: one end of a link names a message first, the other only if it was
 *      not named meanwhile; a peer that depends on a node's telling is told at once
 *  17. the same on real links
 *  18. what the engine takes as copies, on real validators: the proposal the round's proposer
 *      signed, to the byte, and nothing made from it or from true signatures by anyone else
 *  13. (with --old <app folder of an older release>) validators running that release's own
 *      code beside validators of this one: one chain, all signing; then each is stopped and
 *      started on this release, one after the other, as an upgrade goes; then one is put
 *      back on the older release. (1.7.2 floods; 1.8.0 tells and takes nothing packed.)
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
const packedOut = { frames: 0, toOthers: 0 }; // packed frames sent; and to a peer that did not say it takes them
const fromOld = { gh: 0, gw: 0 }; // tellings sent by a node of the older release (it knows none)
function countFrames(PeerClass, old) {
  const realSend = PeerClass.prototype._sendEncrypted;
  // (a frame that goes out packed, 1.9.0: counted as the frame it was packed from)
  const realPlain = PeerClass.prototype.sendPlain;
  PeerClass.prototype.sendPlain = function (pt, ...rest) {
    this._packedFrom = pt;
    try {
      return realPlain.call(this, pt, ...rest);
    } finally {
      this._packedFrom = null;
    }
  };
  PeerClass.prototype._sendEncrypted = function (kind, ...pts) {
    const before = this.bytesOut;
    const r = realSend.call(this, kind, ...pts);
    const wire = this.bytesOut - before;
    const packed = kind === 5 && this._packedFrom ? this._packedFrom : null;
    if (packed) packedOut.frames++;
    if (kind === 5 && !this.caps.has('pack1')) packedOut.toOthers++;
    if (wire > 0 && (kind === null || packed)) {
      const head = (packed || pts[0]).subarray(0, 90).toString('latin1');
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
        spared: lz('spared'),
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
        // (by stake, as the chain counts it: one validator has the few units that do not divide,
        // so with six of them four signatures can be enough)
        const stake = new Map(genesis.bootstrap.map((x) => [x.address, x.stake]));
        const all = [...stake.values()].reduce((x, y) => x + y, 0);
        const part = b.commit.sigs.reduce((x, s) => x + (stake.get(s.v) || 0), 0);
        assert.ok(part * 3 > all * 2, `${name}: block ${h} lacks signatures`);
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
function bench({ hold = 0 } = {}) {
  const k = C.provider().dsa.keygen();
  const kp = { address: C.addressFromPub(k.publicKey), publicKey: k.publicKey, secretKey: k.secretKey };
  const node = new P2P.P2PNode({ chainId: 'x', genesisHash: 'y', identity: kp, listen: false });
  node.lazyHoldMs = hold; // (no telling held back, unless a check is about that)
  const peer = (caps = ['lazy1'], id = null) => {
    const p = {
      id: id || 'umb1' + nodeCrypto.randomBytes(20).toString('hex'),
      node,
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
      lazyHeld: null,
      lazyHoldTimer: null,
      lazyLate: new Set(),
      lazyAskedAt: 0,
      lazyWhole: new Set(),
      got: [], // what this node sent it: ['gh' | 'gw', d] or ['frame', bytes]
      heavyOk: () => true,
      close() {},
    };
    // (the link's own code, with its bounds)
    for (const m of ['_knows', '_tell', '_tellNow', '_tellHeld', '_sendTells', '_holds', '_misses', '_missed'])
      p[m] = P2P.Peer.prototype[m];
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
  if (run(14)) {
    // A node behind a single link gets every vote by asking for it. With 300 validators that
    // is 600 votes a block, asked for within a moment: all of them are handed over, because
    // each is a message this node itself told the peer of. What a peer asks for without having
    // been told of it is an answer that costs work, and those a link gets 50 a second of.
    const { node, peer } = bench();
    node.lazy.set('cons', { push: true, id: consId });
    const limited = (caps) => {
      const p = peer(caps);
      Object.defineProperty(p, 'queued', { get: () => 0 });
      p.heavyOk = P2P.Peer.prototype.heavyOk; // (the link's own limit, as on a real link)
      return p;
    };
    const one = limited();
    const ids = [];
    for (let i = 0; i < 600; i++) {
      const body = {
        kind: 'vote',
        type: i % 2 ? 'precommit' : 'prevote',
        height: 9,
        round: 0,
        validator: `umb1${String(i).padStart(40, '0')}`,
      };
      const pt = consFrame(body);
      const id = consId(body, pt, sha(pt));
      ids.push(id);
      node._lazyKeep('cons', id, pt);
      one._tell('cons', id, pt.length);
    }
    one._tellNow();
    clearTimeout(one.lazyTimer);
    assert.strictEqual(one.told().length, 600);
    // it asks for them 400 at a time (the most one frame may name)
    node._onWant(one, { k: 'cons', ids: ids.slice(0, 400) });
    node._onWant(one, { k: 'cons', ids: ids.slice(400) });
    assert.strictEqual(one.frames().length, 600, 'every vote it was told of, at once');
    node._onWant(one, { k: 'cons', ids });
    assert.strictEqual(one.frames().length, 600, 'and each once');
    // a peer that names messages it was never told of over this link: the limit for answers that cost work
    const nosy = limited();
    node._onWant(nosy, { k: 'cons', ids: ids.slice(0, 400) });
    node._onWant(nosy, { k: 'cons', ids: ids.slice(400) });
    assert.ok(
      nosy.frames().length >= 100 && nosy.frames().length <= 102,
      `a burst of 100 and no more (${nosy.frames().length})`,
    );
    // ... and that limit is its own: it takes nothing from what the peer was told of
    const both = limited();
    for (const id of ids.slice(0, 300)) both._tell('cons', id, 100);
    clearTimeout(both.lazyTimer);
    node._onWant(both, { k: 'cons', ids: ids.slice(300, 600) }); // (uses up the burst)
    const before = both.frames().length;
    node._onWant(both, { k: 'cons', ids: ids.slice(0, 300) });
    assert.strictEqual(both.frames().length - before, 300, 'what it was told of still comes');
    node.stop();
    ok(
      'a node hands over every message it told a peer of when asked (600 votes at once to a node behind one link), each once; messages a peer was not told of are answers that cost work, 50 a second',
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
  if (run(15)) {
    // Packed frames (pack1): a maker and a taker, the taker's end of the link a stand-in.
    const zlib = require('zlib');
    const { node: a, peer: peerA } = bench();
    const { node: b, peer: peerB } = bench();
    const sigsOf = (x) => (x && x.kind === 'proposal' && x.block ? x.block.lastCommit.sigs.map((e) => e.s) : null);
    const consts = (x) => (x ? [x.dsaPub, x.walletSig] : null);
    const sound = { cons: true, netstat: true }; // (what the engine says of a message that came as copies)
    for (const n of [a, b]) {
      n.lazy.set('cons', {
        push: true,
        id: consId,
        part: (x) => (x && x.kind === 'vote' && x.type === 'precommit' ? x.sig : null),
        parts: sigsOf,
        sound: () => sound.cons,
      });
      n.lazy.set('netstat', { push: true, part: consts, parts: consts, renew: true, sound: () => sound.netstat });
      n.lazy.set('block', { push: false, id: blockId, has: () => false });
    }
    assert.ok(a.packOn && a.caps.includes('pack1'), 'a node says that it takes packed frames');
    const wire = (body) => Buffer.concat([Buffer.from([5]), body]);
    const from = peerB(['lazy1', 'pack1']); // (the taker's end of the link)
    from.rate = { n: 0, bin: 0 };
    /** What the taker makes of a packed frame: the frame it stands for, or null. */
    const unpack = (body, link = from) => {
      const got = b._unpack(link, wire(body));
      return got && got.pt;
    };
    const sig = () => nodeCrypto.randomBytes(3309).toString('hex');
    const votes = Array.from({ length: 30 }, (_, i) => ({
      kind: 'vote',
      type: 'precommit',
      height: 7,
      round: 0,
      hash: 'ab'.repeat(32),
      validator: 'umb1' + String(i).padStart(40, '0'),
      sig: sig(),
    }));
    const kept = votes.map((v) => {
      const pt = consFrame(v);
      const id = consId(v, pt, sha(pt));
      a._lazyKeep('cons', id, pt, v);
      return { v, pt, id };
    });

    // a vote: its signature as the bytes it stands for, the words around it from the dictionary
    const z = a._packed(kept[0].pt);
    assert.ok(z && z.length < 3309 + 140, `a vote is its signature and little more (${z && z.length} bytes)`);
    assert.ok(unpack(z).equals(kept[0].pt), 'and comes out byte for byte');
    const tell = Buffer.from(JSON.stringify({ t: 'gh', d: { k: 'cons', ids: kept.map((k) => k.id) } }));
    const zt = a._packed(tell);
    assert.ok(zt && zt.length < tell.length * 0.85 && unpack(zt).equals(tell), 'what a peer is told of packs too');

    // a proposal that repeats the 30 signatures: copies of the votes they are in
    const proposalOf = (height) => ({
      kind: 'proposal',
      height,
      round: 0,
      validRound: -1,
      block: {
        height,
        prevHash: 'cd'.repeat(32),
        proposer: votes[0].validator,
        lastCommit: { round: 0, sigs: votes.map((v) => ({ v: v.validator, s: v.sig })) },
        hash: 'ef'.repeat(32),
        sig: sig(),
      },
      proposer: votes[0].validator,
      sig: sig(),
    });
    const proposal = proposalOf(8);
    const ppt = consFrame(proposal);
    const pid = consId(proposal, ppt, sha(ppt));
    const ref = a._pieces('cons', proposal, ppt, pid);
    assert.ok(ref && ref.ids.length === 30, 'a proposal names the 30 votes its signatures are in');
    assert.deepStrictEqual([...ref.ids].sort(), kept.map((k) => k.id).sort());
    assert.ok(ref.buf.length < ppt.length / 20, `${ppt.length} characters as ${ref.buf.length} bytes`);
    const forget = () => {
      clearTimeout(b.lazyWant.get(pid).timer);
      b.lazyWant.delete(pid);
    };
    // the taker has none of the votes: nothing comes out, and it asks the sender for the frame whole
    assert.strictEqual(unpack(ref.buf), null);
    assert.strictEqual(b.packStats.missing, 1);
    assert.ok(b.lazyWant.get(pid).whole === true && b.lazyWant.get(pid).from[0] === from.id);
    await waitFor(() => from.asked().length === 1, 1000, 'the frame to be asked for whole');
    assert.deepStrictEqual(
      from.got.filter((g) => g[0] === 'gw').map((g) => g[1]),
      [{ k: 'cons', ids: [pid], whole: 1 }],
    );
    forget();
    // all votes but one: still nothing (never a frame with a hole in it)
    for (const k of kept.slice(1)) b._lazyKeep('cons', k.id, k.pt, k.v);
    assert.strictEqual(unpack(ref.buf), null);
    forget();
    // every vote: the proposal, byte for byte, and marked as put together from copies
    b._lazyKeep('cons', kept[0].id, kept[0].pt, kept[0].v);
    const got = b._unpack(from, wire(ref.buf));
    assert.ok(got && got.pt.equals(ppt), 'with the votes it has, the proposal comes out byte for byte');
    assert.deepStrictEqual([got.copied, got.kind, got.id], [true, 'cons', pid]);
    assert.strictEqual(b._unpack(from, wire(z)).copied, false);
    // other bytes under a vote's ID: the hash says so, and nothing comes out
    const e = b.lazyStore.get(kept[3].id);
    const real = e.pt;
    e.pt = Buffer.from(real);
    e.pt[e.pt.length - 50] ^= 1;
    assert.strictEqual(unpack(ref.buf), null, 'a kept message with other bytes is found out');
    e.pt = real;
    forget();
    // a later message that repeats a vote's signature does not take the vote's place
    const cuckoo = { ...votes[5], hash: 'ee'.repeat(32), validator: 'umb1' + 'f'.repeat(40) };
    const cpt = consFrame(cuckoo);
    a._lazyKeep('cons', consId(cuckoo, cpt, sha(cpt)), cpt, cuckoo);
    const p9 = proposalOf(9);
    const p9pt = consFrame(p9);
    const ref9 = a._pieces('cons', p9, p9pt, consId(p9, p9pt, sha(p9pt)));
    assert.deepStrictEqual(
      [...ref9.ids].sort(),
      kept.map((k) => k.id).sort(),
      'the first message with a signature is the one named',
    );

    // who is sent what (the link's own code): pieces to a peer that has every message named,
    // the frame packed to one that lacks any, the frame as it is to a peer that takes no packed frames
    const linkOf = (caps, knows = []) => {
      const p = {
        node: a,
        caps: new Set(caps),
        lazyKnows: new Set(knows),
        lazyTold: new Set(),
        lazySent: new Set(),
        wire: [],
        _sendEncrypted(kind, pt) {
          this.wire.push([kind, pt]);
        },
      };
      p.sendPlain = P2P.Peer.prototype.sendPlain;
      return p;
    };
    const all = linkOf(
      ['lazy1', 'pack1'],
      kept.map((k) => k.id),
    );
    all.sendPlain(ppt, ref);
    assert.ok(all.wire[0][0] === 5 && all.wire[0][1] === ref.buf);
    const most = linkOf(
      ['lazy1', 'pack1'],
      kept.slice(1).map((k) => k.id),
    );
    most.sendPlain(ppt, ref);
    assert.ok(most.wire[0][0] === 5 && most.wire[0][1] !== ref.buf && most.wire[0][1].length < ppt.length * 0.52);
    assert.ok(unpack(most.wire[0][1]).equals(ppt), 'packed whole, it needs nothing the taker might lack');
    const plain = linkOf(
      ['lazy1'],
      kept.map((k) => k.id),
    );
    plain.sendPlain(ppt, ref);
    plain.sendPlain(kept[0].pt);
    assert.ok(
      plain.wire.length === 2 &&
        plain.wire[0][0] === null &&
        plain.wire[0][1] === ppt &&
        plain.wire[1][1] === kept[0].pt,
      'a peer that did not say it takes packed frames gets every frame as it is',
    );
    const tiny = Buffer.from('{"t":"gh","d":{"k":"cons","ids":[]}}');
    all.sendPlain(tiny);
    assert.ok(all.wire[1][0] === null && all.wire[1][1] === tiny, 'a frame too small to gain is sent as it is');
    all.sendPlain(ppt, false);
    assert.ok(
      all.wire[2][0] === null && all.wire[2][1] === ppt,
      'and so is what is not gossip of a kind that is told of',
    );

    // asked for it: as pieces; asked for it whole: once more, and never as pieces
    const to = peerA(['lazy1', 'pack1']);
    to.sendPlain = (pt, r = null) => to.got.push(['frame', pt, r]);
    a._lazyKeep('cons', pid, ppt, proposal);
    to.lazyTold.add(pid);
    a._onWant(to, { k: 'cons', ids: [pid] });
    a._onWant(to, { k: 'cons', ids: [pid] });
    a._onWant(to, { k: 'cons', ids: [pid], whole: 1 });
    a._onWant(to, { k: 'cons', ids: [pid], whole: 1 });
    assert.deepStrictEqual(
      to.got.map((g) => [g[0], g[1] === ppt, g[2] === ref ? 'pieces' : g[2]]),
      [
        ['frame', true, 'pieces'],
        ['frame', true, null],
      ],
      'sent once as pieces, once more whole when asked for it whole, and no third time',
    );
    // (a second copy is an answer that costs work, of which a link gets so many a second)
    const busy = peerA(['lazy1', 'pack1']);
    Object.defineProperty(busy, 'queued', { get: () => 0 });
    busy.heavyOk = P2P.Peer.prototype.heavyOk;
    const wholeIds = [];
    for (let i = 0; i < 150; i++) {
      const v = { kind: 'vote', type: 'prevote', height: 9, round: 0, validator: `umb1${String(i).padStart(40, '0')}` };
      const pt = consFrame(v);
      const id = consId(v, pt, sha(pt));
      a._lazyKeep('cons', id, pt, v);
      busy.lazyTold.add(id);
      wholeIds.push(id);
    }
    a._onWant(busy, { k: 'cons', ids: wholeIds });
    assert.strictEqual(busy.frames().length, 150, 'what it was told of, it is handed');
    a._onWant(busy, { k: 'cons', ids: wholeIds, whole: 1 });
    assert.ok(
      busy.frames().length >= 250 && busy.frames().length <= 252,
      `whole a second time: a burst of 100 and no more (${busy.frames().length - 150})`,
    );

    // a traffic report repeats the node's key and its wallet's signature: copies of the report before
    const dsaPub = nodeCrypto.randomBytes(1952).toString('base64');
    const walletSig = nodeCrypto.randomBytes(3309).toString('base64');
    const report = (i) => {
      const body = {
        v: 3,
        chainId: 'x',
        node: 'umb1' + 'ab'.repeat(20),
        wallet: 'umb1' + 'cd'.repeat(20),
        region: null,
        t: 1798000000000 + i * 60000,
        window: 60,
        up: 123456 + i,
        down: 654321 - i,
        tunnel: 0,
        tunnels: 0,
        peers: 26,
        links: { '??': 1000 + i },
        cover: 0,
        chaff: 0,
        via: Object.fromEntries(votes.slice(0, 26).map((v, j) => [v.validator, 5000 + i + j])),
        dsaPub,
        walletSig,
        sig: nodeCrypto.randomBytes(3309).toString('base64'),
      };
      const pt = Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'netstat', body } }));
      return { body, pt, id: sha(pt).slice(0, 22) };
    };
    const r = [0, 1, 2].map(report);
    a._lazyKeep('netstat', r[0].id, r[0].pt, r[0].body);
    b._lazyKeep('netstat', r[0].id, r[0].pt, r[0].body);
    assert.strictEqual(
      a._pieces('netstat', r[0].body, r[0].pt, r[0].id),
      null,
      "a node's first report repeats nothing",
    );
    a._lazyKeep('netstat', r[1].id, r[1].pt, r[1].body);
    const r1 = a._pieces('netstat', r[1].body, r[1].pt, r[1].id);
    assert.deepStrictEqual(r1 && r1.ids, [r[0].id], 'the second copies from the first');
    const whole1 = a._packed(r[1].pt);
    assert.ok(
      r1.buf.length < whole1.length * 0.6,
      `a report of ${r[1].pt.length} characters: ${r1.buf.length} bytes as copies, ${whole1.length} packed whole`,
    );
    assert.ok(unpack(r1.buf).equals(r[1].pt));
    b._lazyKeep('netstat', r[1].id, r[1].pt, r[1].body);
    a._lazyKeep('netstat', r[2].id, r[2].pt, r[2].body);
    const r2 = a._pieces('netstat', r[2].body, r[2].pt, r[2].id);
    assert.deepStrictEqual(
      r2 && r2.ids,
      [r[1].id],
      'the third from the second: the newest is the one peers still have',
    );
    assert.ok(unpack(r2.buf).equals(r[2].pt));

    // ---- what a packed frame may cost the node that takes it
    // (a) on the link, as it arrives: only gossip of a kind that is told of, and tellings
    const seen = [];
    b.on('gossip', (kind, body) => seen.push([kind, body]));
    const arrive = (body, link = from) => P2P.Peer.prototype._plain.call(link, wire(body), body.length + 17);
    const packedText = (text) => Buffer.concat([Buffer.from([1]), zlib.deflateRawSync(Buffer.from(text))]);
    const filler = (n) => nodeCrypto.randomBytes(n).toString('base64');
    assert.throws(
      () => arrive(packedText(JSON.stringify({ t: 'gossip', d: { kind: 'tx', body: { x: filler(400) } } }))),
      /a kind that is not packed/,
      'gossip of a kind that is not told of does not come packed',
    );
    assert.throws(
      () => arrive(packedText(JSON.stringify({ t: 'getblocks', d: { from: 1, x: filler(400) } }))),
      /a kind that is not packed/,
      'nor does a request',
    );
    arrive(packedText(tell.toString()));
    assert.ok(from.lazyKnows.has(kept[7].id), 'a telling does');
    // (b) DEFLATE: four times and no more; a small body may come to 4 KB
    const grow = (text) => unpack(packedText(text));
    assert.throws(() => grow('{"x":"' + 'ab'.repeat(20000) + '"}'), /does not unpack/, 'a body that grows 400 times');
    assert.throws(() => grow('{"x":"' + 'a'.repeat(8 * 1024 * 1024) + '"}'), /does not unpack/);
    assert.ok(grow('{"x":"' + 'ab'.repeat(1500) + '"}').length === 3008, 'a small one may come to 4 KB');
    const five = '{"x":"' + Array.from({ length: 40 }, () => filler(150) + 'umbra'.repeat(180)).join('') + '"}';
    assert.ok(five.length / zlib.deflateRawSync(Buffer.from(five)).length > 5);
    assert.throws(() => grow(five), /does not unpack/, 'five times is too much');
    const three = '{"x":"' + Array.from({ length: 40 }, () => filler(300) + 'umbra'.repeat(120)).join('') + '"}';
    const ratio = three.length / zlib.deflateRawSync(Buffer.from(three)).length;
    assert.ok(
      ratio > 2.2 && ratio < 3.8 && grow(three).length === three.length,
      `under four it is taken (${ratio.toFixed(1)})`,
    );
    assert.strictEqual(a._packed(Buffer.from(five)), null, 'and this node sends such a frame as it is');
    assert.throws(() => grow('hello hello hello hello hello'), /no message/);
    for (const junk of [
      [5],
      [5, 1],
      [5, 0, 1, 2],
      [5, 4, 1, 2],
      [5, 8, 1, 2],
      [5, 2, 0, 0, 0, 9, 1],
      [5, 1, 255, 255, 255],
    ])
      assert.throws(() => b._unpack(from, Buffer.from(junk)), /packed frame/, `junk ${junk}`);
    // (c) from copies: only what the engine finds sound, before anything is done with it
    const lone = peerB(['lazy1']); // (a peer that would be told of it)
    seen.length = 0;
    sound.cons = false;
    arrive(ref.buf);
    assert.ok(seen.length === 0 && !b.lazyStore.has(pid) && !b.lazyHave.has(pid), 'not sound: nothing is done with it');
    assert.strictEqual(b.packStats.unsound, 1);
    assert.ok(b.lazyWant.get(pid).whole === true, 'it is asked for whole');
    forget();
    await sleep(40);
    assert.ok(!lone.told().includes(pid), 'and nobody is told of it');
    sound.cons = true;
    arrive(ref.buf);
    assert.ok(seen.length === 1 && seen[0][1].height === 8 && b.lazyStore.get(pid).pt.equals(ppt), 'sound: taken');
    await waitFor(() => lone.told().includes(pid), 1000, 'the others to be told of it');
    // not sound and not worth having whole either (the engine says null: a proposal for a block
    // that is decided): dropped, and counted as had, so that it is not fetched when peers tell of it
    const p9id = consId(p9, p9pt, sha(p9pt));
    seen.length = 0;
    sound.cons = null;
    arrive(ref9.buf);
    sound.cons = true;
    assert.ok(
      seen.length === 0 && !b.lazyStore.has(p9id) && !b.lazyWant.has(p9id),
      'nothing is done with it, and it is not asked for',
    );
    assert.ok(b.packStats.dropped === 1 && b.lazyHave.has(p9id));
    b._onHave(lone, { k: 'cons', ids: [p9id] });
    assert.ok(!b.lazyWant.has(p9id), 'nor when a peer tells of it');
    // a kind that says nothing of what is sound takes no copies at all
    b.lazy.set('netstat', { push: true, part: consts, parts: consts, renew: true });
    const r3 = report(3);
    a._lazyKeep('netstat', r3.id, r3.pt, r3.body);
    b._lazyKeep('netstat', r[2].id, r[2].pt, r[2].body);
    seen.length = 0;
    arrive(a._pieces('netstat', r3.body, r3.pt, r3.id).buf);
    assert.ok(seen.length === 0 && b.lazyWant.get(r3.id).whole === true);
    clearTimeout(b.lazyWant.get(r3.id).timer);
    b.lazyWant.delete(r3.id);
    // a frame whose pieces say they are one kind and come to another
    const lie = a._pieces('cons', p9, p9pt, consId(p9, p9pt, sha(p9pt)));
    const asNetstat = (() => {
      // (the same pieces under another kind's name: written here by hand, not deflated)
      const plainPieces = (kind, id, text, copy) => {
        const u32 = (n) => {
          const x = Buffer.alloc(4);
          x.writeUInt32BE(n, 0);
          return x;
        };
        const full = Buffer.concat([
          Buffer.from(text[0]),
          copy.pt.subarray(copy.off, copy.off + copy.len),
          Buffer.from(text[1]),
        ]);
        const script = Buffer.concat([
          Buffer.from([1]),
          u32(full.length),
          nodeCrypto.createHash('sha256').update(full).digest(),
          Buffer.from([kind.length]),
          Buffer.from(kind),
          Buffer.from([id.length]),
          Buffer.from(id),
          Buffer.from([1]),
          u32(text[0].length),
          Buffer.from(text[0]),
          Buffer.from([2, copy.id.length]),
          Buffer.from(copy.id),
          u32(copy.off),
          u32(copy.len),
          Buffer.from([1]),
          u32(text[1].length),
          Buffer.from(text[1]),
        ]);
        return { body: Buffer.concat([Buffer.from([2]), u32(script.length), script]), full };
      };
      return plainPieces;
    })();
    assert.ok(lie);
    const src = { id: kept[2].id, pt: kept[2].pt, off: kept[2].pt.indexOf(votes[2].sig), len: 6618 };
    const mis = asNetstat('netstat', 'x'.repeat(22), ['{"t":"gossip","d":{"kind":"cons","body":{"s":"', '"}}}'], src);
    assert.throws(() => arrive(mis.body), /bad packed frame/, 'pieces that say they are one kind and come to another');
    // a decided block that came as copies goes to nobody until the chain has taken it
    const flooder = peerB([]); // (a peer of an older release)
    const wallet = peerB(['light']);
    const teller = peerB(['lazy1']);
    b.lightViews.set('block', (x) => ({ height: x.height, hash: x.hash }));
    const blockBody = {
      height: 11,
      hash: '1a'.repeat(32),
      commit: { round: 0, sigs: [{ v: votes[2].validator, s: votes[2].sig }] },
    };
    const bid = blockId(blockBody);
    const made = asNetstat(
      'block',
      bid,
      [JSON.stringify({ t: 'gossip', d: { kind: 'block', body: blockBody } }).split(votes[2].sig)[0], '"}]}}}}'],
      src,
    );
    assert.ok(made.full.equals(Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'block', body: blockBody } }))));
    seen.length = 0;
    arrive(made.body);
    assert.ok(seen.length === 1 && seen[0][0] === 'block', 'the engine is handed it');
    assert.ok(
      flooder.frames().length === 0 && wallet.frames().length === 0 && !b.lazyStore.has(bid),
      'but no peer is sent it, whole or as a header, and it is not kept',
    );
    // ... the chain takes it: now they get this node's own copy, once
    b.offer('block', blockBody);
    assert.ok(flooder.frames().length === 1 && flooder.frames()[0].equals(made.full), 'a peer that floods gets it now');
    assert.ok(
      wallet.frames().length === 1 && JSON.parse(wallet.frames()[0]).d.body.height === 11,
      'a light wallet its header',
    );
    await waitFor(() => teller.told().includes(bid), 1000, 'the peers that are told of things to be told');
    b.offer('block', blockBody);
    assert.ok(flooder.frames().length === 1 && wallet.frames().length === 1, 'once');
    // (a block that came whole went on to them when it came, and is not sent again)
    const block12 = { height: 12, hash: '2b'.repeat(32), commit: { round: 0, sigs: [] } };
    const pt12 = Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'block', body: block12 } }));
    b._onMessage(from, JSON.parse(pt12.toString()), pt12);
    assert.strictEqual(flooder.frames().length, 2);
    b.offer('block', block12);
    assert.strictEqual(flooder.frames().length, 2);
    // (d) a link's allowance for what is put together from copies: past it, a frame is asked for whole
    const copier = peerB(['lazy1', 'pack1']);
    let fromCopies = 0;
    let rounds = 0;
    b.lazyHave.delete(pid);
    while (rounds < 100 && unpack(ref.buf, copier)) {
      fromCopies += 30 * 6618;
      rounds++;
    }
    assert.ok(
      fromCopies >= 3.5 * 1024 * 1024 && fromCopies <= 4.5 * 1024 * 1024,
      `4 MB from copies at once (${rounds} proposals of 30 signatures)`,
    );
    assert.ok(b.lazyWant.get(pid) && b.lazyWant.get(pid).whole === true && b.lazyWant.get(pid).from[0] === copier.id);
    forget();
    assert.ok(unpack(z, copier).equals(kept[0].pt), 'what is not copies still comes');
    assert.ok(unpack(ref.buf).equals(ppt), "and the allowance is the link's own");
    // (e) and for what is unpacked in all: past it the link is closed
    const chunk = () => filler(360) + 'umbra'.repeat(80);
    const big = JSON.stringify({ t: 'gossip', d: { kind: 'cons', body: Array.from({ length: 1200 }, chunk) } });
    const bigFrame = packedText(big);
    const greedy = peerB(['lazy1', 'pack1']);
    let taken = 0;
    assert.throws(() => {
      for (let i = 0; i < 400; i++) taken += unpack(bigFrame, greedy).length;
    }, /more packed frames than a link may send/);
    assert.ok(
      taken >= 32 * 1024 * 1024 && taken <= 80 * 1024 * 1024,
      `a link's allowance (${Math.round(taken / 1048576)} MB at once)`,
    );
    assert.ok(unpack(bigFrame).length === big.length, 'which is its own: another link is not held up');
    // (f) a peer that sent pieces which came to nothing is asked first for the frame, unless it has broken its word lately
    const honest = peerB(['lazy1', 'pack1']);
    const liar = peerB(['lazy1', 'pack1']);
    liar._missed(2);
    const wid = 'w'.repeat(22);
    b._onHave(honest, { k: 'cons', ids: [wid] });
    b._wantWhole(liar, 'cons', wid);
    assert.deepStrictEqual(b.lazyWant.get(wid).from, [honest.id, liar.id], 'a peer with misses waits its turn');
    b._wantWhole(from, 'cons', wid);
    assert.strictEqual(b.lazyWant.get(wid).from[0], from.id, 'one without is asked first');
    clearTimeout(b.lazyWant.get(wid).timer);
    b.lazyWant.delete(wid);

    // a node that floods keeps nothing for peers that ask: it takes no packed frames and does not say it does
    const k = C.provider().dsa.keygen();
    const floods = new P2P.P2PNode({
      chainId: 'x',
      genesisHash: 'y',
      identity: { address: C.addressFromPub(k.publicKey), publicKey: k.publicKey, secretKey: k.secretKey },
      listen: false,
      caps: P2P.DEFAULT_CAPS.filter((x) => x !== 'lazy1'),
    });
    assert.ok(!floods.packOn && !floods.caps.includes('pack1'));
    assert.throws(
      () => P2P.Peer.prototype._plain.call({ node: floods, caps: new Set(), rate: { n: 0, bin: 0 } }, wire(z), 100),
      /unexpected packed frame/,
    );
    for (const n of [a, b, floods]) n.stop();
    ok(
      `packed frames: a vote of ${kept[0].pt.length} characters goes out as ${z.length + 1} bytes (its signature as bytes), a proposal with 30 signatures of ${ppt.length} as ${ref.buf.length + 1} ` +
        `(copies of the votes a peer has) or ${most.wire[0][1].length + 1} to a peer that lacks one, a traffic report of ${r[1].pt.length} as ${r1.buf.length + 1} (copies of the report before); each comes out byte for byte, ` +
        'a frame that cannot be put together is asked for whole and sent once more, peers that did not ask for packed frames get none. What a packed frame may cost: only gossip that is told of comes packed, ' +
        'DEFLATE grows a body four times at most, a frame from copies is taken only when the engine finds it sound and a decided block from copies goes to nobody before the chain has it, and a link has an allowance for both',
    );
  }

  // ---------------------------------------------------------------------------------------
  if (run(16)) {
    // Telling held back: of two nodes that both have a message, one names it and the other
    // need not. Which one goes first is decided by the message and the two node IDs.
    const { node, peer } = bench({ hold: 150 });
    node.lazy.set('cons', { push: true });
    const below = peer(['lazy1'], 'umb1' + '0'.repeat(40)); // (an ID below this node's, and one above)
    const above = peer(['lazy1'], 'umb1' + 'f'.repeat(40));
    assert.ok(below.id < node.id && node.id < above.id);
    let serial = 0;
    const idOf = (last) => `id${String(++serial).padStart(19, '0')}${last}`; // ('0' and '1': an even and an odd last character)
    const now = (p, id) => !P2P.Peer.prototype._holds.call(p, id);
    // for every message exactly one end of a link goes first, and each end for half of them
    const [e1, o1] = [idOf('0'), idOf('1')];
    assert.deepStrictEqual(
      [now(below, e1), now(below, o1), now(above, e1), now(above, o1)],
      [false, true, true, false],
      'toward a peer with a lower ID this node goes first for one half of the messages, toward a higher one for the other half',
    );
    // (the other end's view of the same link: the opposite, so one of the two always goes first)
    const mirror = (p, id) =>
      !P2P.Peer.prototype._holds.call({ node: { id: p.id, lazyHoldMs: 150 }, id: node.id, lazyAskedAt: 0 }, id);
    for (const p of [below, above]) for (const id of [e1, o1]) assert.strictEqual(mirror(p, id), !now(p, id));

    // what this node goes first for is told at once; the rest waits
    for (const p of [below, above]) for (const id of [e1, o1]) p._tell('cons', id, 100);
    await sleep(60);
    assert.deepStrictEqual([below.told(), above.told()], [[o1], [e1]], 'told at once where this node goes first');
    assert.ok(below.lazyHeld.has(e1) && above.lazyHeld.has(o1), 'held back where the other end does');
    // the other end names the message meanwhile: this node never names it back
    node._onHave(below, { k: 'cons', ids: [e1] });
    for (const w of node.lazyWant.values()) clearTimeout(w.timer);
    node.lazyWant.clear();
    await sleep(200);
    assert.deepStrictEqual(below.told(), [o1], 'named by the other end meanwhile: not named back');
    assert.strictEqual(node.lazyStats.spared, 1);
    // it does not: told after the wait, late
    assert.deepStrictEqual(above.told(), [e1, o1], 'not named by the other end: told after the wait');
    assert.ok(above.lazyLate.has(o1) && !above.lazyLate.has(e1));
    assert.ok(below.lazyHeld === null && above.lazyHeld === null);

    // a peer that asks for what it was told of at once does not depend on this node more than before
    const pt = consFrame({ kind: 'vote', n: 1 });
    for (const id of [e1, o1]) node._lazyKeep('cons', id, pt);
    node._onWant(above, { k: 'cons', ids: [e1] });
    assert.strictEqual(above.lazyAskedAt, 0);
    assert.ok(!now(above, idOf('1')), 'so its half is still held back');
    // one that asks for a message it was told of late does: everything at once from then on
    const [e2, o2, o3] = [idOf('0'), idOf('1'), idOf('1')];
    above._tell('cons', o2, 100); // (held)
    assert.ok(above.lazyHeld.has(o2));
    node._onWant(above, { k: 'cons', ids: [o1] });
    assert.ok(above.lazyAskedAt > 0, 'it asked for a message it was told of late');
    assert.deepStrictEqual(above.told(), [e1, o1, o2], 'what was waiting goes out at that moment');
    assert.ok(now(above, o3) && now(above, e2), 'and nothing is held back for it');
    above._tell('cons', o3, 100);
    await sleep(60);
    assert.deepStrictEqual(above.told(), [e1, o1, o2, o3]);
    // for a minute. Asking for a message it was told of at once does not make that longer (a
    // peer once told at once would otherwise stay so for good) ...
    above.lazyAskedAt = Date.now() - 59_000;
    assert.ok(now(above, idOf('1')));
    node._onWant(above, { k: 'cons', ids: [e1] });
    node._onWant(above, { k: 'cons', ids: [o1] }); // (nor asking a second time for the one that was late)
    assert.ok(Date.now() - above.lazyAskedAt >= 59_000, 'an asking for what it was told of at once does not count');
    above.lazyAskedAt = Date.now() - 61_000;
    assert.ok(!now(above, idOf('1')), 'after the minute its half is held back again');
    // ... and the next message that is late for it, and asked for, starts another
    const o4 = idOf('1');
    above._tell('cons', o4, 100);
    await sleep(200);
    assert.ok(above.told().includes(o4) && above.lazyLate.has(o4));
    node._lazyKeep('cons', o4, pt);
    node._onWant(above, { k: 'cons', ids: [o4] });
    assert.ok(
      Date.now() - above.lazyAskedAt < 1000 && now(above, idOf('1')),
      'the next one that is late starts another minute',
    );
    // asking for a frame whole (pack1) says nothing about telling
    const w3 = idOf('0');
    below._tell('cons', w3, 100);
    await sleep(200);
    assert.ok(below.lazyLate.has(w3));
    node._lazyKeep('cons', w3, pt);
    node._onWant(below, { k: 'cons', ids: [w3], whole: 1 });
    assert.strictEqual(below.lazyAskedAt, 0);

    // a message that comes round again is told once more at once, whoever goes first
    const again = idOf('0');
    below._tell('cons', again, 100, true);
    assert.ok(!below.lazyHeld || !below.lazyHeld.has(again));
    await sleep(60);
    assert.ok(below.told().includes(again));
    // many held back at once: each waits its own time, none is lost, and the list is bounded like the rest
    const many = Array.from({ length: 500 }, () => idOf('0'));
    const t0 = Date.now();
    for (const id of many.slice(0, 250)) below._tell('cons', id, 100);
    await sleep(80);
    for (const id of many.slice(250)) below._tell('cons', id, 100);
    await waitFor(() => many.every((id) => below.told().includes(id)), 2000, 'all that was held back to be told');
    assert.ok(Date.now() - t0 >= 200, 'the later ones waited their own time');
    assert.strictEqual(new Set(below.told()).size, below.told().length, 'each once');
    // more held back at once than is kept for a link: told then, not kept
    const flood = Array.from({ length: 8300 }, () => idOf('0'));
    for (const id of flood) below._tell('cons', id, 100);
    assert.ok(!below.lazyHeld || below.lazyHeld.size < 8192, 'what is held back for a link is bounded');
    await sleep(300);
    const toldNow = new Set(below.told());
    assert.ok(flood.every((id) => toldNow.has(id)) && below.lazyHeld === null, 'and none of it is lost');
    // a node that knows a message only from a peer that has broken its word lately waits for
    // the tellings that are held back before it asks that peer
    const liar = peer(['lazy1']);
    const fair = peer(['lazy1']);
    liar._missed(2);
    const wanted = idOf('0');
    const t1 = Date.now();
    node._onHave(liar, { k: 'cons', ids: [wanted] });
    await sleep(140); // (the first wait, 80 to 120 ms, is over)
    assert.strictEqual(liar.asked().length, 0, 'it is not asked when the first wait is over');
    node._onHave(fair, { k: 'cons', ids: [wanted] }); // (a telling that was held back arrives)
    await waitFor(() => fair.asked().includes(wanted), 1000, 'the peer that keeps its word to be asked');
    assert.ok(Date.now() - t1 >= 170 && liar.asked().length === 0, 'the peer that keeps its word is asked instead');
    const lonely = idOf('0');
    const t2 = Date.now();
    node._onHave(liar, { k: 'cons', ids: [lonely] });
    await waitFor(() => liar.asked().includes(lonely), 1000, 'the peer with misses to be asked in the end');
    assert.ok(Date.now() - t2 >= 170 && Date.now() - t2 < 450, 'and if nobody else tells of it, that peer then');
    for (const w of node.lazyWant.values()) clearTimeout(w.timer);
    node.lazyWant.clear();
    // with the wait set to nothing a node holds nothing back
    node.lazyHoldMs = 0;
    assert.ok(now(below, idOf('0')) && now(above, idOf('1')));
    node.stop();
    ok(
      'telling held back: for each message one end of a link goes first (by the message and the two node IDs, each end for half), the other waits 150 ms and says nothing if the message was named to it meanwhile; ' +
        'a peer that asks for a message it was told of late is told everything at once for a minute, and again when the next is late for it; a message that comes round again is told at once; and a peer that has broken its word is not asked before the held-back tellings have had their time',
    );
  }

  // ---------------------------------------------------------------------------------------
  if (run(17)) {
    // The same on real links, without consensus: a maker, two nodes linked to it and to each
    // other, and a fourth behind one of them.
    const ident = () => {
      const k = C.provider().dsa.keygen();
      return { address: C.addressFromPub(k.publicKey), publicKey: k.publicKey, secretKey: k.secretKey };
    };
    const base = BASE;
    BASE += 10;
    const mk = (i, seeds) => {
      const n = new P2P.P2PNode({
        chainId: 'held',
        genesisHash: 'g',
        identity: ident(),
        port: base + i,
        host: '127.0.0.1',
        seeds: seeds.map((j) => `127.0.0.1:${base + j}`),
        maxPeers: seeds.length || 8,
      });
      n.lazy.set('cons', { push: true });
      n.got = new Map(); // what arrived: n -> when
      n.on('gossip', (kind, body) => n.got.set(body.n, Date.now()));
      return n;
    };
    const maker = mk(0, []);
    const x = mk(1, [0]);
    const y = mk(2, [0, 1]);
    const behind = mk(3, [1]);
    for (const n of [maker, x, y, behind]) await n.start();
    await waitFor(
      () => maker.peers.size === 2 && x.peers.size === 3 && y.peers.size === 2 && behind.peers.size === 1,
      20000,
      'the four nodes to link',
    );
    const told = (from, to) => (from.peers.get(to.id).toldIds || []).length;
    for (const [from, to] of [
      [x, y],
      [y, x],
      [x, behind],
    ]) {
      const p = from.peers.get(to.id);
      p.toldIds = [];
      const send = p.send.bind(p);
      p.send = (t, d) => {
        if (t === 'gh') p.toldIds.push(...d.ids);
        return send(t, d);
      };
    }
    const batch = async (start) => {
      for (let i = start; i < start + 40; i++) {
        maker.gossip('cons', { kind: 'vote', n: i, pad: nodeCrypto.randomBytes(300).toString('hex') });
        await sleep(5);
      }
      await waitFor(
        () => [x, y, behind].every((n) => Array.from({ length: 40 }, (_, i) => start + i).every((i) => n.got.has(i))),
        15000,
        'every message to reach every node',
      );
      await sleep(400); // (what is held back has gone out, or has been dropped)
    };
    const spared0 = x.lazyStats.spared + y.lazyStats.spared;
    await batch(0);
    const [xy, yx] = [told(x, y), told(y, x)];
    const between = xy + yx;
    const spared = x.lazyStats.spared + y.lazyStats.spared - spared0;
    assert.ok(
      between >= 40 && between <= 46,
      `two nodes that both have 40 messages name each to the other once, not twice (${between} tellings)`,
    );
    assert.ok(spared >= 34, `the rest are never sent (${spared})`);
    assert.ok(xy >= 5 && yx >= 5, `each end goes first for its share (${xy} and ${yx})`);
    // the node behind x has only x to hear from: after the first message it was told of late, it is told at once
    const link = x.peers.get(behind.id);
    assert.ok(link.lazyAskedAt > 0, 'x has seen that the node behind it depends on its telling');
    const late0 = link.lazyLate.size;
    const sent0 = Date.now();
    await batch(100);
    assert.strictEqual(link.lazyLate.size, late0, 'nothing is told late to it any more');
    assert.strictEqual(link.lazyHeld, null);
    const lag = Math.max(...Array.from({ length: 40 }, (_, i) => behind.got.get(100 + i))) - sent0;
    assert.ok(told(x, behind) >= 80, 'and it was told of every message');
    assert.ok(packedOut.frames > 0, 'the messages went out packed');
    for (const n of [maker, x, y, behind]) n.stop();
    ok(
      `on real links: of two nodes that both got 40 messages from their maker, one named ${xy} of them to the other and the other ${yx}, and ${spared} tellings were never sent; ` +
        `a node behind one of them got every message, and once it had asked for one it was told of late it was told at once (40 more within ${lag} ms of the first being sent)`,
    );
  }

  // ---------------------------------------------------------------------------------------
  // (With the test stand-ins for signatures, 64 bytes each, nothing is long enough to be sent as
  // a copy: this check needs signatures of their true size.)
  if (run(18) && C.provider().quantumSafe === false)
    console.log('  - what the engine takes as copies: not run with the test stand-ins for signatures');
  else if (run(18)) {
    // What the engine finds sound, on real validators: a proposal that came as copies is taken
    // that way only if it is, to the byte, the proposal that the round's proposer signed.
    const net = await network('sound', 4, { opts: () => ({ trafficEveryMs: 1500 }) });
    const e = net.nodes[1];
    const frameOf = (kind, m) => Buffer.from(JSON.stringify({ t: 'gossip', d: { kind, body: m } }));
    const flip = (text) => text.slice(0, -1) + (text.endsWith('0') ? '1' : '0');
    const proposals = []; // what was found of each true proposal that came as copies, and of the same changed
    // (how many frames that came as copies the nodes found not sound, by kind)
    const refused = { cons: 0, netstat: 0 };
    for (const x of net.nodes)
      if (x !== e)
        for (const kind of ['cons', 'netstat']) {
          const entry = x.p2p.lazy.get(kind);
          const judge = entry.sound;
          entry.sound = (m, pt) => {
            const ok = judge(m, pt);
            if (!ok) refused[kind]++;
            return ok;
          };
        }
    const lz = e.p2p.lazy.get('cons');
    const sound = lz.sound;
    const withTxs = { sound: 0, refused: 0 }; // proposals of blocks with payments in them
    let genuine = null; // a true proposal, as it came
    lz.sound = (m, pt) => {
      const ok = sound(m, pt);
      if (!ok) refused.cons++;
      if (m && m.block && Array.isArray(m.block.txIds)) withTxs[ok ? 'sound' : 'refused']++;
      if (!ok || proposals.length >= 3) return ok;
      if (!genuine) genuine = { m, pt, height: m.height };
      const kept = e._copied;
      const alone = (v, bytes) => {
        e._copied = { h: -1, rounds: new Map() }; // (as if nothing had been taken for the round)
        return sound(v, bytes);
      };
      const b = m.block;
      const other = net.ops.find((o) => o.address !== m.proposer).address;
      const changed = {
        "a field of someone's invention in the message": { ...m, junk: 'x' },
        'one in the block': { ...m, block: { ...b, junk: 'x' } },
        'another signature on the block': { ...m, block: { ...b, sig: flip(b.sig) } },
        'another signature on the proposal': { ...m, sig: flip(m.sig) },
        'a signature of the block before changed': {
          ...m,
          block: {
            ...b,
            lastCommit: { ...b.lastCommit, sigs: b.lastCommit.sigs.map((s, i) => (i ? s : { ...s, s: flip(s.s) })) },
          },
        },
        'one of them left out': {
          ...m,
          block: { ...b, lastCommit: { ...b.lastCommit, sigs: b.lastCommit.sigs.slice(1) } },
        },
        'a commit of its own': { ...m, block: { ...b, commit: b.lastCommit } },
        'transactions in it': { ...m, block: { ...b, txs: [{ x: 1 }] } },
        'its (no) transactions written another way': { ...m, block: { ...b, txs: undefined, txIds: [] } },
        'another height': { ...m, height: m.height + 1, block: { ...b, height: b.height + 1 } },
        'another round': { ...m, round: m.round + 1 },
        'another proposer': { ...m, proposer: other },
        'sent again, with a number no signature is over': { ...m, resend: 0.5 },
        "the proposal's signature in capitals": { ...m, sig: m.sig.toUpperCase() },
        "the block's signature in capitals": { ...m, block: { ...b, sig: b.sig.toUpperCase() } },
        'its parts in another order': {
          sig: m.sig,
          proposer: m.proposer,
          block: b,
          validRound: m.validRound,
          round: m.round,
          height: m.height,
          kind: m.kind,
        },
      };
      assert.ok(m.sig.toUpperCase() !== m.sig && b.sig.toUpperCase() !== b.sig);
      const found = {};
      for (const [name, v] of Object.entries(changed)) found[name] = alone(v, frameOf('cons', v));
      // the same message, written otherwise
      const text = pt.toString('latin1');
      const spaced = text.replace('{"t":"gossip",', '{"t":"gossip", ');
      const twice = text.replace('"kind":"proposal",', '"kind":"x","kind":"proposal",');
      assert.ok(spaced !== text && twice !== text && JSON.stringify(JSON.parse(twice).d.body) === JSON.stringify(m));
      found['a space in the frame'] = alone(m, Buffer.from(spaced, 'latin1'));
      found['a key twice'] = alone(JSON.parse(twice).d.body, Buffer.from(twice, 'latin1'));
      // another proposal was taken for the round
      e._copied = { h: m.height, rounds: new Map([[m.round, 'ab'.repeat(32)]]) };
      found['another frame taken for the round before it'] = sound(m, pt);
      found['the proposal itself'] = alone(m, pt) && sound(m, pt);
      e._copied = kept;
      proposals.push(found);
      return ok;
    };
    const reports = [];
    const lr = e.p2p.lazy.get('netstat');
    const soundReport = lr.sound;
    lr.sound = (r, pt) => {
      const ok = soundReport(r, pt);
      if (!ok) refused.netstat++;
      if (!ok || reports.length >= 2) return ok;
      const at = e._reportCopied.get(r.node);
      const found = { 'a second from the node within twenty seconds': soundReport(r, pt) };
      const alone = (v, bytes) => {
        e._reportCopied.delete(r.node); // (as if none had been taken from the node)
        return soundReport(v, bytes);
      };
      const text = pt.toString('latin1');
      found["a field of someone's invention"] = alone({ ...r, junk: 1 }, frameOf('netstat', { ...r, junk: 1 }));
      found['another figure'] = alone({ ...r, up: r.up + 1 }, frameOf('netstat', { ...r, up: r.up + 1 }));
      found['another node'] = alone(
        { ...r, node: 'umb1' + 'ab'.repeat(20) },
        frameOf('netstat', { ...r, node: 'umb1' + 'ab'.repeat(20) }),
      );
      found['a space in the frame'] = alone(
        r,
        Buffer.from(text.replace('{"t":"gossip",', '{"t":"gossip", '), 'latin1'),
      );
      const spacedSig = { ...r, sig: r.sig + ' ' };
      found['a signature written another way'] = alone(spacedSig, frameOf('netstat', spacedSig));
      const urlKey = { ...r, dsaPub: r.dsaPub.replace(/\+/g, '-').replace(/\//g, '_') };
      assert.ok(urlKey.dsaPub !== r.dsaPub);
      found['its key written another way'] = alone(urlKey, frameOf('netstat', urlKey));
      found['the report itself'] = alone(r, pt);
      e._reportCopied.set(r.node, at);
      reports.push(found);
      return ok;
    };
    const h0 = net.height();
    // (payments, so that some blocks have transactions: a proposal names those by ID)
    const paying = setInterval(() => {
      try {
        net.nodes[0].send({ to: net.ops[2].address, amount: 1 });
      } catch (_) {
        /* (a payment that could not be made this moment: the next one will) */
      }
    }, 300);
    await waitFor(
      () => proposals.length >= 3 && reports.length >= 1 && withTxs.sound >= 3 && net.lowest() >= h0 + 8,
      90000,
      'proposals (some with payments in their blocks) and a traffic report to come as copies',
    ).finally(() => clearInterval(paying));
    assert.strictEqual(
      withTxs.refused,
      0,
      'a proposal whose block has payments in it is taken as copies like any other',
    );
    for (const found of proposals) {
      assert.strictEqual(found['the proposal itself'], true);
      for (const [name, was] of Object.entries(found))
        if (name !== 'the proposal itself')
          assert.strictEqual(was, false, `a proposal as copies with ${name} was taken`);
    }
    for (const found of reports) {
      assert.strictEqual(found['the report itself'], true);
      for (const [name, was] of Object.entries(found))
        if (name !== 'the report itself') assert.strictEqual(was, false, `a report as copies with ${name} was taken`);
    }
    // the block it proposed is decided by now: the same proposal is neither taken nor asked for whole
    assert.ok(e.chain.height >= genuine.height);
    assert.strictEqual(sound(genuine.m, genuine.pt), null, 'a proposal for a block the chain has is dropped');
    // rubbish made of true signatures, sent as copies by a peer: nothing is done with it
    const y = net.nodes[2];
    const link = e.p2p.peers.get(y.p2p.id); // (this node's end of its link to y)
    const sigs = [...y.p2p.lazyStore.values()]
      .filter((x) => x.kind === 'cons')
      .map((x) => JSON.parse(x.pt.toString()).d.body)
      .filter((v) => v.kind === 'vote' && v.type === 'precommit')
      // (the newest may not have reached this node yet: a copy of one it lacks is another case)
      .filter((v) => [...e.p2p.lazyStore.values()].some((x) => x.kind === 'cons' && x.pt.includes(v.sig)))
      .slice(-4)
      .map((v) => v.sig);
    const rubbish = {
      kind: 'proposal',
      height: e.chain.height + 1,
      round: 0,
      validRound: -1,
      block: { height: e.chain.height + 1, lastCommit: { round: 0, sigs: sigs.map((s) => ({ v: 'x', s })) } },
      proposer: y.wallet.address,
      sig: 'ab'.repeat(3309),
    };
    const rpt = frameOf('cons', rubbish);
    const rid = consId(rubbish, rpt, sha(rpt));
    const ref = y.p2p._pieces('cons', rubbish, rpt, rid);
    assert.ok(ref && ref.buf.length * 3 < rpt.length, 'it can be written as copies');
    const before = { ...e.p2p.packStats };
    const events = [];
    const note = (kind, body) => events.push(body);
    e.p2p.on('gossip', note);
    P2P.Peer.prototype._plain.call(link, Buffer.concat([Buffer.from([5]), ref.buf]), ref.buf.length + 17);
    e.p2p.off('gossip', note);
    assert.strictEqual(e.p2p.packStats.unsound, before.unsound + 1, 'it is put together and found not sound');
    assert.ok(
      !events.some((x) => x && x.sig === rubbish.sig) && !e.p2p.lazyStore.has(rid) && !e.p2p.lazyHave.has(rid),
      'and is neither handed to the engine, nor kept, nor passed on',
    );
    const w = e.p2p.lazyWant.get(rid);
    assert.ok(w && w.whole === true, 'it is asked for whole, which would cost its sender all of it');
    clearTimeout(w.timer);
    e.p2p.lazyWant.delete(rid);
    // meanwhile the network went on, its proposals as copies
    refused.cons--; // (the rubbish)
    const m = await net.measure(6);
    net.sameChain(m.from + 1, m.to);
    const stats = net.vals().reduce(
      (t, x) => ({
        byCopy: t.byCopy + x.p2p.packStats.byCopy,
        missing: t.missing + x.p2p.packStats.missing,
        unsound: t.unsound + x.p2p.packStats.unsound,
      }),
      { byCopy: 0, missing: 0, unsound: 0 },
    );
    assert.ok(stats.byCopy >= 30, `proposals and reports went as copies (${stats.byCopy} frames)`);
    // (a traffic report is taken as copies once in twenty seconds a node, and here they come
    // every second and a half: those are asked for whole, as they should be)
    assert.ok(
      (stats.missing + refused.cons) * 5 <= stats.byCopy,
      `and nearly all proposals were taken that way (${stats.missing} frames lacked a copy, ${refused.cons} proposals were not sound, of ${stats.byCopy})`,
    );
    assert.ok(refused.netstat > 0, 'more than one report from a node in twenty seconds is not');
    ok(
      `what is taken as copies (4 validators): a true proposal is, ${Object.keys(proposals[0]).length - 1} ways of changing one are not (a field more, a signature or a number changed or written in capitals, a space in the frame, a second for the round...), ` +
        `nor ${Object.keys(reports[0]).length - 1} of changing a traffic report; proposals of blocks with payments in them are taken too (${withTxs.sound}); rubbish made of true signatures is put together, found not sound and passed on to nobody. ` +
        `Of ${stats.byCopy} frames sent as copies, ${stats.missing} lacked a copy and ${refused.cons} proposals were not sound and came whole (and ${refused.netstat} traffic reports, which here come every second and a half and are taken as copies once in twenty)`,
    );
    await net.stop();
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
    // (1.9.0) of two nodes that both have a vote one names it to the other, not both
    assert.ok(l.spared * 3 >= l.told, `a third or more of the tellings are never sent (${l.spared} of ${l.told})`);
    // (1.9.0) and a vote goes out as little more than its signature
    const cons = l.byKind.get('gossip cons');
    assert.ok(
      cons.bytes / cons.frames < 4200,
      `votes and proposals go out packed (${Math.round(cons.bytes / cons.frames)} bytes a frame)`,
    );
    assert.ok(
      l.perBlock < f.perBlock * 1.25 + 0.1,
      `blocks come as fast (${l.perBlock.toFixed(2)} s against ${f.perBlock.toFixed(2)} s)`,
    );
    ok(
      `7 validators, all linked: a block costs each node ${kb(l.bytesPerNodeBlock)} instead of ${kb(f.bytesPerNodeBlock)} (${(f.bytesPerNodeBlock / l.bytesPerNodeBlock).toFixed(1)} times less), ` +
        `${votes(l).toFixed(0)} vote and proposal frames sent per node instead of ${votes(f).toFixed(0)} (${Math.round(cons.bytes / cons.frames)} bytes each, packed), ${l.spared} of ${l.told} tellings never sent, ` +
        `${dups} frames arrived twice instead of ${f.dups.reduce((a, b) => a + b, 0)}, a block every ${l.perBlock.toFixed(2)} s as before (${f.perBlock.toFixed(2)} s)`,
    );
    await lazy.stop();
  }

  // ---------------------------------------------------------------------------------------
  if (run(7)) {
    toFlooders.gh = toFlooders.gw = 0;
    // (and one of those that tell does so as 1.8.0 did: --plain-gossip)
    const mixed = await network('mixed', 7, {
      opts: (i) => (i % 2 ? { floodGossip: true } : i === 2 ? { plainGossip: true } : {}),
    });
    const m = await mixed.measure(12);
    mixed.sameChain(m.from + 1, m.to);
    const signers = new Set();
    for (let h = m.from + 1; h <= m.to; h++)
      for (const s of mixed.nodes[0].chain.getBlock(h).commit.sigs) signers.add(s.v);
    assert.strictEqual(signers.size, 7, 'validators of both kinds sign');
    assert.ok(mixed.nodes.every((e, i) => e.p2p.caps.includes('lazy1') === !(i % 2)));
    assert.ok(mixed.nodes.every((e, i) => e.p2p.caps.includes('pack1') === (!(i % 2) && i !== 2)));
    assert.ok(mixed.nodes[2].p2p.lazyHoldMs === 0 && mixed.nodes[0].p2p.lazyHoldMs === 150);
    assert.strictEqual(
      mixed.nodes[2].p2p.packStats.unpacked,
      0,
      'a node that takes nothing packed is sent nothing packed',
    );
    assert.ok(mixed.nodes[0].p2p.packStats.unpacked > 0);
    assert.strictEqual(toFlooders.gh + toFlooders.gw, 0, 'a node that floods is never told or asked');
    assert.ok(m.told > 0, 'the others tell each other');
    if (lazyCost)
      assert.ok(m.bytesPerNodeBlock > lazyCost.bytesPerNodeBlock, 'and it costs more than a network that all tells');
    ok(
      `3 validators that flood as older releases do and 4 that tell (one of them as 1.8.0 did, nothing packed): one chain, ${m.blocks} blocks signed by all 7, a block every ${m.perBlock.toFixed(2)} s, ${kb(m.bytesPerNodeBlock)} per node and block`,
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
    // An older release floods (up to 1.7.2), or tells but takes nothing packed (1.8.0).
    const oldTells = (OLD.P2P.DEFAULT_CAPS || OLD.P2P.CAPS || []).includes('lazy1');
    assert.ok(
      !(OLD.P2P.DEFAULT_CAPS || OLD.P2P.CAPS || []).includes('pack1'),
      `${OLD.name} does not know packed frames (or this test shows nothing)`,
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
    assert.ok(net.nodes.every((e, i) => e.p2p.caps.includes('lazy1') === (oldTells || !isOld[i])));
    assert.ok(net.nodes.every((e, i) => e.p2p.caps.includes('pack1') === !isOld[i]));
    if (oldTells) assert.ok(fromOld.gh > 0 && fromOld.gw >= 0, 'the older release tells too');
    for (let i = 0; i < 3; i++) {
      await change(i, UmbraEngine, false);
      costs.push(await stage(`${2 - i} old, ${4 + i} new`, 6));
    }
    assert.strictEqual(toFlooders.gh + toFlooders.gw, 0, 'a node that floods is never told or asked');
    if (!oldTells) assert.strictEqual(fromOld.gh + fromOld.gw, 0);
    assert.strictEqual(packedOut.toOthers, 0, 'a node of the older release is never sent a packed frame');
    const kbs = costs.map((m) => m.bytesPerNodeBlock);
    // (how much a mixed network costs depends on the older release and on the moment: an old
    // node floods, and since 1.7.1 a node sends its votes again to a validator that connects.
    // What must hold: with all six on this release it is a fraction of any mix with a release
    // that floods, and less than any mix with one that tells and takes nothing packed.)
    assert.ok(
      oldTells
        ? kbs[3] < Math.min(kbs[0], kbs[1], kbs[2]) && kbs[3] * 1.4 < kbs[0]
        : kbs[3] * 2 < Math.min(kbs[0], kbs[1], kbs[2]),
      `with all six on this release a block costs less than in any mix (${kbs.map(kb).join(', ')})`,
    );
    const dupsAll = costs[3].dups.reduce((a, b) => a + b, 0);
    assert.ok(dupsAll <= costs[3].blocks * 6, `then hardly a frame arrives twice (${dupsAll})`);
    // and back: a validator put back on the older release, on the same folder
    await change(4, OLD.UmbraEngine, true);
    const backCost = await stage('one put back on the older release', 6);
    assert.ok(net.nodes[4].p2p.caps.includes('lazy1') === oldTells && !net.nodes[4].p2p.caps.includes('pack1'));
    assert.strictEqual(toFlooders.gh + toFlooders.gw + (oldTells ? 0 : fromOld.gh + fromOld.gw), 0);
    assert.strictEqual(packedOut.toOthers, 0);
    ok(
      `${OLD.name} and this release as validators of one network (real code of both): one chain, all six signing at every step. ` +
        `Per node and block: ${kb(kbs[0])} with three on each, then ${kb(kbs[1])}, ${kb(kbs[2])} and ${kb(kbs[3])} as the three old ones were stopped and started on this release one after the other; ` +
        `${kb(backCost.bytesPerNodeBlock)} with one put back on ${OLD.name}. ` +
        (oldTells
          ? 'The older release tells and is told as it does among its own, and was never sent a packed frame'
          : 'No node of the older release was told or asked anything, or sent a packed frame'),
    );
    await net.stop();
  }

  assert.strictEqual(packedOut.toOthers, 0, 'no packed frame went to a peer that had not said it takes them');
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} gossip checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e && e.stack ? e.stack : e);
  process.exit(1);
});
