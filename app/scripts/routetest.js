'use strict';
/*
 * The private route (src/network/onion.js, src/network/route.js): private payments leave a
 * wallet through a chance tunnel and are passed on by webhosts, each of which opens one
 * layer. Checked here:
 *   - the cell format, against a second writer made from its description
 *   - what a webhost does with a cell, and what it refuses
 *   - what a wallet does: which webhosts it picks, when it sends, when it gives up
 *   - on a real network of five webhosts with a light wallet and full nodes: a payment
 *     arrives, and no node was handed it by the wallet that made it
 * Run: npm run test:route
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const nodeCrypto = require('crypto');
const { EventEmitter } = require('events');
const C = require('../src/core/crypto');
const O = require('../src/network/onion');
const { PrivateRoute, routeOptions, ttlFor, CAP, CELL_IN, CELL_HOP } = require('../src/network/route');
const { Reporter } = require('../src/network/traffic');
const SH = require('../src/core/shielded');
const { encodeTx } = require('../src/core/txcodec');
const { Chain, DECIMALS, signTx } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { showsSender } = require('../src/vpn/outside');

let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await sleep(50);
  }
  throw new Error('timed out waiting for: ' + what);
}
const rnd = (len) => nodeCrypto.randomBytes(len);
const addrOf = () => 'umb1' + rnd(20).toString('hex');
const CHAIN = 'umbra-routetest';

/* ---------- stand-ins for the parts a route talks to ---------- */
class FakePeer {
  constructor(id, { wallet = null, caps = [CAP] } = {}) {
    Object.assign(this, { id, wallet, caps: new Set(caps), ready: true, sent: [], cells: [] });
  }
  send(t, d) {
    this.sent.push([t, d]);
  }
  sendCell(b) {
    this.cells.push(Buffer.from(b));
  }
  heavyOk() {
    return true;
  }
}
class FakeP2P extends EventEmitter {
  constructor() {
    super();
    this.peers = new Map();
    this.book = new Set();
    this.dialed = [];
  }
  dial(a) {
    this.dialed.push(a);
  }
  add(p) {
    this.peers.set(p.id, p);
    this.emit('peer', p);
    return p;
  }
}
/** A webhost: its keys and the record the chain has of it. */
function host(i, endpoint) {
  const k = C.provider().kem.keygen();
  const address = addrOf();
  return {
    address,
    kemPublicKey: k.publicKey,
    kemSecretKey: k.secretKey,
    record: { kemPub: C.toHex(k.publicKey), endpoint: endpoint || `host${i}.example:7447` },
    keys: { kemSecret: k.secretKey, kemPub: k.publicKey, chainId: CHAIN },
  };
}
/** A route object for `wallet`, with stand-in links. opts: more constructor options. */
function setup(wallet, hosts, opts = {}) {
  const p2p = new FakeP2P();
  const mesh = { plain: false, refuseTunnels: false, hosting: new Map(), tunnel: null };
  const world = { height: 1000, delivered: [], done: new Set(), logs: [] };
  const webhosts = new Map(hosts.map((h) => [h.address, h.record]));
  const route = new PrivateRoute({
    p2p,
    mesh,
    wallet,
    chainId: CHAIN,
    getWebhosts: () => webhosts,
    getHeight: () => world.height,
    isDone: (id) => world.done.has(id),
    deliver: (b) => {
      world.delivered.push(Buffer.from(b));
      return world.deliverOk !== false;
    },
    log: (k, t) => world.logs.push(t),
    delayMs: 20,
    holdMs: 0, // (no longer hold at the second webhost, unless a check asks for one)
    quietHoldMs: 0,
    retryMs: 90_000,
    coverMs: 0,
    ...opts,
  });
  return { route, p2p, mesh, world, webhosts };
}
/** A customer's cell as it arrives at a webhost through tunnel `sid`. */
const fromCustomer = (sid, cell, tag = rnd(4)) =>
  Buffer.concat([Buffer.from([CELL_IN]), Buffer.from(sid, 'hex'), tag, cell]);
const fromWebhost = (cell) => Buffer.concat([Buffer.from([CELL_HOP]), cell]);
const cellTo = (hops, payload, more = {}) =>
  O.build({
    hops: hops.map((h) => ({ address: h.address, kemPub: h.kemPublicKey })),
    chainId: CHAIN,
    payload,
    expiry: 1024,
    ...more,
  });

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);
  const P = C.provider();

  /* ================================================================ cells */
  {
    // every payment a class is for fits it, in both forms of proof, with room for the rest
    const fits = { 0: [1, 2], 1: [4], 2: [8] };
    for (const [c, shapes] of Object.entries(fits))
      for (const s of shapes)
        for (const form of [1, 2])
          assert.ok(
            O.ROOMS[c] >= SH.PROOF_BYTES(s, form) + 8192,
            `class ${c} holds a ${s}-note payment (form ${form})`,
          );
    assert.equal(O.classFor(1), 0);
    assert.equal(O.classFor(O.ROOMS[0]), 0);
    assert.equal(O.classFor(O.ROOMS[0] + 1), 1);
    assert.equal(O.classFor(O.ROOMS[2] + 1), -1);
    assert.deepEqual(
      O.SIZES,
      O.ROOMS.map((r) => 4 + r + 4 * O.LAYER),
    );
    assert.equal(O.LAYER, 2 + 1088 + 16 + 64 + 16);
    const hosts = [0, 1, 2, 3].map((i) => host(i));
    for (let hops = 1; hops <= 4; hops++)
      for (const cls of [0, 1, 2]) {
        const payload = rnd(1 + nodeCrypto.randomInt(O.ROOMS[cls]));
        const delays = [10, 250, 4000, 70];
        let cell = cellTo(hosts.slice(0, hops), payload, { cls, delays, expiry: 7040 });
        const ids = new Set();
        for (let i = 0; i < hops; i++) {
          assert.equal(cell.length, O.SIZES[cls], 'the same size at every webhost');
          const o = O.open(cell, hosts[i].keys);
          ids.add(o.id);
          assert.deepEqual([o.cls, o.expiry, o.left, o.delayMs], [cls, 7040, hops - 1 - i, delays[i]]);
          if (i < hops - 1) {
            assert.deepEqual([o.kind, o.next], [O.KIND.FORWARD, hosts[i + 1].address]);
            // what a webhost holds after opening its layer says nothing it wasn't told: no
            // other webhost's key opens it
            for (const other of hosts)
              if (other !== hosts[i + 1]) assert.throws(() => O.open(O.pad(o.body, cls), other.keys));
            cell = O.pad(o.body, cls);
          } else {
            assert.equal(o.kind, O.KIND.EXIT);
            assert.ok(o.body.equals(payload), 'the last webhost gets the payment, byte for byte');
          }
        }
        assert.equal(ids.size, hops, 'a cell has another number at each webhost');
      }
    // a cover cell: handled like a payment until its last webhost opens it
    let cover = cellTo(hosts.slice(0, 3), null);
    assert.equal(cover.length, O.SIZES[0]);
    for (let i = 0; i < 3; i++) {
      const o = O.open(cover, hosts[i].keys);
      if (i < 2) cover = O.pad(o.body, 0);
      else assert.deepEqual([o.kind, o.body], [O.KIND.DROP, null]);
    }
    assert.throws(() => cellTo(hosts.slice(0, 2), rnd(O.ROOMS[2] + 1)), /too large/);
    assert.throws(() => cellTo([], rnd(10)), /1 to 4 webhosts/);
    assert.throws(() => cellTo([...hosts, hosts[0]], rnd(10)), /1 to 4 webhosts/);
    ok(
      `cells: three sizes (${O.SIZES.map((s) => Math.round(s / 1024) + ' KB').join(', ')}) with room for every private payment; through one to four webhosts each learns the next one, its delay and the expiry and nothing else opens; the last gets the payment byte for byte; a cover cell ends as nothing`,
    );
  }

  {
    // changed anywhere, a cell opens nowhere
    const hosts = [0, 1, 2].map((i) => host(i));
    const payload = rnd(5000);
    const cell = cellTo(hosts, payload);
    const inner = O.LAYER + 4 + O.ROOMS[0] + 2 * O.LAYER; // the first layer's own bytes: its head, its route, its body
    const spots = [0, 1, 2, 500, 1089, 1090, 1105, 1106, 1150, 1169, 1170, 1185, 1186, 1200, 90_000, inner - 1];
    for (const at of spots) {
      const bad = Buffer.from(cell);
      bad[at] ^= 1;
      assert.throws(() => O.open(bad, hosts[0].keys), `a bit changed at byte ${at}`);
    }
    // (the padding after it is not part of the cell: a webhost throws it away)
    const padded = Buffer.from(cell);
    padded[inner] ^= 0xff;
    padded[cell.length - 1] ^= 0xff;
    assert.equal(O.open(padded, hosts[0].keys).next, hosts[1].address);
    // the second layer too: what the first webhost passes on can't be marked for the third to find
    const second = O.pad(O.open(cell, hosts[0].keys).body, 0);
    for (const at of [3, 1100, 1175, 1190, 50_000]) {
      const bad = Buffer.from(second);
      bad[at] ^= 0x80;
      assert.throws(() => O.open(bad, hosts[1].keys));
    }
    // not for this webhost, not for this chain, not the size of a cell
    assert.throws(() => O.open(cell, hosts[1].keys));
    assert.throws(() => O.open(cell, { ...hosts[0].keys, chainId: 'another-chain' }));
    assert.throws(() => O.open(cell, { ...hosts[0].keys, kemPub: hosts[1].kemPublicKey }));
    assert.throws(() => O.open(cell.subarray(1), hosts[0].keys), /size of a cell/);
    assert.throws(() => O.open(Buffer.concat([cell, Buffer.alloc(1)]), hosts[0].keys), /size of a cell/);
    assert.throws(() => O.open('cell', hosts[0].keys), /not a cell/);
    // the same cell has the same number whenever it arrives; two cells for the same payment
    // by the same webhosts have nothing in common
    assert.equal(O.open(cell, hosts[0].keys).id, O.open(Buffer.from(cell), hosts[0].keys).id);
    const again = cellTo(hosts, payload);
    assert.notEqual(O.open(again, hosts[0].keys).id, O.open(cell, hosts[0].keys).id);
    // (compared: the key-exchange bytes and everything after the head. What lies between is
    // the same in every cell: zeros up to the room an ML-KEM-768 ciphertext takes.)
    const kem = cell.readUInt16BE(0);
    assert.equal(again.readUInt16BE(0), kem);
    let same = 0;
    let of = 0;
    for (let i = 2; i < inner; i++) {
      if (i >= 2 + kem && i < 1090) continue;
      of++;
      if (again[i] === cell[i]) same++;
    }
    assert.ok(same < of / 100, `two cells for one payment share no bytes beyond chance (${same} of ${of})`);
    ok(
      'a cell changed in any one bit (its key exchange, its route, its body, at the first webhost or the second) opens nowhere; neither does one made for another webhost or another chain; the padding is no part of it; the same payment sent twice makes two cells with nothing in common',
    );
  }

  {
    // The format, written a second time from its description (onion.js, top), with Node's own
    // HKDF and AES-GCM: what this writes, open() reads, and what departs from it is refused.
    const h = host(0);
    const LABEL = 'umbra/route/v1';
    const sha = (...parts) => {
      const x = nodeCrypto.createHash('sha256');
      for (const p of parts) x.update(p);
      return x.digest();
    };
    const byHand = ({ cls = 0, kind = 2, delay = 7, expiry = 640, next = null, body, len, tweak = {} }) => {
      const e = P.kem.encapsulate(h.kemPublicKey);
      const head = Buffer.alloc(1090);
      head.writeUInt16BE(e.cipherText.length, 0);
      Buffer.from(e.cipherText).copy(head, 2);
      if (tweak.head) tweak.head(head);
      const okm = Buffer.from(
        nodeCrypto.hkdfSync('sha256', e.sharedSecret, sha(head, h.kemPublicKey), `${LABEL}/${CHAIN}`, 104),
      );
      const route = Buffer.alloc(64);
      route[0] = 1;
      route[1] = kind;
      route.writeUInt16BE(delay, 2);
      route.writeUInt32BE(expiry, 4);
      route.writeUInt32BE(len ?? body.length, 8);
      if (next) Buffer.from(next.slice(4), 'hex').copy(route, 12);
      if (tweak.route) tweak.route(route);
      const seal = (key, iv, part, plain) => {
        const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
        c.setAAD(Buffer.concat([Buffer.from(LABEL), Buffer.from([1, tweak.aadCls ?? cls, part])]));
        const ct = Buffer.concat([c.update(plain), c.final()]);
        return [c.getAuthTag(), ct];
      };
      const cell = Buffer.concat([
        head,
        ...seal(okm.subarray(0, 32), okm.subarray(32, 44), 1, route),
        ...seal(okm.subarray(44, 76), okm.subarray(76, 88), 2, body),
      ]);
      return {
        cell: Buffer.concat([cell, rnd(O.SIZES[cls] - cell.length)]),
        id: okm.subarray(88, 104).toString('hex'),
      };
    };
    const exitBody = (payload, cls = 0) => {
      const b = Buffer.alloc(4 + O.ROOMS[cls]);
      b.writeUInt32BE(payload.length, 0);
      payload.copy(b, 4);
      return b;
    };
    const pay = rnd(321);
    const good = byHand({ body: exitBody(pay) });
    const o = O.open(good.cell, h.keys);
    assert.deepEqual([o.id, o.kind, o.delayMs, o.expiry, o.left, o.next], [good.id, O.KIND.EXIT, 70, 640, 0, null]);
    assert.ok(o.body.equals(pay));
    // one layer more, by hand around a cell from build()
    const nextHost = host(1);
    const innerCell = cellTo([nextHost], pay).subarray(0, O.LAYER + 4 + O.ROOMS[0]);
    const fwd = O.open(byHand({ kind: 1, next: nextHost.address, body: innerCell }).cell, h.keys);
    assert.deepEqual([fwd.kind, fwd.next, fwd.left], [O.KIND.FORWARD, nextHost.address, 1]);
    assert.ok(O.open(O.pad(fwd.body, 0), nextHost.keys).body.equals(pay));
    // what is not written the one way a cell is written
    // (An ML-KEM-768 key exchange fills its room, so no byte lies after it. There the head is
    // made to say that the key exchange is one byte shorter, which puts its last byte after
    // it; that byte is then set. Setting it alone would change nothing in one run of 256.)
    const afterKeyExchange = (x) => {
      const n = x.readUInt16BE(0);
      if (2 + n === x.length) x.writeUInt16BE(n - 1, 0);
      x[x.length - 1] |= 1;
    };
    const refused = {
      'a set byte after the key exchange': { body: exitBody(pay), tweak: { head: afterKeyExchange } },
      'a set byte in the unused part of the route': { body: exitBody(pay), tweak: { route: (r) => (r[40] = 1) } },
      'a next webhost named by a cell that ends here': { body: exitBody(pay), tweak: { route: (r) => (r[20] = 1) } },
      'another version': { body: exitBody(pay), tweak: { route: (r) => (r[0] = 2) } },
      'an unknown kind': { body: exitBody(pay), kind: 9 },
      'passed on with nothing to pass': { body: exitBody(pay), kind: 1, next: nextHost.address },
      'ending here with a layer left': { body: innerCell, kind: 2 },
      'a body of no known length': { body: Buffer.alloc(4 + O.ROOMS[0] + 7) },
      'a length that is not the body': { body: exitBody(pay), len: 4 + O.ROOMS[0] + O.LAYER },
      'made as another class': { body: exitBody(pay), tweak: { aadCls: 1 } },
      'a payment of no bytes': { body: exitBody(Buffer.alloc(0)) },
    };
    for (const [what, spec] of Object.entries(refused)) assert.throws(() => O.open(byHand(spec).cell, h.keys), what);
    ok(
      `the format matches its description: a cell written by a second writer (HKDF-SHA256 and AES-256-GCM as Node has them) opens with the number it was given, and ${Object.keys(refused).length} departures from the one way a cell is written are each refused`,
    );
  }

  /* ================================================================ a webhost */
  const A = host(1);
  const B = host(2);
  const D = host(3);
  const E = host(4);
  const OLD = host(5); // a webhost on an older version: it says nothing of passing cells on
  const all = [A, B, D, E, OLD];
  const payment = rnd(3000);
  /** Webhost A with customer `cust` (tunnel session `sid`) and links to B and D. */
  const webhostA = (opts = {}) => {
    const s = setup(A, all, { relay: true, ...opts });
    const cust = s.p2p.add(new FakePeer('umb1' + 'c1'.repeat(20), { wallet: addrOf(), caps: ['light'] }));
    const sid = rnd(16).toString('hex');
    s.mesh.hosting.set(sid, { peerId: cust.id, expires: Date.now() + 30_000 });
    const pb = s.p2p.add(new FakePeer('umb1' + 'b2'.repeat(20), { wallet: B.address }));
    const pd = s.p2p.add(new FakePeer('umb1' + 'd3'.repeat(20), { wallet: D.address }));
    return { ...s, cust, sid, pb, pd };
  };
  const acks = (peer) => peer.sent.filter(([t]) => t === 'mix-ack').map(([, d]) => d);

  {
    const w = webhostA();
    const tag = rnd(4);
    const cell = cellTo([A, B, D], payment, { delays: [400, 0, 0] });
    const t0 = Date.now();
    w.p2p.emit('cell', w.cust, fromCustomer(w.sid, cell, tag));
    assert.deepEqual(acks(w.cust), [{ tag: tag.toString('hex'), ok: true }], 'taken, and said so at once');
    assert.equal(w.pb.cells.length, 0, 'held for the time the cell asks');
    await sleep(60);
    assert.equal(w.pb.cells.length, 0);
    await waitFor(() => w.pb.cells.length === 1, 2000, 'the cell to be passed on');
    assert.ok(Date.now() - t0 >= 390, 'not before its time');
    const out = w.pb.cells[0];
    assert.equal(out[0], CELL_HOP);
    assert.equal(out.length, 1 + O.SIZES[0], 'as large as it came');
    assert.equal(w.pd.cells.length, 0, 'to the webhost it names and no other');
    // it is the next webhost's cell: B opens it and learns D comes next
    const atB = O.open(out.subarray(1), B.keys);
    assert.deepEqual([atB.kind, atB.next], [O.KIND.FORWARD, D.address]);
    assert.ok(!out.subarray(1).equals(cell) && out.indexOf(payment) < 0);
    assert.deepEqual([w.route.stats.taken, w.route.stats.forwarded], [1, 1]);
    // only through a tunnel that customer has open with this webhost
    const other = w.p2p.add(new FakePeer('umb1' + 'c9'.repeat(20), { wallet: addrOf(), caps: ['light'] }));
    w.p2p.emit('cell', other, fromCustomer(w.sid, cellTo([A, B], payment)));
    w.p2p.emit('cell', w.cust, fromCustomer(rnd(16).toString('hex'), cellTo([A, B], payment)));
    assert.deepEqual([acks(other).length, acks(w.cust).length], [0, 1], 'no tunnel, no answer');
    // from another webhost: taken; from a peer that is no webhost: not looked at
    w.p2p.emit('cell', w.pd, fromWebhost(cellTo([A, B], payment, { delays: [0, 0] })));
    w.p2p.emit('cell', other, fromWebhost(cellTo([A, B], payment)));
    await waitFor(() => w.pb.cells.length === 2, 2000, 'a cell from a webhost to be passed on');
    assert.equal(w.route.stats.taken, 2);
    // a cell that another webhost passes here may ask for a long hold (15 seconds on average
    // and a minute at most; two minutes and eight for a quiet wallet's)...
    w.p2p.emit('cell', w.pd, fromWebhost(cellTo([A, B], payment, { delays: [400_000, 0] })));
    const asked = w.route.held[0].at - Date.now();
    assert.ok(asked > 398_000 && asked <= 400_000, String(asked));
    // ...but however long it asks to be held, not for more than eight minutes
    w.p2p.emit('cell', w.pd, fromWebhost(cellTo([A, B], payment, { delays: [650_000, 0] })));
    const until = w.route.held[1].at - Date.now();
    assert.ok(until > 478_000 && until <= 480_000, String(until));
    // and a customer's cell for ten seconds at most: a wallet asks its first webhost for a second or so
    w.route.buckets = new WeakMap();
    w.p2p.emit('cell', w.cust, fromCustomer(w.sid, cellTo([A, B], payment, { delays: [650_000, 0] })));
    assert.equal(w.route.held.length, 3);
    const mine = w.route.held[0].at - Date.now();
    assert.ok(mine > 8000 && mine <= 10_000, String(mine));
    w.route.stop();
    ok(
      "a webhost takes a customer's cell only through a tunnel that customer has open with it and says at once whether it took it; it holds the cell for the time asked (a customer's for ten seconds at most, one that another webhost passed to it for eight minutes) and passes it, as large as it came and with nothing of the payment to be seen, to the webhost it names; from a peer that is no webhost it takes none",
    );
  }

  {
    // each cell once; and none whose time has passed
    const w = webhostA();
    const cell = cellTo([A, B], payment, { delays: [0, 0] });
    // (the limits on how many cells a customer may send are checked further down: not in the way here)
    const send = (c, tag) => {
      w.route.buckets = new WeakMap();
      w.p2p.emit('cell', w.cust, fromCustomer(w.sid, c, tag));
    };
    send(cell, Buffer.from('00000001', 'hex'));
    await waitFor(() => w.pb.cells.length === 1, 2000, 'the first copy');
    // the same cell again, from the customer and from a webhost
    send(cell, Buffer.from('00000002', 'hex'));
    w.p2p.emit('cell', w.pd, fromWebhost(cell));
    await sleep(80);
    assert.equal(w.pb.cells.length, 1, 'passed on once');
    assert.deepEqual(acks(w.cust)[1], { tag: '00000002', ok: false, why: 'replay' });
    assert.equal(w.route.stats.dropped.replay, 2);
    // a cell is good until the block height it names, and may not name one far ahead
    w.world.height = 2000;
    send(cellTo([A, B], payment, { expiry: 1999 }), Buffer.from('00000003', 'hex'));
    send(cellTo([A, B], payment, { expiry: 2000 + 1025 }), Buffer.from('00000004', 'hex'));
    assert.deepEqual(
      acks(w.cust)
        .slice(2)
        .map((a) => a.why),
      ['expired', 'expired'],
    );
    send(cellTo([A, B], payment, { expiry: 2000, delays: [0, 0] }), Buffer.from('00000005', 'hex'));
    assert.equal(acks(w.cust)[4].ok, true, 'at its last height it is still taken');
    await waitFor(() => w.pb.cells.length === 2, 2000, 'that one to be passed on');
    // one whose expiry passes while it is held here is dropped, not passed on late: the last
    // webhost hands no payment to the network after the height its sender counted on
    const last = webhostA();
    last.world.height = 2000;
    last.p2p.emit('cell', last.pd, fromWebhost(cellTo([A], payment, { expiry: 2000, delays: [150] })));
    last.p2p.emit('cell', last.pd, fromWebhost(cellTo([A, B], payment, { expiry: 2000, delays: [150, 0] })));
    assert.equal(last.route.stats.taken, 2);
    last.world.height = 2001;
    await waitFor(() => last.route.stats.dropped.expired === 2, 3000, 'the held cells to be dropped');
    assert.deepEqual([last.world.delivered.length, last.pb.cells.length, last.route.heldBytes], [0, 0, 0]);
    last.route.stop();
    // its number is kept until then, and no longer
    assert.equal(w.route.seen.size, 2);
    w.world.height = 2001;
    w.route.tick();
    assert.equal(w.route.seen.size, 0);
    send(cell, Buffer.from('00000006', 'hex'));
    assert.deepEqual(
      acks(w.cust)[5],
      { tag: '00000006', ok: false, why: 'expired' },
      'by then the cell itself is too old',
    );
    w.route.stop();
    ok(
      "a webhost passes each cell on once: the same cell again is refused, whoever brings it; a cell is taken until the block height it names and not when that lies more than 1,024 blocks ahead, and one whose height passes while it is held is dropped rather than passed on late; a cell's number is forgotten only once the cell is too old to be taken",
    );
  }

  {
    // limits: what one customer and one webhost may send
    const w = webhostA();
    const send = (sid = w.sid) => {
      const tag = rnd(4);
      w.p2p.emit('cell', w.cust, fromCustomer(sid, cellTo([A, B], payment, { delays: [5000, 0] }), tag));
      return acks(w.cust).find((a) => a.tag === tag.toString('hex'));
    };
    assert.deepEqual([send().ok, send().ok, send().ok, send().ok], [true, true, true, true]);
    assert.deepEqual(send(), { tag: acks(w.cust)[4].tag, ok: false, why: 'busy' }, 'four at once from one customer');
    // (through whichever tunnel: the limit is the customer's)
    const sid2 = rnd(16).toString('hex');
    w.mesh.hosting.set(sid2, { peerId: w.cust.id, expires: Date.now() + 30_000 });
    assert.equal(send(sid2).why, 'busy');
    w.route.buckets.get(w.cust).in.t -= 10_500;
    assert.equal(send(sid2).ok, true, 'then one every ten seconds');
    assert.equal(send(sid2).why, 'busy');
    // from a webhost: forty at once, then one a second
    for (let i = 0; i < 45; i++) w.p2p.emit('cell', w.pd, fromWebhost(cellTo([A, B], payment, { delays: [5000, 0] })));
    assert.equal(w.route.stats.taken, 5 + 40);
    assert.equal(w.route.stats.dropped.rate, 3 + 5);
    // and what waits here is counted: no more than 64 MB of cells are held at once
    w.route.buckets = new WeakMap();
    const before = w.route.stats.taken;
    w.route.heldBytes = 64 * 1024 * 1024 - 1000;
    w.p2p.emit('cell', w.pd, fromWebhost(cellTo([A, B], payment, { delays: [5000, 0] })));
    assert.deepEqual([w.route.stats.taken, w.route.stats.dropped.busy], [before + 1, 1]);
    // and of that room, the cells of one webhost take a quarter at most: asking for long
    // holds, it could otherwise leave none for the cells others pass here
    w.route.heldBytes = 0;
    w.route.heldBy.set(D.address, 16 * 1024 * 1024 - 1000);
    w.route.buckets = new WeakMap();
    w.p2p.emit('cell', w.pd, fromWebhost(cellTo([A, B], payment, { delays: [5000, 0] })));
    assert.equal(w.route.stats.dropped.busy, 2, 'no more of this webhost for now');
    const held = w.route.held.length;
    w.p2p.emit('cell', w.pb, fromWebhost(cellTo([A, D], payment, { delays: [5000, 0] })));
    assert.deepEqual([w.route.held.length, w.route.stats.dropped.busy], [held + 1, 2], "another's is taken");
    assert.ok(w.route.heldBy.get(B.address) > 160_000);
    // (its share is counted by its address: a new link to the same webhost is not a new share)
    const again = w.p2p.add(new FakePeer('umb1' + 'dd'.repeat(20), { wallet: D.address }));
    w.p2p.emit('cell', again, fromWebhost(cellTo([A, B], payment, { delays: [5000, 0] })));
    assert.equal(w.route.stats.dropped.busy, 3);
    w.route.stop();
    ok(
      'limits at a webhost: four cells at once from one customer, then one every ten seconds; forty at once from another webhost, then one a second; 64 MB of cells waiting in all, a quarter of it at most from one webhost; what is over is refused, and a customer is told the webhost is busy',
    );
  }

  {
    // the next webhost
    const w = webhostA();
    const send = (hops, more) => {
      const tag = rnd(4);
      w.route.buckets = new WeakMap();
      w.p2p.emit('cell', w.cust, fromCustomer(w.sid, cellTo(hops, payment, { delays: [0, 0, 0], ...more }), tag));
      return acks(w.cust).find((a) => a.tag === tag.toString('hex'));
    };
    // not linked to it: a link to the address it registered, and the cell once that link is up
    assert.equal(send([A, E]).ok, true);
    await waitFor(() => w.p2p.dialed.length === 1, 2000, 'a link to be opened');
    assert.deepEqual(w.p2p.dialed, [E.record.endpoint]);
    assert.ok(w.p2p.book.has(E.record.endpoint));
    assert.equal(w.route.waiting.length, 1);
    const pe = w.p2p.add(new FakePeer('umb1' + 'e4'.repeat(20), { wallet: E.address }));
    assert.equal(pe.cells.length, 1, 'handed over as soon as the link is there');
    assert.equal(O.open(pe.cells[0].subarray(1), E.keys).kind, O.KIND.EXIT);
    assert.deepEqual([w.route.waiting.length, w.route.heldBytes], [0, 0]);
    // a link that never comes up: the cell is dropped after ten seconds
    w.p2p.peers.delete(pe.id);
    send([A, E]);
    await waitFor(() => w.route.waiting.length === 1, 2000, 'the cell to wait for its link');
    w.route.tick();
    assert.equal(w.route.waiting.length, 1);
    w.route.waiting[0].until -= 10_000;
    w.route.tick();
    assert.deepEqual([w.route.waiting.length, w.route.heldBytes, w.route.stats.dropped.unreachable], [0, 0, 1]);
    // a next webhost that is none, or this one itself: the customer is told at once
    const stranger = host(9);
    assert.deepEqual(send([A, stranger]).why, 'next');
    assert.deepEqual(send([A, A]).why, 'next');
    // one that runs an older version would not know what a cell is: it is sent none
    const pold = w.p2p.add(new FakePeer('umb1' + 'f5'.repeat(20), { wallet: OLD.address, caps: [] }));
    assert.equal(send([A, OLD]).ok, true);
    await sleep(60);
    assert.equal(pold.cells.length, 0);
    assert.equal(w.route.stats.dropped.next, 3);
    // an address that is no address to dial is not dialled
    const odd = host(8, 'javascript:alert(1)');
    w.webhosts.set(odd.address, odd.record);
    const dialed = w.p2p.dialed.length;
    send([A, odd]);
    await sleep(60);
    assert.equal(w.p2p.dialed.length, dialed);
    w.route.stop();
    ok(
      'the next webhost: over the link to it, or over a new link to the address it registered on the chain (the cell waits ten seconds for it at most); a cell that names no registered webhost, or this webhost itself, is refused; a webhost on an older version is sent none',
    );
  }

  {
    // the last webhost
    const w = webhostA();
    const from = (cell) => w.p2p.emit('cell', w.pd, fromWebhost(cell));
    from(cellTo([A], payment, { delays: [0] }));
    await waitFor(() => w.world.delivered.length === 1, 2000, 'the payment to leave the route');
    assert.ok(w.world.delivered[0].equals(payment));
    assert.deepEqual([w.route.stats.exited, w.pb.cells.length + w.pd.cells.length], [1, 0]);
    // a cover cell: counted, and nothing comes of it
    from(cellTo([A], null, { delays: [0] }));
    await sleep(60);
    assert.deepEqual([w.route.stats.coverSeen, w.world.delivered.length], [1, 1]);
    // what the node does not take as a private payment counts as refused
    w.world.deliverOk = false;
    from(cellTo([A], rnd(50), { delays: [0] }));
    await waitFor(() => w.world.delivered.length === 2, 2000, 'the second one');
    assert.deepEqual([w.route.stats.exited, w.route.stats.dropped.bad], [1, 1]);
    // sixty payments a minute leave the route here, no more
    w.world.deliverOk = true;
    w.route.exits = Array.from({ length: 59 }, () => Date.now());
    w.route.buckets = new WeakMap();
    from(cellTo([A], rnd(60), { delays: [0] }));
    from(cellTo([A], rnd(61), { delays: [0] }));
    await waitFor(() => w.route.stats.dropped.busy === 1, 2000, 'the one over the limit');
    assert.equal(w.world.delivered.length, 3);
    // a node that can hand a payment to no one (a wallet that only passes on) refuses to be last
    const noExit = setup(A, all, { relay: true, deliver: null });
    const pd2 = noExit.p2p.add(new FakePeer('umb1' + 'd3'.repeat(20), { wallet: D.address }));
    noExit.p2p.emit('cell', pd2, fromWebhost(cellTo([A], payment)));
    assert.equal(noExit.route.stats.dropped.next, 1);
    w.route.stop();
    noExit.route.stop();
    ok(
      'the last webhost hands the payment, byte for byte, to its own node and passes nothing on; a cover cell is counted and ends there; at most sixty payments a minute leave the route at one webhost',
    );
  }

  {
    // who passes cells on at all
    const cell = () => cellTo([A, B], payment, { delays: [0, 0] });
    const tryIt = (w) => {
      const tag = rnd(4);
      w.p2p.emit('cell', w.cust, fromCustomer(w.sid, cell(), tag));
      w.p2p.emit('cell', w.pd, fromWebhost(cell()));
      return acks(w.cust).find((a) => a.tag === tag.toString('hex'));
    };
    const cases = {
      'told not to': webhostA({ relay: false }),
      'no registered webhost': (() => {
        const w = webhostA();
        w.webhosts.delete(A.address);
        return w;
      })(),
      'registered with another key': (() => {
        const w = webhostA();
        w.webhosts.set(A.address, { ...A.record, kemPub: B.record.kemPub });
        return w;
      })(),
      'over its bandwidth limit for the day': (() => {
        const w = webhostA();
        w.mesh.refuseTunnels = true;
        return w;
      })(),
      plain: (() => {
        const w = webhostA();
        w.mesh.plain = true;
        return w;
      })(),
    };
    for (const [what, w] of Object.entries(cases)) {
      assert.equal(w.route.relaying(), false, what);
      assert.deepEqual([tryIt(w).ok, tryIt(w).why], [false, 'off'], what);
      await sleep(30);
      assert.deepEqual([w.pb.cells.length, w.route.stats.taken], [0, 0], what);
      assert.equal(w.route.wantsLink(w.pb), false);
      w.route.stop();
    }
    // asked who passes cells on, a webhost names the webhosts it is linked to that do, and itself
    const w = webhostA();
    assert.equal(w.route.relaying(), true);
    w.p2p.add(new FakePeer('umb1' + 'f5'.repeat(20), { wallet: OLD.address, caps: [] }));
    w.p2p.add(new FakePeer('umb1' + 'aa'.repeat(20), { wallet: addrOf() })); // has the ability, is no webhost
    w.p2p.emit('direct', 'getrelays', {}, w.cust);
    const said = w.cust.sent.find(([t]) => t === 'relays')[1];
    assert.deepEqual([...said.list].sort(), [A.address, B.address, D.address].sort());
    // a link between two webhosts that pass cells on may be one more than the node otherwise keeps
    assert.deepEqual([w.route.wantsLink(w.pb), w.route.wantsLink(w.cust)], [true, false]);
    // a wallet does not answer: its answer would say which webhosts it is linked to
    const wallet = setup({ address: addrOf() }, all, { relay: false });
    const asker = wallet.p2p.add(new FakePeer('umb1' + 'b2'.repeat(20), { wallet: B.address }));
    asker.sent.length = 0;
    wallet.p2p.emit('direct', 'getrelays', {}, asker);
    assert.equal(asker.sent.filter(([t]) => t === 'relays').length, 0);
    w.route.stop();
    wallet.route.stop();
    ok(
      `a node passes cells on only as a registered webhost that holds the key the chain has for it, is not plain, was not told otherwise and is within its day's bandwidth: ${Object.keys(cases).length} cases that are not are each refused; asked, a webhost names the webhosts it is linked to that pass cells on, and a wallet names none`,
    );
  }

  /* ================================================================ a wallet */
  const me = { address: addrOf() };
  const tx = (() => {
    const k = newKeypair({ sig: 'ml-dsa-44' });
    return () => {
      const t = signTx(
        { type: 'transfer', to: addrOf(), amount: 1, fee: 1000, nonce: 1 + nodeCrypto.randomInt(1e6) },
        k,
        CHAIN,
      );
      return t;
    };
  })();
  /** A wallet linked to webhosts A and B (and told by them who else passes cells on). */
  const wallet = (opts = {}, told = [A, B, D, E]) => {
    const s = setup(me, all, { tunnelGapMs: [0, 0], ...opts });
    const pa = s.p2p.add(new FakePeer('umb1' + 'a1'.repeat(20), { wallet: A.address }));
    const pb = s.p2p.add(new FakePeer('umb1' + 'b2'.repeat(20), { wallet: B.address }));
    for (const p of [pa, pb])
      if (s.route.mode !== 'off') s.p2p.emit('direct', 'relays', { v: 1, list: told.map((h) => h.address) }, p);
    const tunnel = (peer, h, more = {}) => {
      const sid = rnd(16).toString('hex');
      s.mesh.tunnel = { sid, peerId: peer.id, hostAddr: h.address, ok: true, expires: Date.now() + 30_000, ...more };
      return sid;
    };
    return { ...s, pa, pb, tunnel };
  };
  /** Follow a cell from the wallet through the webhosts: [the webhosts it went by, what the last one got]. */
  const follow = (frame) => {
    assert.equal(frame[0], CELL_IN);
    let cell = frame.subarray(21);
    const via = [];
    const delays = [];
    for (;;) {
      const at = all.find((h) => {
        try {
          O.open(cell, h.keys);
          return true;
        } catch (_) {
          return false;
        }
      });
      assert.ok(at, 'a registered webhost opens it');
      via.push(at);
      const o = O.open(cell, at.keys);
      delays.push(o.delayMs);
      if (o.kind !== O.KIND.FORWARD) return { via, kind: o.kind, body: o.body, expiry: o.expiry, delays, cls: o.cls };
      assert.equal(o.next !== at.address, true);
      cell = O.pad(o.body, o.cls);
    }
  };

  {
    // which webhosts
    const w = wallet();
    assert.ok(
      w.pa.sent.some(([t]) => t === 'getrelays'),
      'it asks the webhosts it is linked to',
    );
    assert.equal(w.route.possible().ok, true);
    const picks = Array.from({ length: 3000 }, () => w.route._pick(A.address, w.webhosts));
    const count = new Map();
    for (const p of picks) {
      assert.deepEqual([p.length, p[0], new Set(p).size], [3, A.address, 3], 'the first webhost, then two others');
      for (const a of p.slice(1)) count.set(a, (count.get(a) || 0) + 1);
    }
    assert.deepEqual([...count.keys()].sort(), [B, D, E].map((h) => h.address).sort());
    // (each of the three is in two of every three routes: 2,000 times, give or take)
    for (const c of count.values()) assert.ok(c > 1850 && c < 2150, `each as often as the next (${c} of 3,000)`);
    const order = picks.filter((p) => p[1] === B.address && p[2] === D.address).length;
    assert.ok(order > 400 && order < 600, 'and in each order as often');
    // never itself, never one a peer only claimed is a webhost, never one on an old version
    w.webhosts.set(me.address, host(7).record);
    const fake = addrOf();
    w.p2p.emit('direct', 'getrelays', {}, w.pa); // (nothing comes of being asked: a wallet does not answer)
    w.route._ask(w.pa);
    w.route.asked = new WeakMap();
    w.route._ask(w.pa);
    w.p2p.emit('direct', 'relays', { v: 1, list: [fake, me.address, 'umb1zz', 7, A.address] }, w.pa);
    for (let i = 0; i < 300; i++) {
      const p = w.route._pick(A.address, w.webhosts);
      assert.ok(!p.includes(fake) && !p.includes(me.address) && !p.includes(OLD.address));
    }
    // a list nobody asked for is not taken
    const pushy = host(11);
    w.webhosts.set(pushy.address, pushy.record);
    w.p2p.emit('direct', 'relays', { v: 1, list: [pushy.address] }, w.pa);
    assert.ok(!w.route.relays.has(pushy.address));
    // word that is older than five minutes is not used
    for (const a of [D.address, E.address]) w.route.relays.set(a, Date.now() - 5 * 60_000 - 1);
    assert.deepEqual(
      w.route._pick(A.address, w.webhosts),
      [A.address, B.address],
      'two webhosts when two is all there are',
    );
    w.route.relays.set(B.address, Date.now() - 5 * 60_000 - 1);
    assert.equal(w.route._pick(A.address, w.webhosts), null);
    w.route.tick(); // (what it sees itself: the webhosts it is linked to)
    assert.deepEqual(w.route._pick(A.address, w.webhosts), [A.address, B.address]);
    assert.deepEqual(w.route._pick(B.address, w.webhosts), [B.address, A.address]);
    w.route.stop();
    // one webhost per host: two registered at the same place are one operator's
    const twin = host(12, B.record.endpoint.replace(':7447', ':7448'));
    const besideA = host(13, 'wss://' + A.record.endpoint.split(':')[0] + '/static/x');
    const w2 = wallet({}, [A, B, D, twin, besideA]);
    w2.webhosts.set(twin.address, twin.record);
    w2.webhosts.set(besideA.address, besideA.record);
    for (let i = 0; i < 300; i++) {
      const p = w2.route._pick(A.address, w2.webhosts);
      assert.ok(!p.includes(besideA.address), "none at the first webhost's host");
      assert.ok(!(p.includes(B.address) && p.includes(twin.address)), 'no two at one host');
    }
    w2.route.stop();
    const w3 = wallet({ sameHost: true, hops: 4 }, [A, B, D, twin, besideA]);
    w3.webhosts.set(twin.address, twin.record);
    w3.webhosts.set(besideA.address, besideA.record);
    const seen = new Set();
    for (let i = 0; i < 300; i++) {
      const p = w3.route._pick(A.address, w3.webhosts);
      assert.equal(p.length, 4);
      p.forEach((a) => seen.add(a));
    }
    assert.equal(seen.size, 5, '(a test network on one machine may share hosts)');
    w3.route.stop();
    ok(
      'which webhosts: the one the chance tunnel is with, then others drawn evenly from the registered webhosts that a peer said pass cells on within the last five minutes; never the wallet itself, never an address that is not on the verified list, never two at one host; three when there are three, two when there are two',
    );
  }

  {
    // when no route can be had
    const none = wallet({}, []);
    none.p2p.peers.clear();
    const pOld = none.p2p.add(new FakePeer('umb1' + 'f5'.repeat(20), { wallet: OLD.address, caps: [] }));
    assert.match(none.route.possible().why, /none of the nodes this wallet is linked to/);
    const r1 = await none.route.send(tx());
    assert.deepEqual([r1.via, pOld.cells.length, none.route.tracking(r1.id)], ['direct', 0, false]);
    assert.match(r1.why, /none of the nodes/);
    none.route.stop();
    const one = wallet({}, []);
    one.p2p.peers.delete(one.pb.id);
    one.route.relays.clear();
    assert.match((await one.route.send(tx())).why, /fewer than two webhosts/);
    one.route.stop();
    // "require": never the usual way
    const strict = wallet({ mode: 'require' }, []);
    strict.p2p.peers.delete(strict.pb.id);
    strict.route.relays.clear();
    await assert.rejects(strict.route.send(tx()), /was not sent: fewer than two webhosts.*Nothing was spent/);
    assert.equal(strict.route.jobs.size, 0);
    strict.route.stop();
    // "off": the usual way, and nothing is asked of anyone
    const off = wallet({ mode: 'off' });
    off.tunnel(off.pa, A);
    assert.deepEqual((await off.route.send(tx())).via, 'direct');
    off.route.tick();
    assert.deepEqual([off.pa.cells.length, off.pa.sent.length, off.route.possible().ok], [0, 0, false]);
    off.route.stop();
    // a node that opens no tunnels has no route
    const plain = wallet();
    plain.mesh.plain = true;
    assert.match((await plain.route.send(tx())).why, /opens no tunnels/);
    plain.route.stop();
    // a route could be had, but no tunnel opens in time
    // (time is moved by hand in these: how long this machine takes over a signature or a cell
    // then decides nothing)
    const later = (w, t, ms) => (w.route.jobs.get(t.id).queuedAt -= ms);
    const slow = wallet({ handoverMs: 60_000 });
    const ts = tx();
    const waiting = slow.route.send(ts);
    slow.route.tick();
    later(slow, ts, 59_000);
    slow.route.tick();
    assert.equal(slow.route.status().waiting, 1, 'it waits for a chance tunnel');
    later(slow, ts, 1001);
    slow.route.tick();
    assert.match((await waiting).why, /no chance tunnel/);
    slow.route.stop();
    const slowStrict = wallet({ handoverMs: 60_000, mode: 'require' });
    const tss = tx();
    const p = slowStrict.route.send(tss);
    later(slowStrict, tss, 60_001);
    slowStrict.route.tick();
    await assert.rejects(p, /no chance tunnel.*Nothing was spent/);
    slowStrict.route.stop();
    // while a peer that was just asked has not answered, the wallet waits a moment before it decides
    const hasty = setup(me, all, { settleMs: 8000 });
    hasty.p2p.add(new FakePeer('umb1' + 'a1'.repeat(20), { wallet: A.address }));
    const th = tx();
    let decided = null;
    hasty.route.send(th).then((r) => (decided = r));
    later(hasty, th, 7000);
    hasty.route.tick();
    await sleep(5);
    assert.equal(decided, null, 'not decided while the answer may still come');
    later(hasty, th, 1001);
    hasty.route.tick();
    await sleep(5);
    assert.match(decided.why, /fewer than two webhosts/, 'decided once it has waited long enough');
    hasty.route.stop();
    const early = setup(me, all, { settleMs: 8000 });
    const pa = early.p2p.add(new FakePeer('umb1' + 'a1'.repeat(20), { wallet: A.address }));
    let settled = null;
    early.route.send(tx()).then((r) => (settled = r));
    early.route.tick();
    await sleep(5);
    assert.equal(settled, null, 'not decided yet');
    early.p2p.emit('direct', 'relays', { v: 1, list: [B.address, D.address] }, pa);
    early.tunnel = null;
    early.mesh.tunnel = {
      sid: rnd(16).toString('hex'),
      peerId: pa.id,
      hostAddr: A.address,
      ok: true,
      expires: Date.now() + 30_000,
    };
    early.route.tick();
    await sleep(10);
    assert.equal(settled.via, 'route');
    early.route.stop();
    // settings: what network.json may say
    assert.deepEqual(routeOptions({}), {});
    assert.deepEqual(routeOptions({ privateRoute: 'require', routeHops: 2, routeCover: false }), {
      mode: 'require',
      hops: 2,
      coverMs: 0,
    });
    assert.deepEqual(routeOptions({ routeCoverMinutes: 5 }), { coverMs: 300_000 });
    assert.deepEqual(routeOptions({ privateRoute: 'quiet', routeHoldSeconds: 10, routeQuietHoldSeconds: 90 }), {
      mode: 'quiet',
      holdMs: 10_000,
      quietHoldMs: 90_000,
    });
    assert.throws(() => routeOptions({ privateRoute: 'requre' }), /"prefer", "require", "quiet" or "off"/);
    assert.throws(
      () => routeOptions({ routeHoldSeconds: 121 }),
      /"routeHoldSeconds" in network.json is a number from 0 to 120/,
    );
    assert.throws(
      () => routeOptions({ routeQuietHoldSeconds: -1 }),
      /"routeQuietHoldSeconds" in network.json is a number from 0 to 120/,
    );
    assert.throws(() => routeOptions({ routeHops: 1 }), /whole number from 2 to 4/);
    assert.throws(() => routeOptions({ routeHops: 5 }), /whole number from 2 to 4/);
    // a cell's expiry lies ten minutes of blocks ahead, sixty blocks at least, and never further than a webhost takes
    assert.deepEqual(
      [ttlFor(4000), ttlFor(undefined), ttlFor(15_000), ttlFor(1000), ttlFor(100)],
      [150, 150, 60, 600, 896],
    );
    ok(
      'no route to be had (no linked webhost passes cells on, fewer than two are known, the node opens no tunnels, or no chance tunnel opens in time): "prefer" sends the usual way and says why, "require" refuses and says nothing was spent, "off" asks nothing of anyone; a misspelt setting is an error, not a silent default',
    );
  }

  {
    // into the tunnel
    const w = wallet({ ttlBlocks: 60, delayMs: 500 });
    w.world.height = 1000;
    const t1 = tx();
    const sent = w.route.send(t1);
    w.route.tick();
    assert.equal(w.pa.cells.length + w.pb.cells.length, 0, 'no tunnel: nothing leaves');
    // a tunnel with a webhost on an old version, one about to close, one not yet answered: not used
    const pOld = w.p2p.add(new FakePeer('umb1' + 'f5'.repeat(20), { wallet: OLD.address, caps: [] }));
    w.tunnel(pOld, OLD);
    w.route.tick();
    w.tunnel(w.pa, A, { expires: Date.now() + 2000 });
    w.route.tick();
    w.tunnel(w.pa, A, { ok: false });
    w.route.tick();
    assert.equal(w.pa.cells.length + pOld.cells.length, 0);
    const sid = w.tunnel(w.pa, A);
    w.route.tick();
    const r = await sent;
    assert.deepEqual(
      [r.via, r.hops, w.pa.cells.length, w.pb.cells.length],
      ['route', 3, 1, 0],
      'into the tunnel, to its webhost only',
    );
    const frame = w.pa.cells[0];
    assert.equal(frame.subarray(1, 17).toString('hex'), sid);
    assert.equal(frame.length, 21 + O.SIZES[0]);
    const f = follow(frame);
    assert.deepEqual([f.via.length, f.via[0], f.kind], [3, A, O.KIND.EXIT]);
    assert.ok(f.body.equals(encodeTx(t1)), 'what the last webhost gets is the payment');
    assert.ok(!frame.includes(encodeTx(t1).subarray(0, 64)), 'which the first cannot see');
    // the expiry is the same for every cell made in these few minutes; the delays differ
    assert.deepEqual([f.expiry, f.expiry % 64], [1088, 0]);
    const delays = [];
    for (let i = 0; i < 200; i++) delays.push(w.route._delay());
    assert.ok(Math.max(...delays) <= 2000 && Math.min(...delays) < 100 && new Set(delays.map(Math.round)).size > 100);
    assert.ok(f.delays.every((x) => x <= 2000));
    assert.equal(w.route.tracking(t1.id), true);
    assert.deepEqual([w.route.status().onTheWay, w.route.status().sent], [1, 1]);
    // three cells a minute through one tunnel at most, each a while after the last
    // (the wallet's clock is moved by hand: nothing here depends on how fast this machine is)
    const gap = wallet({ tunnelGapMs: [600_000, 600_000] });
    const gapOver = () => (gap.route.used.next = Date.now() - 1);
    gap.tunnel(gap.pa, A);
    const four = [tx(), tx(), tx(), tx()];
    const done = four.map((t) => gap.route.send(t));
    gap.route.tick();
    gap.route.tick();
    assert.equal(gap.pa.cells.length, 1, 'the second waits a moment');
    const left = gap.route.used.next - Date.now();
    assert.ok(left > 540_000 && left <= 600_000, 'for as long as the wallet was told');
    for (let i = 0; i < 3; i++) {
      gapOver();
      gap.route.tick();
      gap.route.tick();
    }
    assert.equal(gap.pa.cells.length, 3, 'the fourth waits: for the minute to pass, or for the next tunnel');
    gap.tunnel(gap.pb, B);
    gap.route.tick();
    assert.equal(gap.pb.cells.length, 1);
    assert.deepEqual(
      (await Promise.all(done)).map((x) => x.via),
      ['route', 'route', 'route', 'route'],
    );
    assert.deepEqual(
      [...gap.pa.cells, ...gap.pb.cells].map((c) => four.findIndex((t) => follow(c).body.equals(encodeTx(t)))),
      [0, 1, 2, 3],
      'in the order they were made',
    );
    assert.equal(follow(gap.pb.cells[0]).via[0], B);
    // (a tunnel that stays open, as with the VPN: three more once a minute has passed)
    const more = () => gap.route.send(tx()).catch(() => {}); // (the last one is still waiting when this wallet is stopped)
    more();
    gap.route.tick();
    assert.equal(gap.pb.cells.length, 1, 'not before its gap is over');
    gapOver();
    gap.route.tick();
    assert.equal(gap.pb.cells.length, 2);
    gap.tunnel(gap.pa, A);
    gap.route.used = {
      sid: gap.mesh.tunnel.sid,
      times: [Date.now() - 61_000, Date.now() - 30_000, Date.now() - 20_000],
      next: 0,
    };
    more();
    gap.route.tick();
    assert.equal(gap.pa.cells.length, 4, 'the one from over a minute ago no longer counts');
    more();
    gapOver();
    gap.route.tick();
    assert.equal(gap.pa.cells.length, 4);
    // the gap a wallet leaves by itself: four to nine seconds, drawn anew each time
    const usual = setup(me, all, {});
    const ua = usual.p2p.add(new FakePeer('umb1' + 'a1'.repeat(20), { wallet: A.address }));
    usual.p2p.emit('direct', 'relays', { v: 1, list: [B.address, D.address] }, ua);
    const gaps = [];
    for (let i = 0; i < 12; i++) {
      usual.mesh.tunnel = {
        sid: rnd(16).toString('hex'),
        peerId: ua.id,
        hostAddr: A.address,
        ok: true,
        expires: Date.now() + 30_000,
      };
      const before = Date.now();
      await usual.route.send(tx());
      gaps.push(usual.route.used.next - before);
    }
    assert.ok(gaps.every((g) => g >= 4000 && g <= 9000 + 2000) && new Set(gaps.map(Math.round)).size > 6, String(gaps));
    usual.route.stop();
    // the same payment handed over twice is one payment on its way
    const jobs = gap.route.jobs.size;
    const again = await gap.route.send(four[0]);
    assert.deepEqual([again.via, gap.route.jobs.size], ['route', jobs]);
    w.route.stop();
    gap.route.stop();
    ok(
      'into the tunnel: a payment waits until a chance tunnel is open with a webhost that passes cells on (not one on an old version, not a tunnel in its last seconds), goes into it as one cell that the three webhosts open in turn and the last reads as the payment, with an expiry shared by every cell of those minutes; three cells a minute through one tunnel at most',
    );
  }

  {
    // until it is in a block
    const w = wallet({ retryMs: 120, tries: 3 });
    const t1 = tx();
    w.tunnel(w.pa, A);
    await w.route.send(t1);
    assert.equal(w.pa.cells.length, 1);
    assert.equal(w.route.stateOf(t1.id), 'sent');
    w.world.done.add(t1.id);
    w.route.tick();
    assert.deepEqual([w.route.tracking(t1.id), w.route.stateOf(t1.id), w.route.stats.delivered], [false, null, 1]);
    assert.ok(w.world.logs.some((l) => /reached the network by the private route/.test(l)));
    // not in a block in time: again, by other webhosts, in the next tunnel
    const t2 = tx();
    w.tunnel(w.pa, A);
    await w.route.send(t2);
    await sleep(140);
    w.route.tick();
    assert.ok(w.world.logs.some((l) => /sending it again by other webhosts/.test(l)));
    assert.equal(w.pa.cells.length, 2, 'not twice through the same tunnel at once');
    assert.equal(w.route.stateOf(t2.id), 'waiting');
    w.tunnel(w.pb, B);
    w.route.tick();
    assert.equal(w.pb.cells.length, 1);
    const first = follow(w.pa.cells[1]);
    const second = follow(w.pb.cells[0]);
    assert.ok(first.body.equals(second.body) && second.via[0] === B, 'the same payment, another way');
    assert.ok(!w.pa.cells[1].subarray(21, 21 + 5000).equals(w.pb.cells[0].subarray(21, 21 + 5000)));
    assert.deepEqual([w.route.stats.sent, w.route.stats.resent], [2, 1]);
    // three tries, and then it is NOT sent the usual way: whoever dropped it would learn who sends it.
    // It is given up, and its notes stay held until its last cell can no longer arrive.
    await sleep(140);
    w.route.tick();
    w.tunnel(w.pa, A);
    w.route.tick();
    assert.equal(w.pa.cells.length, 3);
    const lastExpiry = follow(w.pa.cells[2]).expiry;
    await sleep(140);
    w.route.tick();
    assert.deepEqual([w.route.stateOf(t2.id), w.route.tracking(t2.id), w.route.stats.lost], ['lost', true, 1]);
    assert.ok(
      w.world.logs.some((l) =>
        /has not arrived by the private route \(not in a block after 3 tries\)\. It is not sent another way\. Its notes stay held until block/.test(
          l,
        ),
      ),
    );
    w.tunnel(w.pb, B);
    w.route.tick();
    assert.equal(w.pa.cells.length + w.pb.cells.length, 4, 'no fourth cell');
    w.world.height = lastExpiry + 8;
    w.route.tick();
    assert.equal(w.route.tracking(t2.id), true, 'held while a cell of it could still arrive');
    w.world.height = lastExpiry + 9;
    w.route.tick();
    assert.deepEqual([w.route.tracking(t2.id), w.route.stats.lost, w.route.stats.direct], [false, 1, 0]);
    assert.ok(w.world.logs.some((l) => /did not arrive and was not sent: nothing was spent/.test(l)));
    w.route.stop();
    // (the same in "require": after a payment has gone in, the two do not differ)
    const s = wallet({ retryMs: 60, tries: 2, mode: 'require' });
    const t3 = tx();
    s.tunnel(s.pa, A);
    await s.route.send(t3);
    await sleep(80);
    s.route.tick();
    s.tunnel(s.pb, B);
    s.route.tick();
    await sleep(80);
    s.route.tick();
    assert.deepEqual([s.route.stateOf(t3.id), s.pa.cells.length + s.pb.cells.length], ['lost', 2]);
    // given up, and it arrives after all (a webhost held it, or its block was late): put right
    s.world.done.add(t3.id);
    s.route.tick();
    assert.deepEqual([s.route.tracking(t3.id), s.route.stats.delivered, s.route.stats.lost], [false, 1, 0]);
    assert.ok(s.world.logs.some((l) => /reached the network by the private route after all/.test(l)));
    s.route.stop();
    // it arrived while it waited to go again: not sent again
    const late = wallet({ retryMs: 60 });
    const t4 = tx();
    late.tunnel(late.pa, A);
    await late.route.send(t4);
    await sleep(80);
    late.route.tick();
    late.mesh.tunnel = null;
    late.world.done.add(t4.id);
    late.route.tick();
    assert.deepEqual([late.route.tracking(t4.id), late.route.stats.delivered], [false, 1]);
    late.route.stop();
    // a tunnel that stays open longer than the payment may wait (the VPN's): the same one again
    const vpn = wallet({ retryMs: 60, handoverMs: 5000 });
    const t6 = tx();
    vpn.tunnel(vpn.pa, A, { expires: Date.now() + 300_000 });
    await vpn.route.send(t6);
    await sleep(80);
    vpn.route.tick();
    assert.equal(vpn.pa.cells.length, 2);
    assert.ok(follow(vpn.pa.cells[1]).body.equals(encodeTx(t6)));
    vpn.route.stop();
    // no tunnel comes for the second try: that is a try too
    const stuck = wallet({ retryMs: 50, handoverMs: 60, tries: 2 });
    const t5 = tx();
    stuck.tunnel(stuck.pa, A);
    await stuck.route.send(t5);
    stuck.mesh.tunnel = null;
    await sleep(70);
    stuck.route.tick();
    await sleep(80);
    stuck.route.tick();
    assert.deepEqual([stuck.route.stateOf(t5.id), stuck.pa.cells.length], ['lost', 1]);
    stuck.route.stop();
    ok(
      'until it is with the network: a payment that is not in a block in time goes again, as a new cell by other webhosts through the next tunnel, three times in all. Then it is given up and never sent the usual way (whoever dropped it would learn who sends it): its notes stay held until its last cell has expired, and are free again after that',
    );
  }

  {
    // the first webhost's answer
    const w = wallet({ retryMs: 60_000 });
    const t1 = tx();
    w.tunnel(w.pa, A);
    await w.route.send(t1);
    const tagOf = (frame) => frame.subarray(17, 21).toString('hex');
    const second = follow(w.pa.cells[0]).via[1];
    // an answer from someone else, or with another tag, changes nothing
    w.p2p.emit('direct', 'mix-ack', { tag: tagOf(w.pa.cells[0]), ok: false, why: 'busy' }, w.pb);
    w.p2p.emit('direct', 'mix-ack', { tag: 'ffffffff', ok: false, why: 'busy' }, w.pa);
    assert.equal(w.route.status().onTheWay, 1);
    // "could not pass it on": it goes again at once (no 45 seconds' wait), without that webhost
    w.p2p.emit('direct', 'mix-ack', { tag: tagOf(w.pa.cells[0]), ok: false, why: 'next' }, w.pa);
    assert.deepEqual([w.route.status().onTheWay, w.route.status().waiting], [0, 1]);
    assert.ok(
      w.world.logs.some((l) => /was not taken by that webhost \(it could not pass it on\): it goes again/.test(l)),
    );
    w.route.tick();
    assert.equal(w.pa.cells.length, 1, 'through another tunnel than the one it went into');
    w.tunnel(w.pa, A); // (a new tunnel with the same webhost is another tunnel)
    w.route.tick();
    assert.equal(w.pa.cells.length, 2);
    assert.ok(!follow(w.pa.cells[1]).via.includes(second), 'the webhost that could not be reached is left out');
    // taken: nothing more to do, and a second answer counts for nothing
    w.p2p.emit('direct', 'mix-ack', { tag: tagOf(w.pa.cells[1]), ok: true }, w.pa);
    w.p2p.emit('direct', 'mix-ack', { tag: tagOf(w.pa.cells[1]), ok: false, why: 'busy' }, w.pa);
    assert.deepEqual([w.route.status().onTheWay, w.route.stats.sent, w.route.stats.resent], [1, 1, 1]);
    // "Not taken" is a try like any other. Were it none, a first webhost could refuse until the
    // wallet happened to draw the next webhost it wanted: three cells per payment, whatever becomes of them.
    const w2 = wallet();
    const t2 = tx();
    const sends = [w2.pa, w2.pb, w2.pa];
    for (let i = 0; i < 3; i++) {
      w2.tunnel(sends[i], i === 1 ? B : A);
      if (i === 0) await w2.route.send(t2);
      else w2.route.tick();
      assert.equal(w2.pa.cells.length + w2.pb.cells.length, i + 1);
      const cells = sends[i].cells;
      w2.p2p.emit('direct', 'mix-ack', { tag: tagOf(cells[cells.length - 1]), ok: false, why: 'off' }, sends[i]);
    }
    assert.deepEqual([w2.route.stateOf(t2.id), w2.route.stats.lost, w2.route.stats.direct], ['lost', 1, 0]);
    w2.tunnel(w2.pb, B);
    w2.route.tick();
    assert.equal(w2.pa.cells.length + w2.pb.cells.length, 3, 'and no fourth');
    w.route.stop();
    w2.route.stop();
    ok(
      'the first webhost\'s answer: "not taken" sends the payment through the next tunnel at once instead of after the wait, and a webhost that could not be reached is left out of the next route; it counts as a try, so that refusing cannot be used to steer the choice of webhosts; an answer from anyone else, or a second one, changes nothing',
    );
  }

  {
    // cover cells
    const w = wallet({ coverMs: 1 });
    w.tunnel(w.pa, A);
    w.route.tick();
    await sleep(15);
    w.route.tick();
    w.route.coverMs = 0; // (one is enough to look at)
    w.route.tick();
    assert.equal(w.pa.cells.length, 1, 'a cover cell went into the tunnel');
    const f = follow(w.pa.cells[0]);
    assert.deepEqual([f.via.length, f.kind, f.body], [3, O.KIND.DROP, null], 'by three webhosts, and it holds nothing');
    assert.deepEqual(
      [w.route.stats.coverSent, w.route.jobs.size, w.route.status().onTheWay, w.route.stats.sent],
      [1, 0, 0, 0],
    );
    // a payment goes before a cover cell that waits
    const q = wallet({ coverMs: 1 });
    q.route.tick();
    await sleep(15);
    q.route.tick();
    assert.equal(q.route.jobs.size, 1);
    const t1 = tx();
    const sent = q.route.send(t1);
    q.tunnel(q.pa, A);
    q.route.tick();
    await sent;
    assert.ok(follow(q.pa.cells[0]).body.equals(encodeTx(t1)));
    // none near the day's bandwidth limit, none when the route is off or cannot be had
    let nearLimit = true;
    const calm = wallet({ coverMs: 1, sparing: () => nearLimit });
    calm.tunnel(calm.pa, A);
    for (let i = 0; i < 5; i++) {
      calm.route.tick();
      await sleep(5);
    }
    assert.equal(calm.pa.cells.length, 0);
    nearLimit = false;
    for (let i = 0; i < 5; i++) {
      calm.route.tick();
      await sleep(5);
    }
    assert.ok(calm.pa.cells.length >= 1);
    const alone = wallet({ coverMs: 1 }, []);
    alone.p2p.peers.delete(alone.pb.id);
    alone.route.relays.clear();
    alone.tunnel(alone.pa, A);
    for (let i = 0; i < 5; i++) {
      alone.route.tick();
      await sleep(5);
    }
    assert.deepEqual([alone.pa.cells.length, alone.route.jobs.size], [0, 0]);
    // their sizes: nearly always the common one, now and then a larger one
    const sizes = [0, 0, 0];
    const many = wallet({ coverMs: 1 });
    for (let i = 0; i < 400; i++) {
      many.route.nextCover = 1;
      many.tunnel(many.pa, A);
      many.route.tick();
      sizes[O.classOfSize(many.pa.cells[many.pa.cells.length - 1].length - 21)]++;
    }
    assert.ok(sizes[0] > 350 && sizes[1] + sizes[2] > 0 && sizes[0] + sizes[1] + sizes[2] === 400, String(sizes));
    for (const x of [w, q, calm, alone, many]) x.route.stop();
    ok(
      `cover cells: at random moments a wallet sends a cell that holds nothing, by three webhosts like a payment; only its last webhost can tell, and nothing comes of it; a payment goes first; none near the day's bandwidth limit or when no route can be had (sizes of 400: ${sizes.join(' / ')})`,
    );
  }

  {
    // the long hold: at the webhost after the first, and nowhere else
    const w = wallet({ delayMs: 500, holdMs: 15_000 });
    const draw = (i) => Array.from({ length: 400 }, () => w.route._delay(i));
    const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
    const [first, second, third] = [draw(0), draw(1), draw(2)];
    assert.ok(Math.max(...first) <= 2000 && Math.max(...third) <= 2000, 'a second or so at the first and the last');
    assert.ok(Math.max(...second) <= 60_000, 'a minute at most');
    assert.ok(mean(second) > 11_000 && mean(second) < 19_000, `15 seconds on average (${Math.round(mean(second))} ms)`);
    assert.ok(
      second.filter((x) => x > 20_000).length > 40 && second.filter((x) => x < 5000).length > 40,
      'and spread wide: a payment is as likely to take the next block as one half a minute on',
    );
    // what the webhosts read in the cells themselves
    const held = [[], [], []];
    for (let i = 0; i < 40; i++) {
      w.tunnel(w.pa, A);
      await w.route.send(tx());
      follow(w.pa.cells[w.pa.cells.length - 1]).delays.forEach((d, k) => held[k].push(d));
    }
    assert.ok(Math.max(...held[0]) <= 2000 && Math.max(...held[2]) <= 2000);
    assert.ok(Math.max(...held[1]) <= 60_000 && Math.max(...held[1]) > 5000);
    assert.ok(mean(held[1]) > 6000 && mean(held[1]) < 25_000, String(Math.round(mean(held[1]))));
    // a cover cell is held the same way; and with two webhosts the second is the last
    w.route.jobs.set('cover:t', { id: 'cover:t', real: false, cls: 0, state: 'queued', queuedAt: Date.now() });
    w.tunnel(w.pa, A);
    w.route.tick();
    const cover = follow(w.pa.cells[w.pa.cells.length - 1]);
    assert.deepEqual([cover.kind, cover.delays.length], [O.KIND.DROP, 3]);
    assert.ok(cover.delays[0] <= 2000 && cover.delays[1] <= 60_000 && cover.delays[2] <= 2000);
    const two = wallet({ hops: 2, delayMs: 500, holdMs: 15_000 });
    const twoHeld = [];
    for (let i = 0; i < 12; i++) {
      two.tunnel(two.pa, A);
      await two.route.send(tx());
      const f = follow(two.pa.cells[two.pa.cells.length - 1]);
      assert.deepEqual([f.via.length, f.delays[0] <= 2000, f.delays[1] <= 60_000], [2, true, true]);
      twoHeld.push(f.delays[1]);
    }
    assert.ok(Math.max(...twoHeld) > 2000);
    // a wallet that sends quietly asks for two minutes on average and eight at most, in its
    // cover cells and its payments alike
    const calm = wallet({ mode: 'quiet', coverMs: 1e9, delayMs: 500, holdMs: 15_000, quietHoldMs: 120_000 });
    const long = Array.from({ length: 400 }, () => calm.route._delay(1));
    assert.ok(Math.max(...long) <= 480_000, 'eight minutes at most');
    assert.ok(mean(long) > 90_000 && mean(long) < 146_000, `two minutes on average (${Math.round(mean(long))} ms)`);
    assert.ok(Math.max(...long.map(() => calm.route._delay(0)), ...long.map(() => calm.route._delay(2))) <= 2000);
    const quietCells = [];
    for (let i = 0; i < 12; i++) {
      calm.tunnel(calm.pa, A);
      if (i % 2) await calm.route.send(tx()); // (a payment, waiting for the cover cell below)
      calm.route.jobs.set('cover:t', { id: 'cover:t', real: false, cls: 0, state: 'queued', queuedAt: Date.now() });
      calm.route.tick();
      quietCells.push(follow(calm.pa.cells[calm.pa.cells.length - 1]));
    }
    assert.deepEqual(
      quietCells.map((f) => f.kind),
      Array.from({ length: 12 }, (_, i) => (i % 2 ? O.KIND.EXIT : O.KIND.DROP)),
    );
    assert.ok(quietCells.every((f) => f.delays[0] <= 2000 && f.delays[1] <= 480_000 && f.delays[2] <= 2000));
    assert.ok(Math.max(...quietCells.map((f) => f.delays[1])) > 60_000, 'longer than any other wallet asks for');
    // how long a payment is given to reach a block before it goes again: the longest it can be held, and half a minute
    assert.deepEqual(
      [wallet({ retryMs: 30_000, holdMs: 15_000 }).route._patience(), wallet({ retryMs: 30_000 }).route._patience()],
      [90_000, 30_000],
    );
    assert.equal(
      wallet({ mode: 'quiet', coverMs: 1e9, retryMs: 30_000, holdMs: 15_000, quietHoldMs: 120_000 }).route._patience(),
      510_000,
    );
    w.route.stop();
    two.route.stop();
    calm.route.stop();
    ok(
      `the hold: a wallet asks the webhost after the first to hold its cell for 15 seconds on average and a minute at most (${Math.round(mean(second) / 100) / 10} s over 400 draws), the others for a second or so; a cover cell is held the same way; a wallet that sends quietly asks for two minutes on average and eight at most (${Math.round(mean(long) / 1000)} s over 400 draws), and waits that much longer before it sends a payment again`,
    );
  }

  {
    // quiet sending: a payment leaves only in the place of a cover cell
    const QUIET = { mode: 'quiet', coverMs: 1e9 }; // (no cover cell by itself while this runs: each is called for below)
    const coverTime = (w) => {
      w.route.nextCover = 1;
      w.route.tick();
    };
    const coverDue = (w, cls = 0) =>
      w.route.jobs.set('cover:t', { id: 'cover:t', real: false, cls, state: 'queued', queuedAt: Date.now() });
    const kinds = (w) => [...w.pa.cells, ...w.pb.cells].map((c) => follow(c).kind);
    assert.throws(() => wallet({ mode: 'quiet' }), /cannot go with "routeCover": false/);
    const q = wallet(QUIET);
    q.tunnel(q.pa, A);
    const t1 = tx();
    const r = await q.route.send(t1);
    assert.deepEqual([r.via, r.quiet, r.hops, r.coverMs], ['route', true, 3, 1e9], 'the caller is told at once');
    for (let i = 0; i < 5; i++) q.route.tick();
    assert.equal(q.pa.cells.length, 0, 'a tunnel is open, and still nothing leaves');
    assert.deepEqual(
      [q.route.stateOf(t1.id), q.route.tracking(t1.id), q.route.takeable(t1.id)],
      ['waiting', true, true],
      'its notes are held meanwhile',
    );
    const st = q.route.status();
    assert.deepEqual([st.mode, st.waitingForCover, st.waiting, st.onTheWay], ['quiet', 1, 0, 0]);
    assert.ok(q.world.logs.some((l) => /leaves at one of this wallet's cover times, in the place of a cell/.test(l)));
    // a cover time comes: one cell leaves, and it is the payment
    coverTime(q);
    assert.equal(q.pa.cells.length, 1);
    const f1 = follow(q.pa.cells[0]);
    assert.ok(f1.kind === O.KIND.EXIT && f1.body.equals(encodeTx(t1)) && f1.via.length === 3);
    assert.deepEqual(
      [q.route.stats.coverSent, q.route.stats.sent, q.route.jobs.size, q.route.stateOf(t1.id), q.route.takeable(t1.id)],
      [0, 1, 1, 'sent', false],
    );
    for (let i = 0; i < 5; i++) q.route.tick();
    assert.equal(q.pa.cells.length, 1, 'and no cover cell beside it');
    q.world.done.add(t1.id);
    q.route.tick();
    assert.deepEqual([q.route.tracking(t1.id), q.route.stats.delivered], [false, 1]);

    // what the first webhost gets from a wallet that pays and from one that does not: the same
    const idle = wallet(QUIET);
    const paying = wallet(QUIET);
    const t2 = tx();
    await paying.route.send(t2);
    for (const w of [idle, paying]) {
      w.tunnel(w.pa, A);
      coverDue(w);
      w.route.tick();
      w.route.tick();
    }
    assert.deepEqual([idle.pa.cells.length, paying.pa.cells.length], [1, 1], 'one cell each, at the cover time');
    assert.equal(idle.pa.cells[0].length, paying.pa.cells[0].length, 'of one size');
    assert.deepEqual(
      idle.pa.sent.map(([t]) => t),
      paying.pa.sent.map(([t]) => t),
      'and nothing else is said to it',
    );
    assert.deepEqual([kinds(idle), kinds(paying)], [[O.KIND.DROP], [O.KIND.EXIT]], 'only the last webhost can tell');
    assert.ok(follow(paying.pa.cells[0]).body.equals(encodeTx(t2)));

    // as large as the cover cell would have been; larger only when the payment needs it
    const big = wallet(QUIET);
    const t3 = tx();
    await big.route.send(t3);
    big.tunnel(big.pa, A);
    coverDue(big, 2);
    big.route.tick();
    const f3 = follow(big.pa.cells[0]);
    assert.deepEqual([O.classOfSize(big.pa.cells[0].length - 21), f3.cls, f3.body.equals(encodeTx(t3))], [2, 2, true]);
    const t4 = tx();
    await big.route.send(t4);
    big.route.jobs.get(t4.id).cls = 1; // (as if it spent up to four notes)
    big.tunnel(big.pb, B);
    coverDue(big, 0);
    big.route.tick();
    assert.deepEqual([big.pb.cells.length, O.classOfSize(big.pb.cells[0].length - 21)], [1, 1]);
    assert.ok(follow(big.pb.cells[0]).body.equals(encodeTx(t4)));

    // not in a block in time: it goes again, and again only in the place of a cover cell
    const again = wallet({ ...QUIET, retryMs: 60_000 });
    const overdue = (w, t) => {
      w.route.jobs.get(t.id).handAt -= 60_001;
      w.route.tick();
    };
    const t5 = tx();
    await again.route.send(t5);
    again.tunnel(again.pa, A);
    coverTime(again);
    assert.equal(again.pa.cells.length, 1);
    overdue(again, t5);
    assert.equal(again.route.stateOf(t5.id), 'waiting');
    assert.ok(
      again.world.logs.some((l) =>
        /it goes again by other webhosts, in the place of this wallet's next cover cell/.test(l),
      ),
    );
    assert.equal(again.route.takeable(t5.id), false, 'no longer to be taken back: a cell of it is out');
    again.tunnel(again.pb, B);
    for (let i = 0; i < 5; i++) again.route.tick();
    assert.equal(
      again.pa.cells.length + again.pb.cells.length,
      1,
      'another tunnel is open, and it waits for a cover time all the same',
    );
    coverTime(again);
    assert.equal(again.pb.cells.length, 1);
    assert.ok(follow(again.pb.cells[0]).body.equals(encodeTx(t5)));
    assert.deepEqual([again.route.stats.sent, again.route.stats.resent, again.route.stats.coverSent], [1, 1, 0]);
    // (a cover time while the tunnel its last cell went into is still the open one: that cover
    // cell stays a cover cell, and the payment waits for another tunnel as any payment does)
    overdue(again, t5);
    coverTime(again);
    assert.deepEqual([again.pb.cells.length, follow(again.pb.cells[1]).kind], [2, O.KIND.DROP]);
    assert.equal(again.route.stats.coverSent, 1);
    again.tunnel(again.pa, A);
    coverTime(again);
    assert.equal(again.pa.cells.length, 2, 'the third try');
    overdue(again, t5);
    assert.deepEqual([again.route.stateOf(t5.id), again.route.stats.lost, again.route.stats.direct], ['lost', 1, 0]);
    coverTime(again);
    assert.equal(again.pa.cells.length + again.pb.cells.length, 5, 'given up: the next cover cell is a cover cell');

    // (with the times of a real network: eight and a half minutes, where another wallet waits one and a half)
    const patient = wallet({ ...QUIET, retryMs: 30_000, holdMs: 15_000, quietHoldMs: 120_000 });
    const tp = tx();
    await patient.route.send(tp);
    patient.tunnel(patient.pa, A);
    coverTime(patient);
    assert.equal(patient.route.stateOf(tp.id), 'sent');
    patient.route.jobs.get(tp.id).handAt -= 500_000;
    patient.route.tick();
    assert.equal(patient.route.stateOf(tp.id), 'sent', 'its cell may still be held on its way');
    patient.route.jobs.get(tp.id).handAt -= 10_001;
    patient.route.tick();
    assert.equal(patient.route.stateOf(tp.id), 'waiting');
    patient.route.stop();

    // "not taken" by the first webhost: no cell at once, the next cover time
    const refused = wallet(QUIET);
    const t6 = tx();
    await refused.route.send(t6);
    refused.tunnel(refused.pa, A);
    coverTime(refused);
    const tag = refused.pa.cells[0].subarray(17, 21).toString('hex');
    refused.p2p.emit('direct', 'mix-ack', { tag, ok: false, why: 'busy' }, refused.pa);
    assert.equal(refused.route.stateOf(t6.id), 'waiting');
    refused.tunnel(refused.pb, B);
    for (let i = 0; i < 5; i++) refused.route.tick();
    assert.equal(refused.pa.cells.length + refused.pb.cells.length, 1);
    assert.ok(refused.world.logs.some((l) => /it goes again in the place of this wallet's next cover cell/.test(l)));

    // a payment that has not left can be taken back, and then nothing of it ever leaves
    const back = wallet(QUIET);
    const t7 = tx();
    await back.route.send(t7);
    assert.equal(back.route.cancel(t7.id), true);
    assert.deepEqual([back.route.tracking(t7.id), back.route.jobs.size, back.route.cancel(t7.id)], [false, 0, false]);
    back.tunnel(back.pa, A);
    coverTime(back);
    assert.deepEqual(kinds(back), [O.KIND.DROP], 'the next cover cell holds nothing');
    const t8 = tx();
    await back.route.send(t8);
    back.tunnel(back.pb, B);
    coverTime(back);
    assert.deepEqual(
      [back.pb.cells.length, back.route.cancel(t8.id), back.route.tracking(t8.id)],
      [1, false, true],
      'one that has left cannot be',
    );
    const usual = wallet();
    const t9 = tx();
    usual.route.send(t9).catch(() => {}); // (still waiting for a tunnel when this wallet is stopped)
    assert.equal(usual.route.cancel(t9.id), false, 'nor one that waits for a tunnel in the other modes');

    // never the usual way; and no cover cells, no quiet sending
    const none = wallet(QUIET, []);
    none.p2p.peers.delete(none.pb.id);
    none.route.relays.clear();
    await assert.rejects(
      none.route.send(tx()),
      /was not sent: fewer than two webhosts.*privateRoute "quiet"\)\. Nothing was spent/,
    );
    const limit = wallet({ ...QUIET, sparing: () => true });
    await assert.rejects(limit.route.send(tx()), /near its day's bandwidth limit and sends no cover cells/);
    // a payment that finds no cover cell for hours is dropped, and nothing was spent
    const never = wallet({ mode: 'quiet', coverMs: 60_000 });
    never.route.nextCover = Date.now() + 1e9;
    const t10 = tx();
    await never.route.send(t10);
    never.route.jobs.get(t10.id).queuedAt -= 12 * 60_000 - 5000;
    never.route.tick();
    assert.equal(never.route.tracking(t10.id), true);
    never.route.jobs.get(t10.id).queuedAt -= 5001;
    never.route.tick();
    assert.equal(never.route.tracking(t10.id), false);
    assert.ok(
      never.world.logs.some((l) => /found no cover cell to leave in .* and was not sent: nothing was spent/.test(l)),
    );

    // the setting can be changed while the wallet runs, but not under a payment
    const sw = wallet({ coverMs: 1e9 });
    assert.equal(sw.route.setMode('quiet'), 'quiet');
    const t11 = tx();
    assert.equal((await sw.route.send(t11)).quiet, true);
    assert.throws(() => sw.route.setMode('prefer'), /still on its way or waiting to leave/);
    assert.equal(sw.route.mode, 'quiet');
    sw.route.cancel(t11.id);
    coverDue(sw);
    assert.equal(sw.route.setMode('off'), 'off');
    assert.equal(sw.route.jobs.size, 0, 'a cover cell that waited goes with it');
    assert.equal((await sw.route.send(tx())).via, 'direct');
    assert.equal(sw.route.setMode('require'), 'require');
    assert.throws(() => sw.route.setMode('sometimes'), /"prefer", "require", "quiet" or "off"/);
    assert.throws(() => wallet().route.setMode('quiet'), /cannot go with "routeCover": false/);
    for (const x of [q, idle, paying, big, again, refused, back, usual, none, limit, never, sw]) x.route.stop();
    ok(
      'quiet sending: a payment waits, with a tunnel open, until a cover cell is due and leaves in its place, in a cell of the size that one would have had (larger only when the payment needs it) and with no cover cell beside it; a wallet that pays and one that does not hand their first webhost the same; a payment goes again, or after "not taken", only in the place of a later cover cell; one that has not left can be taken back; it is never sent the usual way',
    );
  }

  {
    // what a webhost publishes about its traffic: cells are in none of the figures
    const identity = newKeypair();
    const peer = (id, wallet) => ({
      id,
      wallet,
      bytesIn: 0,
      bytesOut: 0,
      tunnelIn: 0,
      tunnelOut: 0,
      coverOut: 0,
      cellIn: 0,
      cellOut: 0,
    });
    const customer = peer('umb1' + 'c3'.repeat(20), addrOf());
    const next = peer('umb1' + 'b2'.repeat(20), B.address);
    const p2p = { id: identity.address, identity, peers: new Map([customer, next].map((x) => [x.id, x])) };
    const reporter = new Reporter({ chainId: CHAIN, p2p, wallet: newKeypair(), isOperator: (w) => w === B.address });
    reporter.report();
    // a minute in which a customer's cell came in and went on to the next webhost, among other traffic
    const size = O.SIZES[0] + 41;
    Object.assign(customer, { bytesIn: 5000 + size, cellIn: size, bytesOut: 900 });
    Object.assign(next, { bytesOut: 7000 + size, cellOut: size, bytesIn: 1100 });
    const withCell = reporter.report();
    assert.deepEqual(
      [withCell.down, withCell.up, withCell.via[next.id], withCell.links['??'], withCell.tunnel],
      [6100, 7900, 7000, 900, 0],
      'as if no cell had passed',
    );
    // a cell that is still arriving when a report is made is taken off once it is in: never below zero
    customer.bytesIn += 100_000;
    assert.equal(reporter.report().down, 100_000);
    Object.assign(customer, { bytesIn: customer.bytesIn + size - 100_000 + 300, cellIn: customer.cellIn + size });
    const after = reporter.report();
    assert.ok(after.down >= 0 && after.down <= 300, String(after.down));
    ok(
      "a webhost's public traffic report counts no cell: not with the tunnels' bytes, and not with the link's either, so the report of a minute does not show that a cell came in or where it went",
    );
  }

  {
    // links between webhosts: two that open a link to each other at the same moment keep one, the same one
    // (a webhost dials the next webhost of a cell; that one may be dialling it for a cell of its own)
    const { P2PNode } = require('../src/p2p/node');
    const ends = [0, 1]
      .map(() => new P2PNode({ chainId: CHAIN, genesisHash: '00'.repeat(32), identity: newKeypair(), listen: false }))
      .sort((x, y) => (x.id < y.id ? -1 : 1));
    const [low, high] = ends;
    /** One end of a link as its node sees it. `by`: the node that opened the link. */
    const end = (node, other, by, name) => ({
      name,
      id: other.id,
      initiator: by === node,
      remoteHost: '127.0.0.1',
      listenPort: 7447,
      bytesIn: 0,
      bytesOut: 0,
      closedFor: null,
      _startShaping() {},
      _rekeyLater() {},
      close(why) {
        if (this.closedFor) return;
        this.closedFor = why;
        node._onClose(this, why);
      },
    });
    const meet = (first) => {
      for (const n of ends) n.peers.clear();
      // two links: one opened by each node. `first[i]`: the opener of the link that is ready first at ends[i]
      const kept = ends.map((node, i) => {
        const other = ends[1 - i];
        const links = [end(node, other, low, 'opened by the lower'), end(node, other, high, 'opened by the higher')];
        const order = first[i] === low ? links : [links[1], links[0]];
        for (const l of order) node._onReady(l);
        assert.equal(links.filter((l) => !l.closedFor).length, 1, 'one of the two stays');
        assert.equal(links.find((l) => l.closedFor).closedFor, 'duplicate');
        assert.equal(
          node.peers.get(other.id),
          links.find((l) => !l.closedFor),
        );
        return links.find((l) => !l.closedFor).name;
      });
      return kept;
    };
    // whichever link is ready first on either side: both keep the one the node with the lower ID opened.
    // (Each keeping the first one ready on its own side is what closes both, when the sides see them in opposite order.)
    for (const first of [
      [low, low],
      [high, high],
      [low, high],
      [high, low],
    ])
      assert.deepEqual(meet(first), ['opened by the lower', 'opened by the lower']);
    // a link that has been up for a while is not given up for a new one
    low.peers.clear();
    const old = end(low, high, high, 'old');
    low._onReady(old);
    old.readyAt -= 11_000;
    const late = end(low, high, low, 'late');
    low._onReady(late);
    assert.deepEqual([old.closedFor, late.closedFor, low.peers.get(high.id) === old], [null, 'duplicate', true]);
    // and the node is told of a link that was replaced as of one that went and one that came
    const seen = [];
    high.peers.clear();
    high.on('peer', (p) => seen.push('came: ' + p.name));
    high.on('peer-gone', (p, why) => seen.push(`went: ${p.name} (${why})`));
    high._onReady(end(high, low, high, 'opened by the higher'));
    high._onReady(end(high, low, low, 'opened by the lower'));
    assert.deepEqual(seen, [
      'came: opened by the higher',
      'went: opened by the higher (duplicate)',
      'came: opened by the lower',
    ]);
    ok(
      'two nodes that dial each other at the same moment keep one of the two links, and both the same one (the one the node with the lower ID opened), in whichever order the links come up on either side; a link that has been up for a while is not given up for a new one',
    );
  }

  {
    // payments that show their sender, where the wallet's owner chose the route for them
    const w = wallet({ pubMode: 'require', hops: 3 });
    const pub = (nonce) => ({
      ...signTx({ type: 'transfer', to: addrOf(), amount: 5, fee: 1000, nonce }, newKeypair(), CHAIN),
    });
    // nobody has said it takes them off the route: no route, and in this mode not sent at all
    w.route.answered.add(w.pa).add(w.pb);
    w.route.asked = new WeakMap();
    assert.equal(w.route.possible().ok, true);
    assert.match(w.route.possible(true).why, /takes payments of this kind off the route/);
    await assert.rejects(w.route.send(pub(1), { open: true }), /was not sent.*Nothing was spent/);
    // D says so (through A), and only D: every such payment ends there, whatever the way to it
    w.route.open.add(w.pa);
    const all4 = [A, B, D, E].map((h) => h.address);
    const nobody = addrOf();
    w.p2p.emit('direct', 'relays', { v: 1, list: all4, pub: [D.address, nobody, 5] }, w.pa);
    const mids = new Set();
    for (let i = 0; i < 400; i++) {
      const p = w.route._pick(A.address, w.webhosts, null, true);
      assert.ok(p.length === 3 && p[0] === A.address && p[2] === D.address && new Set(p).size === 3);
      mids.add(p[1]);
    }
    assert.deepEqual([...mids].sort(), [B.address, E.address].sort());
    assert.equal(w.route._pick(D.address, w.webhosts, null, true), null, 'the first is not the last as well');
    const tx = pub(1);
    w.tunnel(w.pa, A);
    const r = await w.route.send(tx, { open: true });
    assert.deepEqual([r.via, r.hops], ['route', 3]);
    const f = follow(w.pa.cells[0]);
    assert.ok(f.via[2] === D && f.body.equals(encodeTx(tx)));
    assert.equal(w.pa.cells[0].length, 21 + O.SIZES[0], 'as large as a private payment or a cover cell');
    assert.deepEqual(w.route.publicCounts(), { waiting: 0, onTheWay: 1, late: 0 });
    assert.equal(w.route.status().onTheWay, 0, 'not counted with the private ones');
    assert.throws(() => w.route.setPublicMode('off'), /still on its way/);
    assert.equal(w.route.setMode('off'), 'off');
    assert.ok(w.route.tracking(tx.id), 'switching the other kind off does not touch it');
    // it goes six times before it is given up, never another way
    for (let i = 2; i <= 6; i++) {
      w.route.jobs.get(tx.id).handAt = 0;
      w.route.tick();
      w.tunnel(w.pa, A);
      w.route.tick();
      assert.equal(w.pa.cells.length, i);
    }
    w.route.jobs.get(tx.id).handAt = 0;
    w.route.tick();
    assert.equal(w.route.stateOf(tx.id), 'lost');
    assert.equal(w.route.stats.direct, 0);
    w.world.done.add(tx.id);
    w.route.tick();
    assert.ok(!w.route.tracking(tx.id) && w.route.stats.delivered === 1);
    w.route.setPublicMode('off');
    assert.equal(w.route.possible(true).ok, false);
    w.route.stop();
    // a webhost says which of those it names take them
    const h = webhostA();
    h.pb.caps.add('mix2');
    h.p2p.emit('direct', 'getrelays', {}, h.cust);
    const said = h.cust.sent.find(([t]) => t === 'relays')[1];
    assert.deepEqual([...said.pub].sort(), [A.address, B.address].sort());
    assert.ok(said.list.includes(D.address));
    h.route.stop();
    ok(
      'payments that show their sender: off unless chosen; they end only at a webhost that says it takes them, in cells of the same size as every other; six tries, never another way; the setting for private payments and this one do not touch each other',
    );
  }

  /* ================================================================ on a network */
  const PASS = 'route test passphrase';
  const BASE = 28440 + Math.floor(Math.random() * 400);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-route-'));
  const FAST = { blockMs: 250, timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 } };
  // (every node is on this machine, so webhosts at one host may share a route; the times are
  // those of a chain with a block every quarter second)
  const ROUTE = {
    routeSameHost: true,
    routeDelayMs: 60,
    routeHoldSeconds: 0.06, // (the second webhost's hold: 15 seconds on a real network,
    routeQuietHoldSeconds: 0.06, // and two minutes for a wallet that sends quietly)
    routeRetryMs: 20_000, // (long enough that a slow machine sends nothing twice where once is expected)
    // (a payment waits for a tunnel with a webhost that passes cells on; one in six of this
    // network's does not, and a tunnel with it is no use: long enough for the one after)
    routeHandoverMs: 60_000,
    routeTickMs: 100,
    routeTunnelGapMs: [200, 400],
    routeCover: false,
    routeTtlBlocks: 400,
    meshLifeMs: [4000, 6000], // (a chance tunnel lasts 15 to 45 seconds: here a few, so that the next is never far)
  };
  const N = 5;
  const ops = [];
  for (let i = 0; i < N + 1; i++) {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: CHAIN,
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    // five validators that are webhosts, and a sixth that is a webhost but says nothing of passing cells on
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: { endpoint: `127.0.0.1:${BASE + i}`, kemPub: o.kemPub },
    })),
    sites: ['https://www.wikipedia.org'],
    params: {
      features: [
        'shared-accounts',
        'memos',
        'shielded',
        'proposer-rotation',
        'strict-blocks',
        'unstake-wait',
        'key-leaves',
        'pay-leaves',
        'faster-proofs',
      ],
      stateTreeBits: 20,
    },
  });
  const nodes = [];
  const stopAll = [];
  try {
    for (let i = 0; i < N + 1; i++) {
      const e = new UmbraEngine(ops[i].dir, {
        mode: 'network',
        blockMs: FAST.blockMs,
        network: {
          genesis,
          port: BASE + i,
          host: '127.0.0.1',
          seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
          timeouts: FAST.timeouts,
          blockMs: FAST.blockMs,
          meshTickMs: 150,
          ...ROUTE,
          ...(i === N ? { routeRelay: false } : {}),
        },
      });
      await e.init();
      e.unlock(PASS);
      nodes[i] = e;
      stopAll.push(e);
    }
    const old = nodes[N]; // the one that passes nothing on
    await waitFor(
      () => nodes.every((e) => e.p2p.peers.size >= N && e.chain.height >= 3),
      120000,
      'the network to form',
    );
    // every transaction a node is handed, and by whom (null: it left the private route there)
    const got = [];
    nodes.forEach((e, i) => {
      const intake = e._intake.bind(e);
      e._intake = (t, peer) => {
        got.push({
          node: i,
          id: t && t.id,
          from: peer ? peer.id : null,
          light: !!(peer && peer.caps && peer.caps.has('light')), // handed over by a wallet itself
          at: Date.now(),
        });
        return intake(t, peer);
      };
    });
    const light = (name, net = {}) => {
      const w = new LightEngine(path.join(root, name), {
        network: {
          genesis,
          seeds: [0, 1, 2].map((i) => `127.0.0.1:${BASE + i}`),
          blockMs: FAST.blockMs,
          lightPollMs: 300,
          meshTickMs: 150,
          ...ROUTE,
          ...net,
        },
        trustWindowMs: 10 * 60_000,
      });
      stopAll.push(w);
      return w;
    };
    const fund = async (w, amount) => {
      await waitFor(
        () => w.lc.height >= nodes[0].chain.height - 2 && w.accountHeight > 0,
        30000,
        'the wallet to follow the chain',
      );
      const before = w.account.b;
      nodes[0].send({ to: w.wallet.address, amount });
      await waitFor(() => w.account.b === before + amount * DECIMALS, 30000, 'coins for the wallet');
      await waitFor(() => w.shieldedOverview().synced, 30000, 'the wallet to read the private pool');
    };
    const cust = light('customer');
    await cust.init();
    cust.setup(PASS);
    await fund(cust, 600);
    const pv = () => cust.shieldedOverview();
    const zkCount = () => nodes[0].chain.state.zk.count;
    // (node 0, whose count is compared, may be a block behind the node a check just waited for)
    const level = async () => {
      const top = Math.max(...nodes.map((e) => e.chain.height));
      await waitFor(() => nodes[0].chain.height >= top, 30000, 'node 0 to have the newest block');
    };
    const settled = async (w = cust) => {
      await waitFor(
        () => w.shieldedOverview().pending === 0 && w.shieldedOverview().synced,
        30000,
        'the wallet to be up to date',
      );
      // (nor waiting to be sent again: a payment can arrive just then)
      await waitFor(
        () => {
          const r = w.shieldedOverview().route;
          return r.onTheWay === 0 && r.waiting === 0;
        },
        30000,
        'nothing left on its way',
      );
    };

    {
      // coins moved in show the wallet's address anyway: those go the usual way
      const r0 = await cust.shield({ amount: 300 });
      assert.deepEqual([r0.via, r0.hops], ['direct', 0]);
      await waitFor(() => pv().balance === 300, 30000, 'the wallet to find its note');
      await cust.shield({ amount: 100 }); // (a second note, so that two payments can be made one after the other)
      await waitFor(() => pv().balance === 400, 30000, 'the wallet to find its second note');
      assert.ok(
        got.some((g) => g.id === r0.id && g.from === cust.p2p.id),
        'handed over by the wallet itself',
      );
      await waitFor(() => pv().route.ready, 20000, 'a route to be possible');
      const st = pv().route;
      assert.deepEqual(
        [st.mode, st.hops, st.relays, st.relaying],
        ['prefer', 3, N, false],
        'five webhosts pass cells on; the sixth does not',
      );
      assert.ok(!cust.route.relays.has(old.wallet.address));

      // a payment between notes: by the route
      const tunnelBytes = () =>
        nodes.map((e) => [...e.p2p.peers.values()].reduce((a, p) => a + p.tunnelIn + p.tunnelOut, 0));
      // (stand-ins for the VPN go through two webhosts now and then, and the first cannot tell one from
      // a VPN tunnel, nor count it as anything else: none in this stretch, where bytes are compared)
      cust.mesh.standInOk = () => false;
      for (const t of [cust.mesh.next, cust.mesh.prev, cust.mesh.tunnel]) if (t && t.like) cust.mesh._end(t);
      await sleep(1500);
      const tb0 = tunnelBytes();
      // what each webhost would publish about this stretch (network/traffic.js), and what its links really carried
      const reporters = nodes.map(
        (e) => new Reporter({ chainId: CHAIN, p2p: e.p2p, wallet: e.wallet, isOperator: () => true }),
      );
      const linkCounts = (p) => ({ i: p.bytesIn, o: p.bytesOut, ci: p.cellIn, co: p.cellOut });
      reporters.forEach((x) => x.report());
      const links0 = nodes.map((e) => new Map([...e.p2p.peers.values()].map((p) => [p, linkCounts(p)])));
      const before = nodes.map((e) => ({ ...e.route.stats }));
      got.length = 0;
      const to = nodes[3].shieldedOverview().address;
      const r1 = await cust.sendShielded({ to, amount: 40, memo: 'by the private route' });
      assert.deepEqual([r1.via, r1.hops], ['route', 3]);
      await waitFor(
        () => nodes[3].shieldedOverview().notes.some((x) => x.memo === 'by the private route'),
        30000,
        'the payment to arrive',
      );
      await waitFor(() => nodes.every((e) => e.chain.state.zk.count === zkCount()), 10000, 'every node to have it');
      const mine = got.filter((g) => g.id === r1.id);
      // one node took it off the route; every other node got it from a node, never from the wallet
      const exits = mine.filter((g) => g.from === null);
      assert.equal(exits.length, 1, 'it left the route at one webhost');
      assert.equal(mine.filter((g) => g.from === cust.p2p.id).length, 0, 'no node was handed it by the wallet');
      // (once, as a rule; a node that asks a second peer for it after two seconds gets it twice)
      assert.equal(new Set(mine.map((g) => g.node)).size, N + 1, 'and every node got it');
      assert.ok(
        mine.every((g) => g.from === null || g.at >= exits[0].at),
        'nobody had it before it left the route',
      );
      // three webhosts each did one thing: two passed a cell on, the third handed the payment to its node
      const d = nodes.map((e, i) => ({
        taken: e.route.stats.taken - before[i].taken,
        forwarded: e.route.stats.forwarded - before[i].forwarded,
        exited: e.route.stats.exited - before[i].exited,
      }));
      assert.deepEqual(d.map((x) => x.taken).sort(), [0, 0, 0, 1, 1, 1]);
      assert.deepEqual([d.filter((x) => x.forwarded === 1).length, d.filter((x) => x.exited === 1).length], [2, 1]);
      assert.deepEqual(d[N], { taken: 0, forwarded: 0, exited: 0 }, 'the webhost that passes nothing on was left out');
      assert.equal(
        nodes.findIndex((e, i) => d[i].exited === 1),
        exits[0].node,
      );
      // the first webhost is one the wallet is linked to, and it never had the payment before the network did
      const entry = nodes.findIndex(
        (e, i) =>
          d[i].taken === 1 && d[i].forwarded === 1 && [...e.p2p.peers.values()].some((p) => p.id === cust.p2p.id),
      );
      // (any that passes cells on: a wallet with room for more links soon has one to each of them)
      assert.ok(entry >= 0 && entry < N);
      // nothing of a cell is counted with the tunnels' bytes that a webhost's public traffic
      // report shows, and nothing with the link's bytes either: three webhosts took a cell in,
      // two sent one on, and each one's report reads as if its links had carried no cell
      assert.deepEqual(tunnelBytes(), tb0);
      const reports = reporters.map((x) => x.report());
      const carried = nodes.map((e, i) => {
        const c = { up: 0, down: 0, cellsIn: 0, cellsOut: 0 };
        for (const p of e.p2p.peers.values()) {
          const was = links0[i].get(p) || { i: 0, o: 0, ci: 0, co: 0 };
          const now = linkCounts(p);
          c.up += now.o - now.co - (was.o - was.co);
          c.down += now.i - now.ci - (was.i - was.ci);
          c.cellsIn += now.ci - was.ci;
          c.cellsOut += now.co - was.co;
        }
        return c;
      });
      assert.deepEqual(
        [carried.filter((c) => c.cellsIn >= O.SIZES[0]).length, carried.filter((c) => c.cellsOut >= O.SIZES[0]).length],
        [3, 2],
      );
      assert.deepEqual(
        reports.map((x) => [x.up, x.down]),
        carried.map((c) => [c.up, c.down]),
        'no cell in any figure of a report',
      );
      cust.mesh.standInOk = () => true;
      // on the chain: a one-time sender, and a time that says no more than the day
      const block = nodes[0].chain.getBlock(
        nodes[3].shieldedOverview().notes.find((x) => x.memo === 'by the private route').height,
      );
      const onChain = block.txs.find((x) => x.id === r1.id);
      assert.ok(onChain && onChain.from !== cust.wallet.address && !showsSender(onChain));
      assert.equal(onChain.timestamp % 86_400_000, 0);
      assert.ok(onChain.timestamp <= Date.now() && Date.now() - onChain.timestamp < 86_400_000 + 60_000);
      await settled();
      const h = pv().history.find((x) => x.tx === r1.id);
      assert.deepEqual([h.hops, h.waiting, h.height > 0], [3, false, true]);
      assert.ok(
        cust.events.some((e) => /went into the chance tunnel with webhost .*: 3 webhosts pass it on/.test(e.text)),
      );
      assert.ok(cust.events.some((e) => /reached the network by the private route/.test(e.text)));
      assert.deepEqual([pv().route.sent, pv().route.delivered, pv().route.direct], [1, 1, 0]);
      ok(
        `on a network of six webhosts (one of them passing nothing on): a light wallet's payment between notes went into a chance tunnel, was passed on by two webhosts and handed to the network by a third; all six nodes got it from a node and none from the wallet; no webhost's traffic report shows the cell; on the chain it carries the day and no time; coins moved in, which show the wallet's address anyway, went the usual way`,
      );
    }

    {
      // coins out to a public address: no sender shown, so by the route too. And two in a row.
      const out = 'umb1' + '9a'.repeat(20);
      got.length = 0;
      const r2 = await cust.unshield({ amount: 5, to: out });
      const r3 = await cust.sendShielded({ to: nodes[2].shieldedOverview().address, amount: 7 });
      assert.deepEqual([r2.via, r3.via], ['route', 'route']);
      await waitFor(() => nodes[0].chain.state.bal(out) === 5 * DECIMALS, 30000, 'the coins to come out');
      await waitFor(() => nodes[2].shieldedOverview().balance === 7, 30000, 'the second payment');
      assert.equal(got.filter((g) => (g.id === r2.id || g.id === r3.id) && g.from === cust.p2p.id).length, 0);
      await settled();
      ok('coins moved out to a public address, and two payments one after the other, went by the route as well');
    }

    {
      // a full node that is a webhost itself: its own payment leaves by other webhosts, and
      // until it comes back this node does nothing a node that never saw it would not do
      const me1 = nodes[1];
      const had = me1.chain.state.bal(me1.wallet.address);
      nodes[0].send({ to: me1.wallet.address, amount: 100 });
      // (at least: a validator's balance also grows with every block it is paid for)
      await waitFor(() => me1.chain.state.bal(me1.wallet.address) >= had + 100 * DECIMALS, 30000, 'coins for the node');
      // (The proof of coins moved in binds the wallet's transaction number. A transaction the
      // node sends while that proof is being made takes the number: a webhost's node claims
      // its receipts by itself. The payment is then made again with the next one.)
      const direct = me1._shDirect.bind(me1);
      let handed = 0;
      me1._shDirect = async (tx) => {
        if (!handed++) me1.send({ to: 'umb1' + '7c'.repeat(20), amount: 1 });
        return direct(tx);
      };
      const moved = await me1.shield({ amount: 50 });
      me1._shDirect = direct;
      assert.ok(handed >= 2 && moved.via === 'direct', 'made again with the next number, and sent');
      await waitFor(() => me1.shieldedOverview().balance === 50, 30000, "the node's own note");
      await waitFor(() => me1.shieldedOverview().route.ready, 20000, 'a route for the full node');
      got.length = 0;
      const announced = [];
      const announce = me1.relay.announce.bind(me1.relay);
      me1.relay.announce = (id, ...rest) => {
        announced.push({ id, at: Date.now() });
        return announce(id, ...rest);
      };
      const r4 = await me1.sendShielded({
        to: nodes[4].shieldedOverview().address,
        amount: 20,
        memo: 'from a webhost',
      });
      assert.equal(r4.via, 'route');
      assert.ok(!me1.chain.mempool.has(r4.id) && !me1._findTx(r4.id), 'not in its own mempool');
      assert.equal(SH.proofKnown(me1.chain.state, r4.id), null, 'its proof not noted as checked');
      assert.ok(me1.shieldedOverview().pending > 0, 'its notes are held meanwhile');
      await waitFor(
        () => nodes[4].shieldedOverview().notes.some((x) => x.memo === 'from a webhost'),
        30000,
        'the payment to arrive',
      );
      const mine = got.filter((g) => g.id === r4.id);
      const exit = mine.find((g) => g.from === null);
      assert.ok(exit && exit.node !== 1, 'it left the route at another webhost');
      assert.ok(
        mine.some((g) => g.node === 1 && g.from !== null),
        'and came back to this node from a peer',
      );
      assert.ok(
        mine.every((g) => g.from !== me1.p2p.id || g.at >= exit.at),
        'no node got it from this one before it had left the route',
      );
      const first = announced.find((a) => a.id === r4.id);
      assert.ok(first && first.at >= exit.at, 'this node announced it only once it had it from the network');
      await waitFor(
        () => me1.shieldedOverview().pending === 0 && me1.route.status().onTheWay === 0,
        30000,
        'the node to see it land',
      );
      assert.equal(me1.route.stats.delivered, 1);
      me1.relay.announce = announce;
      ok(
        "a full node that is a webhost itself sends its own payment by other webhosts: until it comes back from the network it is not in that node's mempool, not announced by it, and its proof is not noted as checked there (and coins it moves in are made again with the next transaction number when another of its transactions took the first)",
      );
    }

    {
      // cells that get lost: the wallet sends again, by other webhosts
      const accept = nodes.map((e) => e.route._accept);
      let lose = true;
      nodes.forEach((e) => {
        const real = e.route._accept.bind(e.route);
        e.route._accept = (cell, no) => (lose ? { ok: true } : real(cell, no)); // (says "taken" and drops it)
      });
      await level();
      const zk0 = zkCount();
      const patience = cust.route.retryMs;
      cust.route.retryMs = 4000;
      const r5 = await cust.sendShielded({ to: nodes[0].shieldedOverview().address, amount: 3, memo: 'second try' });
      assert.equal(r5.via, 'route');
      await sleep(2500);
      assert.ok(!nodes.some((e) => e._findTx(r5.id)) && !got.some((g) => g.id === r5.id), 'no node has this payment');
      assert.equal(zkCount(), zk0, 'the first cell went nowhere');
      assert.ok(
        pv().pending > 0 && pv().history.find((x) => x.tx === r5.id).waiting,
        'the wallet goes on waiting, its notes held',
      );
      lose = false;
      await waitFor(
        () => nodes[0].shieldedOverview().notes.some((x) => x.memo === 'second try'),
        60000,
        'the payment to arrive on a later try',
      );
      await settled();
      cust.route.retryMs = patience;
      assert.ok(cust.events.some((e) => /is not in a block yet: sending it again by other webhosts/.test(e.text)));
      assert.ok(cust.events.some((e) => /reached the network by the private route on try [23]/.test(e.text)));
      assert.ok(cust.route.stats.resent >= 1 && cust.route.stats.direct === 0);
      nodes.forEach((e, i) => (e.route._accept = accept[i]));
      ok(
        'a cell that got lost on its way: the wallet kept its notes held, sent the payment again by other webhosts after the wait, and it arrived',
      );
    }

    {
      // a payment that never arrives: given up, never sent the usual way, and nothing is spent
      const stubborn = light('stubborn', { routeRetryMs: 1200, routeTtlBlocks: 20 });
      await stubborn.init();
      stubborn.setup(PASS);
      await fund(stubborn, 100);
      await stubborn.shield({ amount: 60 });
      const sv = () => stubborn.shieldedOverview();
      await waitFor(() => sv().balance === 60, 30000, 'its note');
      await waitFor(() => sv().route.ready, 20000, 'a route');
      // every webhost says "taken" and drops the cell
      const accept = nodes.map((e) => e.route._accept);
      nodes.forEach((e) => (e.route._accept = () => ({ ok: true })));
      got.length = 0;
      await level();
      const zk0 = zkCount();
      const to = nodes[0].shieldedOverview().address;
      const r7 = await stubborn.sendShielded({ to, amount: 10 });
      assert.equal(r7.via, 'route');
      await waitFor(() => stubborn.route.stateOf(r7.id) === 'lost', 60000, 'the wallet to give the payment up');
      const h1 = sv().history.find((x) => x.tx === r7.id);
      assert.ok(h1.stuck && h1.waiting && !h1.lost, 'shown as not arrived, not as lost for good');
      assert.deepEqual([sv().balance, sv().pending > 0], [0, true], 'its notes are held');
      // (three tries: a cell each, unless the tunnel that opened for one of them was with the
      // webhost that passes nothing on, which is a try as well)
      const st7 = stubborn.route.stats;
      assert.ok(st7.sent === 1 && st7.resent >= 1 && st7.resent <= 2 && st7.direct === 0, JSON.stringify(st7));
      assert.equal(
        got.filter((g) => g.id === r7.id).length,
        0,
        'no node was handed it: not by a webhost, not by the wallet',
      );
      assert.ok(
        stubborn.events.some((e) =>
          /has not arrived by the private route \(.*\)\. It is not sent another way/.test(e.text),
        ),
      );
      nodes.forEach((e, i) => (e.route._accept = accept[i]));
      // once its last cell has expired and can no longer arrive, its notes are free again
      // (its cells expire at a block height, some eighty blocks on: seconds here, minutes on a slow machine)
      await waitFor(() => !stubborn.route.tracking(r7.id), 400000, 'its last cell to expire');
      await waitFor(() => sv().balance === 60 && sv().pending === 0, 30000, 'its notes to be free again');
      const h2 = sv().history.find((x) => x.tx === r7.id);
      assert.ok(h2.lost && !h2.waiting && !h2.stuck);
      assert.equal(zkCount(), zk0, 'nothing of it ever reached the network');
      // and the wallet pays as before
      const r8 = await stubborn.sendShielded({ to, amount: 10, memo: 'after all that' });
      assert.equal(r8.via, 'route');
      await waitFor(
        () => nodes[0].shieldedOverview().notes.some((x) => x.memo === 'after all that'),
        30000,
        'the next payment',
      );
      stubborn.stop();
      ok(
        'a payment that never arrives (every webhost drops it): after three tries the wallet gives it up and does not send it the usual way; it shows as not arrived with its notes held, and once its last cell has expired the notes are free again and nothing was spent',
      );
    }

    {
      // a wallet whose nodes pass nothing on
      const lonely = (name, mode) => light(name, { seeds: [`127.0.0.1:${BASE + N}`], maxPeers: 1, privateRoute: mode });
      const strict = lonely('strict', 'require');
      await strict.init();
      strict.setup(PASS);
      await fund(strict, 100);
      await strict.shield({ amount: 50 });
      await waitFor(() => strict.shieldedOverview().balance === 50, 30000, 'its note');
      assert.deepEqual(
        [strict.shieldedOverview().route.ready, strict.shieldedOverview().route.mode],
        [false, 'require'],
      );
      await level();
      const zk0 = zkCount();
      await assert.rejects(
        strict.sendShielded({ to: nodes[0].shieldedOverview().address, amount: 5 }),
        /was not sent: none of the nodes this wallet is linked to is a webhost that passes private payments on.*Nothing was spent/,
      );
      const v = strict.shieldedOverview();
      assert.deepEqual(
        [v.balance, v.pending, v.history.length],
        [50, 0, 1],
        'nothing spent, nothing held, nothing in its history',
      );
      await sleep(1500);
      assert.equal(zkCount(), zk0, 'and nothing reached the network');
      // the same wallet with "prefer": the usual way, and it says why
      strict.route.mode = 'prefer';
      const r6 = await strict.sendShielded({
        to: nodes[0].shieldedOverview().address,
        amount: 5,
        memo: 'the usual way',
      });
      assert.deepEqual([r6.via, r6.hops], ['direct', 0]);
      await waitFor(
        () => nodes[0].shieldedOverview().notes.some((x) => x.memo === 'the usual way'),
        30000,
        'the payment to arrive',
      );
      assert.ok(
        strict.events.some((e) =>
          /is sent the usual way: none of the nodes this wallet is linked to is a webhost that passes/.test(e.text),
        ),
      );
      assert.ok(
        got.some((g) => g.id === r6.id && g.from === strict.p2p.id),
        'handed over by the wallet itself',
      );
      strict.stop();
      ok(
        'a wallet whose only node passes nothing on: with "require" the payment is refused, nothing is spent and nothing reaches the network; with "prefer" it goes the usual way and the log says why',
      );
    }

    {
      // cover cells on the network: they are passed on and nothing comes of them
      const busy = light('cover', { routeCover: undefined, routeCoverMinutes: 0.005, routeTunnelGapMs: [50, 100] });
      await busy.init();
      busy.setup(PASS);
      await waitFor(
        () => busy.lc.height >= nodes[0].chain.height - 2 && busy.p2p.peers.size >= 2,
        30000,
        'the wallet to connect',
      );
      const seen0 = nodes.reduce((a, e) => a + e.route.stats.coverSeen, 0);
      await level();
      const zk0 = zkCount();
      const mem0 = new Set(nodes[0].chain.mempool.keys());
      got.length = 0;
      await waitFor(() => busy.route.stats.coverSent >= 3, 40000, 'cover cells to be sent');
      await waitFor(
        () => nodes.reduce((a, e) => a + e.route.stats.coverSeen, 0) - seen0 >= 3,
        20000,
        'cover cells to reach their last webhost',
      );
      assert.equal(zkCount(), zk0);
      assert.equal(got.filter((g) => g.from === null).length, 0, 'no webhost handed anything to its node');
      // Nothing of a cover cell becomes a transaction. (Counting the mempool does not say so:
      // every 25th block each webhost claims its receipts, and until the next block those
      // claims wait there together. What is new and is not such a claim is what counts.)
      const came = [...nodes[0].chain.mempool]
        .filter(([id, t]) => !mem0.has(id) && t.type !== 'service_claim')
        .map(([, t]) => t.type);
      assert.deepEqual(came, [], 'a cover cell put a transaction into the mempool');
      assert.deepEqual([busy.route.stats.sent, busy.route.status().onTheWay], [0, 0]);
      busy.stop();
      ok(
        `cover cells on the network: a wallet that has made no payment sent ${busy.route.stats.coverSent} cells by three webhosts each; they were passed on like payments, ended at their last webhost, and no transaction came of them`,
      );
    }

    {
      // quiet sending on the network: a payment waits for one of the wallet's cover cells
      const QUIET_NET = {
        privateRoute: 'quiet',
        routeCover: undefined,
        routeCoverMinutes: 0.1,
        routeTunnelGapMs: [50, 100],
      };
      let hush = light('hush', QUIET_NET);
      await hush.init();
      hush.setup(PASS);
      await fund(hush, 200);
      await hush.shield({ amount: 60 });
      const hv = () => hush.shieldedOverview();
      await waitFor(() => hv().balance === 60, 30000, 'its first note');
      await hush.shield({ amount: 50 });
      await waitFor(() => hv().balance === 110, 30000, 'its second note');
      await waitFor(() => hv().route.ready, 20000, 'a route');
      assert.deepEqual([hv().route.mode, hv().route.coverMinutes], ['quiet', 0.1]);
      got.length = 0;
      const to = nodes[2].shieldedOverview().address;
      const r = await hush.sendShielded({ to, amount: 12, memo: 'in a cover cell' });
      // told at once that it is on its way; it has not left, and its notes are held
      assert.deepEqual([r.via, r.quiet, r.hops, r.coverMinutes], ['route', true, 3, 0.1]);
      const h0 = hv().history.find((x) => x.tx === r.id);
      assert.deepEqual([h0.waiting, h0.queued, h0.takeable, !!h0.stuck], [true, true, true, false]);
      assert.ok(hv().pending > 0 && hush.route.stats.sent === 0);
      // (the way of sending is not changed under a payment)
      assert.throws(() => hush.setPrivateRoute({ mode: 'prefer' }), /still on its way or waiting to leave/);
      // a second payment, taken back before it leaves: its note is free again at once
      const r2 = await hush.sendShielded({ to, amount: 5, memo: 'taken back' });
      assert.equal(hv().history.find((x) => x.tx === r2.id).takeable, true);
      const held = hv().pending;
      assert.deepEqual(hush.cancelShielded({ id: r2.id }), { ok: true, id: r2.id });
      const h2 = hv().history.find((x) => x.tx === r2.id);
      assert.deepEqual([h2.back, h2.lost, h2.waiting, !!h2.queued], [true, true, false, false]);
      assert.ok(hv().pending < held && hv().balance > 0, 'its note is free again');
      assert.throws(() => hush.cancelShielded({ id: r2.id }), /cannot be taken back/);
      // the first leaves in the place of a cover cell and arrives like any payment by the route
      await waitFor(
        () => nodes[2].shieldedOverview().notes.some((x) => x.memo === 'in a cover cell'),
        90000,
        'the payment to leave in a cover cell and arrive',
      );
      await settled(hush);
      const mine = got.filter((g) => g.id === r.id);
      // (once, as a rule: a slow machine may see it go a second time and leave the route twice)
      assert.ok(mine.filter((g) => g.from === null).length >= 1, 'it left the route at a webhost');
      assert.equal(mine.filter((g) => g.from === hush.p2p.id).length, 0, 'no node was handed it by the wallet');
      const h1 = hv().history.find((x) => x.tx === r.id);
      assert.deepEqual([h1.height > 0, h1.waiting, !!h1.queued, h1.quiet, h1.hops], [true, false, false, true, 3]);
      assert.ok(hush.events.some((e) => /leaves at one of this wallet's cover times/.test(e.text)));
      assert.ok(hush.events.some((e) => /was taken back before it left this wallet: nothing was spent/.test(e.text)));
      // cover cells go on, and nothing of the payment that was taken back ever reaches a node
      // (Their moments are random, six seconds apart on average here, and a cell leaves only
      // through a tunnel with a webhost that passes cells on, outside that tunnel's last
      // seconds: one tunnel in six on this network is with the webhost that passes nothing on.
      // Half a minute without a cell happens every few minutes on a slow machine, twice in a
      // row now and then: the wait is for the second cell, not for a schedule.)
      const cover0 = hush.route.stats.coverSent;
      await waitFor(() => hush.route.stats.coverSent >= cover0 + 2, 240000, 'two more cover cells');
      assert.equal(got.filter((g) => g.id === r2.id).length, 0);
      assert.ok(!nodes[2].shieldedOverview().notes.some((x) => x.memo === 'taken back'));
      const st = hush.route.stats;
      assert.deepEqual([st.sent, st.direct, st.lost], [1, 0, 0]);
      // the choice is kept with the wallet: after a restart it is the one made in the app,
      // whatever network.json says
      assert.deepEqual(hush.setPrivateRoute({ mode: 'require' }), { mode: 'require', kept: true });
      assert.equal(hv().route.mode, 'require');
      assert.throws(() => hush.setPrivateRoute({ mode: 'sometimes' }), /choose one of: prefer, require, quiet, off/);
      hush.stop();
      hush = light('hush', QUIET_NET);
      await hush.init();
      hush.unlock(PASS);
      assert.equal(hush.route.mode, 'require');
      assert.equal(hush.setPrivateRoute({ mode: 'quiet' }).mode, 'quiet');
      hush.stop();
      ok(
        `quiet sending on the network: a light wallet's payment was reported as on its way at once, waited for a cover cell with its notes held, left in that cell's place and arrived, handed to the network by a webhost and to no node by the wallet; a second one was taken back before it left and never reached a node (${st.coverSent} cover cells went meanwhile); the choice of how payments leave is kept with the wallet`,
      );
    }

    {
      // the command-line wallet: a light wallet that connects, pays and leaves
      const { execFile } = require('child_process');
      const cliDir = path.join(root, 'cli-wallet');
      const netFile = path.join(root, 'cli-network.json');
      fs.writeFileSync(path.join(root, 'cli-genesis.json'), JSON.stringify(genesis));
      fs.writeFileSync(
        netFile,
        JSON.stringify({
          mode: 'network',
          genesis: 'cli-genesis.json',
          seeds: [0, 1, 2].map((i) => `127.0.0.1:${BASE + i}`),
          blockMs: FAST.blockMs,
          meshTickMs: 150,
          ...ROUTE,
        }),
      );
      const run = (args, json = true, net = netFile) =>
        new Promise((res, rej) => {
          execFile(
            process.execPath,
            [
              path.join(__dirname, 'wallet.js'),
              ...args,
              '--network',
              net,
              '--data',
              cliDir,
              ...(json ? ['--json'] : []),
            ],
            { env: { ...process.env, UMBRA_PASSPHRASE: PASS }, timeout: 300000 },
            (err, stdout, stderr) => {
              if (err) return rej(new Error(`wallet.js ${args.join(' ')}: ${(stderr || err.message).trim()}`));
              res(json ? JSON.parse(stdout.trim().split('\n').pop()) : { stdout, stderr });
            },
          );
        });
      const cli = (...args) => run(args);
      const made = await cli('create');
      nodes[0].send({ to: made.address, amount: 100 });
      await waitFor(
        () => nodes[0].chain.state.bal(made.address) === 100 * DECIMALS,
        30000,
        'coins for the command-line wallet',
      );
      const s1 = await cli('shield', '40');
      assert.deepEqual([s1.status, s1.via, s1.privateBalance], ['included', 'direct', 40]);
      const view = await cli('private');
      assert.deepEqual([view.route.mode, view.route.hops], ['prefer', 3]);
      // by the route, and only by the route
      const to = nodes[4].shieldedOverview().address;
      got.length = 0;
      const s2 = await cli('send-private', to, '15', '--note', 'from the command line', '--route', 'require');
      assert.deepEqual([s2.status, s2.via, s2.hops], ['included', 'route', 3]);
      await waitFor(
        () => nodes[4].shieldedOverview().notes.some((x) => x.memo === 'from the command line'),
        30000,
        'its payment to arrive',
      );
      const mine = got.filter((g) => g.id === s2.id);
      assert.deepEqual([mine.filter((g) => g.from === null).length, mine.filter((g) => g.light).length], [1, 0]);
      // what it prints for a person: where the payment went, and how it left
      const said = await run(['send-private', to, '5'], false);
      assert.match(said.stderr, /went into the chance tunnel with webhost .*: 3 webhosts pass it on/);
      assert.match(
        said.stdout,
        /Sent 5 UMB privately .* It left through a chance tunnel and was passed on by 3 webhosts/,
      );
      const shown = (await run(['private'], false)).stdout;
      assert.match(
        shown,
        /Private route {4}(ready: payments between notes leave through a chance tunnel and 3 webhosts|no route right now)/,
      );
      // told not to: the usual way
      got.length = 0;
      const s3 = await cli('send-private', to, '2', '--route', 'off');
      assert.deepEqual([s3.status, s3.via, s3.hops], ['included', 'direct', 0]);
      assert.ok(got.some((g) => g.id === s3.id && g.light));
      await assert.rejects(
        cli('send-private', to, '1', '--route', 'sometimes'),
        /--route takes one of: prefer, require, off/,
      );
      // a public payment and coins moved in by the route, where the command says so
      got.length = 0;
      const payee = addrOf();
      const s4 = await cli('send', payee, '3', '--route-public', 'require');
      assert.deepEqual([s4.status, s4.via, nodes[0].chain.state.bal(payee)], ['included', 'route', 3 * DECIMALS]);
      const s5 = await cli('shield', '5', '--route-public', 'require');
      assert.deepEqual([s5.status, s5.via], ['included', 'route']);
      for (const x of [s4, s5]) {
        assert.ok(got.some((g) => g.id === x.id && g.from === null));
        assert.ok(!got.some((g) => g.id === x.id && g.light));
      }
      assert.equal((await cli('send', payee, '1')).via, 'direct', 'the usual way unless told otherwise');
      await assert.rejects(cli('send', payee, '1', '--route-public', 'quiet'), /--route-public takes one of/);
      // settings that ask for quiet sending: a command that pays and ends cannot wait for a
      // cover cell, so it sends by the route at once, and never the usual way
      const quietFile = path.join(root, 'cli-quiet.json');
      fs.writeFileSync(
        quietFile,
        JSON.stringify({ ...JSON.parse(fs.readFileSync(netFile, 'utf8')), privateRoute: 'quiet' }),
      );
      assert.equal((await run(['private'], true, quietFile)).route.mode, 'require');
      await assert.rejects(
        cli('send-private', to, '1', '--route', 'quiet'),
        /--route takes one of: prefer, require, off/,
      );
      ok(
        'the command-line wallet: send-private goes into a chance tunnel and is passed on by three webhosts (no node is handed it by the wallet), says so, shows the state of the route with "private", and takes --route require, prefer or off for one run; send and shield go by the route with --route-public require; where the settings ask for quiet sending it sends by the route only',
      );
    }

    {
      // public payments by the route, on the network
      const open = light('open', { publicRoute: 'require' });
      await open.init();
      open.setup(PASS);
      await fund(open, 500);
      const me2 = open.wallet.address;
      await waitFor(() => open.overview().publicRoute.ready, 20000, 'a route for public payments');
      got.length = 0;
      const to = addrOf();
      const a1 = open.send({ to, amount: 3 });
      const a2 = open.send({ to, amount: 4 });
      const a3 = open.stake({ amount: 5 });
      assert.deepEqual([a1.routed, a2.nonce - a1.nonce, a3.nonce - a1.nonce], [true, 1, 2]);
      for (const x of [a1, a2, a3]) assert.equal((await open.leftBy(x.id)).via, 'route');
      await waitFor(() => nodes[0].chain.state.nonce(me2) === 3, 90000, 'three payments to arrive');
      assert.deepEqual([nodes[0].chain.state.bal(to), nodes[0].chain.state.stake(me2)], [7 * DECIMALS, 5 * DECIMALS]);
      await waitFor(() => open.account.n === 3 && open.pendingTx.size === 0, 30000, 'the wallet to see them');
      for (const x of [a1, a2, a3]) {
        const g = got.filter((y) => y.id === x.id);
        assert.ok(
          g.some((y) => y.from === null),
          'it left the route at a webhost',
        );
        assert.ok(!g.some((y) => y.from === open.p2p.id), 'no node was handed it by the wallet');
      }
      assert.deepEqual(open.setPublicRoute({ mode: 'off' }), { mode: 'off', kept: true });
      const b1 = open.send({ to, amount: 1 });
      assert.ok(!b1.routed && (await open.leftBy(b1.id)).via === 'direct');
      await waitFor(() => got.some((y) => y.id === b1.id && y.from === open.p2p.id), 20000, 'the usual way');
      open.stop();
      // a full node that is no validator and no webhost: its own mempool holds nothing until the payment is back
      const dir = path.join(root, 'plainfull');
      const full = new UmbraEngine(dir, {
        mode: 'network',
        blockMs: FAST.blockMs,
        network: {
          genesis,
          port: BASE + N + 5,
          host: '127.0.0.1',
          seeds: [0, 1, 2].map((i) => `127.0.0.1:${BASE + i}`),
          timeouts: FAST.timeouts,
          blockMs: FAST.blockMs,
          meshTickMs: 150,
          ...ROUTE,
          publicRoute: 'prefer',
        },
      });
      stopAll.push(full);
      await full.init();
      full.setup(PASS);
      const fa = full.wallet.address;
      nodes[0].send({ to: fa, amount: 50 });
      await waitFor(() => full.chain.state.bal(fa) > 0, 60000, 'the full node to follow the chain');
      await waitFor(() => full.overview().publicRoute.ready, 30000, 'its route');
      got.length = 0;
      const c1 = full.send({ to, amount: 2 });
      assert.ok(c1.routed && !full.chain.mempool.has(c1.id));
      const c2 = full.send({ to, amount: 2 });
      assert.equal(c2.nonce, c1.nonce + 1, 'no number is used twice');
      assert.throws(() => full.send({ to, amount: 4000 }));
      await waitFor(() => nodes[0].chain.state.nonce(fa) === 2, 90000, 'both to arrive');
      // (the first any node had of them came off the route, not from the node that made them)
      for (const x of [c1, c2]) assert.equal(got.find((y) => y.id === x.id).from, null);
      assert.ok(nodes[0].overview().publicRoute.direct, 'a validator sends the usual way: its address is public');
      full.stop();
      ok(
        'public payments on the network: two payments and a stake, sent one after another by a light wallet, all left through chance tunnels and were handed to the network by webhosts, none by the wallet; the same for a full node, which puts nothing in its own mempool before; switched off, they go the usual way',
      );
    }

    {
      // what a webhost refuses to hand to its node
      const e = nodes[2];
      const k = newKeypair();
      const pub = signTx({ type: 'transfer', to: addrOf(), amount: 1, fee: 1000, nonce: 1 }, k, CHAIN);
      const forged = {
        ...pub,
        sig: signTx({ type: 'transfer', to: addrOf(), amount: 2, fee: 1000, nonce: 1 }, k, CHAIN).sig,
      };
      assert.equal(e._routeDeliver(encodeTx(forged)), false, "a public payment with another's signature");
      assert.equal(
        e._routeDeliver(encodeTx(pub)),
        true,
        'a public payment is handed over (and the chain then refuses it: no coins)',
      );
      assert.ok(!e.chain.mempool.has(pub.id));
      assert.equal(e._routeDeliver(rnd(500)), false, 'bytes that are no transaction');
      assert.equal(e._routeDeliver(Buffer.alloc(0)), false);
      // a private payment that moves coins in, and one between notes
      const fromChain = (pred) => {
        for (let h = e.chain.height; h > 0; h--) {
          const t = e.chain.getBlock(h).txs.find((x) => x.type === 'shielded' && !SH.proofRemoved(x) && pred(x));
          if (t) return t;
        }
        return null;
      };
      const movedIn = fromChain((x) => (x.amount || 0) > 0);
      const between = fromChain((x) => !((x.amount || 0) > 0));
      assert.ok(movedIn && between);
      assert.equal(e._routeDeliver(encodeTx(movedIn)), true, 'coins moved in');
      assert.equal(e._routeDeliver(encodeTx(between)), true, 'a payment between notes is what the route is for');
      ok(
        'a webhost hands its node payments of either kind that arrive by the route; a public one with a wrong signature and bytes that are no payment are dropped',
      );
    }

    const totals = nodes.reduce(
      (a, e) => ({
        taken: a.taken + e.route.stats.taken,
        forwarded: a.forwarded + e.route.stats.forwarded,
        exited: a.exited + e.route.stats.exited,
      }),
      { taken: 0, forwarded: 0, exited: 0 },
    );
    console.log(
      `  (the six webhosts took ${totals.taken} cells, passed ${totals.forwarded} on and handed ${totals.exited} payments to their nodes)`,
    );
  } finally {
    for (const e of stopAll) {
      try {
        e.stop();
      } catch (_) {
        /* stopped */
      }
    }
  }
  await sleep(300);
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} private route checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e);
  process.exit(1);
});
