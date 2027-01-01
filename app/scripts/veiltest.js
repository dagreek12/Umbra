'use strict';
/*
 * What 1.13.0 adds for privacy, checked:
 *
 *   names      this app's own DNS server, trackers, names asked for through two webhosts
 *   fresh keys webhosts' short-lived keys: made, passed on, erased, and never two at a time
 *   padding    dummy packets around a tunnel's traffic: when, how many, and that they end there
 *   standin    the sessions that stand in for the VPN while it is off: one hop and two, and what they cost
 *   pay        a separate account that signs the receipts for webhosts
 *
 *   node scripts/veiltest.js [--only names|keys|padding|standin|pay|network]
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const dgram = require('dgram');
const assert = require('assert');
const { EventEmitter } = require('events');
const C = require('../src/core/crypto');
const D = require('../src/vpn/dns');
const T = require('../src/vpn/trackers');
const A = require('../src/network/ask');
const O = require('../src/network/onion');
const F = require('../src/network/fresh-keys');
const { Front, schedule, isDummy, BUDGET, LIGHT, ALLOWANCE } = require('../src/network/front');
const { Visitor, Site, FULL } = require('../src/network/standin');
const { NetMesh } = require('../src/network/net-mesh');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { Chain, DECIMALS } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');

const PASS = 'veil test passphrase';
const only = process.argv.includes('--only') ? process.argv[process.argv.indexOf('--only') + 1] : null;
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-veil-'));
/** A wallet's keys, the key-exchange one included. */
const person = () => {
  const k = C.provider().kem.keygen();
  return Object.assign(newKeypair(), { kemPublicKey: k.publicKey, kemSecretKey: k.secretKey });
};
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
    await sleep(40);
  }
  throw new Error('timed out waiting for: ' + what);
}

/* ------------------------------------------------------------------ names */
const u16 = (x) => Buffer.from([x >> 8, x & 255]);
/** A question as a program sends it. extra: options of its own (a cookie, a client subnet). */
function ask(name, { type = 1, id = 0x1234, size = 0, dnssec = false, extra = Buffer.alloc(0) } = {}) {
  const labels = name.split('.').flatMap((l) => [Buffer.from([l.length]), Buffer.from(l)]);
  const opt = size
    ? Buffer.concat([
        Buffer.from([0]),
        u16(41),
        u16(size),
        Buffer.from([0, 0, dnssec ? 128 : 0, 0]),
        u16(extra.length),
        extra,
      ])
    : Buffer.alloc(0);
  return Buffer.concat([
    u16(id),
    u16(0x0100),
    u16(1),
    u16(0),
    u16(0),
    u16(size ? 1 : 0),
    ...labels,
    Buffer.from([0]),
    u16(type),
    u16(1),
    opt,
  ]);
}
/** What a server answers to a question: `count` addresses that hold for `ttl` seconds. */
function reply(q, { ttl = 300, count = 1, code = 0 } = {}) {
  const p = D.parseQuery(q);
  const rr = Buffer.concat([
    Buffer.from([0xc0, 12]),
    u16(p.type),
    u16(1),
    u16(ttl >> 16),
    u16(ttl & 65535),
    u16(4),
    Buffer.from([192, 0, 2, 7]),
  ]);
  return Buffer.concat([
    u16(0),
    u16(0x8180 | code),
    u16(1),
    u16(count),
    u16(0),
    u16(0),
    p.raw,
    ...Array(count).fill(rr),
  ]);
}

async function names() {
  // questions are written anew: nothing of who asks is left in them
  const cookie = Buffer.concat([u16(10), u16(8), Buffer.from('mycookie')]);
  const subnet = Buffer.concat([u16(8), u16(7), Buffer.from([0, 1, 24, 0, 203, 0, 113])]);
  const m = ask('WwW.ExAmple.Org', { id: 0xbeef, size: 4096, dnssec: true, extra: Buffer.concat([cookie, subnet]) });
  const p = D.parseQuery(m);
  assert.deepEqual([p.id, p.name, p.type, p.size, p.dnssec, p.cd], [0xbeef, 'www.example.org', 1, 4096, true, false]);
  const c = D.cleanQuery(p);
  assert.ok(c.length % 128 === 0 && c.readUInt16BE(0) === 0 && c.includes('example') && !c.includes('mycookie'));
  assert.ok(!c.includes(Buffer.from([203, 0, 113])) && D.parseQuery(c).dnssec);
  assert.ok(
    D.cleanQuery(D.parseQuery(ask('www.example.org', { size: 1232, dnssec: true }))).equals(c),
    'whoever asks, the same bytes',
  );
  // answers to something else, cut short, or with pointers that lead nowhere
  const good = reply(c, { ttl: 60, count: 2 });
  assert.deepEqual(D.readAnswer(good, p).ttl, 60);
  assert.throws(() => D.readAnswer(good, { ...p, name: 'example.org' }), /another question/);
  assert.throws(() => D.readAnswer(good, { ...p, type: 28 }), /another question/);
  for (let i = 0; i < good.length; i++) assert.throws(() => D.readAnswer(good.subarray(0, i), p));
  const loop = Buffer.from(good);
  loop.writeUInt16BE(0xc000 | (good.length - 32), good.length - 32);
  assert.throws(() => D.readAnswer(loop, p), /bad name/);
  let seed = 7;
  const rnd = (k) => (seed = (seed * 48271) % 2147483647) % k;
  for (let i = 0; i < 20_000; i++) {
    const b = Buffer.from(i % 2 ? good : m);
    for (let k = 0; k < 1 + rnd(4); k++) b[rnd(b.length)] = rnd(256);
    for (const f of [() => D.parseQuery(b), () => D.readAnswer(b, p)])
      try {
        f();
      } catch (e) {
        assert.ok(
          !/^(ERR_|TypeError)/.test(e.code || e.name) ||
            e.code === 'ERR_OUT_OF_RANGE' ||
            e.code === 'ERR_BUFFER_OUT_OF_BOUNDS',
          e.stack,
        );
      }
  }

  // the server, over UDP and TCP
  const went = [];
  let tunnel = true;
  let split = null;
  let down = new Set();
  const d = new D.LocalDns({
    port: 0,
    viaTunnel: () => tunnel,
    split: (q, ms) => (split ? split(q, ms) : null),
    ask: async (q, { server }) => {
      went.push([server, q]);
      if (down.has(server)) throw new Error('no answer');
      const x = D.parseQuery(q);
      return reply(
        q,
        x.name === 'many.example' ? { count: 100 } : x.name === 'none.example' ? { count: 0, code: 3 } : {},
      );
    },
  });
  const port = await d.start();
  assert.equal(await d.start(), port, 'started once');
  const s = dgram.createSocket('udp4');
  const udp = (b) =>
    new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('no answer')), 1500);
      s.once('message', (a) => (clearTimeout(t), res(a)));
      s.send(b, port, '127.0.0.1');
    });
  const tcp = (...bs) =>
    new Promise((res, rej) => {
      const k = net.connect(port, '127.0.0.1');
      const out = [];
      let buf = Buffer.alloc(0);
      k.on('error', rej);
      k.on('data', (x) => {
        buf = Buffer.concat([buf, x]);
        while (buf.length > 2 && buf.length >= 2 + buf.readUInt16BE(0)) {
          out.push(buf.subarray(2, 2 + buf.readUInt16BE(0)));
          buf = buf.subarray(2 + buf.readUInt16BE(0));
        }
        if (out.length === bs.length) (k.end(), res(out));
      });
      for (const b of bs) k.write(Buffer.concat([u16(b.length), b]));
    });
  const code = (a) => a[3] & 15;
  let a = await udp(ask('Site.Example', { id: 77 }));
  assert.ok(a.readUInt16BE(0) === 77 && a.includes('Site') && a.includes(Buffer.from([192, 0, 2, 7])));
  a = await udp(ask('site.EXAMPLE', { id: 78 }));
  assert.ok(a.readUInt16BE(0) === 78 && a.includes('EXAMPLE') && went.length === 1, 'the second time from memory');
  assert.equal(
    (await Promise.all([d.answer(D.parseQuery(ask('twice.example'))), d.answer(D.parseQuery(ask('twice.example')))]))
      .length,
    2,
  );
  assert.equal(went.length, 2, 'asked once by two at a time');
  a = await udp(ask('many.example'));
  assert.ok(a.length < 512 && a[2] & 2, 'too long for UDP: it says so');
  assert.equal((await udp(ask('many.example', { size: 4096 }))).length > 1500, true);
  const [x, y] = await tcp(ask('many.example', { id: 5 }), ask('site.example', { id: 6 }));
  assert.ok([x, y].some((q) => q.length > 1500 && q.readUInt16BE(0) === 5));
  assert.equal(code(await udp(ask('none.example'))), 3);
  for (const type of [252, 255]) assert.equal(code(await udp(ask('site.example', { type }))), 5);
  await assert.rejects(udp(Buffer.from('nonsense that is no question')), /no answer/);
  // trackers
  const before = went.length;
  assert.equal(code(await udp(ask('stats.g.DoubleClick.net'))), 0);
  d.setBlock(true, ['bad.example']);
  for (const name of ['stats.g.DoubleClick.net', 'x.y.bad.example', 'bad.example'])
    assert.equal(code(await udp(ask(name))), 3);
  assert.equal(code(await udp(ask('notbad.example'))), 0);
  assert.equal(went.length, before + 2);
  d.setBlock(false);
  assert.equal(code(await udp(ask('use-application-dns.net'))), 3); // (Firefox: ask here, not a server of its own)
  // the first server does not answer: the second; neither: said, and nothing kept
  down = new Set([D.SERVER]);
  went.length = 0;
  assert.equal(code(await udp(ask('second.example'))), 0);
  assert.deepEqual(
    went.map((w) => w[0]),
    [D.SERVER, '9.9.9.9'],
  );
  down.add('9.9.9.9');
  assert.equal(code(await udp(ask('third.example'))), 2);
  down.clear();
  assert.equal(code(await udp(ask('third.example'))), 0);
  // never around the tunnel
  tunnel = false;
  went.length = 0;
  assert.equal(code(await udp(ask('outside.example'))), 2);
  assert.equal(went.length, 0);
  // through two webhosts first; over HTTPS only where that is allowed
  tunnel = true;
  split = async (q) => reply(q);
  assert.equal(code(await udp(ask('split.example'))), 0);
  assert.ok(went.length === 0 && d.stats.split === 1);
  split = async () => reply(ask('other.example'));
  assert.equal(code(await udp(ask('liar.example'))), 0);
  assert.equal(went.length, 1, 'an answer to another question is none');
  d.setMode('require');
  assert.equal(code(await udp(ask('liar2.example'))), 2);
  split = null;
  assert.equal(code(await udp(ask('liar3.example'))), 2);
  assert.equal(went.length, 1);
  d.setMode('prefer');
  // forgotten when it stops, and the port is free again
  d.stop();
  assert.ok(!d.cache.size && !d.info().on);
  const again = new D.LocalDns({ port });
  assert.equal(await again.start(), port);
  const clash = new D.LocalDns({ port });
  await assert.rejects(clash.start(), /EADDRINUSE/);
  // every port that the system gives out is refused for TCP (Windows sets aside blocks of them): one from below
  {
    const Server = require('net').Server.prototype;
    const listen = Server.listen;
    let refused = 0;
    Server.listen = function (o, ...x) {
      if (o.port < 32_768) return listen.call(this, o, ...x);
      refused++;
      setImmediate(() => this.emit('error', Object.assign(new Error('listen EACCES'), { code: 'EACCES' })));
      return this;
    };
    const other = new D.LocalDns({ port: 0 });
    try {
      const got = await other.start();
      assert.ok(refused === 1 && got >= 20_000 && got < 32_000, `${refused} ${got}`);
    } finally {
      Server.listen = listen;
      other.stop();
    }
  }
  again.stop();
  s.close();
  // lists people bring along
  assert.deepEqual(
    T.readList(
      '# c\n0.0.0.0 a.example\n127.0.0.1 localhost\n||b.example^\n||c.example^$third-party\nd.example # x\n*.e.example\n<html>\n1.2.3.4 f.example',
    ),
    ['a.example', 'b.example', 'd.example', 'e.example'],
  );
  assert.ok(
    T.TRACKERS.length > 400 && T.readList(T.TRACKERS.join('\n')).length === T.TRACKERS.length,
    'every entry is a name',
  );
  const hit = T.matcher();
  for (const name of [
    'example.com',
    'google.com',
    'www.youtube.com',
    'login.microsoftonline.com',
    'cdn.jsdelivr.net',
    'umbraproject.net',
    'facebook.com',
    'github.com',
    'net',
    '',
  ])
    assert.ok(!hit(name), name);
  ok(
    `this app's own DNS server: a question leaves with nothing of its asker in it; answers are kept for their time and fit their question; ${T.TRACKERS.length} trackers and everything below them refused on request; two webhosts first, then HTTPS through the tunnel, never around it; 20,000 damaged messages`,
  );
}

/* ------------------------------------------------------------------ fresh keys */
function fakeP2p(caps = [F.CAP]) {
  return Object.assign(new EventEmitter(), { peers: new Map(), caps });
}
function keys() {
  let now = 1_000 * F.PERIOD_MS + 5 * 3600_000;
  const chainId = 'veil';
  const dir = fs.mkdtempSync(path.join(root, 'k'));
  const host = person();
  const wh = new Map([[host.address, { kemPub: C.toHex(host.kemPublicKey) }]]);
  const logs = [];
  const make = (o = {}) =>
    new F.FreshKeys({
      p2p: fakeP2p(),
      wallet: host,
      chainId,
      getWebhosts: () => wh,
      serving: () => true,
      dir,
      now: () => now,
      log: (k, t) => logs.push(t),
      ...o,
    });
  let h = make();
  h.tick();
  assert.deepEqual([...h.mine.keys()], [1000]);
  const first = h.mine.get(1000).ann;
  // after a restart the same key, not a second one
  h.stop();
  h = make();
  h.tick();
  assert.equal(h.mine.get(1000).ann.k, first.k);
  // (Windows has no such modes: there the user's folder is closed to others)
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, F.FILE)).mode & 0o777, 0o600);

  // a wallet: takes it from anyone, but only what the webhost signed
  const w = make({ wallet: person(), serving: () => false, dir: null });
  const chainKey = C.fromHex(wh.get(host.address).kemPub);
  assert.ok(
    Buffer.from(w.pubFor(host.address, C.toHex(chainKey))).equals(Buffer.from(chainKey)),
    'none known: the key on the chain',
  );
  const other = person();
  const forged = [
    { ...first, e: 1001 },
    { ...first, k: F.announce(host, chainId, 1000).ann.k },
    { ...F.announce(other, chainId, 1000).ann, a: host.address },
    { ...first, s: first.s.slice(0, -8) + 'AAAAAAA=' },
    { ...F.announce(host, 'another chain', 1000).ann },
    { ...first, k: first.k.slice(4) },
    null,
    { a: host.address },
  ];
  for (const x of forged) assert.equal(w.take(x), false);
  assert.equal(w.take({ ...first, more: 'x'.repeat(1000) }), true);
  assert.deepEqual(
    Object.keys(w.known.get(host.address).get(1000)[0]).sort(),
    ['a', 'e', 'k', 'p', 's'],
    'and nothing else is kept or passed on',
  );
  assert.equal(w.take(first), false, 'known already');
  assert.equal(w.take(F.announce(other, chainId, 1000).ann), false, 'no webhost');
  const pub = w.pubFor(host.address, C.toHex(chainKey));
  assert.ok(Buffer.from(pub).equals(Buffer.from(first.k, 'base64')));

  // cells and questions made for it open there, and those for the key on the chain still do
  const cell = (k) =>
    O.build({
      hops: [{ address: host.address, kemPub: k }],
      chainId,
      payload: Buffer.from('pay'),
      cls: 0,
      expiry: 50,
      delays: [0],
    });
  const kept = cell(pub);
  const open = (c) => h.openWith((k) => O.open(c, { ...k, chainId }));
  assert.equal(open(kept).kind, O.KIND.EXIT);
  assert.equal(open(cell(chainKey)).kind, O.KIND.EXIT);
  assert.throws(
    () => O.open(kept, { kemSecret: host.kemSecretKey, kemPub: host.kemPublicKey, chainId }),
    'not with the key on the chain',
  );

  // the next one is given out early; the old one opens a little longer, and is gone then
  now = 1001 * F.PERIOD_MS - F.EARLY_MS + 1000;
  h.tick();
  assert.deepEqual([...h.mine.keys()], [1000, 1001]);
  assert.ok(w.take(h.mine.get(1001).ann));
  assert.ok(Buffer.from(w.pubFor(host.address, '')).equals(Buffer.from(first.k, 'base64')), 'not used before its time');
  now = 1001 * F.PERIOD_MS + F.GRACE_MS - 1000;
  h.tick();
  w.tick();
  assert.equal(open(kept).kind, O.KIND.EXIT);
  assert.ok(Buffer.from(w.pubFor(host.address, '')).equals(Buffer.from(h.mine.get(1001).ann.k, 'base64')));
  const secret = h.mine.get(1000).secret;
  now += 2000;
  h.tick();
  assert.ok(secret.every((b) => b === 0) && !h.mine.has(1000));
  assert.throws(() => open(kept), 'nobody can open it any more, the webhost included');
  assert.ok(!fs.readFileSync(path.join(dir, F.FILE), 'utf8').includes(first.k));

  // two keys for one period: the webhost could tell askers apart by them. Back to the chain's
  const second = F.announce(host, chainId, 1001).ann;
  assert.ok(w.take(second) && logs.some((t) => /more than one short-lived key/.test(t)));
  assert.ok(Buffer.from(w.pubFor(host.address, C.toHex(chainKey))).equals(Buffer.from(chainKey)));
  assert.equal(w.take(F.announce(host, chainId, 1001).ann), false, 'two are proof enough');
  // ... and whoever asks this node hears of both
  const said = [];
  const peer = { send: (t, x) => said.push([t, x]) };
  w._direct('getfresh', {}, peer);
  w._direct('getfresh', {}, peer);
  assert.equal(said.length, 1, 'once in a while');
  assert.equal(said[0][1].list.filter((x) => x.a === host.address && x.e === 1001).length, 2);
  // a wallet does not answer (which keys it holds is nobody's business), and takes no list it did not ask for
  const lw = make({ p2p: fakeP2p(['light']), wallet: person(), serving: () => false, dir: null });
  lw._direct('getfresh', {}, peer);
  lw._direct('fresh', { list: said[0][1].list }, peer);
  assert.ok(said.length === 1 && !lw.known.size);
  ok(
    'short-lived keys: one for twelve hours, signed, the same after a restart; what was made for one opens until 75 minutes after its time and never again; forged, foreign and altered ones are refused; a webhost that gives out two at a time is found out and its registered key used',
  );
}

/* ------------------------------------------------------------------ padding */
async function padding() {
  for (const b of [1, 50, 1000]) {
    const l = Array.from({ length: 300 }, () => schedule(b));
    assert.ok(l.every((t) => t.length >= 1 && t.length <= b && t.every((x, i) => x > 0 && (!i || x >= t[i - 1]))));
  }
  const l = Array.from({ length: 2000 }, () => schedule(1000));
  const mean = l.reduce((a, t) => a + t.length, 0) / l.length;
  assert.ok(mean > 460 && mean < 540, 'up to its budget, evenly');
  // a load of a page: 1.4 MB in 1,000 packets over three seconds, the clock being the test's
  let clock = 1e6;
  const real = [global.setTimeout, global.clearTimeout];
  let timers = [];
  global.setTimeout = (fn, ms) => {
    const t = { fn, at: clock + ms, unref() {} };
    timers.push(t);
    return t;
  };
  global.clearTimeout = (t) => {
    timers = timers.filter((x) => x !== t);
  };
  const until = (t) => {
    for (;;) {
      const next = timers.filter((x) => x.at <= t).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      clock = Math.max(clock, next.at);
      timers = timers.filter((x) => x !== next);
      next.fn();
    }
    clock = t;
  };
  let extra = 0;
  let count = 0;
  try {
    const out = [];
    const f = new Front({ budget: BUDGET.host, send: (p) => out.push(p), now: () => clock });
    // a hello every few seconds is no page load
    for (let i = 0; i < 20; i++) (f.saw(148), until(clock + 5000));
    assert.equal(f.bursts, 0);
    const pages = 200;
    let bytes = 0;
    for (let k = 0; k < pages; k++) {
      const t0 = clock;
      for (let i = 0; i < 1000; i++) {
        const size = i % 7 ? 1452 : 300;
        f.saw(size);
        bytes += size;
        until(t0 + 3 * (i + 1));
      }
      until(clock + 60_000);
    }
    assert.equal(f.bursts, pages, 'one padding to each');
    assert.ok(out.every((p) => isDummy(p) && [148, 300, 1452].includes(p.length)));
    extra = out.reduce((a, p) => a + p.length, 0) / bytes;
    count = out.length / pages;
    assert.ok(extra > 0.3 && extra < 0.6, `the cost: ${extra}`);
    // little traffic, many bursts: never more than the real traffic and the allowance
    const g = new Front({ budget: 5000, send: () => {}, now: () => clock });
    for (let k = 0; k < 400; k++) {
      for (let i = 0; i < 6; i++) g.saw(1400);
      until(clock + 70_000);
    }
    assert.ok(g.dummies <= g.real + ALLOWANCE && g.dummies > ALLOWANCE / 2);
    // stopped in the middle, or no room on the line: nothing more
    const h = new Front({ budget: 5000, send: () => assert.fail('no room'), room: () => false, now: () => clock });
    for (let i = 0; i < 6; i++) h.saw(1400);
    until(clock + 70_000);
    for (let i = 0; i < 6; i++) h.saw(1400);
    h.stop();
    until(clock + 70_000);
  } finally {
    [global.setTimeout, global.clearTimeout] = real;
  }

  // a customer and its webhost, joined by a link: dummies both ways, none to WireGuard on either side
  const host = person();
  const cust = person();
  const wh = new Map([[host.address, { kemPub: C.toHex(host.kemPublicKey), endpoint: '203.0.113.1:7447', wg: true }]]);
  const wgServer = dgram.createSocket('udp4');
  await new Promise((r) => {
    wgServer.bind(0, '127.0.0.1', r);
  });
  const atServer = [];
  wgServer.on('message', (m, from) => {
    atServer.push(m);
    for (let i = 0; i < 3; i++)
      wgServer.send(Buffer.concat([Buffer.from([4]), Buffer.alloc(1300)]), from.port, '127.0.0.1');
  });
  const side = (wallet, extraOpts) => {
    const p2p = Object.assign(new EventEmitter(), {
      peers: new Map(),
      peerList: () => [],
      netOut: 0,
      caps: ['front1'],
      sendTo: (id, t, d) => (p2p.peers.has(id) ? (p2p.peers.get(id).send(t, d), true) : false),
    });
    return new NetMesh({ p2p, getWebhosts: () => wh, wallet, tickMs: 1e6, ...extraOpts });
  };
  const uses = [];
  const vpn = Object.assign(new EventEmitter(), {
    enabled: true,
    pad: false, // (light padding, the default since 1.16.0)
    twoHop: false,
    keys: null,
    info: () => ({}),
    onTunnel: async (u) => uses.push(u),
    onTunnelClosed: async () => {},
  });
  const a = side(cust, { vpn });
  const b = side(host, {
    vpnServer: {
      up: true,
      port: wgServer.address().port,
      addPeer: async () => ({ pub: host.wgPub, port: 51820, ip: '10.77.0.2', dns: '1.1.1.1' }),
      removePeer() {},
    },
  });
  host.wgPub = require('../src/vpn/wireguard').genKeypair().publicKey;
  const wire = [];
  const link = (to, name, id, wallet) => {
    const p = {
      id,
      wallet,
      ready: true,
      remoteHost: '203.0.113.1',
      caps: new Set(['front1']),
      queued: 0,
      coverIn: 0,
      tunnelIn: 1e9,
      send: (t, d) =>
        setImmediate(() =>
          to()
            ._direct(t, JSON.parse(JSON.stringify(d)), back())
            .catch((e) => assert.fail(e)),
        ),
      sendBinary: (buf, dummy) => {
        wire.push([name, buf.length, !!dummy, isDummy(buf.subarray(17))]);
        setImmediate(() => to()._binary(back(), buf));
      },
    };
    const back = () => (name === 'up' ? pCust : pHost);
    return p;
  };
  const pHost = link(() => b, 'up', 'umb1host', host.address);
  const pCust = link(() => a, 'down', 'umb1cust', cust.address);
  a.p2p.peers.set(pHost.id, pHost);
  b.p2p.peers.set(pCust.id, pCust);
  a._open(pHost);
  await waitFor(() => a.tunnel && a.tunnel.relay && a.tunnel.front, 3000, 'the tunnel');
  assert.ok([...b.hosting.values()][0].front, 'the webhost pads too');
  assert.equal(a.tunnel.front.budget, LIGHT.client, 'light by default');
  assert.equal([...b.hosting.values()][0].front.budget, LIGHT.host);
  for (const [pad, kind] of [
    [false, 'light'],
    [true, 'full'],
    ['off', 'off'],
  ]) {
    const m = side(cust, { vpn: Object.assign(new EventEmitter(), { enabled: false, pad }) });
    assert.equal(m._padKind(), kind, String(pad));
    m.stop();
  }
  const wgHere = dgram.createSocket('udp4');
  const back = [];
  wgHere.on('message', (m) => back.push(m));
  const to = a.tunnel.relay.address().port;
  for (let i = 0; i < 40; i++) {
    wgHere.send(Buffer.concat([Buffer.from([4]), Buffer.alloc(200)]), to, '127.0.0.1');
    await sleep(5);
  }
  await waitFor(
    () => wire.some((x) => x[0] === 'up' && x[2]) && wire.some((x) => x[0] === 'down' && x[2]),
    15_000,
    'dummies both ways',
  );
  await sleep(300);
  assert.ok(
    wire.every((x) => x[2] === x[3]),
    'dummies are counted as such',
  );
  assert.ok(
    atServer.length === 40 && atServer.every((m) => m[0] === 4),
    'WireGuard at the webhost gets the real packets only',
  );
  assert.ok(back.length === 120 && back.every((m) => m[0] === 4), 'and so does the one here');
  assert.ok(pHost.coverIn > 0 && pCust.coverIn > 0 && a.stats.padIn > 0 && b.stats.padIn > 0);
  a.stop();
  b.stop();
  wgHere.close();
  wgServer.close();
  ok(
    `padding: up to ${BUDGET.host} dummies to a burst at times of their own, about ${Math.round(count)} to a page of 1.4 MB (${Math.round(extra * 100)}% more data on the way down); never more than the real traffic and ${ALLOWANCE >> 20} MB; none reaches WireGuard on either side`,
  );
}

/* ------------------------------------------------------------------ sessions that stand in for the VPN */
async function standin() {
  // a day of it, the clock being the test's: what it costs a wallet that is open all day
  const padTo = (x) => (x <= 1024 ? 1024 : x <= 4096 ? Math.ceil(x / 1024) * 1024 : x);
  const wire = (p) => padTo(5 + 1 + 17 + p.length) + 20; // (as p2p/node.js pads frames on a disguised link)
  let clock = 1e6;
  const real = [global.setTimeout, global.clearTimeout];
  const timers = new Map();
  let id = 0;
  // (a heap: half a million timers a day)
  const heap = [];
  const up = (i) => {
    for (let p; i && heap[(p = (i - 1) >> 1)].at > heap[i].at; i = p) [heap[i], heap[p]] = [heap[p], heap[i]];
  };
  const pop = () => {
    const top = heap[0];
    const last = heap.pop();
    if (heap.length) {
      heap[0] = last;
      for (let i = 0; ; ) {
        const [l, r] = [2 * i + 1, 2 * i + 2];
        let m = i;
        if (l < heap.length && heap[l].at < heap[m].at) m = l;
        if (r < heap.length && heap[r].at < heap[m].at) m = r;
        if (m === i) break;
        [heap[i], heap[m]] = [heap[m], heap[i]];
        i = m;
      }
    }
    return top;
  };
  const days = 3;
  const sum = { up: 0, down: 0, wireUp: 0, wireDown: 0, packets: 0, pages: 0 };
  const sizes = new Map();
  global.setTimeout = (fn, ms) => {
    const t = { id: ++id, fn, at: clock + Math.max(0, ms || 0), unref() {} };
    timers.set(t.id, t);
    heap.push(t);
    up(heap.length - 1);
    return t;
  };
  global.clearTimeout = (t) => void (t && timers.delete(t.id));
  try {
    let s = null;
    const v = new Visitor({
      send: (p) => {
        sum.up += p.length;
        sum.wireUp += wire(p);
        sum.packets++;
        s.asked(p.length);
      },
    });
    s = new Site({
      now: () => clock,
      send: (p) => {
        assert.ok(p.length <= FULL && (p[0] !== 4 || (p.length - 32) % 16 === 0 || p.length === FULL));
        sum.down += p.length;
        sum.wireDown += wire(p);
        sizes.set(p.length, (sizes.get(p.length) || 0) + 1);
        v.got(p.length);
      },
    });
    v.opened();
    const end = clock + days * 86_400_000;
    let next = clock + 240_000;
    while (heap.length && heap[0].at <= end) {
      const t = pop();
      if (!timers.delete(t.id)) continue;
      clock = Math.max(clock, t.at);
      if (clock > next) {
        next = clock + 240_000;
        v.opened(); // (another tunnel every few minutes)
      }
      t.fn();
    }
    sum.pages = v.pages / days;
    v.stop();
    s.stop();
    assert.equal(v.timers.size, 0);
  } finally {
    [global.setTimeout, global.clearTimeout] = real;
  }
  const gb = (sum.wireUp + sum.wireDown) / days / 1e9;
  assert.ok(sum.pages > 200 && sum.pages < 520, `pages a day: ${sum.pages}`);
  assert.ok(gb > 0.3 && gb < 1.5, `GB a day: ${gb}`);
  assert.ok(sum.down > 8 * sum.up, 'far more comes than goes, as with reading');

  // on a real network: four webhosts, a light wallet that does nothing but be open
  const base = 29_400 + Math.floor(Math.random() * 300);
  const ops = Array.from({ length: 4 }, (_, i) => {
    const dir = path.join(root, 's' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-standin',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: {
        endpoint: `127.0.0.1:${base + i}`,
        kemPub: o.kemPub,
        wg: { pub: require('../src/vpn/wireguard').genKeypair().publicKey, port: 51820 },
      },
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  const nodes = [];
  for (let i = 0; i < 4; i++) {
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
        routeSameHost: true,
        meshTickMs: 200,
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 3 && e.chain.height >= 2), 60_000, 'four nodes');
  assert.ok(
    nodes.every((e) => !e.mesh.standIn),
    'a server is no person at a computer',
  );
  // what an entry is handed, and what the packets it passes look like
  const opened = [];
  const passed = [];
  nodes.forEach((e, i) => {
    e.p2p.prependListener('direct', (t, d, p) => {
      if (t === 'tun-open') opened.push({ i, p: p.id, d });
    });
    e.p2p.prependListener('direct', (t, d) => {
      if (t === 'hop-ok') passed.push({ i, box: d.box.ct.length });
    });
  });
  const lw = new LightEngine(path.join(root, 'slight'), {
    network: {
      genesis,
      seeds: nodes.map((_, i) => `127.0.0.1:${base + i}`),
      lightPollMs: 200,
      meshTickMs: 100,
      learnMs: 200,
      routeSameHost: true,
      meshLifeMs: [2500, 3500],
      standIn: false, // (no such setting: it changes nothing)
    },
  });
  await lw.init();
  await lw.setup(PASS);
  assert.equal(lw.mesh.standIn, true, 'every wallet, whatever network.json says');
  lw.mesh.switchBefore = [800, 1200];
  lw.mesh.visitor.pace = 60;
  // (which kind each is, is chosen at random: wait until both have been seen, not for a number of them)
  const twoOf = () => lw.mesh.stats.standInsTwo || 0;
  await waitFor(
    () => twoOf() >= 3 && lw.mesh.stats.standIns - twoOf() >= 1 && lw.mesh.stats.standIns >= 8,
    150_000,
    'both kinds',
  );
  // (one is open before the one before it ends: a change is counted once the new one has answered)
  await waitFor(() => lw.mesh.stats.switches >= 5, 60_000, 'changes from one to the next');
  await waitFor(() => lw.mesh.stats.likeIn > 600_000, 60_000, 'some pages');
  const m = lw.mesh.stats;
  const two = m.standInsTwo;
  assert.ok(m.standIns - two >= 1, 'one hop as well as two');
  assert.ok(m.likeIn > 5 * m.likeOut && m.likeIn > 500_000, JSON.stringify(m));
  const mine = opened.filter((x) => x.p === lw.p2p.id);
  const via = mine.filter((x) => x.d.via);
  assert.ok(
    via.length >= 3 && via.every((x) => !('like' in x.d) && !('wgPub' in x.d)),
    'the first webhost is not told',
  );
  assert.ok(mine.filter((x) => !x.d.via).every((x) => x.d.like === true && x.d.wgPub && x.d.relay));
  assert.ok(nodes.some((e) => e.mesh.stats.passedOn) && nodes.some((e) => e.mesh.stats.exits));
  assert.ok(nodes.reduce((a, e) => a + (e.mesh.stats.likeHosted || 0), 0) >= m.likeIn * 0.9);
  assert.equal(
    nodes.reduce((a, e) => a + (e.mesh.stats.vpnSessions || 0), 0),
    0,
    'no VPN was ever set up for one',
  );
  assert.ok(
    [...lw.p2p.peers.values()].some((p) => p.coverIn > 100_000),
    'counted as cover',
  );
  assert.ok(
    [...lw.p2p.peers.values()].every((p) => p.tunnelIn === 0 && p.tunnelOut === 0),
    'to the byte',
  );
  // the box a real two-hop tunnel seals is as long as this one's
  {
    const exit = { address: ops[1].address, ...nodes[0].chain.state.webhosts.get(ops[1].address) };
    const len = (like) =>
      lw.mesh._sealForExit({ keys: { publicKey: 'A'.repeat(44) }, like }, exit, 200_000).box.ct.length;
    assert.equal(len(true), len(false));
  }
  // the VPN is turned on: it takes the place of the first one, and only the second stays beside it, as its decoy;
  // off again, and they go on
  // (turned on in the very moment in which one stand-in takes over from another: both must go)
  lw.mesh._watchTunnel = () => {};
  await waitFor(() => lw.mesh.prev && lw.mesh.tunnel && lw.mesh.tunnel.ok, 20_000, 'one to take over from another');
  const both = [lw.mesh.prev.sid, lw.mesh.tunnel.sid];
  const t0 = lw.mesh.tunnel;
  assert.ok(!t0 || t0.like);
  lw.vpn.enabled = true;
  await waitFor(() => lw.mesh.tunnel !== t0, 5000, 'the one in use to end');
  delete lw.mesh._watchTunnel;
  await sleep(700);
  const n0 = lw.mesh.stats.standIns;
  assert.ok(!nodes.some((e) => both.some((sid) => e.mesh.hosting.has(sid))), 'no webhost still keeps either');
  const second = () => new Set(lw.mesh.decoys.keys());
  const others = () =>
    nodes.flatMap((e) =>
      [...e.mesh.hosting].filter(([sid, h]) => h.peerId === lw.p2p.id && h.like && !second().has(sid)),
    );
  await waitFor(() => !others().length, 3000, 'any other but the second to end');
  assert.ok(![lw.mesh.tunnel, lw.mesh.next, lw.mesh.prev].some((t) => t && t.ok && t.like));
  await sleep(1500);
  assert.equal(lw.mesh.stats.standIns, n0);
  assert.equal(lw.mesh.visitor.on, false);
  // (as when the VPN is turned off while a tunnel is open or being opened for it: up to 6 minutes of silence)
  lw.vpn.enabled = false;
  const left = lw.mesh.tunnel;
  if (left) Object.assign(left, { like: false, expires: Date.now() + 300_000 });
  await waitFor(() => lw.mesh.stats.standIns > n0, 15_000, 'a stand-in once the VPN is off');
  // a data limit its user set is kept to
  assert.throws(() => lw.setDataLimit({ gb: '5' }), /number of GB/);
  assert.deepEqual(lw.setDataLimit({ gb: 0.001 }), { limitGb: 0.001, usedGb: 0, held: false });
  lw.budget.add(1e6);
  await waitFor(() => !(lw.mesh.tunnel && lw.mesh.tunnel.like), 15_000, 'the limit to end them');
  const n1 = lw.mesh.stats.standIns;
  await sleep(1500);
  assert.ok(lw.mesh.stats.standIns <= n1 + 1 && !(lw.mesh.tunnel && lw.mesh.tunnel.like));
  assert.equal(lw.dataView().held, true);
  lw.setDataLimit({ gb: 0 });
  await waitFor(() => lw.mesh.tunnel && lw.mesh.tunnel.like, 15_000, 'them to go on without a limit');
  lw.stop();
  for (const e of nodes) await e.stop();
  ok(
    `with the VPN off every wallet keeps a session like it open, ${m.standIns - two} by one webhost and ${two} by two in this run, each opened before the last one ended; the first of two webhosts cannot tell; the VPN takes its place when turned on; about ${Math.round(sum.pages)} pages and ${gb.toFixed(2)} GB a day for them for a wallet that is always open`,
  );
}

/* ------------------------------------------------------------------ a real network: names and keys */
async function network() {
  const base = 29_000 + Math.floor(Math.random() * 300);
  const ops = Array.from({ length: 5 }, (_, i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-veil',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: i < 4 ? { endpoint: `127.0.0.1:${base + i}`, kemPub: o.kemPub } : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  const nodes = [];
  const looked = [];
  const boxes = [];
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
        ...(i === 3 ? { dnsForOthers: false } : {}), // (webhost 3 looks up no names)
      },
    });
    await e.init();
    e.unlock(PASS);
    if (e.names)
      e.names.ask = async (q) => {
        const x = D.parseQuery(q);
        looked.push({ i, name: x.name, q });
        if (x.name === 'broken.example') throw new Error('no answer');
        return reply(q);
      };
    e.p2p.prependListener('cell', (p, buf) => {
      if (buf[0] === A.ASK || buf[0] === A.HOP) boxes.push({ i, kind: buf[0], from: p.id, buf: Buffer.from(buf) });
    });
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 4 && e.chain.height >= 3), 60_000, 'five nodes, blocks');
  const lw = new LightEngine(path.join(root, 'light'), {
    network: {
      genesis,
      seeds: nodes.map((_, i) => `127.0.0.1:${base + i}`),
      lightPollMs: 200,
      meshTickMs: 1e6,
      learnMs: 200,
      routeSameHost: true,
    },
  });
  await lw.init();
  await lw.setup(PASS);
  await waitFor(() => lw.accountHeight > 0 && lw.route.resolving().length === 3, 30_000, 'who looks names up');
  assert.deepEqual(new Set(lw.route.resolving()), new Set([0, 1, 2].map((i) => ops[i].address)));

  // every webhost has a key of its own for these hours, and they get round
  for (const e of nodes) e.fresh.tick();
  assert.ok(nodes.slice(0, 4).every((e) => e.fresh.status().own) && !nodes[4].fresh.status().own);
  lw.fresh.asked = new WeakMap();
  lw.fresh.tick();
  await waitFor(
    () => {
      lw.fresh.asked = new WeakMap();
      for (const e of nodes) e.fresh.told = new WeakMap();
      for (const e of nodes) e.fresh.asked = new WeakMap();
      for (const e of [...nodes, lw]) e.fresh.tick();
      return lw.fresh.status().known === 4;
    },
    20_000,
    'the wallet to know all four',
  );

  // names, through two webhosts: the first sees a box, the second a name and a webhost
  const id = lw.p2p.id;
  boxes.length = 0;
  const t0 = Date.now();
  for (let k = 0; k < 24; k++) {
    const q = D.cleanQuery(D.parseQuery(ask(`name${k}.example`)));
    const got = await lw.asker.askDns(q);
    assert.equal(D.readAnswer(got, D.parseQuery(q)).code, 0);
  }
  const each = Math.round((Date.now() - t0) / 24);
  const mine = looked.filter((x) => x.name.startsWith('name'));
  assert.equal(mine.length, 24);
  assert.equal(new Set(mine.map((x) => x.i)).size, 3, 'each of the three has some');
  const asks = boxes.filter((b) => b.kind === A.ASK && b.from === id);
  const hops = boxes.filter((b) => b.kind === A.HOP);
  assert.ok(asks.length >= 24 && hops.every((b) => b.from !== id));
  assert.ok(asks.every((b) => b.buf.length === 25 + A.QUESTION && !b.buf.includes('example')));
  assert.ok(asks.every((b) => ops[b.i].address !== 'umb1' + b.buf.subarray(5, 25).toString('hex')));
  // what was made for the short-lived key does not open with the one on the chain
  let fresh = 0;
  for (const b of hops) {
    const w = nodes[b.i].wallet;
    assert.throws(() =>
      A.openQuestion(b.buf.subarray(5), { kemSecret: w.kemSecretKey, kemPub: w.kemPublicKey, chainId: 'umbra-veil' }),
    );
    nodes[b.i].fresh.openWith((k) => A.openQuestion(b.buf.subarray(5), { ...k, chainId: 'umbra-veil' }));
    fresh++;
  }
  assert.ok(fresh >= 24);
  // never by a webhost that carries this computer's traffic
  looked.length = 0;
  const q = D.cleanQuery(D.parseQuery(ask('traffic.example')));
  for (let k = 0; k < 12; k++) await lw.asker.askDns(q, { not: [ops[0].address, ops[1].address] });
  assert.ok(looked.length === 12 && looked.every((x) => x.i === 2));
  assert.equal(lw.asker.askDns(q, { not: ops.slice(0, 3).map((o) => o.address) }), null);
  // one that cannot be looked up: said in the sealed answer, and no mark against the webhosts
  const broken = D.cleanQuery(D.parseQuery(ask('broken.example')));
  await assert.rejects(lw.asker.askDns(broken));
  // the engine's own way there, with the switches of the VPN page
  lw.vpn.names.stop();
  assert.equal(lw.vpn.names.mode, 'prefer');
  if (lw.vpn.names) assert.equal(lw.vpn.names.block, true, 'the ad block is on unless switched off');
  lw.setVpnDns({ mode: 'require', block: false });
  assert.equal(lw.vpn.names.block, false);
  lw.setVpnDns({ mode: 'require', block: true });
  assert.throws(() => lw.setVpnDns({ mode: 'now and then' }), /prefer/);
  const own = lw.vpn.names;
  own.wantPort = 0;
  await own.start();
  const a = await own.answer(D.parseQuery(ask('Engine.Example', { id: 9 })));
  assert.ok(a.readUInt16BE(0) === 9 && a.includes('Engine') && own.stats.split === 1);
  assert.equal((await own.answer(D.parseQuery(ask('www.google-analytics.com'))))[3] & 15, 3);
  lw.stop();
  lw.unlock(PASS);
  assert.deepEqual([lw.vpn.names.mode, lw.vpn.names.block], ['require', true], 'kept with the wallet');
  lw.stop();
  for (const e of nodes) await e.stop();
  ok(
    `names through two webhosts on a real network: ${mine.length} names in ${each} ms each, the first webhost saw a sealed box of always the same size, the second the name and a webhost; never by one that carries the traffic; every box was made for a key of these twelve hours`,
  );
}

/* ------------------------------------------------------------------ who pays the webhosts */
async function pay() {
  const e = new UmbraEngine(path.join(root, 'pay'), { blockMs: 250, devnetParams: { maxShieldedPerBlock: 32 } });
  await e.init();
  await e.setup(PASS);
  await waitFor(() => e.chain && e.chain.height > 2, 20_000, 'blocks');
  const host = newKeypair();
  const info = () => e._paySigner(true);
  assert.equal(info().signer, e.wallet);
  e.setVpnPay({ mode: 'none' });
  assert.deepEqual(info(), { signer: null, counts: false });
  assert.throws(() => e.setVpnPay({ mode: 'someone' }), /main/);
  // nothing private to fund it from: it says so, and nobody signs in its place
  e.setVpnPay({ mode: 'separate' });
  const step = async () => {
    e._payTick();
    await waitFor(() => !e._payBusy, 60_000, 'a step');
  };
  await step();
  assert.equal(info().counts, false);
  assert.match(e.vpnPayView().why, /private balance/);
  await e.shield({ amount: '500' });
  await waitFor(() => e.shieldedOverview().balance === 500, 60_000, 'private coins');
  delete e.meta.vpnPay.acct.next;
  await step();
  await waitFor(() => info().counts, 60_000, 'the account to have its coins');
  const first = info().signer;
  assert.notEqual(first.address, e.wallet.address);
  assert.equal(e.chain.state.bal(first.address), 100 * DECIMALS);
  assert.equal(e.vpnPayView().address, first.address);
  // on the chain, nothing leads there from the wallet: its coins came out of private notes
  const all = [];
  for (let h = 1; h <= e.chain.height; h++) all.push(...e.chain.getBlock(h).txs);
  const there = all.filter((t) => t.to === first.address);
  assert.ok(there.length === 1 && there[0].type === 'shielded' && there[0].from !== e.wallet.address);
  // the receipt is this account's, and the chain would count it
  const { signReceipt, verifyReceipt } = require('../src/core/chain');
  const r = signReceipt(first, { chainId: e.chainId, host: host.address, sid: 'ab'.repeat(16), epoch: 0, bytes: 5 });
  assert.ok(
    verifyReceipt(r, e.chainId) && r.client === first.address && !JSON.stringify(r).includes(e.wallet.address.slice(4)),
  );
  // a month later: another one, and the old one's coins go back into private notes
  e.meta.vpnPay.acct.renewAt = 1;
  e._payTick();
  assert.equal(info().counts, false, 'the new one is not funded yet');
  await waitFor(() => (e._payTick(), info().counts), 60_000, 'the next account');
  const second = info().signer;
  assert.notEqual(second.address, first.address);
  const old = e.meta.vpnPay.old[0];
  assert.ok(old.at > Date.now() + 3600_000, 'at a time of its own');
  old.at = 1;
  await step();
  await waitFor(() => e.chain.state.bal(first.address) === 0, 60_000, 'the old one to be empty');
  e.meta.vpnPay.old[0].at = 1;
  await step();
  assert.equal(e.meta.vpnPay.old.length, 0);
  assert.equal(e.chain.state.bal(second.address), 100 * DECIMALS);
  // back to the wallet itself: the account is given up the same way
  e.setVpnPay({ mode: 'main' });
  assert.ok(info().signer === e.wallet && e.meta.vpnPay.old.length === 1 && !e.meta.vpnPay.acct);
  await e.stop();
  ok(
    'who signs for webhosts: the wallet, nobody, or an account of its own that gets 100 UMB out of private notes, so that nothing on the chain leads to it; until it is there nobody signs in its place; after a month another takes over and the coins go back into private notes',
  );
}

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);
  for (const [name, f] of Object.entries({ names, keys, padding, standin, network, pay }))
    if (!only || only === name) await f();
  console.log(`\nAll ${n} checks passed.`);
  fs.rmSync(root, { recursive: true, force: true });
  setTimeout(() => process.exit(0), 200);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
