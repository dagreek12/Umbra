#!/usr/bin/env node
'use strict';
/**
 * Three hops (1.16.0, src/network/net-mesh.js "Three hops"): a customer and three webhosts, joined by
 * links in this process, with the real mesh and real keys. WireGuard's packets go customer -> entry
 * -> middle -> exit and back; what each webhost is told names only its two neighbours; a two-hop
 * request carries a second one of random bytes that an entry cannot tell from a real one; a middle
 * that is gone, or an older entry, gives no tunnel rather than one with fewer hops.
 *
 *   node scripts/threehoptest.js
 */
const dgram = require('dgram');
const assert = require('assert');
const { EventEmitter } = require('events');
const C = require('../src/core/crypto');
const wg = require('../src/vpn/wireguard');
const { NetMesh } = require('../src/network/net-mesh');
const { newKeypair } = require('../src/core/wallet');

let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(f, ms, what) {
  const end = Date.now() + ms;
  while (!f()) {
    if (Date.now() > end) throw new Error('timed out waiting for ' + what);
    await sleep(5);
  }
}
const person = () => {
  const k = C.provider().kem.keygen();
  return Object.assign(newKeypair(), { kemPublicKey: k.publicKey, kemSecretKey: k.secretKey });
};

(async () => {
  await C.init();
  // the exit's WireGuard: an echo that says it was there
  const wgServer = dgram.createSocket('udp4');
  await new Promise((r) => wgServer.bind(0, '127.0.0.1', r));
  const atServer = [];
  wgServer.on('message', (m, from) => {
    atServer.push(m);
    wgServer.send(Buffer.concat([Buffer.from('exit:'), m]), from.port, '127.0.0.1');
  });
  const names = ['entry', 'middle', 'exit', 'other'];
  const people = names.map(() => person());
  const cust = person();
  const wh = new Map(
    people.map((p, i) => [
      p.address,
      { kemPub: C.toHex(p.kemPublicKey), endpoint: `203.0.113.${i + 1}:7447`, wg: { port: 51820 } },
    ]),
  );
  const said = new Map(); // name -> [{ t, d }] what each was told
  const vpn = Object.assign(new EventEmitter(), {
    enabled: true,
    twoHop: true,
    threeHop: true,
    pad: 'off',
    status: { state: 'waiting' },
    info: () => ({}),
    onTunnel: async () => (vpn.status = { state: 'connected' }),
    onTunnelClosed: async () => {},
    waitingFor: () => {},
  });
  const mk = (wallet, o) => {
    const p2p = Object.assign(new EventEmitter(), {
      peers: new Map(),
      peerList: () => [],
      netOut: 0,
      caps: ['front1', 'hop2', 'hop3'],
      book: { add() {} },
      dial() {},
      sendTo: (id, t, d) => (p2p.peers.has(id) ? (p2p.peers.get(id).send(t, d), true) : false),
    });
    return new NetMesh({ p2p, getWebhosts: () => wh, wallet, tickMs: 1e6, ...o });
  };
  const hostMesh = (i) =>
    mk(people[i], {
      hops: true,
      vpnServer: {
        up: true,
        port: wgServer.address().port,
        dns: '1.1.1.1',
        peers: new Map(),
        addPeer: async (sid, pub) => ({ pub: wg.genKeypair().publicKey, port: 51820, ip: '10.77.0.9', dns: '1.1.1.1', sid, who: pub }),
        removePeer() {},
      },
    });
  const meshes = { cust: mk(cust, { vpn }), entry: hostMesh(0), middle: hostMesh(1), exit: hostMesh(2), other: hostMesh(3) };
  const ids = { cust: 'umb1linkcust', entry: 'umb1linkentry', middle: 'umb1linkmiddle', exit: 'umb1linkexit', other: 'umb1linkother' };
  const wallets = { cust: cust.address, entry: people[0].address, middle: people[1].address, exit: people[2].address, other: people[3].address };
  const caps = { cust: ['front1'], entry: ['hop2', 'hop3', 'front1'], middle: ['hop2', 'hop3'], exit: ['hop2'], other: ['hop2'] };
  // a link from a to b, as b sees it arrive at a: a's peer object for b
  const link = (a, b) => ({
    id: ids[b],
    wallet: wallets[b],
    ready: true,
    remoteHost: b === 'cust' ? '198.51.100.9' : wh.get(wallets[b]).endpoint.split(':')[0],
    caps: new Set(caps[b]),
    queued: 0,
    coverIn: 0,
    tunnelIn: 1e9,
    binIn: 0,
    send: (t, d) => {
      if (!said.has(b)) said.set(b, []);
      said.get(b).push({ t, d: JSON.parse(JSON.stringify(d)), from: a });
      setImmediate(() => meshes[b]._direct(t, JSON.parse(JSON.stringify(d)), meshes[b].p2p.peers.get(ids[a])).catch((e) => console.error(b, t, e)));
    },
    sendBinary: (buf) => setImmediate(() => meshes[b]._binary(meshes[b].p2p.peers.get(ids[a]), buf)),
  });
  const all = Object.keys(meshes);
  for (const a of all) for (const b of all) if (a !== b && !(a === 'cust' && b === 'exit') && !(a === 'exit' && b === 'cust')) meshes[a].p2p.peers.set(ids[b], link(a, b));
  const c = meshes.cust;
  c.sameHost = false;
  // (the middle: this one, and not "other", which is linked and cannot)
  // (the exit is chosen among those that run the VPN: make it "exit", not linked to the customer)
  c._pickExit = () => ({ address: wallets.exit, ...wh.get(wallets.exit) });
  c._open(c.p2p.peers.get(ids.entry));
  const t = c.tunnel;
  assert.ok(t && t.middle && t.middle.address === wallets.middle, 'a middle was chosen: ' + JSON.stringify(t && t.middle));
  await waitFor(() => t.ok && t.relay, 5000, 'the tunnel over three webhosts');
  const at = (name) => [...meshes[name].hosting.values()];
  const e = at('entry')[0];
  const m = at('middle')[0];
  const x = at('exit')[0];
  assert.ok(e && e.hop && e.hop.to === wallets.middle && e.peerId === ids.cust, 'the entry passes it to the middle');
  assert.ok(m && m.middle && m.hop.to === wallets.exit && m.peerId === ids.entry, 'the middle passes it to the exit');
  assert.ok(x && x.exit && !x.middle && x.peerId === ids.middle, 'the exit knows only the middle');
  // packets through all three and back
  const s = dgram.createSocket('udp4');
  const back = [];
  s.on('message', (b) => back.push(String(b)));
  await new Promise((r) => s.bind(0, '127.0.0.1', r));
  for (let j = 0; j < 20 && !back.length; j++) {
    s.send(Buffer.from([4, 0x33, 0x68]), t.relay.address().port, '127.0.0.1');
    await sleep(50);
  }
  assert.ok(back.length && back[0].startsWith('exit:'), 'the exit answered through the middle and the entry');
  // what each was told: the entry never the exit, the middle and the exit never the customer
  const text = (name) => JSON.stringify(said.get(name) || []);
  assert.ok(!text('entry').includes(wallets.exit), 'the entry is never told the exit');
  assert.ok(!text('middle').includes(cust.address) && !text('middle').includes(ids.cust), 'the middle never hears of the customer');
  assert.ok(!text('exit').includes(cust.address) && !(said.get('exit') || []).some((x) => x.from === 'cust' || x.from === 'entry'), 'the exit hears only from the middle');
  ok('three hops: WireGuard runs to the exit through the entry and the middle and back; the entry knows the customer and the middle, the middle the entry and the exit, the exit only the middle');
  // it ends: all three let go
  c._end(t);
  await waitFor(() => !meshes.entry.hosting.size && !meshes.middle.hosting.size && !meshes.exit.hosting.size, 3000, 'all three to let go');
  ok('closed by the customer: the entry, the middle and the exit all let go of it');
  // two hops with an entry that passes a second request on: it gets one of random bytes, as long
  const real3 = said.get('entry').find((x) => x.t === 'tun-open').d.via;
  vpn.threeHop = false;
  said.clear();
  c._open(c.p2p.peers.get(ids.entry));
  const t2 = c.tunnel;
  assert.ok(!t2.middle);
  await waitFor(() => t2.ok, 5000, 'two hops');
  const open2 = said.get('entry').find((x) => x.t === 'tun-open');
  assert.ok(open2.d.via.via2, 'a second request is there');
  const v2 = open2.d.via;
  assert.deepEqual(
    [v2.box.ct.length, v2.via2.salt.length, v2.via2.ct.length, v2.via2.box.ct.length, v2.via2.box.iv.length],
    [real3.box.ct.length, real3.via2.salt.length, real3.via2.ct.length, real3.via2.box.ct.length, real3.via2.box.iv.length],
    'two hops and three look the same to the entry',
  );
  const onExit = said.get('exit').find((x) => x.t === 'hop-open');
  assert.ok(onExit.d.via2, 'passed on as a real one would be');
  c._end(t2);
  await waitFor(() => !meshes.entry.hosting.size && !meshes.exit.hosting.size, 3000, 'let go');
  ok('two hops to an entry that passes on three: a second request of random bytes goes along and is passed on, so the entry cannot tell');
  // an entry from before three hops, or a middle that cannot: no tunnel rather than one with two
  vpn.threeHop = true;
  const before = c.tunnel;
  c.p2p.peers.get(ids.entry).caps = new Set(['hop2']);
  c._open(c.p2p.peers.get(ids.entry));
  assert.equal(c.tunnel, before, 'no tunnel was asked for at an entry that cannot pass on three');
  c.p2p.peers.get(ids.entry).caps = new Set(['hop2', 'hop3']);
  // the middle named does not pass on three (an older webhost): the customer is told, and no tunnel stands
  meshes.middle.hops = false;
  c._open(c.p2p.peers.get(ids.entry));
  const t3 = c.tunnel;
  await waitFor(() => t3.over || !c.tunnel, 5000, 'the refusal');
  assert.ok(!t3.ok);
  ok('an entry from before three hops is not asked, and a middle that does not pass them on gives no tunnel: never fewer hops than asked for');
  // countries: the exit in another country than the entry, the middle in a third, where there are
  {
    const where = { [wallets.entry]: 'DE', [wallets.middle]: 'DE', [wallets.exit]: 'NL', [wallets.other]: 'FR' };
    const m2 = mk(person(), { vpn, countryOf: (a) => where[a] || null });
    for (const [k, v] of c.p2p.peers) m2.p2p.peers.set(k, v);
    const entryPeer = m2.p2p.peers.get(ids.entry);
    const exits = new Set();
    for (let i = 0; i < 20; i++) exits.add(m2._pickExit(entryPeer).address);
    assert.ok(!exits.has(wallets.middle), 'never one in the entry\'s country while there is another');
    caps.other = ['hop2', 'hop3'];
    m2.p2p.peers.get(ids.other).caps = new Set(['hop2', 'hop3']);
    m2.p2p.peers.get(ids.middle).caps = new Set(['hop2', 'hop3']);
    const mids = new Set();
    for (let i = 0; i < 20; i++) mids.add(m2._pickMiddle(entryPeer, wallets.exit).address);
    assert.deepEqual([...mids], [wallets.other], 'the middle in a third country');
    m2.stop();
    ok('the hops of a tunnel in different countries where there are enough: the exit not in the entry\'s, the middle in a third');
  }
  s.close();
  wgServer.close();
  for (const k of all) meshes[k].stop();
  console.log(`\nAll ${n} checks of three hops passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('FAILED:', e.stack);
  process.exit(1);
});
