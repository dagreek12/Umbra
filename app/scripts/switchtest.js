'use strict';
/** The VPN moving from webhost to webhost when most of them are no use, and the decoy beside it (src/network/net-mesh.js). */
const assert = require('assert');
const { EventEmitter } = require('events');
const C = require('../src/core/crypto');
const wg = require('../src/vpn/wireguard');
const { NetMesh } = require('../src/network/net-mesh');
const { newKeypair } = require('../src/core/wallet');
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
async function waitFor(f, ms, what) {
  const end = Date.now() + ms;
  while (!f()) {
    if (Date.now() > end) throw new Error('timed out waiting for ' + (typeof what === 'function' ? what() : what));
    await sleep(5);
  }
}

/** One wallet linked to these webhosts: 'good', 'none' (no VPN there), 'mute' (never answers), 'full'. */
function world(kinds, { standIn = true } = {}) {
  const webhosts = new Map();
  const p2p = Object.assign(new EventEmitter(), {
    peers: new Map(),
    peerList: () => [...p2p.peers.values()].map((x) => ({ id: x.id, host: x.remoteHost, wallet: x.wallet })),
    netOut: 0,
    sendTo: (id, t, d) => (p2p.peers.has(id) ? (p2p.peers.get(id).send(t, d), true) : false),
  });
  const vpn = {
    enabled: true,
    twoHop: false,
    status: { state: 'waiting' },
    gaps: 0,
    onTunnel: async () => (vpn.status = { state: 'connected' }),
    onTunnelClosed: () => {
      vpn.gaps++;
      vpn.status = { state: 'blocked' };
    },
    waitingFor: () => {},
    info: () => vpn.status,
  };
  const mesh = new NetMesh({ p2p, getWebhosts: () => webhosts, wallet: newKeypair(), vpn, tickMs: 20, standIn });
  const hosts = kinds.map((kind, i) => {
    const h = {
      id: `umb1host${i}`,
      remoteHost: `203.0.113.${i + 1}`,
      wallet: 'umb1' + String.fromCharCode(97 + i).repeat(40),
      ready: true,
      kind,
      queued: 0,
      caps: new Set(['like1']),
      asked: 0,
      decoys: 0,
      open: new Map(),
      send: (t, d) => {
        if (t === 'tun-close') h.open.delete(d.sid);
        if (t !== 'tun-open') return;
        const like = d.like === true;
        if (like) h.decoys++;
        else h.asked++;
        if (h.kind === 'mute') return;
        const say = (type, x) => setTimeout(() => mesh._direct(type, { sid: d.sid, ...x }, h).catch(() => {}), 3);
        if (h.kind === 'full') return void say('tun-busy');
        h.open.set(d.sid, like);
        const w = { pub: h.wg, port: 51820, ip: '10.77.0.9', dns: '1.1.1.1', relay: true };
        say('tun-ok', { ...(like ? { like: true } : {}), ...(h.kind === 'good' && !like ? { wg: w } : {}) });
      },
      sendBinary: (buf) =>
        setTimeout(
          () => mesh._binary(h, Buffer.concat([Buffer.from([0x10]), buf.subarray(1, 17), Buffer.alloc(92)])),
          2,
        ),
      wg: wg.genKeypair().publicKey,
    };
    webhosts.set(h.wallet, {
      kemPub: C.toHex(C.provider().kem.keygen().publicKey),
      endpoint: `203.0.113.${i + 1}:7447`,
      wg: { port: 51820 },
    });
    p2p.peers.set(h.id, h);
    return h;
  });
  // (what WireGuard would send: enough for an answer to come back)
  const talk = setInterval(() => {
    for (const t of [mesh.tunnel, mesh.next])
      if (t && t.ok && t.vpn)
        p2p.peers.get(t.peerId)?.sendBinary(Buffer.concat([Buffer.from([0x10]), Buffer.from(t.sid, 'hex')]));
  }, 10);
  const by = (t) => t && hosts.find((h) => h.wallet === t.hostAddr);
  return {
    mesh,
    vpn,
    hosts,
    by,
    up: () => !!(mesh.tunnel && mesh.tunnel.vpn && mesh.tunnel.heard && vpn.status.state === 'connected'),
    stop: () => {
      clearInterval(talk);
      mesh.stop();
    },
  };
}

(async () => {
  await C.init();
  {
    const w = world(['none', 'good', 'full', 'none'], { standIn: false });
    w.mesh.start();
    await waitFor(w.up, 8000, 'a first tunnel');
    const t = w.mesh.tunnel;
    t.switchAt = 0;
    t.expires = Date.now() + 60_000;
    const good = w.by(t);
    await waitFor(() => w.up() && w.mesh.tunnel !== t, 8000, 'the next tunnel');
    assert.equal(w.by(w.mesh.tunnel), good);
    for (const h of w.hosts) if (h !== good) assert.ok(h.asked <= 1, `asked ${h.asked} times: ${h.kind}`);
    assert.equal(w.vpn.gaps, 0);
    w.stop();
    ok('webhosts without a running VPN, or full, are asked once and then left alone; no gap in the tunnel');
  }
  {
    const w = world(['good', 'mute', 'mute', 'mute', 'mute', 'mute', 'mute'], { standIn: false });
    for (const h of w.hosts) if (h.kind === 'mute') w.mesh._strike(h.wallet);
    w.mesh.start();
    await waitFor(w.up, 8000, 'a first tunnel');
    w.mesh.badHosts.clear();
    w.mesh.strikes.clear();
    const t = w.mesh.tunnel;
    // (it ends in seven seconds, another was looked for in vain long enough, and each of the others takes six to give up on)
    t.switchAt = 0;
    t.vpnSince = Date.now() - 13_000;
    t.expires = Date.now() + 7000;
    await waitFor(() => w.up() && w.mesh.tunnel !== t, 7500, 'a new tunnel to the same webhost');
    assert.equal(w.by(w.mesh.tunnel).kind, 'good');
    assert.equal(w.vpn.gaps, 0, 'traffic never had to wait');
    assert.notEqual(w.mesh.tunnel.keys.publicKey, t.keys.publicKey);
    w.stop();
    ok('nobody else in time: the webhost in use once more, with new keys, before the tunnel ends');
  }
  {
    const w = world(['good', 'good', 'good'], { standIn: false });
    w.vpn.onTunnel = async () => {
      await sleep(150);
      w.vpn.status = { state: 'connected' };
    };
    w.mesh.start();
    await waitFor(w.up, 8000, 'a first tunnel');
    for (let i = 0; i < 5; i++) {
      const t = w.mesh.tunnel;
      t.switchAt = 0;
      await waitFor(() => w.mesh.next && w.mesh.next.moving, 8000, 'a change under way');
      const next = w.mesh.next;
      w.mesh._end(t, 'closed in the middle');
      await waitFor(() => w.up() && w.mesh.tunnel === next, 3000, 'the one that was being set up');
      assert.ok(!w.mesh.prev && !w.mesh.next);
      const open = w.hosts.reduce((k, h) => k + h.open.size, 0);
      assert.equal(open, 1, 'and no other was opened beside it');
    }
    w.stop();
    ok('the tunnel in use closes in the middle of a change: the new one takes over, and no third is left behind');
  }
  {
    const w = world(['none', 'good']);
    const x = w.hosts[0].wallet;
    w.mesh._strike(x);
    const first = w.mesh.badHosts.get(x);
    assert.ok(w.mesh.resting(x, first + 119_000) && !w.mesh.resting(x, first + 121_000));
    w.mesh._strike(x);
    w.mesh._strike(x);
    assert.ok(
      w.mesh.resting(x, w.mesh.badHosts.get(x) + 479_000) && !w.mesh.resting(x, w.mesh.badHosts.get(x) + 481_000),
    );
    w.mesh.forgetRefusals();
    assert.ok(!w.mesh.resting(x));
    w.stop();
    ok('one that fails again and again is left alone for longer, until you ask to try all of them');
  }
  {
    const w = world(['good', 'good', 'good']);
    w.mesh.start();
    await waitFor(() => w.up() && w.mesh.decoy && w.mesh.decoy.heard, 8000, 'a decoy');
    const d = w.mesh.decoy;
    assert.notEqual(d.hostAddr, w.mesh.tunnel.hostAddr);
    const life = d.expires - d.opened;
    assert.ok(life >= 120_000 && life <= 360_000, 'as long as a real one');
    // it moves on by itself, the next one open before the last is closed
    d.switchAt = 0;
    await waitFor(() => w.mesh.decoy && w.mesh.decoy !== d && w.mesh.decoys.size === 1, 8000, 'the next decoy');
    assert.ok(w.up() && w.vpn.gaps === 0, 'the VPN has not noticed');
    // its webhost is gone, or full: nothing happens to the VPN
    const v = w.mesh.tunnel;
    w.mesh._linkGone(w.by(w.mesh.decoy));
    assert.ok(!w.mesh.decoy && w.mesh.tunnel === v && !w.mesh.decoyVisitor.on);
    for (const h of w.hosts) if (h.wallet !== v.hostAddr) h.kind = 'full';
    await sleep(300);
    assert.ok(w.up() && w.mesh.tunnel === v && !w.mesh.decoy);
    for (const h of w.hosts) h.kind = 'good';
    await waitFor(() => w.mesh.decoy && w.mesh.decoy.heard, 8000, 'a decoy once there is room');
    // over the data limit: none
    w.mesh.standInOk = () => false;
    w.mesh.decoy.expires = 0;
    await waitFor(() => !w.mesh.decoys.size, 2000, 'the decoy to end');
    await sleep(200);
    assert.ok(!w.mesh.decoys.size && w.up());
    w.mesh.standInOk = () => true;
    await waitFor(() => w.mesh.decoy, 8000, 'a decoy again');
    w.stop();
    ok('the decoy: another webhost, a life like the real one, moves on by itself, and never touches the VPN');
  }
  {
    // The VPN off and on: as many sessions, at as many webhosts, and the second one does not notice
    const w = world(['good', 'good', 'good', 'good']);
    // (the session before lingers as the VPN's would: here only for a moment, so that the count below holds)
    w.mesh._lingerFor = () => 150;
    w.vpn.enabled = false;
    w.mesh.start();
    const main = () => w.mesh.tunnel && w.mesh.tunnel.ok && !w.mesh.next && !w.mesh.prev && w.mesh.tunnel;
    const steady = (on) => () => {
      const t = main();
      return t && (on ? w.up() : t.like && t.heard) && w.mesh.decoy && w.mesh.decoy.heard && w.mesh.decoys.size === 1;
    };
    // what a watcher can count: the sessions open at each webhost
    const seen = () => w.hosts.map((h) => h.open.size).filter(Boolean);
    await waitFor(steady(false), 8000, 'two sessions with the VPN off');
    await waitFor(
      () => seen().join() === '1,1',
      2000,
      () => `one session at each of two webhosts, not ${seen()}`,
    );
    assert.ok(w.mesh.decoyVisitor.on && w.mesh.visitor.on);
    for (let i = 0; i < 12; i++) {
      const d = w.mesh.decoy;
      const on = i % 2 === 0;
      w.vpn.enabled = on;
      if (!on) w.vpn.status = { state: 'off' };
      await waitFor(() => steady(on)() && main().vpn === on, 8000, `two sessions, the VPN ${on ? 'on' : 'off'}`);
      await waitFor(
        () => seen().join() === '1,1',
        2000,
        () => `one session at each of two webhosts, not ${seen()}`,
      );
      assert.equal(w.mesh.decoy, d, 'the second one goes on');
    }
    // with the VPN off the second one moves on by itself too, and ends with its webhost
    const d = w.mesh.decoy;
    d.switchAt = 0;
    await waitFor(() => w.mesh.decoy !== d && steady(false)(), 8000, 'the next second session');
    w.mesh._linkGone(w.by(w.mesh.decoy));
    await waitFor(steady(false), 8000, 'another one');
    w.mesh.standInOk = () => false;
    w.mesh.decoy.expires = w.mesh.tunnel.expires = 0;
    await waitFor(
      () => !w.mesh.decoys.size && !(w.mesh.tunnel && w.mesh.tunnel.like),
      4000,
      'none over the data limit',
    );
    w.stop();
    assert.ok(!w.mesh.decoyVisitor.on && !w.mesh.visitor.on);
    ok(
      'the VPN off or on, turned over twelve times: always two sessions, one at each of two webhosts, and the second one goes on',
    );
  }
  {
    // two tunnels taking turns: the one before is kept while something goes through it, and closed
    // (and let go of by the helper, by name) once it goes quiet or its webhost's time is nearly up
    const w = world(['good', 'good', 'good']);
    const dropped = [];
    Object.assign(w.vpn, { helperTurns: true, turns: () => true, dropOld: (use) => dropped.push(use) });
    w.mesh.drainIdleMs = 400;
    w.mesh.drainJitterMs = 300;
    w.mesh.start();
    await waitFor(() => w.up() && w.mesh.decoy && w.mesh.decoy.heard, 8000, 'a first tunnel and a decoy');
    const t = w.mesh.tunnel;
    assert.ok(t.hardEnd - t.expires >= 200_000 && t.hardEnd - t.opened <= 600_000, 'the webhost is asked for time to finish');
    const busy = setInterval(() => {
      if (w.mesh.drain === t) w.by(t).sendBinary(Buffer.concat([Buffer.from([0x10]), Buffer.from(t.sid, 'hex')]));
    }, 50);
    t.switchAt = 0;
    await waitFor(() => w.up() && w.mesh.tunnel !== t && w.mesh.drain === t, 8000, 'the next one, with this one kept');
    await sleep(1200);
    assert.ok(w.mesh.drain === t && !t.over && !dropped.length, 'kept while something goes through it');
    assert.equal(w.by(t).open.has(t.sid), true, 'its webhost keeps it too');
    clearInterval(busy);
    await waitFor(() => t.over, 3000, 'closed once quiet');
    assert.ok(!w.mesh.drain && dropped.length === 1 && dropped[0] === t.use, 'and the helper let go of it');
    assert.ok(!w.by(t).open.has(t.sid), 'its webhost was told');
    assert.equal(w.vpn.gaps, 0);
    // its webhost's time nearly up: closed, however busy
    const u = w.mesh.tunnel;
    u.switchAt = 0;
    await waitFor(() => w.up() && w.mesh.drain === u, 8000, 'the next one');
    const busy2 = setInterval(() => w.by(u).sendBinary(Buffer.concat([Buffer.from([0x10]), Buffer.from(u.sid, 'hex')])), 50);
    u.hardEnd = Date.now() + 5200;
    await waitFor(() => u.over, 3000, 'closed before the webhost would');
    clearInterval(busy2);
    // the next turn while one is still kept: it goes first (two side by side at most)
    const v = w.mesh.tunnel;
    v.switchAt = 0;
    await waitFor(() => w.up() && w.mesh.drain === v, 8000, 'kept');
    const x = w.mesh.tunnel;
    v.lastData = Date.now() + 60_000;
    x.switchAt = 0;
    await waitFor(() => w.up() && w.mesh.tunnel !== x && w.mesh.drain === x, 8000, 'the next');
    assert.ok(v.over, 'the one kept before went first');
    // the decoy lingers the same way once the next one has taken over
    const d = w.mesh.decoy;
    d.switchAt = 0;
    await waitFor(() => w.mesh.decoy && w.mesh.decoy !== d && w.mesh.decoy.heard, 8000, 'the next decoy');
    await waitFor(() => d.drainUntil || d.over, 2000, 'the next tick');
    assert.ok(!d.over && d.drainUntil > Date.now(), 'the one before lingers');
    d.drainUntil = Math.min(d.drainUntil, Date.now() + 200); // (sometimes it lingers for minutes, as the VPN's may)
    await waitFor(() => d.over, 3000, 'and then goes');
    // a helper without it: closed at once, as before (and the decoy with it, below)
    w.vpn.helperTurns = false;
    const y = w.mesh.tunnel;
    y.switchAt = 0;
    await waitFor(() => w.up() && w.mesh.tunnel !== y && y.over, 8000, 'closed once the next one answers');
    assert.ok(!w.mesh.drain || w.mesh.drain !== y);
    w.stop();
    ok(
      'two tunnels taking turns: the one before is kept while its connections are busy, closed once they are quiet or its webhost\'s time is nearly up, and let go of by name; two at most; the decoy lingers like it; an older helper closes it at once',
    );
  }
  {
    // circuits (1.17.0): three tunnels at once, each at its own webhost (one hop: none shared), each
    // told to the VPN with its circuit; one that goes dead leaves the others; fewer wanted: the rest close
    const w = world(['good', 'good', 'good', 'good', 'good', 'good']);
    const took = [];
    const up = new Set();
    Object.assign(w.vpn, {
      circuits: 3,
      onTunnel: async (use, lane) => (took.push(lane), up.add(lane), (w.vpn.status = { state: 'connected' })),
      laneUp: (i) => up.has(i),
      onTunnelClosed: (lane) => up.delete(lane),
    });
    w.mesh.start();
    await waitFor(() => w.mesh.lanes.length === 3 && w.mesh.lanes.every((L) => L.tunnel && L.tunnel.ok && L.tunnel.vpn), 10_000, 'three circuits');
    const at = w.mesh.lanes.map((L) => L.tunnel.hostAddr);
    assert.equal(new Set(at).size, 3, 'each at a webhost of its own: ' + at.join(' '));
    assert.deepEqual([...new Set(took)].sort(), [0, 1, 2]);
    assert.ok(w.mesh.lanes.every((L) => L.tunnel.lane === L));
    // one goes dead: the others go on, and it gets another
    const L1 = w.mesh.lanes[1];
    const dead = L1.tunnel;
    w.mesh._dead(dead, 'a test');
    assert.ok(w.mesh.lanes[0].tunnel.ok && w.mesh.lanes[2].tunnel.ok, 'the others go on');
    await waitFor(() => L1.tunnel && L1.tunnel !== dead && L1.tunnel.ok, 10_000, 'a new tunnel for that circuit');
    // one circuit wanted again: the other two close
    w.vpn.circuits = 1;
    await waitFor(() => w.mesh.lanes.length === 1, 5000, 'one circuit');
    assert.ok(w.mesh.tunnel && w.mesh.tunnel.ok);
    w.stop();
    ok('circuits: three tunnels at once, each at a webhost of its own and told to the VPN with its circuit; one that goes dead leaves the others and gets another; fewer wanted, the rest close');
  }
  console.log(`\nAll ${n} checks of switching and decoys passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('FAILED:', e.stack);
  process.exit(1);
});
