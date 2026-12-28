'use strict';
/**
 * Where tunnels through two webhosts begin and end (network/entries.js): the same few first
 * webhosts for weeks, for the VPN, its decoy, what stands in for it and browser profiles' routes;
 * and no two of one owner. The rules on their own, then with a light wallet, six webhosts and all
 * of the code between them; only WireGuard is left out.
 *
 *   UMBRA_TEST_CRYPTO=1 node scripts/entrytest.js
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const C = require('../src/core/crypto');
const wg = require('../src/vpn/wireguard');
const { Chain } = require('../src/core/chain');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { VpnController } = require('../src/vpn/controller');
const { Keystore } = require('../src/core/wallet');
const E = require('../src/network/entries');

const PASS = 'a-passphrase-123';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-entry-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(f, ms, what) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(20)) if (f()) return;
  throw new Error(`timed out waiting for ${typeof what === 'function' ? what() : what}`);
}

function rules() {
  let t = 1e12;
  let saved = null;
  const all = [...'abcdefghij'];
  const mk = () =>
    new E.Entries({ load: () => saved, save: (l) => (saved = JSON.parse(JSON.stringify(l))), now: () => t });
  let e = mk();
  const two = e.pick(all);
  assert.equal(two.length, 2);
  for (let i = 0; i < 50; i++) assert.deepEqual(e.pick(all), two);
  e = mk();
  assert.deepEqual(e.pick(all), two, 'the same after a restart');
  // away: waited for, then one more; and first again when they are back
  const rest = all.filter((x) => !two.includes(x));
  assert.deepEqual(e.pick(rest), []);
  t += E.WAIT_NONE_MS - 1;
  assert.deepEqual(e.pick(rest), []);
  t += 2;
  const third = e.pick(rest);
  assert.equal(third.length, 1);
  assert.deepEqual(e.pick(all), two);
  // one of the two away: the other goes on, and the further one is the second
  assert.deepEqual(e.pick([two[1], ...rest]), [two[1], third[0]]);
  // whoever keeps them all from being reached gets the wallet to try no more than LIST_MAX
  for (let i = 0; i < 40; i++) {
    t += E.WAIT_NONE_MS + 1;
    e.pick(all.filter((x) => !e.has(x)));
  }
  assert.equal(e.list.length, E.LIST_MAX);
  assert.equal(e.pick(all.filter((x) => !e.has(x))), null, 'then any will do, rather than no internet');
  assert.deepEqual(e.pick(all), two);
  // no webhost any more, and past its time
  assert.ok(!e.pick(all, (a) => a !== two[0]).includes(two[0]));
  t += E.KEEP_MS[1] + 1;
  e.pick(all);
  assert.ok(e.list.length === 2 && e.list.every((x) => x.until >= t + E.KEEP_MS[0] && x.until <= t + E.KEEP_MS[1]));
  saved = [{ a: 'x', until: t + 10 * E.KEEP_MS[1] }, { a: 5 }, null];
  assert.equal(mk().list.length, 0, 'a file that was changed keeps nobody for years');
  ok(
    'the same two first webhosts for 30 to 60 days, after a restart too; one that is away is waited for, replaced, and first again when it is back',
  );

  const h = (hosts, owner = null) => ({ hosts: [].concat(hosts), owner });
  assert.equal(E.related(h('node1.example.org'), h('node2.example.org')), 'name');
  assert.equal(E.related(h('203.0.113.9'), h('203.0.200.1')), 'network');
  assert.equal(E.related(h(['a.org', '::ffff:203.0.113.9']), h(['b.net', '203.0.1.1'])), 'network');
  assert.equal(E.related(h('[2001:db8:1::1]'), h('2001:db8:2::1')), 'network');
  assert.equal(E.related(h('a.org', 'x'), h('b.net', 'x')), 'owner');
  assert.equal(E.related(h(['a.org', null]), h(['b.net', '203.0.113.9'])), null);
  assert.equal(E.related(h('203.0.113.9'), h('198.51.100.9')), null);
  ok('one owner: what the operator says, the same end of the name, or the same /16');
}

(async () => {
  await C.init();
  rules();
  // 0 and 1 say that they are one owner's, 2 and 3 too; 4 and 5 say nothing. (All at 127.0.0.1, which is one
  // network: so that rule is taken out here, and what is left is what the operators say)
  const OWNER = ['anna', 'anna', 'ben', 'ben', null, null];
  const base = 31_100 + Math.floor(Math.random() * 300);
  const ops = OWNER.map((_, i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const at = (a) => ops.findIndex((o) => o.address === a);
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-entry-test',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: {
        endpoint: `127.0.0.1:${base + i}`,
        kemPub: o.kemPub,
        wg: { pub: wg.genKeypair().publicKey, port: 51820 },
      },
    })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  const nodes = [];
  for (const [i, o] of ops.entries()) {
    const e = new UmbraEngine(o.dir, {
      mode: 'network',
      blockMs: 500,
      network: {
        genesis,
        port: base + i,
        host: '127.0.0.1',
        owner: OWNER[i],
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
    e.mesh.vpnServer = {
      up: true,
      port: 51820,
      dns: '1.1.1.1',
      addPeer: async () => ({ pub: wg.genKeypair().publicKey, port: 51820, ip: '10.77.0.9', dns: '1.1.1.1' }),
      removePeer() {},
      stop() {},
      info: () => ({}),
    };
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 5 && e.chain.height >= 2), 60_000, 'the nodes');
  // a webhost loses its power: nobody hears from it, and every link to it still seems to be there
  const dark = new Set();
  const powerOff = (i) => {
    dark.add(ops[i].address);
    nodes[i].p2p.server.close();
    nodes[i].p2p.dial = () => {};
    for (const p of nodes[i].p2p.peers.values()) {
      p.socket.pause();
      p.socket.write = () => true;
    }
  };
  const guard = { available: true, on: false, armed: false, reason: null };
  const light = async (again = false) => {
    const vpn = new VpnController({
      helper: {
        handle: async (c) => {
          if (c.op === 'guard' || c.op === 'up') guard.on = true;
          if (c.op === 'down') guard.on = false;
          return c.op === 'status' ? { version: 6, up: false, guard } : { ok: true, guard, dnsBy: 'firewall' };
        },
      },
      local: () => false,
    });
    vpn.platformSupported = () => true;
    const lw = new LightEngine(path.join(root, 'light'), {
      network: {
        genesis,
        seeds: ops.map((_, i) => `127.0.0.1:${base + i}`),
        lightPollMs: 200,
        meshTickMs: 100,
        learnMs: 200,
        routeSameHost: true,
        meshLifeMs: [4000, 5000],
      },
      vpnController: vpn,
    });
    await lw.init();
    if (again) await lw.unlock(PASS);
    else await lw.setup(PASS);
    lw.mesh.proveMs = lw.mesh.silentMs = 1e9;
    lw.mesh._known = (a, w, peer) => ({ hosts: [], owner: lw.mesh.ownerOf(a) });
    lw.beat = setInterval(() => {
      for (const t of [lw.mesh.tunnel, ...lw.mesh.decoys.values()]) {
        if (!t) continue;
        // (through one that has lost its power nothing comes back)
        if (dark.has(t.hostAddr) || (t.exit && dark.has(t.exit.address))) t.since = t.since || Date.now();
        else t.heard = true;
      }
    }, 30);
    // everything it asks a webhost for: [which kind, where it begins, where it ends]
    lw.asked = [];
    const send = lw.mesh._say.bind(lw.mesh);
    lw.mesh._say = (text) => {
      const m = /^Asking webhost \S+ for (a decoy|a fake|the next|a tunnel)/.exec(text);
      if (m) {
        const t = [lw.mesh.next, lw.mesh.tunnel, ...lw.mesh.decoys.values()]
          .filter(Boolean)
          .sort((a, b) => b.opened - a.opened);
        const one = m[1] === 'a decoy' ? t.find((x) => x.decoy) : t.find((x) => !x.decoy);
        lw.asked.push([m[1], at(one.hostAddr), one.exit ? at(one.exit.address) : null]);
      }
      send(text);
    };
    await waitFor(() => lw.webhosts.size === 6 && lw.p2p.peers.size >= 6, 40_000, 'the webhosts');
    return lw;
  };
  let lw = await light();
  await waitFor(
    () => ops.every((o, i) => lw.route.ownerOf(o.address) === lw.route.ownerOf(ops[i ^ 1].address)),
    10_000,
    'the owners',
  );
  assert.ok(lw.route.ownerOf(ops[0].address) && lw.route.ownerOf(ops[0].address) !== lw.route.ownerOf(ops[2].address));
  assert.ok(
    !JSON.stringify([...nodes[1].p2p.peers.values()].map((p) => p.peerHello)).includes('anna'),
    'only a hash is sent',
  );
  assert.equal((await lw.vpnStatus()).oneHop, false);

  // with the VPN off already
  await waitFor(() => lw.asked.filter((x) => x[0] === 'a fake').length >= 4, 60_000, 'sessions that stand in');
  const firsts = () => new Set(lw.asked.map((x) => x[1]));
  const mine = lw.mesh.entries.list.map((x) => at(x.a));
  assert.equal(mine.length, 2);
  for (const x of lw.asked.filter((y) => y[0] === 'a fake')) assert.ok(mine.includes(x[1]), JSON.stringify(lw.asked));
  await waitFor(
    () => {
      const [t, d] = [lw.mesh.tunnel, lw.mesh.decoy];
      return (
        t &&
        d &&
        t.ok &&
        t.like &&
        d.ok &&
        t.hostAddr !== d.hostAddr &&
        [t, d].every((x) => mine.includes(at(x.hostAddr)))
      );
    },
    40_000,
    'two sessions at once, one at each',
  );
  ok('what stands in for the VPN begins at two webhosts of the six: two sessions at once, as with the VPN on');

  lw.asked.length = 0;
  await lw.vpnEnable({ killSwitch: true, twoHop: true });
  await waitFor(() => lw.mesh.tunnel && lw.mesh.tunnel.ok && lw.mesh.tunnel.vpn, 40_000, 'a tunnel');
  const hurry = setInterval(() => {
    lw.mesh.leave();
    if (lw.mesh.decoy) lw.mesh.decoy.switchAt = 0;
  }, 400);
  const kinds = () => lw.asked.reduce((m, [k]) => ({ ...m, [k]: (m[k] || 0) + 1 }), {});
  await waitFor(
    () => (kinds()['the next'] || 0) >= 25 && (kinds()['a decoy'] || 0) >= 8,
    150_000,
    () => JSON.stringify(kinds()),
  );
  clearInterval(hurry);
  const vpnOnes = lw.asked.filter((x) => x[0] !== 'a decoy' && x[0] !== 'a fake');
  assert.deepEqual([...firsts()].sort(), [...mine].sort(), JSON.stringify(lw.asked));
  assert.equal(new Set(vpnOnes.map((x) => x[1])).size, 2, 'both take their turn');
  for (const [, a, b] of vpnOnes) {
    assert.ok(b !== null && a !== b && !mine.includes(b), `${a} to ${b}`);
    assert.ok(a > 3 || b > 3 || a >> 1 !== b >> 1, `${a} and ${b} are one owner's`);
  }
  assert.ok(new Set(vpnOnes.map((x) => x[2])).size >= 2, 'the second one changes');
  ok(
    `${vpnOnes.length} tunnels of the VPN and its decoys begin at the same two; they end at others, never at one of the same owner`,
  );

  // (which two are chosen: what goes through such a route is scripts/streamtest.js's)
  for (const p of lw.p2p.peers.values()) p.caps.add('stream1');
  lw.mesh.streamHosts = () => true;
  lw.mesh._openRoute = (p, exit) => [at(p.wallet), at(exit.address)];
  for (let i = 0; i < 40; i++) {
    const [a, b] = await lw.mesh.openRoute();
    assert.ok(mine.includes(a) && !mine.includes(b) && (a > 3 || b > 3 || a >> 1 !== b >> 1), `${a} to ${b}`);
  }
  ok("a browser profile's own route begins there too");

  // the second webhost is gone: that one rests, not the first, and there is another tunnel at once
  {
    const m = lw.mesh;
    await waitFor(
      () => m.tunnel && m.tunnel.ok && m.tunnel.vpn && m.tunnel.heard && !m.next && !m.prev,
      20_000,
      'a tunnel in use',
    );
    const t = m.tunnel;
    const from = Date.now();
    await m._direct('tun-gone', { sid: t.sid }, lw.p2p.peers.get(t.peerId));
    assert.ok(!m.resting(t.hostAddr) && m.badExits.has(t.exit.address));
    await waitFor(() => m.tunnel && m.tunnel !== t && m.tunnel.ok && m.tunnel.vpn, 8000, 'another tunnel');
    assert.notEqual(m.tunnel.exit.address, t.exit.address);
    const took = Date.now() - from;
    // but one that says so three times running, and never carried anything, rests too
    m.exitsGone.clear();
    for (let i = 0; i < 3; i++) {
      assert.ok(!m.resting(t.hostAddr));
      m._exitGone({ sid: 'x', peerId: 'x', hostAddr: t.hostAddr, exit: t.exit, heard: false, label: 'x' });
    }
    assert.ok(m.resting(t.hostAddr));
    m.forgetRefusals();
    ok(`the second webhost gone: another tunnel after ${took} ms`);
  }

  // few webhosts: the second one still changes every time (found by scripts/wholetest.js, with three)
  {
    const all = lw.mesh.getWebhosts();
    const get = lw.mesh.getWebhosts;
    const few = new Map(
      [...all].filter(([a]) => mine.includes(at(a)) || at(a) === [0, 1, 2, 3, 4, 5].find((i) => !mine.includes(i))),
    );
    lw.mesh.getWebhosts = () => few;
    // (whoever's they are: that one owner's are kept apart comes first, and can leave a single one)
    const owners = lw.mesh.ownerOf;
    lw.mesh.ownerOf = () => null;
    const real = lw.mesh.tunnel;
    const ends = [];
    for (let i = 0; i < 40; i++) {
      const [entry] = [...lw.p2p.peers.values()].filter((p) => at(p.wallet) === mine[i % 2]);
      const x = lw.mesh._pickExit(entry);
      assert.notEqual(x.address, entry.wallet);
      if (ends.length) assert.notEqual(x.address, ends.at(-1), 'not the same one twice running');
      ends.push(x.address);
      lw.mesh.tunnel = { ...real, exit: x };
    }
    lw.mesh.tunnel = real;
    lw.mesh.ownerOf = owners;
    lw.mesh.getWebhosts = get;
    // ...and where the VPN ends at the other of the two, the second session is at the third
    await waitFor(
      () => lw.mesh.tunnel && lw.mesh.tunnel.vpn && !lw.mesh.next && !lw.mesh.prev,
      10_000,
      'a tunnel in use',
    );
    const [asked, open] = [[], lw.mesh._open];
    lw.mesh._open = (p, ...x) => asked.push([at(p.wallet), x[2]]);
    lw.mesh.getWebhosts = () => few;
    const [was, held] = [lw.mesh.tunnel, lw.mesh.decoys];
    lw.mesh.decoys = new Map();
    const d = lw.mesh.decoy;
    lw.mesh.decoy = null;
    const other = mine.find((i) => i !== at(was.hostAddr));
    lw.mesh.tunnel = { ...was, exit: { address: ops[other].address } };
    lw.mesh._tendDecoy(Date.now(), true, [...lw.p2p.peers.values()]);
    Object.assign(lw.mesh, { tunnel: was, decoys: held, decoy: d, _open: open, getWebhosts: get });
    assert.equal(asked.length, 1);
    assert.ok(asked[0][1] && !mine.includes(asked[0][0]), JSON.stringify(asked));
    ok('with only three webhosts the second one still changes with every tunnel, and there is a decoy');
  }

  // another start of the app
  await lw.vpnDisable();
  clearInterval(lw.beat);
  lw.stop();
  await lw.vpnStopping;
  lw = await light(true);
  assert.deepEqual(
    lw.mesh.entries.list.map((x) => at(x.a)),
    mine,
  );
  // one hop: nothing of this, as the only webhost sees both ends
  await lw.vpnEnable({ killSwitch: true, twoHop: false });
  assert.equal((await lw.vpnStatus()).oneHop, true);
  lw.asked.length = 0;
  await waitFor(() => lw.mesh.tunnel && lw.mesh.tunnel.ok && lw.mesh.tunnel.vpn, 40_000, 'a tunnel with one hop');
  const h2 = setInterval(() => lw.mesh.leave(), 300);
  await waitFor(
    () => new Set(lw.asked.filter((x) => x[0] !== 'a decoy').map((x) => x[1])).size >= 4,
    90_000,
    () => 'other webhosts ' + JSON.stringify(lw.asked),
  );
  clearInterval(h2);
  assert.ok(lw.asked.filter((x) => x[0] !== 'a decoy' && x[0] !== 'a fake').every((x) => x[2] === null));
  ok(
    'the same two after the app was closed; with one hop, which the wallet remembers, the VPN goes round all webhosts as before',
  );

  // power cuts, with three webhosts as in scripts/wholetest.js: first the second webhost of the VPN, which is
  // the other of the two that tunnels begin at
  await lw.vpnDisable();
  await lw.vpnEnable({ killSwitch: true, twoHop: true });
  const m = lw.mesh;
  m.proveMs = 8000;
  m.silentMs = 15_000;
  m.ownerOf = () => null;
  const webhosts = m.getWebhosts;
  const third = [0, 1, 2, 3, 4, 5].find((i) => !mine.includes(i));
  const three = new Map([...webhosts()].filter(([a]) => mine.includes(at(a)) || at(a) === third));
  m.getWebhosts = () => three;
  const inUse = () => m.tunnel && m.tunnel.ok && m.tunnel.vpn && m.tunnel.heard && !m.next && !m.prev && m.tunnel;
  const h3 = setInterval(
    () => inUse() && !mine.includes(at(m.tunnel.exit ? m.tunnel.exit.address : '')) && m.leave(),
    200,
  );
  await waitFor(
    () => inUse() && m.tunnel.exit && mine.includes(at(m.tunnel.exit.address)),
    60_000,
    'a tunnel that ends at the other one',
  );
  clearInterval(h3);
  const good = () => {
    const t = inUse();
    return t && t.exit && !dark.has(t.hostAddr) && !dark.has(t.exit.address);
  };
  const off1 = at(m.tunnel.exit.address);
  const t1 = Date.now();
  powerOff(off1);
  await waitFor(
    good,
    40_000,
    () => 'another tunnel after the second webhost lost its power: ' + JSON.stringify(lw.asked.slice(-6)),
  );
  const s1 = (Date.now() - t1) / 1000;
  // then the first one, with all the others there again
  m.getWebhosts = webhosts;
  const off2 = at(m.tunnel.hostAddr);
  const t2 = Date.now();
  powerOff(off2);
  await waitFor(
    good,
    60_000,
    () => 'another tunnel after the first webhost lost its power: ' + JSON.stringify(lw.asked.slice(-6)),
  );
  const s2 = (Date.now() - t2) / 1000;
  assert.ok(!m.p2p.peers.size || [...m.badExits.keys()].every((a) => dark.has(a)), 'nobody else is blamed');
  ok(
    `power cuts: another tunnel ${s1.toFixed(0)} s after the second webhost went dark, and ${s2.toFixed(0)} s after both that tunnels begin at had`,
  );

  console.log(`\nAll ${n} checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('FAILED:', e.stack);
  process.exit(1);
});
