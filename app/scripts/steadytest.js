'use strict';
/**
 * The steady line (network/steady.js): cells of one size at moments that only the clock decides, whatever
 * is sent through them; first by itself, then with a light wallet and webhosts, one hop and two, with a
 * socket that answers in WireGuard's place.
 *
 *   UMBRA_TEST_CRYPTO=1 node scripts/steadytest.js
 */
const dgram = require('dgram');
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
const S = require('../src/network/steady');

const PASS = 'a-passphrase-123';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-steady-'));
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

function alone() {
  // the same moments, idle and with far too much to send
  const run = (load) => {
    let t = 0;
    const out = [];
    const line = new S.Steady({
      mbit: 1,
      now: () => t,
      send: (cell, empty) => out.push([t, cell.length, cell, empty]),
    });
    clearInterval(line.timer);
    for (t = 0; t < 5000; t += 20) {
      if (load) load(line, t);
      line._due();
    }
    return { out, line };
  };
  const idle = run();
  const sentIn = [];
  let k = 0;
  const busy = run((line) => {
    for (const n of [40, 1420, 1420, 92]) {
      const pkt = Buffer.alloc(n, 1 + (k % 4));
      pkt.writeUInt32BE(k++, 4);
      const before = line.dropped;
      line.put(pkt);
      if (line.dropped === before) sentIn.push(pkt);
    }
  });
  const shape = (x) => x.out.map(([t, n]) => [t, n]);
  assert.deepEqual(shape(busy), shape(idle));
  assert.ok(Math.abs(idle.out.length - 5000 / 12) < 3, `${idle.out.length} cells in five seconds`);
  assert.ok(idle.out.every((x) => x[3]) && !busy.out.some((x) => x[3]));
  const got = busy.out.flatMap((x) => S.unpack(x[2]));
  assert.ok(got.length > 300 && busy.line.dropped > 0);
  got.forEach((p, i) => assert.ok(p.equals(sentIn[i]), `packet ${i}`));
  // after a sleep it does not catch up
  let t = 0;
  let c = 0;
  const line = new S.Steady({ mbit: 5, now: () => t, send: () => c++ });
  clearInterval(line.timer);
  t = 3600_000;
  line._due();
  assert.ok(c <= 1);
  // nonsense in a cell
  for (let i = 0; i < 2000; i++) {
    const cell = require('crypto').randomBytes(S.CELL);
    cell[0] = 0xfe;
    for (const p of S.unpack(cell)) assert.ok(p.length > 0 && p.length < S.CELL);
  }
  ok('idle or flooded: the same cells at the same moments; what was in them comes out whole and in order');
}

(async () => {
  await C.init();
  alone();
  // (in WireGuard's place at every webhost: a socket that answers with what it is sent)
  const echo = dgram.createSocket('udp4');
  echo.on('message', (m, r) => echo.send(m, r.port, r.address));
  await new Promise((r) => {
    echo.bind(0, '127.0.0.1', r);
  });
  const base = 31_500 + Math.floor(Math.random() * 300);
  const ops = [0, 1, 2].map((i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-steady-test',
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
      port: echo.address().port,
      dns: '1.1.1.1',
      addPeer: async () => ({ pub: wg.genKeypair().publicKey, port: 51820, ip: '10.77.0.9', dns: '1.1.1.1' }),
      removePeer() {},
      stop() {},
      info: () => ({}),
    };
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 2 && e.chain.height >= 2), 60_000, 'the nodes');
  const guard = { available: true, on: false, armed: false, reason: null };
  const light = async () => {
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
    await lw.setup(PASS);
    lw.mesh.proveMs = lw.mesh.silentMs = 1e9;
    lw.beat = setInterval(() => {
      for (const t of [lw.mesh.tunnel, ...lw.mesh.decoys.values()]) if (t) t.heard = true;
    }, 30);
    await waitFor(() => lw.webhosts.size === 3 && lw.p2p.peers.size >= 3, 40_000, 'the webhosts');
    return lw;
  };
  const lw = await light();
  assert.throws(() => lw.setVpnSteady({ mbit: 3 }), /Mbit/);
  lw.setVpnSteady({ mbit: 2 });
  assert.equal((await lw.vpnStatus()).steady, 2);
  for (const twoHop of [true, false]) {
    await lw.vpnEnable({ killSwitch: true, twoHop });
    await waitFor(
      () => lw.mesh.tunnel && lw.mesh.tunnel.ok && lw.mesh.tunnel.relay && !!lw.mesh.tunnel.exit === twoHop,
      40_000,
      'a tunnel with a steady line',
    );
    const tun = lw.mesh.tunnel;
    tun.expires = tun.switchAt = Date.now() + 1e6;
    const host = nodes.find((e) => e.wallet.address === tun.hostAddr);
    // what goes over the link for this tunnel, each way
    const seen = { out: [], in: [] };
    const spy = (p, list) => {
      const send = p.sendBinary;
      p.sendBinary = function (buf, ...a) {
        if (buf.subarray(1, 17).toString('hex') === tun.sid) list.push(buf.length);
        return send.call(this, buf, ...a);
      };
    };
    spy(lw.p2p.peers.get(tun.peerId), seen.out);
    spy(host.p2p.peers.get(lw.p2p.id), seen.in);
    const count = async (ms) => {
      seen.out.length = seen.in.length = 0;
      const t = performance.now();
      await sleep(ms);
      const s = (performance.now() - t) / 1000;
      for (const l of [seen.out, seen.in])
        assert.ok(
          l.every((x) => x === 17 + S.CELL),
          'one size only',
        );
      return [seen.out.length / s, seen.in.length / s];
    };
    await sleep(500);
    const idle = await count(3000);
    const sock = dgram.createSocket('udp4');
    let back = 0;
    let bytes = 0;
    sock.on('message', (m) => {
      if (m[0] === 4) back++;
      bytes += m.length;
    });
    let sent = 0;
    const send = setInterval(() => {
      for (const n of [60, 60, 1420]) {
        const m = Buffer.alloc(n, 4);
        sock.send(m, tun.relay.address().port, '127.0.0.1');
        sent++;
      }
    }, 20);
    await sleep(300);
    const busy = await count(3000);
    clearInterval(send);
    await sleep(500);
    sock.close();
    const want = 2e6 / 8 / S.CELL;
    // never slower; faster only by what a stall just before a window adds to it: the line makes up
    // at most 25 ticks of 20 ms (half a second of cells) and then goes on from now (steady.js)
    for (const x of [...idle, ...busy])
      assert.ok(x > want * 0.94 && x < want * 1.06 + (0.5 * want) / 3, `${x} cells a second, not ${want}`);
    // (where some did not: whether a line dropped them as too much for a second of cells, or they were still queued)
    const lines = () =>
      [['wallet', tun.line], ['webhost', (host.mesh.hosting.get(tun.sid) || {}).line]]
        .map(([k, l]) => (l ? `${k}: ${l.dropped} dropped, ${l.queue.length} queued, ${l.sent} cells sent` : `${k}: no line`))
        .join('; ');
    assert.ok(back > sent * 0.95, `${back} of ${sent} came back (${lines()})`);
    ok(
      `${twoHop ? 'two webhosts' : 'one webhost'}: ${idle.map((x) => x.toFixed(0))} cells a second out and in while idle, ${busy.map((x) => x.toFixed(0))} while ${(bytes / 3.8 / 1e3).toFixed(0)} KB a second come back`,
    );
    await lw.vpnDisable();
    await waitFor(
      () => !nodes.some((e) => [...e.mesh.hosting.values()].some((h) => h.line)),
      15_000,
      'the lines to end',
    );
  }
  // a webhost that keeps no steady lines is not asked, and the page says what is missing
  for (const p of lw.p2p.peers.values()) p.caps.delete(S.CAP);
  await lw.vpnEnable({ killSwitch: true, twoHop: false });
  await waitFor(() => /steady line needs a webhost/.test(lw.vpn.info().why || ''), 15_000, 'the reason');
  assert.ok(!lw.mesh.tunnel || !lw.mesh.tunnel.vpn);
  lw.setVpnSteady({ mbit: 0 });
  await waitFor(
    () => lw.mesh.tunnel && lw.mesh.tunnel.ok && lw.mesh.tunnel.vpn && !lw.mesh.tunnel.line,
    30_000,
    'a tunnel without',
  );
  ok('where no webhost keeps one the VPN waits and says so; switched off, it goes on as before');
  // more than a webhost keeps up are turned down
  const h = nodes[0].mesh;
  for (let i = 0; i < 20; i++) h.hosting.set('x' + i, { peerId: 'p', expires: Date.now() + 1e6, line: { stop() {} } });
  const told = [];
  const peer = { id: 'q', wallet: null, send: (t) => told.push(t), closed: false };
  const { cipherText } = C.provider().kem.encapsulate(C.fromHex(ops[0].kemPub));
  h._direct(
    'tun-open',
    { sid: 'ab'.repeat(16), salt: 'cd'.repeat(32), ct: C.toHex(cipherText), life: 60_000, steady: 1 },
    peer,
  );
  await sleep(100);
  assert.deepEqual(told, ['tun-busy']);
  ok('a webhost keeps up twenty at a time');

  console.log(`\nAll ${n} checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('FAILED:', e.stack);
  process.exit(1);
});
