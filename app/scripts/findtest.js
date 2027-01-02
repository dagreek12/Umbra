'use strict';
/**
 * Finding a webhost for the VPN on a real local network, when it is not easy: every link is taken by
 * nodes that offer none, and most webhosts that are registered for it do not have it running.
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const { Chain } = require('../src/core/chain');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { VpnController } = require('../src/vpn/controller');
const wg = require('../src/vpn/wireguard');
const doctor = require('../src/app/doctor');
const PASS = 'a-passphrase-123';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-find-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(f, ms, what) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(40)) if (f()) return;
  throw new Error('timed out waiting for ' + (typeof what === 'function' ? what() : what));
}
(async () => {
  await C.init();
  const N = 7;
  const HOSTS = [4, 5, 6]; // the webhosts; the others are what the wallet meets first
  // (below 32768: from there on Linux gives ports to whatever connects somewhere, this test's own nodes too)
  const base = 32_250 + Math.floor(Math.random() * 500);
  const ops = Array.from({ length: N }, (_, i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-find',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      ...(HOSTS.includes(i)
        ? {
            webhost: {
              endpoint: `127.0.0.1:${base + i}`,
              kemPub: o.kemPub,
              wg: { pub: wg.genKeypair().publicKey, port: 51820 },
            },
          }
        : {}),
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
        seeds: ops.slice(0, i).map((_, k) => `127.0.0.1:${base + k}`),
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
  const server = () => ({
    up: true,
    port: 51820,
    dns: '1.1.1.1',
    addPeer: async () => ({ pub: wg.genKeypair().publicKey, port: 51820, ip: '10.77.0.9', dns: '1.1.1.1' }),
    removePeer() {},
    stop() {},
    info: () => ({}),
  });
  await waitFor(
    () => nodes.every((e) => e.p2p.peers.size >= N - 1 && e.chain.height >= 2),
    60_000,
    () => {
      const wrong = nodes.flatMap((e) => e.events.filter((x) => x.kind === 'error').map((x) => x.text));
      return `the network: links ${nodes.map((e) => e.p2p.peers.size)}; ${wrong.join('; ') || 'no error'}`;
    },
  );

  const wallet = async (seeds, maxPeers) => {
    const vpn = new VpnController({
      local: () => false,
      helper: {
        handle: async (c) =>
          c.op === 'status'
            ? { version: 8, up: false, guard: { available: false }, wireguard: true }
            : { ok: true, guard: { available: false } },
      },
    });
    vpn.platformSupported = () => true;
    const lw = new LightEngine(fs.mkdtempSync(path.join(root, 'lw')), {
      vpnController: vpn,
      network: {
        genesis,
        seeds: seeds.map((i) => `127.0.0.1:${base + i}`),
        blockMs: 500,
        routeSameHost: true,
        meshTickMs: 200,
        maxPeers,
      },
    });
    await lw.init();
    await lw.setup(PASS);
    return lw;
  };

  /* every link taken by nodes without a VPN */
  nodes[4].mesh.vpnServer = server();
  nodes[5].mesh.vpnServer = server();
  nodes[6].mesh.vpnServer = server();
  const full = await wallet([0, 1, 2], 3);
  const plain = ops.slice(0, 4).map((o) => o.address);
  // (as it can happen by chance on a large network: nobody else is linked)
  const dial = full.p2p.dial.bind(full.p2p);
  full.p2p.dial = (a) => (HOSTS.some((i) => String(a).endsWith(':' + (base + i))) ? null : dial(a));
  for (const p of [...full.p2p.peers.values()]) if (!plain.includes(p.wallet)) p.close('test');
  await waitFor(
    () => full.p2p.peers.size === 3 && [...full.p2p.peers.values()].every((p) => plain.includes(p.wallet)),
    30_000,
    'three links without a VPN',
  );
  await waitFor(() => full.webhosts.size === 3, 30_000, 'the wallet to know the webhosts');
  full.p2p.dial = dial;
  await full.vpnEnable({});
  await waitFor(
    () => full.vpn.status.state === 'connected',
    45_000,
    () => 'a tunnel; ' + JSON.stringify(full.vpn.info().why),
  );
  assert.ok(full.p2p.peers.size <= 4, 'and it keeps to its number of links');
  ok('all links taken by nodes that offer no VPN: one makes room for a webhost, and the tunnel opens');
  await full.vpnDisable();
  // the same wallet, for "Find the problem" (src/app/doctor.js) with the real engine behind it
  const wifi = { eth0: [{ family: 'IPv4', address: '192.168.1.5', internal: false }] };
  const find = async (o = {}) =>
    doctor.examine(await doctor.look({ engine: full, platform: 'linux', ifaces: wifi, ...o }));
  const ids = (l) => l.map((x) => x.id).join();
  assert.equal(ids(await find()), 'off');
  await full.vpnEnable({ killSwitch: true, twoHop: true });
  full.setVpnCountry({ cc: 'ZZ' });
  assert.equal(ids(await find()), 'two-hops,country,search');
  let offs = 0;
  const disable = full.vpnDisable.bind(full);
  full.vpnDisable = () => (offs++, disable());
  await doctor.fix('one-hop', { engine: full });
  await doctor.fix('any-country', { engine: full });
  assert.deepEqual([full.vpn.twoHop, full.vpn.killSwitch, full.vpnCountry(), offs], [false, true, null, 0]);
  if (full.vpn.status.state !== 'connected') await doctor.fix('search', { engine: full });
  await waitFor(
    () => full.vpn.status.state === 'connected',
    60_000,
    () => 'a tunnel after the fixes; ' + full.vpn.info().why,
  );
  assert.equal(ids(await find()), '', 'nothing left to find');
  assert.match((await doctor.fix('search', { engine: full })).said, /connected/);
  await waitFor(
    () => full.mesh.decoy && full.mesh.decoy.heard,
    60_000,
    () => `a decoy; ${full.p2p.peers.size} links`,
  );
  assert.notEqual(full.mesh.decoy.hostAddr, full.mesh.tunnel.hostAddr);
  assert.equal((await full.vpnStatus()).decoy, true);
  ok('beside the VPN runs a decoy tunnel to another webhost, which answers it');
  ok('"Find the problem": two hops and a country nobody is in are found, and their buttons lead to a tunnel');
  full.vpnDisable = disable;
  await full.vpnDisable();
  // a clock an hour behind: blocks come "from the future"
  const now = full.lc.now;
  full.lc.now = () => Date.now() - 3_600_000;
  await waitFor(() => full.lc.futureAt, 20_000, 'a refused block');
  const seen = await doctor.look({ engine: full, platform: 'linux', ifaces: wifi, now: full.lc.now() });
  assert.equal(ids(doctor.examine(seen)), 'clock');
  full.lc.now = now;
  ok('a clock that is an hour behind is found');
  full.stop();

  /* webhosts that are registered for it and do not have it running */
  for (const i of HOSTS) nodes[i].mesh.vpnServer = null;
  const lw = await wallet([4, 5, 6], 8);
  await waitFor(() => lw.webhosts.size === 3 && lw.p2p.peers.size >= 3, 30_000, 'the webhosts');
  await lw.vpnEnable({});
  await waitFor(
    () => /VPN is not running/.test(lw.vpn.info().why || ''),
    20_000,
    () => 'the reason: ' + lw.vpn.info().why,
  );
  assert.notEqual(lw.vpn.status.state, 'connected');
  ok('webhosts that say they offer it and do not: the page says so');
  nodes[6].mesh.vpnServer = server();
  const t = Date.now();
  await waitFor(() => lw.vpn.status.state === 'connected', 150_000, 'the one that has it');
  assert.equal(lw.vpn.status.webhostAddr, ops[6].address);
  assert.equal(lw.vpn.info().why, null);
  ok(`and as soon as one has it running, that one is used (after ${((Date.now() - t) / 1000).toFixed(0)} s)`);

  console.log(`\nAll ${n} checks of finding a webhost passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('FAILED:', e.stack);
  process.exit(1);
});
