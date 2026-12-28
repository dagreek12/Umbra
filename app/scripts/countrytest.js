#!/usr/bin/env node
'use strict';
/*
 * The country that websites see (src/vpn/exit-country.js): five webhosts, one of which lies about where it is.
 *
 *   node scripts/countrytest.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const wg = require('../src/vpn/wireguard');
const { Keystore } = require('../src/core/wallet');
const { Chain } = require('../src/core/chain');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { VpnController } = require('../src/vpn/controller');

const PASS = 'a-passphrase-123';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-country-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(f, ms, what) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(30)) if (f()) return;
  throw new Error(`timed out waiting for ${what}`);
}

(async () => {
  await C.init();
  const SAYS = ['DE', 'DE', 'DE', 'NL', 'US'];
  const IS = ['DE', 'DE', 'RU', 'NL', 'US']; // (the third one lies)
  const base = 30_400 + Math.floor(Math.random() * 300);
  const ops = SAYS.map((_, i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-country-test',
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
        region: SAYS[i],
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
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 4 && e.chain.height >= 2), 60_000, 'the nodes');
  const guard = { available: true, on: false, armed: false, reason: null };
  const helper = {
    handle: async (c) => {
      if (c.op === 'guard' || c.op === 'up') guard.on = true;
      if (c.op === 'down') guard.on = false;
      return c.op === 'status' ? { version: 5, up: false, guard } : { ok: true, guard, dnsBy: 'firewall' };
    },
  };
  const vpn = new VpnController({ helper, local: () => false });
  vpn.platformSupported = () => true;
  let lw = null;
  let asked = 0;
  const exitNow = () => lw._ccExit();
  const at = () => ops.findIndex((o) => o.address === exitNow());
  lw = new LightEngine(path.join(root, 'light'), {
    network: {
      genesis,
      seeds: ops.slice(0, 2).map((_, i) => `127.0.0.1:${base + i}`),
      lightPollMs: 200,
      meshTickMs: 100,
      learnMs: 200,
      routeSameHost: true,
      meshLifeMs: [4000, 5000],
    },
    vpnController: vpn,
    lookFrom: async () => {
      asked++;
      return at() < 0 ? null : IS[at()];
    },
  });
  await lw.init();
  await lw.setup(PASS);
  lw.mesh.proveMs = lw.mesh.silentMs = 1e9;
  const heard = setInterval(() => {
    // (no WireGuard here: a tunnel counts as answering)
    if (lw.mesh.tunnel) lw.mesh.tunnel.heard = true;
  }, 50);
  // (where two webhosts are used it begins at the last two, so that any of the Germans can be the second: network/entries.js)
  lw.mesh.entries.list = [3, 4].map((i) => ({ a: ops[i].address, until: Date.now() + 1e9 }));
  await waitFor(() => lw.webhosts.size === 5, 30_000, 'the list of webhosts');
  await waitFor(() => lw.countryView().list.reduce((a, x) => a + x.n, 0) === 5, 30_000, 'where each says it is');
  assert.deepEqual(lw.countryView().list, [
    { cc: 'DE', n: 3 },
    { cc: 'NL', n: 1 },
    { cc: 'US', n: 1 },
  ]);
  assert.throws(() => lw.setVpnCountry({ cc: 'de' }), /two capital letters/);
  await lw.vpnEnable({ killSwitch: true });
  await waitFor(() => exitNow(), 20_000, 'a tunnel');
  await sleep(500);
  assert.equal(asked, 0, 'nobody is asked while any country will do');
  for (const twoHop of [false, true]) {
    vpn.twoHop = twoHop;
    lw._cc.wrong.clear();
    lw.setVpnCountry({ cc: 'NL' });
    await waitFor(() => at() === 3, 30_000, 'the Netherlands' + (twoHop ? ' over two webhosts' : ''));
    await waitFor(() => lw.countryView().seen === 'NL', 5000, 'the check');
    lw.setVpnCountry({ cc: 'DE' });
    await waitFor(() => at() >= 0 && at() < 3, 30_000, 'Germany');
    // (a tunnel lasts minutes: here the next one is asked for all the time)
    const hurry = setInterval(() => lw.mesh.leave(), 1000);
    // the one that lies is found out, left, and not used again
    await waitFor(() => lw._cc.wrong.has(ops[2].address), 90_000, 'the liar to be found out');
    await waitFor(() => at() === 0 || at() === 1, 20_000, 'an honest one');
    for (let k = 0; k < 60; k++) {
      assert.ok(at() !== 2 && at() !== 3 && at() !== 4, `webhost ${at()}`);
      await sleep(100);
    }
    clearInterval(hurry);
  }
  ok(
    'webhosts in the chosen country only, with one webhost and with two; one that is not where it says is found out from inside its tunnel, left, and not used again',
  );
  // (chosen while the next tunnel, to the country before, is being opened: that one is not to be used)
  lw.mesh.leave();
  for (const end = Date.now() + 15_000; !lw.mesh.next && Date.now() < end; )
    await new Promise((r) => {
      setImmediate(r);
    });
  assert.ok(lw.mesh.next, 'the next tunnel is on its way');
  lw.setVpnCountry({ cc: 'JP' });
  lw.mesh.tunnel.expires = Date.now() + 1500;
  await waitFor(() => !exitNow(), 20_000, 'the last tunnel to end');
  await waitFor(() => /no webhost in the country/.test(vpn.info().why || ''), 5000, 'the reason');
  await sleep(1500);
  assert.ok(!exitNow() && guard.on, 'held, not sent through another country');
  lw.setVpnCountry({ cc: null });
  await waitFor(() => exitNow(), 20_000, 'any country');
  ok('with no webhost there the VPN waits and says why; nothing goes through another country');
  // "stay signed in": tunnels change, the webhost that websites see does not
  for (const twoHop of [false, true]) {
    vpn.twoHop = twoHop;
    lw.mesh.leave();
    await waitFor(() => exitNow() && !!lw.mesh.tunnel.exit === twoHop, 30_000, 'a tunnel of that kind');
    lw.setVpnStay({ on: true });
    // (one that this wallet's tunnels also begin at: with two hops it is not to be the first one then)
    lw.mesh.stay.set(ops[3].address);
    lw.mesh.leave();
    await waitFor(() => exitNow() === ops[3].address, 30_000, 'the one to keep');
    const kept = exitNow();
    const sids = new Set();
    const hurry = setInterval(() => lw.mesh.leave(), 500);
    for (const end = Date.now() + 60_000; sids.size < 5 && Date.now() < end; await sleep(30)) {
      if (!exitNow()) continue;
      sids.add(lw.mesh.tunnel.sid);
      assert.equal(exitNow(), kept);
    }
    clearInterval(hurry);
    assert.ok(sids.size >= 5, 'five tunnels');
    // off and on again: the same one
    await vpn.disable();
    lw.mesh.tick();
    await waitFor(() => !exitNow(), 10_000, 'the VPN to be off');
    await lw.vpnEnable({ killSwitch: true, twoHop });
    await waitFor(() => exitNow(), 30_000, 'a tunnel again');
    assert.equal(exitNow(), kept);
    // gone: another one takes its place, and is kept from there on
    lw.mesh.badHosts.set(kept, Date.now());
    lw.mesh.badExits.set(kept, Date.now());
    lw.mesh.leave();
    await waitFor(() => exitNow() && exitNow() !== kept, 30_000, 'another webhost');
    assert.equal(lw.mesh.stay.get(), exitNow());
    lw.mesh.badHosts.clear();
    lw.mesh.badExits.clear();
    lw.setVpnStay({ on: false });
  }
  ok(
    '"stay signed in": the tunnels change and end at the same webhost, also after the VPN was off; when that one is gone another takes its place',
  );
  clearInterval(heard);
  lw.stop();
  for (const e of nodes) await e.stop();
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} country checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
