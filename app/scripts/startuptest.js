#!/usr/bin/env node
'use strict';
/*
 * Always on (src/app/always-on.js): what is held when Umbra opens stays held until the VPN has it.
 *
 *   node scripts/startuptest.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { AlwaysOn, loginItem } = require('../src/app/always-on');
const { VpnController, ownerOf } = require('../src/vpn/controller');
const { LightEngine } = require('../src/light/engine');
const { Chain } = require('../src/core/chain');
const { Keystore } = require('../src/core/wallet');
const { known } = require('../src/p2p/dns-cache');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-start-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);

/** The helper's answers, and what its firewall lets out at each step. */
const mkHelper = () => {
  const h = {
    asked: [],
    on: false,
    armed: false,
    open: [], // after which commands anything could get out
    fail: null,
    handle: async (cmd) => {
      if (h.fail) throw Object.assign(new Error(h.fail), { code: h.fail });
      h.asked.push(cmd);
      if (cmd.op === 'guard') h.on = h.armed = !!cmd.on;
      if (cmd.op === 'down') {
        if (cmd.disarm) h.armed = false;
        h.on = h.armed;
      }
      if (!h.on) h.open.push(cmd.op);
      const guard = { available: true, reason: null, on: h.on, armed: h.armed, adopted: false };
      return cmd.op === 'status'
        ? { version: 5, up: false, owner: h.asked[0].owner || null, guard }
        : { ok: true, guard };
    },
  };
  return h;
};

(async () => {
  await C.init();
  {
    // opening at sign-in, on Linux: a file in the user's own folder
    const home = path.join(root, 'home');
    const l = loginItem({
      app: null,
      platform: 'linux',
      env: { APPIMAGE: '/home/x/My "Apps"/Umbra 100%.AppImage' },
      home,
    });
    assert.equal(l.get(), false);
    l.set(true);
    const text = fs.readFileSync(path.join(home, '.config', 'autostart', 'umbra.desktop'), 'utf8');
    assert.ok(l.get() && text.includes('Exec="/home/x/My \\"Apps\\"/Umbra 100%%.AppImage"\n'));
    l.set(false);
    assert.equal(l.get(), false);
    const calls = [];
    const app = { getLoginItemSettings: () => ({ openAtLogin: true }), setLoginItemSettings: (o) => calls.push(o) };
    const w = loginItem({ app, platform: 'win32', home });
    w.set(true);
    assert.ok(w.get() && calls[0].openAtLogin === true);
    ok('Umbra opens at sign-in when asked to, and no longer when not');
  }
  const file = path.join(root, 'always.json');
  const login = { get: () => false, set: () => {} };
  const dir = path.join(root, 'light');
  const owner = ownerOf(dir + ':desktop');
  {
    const helper = mkHelper();
    const a = new AlwaysOn({ file, helper, owner, login, hosts: () => ['seed.example', '192.0.2.1'], waitMs: 50 });
    assert.equal(await a.start(), false);
    assert.ok(!helper.asked.length && a.handOver() === null, 'off unless asked for');
    a.set.addresses = {};
    a.change({ hold: true });
    fs.writeFileSync(
      file,
      JSON.stringify({ ...a.set, twoHop: true, addresses: { 'seed.example': '192.0.2.7', '../x': 1 } }),
    );
    const b = new AlwaysOn({ file, helper, owner, login, hosts: () => ['seed.example'] });
    assert.equal(await b.start(), true);
    assert.equal(known('seed.example'), '192.0.2.7', 'the address of last time is there without DNS');
    assert.deepEqual(
      helper.asked.map((c) => c.op),
      ['guard', 'down'],
    );
    assert.ok(helper.on && !helper.open.length && b.view().holding);
    // let online without the VPN
    await b.release();
    assert.ok(!helper.on && !b.view().holding);
    // no helper
    const none = mkHelper();
    none.fail = 'ENOENT';
    const c = new AlwaysOn({ file, helper: none, owner, login, hosts: () => [] });
    assert.equal(await c.start(), false);
    assert.match(c.view().why, /helper is not installed/);
    ok(
      'everything is held as soon as Umbra opens, with the addresses of last time; one click lets the computer online; without the helper it says that nothing is held',
    );
  }
  {
    // the wallet is unlocked: not one moment in which the firewall is off
    const ks = new Keystore(path.join(root, 'op'));
    const kp = ks.create('a-passphrase-123');
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    const genesis = Chain.buildGenesis({
      chainId: 'umbra-start-test',
      timestamp: Date.now(),
      founder: kp.address,
      founderPubKey: rec.publicKey,
      bootstrap: [
        { address: kp.address, pubKey: rec.publicKey, webhost: { endpoint: '127.0.0.1:9', kemPub: rec.kemPublicKey } },
      ],
      sites: ['https://www.wikipedia.org'],
    });
    const helper = mkHelper();
    const a = new AlwaysOn({ file, helper, owner, login, hosts: () => ['seed.example'] });
    const vpn = new VpnController({ helper, owner });
    vpn.platformSupported = () => true;
    const e = new LightEngine(dir, {
      network: { genesis, seeds: ['127.0.0.1:9'], cover: 'off' },
      vpnTidy: 'desktop',
      vpnController: vpn,
      vpnHeld: () => a.holding,
    });
    await e.init();
    await a.start();
    await e.setup('a-passphrase-123');
    assert.ok(vpn.guarded, 'links are asked for one by one from the first on');
    const how = a.handOver();
    assert.deepEqual(how, { killSwitch: true, twoHop: true, threeHop: false, pad: true }); // (strong padding unless chosen off: 1.17.1)
    await e.vpnEnable(how);
    assert.ok(vpn.enabled && vpn.killSwitch && helper.on);
    assert.deepEqual(helper.open, [], 'nothing could get out at any step');
    await vpn.disable();
    assert.ok(!helper.on);
    e.stop();
    // not held: what an earlier run left behind is cleared, as before
    const h2 = mkHelper();
    await h2.handle({ op: 'guard', on: true, owner });
    const v2 = new VpnController({ helper: h2, owner });
    v2.platformSupported = () => true;
    const e2 = new LightEngine(dir, {
      network: { genesis, seeds: ['127.0.0.1:9'], cover: 'off' },
      vpnTidy: 'desktop',
      vpnController: v2,
    });
    await e2.init();
    await e2.unlock('a-passphrase-123');
    await v2.tidying;
    assert.ok(!h2.on);
    e2.stop();
    ok(
      'once the wallet is unlocked the VPN takes over what is held, with the choices of last time, and the firewall is on at every step',
    );
  }
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} start-up checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
