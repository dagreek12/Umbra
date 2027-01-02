'use strict';
/** "Find the problem" on the VPN page (src/app/doctor.js): what is said of each state, and what its buttons do. */
const assert = require('assert');
const { examine, fix, windowsFacts, otherVpns } = require('../src/app/doctor');
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);

const good = {
  platform: 'win32',
  service: 'running',
  smartAppControl: false,
  helper: true,
  helperVersion: 8,
  wireguard: true,
  enabled: true,
  state: 'waiting',
  error: null,
  twoHop: false,
  killSwitch: true,
  firewall: { on: true },
  holding: false,
  country: null,
  countryHosts: null,
  why: null,
  network: true,
  others: [],
  peers: 8,
  linked: 2,
  hosts: 20,
  clockBehind: false,
  clockAhead: false,
  checkpoint: false,
};
const find = (o) => examine({ ...good, ...o });
const ids = (o) =>
  find(o)
    .map((x) => x.id + (x.fix ? ':' + x.fix.id : ''))
    .join(' ');

(async () => {
  assert.equal(ids({ state: 'connected' }), '');
  assert.equal(ids({ enabled: false, state: 'off', firewall: {} }), 'off:on');
  ok('nothing is wrong: nothing is said, or that the VPN is off');

  const off = { enabled: false, state: 'off', firewall: {} };
  assert.equal(ids({ ...off, helper: false, service: 'none' }), 'helper:helper');
  assert.equal(ids({ ...off, helper: false, service: 'disabled' }), 'helper:helper');
  assert.match(find({ ...off, helper: false, service: 'stopped' })[0].text, /antivirus/);
  assert.equal(ids({ ...off, helper: false, service: 'none', smartAppControl: true }), 'helper');
  assert.equal(ids({ ...off, wireguard: false }), 'wireguard:wireguard');
  assert.equal(ids({ helperVersion: 5, state: 'connected' }), 'old-helper:helper');
  // (Linux: a helper from before two tunnels taking turns works, and a newer one is suggested)
  assert.equal(ids({ helperVersion: 7, state: 'connected', platform: 'linux' }), 'old-helper:helper');
  assert.match(find({ helperVersion: 7, state: 'connected', platform: 'linux' })[0].title, /three circuits/);
  assert.equal(ids({ helperVersion: 7, state: 'connected', platform: 'darwin' }), 'old-helper:helper', 'on a Mac too');
  assert.equal(ids({ helperVersion: 7, state: 'connected' }), 'old-helper:helper', 'and on Windows (version 8: three circuits everywhere)');
  ok('the helper and WireGuard: missing, stopped, old, or blocked by Smart App Control (no button for that)');

  assert.equal(ids({ ...off, firewall: { on: true } }), 'blocked:unblock');
  assert.equal(ids({ ...off, holding: true }), 'blocked:unblock');
  assert.equal(ids({ ...off, network: false, peers: 0 }), 'offline');
  assert.equal(ids({ ...off, peers: 0 }), 'no-nodes:search');
  assert.equal(ids({ ...off, peers: 0, clockBehind: true }), 'clock:clock');
  assert.equal(ids({ ...off, peers: 0, clockBehind: true, platform: 'linux' }), 'clock');
  assert.equal(ids({ ...off, checkpoint: true }), 'checkpoint');
  assert.equal(ids({ ...off, others: ['NordLynx'] }), 'other-vpn');
  ok('the computer: offline, blocked by a kill switch, wrong clock, another VPN, away for too long');

  assert.equal(ids({ twoHop: true }), 'two-hops:one-hop search:search');
  assert.equal(ids({ country: 'DE', countryHosts: 0 }), 'country:any-country search:search');
  assert.equal(ids({ hosts: 0 }), 'no-hosts:search');
  assert.equal(ids({ error: 'umbra0 could not be made' }), 'refused:helper search:search');
  assert.match(find({ error: 'x' })[0].text, /kill switch are off during the repair/);
  assert.match(find({ why: 'they are busy' })[0].text, /^They are busy\. /);
  ok('choices no webhost can meet, and webhosts that gave no tunnel');

  const a = (address, internal = false) => [{ family: 'IPv4', address, internal }];
  assert.deepEqual(
    otherVpns({
      umbra0: a('10.1.0.2'),
      'Wi-Fi': a('192.168.0.2'),
      NordLynx: a('10.5.0.2'),
      tun0: a('10.8.0.2'),
      Ethernet: a('10.0.0.2'),
      wg0: [],
    }),
    ['NordLynx', 'tun0'],
  );
  const say = (state, conf, sac) => (f, args) =>
    Promise.resolve(args[0] === 'qc' ? conf : /sc\.exe$/.test(f) ? state : sac);
  const running =
    'SERVICE_NAME: UmbraVpnHelper\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        STATE              : 4  RUNNING\r\n                                (STOPPABLE)\r\n        WIN32_EXIT_CODE    : 0  (0x0)\r\n';
  const auto = '        TYPE               : 10  WIN32_OWN_PROCESS\r\n        START_TYPE         : 2   AUTO_START\r\n';
  const reg = (x) => `    VerifiedAndReputablePolicyState    REG_DWORD    0x${x}\r\n`;
  assert.deepEqual(await windowsFacts(say(running, auto, reg(1))), { service: 'running', smartAppControl: true });
  assert.deepEqual(await windowsFacts(say(running.replace('4  RUNNING', '1  STOPPED'), auto, reg(2))), {
    service: 'stopped',
    smartAppControl: false,
  });
  assert.equal(
    (
      await windowsFacts(
        say(running.replace('4  RUNNING', '1  STOPPED'), auto.replace('2   AUTO_START', '4   DISABLED'), ''),
      )
    ).service,
    'disabled',
  );
  assert.deepEqual(await windowsFacts(say('[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n', '', '')), {
    service: 'none',
    smartAppControl: false,
  });
  ok('other VPNs, and what Windows says of the service and Smart App Control, are read right');

  if (process.platform === 'win32') {
    const real = await windowsFacts();
    assert.ok(
      ['none', 'stopped', 'disabled', 'running'].includes(real.service) && typeof real.smartAppControl === 'boolean',
    );
    ok(`and on this Windows: helper ${real.service}, Smart App Control ${real.smartAppControl ? 'on' : 'off'}`);
  }

  const engine = (o = {}) => {
    const calls = [];
    const vpn = {
      enabled: true,
      killSwitch: true,
      twoHop: true,
      pad: true,
      fw: { on: false },
      status: { state: 'waiting' },
      ...o,
    };
    return {
      calls,
      vpn,
      vpnDisable: async () => (calls.push('off'), (vpn.enabled = false)),
      vpnEnable: async (c) => {
        calls.push(['on', c.killSwitch, c.twoHop, c.pad].join());
        if (o.broken) throw new Error('helper-missing');
        vpn.enabled = true;
      },
    };
  };
  let e = engine();
  const repair = async (x) => (e.calls.push(x), { said: 'Done.' });
  assert.match((await fix('helper', { engine: e, repair })).said, /on again/);
  assert.deepEqual(e.calls, ['off', 'helper', 'on,true,true,true']);
  e = engine();
  const fails = async () => {
    throw new Error('Windows said no.');
  };
  await assert.rejects(fix('helper', { engine: e, repair: fails }), /^Error: Windows said no\.$/);
  assert.deepEqual(e.calls, ['off', 'on,true,true,true'], 'on again after a repair that failed');
  e = engine({ broken: true });
  await assert.rejects(fix('helper', { engine: e, repair: fails }), /The VPN is off now/);
  e = engine({ enabled: false });
  await fix('wireguard', { engine: e, repair });
  assert.deepEqual(e.calls, ['wireguard'], 'not turned on where it was off');
  ok('a repair gives the VPN back as it was, or says that it is off');
  e = engine({ enabled: false });
  let freed = 0;
  const always = { release: async () => freed++, used: () => {} };
  await fix('unblock', { engine: e, always });
  assert.equal(freed, 1);
  await assert.rejects(fix('unblock', { engine: engine() }), /Turn the VPN off first/);
  await assert.rejects(fix('unblock', { engine: engine({ enabled: false, fw: { on: true } }) }), /still there/);
  await assert.rejects(fix('sac', { engine: e }), /unknown repair/);
  ok('a block is lifted only with the VPN off, and it is said when it stays');
  console.log(`\nAll ${n} checks of "Find the problem" passed.`);
})().catch((err) => {
  console.error('FAILED:', err.stack);
  process.exit(1);
});
