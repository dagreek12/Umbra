'use strict';
/** The keeper of a webhost's VPN (src/vpn/server-keeper.js): what it installs, when, and what it says. */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ServerKeeper } = require('../src/vpn/server-keeper');
const { realExec } = require('../src/vpn/server');

let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-keeper-'));

/** A server with these programs on it; "apt-get install" puts the rest there. */
function box({ programs = ['apt-get', 'ip'], how = 'root', installs = true, other = null, port = 51820, ...o } = {}) {
  const disk = new Set(programs);
  const ran = [];
  const log = [];
  const b = { disk, ran, log, port, used: null };
  b.keeper = new ServerKeeper({
    dataDir: fs.mkdtempSync(path.join(tmp, 'd')),
    wanted: () => b.port,
    use: (s) => (b.used = s),
    log: (k, t) => log.push(`${k}: ${t}`),
    has: (x) => disk.has(x),
    rightsOf: async () => (how ? { how } : { how: null, why: 'this node does not run as root' }),
    exec: async (cmd, args) => {
      const line = [cmd, ...args].join(' ');
      ran.push(line);
      if (/ install /.test(line)) {
        if (!installs) throw new Error('env: E: Unable to locate package wireguard-tools');
        for (const x of ['wg', 'wg-quick', 'iptables', 'ip']) disk.add(x);
      }
      if (/route show default/.test(line)) return 'default via 192.0.2.1 dev eth0';
      if (/show umbra-srv public-key/.test(line)) {
        if (!other) throw new Error('No such device');
        return other + '\n';
      }
      return '';
    },
    ...o,
  });
  return b;
}
const all = ['apt-get', 'wg', 'wg-quick', 'iptables', 'ip'];

(async () => {
  let b = box();
  await b.keeper.look();
  assert.ok(b.used && b.used.up);
  assert.match(
    b.ran.find((x) => / install /.test(x)),
    /NEEDRESTART_SUSPEND=1 apt-get .*install wireguard-tools iptables/,
  );
  assert.ok(b.ran.some((x) => /^ip link set mtu 1420 up dev umbra-srv/.test(x)));
  await b.keeper.stop();
  ok('WireGuard is missing: it is installed, and the VPN starts');

  b = box({ programs: all, how: 'sudo' });
  await b.keeper.look();
  assert.ok(b.used.up && b.ran.every((x) => x.startsWith('sudo -n ')) && !b.ran.some((x) => / install /.test(x)));
  await b.used.addPeer('s', require('../src/vpn/wireguard').genKeypair().publicKey, 'A'.repeat(43) + '=', 1000);
  assert.match(b.ran.at(-1), /^sudo -n .* sh wg set umbra-srv peer /);
  await b.keeper.stop();
  ok('a node that is not root: every command goes through sudo, and nothing is installed that is there');

  b = box({ how: null });
  await b.keeper.look();
  assert.ok(!b.used && !b.ran.length);
  assert.match(b.log[0], /^error: THE VPN OF THIS WEBHOST IS NOT RUNNING.*does not run as root.*sudo apt install/);
  assert.match(b.keeper.info().why, /root/);
  await b.keeper.look();
  assert.equal(b.log.length, 1, 'the next try waits');
  b = box({ installs: false, againMs: 0 });
  await b.keeper.look();
  assert.match(b.log.at(-1), /could not be installed: .*Unable to locate package/);
  b.disk.add('wg').add('wg-quick').add('iptables');
  await b.keeper.look();
  assert.ok(b.used.up && b.keeper.info().why === null);
  await b.keeper.stop();
  b = box({ install: false });
  await b.keeper.look();
  assert.ok(!b.ran.some((x) => / install /.test(x)) && /--no-vpn-install/.test(b.log[0]));
  ok('without the rights, or when it fails: said in the log with what to do, and tried again');

  b = box({ port: null });
  await b.keeper.look();
  assert.ok(!b.ran.length && !b.log.length);
  b.port = 51821;
  await b.keeper.look();
  assert.equal(b.used.port, 51821);
  await b.keeper.stop();
  ok('a node that is no webhost with a VPN is left alone, until it registers as one');

  b = box({ programs: all, other: 'B'.repeat(43) + '=' });
  await b.keeper.look();
  assert.ok(!b.used && !b.ran.some((x) => /link (add|del)/.test(x)));
  assert.match(b.log[0], /another node on this server runs the VPN already/);
  ok('a second node on the same server does not take the first one its VPN');

  if (process.platform === 'linux') {
    assert.equal((await realExec('cat', ['/dev/stdin'], 'key\n')).trim(), 'key');
    await assert.rejects(realExec('false', [], 'key\n'));
    await assert.rejects(realExec('no-such-program-here', [], 'key\n'));
    ok('a program can open what it is given as /dev/stdin, and its failure is seen');
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\nAll ${n} checks of the VPN's keeper passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('FAILED:', e.stack);
  process.exit(1);
});
