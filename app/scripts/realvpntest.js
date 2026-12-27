'use strict';
/**
 * A webhost's VPN with real WireGuard on both ends (Linux, needs root): nothing here is played by
 * a stand-in. Four computers as network namespaces:
 *
 *   umr-pc2 192.0.3.2 ---- 192.0.3.1  (a second customer, at the same time)
 *   umr-pc  192.0.2.2 ---- 192.0.2.1  umr-srv  198.51.100.1 ---- 198.51.100.10  umr-web
 *
 * The server side is src/vpn/server-keeper.js and server.js as a node runs them, once as root and
 * once as an ordinary user with sudo; the customer's is scripts/vpn-helper.js. What is missing on
 * this machine is installed by the same code that installs it on a webhost.
 *
 *   sudo env "PATH=$PATH" node scripts/realvpntest.js      (UMBRA_REALVPN_REQUIRED=1: no skipping)
 */
const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const readline = require('readline');
const { spawn, execFileSync, spawnSync } = require('child_process');
const wg = require('../src/vpn/wireguard');
const { ServerKeeper, onDisk } = require('../src/vpn/server-keeper');
const { realExec } = require('../src/vpn/server');
const { VpnHelper } = require('./vpn-helper');

const say = (o) => process.stdout.write(JSON.stringify(o) + '\n');
/** A role in one of the computers: answers one line for each line it is sent. */
const serve = (handle) =>
  readline.createInterface({ input: process.stdin }).on('line', async (l) => {
    try {
      say({ ok: true, r: await handle(JSON.parse(l)) });
    } catch (e) {
      say({ ok: false, error: e.message });
    }
  });

const roles = {
  web: () =>
    http.createServer((q, r) => r.end(q.socket.remoteAddress)).listen(80, '198.51.100.10', () => say({ up: true })),
  server: async (dir) => {
    let server = null;
    const log = [];
    const keeper = new ServerKeeper({
      dataDir: dir,
      wanted: () => 51820,
      use: (s) => (server = s),
      log: (k, t) => log.push(`${k}: ${t}`),
    });
    await keeper.start();
    http.createServer((q, r) => r.end('the server itself')).listen(8080);
    say({ up: !!server, log, uid: process.getuid() });
    serve(async (c) => {
      if (c.op === 'add') return server.addPeer(c.sid, c.pub, c.psk, 60_000);
      if (c.op === 'remove') return server.removePeer(c.sid);
      if (c.op === 'stop') return keeper.stop();
      throw new Error('?');
    });
  },
  customer: (dir) => {
    // (its settings in /etc/wireguard, as on a customer's computer: Ubuntu lets wg-quick read no others)
    const h = new VpnHelper({ ...(dir ? { confDir: dir } : {}), platform: 'linux', has: () => false, firewall: false });
    say({ up: true });
    serve(async (c) => {
      if (c.op === 'listen') return void http.createServer((q, r) => r.end('a customer')).listen(8081);
      if (c.op !== 'fetch') return h.handle(c);
      return new Promise((resolve, reject) => {
        const q = http.get(c.url || 'http://198.51.100.10/', { timeout: 6000, agent: false }, (r) => {
          let s = '';
          r.on('data', (d) => (s += d)).on('end', () => resolve(s));
        });
        q.on('timeout', () => q.destroy(new Error('no answer')));
        q.on('error', reject);
      });
    });
  },
};

if (process.argv[2] === 'role') roles[process.argv[3]](process.argv[4]);
else
  main().catch((e) => {
    console.error('FAILED:', e.stack);
    clean();
    process.exit(1);
  });

const NS = ['umr-pc', 'umr-pc2', 'umr-srv', 'umr-web'];
const kids = [];
function clean() {
  for (const k of kids) k.kill('SIGKILL');
  for (const n of NS) spawnSync('ip', ['netns', 'del', n]);
}
function ip(...a) {
  execFileSync('ip', a, { stdio: ['ignore', 'ignore', 'pipe'] });
}
/** Start a role; gives { first, ask }. */
async function start(ns, user, role, dir) {
  const cmd = [process.execPath, __filename, 'role', role, ...(dir ? [dir] : [])];
  const p = spawn(
    'ip',
    ['netns', 'exec', ns, ...(user ? ['sudo', '-u', user, 'env', `PATH=${process.env.PATH}`] : []), ...cmd],
    {
      stdio: ['pipe', 'pipe', 'inherit'],
    },
  );
  kids.push(p);
  const waiting = [];
  const lines = [];
  readline
    .createInterface({ input: p.stdout })
    .on('line', (l) => (waiting.length ? waiting.shift()(JSON.parse(l)) : lines.push(JSON.parse(l))));
  const next = (what) =>
    new Promise((resolve, reject) => {
      if (lines.length) {
        resolve(lines.shift());
        return;
      }
      const t = setTimeout(() => reject(new Error(`${role}: no answer to ${what}`)), 90_000);
      waiting.push((x) => {
        clearTimeout(t);
        resolve(x);
      });
    });
  const first = await next('start');
  return {
    first,
    kill: () => p.kill('SIGKILL'),
    ask: async (c) => {
      p.stdin.write(JSON.stringify(c) + '\n');
      const a = await next(c.op);
      if (!a.ok) throw new Error(`${role} ${c.op}: ${a.error}`);
      return a.r;
    },
  };
}

async function main() {
  const must = !!process.env.UMBRA_REALVPN_REQUIRED;
  if (process.platform !== 'linux' || process.getuid() !== 0) {
    if (must) throw new Error('this test needs Linux and root');
    return console.log('skipped: needs Linux and root');
  }
  let n = 0;
  const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-realvpn-'));
  fs.chmodSync(tmp, 0o755);

  /* what a webhost without WireGuard does first */
  const had = onDisk('wg') && onDisk('wg-quick') && onDisk('iptables');
  if (!had && !must) return console.log('skipped: WireGuard is not installed (UMBRA_REALVPN_REQUIRED=1 installs it)');
  const said = [];
  const inst = new ServerKeeper({
    dataDir: tmp,
    wanted: () => 51820,
    use: () => {},
    log: (k, t) => said.push(t),
    // (installed for real; started below, inside a computer of its own)
    server: /** @type {any} */ ({ up: false, keys: {}, start: async () => {}, stop: async () => {} }),
  });
  await inst.look();
  assert.equal(inst.why, null, inst.why);
  assert.ok(onDisk('wg') && onDisk('wg-quick') && onDisk('iptables'));
  ok(
    had
      ? 'WireGuard is on this machine already: nothing was installed'
      : `WireGuard was missing and was installed: ${said[0]}`,
  );

  if (fs.existsSync('/etc/wireguard/umbra0.conf')) throw new Error('this computer uses the Umbra VPN itself: not here');
  clean();
  for (const x of NS) ip('netns', 'add', x);
  ip('link', 'add', 'umr0', 'netns', 'umr-pc', 'type', 'veth', 'peer', 'name', 'umr1', 'netns', 'umr-srv');
  ip('link', 'add', 'umr2', 'netns', 'umr-srv', 'type', 'veth', 'peer', 'name', 'umr3', 'netns', 'umr-web');
  ip('link', 'add', 'umr4', 'netns', 'umr-pc2', 'type', 'veth', 'peer', 'name', 'umr5', 'netns', 'umr-srv');
  for (const [ns, dev, a] of [
    ['umr-pc2', 'umr4', '192.0.3.2/24'],
    ['umr-srv', 'umr5', '192.0.3.1/24'],
    ['umr-pc', 'umr0', '192.0.2.2/24'],
    ['umr-srv', 'umr1', '192.0.2.1/24'],
    ['umr-srv', 'umr2', '198.51.100.1/24'],
    ['umr-web', 'umr3', '198.51.100.10/24'],
  ]) {
    ip('-n', ns, 'addr', 'add', a, 'dev', dev);
    ip('-n', ns, 'link', 'set', dev, 'up');
    ip('-n', ns, 'link', 'set', 'lo', 'up');
  }
  ip('-n', 'umr-srv', 'route', 'add', 'default', 'via', '198.51.100.10');
  ip('-n', 'umr-pc', 'route', 'add', 'default', 'via', '192.0.2.1'); // (leads nowhere: the server passes on the tunnel's packets only)
  await start('umr-web', null, 'web');

  const user = process.env.SUDO_USER && process.env.SUDO_USER !== 'root' ? process.env.SUDO_USER : null;
  if (!user && must) throw new Error('run this with sudo, so that there is an ordinary user to try too');
  for (const who of user ? [null, user] : [null]) {
    const dir = fs.mkdtempSync(path.join(tmp, 's'));
    if (who) execFileSync('chown', [who, dir]);
    const srv = await start('umr-srv', who, 'server', dir);
    assert.ok(srv.first.up, srv.first.log.join('\n'));
    if (who) assert.notEqual(srv.first.uid, 0);
    const pc = await start('umr-pc', null, 'customer');
    const join = async (sid) => {
      const keys = wg.genKeypair();
      const psk = wg.genKeypair().privateKey;
      const w = await srv.ask({ op: 'add', sid, pub: keys.publicKey, psk });
      return {
        privateKey: keys.privateKey,
        address: w.ip,
        peer: {
          publicKey: w.pub,
          psk,
          endpoint: `192.0.2.1:${w.port}`,
          allowed: wg.allowedExcludingAll(['192.0.2.1']).filter((c) => c !== '::/0'),
        },
      };
    };
    await assert.rejects(pc.ask({ op: 'fetch' }), 'without the tunnel the page cannot be reached');
    const a = await join('a'.repeat(32));
    await pc.ask({ op: 'up', ...a, killSwitch: false });
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    // (the server's own programs: there, and not for customers in the tunnel)
    assert.equal(await pc.ask({ op: 'fetch', url: 'http://192.0.2.1:8080/' }), 'the server itself');
    await assert.rejects(pc.ask({ op: 'fetch', url: 'http://10.77.0.1:8080/' }), /no answer/);
    const b = await join('b'.repeat(32));
    await pc.ask({ op: 'set-peer', ...b });
    // a second customer while the first one's two tunnels (the one before, and the next) are open: all at once
    const c = await join('c'.repeat(32));
    const pc2 = await start('umr-pc2', null, 'customer');
    const in2 = (cmd, args, input) => realExec('ip', ['netns', 'exec', 'umr-pc2', cmd, ...args], input);
    await in2('ip', ['link', 'add', 'umrwg', 'type', 'wireguard']);
    await in2('wg', ['set', 'umrwg', 'private-key', '/dev/stdin'], c.privateKey + '\n');
    await in2(
      'wg',
      [
        'set',
        'umrwg',
        'peer',
        c.peer.publicKey,
        'preshared-key',
        '/dev/stdin',
        'endpoint',
        c.peer.endpoint.replace('.2.1:', '.3.1:'),
        'allowed-ips',
        '0.0.0.0/0',
      ],
      c.peer.psk + '\n',
    );
    await in2('ip', ['addr', 'add', `${c.address}/32`, 'dev', 'umrwg']);
    await in2('ip', ['link', 'set', 'umrwg', 'up', 'mtu', '1420']);
    await in2('ip', ['route', 'add', 'default', 'dev', 'umrwg']);
    assert.equal(new Set([a.address, b.address, c.address]).size, 3, 'each tunnel has an address of its own');
    for (let i = 0; i < 5; i++) {
      const both = await Promise.all([pc.ask({ op: 'fetch' }), pc2.ask({ op: 'fetch' })]);
      assert.deepEqual(
        both.map((x) => x.replace('::ffff:', '')),
        ['198.51.100.1', '198.51.100.1'],
      );
    }
    // (and they do not reach each other)
    await pc.ask({ op: 'listen' });
    await assert.rejects(pc2.ask({ op: 'fetch', url: `http://${b.address}:8081/` }), /no answer/);
    await srv.ask({ op: 'remove', sid: 'c'.repeat(32) });
    await assert.rejects(pc2.ask({ op: 'fetch' }), /no answer/, 'a tunnel that was closed is closed');
    pc2.kill();
    await in2('ip', ['link', 'del', 'umrwg']);
    await srv.ask({ op: 'remove', sid: 'a'.repeat(32) });
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    await pc.ask({ op: 'down', disarm: true });
    pc.kill();
    await srv.ask({ op: 'stop' });
    assert.equal(spawnSync('ip', ['-n', 'umr-srv', 'link', 'show', 'umbra-srv']).status, 1, 'the interface is gone');
    srv.kill();
    ok(
      `the node as ${who ? 'an ordinary user with sudo' : 'root'}: a page came through its tunnel, through the next one with new keys, and nothing of the server itself; two customers at once, neither reaching the other`,
    );
  }
  clean();
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\nAll ${n} checks with real WireGuard passed.`);
  process.exit(0);
}
