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
  web: () => {
    // (an echo for UDP: the steady beat of packets across a change of tunnel)
    const echo = require('dgram').createSocket('udp4');
    echo.on('message', (m, from) => echo.send(m, from.port, from.address));
    echo.bind(9, '198.51.100.10');
    http
      .createServer((q, r) => {
        // a download that takes eight seconds: 1 KB every 50 ms
        if (q.url !== '/slow') return r.end(q.socket.remoteAddress);
        let i = 0;
        const t = setInterval(() => {
          r.write(Buffer.alloc(1024, 120));
          if (++i >= 160) (clearInterval(t), r.end());
        }, 50);
        r.on('close', () => clearInterval(t));
      })
      .listen(80, '198.51.100.10', () => say({ up: true }));
  },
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
    // (a server killed just before may hold the port for a moment: that page is for the first part only)
    http.createServer((q, r) => r.end('the server itself')).on('error', () => {}).listen(8080);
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
    const runs = {};
    serve(async (c) => {
      if (c.op === 'listen') return void http.createServer((q, r) => r.end('a customer')).listen(8081);
      if (c.op === 'stream') {
        // a download in the background: when each piece came, and whether it ended well
        const s = (runs.stream = { at: [], bytes: 0, done: false, error: null });
        http
          .get(c.url, { agent: false }, (r) =>
            r
              .on('data', (d) => (s.at.push(Date.now()), (s.bytes += d.length)))
              .on('end', () => (s.done = true))
              .on('error', (e) => (s.error = e.message)),
          )
          .on('error', (e) => (s.error = e.message));
        return true;
      }
      if (c.op === 'beat') {
        // a UDP packet every c.ms, each answered by the echo: which ones came back
        const b = (runs.beat = { sent: 0, back: new Set(), sock: require('dgram').createSocket('udp4') });
        b.sock.on('message', (m) => b.back.add(m.readUInt32BE(0)));
        b.timer = setInterval(() => {
          const m = Buffer.alloc(8);
          m.writeUInt32BE(b.sent++, 0);
          b.sock.send(m, 9, '198.51.100.10', () => {});
        }, c.ms);
        return true;
      }
      if (c.op === 'beatStop') {
        const b = runs.beat;
        clearInterval(b.timer);
        await new Promise((r) => setTimeout(r, 500));
        b.sock.close();
        const lost = [];
        for (let i = 0; i < b.sent; i++) if (!b.back.has(i)) lost.push(i);
        return { sent: b.sent, lost };
      }
      if (c.op === 'streamInfo') {
        const s = runs.stream;
        let gap = 0;
        for (let i = 1; i < s.at.length; i++) gap = Math.max(gap, s.at[i] - s.at[i - 1]);
        return { bytes: s.bytes, done: s.done, error: s.error, gap };
      }
      if (c.op === 'look') {
        // what went through each interface, and the rules (no keys are printed by either)
        const one = async (ifn) => {
          const o = String(await realExec('wg', ['show', ifn, 'transfer']).catch(() => '')).trim().split(/\s+/);
          return o.length >= 3 ? { rx: +o[1], tx: +o[2] } : null;
        };
        return {
          umbra0: await one('umbra0'),
          umbra1: await one('umbra1'),
          rules: String(await realExec('ip', ['-4', 'rule', 'show'])),
          t0: String(await realExec('ip', ['-4', 'route', 'show', 'table', '51828']).catch(() => '')),
          t1: String(await realExec('ip', ['-4', 'route', 'show', 'table', '51829']).catch(() => '')),
        };
      }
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
  // Two tunnels taking turns (helper version 7): a download that runs across the change goes on in
  // the tunnel it began in, a new connection goes through the next one, and a UDP packet every 20 ms
  // loses nothing at the moment of the change.
  {
    const dir = fs.mkdtempSync(path.join(tmp, 't'));
    const srv = await start('umr-srv', null, 'server', dir);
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
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const a = await join('d'.repeat(32));
    await pc.ask({ op: 'up', ...a, killSwitch: false });
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    await pc.ask({ op: 'stream', url: 'http://198.51.100.10/slow' });
    await pc.ask({ op: 'beat', ms: 20 });
    await sleep(1500);
    const b = await join('e'.repeat(32));
    const began = Date.now();
    const took = await pc.ask({ op: 'take', ...b });
    const tookMs = Date.now() - began;
    assert.ok(took.turned && took.shook, JSON.stringify(took));
    await sleep(500);
    const l1 = await pc.ask({ op: 'look' });
    // (connections go by the mark of the tunnel they began in, each tunnel's routes in a table of its own)
    assert.ok(/fwmark 0x5180\/0xffff lookup 51828/.test(l1.rules) && /fwmark 0x5181\/0xffff lookup 51829/.test(l1.rules), l1.rules);
    assert.ok(/dev umbra0/.test(l1.t0) && /dev umbra1/.test(l1.t1), l1.t0 + l1.t1);
    // a new connection: through the next tunnel
    const rx1 = l1.umbra1.rx;
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    const l2 = await pc.ask({ op: 'look' });
    assert.ok(l2.umbra1.rx > rx1, 'the new connection came through the next tunnel');
    // the download: on to its end, in the tunnel it began in
    await sleep(7000);
    const st = await pc.ask({ op: 'streamInfo' });
    assert.ok(st.done && !st.error && st.bytes === 160 * 1024, JSON.stringify(st));
    assert.ok(st.gap < 600, `the download never stopped for long (${st.gap} ms at most)`);
    const l3 = await pc.ask({ op: 'look' });
    assert.ok(l3.umbra0.rx - l1.umbra0.rx > 100 * 1024, 'it came through the tunnel it began in');
    const beat = await pc.ask({ op: 'beatStop' });
    assert.ok(beat.sent > 300 && beat.lost.length === 0, `UDP across the change: ${JSON.stringify(beat).slice(0, 200)}`);
    // the one before is dropped by name: its rule goes, the next one stays
    assert.equal((await pc.ask({ op: 'drop', address: a.address, publicKey: a.peer.publicKey })).dropped, true);
    const l4 = await pc.ask({ op: 'look' });
    assert.ok(!/dev umbra0/.test(l4.t0), 'its table is empty: ' + l4.t0);
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    // and the turn after that goes back to umbra0
    const c = await join('f'.repeat(32));
    assert.ok((await pc.ask({ op: 'take', ...c })).turned);
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    const l5 = await pc.ask({ op: 'look' });
    assert.ok(/dev umbra0/.test(l5.t0) && /dev umbra1/.test(l5.t1), 'both tables: ' + l5.t0 + l5.t1);
    await pc.ask({ op: 'down', disarm: true });
    assert.equal(spawnSync('ip', ['-n', 'umr-pc', 'link', 'show', 'umbra1']).status, 1, 'the second interface is gone');
    const l6 = await pc.ask({ op: 'look' });
    assert.ok(!/lookup 5182[89]/.test(l6.rules), l6.rules);
    pc.kill();
    await srv.ask({ op: 'stop' });
    srv.kill();
    ok(
      `two tunnels taking turns: the next one shook hands before the move (${took.shakeMs} ms of ${tookMs} ms), a download across the change went on in the tunnel it began in (no pause over ${st.gap} ms), a new connection went through the next one, ${beat.sent} UDP packets every 20 ms lost none, and off leaves nothing behind`,
    );
  }
  // Circuits (1.17.0): three tunnels at once, the internet split between them. The web server's
  // share leads nowhere until its circuit has a tunnel; then the page comes through that circuit.
  {
    const { VpnController } = require('../src/vpn/controller');
    const dir = fs.mkdtempSync(path.join(tmp, 'c'));
    const srv = await start('umr-srv', null, 'server', dir);
    const pc = await start('umr-pc', null, 'customer');
    const v = new VpnController({ helper: { handle: async () => ({}) }, circuits: 3, local: () => false });
    Object.assign(v, { enabled: true, helperCircuits: 3 });
    const full = wg.allowedExcludingAll(['192.0.2.1']).filter((c) => c !== '::/0');
    // (a split that puts the web server's /8 in a circuit after the first: drawn until it does)
    let shares;
    let lane;
    for (;;) {
      shares = [0, 1, 2].map((i) => v._share(full, i));
      lane = shares.findIndex((sh) => sh.includes('198.0.0.0/8'));
      if (lane > 0) break;
      v.shareKey = require('crypto').randomBytes(32);
    }
    const join = async (sid, allowed) => {
      const keys = wg.genKeypair();
      const psk = wg.genKeypair().privateKey;
      const w = await srv.ask({ op: 'add', sid, pub: keys.publicKey, psk });
      return { privateKey: keys.privateKey, address: w.ip, peer: { publicKey: w.pub, psk, endpoint: `192.0.2.1:${w.port}`, allowed } };
    };
    const a = await join('7'.repeat(32), shares[0]);
    const hold = {};
    for (let i = 1; i < 3; i++) hold[i] = shares[i];
    await pc.ask({ op: 'up', ...a, killSwitch: false, hold });
    assert.equal((await pc.ask({ op: 'status' })).circuits, 3);
    await assert.rejects(pc.ask({ op: 'fetch' }), 'its circuit has no tunnel yet: nowhere');
    const b = await join('8'.repeat(32), shares[lane]);
    const took = await pc.ask({ op: 'take', circuit: lane, ...b });
    assert.ok(took.ok && took.shook, JSON.stringify(took));
    assert.equal((await pc.ask({ op: 'fetch' })).replace('::ffff:', ''), '198.51.100.1');
    const l = await pc.ask({ op: 'look' });
    void l;
    // its tunnel gone: nowhere again, and the first circuit still up
    await pc.ask({ op: 'clear-peer', circuit: lane });
    await assert.rejects(pc.ask({ op: 'fetch' }), 'its circuit lost its tunnel: nowhere');
    await pc.ask({ op: 'down', disarm: true });
    assert.equal(spawnSync('ip', ['-n', 'umr-pc', 'link', 'show', 'umbra' + 2 * lane]).status, 1, 'its interface is gone');
    pc.kill();
    await srv.ask({ op: 'stop' });
    srv.kill();
    ok(`circuits: the web server's share (circuit ${lane + 1} of 3) led nowhere until its circuit had a tunnel, then the page came through it; without it, nowhere again; off leaves nothing`);
  }
  clean();
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\nAll ${n} checks with real WireGuard passed.`);
  process.exit(0);
}
