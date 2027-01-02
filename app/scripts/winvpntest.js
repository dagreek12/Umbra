'use strict';
/*
 * The Windows VPN helper with real packets (deploy/vpn/windows). For a Windows machine that may
 * be changed, such as a build machine: it needs an administrator and WireGuard for Windows,
 * installs the helper as the app does, blocks the internet for some seconds at a time, and
 * removes everything again.
 *
 *   node scripts/winvpntest.js
 *
 * The "webhosts" are two more WireGuard interfaces on the same machine. They pass nothing on, so
 * what goes into the tunnel gets no answer from the internet: that a tunnel stands is seen by
 * its handshake, and where traffic goes by the routes, the interface's counters and what is refused.
 */
const assert = require('assert');
const dgram = require('dgram');
const dns = require('dns');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { SocketHelper } = require('../src/vpn/controller');
const wg = require('../src/vpn/wireguard');

if (process.platform !== 'win32') {
  console.log('winvpntest: only on Windows; nothing done');
  process.exit(0);
}
const ROOT = path.resolve(__dirname, '..');
const WIN = path.join(ROOT, 'deploy', 'vpn', 'windows');
const WG = path.join(process.env.ProgramFiles, 'WireGuard', 'wireguard.exe');
const PS = ['-NoProfile', '-ExecutionPolicy', 'Bypass'];
// (started from PowerShell 7, Windows PowerShell would look for its modules in the other's folders)
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
const ps = (...a) => execFileSync('powershell.exe', [...PS, ...a], { encoding: 'utf8', timeout: 120_000, env });
const ask = new SocketHelper();
const h = (cmd) => ask.handle(cmd);
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  for (;;) {
    let v = false;
    try {
      v = await fn();
    } catch (_) {
      /* not yet */
    }
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out waiting for: ' + what);
    await sleep(250);
  }
}
/** Whether a TCP connection opens: 'open', 'refused' (at once) or 'silent'. */
const tcp = (host, port, ms = 3000) =>
  new Promise((resolve) => {
    const s = net.connect({ host, port });
    const end = (v) => {
      s.destroy();
      resolve(v);
    };
    s.setTimeout(ms, () => end('silent'));
    s.once('connect', () => end('open'));
    s.once('error', () => end('refused'));
  });
/** A DNS question by UDP straight to a server. */
const udpDns = (server, ms = 2500) =>
  new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    const q = Buffer.concat([
      Buffer.from('12340100000100000000000003', 'hex'),
      Buffer.from('www'),
      Buffer.from([9]),
      Buffer.from('wireguard'),
      Buffer.from([3]),
      Buffer.from('com'),
      Buffer.from('0000010001', 'hex'),
    ]);
    const end = (v) => {
      clearTimeout(t);
      s.close();
      resolve(v);
    };
    const t = setTimeout(() => end(false), ms);
    s.once('message', () => end(true));
    s.once('error', () => end(false));
    s.send(q, 53, server, (e) => e && end(false));
  });
const routeTo = (ip) =>
  ps('-Command', `(Find-NetRoute -RemoteIPAddress ${ip} | Select-Object -First 1).InterfaceAlias`).trim();

/** Connections tried one after another, every 25 ms, for as long as `during` takes; how many opened. */
async function tryAll(host, port, during) {
  const all = [];
  const run = { on: true };
  const loop = (async () => {
    while (run.on) {
      all.push(tcp(host, port, 2500));
      await new Promise((r) => {
        setTimeout(r, 25);
      });
    }
  })();
  await during();
  run.on = false;
  await loop;
  const said = await Promise.all(all);
  return { tried: said.length, open: said.filter((x) => x === 'open').length };
}

/**
 * A program that sends over UDP all the time from one socket that is bound to no address, as a call or a
 * film does: every 10 ms to servers that answer (QUIC: "which versions do you speak", and the time).
 */
class Talker {
  constructor() {
    const quic = Buffer.concat([
      Buffer.from('c01a2a3a4a08', 'hex'),
      Buffer.alloc(8, 1),
      Buffer.from([8]),
      Buffer.alloc(8, 2),
      Buffer.alloc(1180),
    ]);
    const time = Buffer.alloc(48);
    time[0] = 0x1b;
    this.to = [
      ['1.0.0.1', 443, quic],
      ['104.16.132.229', 443, quic],
      ['162.159.200.1', 123, time],
      ['162.159.200.123', 123, time],
    ];
    this.answers = [];
    this.sent = 0;
    this.s = dgram.createSocket('udp4');
    this.s.on('error', () => {});
    this.s.on('message', (_, from) => this.answers.push([Date.now(), `${from.address}:${from.port}`]));
  }
  start() {
    this.timer = setInterval(() => {
      for (const [ip, port, what] of this.to) this.s.send(what, port, ip, () => this.sent++);
    }, 10);
  }
  since(t) {
    return this.answers.filter(([at]) => at >= t);
  }
  stop() {
    clearInterval(this.timer);
    this.s.close();
  }
}

const servers = [];
async function webhost(i) {
  const keys = wg.genKeypair();
  const client = wg.genKeypair();
  const psk = Buffer.alloc(32, 7 + i).toString('base64');
  const name = 'umbratest' + i;
  const file = path.join(os.tmpdir(), name + '.conf');
  const port = 51900 + i;
  fs.writeFileSync(
    file,
    `[Interface]\nPrivateKey = ${keys.privateKey}\nListenPort = ${port}\nAddress = 10.88.${i}.1/32\nTable = off\n\n[Peer]\nPublicKey = ${client.publicKey}\nPresharedKey = ${psk}\nAllowedIPs = 10.77.${i}.2/32\n`,
  );
  execFileSync(WG, ['/installtunnelservice', file], { timeout: 60_000 });
  servers.push({ name, file });
  // (the command returns before the interface is there: it has to listen, on an interface that is up)
  const at = Date.now();
  await waitFor(
    () =>
      new RegExp(`:${port}\\s`).test(execFileSync('netstat.exe', ['-ano', '-p', 'udp'], { encoding: 'utf8' })) &&
      Object.keys(os.networkInterfaces()).includes(name),
    60_000,
    `webhost ${i} to listen`,
  );
  console.log(`    (webhost ${i} was listening ${Date.now() - at} ms after it was started)`);
  return { client, address: `10.77.${i}.2`, peer: { publicKey: keys.publicKey, psk, endpoint: `127.0.0.1:${port}` } };
}

(async () => {
  assert.ok(fs.existsSync(WG), 'WireGuard for Windows is installed');
  const sid = /S-1-5-21(?:-\d+){4}/.exec(
    execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' }),
  )[0];
  const install = () => ps('-File', path.join(WIN, 'install-helper-windows.ps1'), sid);
  const [node, elsewhere] = [(await dns.promises.resolve4('github.com'))[0], '1.1.1.1'];
  try {
    // Windows does not start the helper's program: the reason is said, in the last line, and no service is made
    const block =
      'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\umbra-vpn-helper.exe';
    execFileSync('reg.exe', ['add', block, '/v', 'Debugger', '/d', 'C:\\not-there\\x.exe', '/f']);
    let said = '';
    try {
      install();
    } catch (e) {
      said = String(e.stdout);
    } finally {
      execFileSync('reg.exe', ['delete', block, '/f']);
    }
    assert.match(
      said.trim().split(/\r?\n/).pop(),
      /^The VPN helper could not be installed: .*Protection history \(Windows error 2\)$/,
      said,
    );
    assert.equal(ps('-Command', '@(Get-Service UmbraVpnHelper -ErrorAction SilentlyContinue).Count').trim(), '0');
    ok('a helper that Windows does not start: the installer says why in one line, and leaves no service');

    // a service from before that was switched off and whose program is gone
    ps('-Command', "New-Service UmbraVpnHelper -BinaryPathName 'C:\\old\\x.exe' -StartupType Disabled | Out-Null");
    assert.match(install(), /helper installed/, 'a service from before is repaired');
    assert.match(install(), /helper installed/, 'and installing it once more is no trouble');
    const st = await waitFor(() => h({ op: 'status' }), 20_000, 'the helper to answer');
    assert.deepEqual([st.version, st.up, st.guard.on, st.guard.available, st.wireguard], [8, false, false, true, true]);
    // only administrators may read its folder: the key of the tunnel passes through it
    const acl = ps('-Command', `(Get-Acl "$env:ProgramFiles\\Umbra VPN").Access.IdentityReference.Value -join ','`);
    assert.ok(!/Users|Everyone/i.test(acl), acl);
    ok('installed as the app does it: compiled here, runs as a service, answers the user it was installed for');

    const good = await webhost(1);
    const all = wg.allowedExcludingAll([node]);
    const up = {
      op: 'up',
      privateKey: good.client.privateKey,
      address: good.address,
      dns: '1.1.1.1',
      peer: { ...good.peer, allowed: all },
    };
    for (const bad of [
      { op: 'nonsense' },
      { ...up, privateKey: 'x' },
      { ...up, address: '1.2.3.4" & calc' },
      { ...up, address: '1.2.3.4\n' },
      { ...up, dns: '1.1.1.1.1' },
      { ...up, peer: { ...up.peer, endpoint: '127.0.0.1:99999' } },
      { ...up, peer: { ...up.peer, endpoint: 'host:1' } },
      { ...up, peer: { ...up.peer, allowed: ['10.0.0.0/33'] } },
      { ...up, peer: { ...up.peer, allowed: [] } },
      { ...up, peer: null },
      { op: 'guard', on: true, nodes: ['1.2.3.4'] },
      { op: 'guard', on: true, nodes: 'all' },
      { op: 'guard', on: true, owner: '../x' },
      { op: 'nodes', inbound: [5] },
      { op: 'set-peer', peer: up.peer },
    ])
      await assert.rejects(h(bad), (e) => /invalid|unknown|down/.test(e.message), JSON.stringify(bad));
    const now = await h({ op: 'status' });
    assert.ok(!now.up && !now.guard.on, 'and nothing was changed by any of them');
    ok('15 commands with something wrong in them are refused and change nothing');

    // the kill switch by itself, before any tunnel
    assert.deepEqual([await tcp(node, 443), await tcp(elsewhere, 443)], ['open', 'open'], 'the internet is there');
    const held = net.connect({ host: elsewhere, port: 443 });
    await new Promise((r, j) => {
      held.once('connect', r);
      held.once('error', j);
    });
    let heldEnded = false;
    held.on('error', () => (heldEnded = true));
    held.on('close', () => (heldEnded = true));
    const g = await h({ op: 'guard', on: true, nodes: [`${node}:443`], owner: 'abcdef0123456789' });
    assert.ok(g.guard.on && g.guard.armed);
    assert.equal(await tcp(node, 443), 'open', 'a node, at its port');
    assert.notEqual(await tcp(node, 22), 'open', 'the same address at another port');
    assert.notEqual(await tcp(elsewhere, 443), 'open', 'anywhere else');
    assert.equal(await udpDns('8.8.8.8'), false, 'DNS');
    assert.notEqual(await tcp('8.8.8.8', 53), 'open', 'DNS over TCP');
    assert.notEqual(await tcp('2606:4700:4700::1111', 443), 'open', 'IPv6');
    const here = net.createServer((s) => s.end()).listen(0, '127.0.0.1');
    await new Promise((r) => {
      here.once('listening', r);
    });
    assert.equal(await tcp('127.0.0.1', here.address().port), 'open', 'this computer itself');
    here.close();
    // a connection from before: nothing more goes out on it
    held.write('GET / HTTP/1.1\r\nHost: x\r\n\r\n');
    let answered = false;
    held.once('data', () => (answered = true));
    await sleep(3000);
    assert.ok(!answered, 'a connection that was open before carries nothing');
    held.destroy();
    ok(
      `the kill switch: one node at one port gets through, everything else is stopped, also a connection that was open before (${heldEnded ? 'cut' : 'silent'})`,
    );

    // the service is restarted: the rules stay, and it knows whose they are
    ps('-Command', 'Restart-Service UmbraVpnHelper');
    assert.notEqual(await tcp(elsewhere, 443), 'open');
    const back = await waitFor(() => h({ op: 'status' }), 20_000, 'the helper to be back');
    assert.deepEqual(
      [back.guard.on, back.guard.armed, back.guard.adopted, back.owner, back.guard.nodes],
      [true, true, true, 'abcdef0123456789', 1],
    );
    await h({ op: 'nodes', nodes: [`${elsewhere}:443`] });
    assert.deepEqual([await tcp(elsewhere, 443), (await tcp(node, 443)) !== 'open'], ['open', true]);
    ok(
      'a restarted helper finds the kill switch in the firewall and keeps it; another list of nodes replaces the first',
    );

    // a tunnel
    const u = await h({ ...up, killSwitch: true, nodes: [`${node}:443`] });
    assert.ok(u.guard.on && !u.guard.error, JSON.stringify(u));
    await waitFor(async () => (await h({ op: 'stats' })).handshake > 0, 30_000, 'the first handshake');
    assert.equal(routeTo('1.1.1.1'), 'umbra0');
    assert.equal(routeTo('93.184.215.14'), 'umbra0');
    assert.notEqual(routeTo(node), 'umbra0', 'the node stays outside');
    assert.equal(await tcp(node, 443), 'open', 'and is reached around the tunnel');
    const s0 = (await h({ op: 'stats' })).iface;
    assert.notEqual(await tcp('1.0.0.1', 443, 4000), 'open');
    const s1 = (await h({ op: 'stats' })).iface;
    assert.ok(s1.txBytes > s0.txBytes, `into the tunnel (${s0.txBytes} -> ${s1.txBytes})`);
    ok('a tunnel: the handshake is made, routes lead into it, a node stays outside, other traffic goes in');

    // the next webhost: another key, another address, another DNS server
    const next = await webhost(2);
    const allowed = wg.allowedExcludingAll([node, elsewhere]);
    const began = Date.now();
    await h({
      op: 'set-peer',
      privateKey: next.client.privateKey,
      address: next.address,
      dns: '9.9.9.9',
      peer: { ...next.peer, allowed },
    });
    // (the first peer is gone from the interface: any handshake it shows is with the second. When
    // it was made is told by the second before the change began, which may take some itself)
    const took = Date.now() - began;
    let last = null;
    await waitFor(
      async () => (last = (await h({ op: 'stats' })).handshake) >= Math.floor(began / 1000) - 1,
      30_000,
      'a handshake with the second',
    ).catch((e) => {
      throw new Error(`${e.message} (began ${began}, the change took ${took} ms, last handshake ${last})`);
    });
    console.log(
      `    (the change took ${took} ms; the handshake came ${last - Math.floor(began / 1000)} s after it began)`,
    );
    const addrs = Object.entries(os.networkInterfaces())
      .filter(([k]) => k === 'umbra0')
      .flatMap(([, l]) => l.filter((a) => a.family === 'IPv4').map((a) => a.address));
    assert.deepEqual(addrs, [next.address], 'one address, the new one');
    assert.notEqual(routeTo(elsewhere), 'umbra0', 'an address that was added to those outside');
    assert.equal(routeTo('8.8.8.8'), 'umbra0');
    const servers4 = ps(
      '-Command',
      '(Get-DnsClientServerAddress -InterfaceAlias umbra0 -AddressFamily IPv4).ServerAddresses',
    ).trim();
    assert.equal(servers4, '9.9.9.9');
    ok('the next webhost: the interface stays, with a new key, address, DNS server and routes, and the tunnel stands');

    // how soon a tunnel stands after a move, move by move
    const soon = [];
    for (let i = 0; i < 10; i++) {
      const w = i % 2 ? next : good;
      await h({
        op: 'set-peer',
        privateKey: w.client.privateKey,
        address: w.address,
        peer: { ...w.peer, allowed },
      });
      const at = Date.now();
      await waitFor(
        async () => (await h({ op: 'stats' })).handshake > 0,
        30_000,
        `a handshake after move ${i + 1} (${soon})`,
      );
      soon.push(Date.now() - at);
    }
    console.log(`    (handshakes came ${soon.join(', ')} ms after each move)`);
    assert.ok(Math.max(...soon) < 8000, 'sooner than the app gives a new tunnel up');
    ok('ten moves between the two webhosts: a tunnel stands after each, before the app would give it up');

    // two tunnels taking turns (version 7): the next one as a second WireGuard tunnel, shaken hands with
    // before new connections move to it; the one in use keeps its routes, behind a higher metric
    {
      const st0 = await h({ op: 'status' });
      assert.equal(st0.turns, true);
      const w = st0.address === good.address ? next : good;
      const was = st0.address === good.address ? good : next;
      const t = await h({ op: 'take', privateKey: w.client.privateKey, address: w.address, peer: { ...w.peer, allowed } });
      assert.ok(t.turned && t.shook, JSON.stringify(t));
      assert.ok(Object.keys(os.networkInterfaces()).includes('umbra1'), 'a second interface');
      assert.equal(routeTo('8.8.8.8'), 'umbra1', 'new connections go into the next tunnel');
      const metric = (n) =>
        +ps('-Command', `(Get-NetIPInterface -InterfaceAlias ${n} -AddressFamily IPv4).InterfaceMetric`).trim();
      assert.ok(metric('umbra0') > metric('umbra1'), 'the one before is kept, behind a higher metric');
      const st1 = await h({ op: 'status' });
      assert.ok(st1.address === w.address && st1.old && st1.old.address === was.address, JSON.stringify(st1));
      assert.equal((await h({ op: 'stats' })).ifname, 'umbra1');
      // a word about another tunnel drops nothing; the right one drops the one before
      assert.equal((await h({ op: 'drop', address: w.address, publicKey: w.peer.publicKey })).dropped, false);
      assert.equal((await h({ op: 'drop', address: was.address, publicKey: was.peer.publicKey })).dropped, true);
      assert.equal((await h({ op: 'status' })).old, null);
      // and the turn after that goes back to umbra0
      const t2 = await h({ op: 'take', privateKey: was.client.privateKey, address: was.address, peer: { ...was.peer, allowed } });
      assert.ok(t2.turned && t2.shook, JSON.stringify(t2));
      assert.equal(routeTo('8.8.8.8'), 'umbra0');
      assert.equal((await h({ op: 'drop', address: w.address, publicKey: w.peer.publicKey })).dropped, true);
      console.log(`    (the next tunnel shook hands ${t.shakeMs} and ${t2.shakeMs} ms after it was set up)`);
      ok('two tunnels taking turns: the next one comes up as a second interface and shakes hands before new connections move to it; the one before keeps its routes behind a higher metric until it is dropped by name');
    }

    // three circuits (version 8): circuit 1 on umbra2 and umbra3, with its own share; held nowhere until it has a tunnel
    {
      const metric = (n) =>
        +ps('-Command', `(Get-NetIPInterface -InterfaceAlias ${n} -AddressFamily IPv4).InterfaceMetric`).trim();
      assert.equal((await h({ op: 'status' })).circuits, 3);
      const [c1, c2] = [await webhost(3), await webhost(4)];
      const share = ['8.8.8.0/24'];
      const t = await h({ op: 'take', circuit: 1, privateKey: c1.client.privateKey, address: c1.address, peer: { ...c1.peer, allowed: share } });
      assert.ok(t.shook && !t.turned, JSON.stringify(t));
      assert.equal(routeTo('8.8.8.8'), 'umbra2', 'its share goes into its own tunnel');
      assert.notEqual(routeTo('1.0.0.1'), 'umbra2', 'and nothing else does');
      const t2 = await h({ op: 'take', circuit: 1, privateKey: c2.client.privateKey, address: c2.address, peer: { ...c2.peer, allowed: share } });
      assert.ok(t2.turned && t2.shook, JSON.stringify(t2));
      assert.equal(routeTo('8.8.8.8'), 'umbra3', 'its next tunnel');
      assert.ok(metric('umbra2') > metric('umbra3'), 'the one before behind a higher metric');
      assert.equal((await h({ op: 'drop', circuit: 1, address: c2.address, publicKey: c2.peer.publicKey })).dropped, false);
      assert.equal((await h({ op: 'drop', circuit: 1, address: c1.address, publicKey: c1.peer.publicKey })).dropped, true);
      await h({ op: 'reroute', circuit: 1, allowed: ['9.9.9.0/24'] });
      assert.equal(routeTo('9.9.9.9'), 'umbra3', 'a share anew');
      assert.notEqual(routeTo('8.8.8.8'), 'umbra3', 'what it no longer has goes out of it');
      await h({ op: 'clear-peer', circuit: 1 });
      await assert.rejects(h({ op: 'take', circuit: 7, privateKey: c1.client.privateKey, address: c1.address, peer: c1.peer }), /invalid circuit/);
      // the VPN turned on anew, with the share of circuit 1 held: it leads into umbra2 with no peer, and nothing gets out
      await h({ ...up, peer: { ...good.peer, allowed }, killSwitch: true, nodes: [`${node}:443`], hold: { 1: share } });
      assert.equal(routeTo('8.8.8.8'), 'umbra2', 'held in its interface');
      assert.notEqual(await tcp('8.8.8.8', 443, 4000), 'open', 'where nothing leaves');
      await h({ ...up, peer: { ...good.peer, allowed }, killSwitch: true, nodes: [`${node}:443`] });
      assert.ok(!Object.keys(os.networkInterfaces()).includes('umbra2'), 'gone when the VPN is set up anew');
      await waitFor(async () => (await h({ op: 'stats' })).handshake > 0, 30_000, 'the first circuit again');
      ok('three circuits: a circuit takes turns on its own two interfaces with its own share, cut anew on request, held nowhere until it has a tunnel');
    }

    // the app answers DNS itself, on port 53 of 127.0.0.1 (src/vpn/dns.js)
    {
      const { LocalDns, parseQuery } = require('../src/vpn/dns');
      const names = new LocalDns({
        port: 53,
        viaTunnel: () => true,
        ask: async (q) => {
          const p = parseQuery(q);
          const v4 = p.type === 1;
          const rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7];
          const head = Buffer.from([0, 0, 0x81, 0x80, 0, 1, 0, v4 ? 1 : 0, 0, 0, 0, 0]);
          return Buffer.concat([head, p.raw, Buffer.from(v4 ? rr : [])]);
        },
      });
      await names.start();
      await h({
        op: 'set-peer',
        privateKey: good.client.privateKey,
        address: good.address,
        dns: '127.0.0.1',
        peer: { ...good.peer, allowed },
      });
      const name = `check-${Date.now()}.example`;
      let got = null;
      await waitFor(
        async () =>
          (got = await dns.promises.lookup(name, { family: 4 }).catch((e) => e)) && got.address === '192.0.2.7',
        15_000,
        'a name to be answered by the app',
      ).catch((e) => {
        throw new Error(`${e.message}: ${got && (got.address || got.message)}, ${JSON.stringify(names.info())}`);
      });
      names.stop();
      ok('a name this computer looks up is answered by the app itself, on port 53 of 127.0.0.1');
    }

    // back and forth between the two, as the app does by itself, while connections are tried
    const times = [];
    const moved = await tryAll('1.0.0.1', 443, async () => {
      for (let i = 0; i < 8; i++) {
        const at = Date.now();
        const w = i % 2 ? next : good;
        await h({
          op: 'set-peer',
          privateKey: w.client.privateKey,
          address: w.address,
          dns: i % 2 ? '9.9.9.9' : '1.1.1.1',
          peer: { ...w.peer, allowed },
        });
        times.push(Date.now() - at);
      }
    });
    console.log(`    (each move took ${times.join(', ')} ms)`);
    assert.ok(moved.tried > 20 && moved.open === 0, JSON.stringify(moved));
    ok(
      `moved to the other webhost 8 times: of ${moved.tried} connections tried meanwhile none got out around the tunnel`,
    );

    // the same with a program in the middle of sending over UDP, which Windows asks about only once
    {
      const talker = new Talker();
      await h({ op: 'down', disarm: true });
      talker.start();
      const reached = await waitFor(
        () => new Set(talker.since(0).map(([, a]) => a)).size,
        15_000,
        'any answer over UDP',
      );
      const w0 = {
        privateKey: good.client.privateKey,
        address: good.address,
        dns: '1.1.1.1',
        peer: { ...good.peer, allowed },
      };
      const u2 = await h({ op: 'up', ...w0, killSwitch: true, nodes: [`${node}:443`] });
      assert.ok(u2.guard.on && !u2.guard.error, JSON.stringify(u2.guard));
      await h({ op: 'guard', on: true, nodes: [`${node}:443`] });
      await sleep(500); // (answers that were on their way)
      const got = {};
      const watch = async (what, fn) => {
        const t = Date.now();
        await fn();
        await sleep(700);
        got[what] = talker.since(t).length;
      };
      await watch('tunnel', () => sleep(1000));
      await watch('moves', async () => {
        for (let i = 0; i < 8; i++) {
          const w = i % 2 ? good : next;
          await h({
            op: 'set-peer',
            privateKey: w.client.privateKey,
            address: w.address,
            peer: { ...w.peer, allowed },
          });
        }
      });
      await watch('closed', async () => {
        await h({ op: 'clear-peer' });
        await sleep(3000);
      });
      // (as when somebody turns it off in WireGuard's own window, or its service ends)
      await watch('interface gone', async () => {
        ps('-Command', "Stop-Service -Force -Name 'WireGuardTunnel$umbra0'");
        await sleep(3000);
      });
      await watch('down, the kill switch on', () => h({ op: 'down' }));
      const sent = talker.sent;
      console.log(
        `    (UDP: ${reached} servers answered before; ${sent} packets; answers with the kill switch on: ${JSON.stringify(got)})`,
      );
      assert.deepEqual(Object.values(got).filter(Boolean), [], `out around the tunnel: ${JSON.stringify(got)}`);
      const free = Date.now();
      await h({ op: 'down', disarm: true });
      await waitFor(() => talker.since(free).length, 15_000, 'answers again once the VPN is off');
      talker.stop();
      ok(
        'a program in the middle of sending over UDP: nothing gets around the tunnel while it moves, closes, is stopped by somebody else, or goes down',
      );
      const u3 = await h({ op: 'up', ...w0, killSwitch: true, nodes: [`${node}:443`] });
      assert.ok(u3.guard.on);
    }

    // between tunnels, and off
    await h({ op: 'clear-peer' });
    assert.notEqual(await tcp('1.0.0.1', 443), 'open');
    assert.equal(await tcp(node, 443), 'open');
    const off = await h({ op: 'down', disarm: true });
    assert.ok(!off.guard.on);
    await waitFor(async () => (await tcp('1.0.0.1', 443)) === 'open', 15_000, 'the internet to be back');
    assert.notEqual(routeTo('1.1.1.1'), 'umbra0');
    assert.ok(!Object.keys(os.networkInterfaces()).includes('umbra0'));
    ok('between tunnels nothing but the nodes gets through; turned off, everything is as it was');

    // installed again over the one that runs, as an update does, with the kill switch on; then removed
    await h({ op: 'guard', on: true, nodes: [] });
    assert.match(install(), /helper installed/);
    await waitFor(async () => (await h({ op: 'status' })).guard.armed, 20_000, 'the new helper, with the kill switch');
    // "Reinstall VPN helper": the same, but nothing of the old one stays, a kill switch least of all
    fs.writeFileSync(path.join(process.env.ProgramFiles, 'Umbra VPN', 'left.txt'), 'x');
    assert.match(ps('-File', path.join(WIN, 'install-helper-windows.ps1'), sid, '-Fresh'), /helper installed/);
    await waitFor(async () => (await h({ op: 'status' })).guard.armed === false, 20_000, 'the fresh helper');
    await waitFor(async () => (await tcp('1.0.0.1', 443)) === 'open', 15_000, 'the internet with the fresh helper');
    assert.ok(!fs.existsSync(path.join(process.env.ProgramFiles, 'Umbra VPN', 'left.txt')));
    ok('reinstalled from the VPN page: nothing of the old helper stays, and the internet is free');

    // "Reinstall WireGuard": a program that is gone or was changed is put back, and the person's own tunnels stay
    const redo = () => ps('-File', path.join(WIN, 'reinstall-wireguard-windows.ps1')).trim();
    const wgDir = path.dirname(WG);
    const own = path.join(wgDir, 'Data', 'Configurations', 'mine.conf.dpapi');
    fs.mkdirSync(path.dirname(own), { recursive: true });
    fs.writeFileSync(own, 'a tunnel of their own');
    fs.rmSync(path.join(wgDir, 'wg.exe'));
    console.log('     ' + redo());
    assert.ok(fs.existsSync(path.join(wgDir, 'wg.exe')), 'the missing program is back');
    assert.equal(fs.readFileSync(own, 'utf8'), 'a tunnel of their own');
    fs.writeFileSync(path.join(wgDir, 'wg.exe'), 'something else');
    console.log('     ' + redo());
    assert.ok(fs.statSync(path.join(wgDir, 'wg.exe')).size > 50_000, "the changed program is WireGuard's again");
    assert.equal(fs.readFileSync(own, 'utf8'), 'a tunnel of their own');
    fs.rmSync(own);
    // not installed at all: from wireguard.com, with its signature checked
    ps(
      '-Command',
      "$k = Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall' | Where-Object { $_.GetValue('DisplayName') -eq 'WireGuard' } | Select-Object -First 1; Start-Process msiexec.exe -ArgumentList \"/x $($k.PSChildName) /qn /norestart\" -Wait",
    );
    assert.ok(!fs.existsSync(WG), 'WireGuard is gone');
    assert.match(redo(), /WireGuard was installed\./);
    assert.ok(fs.existsSync(WG) && !fs.existsSync(path.join(process.env.ProgramFiles, 'Umbra VPN Setup')));
    assert.equal((await h({ op: 'status' })).wireguard, true, 'and the helper finds it');
    ok(
      "WireGuard reinstalled from the VPN page: repaired in place with the person's own tunnels kept, or fetched and checked",
    );

    ps('-File', path.join(WIN, 'uninstall-helper-windows.ps1'));
    await waitFor(async () => (await tcp('1.0.0.1', 443)) === 'open', 15_000, 'the internet after removing the helper');
    await assert.rejects(h({ op: 'status' }), /helper-missing/);
    ok('an update over a running helper keeps the kill switch; removing the helper leaves nothing behind');
    console.log(`\nAll ${n} checks of the Windows helper passed.`);
  } finally {
    try {
      ps('-File', path.join(WIN, 'uninstall-helper-windows.ps1'));
    } catch (_) {
      /* gone already */
    }
    for (const s of servers) {
      try {
        execFileSync(WG, ['/uninstalltunnelservice', s.name], { timeout: 60_000 });
        fs.rmSync(s.file, { force: true });
      } catch (_) {
        /* gone already */
      }
    }
  }
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e);
  try {
    console.error(
      ps(
        '-Command',
        "Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 15 | Where-Object { $_.ProviderName -match 'Umbra|NET Runtime|WireGuard' } | Format-List TimeCreated,Message",
      ),
    );
  } catch (_) {
    /* no log */
  }
  process.exit(1);
});
