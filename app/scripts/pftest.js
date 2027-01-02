#!/usr/bin/env node
'use strict';
/*
 * The VPN helper's firewall on a real Mac (macOS's pf). Needs root, and blocks this computer's
 * internet for some seconds: made for a build machine.
 *
 *   sudo node scripts/pftest.js            with "brew install wireguard-tools" also the tunnel's part
 *
 * Every check is made by what gets out, not by what the rules say. A process of its own takes
 * the rules away after two minutes, whatever happens to this one.
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const dgram = require('dgram');
const assert = require('assert');
const { spawn, execFileSync } = require('child_process');
const { VpnHelper, ANCHOR } = require('./vpn-helper');
const wg = require('../src/vpn/wireguard');

if (process.platform !== 'darwin') {
  console.log('This test is for macOS: nothing to do here.');
  process.exit(0);
}
if (process.getuid() !== 0) {
  console.error('Run it as root: sudo node scripts/pftest.js');
  process.exit(1);
}
let n = 0;
let asked0 = []; // the DNS servers this Mac had
const seen = []; // the tunnel's interface and routes along the way, for the report
let lastError = ''; // of the last connection that failed, for the report
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sh = (cmd, args) => {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return String(e.stdout || '') + String(e.stderr || '');
  }
};
/** 'open', 'refused' or 'silent' (nothing came back in time). */
const tcp = (host, port, ms = 6000) =>
  new Promise((res) => {
    const s = net.connect({ host, port, family: host.includes(':') ? 6 : 4 });
    const end = (r) => {
      clearTimeout(t);
      s.destroy();
      res(r);
    };
    const t = setTimeout(() => end('silent'), ms);
    s.on('connect', () => end('open'));
    s.on('error', (e) => {
      lastError = `${host}:${port} ${e.code || e.message}`;
      end('refused');
    });
  });
/** Whether a DNS server answers. */
/** A DNS server that knows one address for every name. */
const madeUp = async (q) => {
  const p = require('../src/vpn/dns').parseQuery(q);
  const v4 = p.type === 1;
  const rr = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7];
  return Buffer.concat([
    Buffer.from([0, 0, 0x81, 0x80, 0, 1, 0, v4 ? 1 : 0, 0, 0, 0, 0]),
    p.raw,
    Buffer.from(v4 ? rr : []),
  ]);
};
const dns = (host) =>
  new Promise((res) => {
    const q = Buffer.from('123401000001000000000000076578616d706c6503636f6d0000010001', 'hex');
    const s = dgram.createSocket('udp4');
    const end = (r) => {
      clearTimeout(t);
      try {
        s.close();
      } catch (_) {
        /* closed */
      }
      res(r);
    };
    const t = setTimeout(() => end(false), 3000);
    s.on('message', () => end(true));
    s.on('error', () => end(false));
    s.send(q, 53, host, (e) => e && end(false));
  });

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

(async () => {
  spawn('/bin/sh', ['-c', `sleep 120; /sbin/pfctl -a ${ANCHOR} -F all`], { detached: true, stdio: 'ignore' }).unref();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-pf-'));
  const stateFile = path.join(dir, 'state.json');
  const { LocalDns } = require('../src/vpn/dns');
  const names = new LocalDns({ port: 0, viaTunnel: () => true, ask: madeUp });
  const mk = () => new VpnHelper({ confDir: path.join(dir, 'wg'), stateFile, dnsFile: path.join(dir, 'dns.json') });
  let h = mk();
  const A = '1.1.1.1';
  const B = '8.8.8.8';
  // the system's own DNS servers, service by service: they must be back at the end, and stay
  const services = sh('networksetup', ['-listallnetworkservices'])
    .split('\n')
    .slice(1)
    .map((l) => l.replace(/^\*/, '').trim())
    .filter(Boolean);
  const asks = () => services.map((s) => [s, sh('networksetup', ['-getdnsservers', s]).trim()]);
  asked0 = asks();
  const wasOn = /Status:\s*Enabled/.test(sh('pfctl', ['-si']));
  assert.deepEqual(
    [await tcp(A, 443), await tcp(B, 443), await tcp(A, 80), await dns(B)],
    ['open', 'open', 'open', true],
    'this computer is online',
  );
  try {
    const st = await h.run({ op: 'status' });
    assert.ok(st.guard.available, st.guard.reason);
    // a connection that is there before the kill switch is turned on
    const before = net.connect(80, '1.0.0.1');
    await new Promise((r, j) => {
      before.once('connect', r).once('error', j);
    });
    before.on('error', () => {});
    let heard = 0;
    before.on('data', () => heard++);

    let r = await h.run({ op: 'guard', on: true, owner: 'aabbccdd00112233', nodes: [`${A}:443`] });
    assert.ok(r.guard.on && r.guard.armed);
    before.write('GET / HTTP/1.0\r\n\r\n');
    assert.equal(await tcp(A, 443), 'open', 'an Umbra node is reached');
    assert.equal(await tcp(A, 80), 'refused', 'its other ports are not');
    assert.equal(await tcp(B, 443), 'refused', 'nor is anything else, and that is said at once');
    assert.ok(!(await dns(B)) && !(await dns(A)), 'DNS does not leave');
    assert.notEqual(await tcp('2606:4700:4700::1111', 443, 3000), 'open', 'nor does IPv6');
    assert.equal(heard, 0, 'a connection from before does not go on');
    before.destroy();
    const srv = net.createServer((s) => s.end()).listen(0, '127.0.0.1');
    await new Promise((res) => {
      srv.once('listening', res);
    });
    assert.equal(await tcp('127.0.0.1', srv.address().port), 'open', 'this computer itself');
    srv.close();
    ok(
      'the kill switch before any tunnel: only the Umbra node gets through, by address and port; DNS, IPv6, everything else and a connection from before are stopped',
    );

    await h.run({ op: 'nodes', nodes: [`${B}:443`] });
    assert.deepEqual([await tcp(A, 443), await tcp(B, 443)], ['refused', 'open']);
    ok('another node: the list changes, and only it gets through');

    // someone clears the rules, or turns pf off
    sh('pfctl', ['-a', ANCHOR, '-F', 'all']);
    assert.equal(await tcp(A, 443), 'open');
    r = await h.run({ op: 'status' });
    assert.deepEqual([r.guard.on, r.guard.restored, await tcp(A, 443)], [true, 1, 'refused']);
    sh('pfctl', ['-d']);
    r = await h.run({ op: 'status' });
    assert.deepEqual([r.guard.on, r.guard.restored, await tcp(A, 443)], [true, 2, 'refused']);
    ok('rules taken away, and pf turned off, by someone else: noticed and put back');

    // the helper is killed and starts again
    h = mk();
    await h.adopt();
    r = await h.run({ op: 'status' });
    assert.ok(r.guard.on && r.guard.armed && r.guard.adopted && r.owner === 'aabbccdd00112233');
    assert.deepEqual([await tcp(A, 443), await tcp(B, 443)], ['refused', 'open']);
    ok('a helper that was killed finds its kill switch again');

    if (sh('/bin/sh', ['-c', 'command -v wg-quick && command -v wireguard-go']).trim().split('\n').length === 2) {
      const me = wg.genKeypair();
      const next = wg.genKeypair();
      const peer = () => ({
        publicKey: wg.genKeypair().publicKey,
        psk: wg.genKeypair().publicKey,
        endpoint: '127.0.0.1:40999',
        allowed: wg.allowedExcludingAll([B]),
      });
      r = await h.run({
        op: 'up',
        privateKey: me.privateKey,
        address: '10.77.0.2',
        dns: '1.1.1.1',
        dnsPort: await names.start(),
        peer: peer(),
        killSwitch: true,
      });
      assert.ok(r.guard.on && !r.guard.error, JSON.stringify(r.guard));
      const ifn = h._ifname();
      const inet = () => (sh('ifconfig', [ifn]).match(/inet (\S+)/g) || []).join(',');
      const shown = (what) => sh('wg', ['show', ifn, what]).trim();
      assert.equal(inet(), 'inet 10.77.0.2');
      // (there is no webhost at the other end: what goes into the tunnel stays there)
      assert.equal(await tcp(A, 443, 3000), 'silent', 'into the tunnel, and nowhere else');
      // what programs look up ends at the app's own DNS server, through the helper
      assert.ok(r.ownDns, JSON.stringify(r));
      assert.ok(
        asks().some(([, d]) => d === '127.0.0.1') && fs.existsSync(path.join(dir, 'dns.json')),
        JSON.stringify(asks()),
      );
      const name = `check-${Date.now()}.example`;
      const got = await require('dns').promises.lookup(name, { family: 4 });
      assert.ok(got.address === '192.0.2.7' && names.stats.tunnel > 0, JSON.stringify([got, names.info()]));
      ok('a name this Mac looks up is answered by the app itself, not by a server in the tunnel');
      assert.equal(await tcp(B, 443), 'open', "the node's own link is outside");
      // moved to another webhost again and again, as the app does by itself, while connections are tried
      const moved = await tryAll(A, 443, async () => {
        for (let i = 0; i < 12; i++)
          await h.run({
            op: 'set-peer',
            peer: peer(),
            privateKey: wg.genKeypair().privateKey,
            address: `10.77.1.${i + 2}`,
            dns: '1.1.1.1',
          });
      });
      assert.ok(moved.tried > 20 && moved.open === 0, JSON.stringify(moved));
      ok(
        `moved to another webhost 12 times: of ${moved.tried} connections tried meanwhile none got out around the tunnel`,
      );
      const went = +shown('transfer').split(/\s+/)[2] || 0;
      await h.run({ op: 'clear-peer' });
      assert.notEqual(await tcp(A, 443, 3000), 'open', 'between two tunnels');
      await h.run({ op: 'set-peer', peer: peer(), privateKey: next.privateKey, address: '10.77.0.9', dns: '1.1.1.1' });
      assert.deepEqual(
        [inet(), shown('public-key')],
        ['inet 10.77.0.9', next.publicKey],
        'the next webhost: its address, and a new key',
      );
      seen.push(
        sh('ifconfig', [ifn]),
        sh('route', ['-n', 'get', A]),
        sh('/bin/sh', ['-c', `netstat -rnf inet | grep ${ifn} | head -40`]),
      );
      const via = /interface: (\S+)/.exec(sh('route', ['-n', 'get', A]));
      assert.equal(via && via[1], ifn, 'the routes still lead into the tunnel');
      assert.equal(await tcp(A, 443, 3000), 'silent');
      assert.equal(await tcp(B, 443), 'open');
      // three circuits (helper 8): circuit 1 on utuns of its own, with its own share of the internet
      {
        const C = '9.9.9.9';
        const share = ['9.0.0.0/8'];
        const via = (ip) => (/interface: (\S+)/.exec(sh('route', ['-n', 'get', ip])) || [])[1];
        assert.equal((await h.run({ op: 'status' })).circuits, 3);
        // (for the report: every route command the helper runs here, with what came of it, and the routes of 9/8)
        const exec = h.exec;
        h.exec = async (cmd, args, input) => {
          if (cmd !== 'route') return exec(cmd, args, input);
          try {
            const out = await exec(cmd, args, input);
            seen.push(`${cmd} ${args.join(' ')} -> ok`);
            return out;
          } catch (e) {
            seen.push(`${cmd} ${args.join(' ')} -> ${String(e.message).trim().split('\n')[0]}`);
            throw e;
          }
        };
        const nine = () => seen.push(sh('/bin/sh', ['-c', "netstat -rnf inet | grep -E '^9[ ./]' || true"]));
        const t1 = await h.run({ op: 'take', circuit: 1, privateKey: wg.genKeypair().privateKey, address: '10.78.0.2', peer: { ...peer(), allowed: share } });
        const u2 = h._ifname('umbra2');
        assert.ok(t1.ok && !t1.turned && u2 !== ifn, JSON.stringify(t1));
        nine();
        assert.equal(via(C), u2, 'its share goes into its own utun');
        assert.equal(via(A), ifn, 'the rest into the first circuit');
        assert.equal(await tcp(C, 443, 3000), 'silent', 'the firewall lets it into its tunnel, and nowhere else');
        const old = peer();
        const t2 = await h.run({ op: 'take', circuit: 1, privateKey: wg.genKeypair().privateKey, address: '10.78.0.3', peer: { ...old, allowed: share } });
        const u3 = h._ifname('umbra3');
        assert.ok(t2.turned && u3 !== u2, JSON.stringify(t2));
        nine();
        assert.equal(via(C), u3, 'its next tunnel');
        assert.equal(await tcp(C, 443, 3000), 'silent');
        const first = sh('wg', ['show', u2, 'peers']).trim();
        assert.equal((await h.run({ op: 'drop', circuit: 1, address: '10.78.0.2', publicKey: first })).dropped, true);
        await h.run({ op: 'clear-peer', circuit: 1 });
        assert.notEqual(await tcp(C, 443, 3000), 'open', 'its tunnel gone: nothing of its share gets out');
        assert.equal(await tcp(B, 443), 'open');
        h.exec = exec;
        ok(`three circuits: circuit 1 takes turns on ${u2} and ${u3} with its own share; the kill switch lets each into its tunnel and nothing around it`);
      }
      r = await h.run({ op: 'down' });
      assert.ok(r.guard.on && (await tcp(A, 443)) === 'refused');
      ok(
        `with a tunnel (${ifn}): traffic goes into it and nowhere else, also between tunnels; the next webhost's address and key are taken; the kill switch outlives the interface (${went} bytes sent)`,
      );
      // turned on anew with the share of circuit 1 held: it leads nowhere until that circuit has a tunnel
      r = await h.run({
        op: 'up',
        privateKey: me.privateKey,
        address: '10.77.0.2',
        peer: peer(),
        killSwitch: true,
        hold: { 1: ['9.0.0.0/8'] },
      });
      const held = sh('route', ['-n', 'get', '9.9.9.9']);
      assert.match(held, /BLACKHOLE/, held);
      assert.notEqual(await tcp('9.9.9.9', 443, 3000), 'open');
      r = await h.run({ op: 'down' });
      assert.doesNotMatch(sh('route', ['-n', 'get', '9.9.9.9']).replace(/\n/g, ' '), /BLACKHOLE/, 'and the hold goes with the VPN');
      ok('a circuit not up yet: its share leads nowhere (a blackhole route), and that goes when the VPN does');
    } else console.log('  (wireguard-tools is not installed: the part with a tunnel is left out)');
  } finally {
    await h.run({ op: 'down', disarm: true }).catch((e) => console.error('down:', e.message));
  }
  assert.deepEqual([await tcp(A, 443), await tcp(B, 443), await dns(B)], ['open', 'open', true]);
  assert.ok(!/quick/.test(sh('pfctl', ['-a', ANCHOR, '-sr'])));
  assert.equal(/Status:\s*Enabled/.test(sh('pfctl', ['-si'])), wasOn, 'pf is as it was');
  assert.ok(!fs.existsSync(stateFile));
  ok('turned off: everything as it was');
  // (wg-quick's own way put the tunnel's server back two seconds after the tunnel had ended)
  await new Promise((r) => {
    setTimeout(r, 6000);
  });
  assert.deepEqual(asks(), asked0, 'the DNS servers of before, and they stay');
  const real = async () => (await require('dns').promises.lookup('github.com', { family: 4 })).address;
  assert.ok(net.isIPv4(await real()) && (await real()) !== '192.0.2.7', 'names are found again');
  ok(`the DNS servers of before are back, and stay (${services.length} network services)`);
  // a helper that dies with the tunnel up, and the next one
  if (sh('/bin/sh', ['-c', 'command -v wg-quick && command -v wireguard-go']).trim().split('\n').length === 2) {
    const dead = mk();
    await dead.run({
      op: 'up',
      privateKey: wg.genKeypair().privateKey,
      address: '10.77.0.2',
      dns: '1.1.1.1',
      dnsPort: await names.start(),
      peer: {
        publicKey: wg.genKeypair().publicKey,
        psk: wg.genKeypair().publicKey,
        endpoint: '127.0.0.1:40999',
        allowed: wg.allowedExcludingAll([B]),
      },
    });
    assert.notDeepEqual(asks(), asked0);
    dead._dnsStop(); // (its port goes with it)
    await mk().adopt();
    await new Promise((r) => {
      setTimeout(r, 4000);
    });
    assert.deepEqual(asks(), asked0);
    assert.ok(net.isIPv4(await real()));
    ok('a helper that died with the tunnel up: the next one gives this Mac its DNS servers back');
  }
  fs.rmSync(dir, { recursive: true, force: true });
  console.log(`\nAll ${n} macOS firewall checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  console.error('last connection error:', lastError);
  for (const x of seen) console.error(x);
  console.error(sh('pfctl', ['-a', ANCHOR, '-sr']));
  sh('pfctl', ['-a', ANCHOR, '-F', 'all']);
  // (or the build machine could not even say that this failed)
  for (const [s, d] of asked0) {
    console.error(s, 'had', d, 'and has', sh('networksetup', ['-getdnsservers', s]).trim());
    sh('networksetup', ['-setdnsservers', s, ...(d.includes(' ') ? ['Empty'] : d.split('\n'))]);
  }
  process.exit(1);
});
