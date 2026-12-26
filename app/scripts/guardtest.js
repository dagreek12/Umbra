#!/usr/bin/env node
'use strict';
/**
 * The VPN helper's firewall, with real packets.
 *
 *   sudo node scripts/guardtest.js
 *
 * scripts/vpntest.js checks what the helper asks nft for. This test checks what the kernel
 * then does: it builds a small network out of network namespaces, runs the real helper
 * against the real nft inside one of them, and tries to get packets out.
 *
 *   "pc"         the user's computer: the helper's rules are loaded here
 *   "world"      everything else: the home router, the far end of the tunnel, public sites,
 *                DNS servers, an Umbra node. It writes down every packet that reaches it, and
 *                from which address, so "did it leave around the tunnel" is read off there
 *                and not guessed from an error
 *   "container"  a container on the pc, whose traffic the pc passes on
 *
 * WireGuard itself is not here (it needs a second machine to mean anything): the tunnel is a
 * plain link named umbra0 whose far end, like WireGuard's, takes packets from the tunnel's
 * own address only. The helper's routes, its rules and its commands are the real ones.
 *
 * Needs root, nft, ip (iproute2), unshare and nsenter; says so and passes if they are not
 * there, or fails with UMBRA_GUARD_REQUIRED=1 (CI sets it, so that it cannot be skipped
 * there by accident). Linux only. IPv6 checks run where the kernel has IPv6.
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const dgram = require('dgram');
const assert = require('assert');
const { spawn, execFile, execFileSync } = require('child_process');

const TCP_PORTS = [80, 443, 7447, 53, 853];
const UDP_PORTS = [53, 67, 5353];
const WORLD = ['192.168.50.1', '10.77.0.1', '203.0.113.10', '198.51.100.7', '1.1.1.1', '8.8.8.8'];
const clean = (a) => String(a || '').replace(/^::ffff:/, '');

/* ---------- inside a namespace: the servers of "world" ---------- */
if (process.argv[2] === '--serve') {
  const v6 = process.argv[3] === 'v6';
  const say = (s) => process.stdout.write(s + '\n');
  for (const port of TCP_PORTS)
    net
      .createServer((c) => {
        const line = `tcp ${clean(c.remoteAddress)} ${clean(c.localAddress)}:${port}`;
        say(line);
        c.on('error', () => {});
        c.end(line);
      })
      .listen(port, v6 ? '::' : '0.0.0.0');
  for (const addr of WORLD)
    for (const port of UDP_PORTS) {
      const s = dgram.createSocket('udp4');
      s.on('message', (m, from) => {
        const line = `udp ${from.address} ${addr}:${port}`;
        say(line);
        s.send(line, from.port, from.address);
      });
      s.bind(port, addr);
    }
  setTimeout(() => say('ready'), 300);
  return;
}

/* ---------- inside a namespace: try to reach things ---------- */
if (process.argv[2] === '--probe') {
  const one = (spec) =>
    new Promise((resolve) => {
      const m = /^(tcp|udp):(.+):(\d+)$/.exec(spec);
      const [, proto, host, portStr] = m;
      const port = +portStr;
      const t0 = Date.now();
      const done = (result, said = '') => resolve({ spec, result, said, ms: Date.now() - t0 });
      if (proto === 'tcp') {
        const s = net.connect({ host, port, family: host.includes(':') ? 6 : 4 });
        let said = '';
        s.setTimeout(1500, () => {
          s.destroy();
          done('timeout');
        });
        s.on('data', (d) => (said += d));
        s.on('error', (e) => done(e.code || 'error'));
        s.on('close', (bad) => !bad && done(said ? 'open' : 'closed', said));
      } else {
        const s = dgram.createSocket('udp4');
        const end = (r, said) => {
          try {
            s.close();
          } catch (_) {
            /* closed */
          }
          done(r, said);
        };
        const timer = setTimeout(() => end('timeout'), 1500);
        s.on('error', (e) => {
          clearTimeout(timer);
          end(e.code || 'error');
        });
        s.on('message', (d) => {
          clearTimeout(timer);
          end('open', String(d));
        });
        const send = () =>
          s.send('q', port, host, (e) => {
            if (e) {
              clearTimeout(timer);
              end(e.code || 'error');
            }
          });
        if (port === 67) s.bind(68, send);
        else send();
      }
    });
  (async () => {
    const out = [];
    for (const spec of process.argv.slice(3)) out.push(await one(spec));
    process.stdout.write(JSON.stringify(out));
  })();
  return;
}

/* ---------- the test ---------- */
const required = process.env.UMBRA_GUARD_REQUIRED === '1';
const skip = (why) => {
  console.log(`${required ? 'FAILED' : 'skipped'}: ${why}`);
  process.exit(required ? 1 : 0);
};
if (process.platform !== 'linux') skip('the firewall is for Linux');
if (process.getuid() !== 0) skip('needs root (sudo node scripts/guardtest.js)');
for (const tool of ['nft', 'ip', 'unshare', 'nsenter']) {
  try {
    execFileSync('sh', ['-c', `command -v ${tool}`], { stdio: 'ignore' });
  } catch (_) {
    skip(`needs ${tool}`);
  }
}
const HAS_V6 = fs.existsSync('/proc/sys/net/ipv6');

const { VpnHelper } = require('./vpn-helper');
const wgLib = require('../src/vpn/wireguard');

let passed = 0;
const ok = (m) => {
  passed++;
  console.log('  ✓ ' + m);
};
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
const run = (cmd, args, input) =>
  new Promise((resolve, reject) => {
    const p = execFile(cmd, args, { timeout: 20_000 }, (err, stdout, stderr) =>
      err ? reject(new Error(`${cmd} ${args.join(' ')}: ${String(stderr || err.message).trim()}`)) : resolve(stdout),
    );
    if (input !== undefined) {
      p.stdin.on('error', () => {});
      p.stdin.end(input);
    }
  });

const holders = [];
const cleanup = () => {
  for (const h of holders)
    try {
      h.kill('SIGKILL');
    } catch (_) {
      /* gone */
    }
};
process.on('exit', cleanup);

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-guardtest-'));
  // three network namespaces, each kept alive by a process that only waits
  const ns = async () => {
    const h = spawn('unshare', ['-n', 'sleep', '900'], { stdio: 'ignore' });
    holders.push(h);
    for (let i = 0; i < 50; i++) {
      // (the namespace is there once the holder's is no longer this process's)
      try {
        if (fs.readlinkSync(`/proc/${h.pid}/ns/net`) !== fs.readlinkSync('/proc/self/ns/net')) break;
      } catch (_) {
        /* not started yet */
      }
      await sleep(20);
    }
    const inNs = (cmd, args, input) => run('nsenter', ['-t', String(h.pid), '-n', cmd, ...args], input);
    inNs.pid = h.pid;
    return inNs;
  };
  const pc = await ns();
  const world = await ns();
  const box = await ns();
  const ip = (where, ...args) => where('ip', args);
  /** Load an nft script in a namespace (from a file, as the helper does). */
  const load = async (where, script) => {
    const file = path.join(tmp, 'load.nft');
    fs.writeFileSync(file, script);
    await where('nft', ['-f', file]);
  };

  for (const w of [pc, world, box]) await ip(w, 'link', 'set', 'lo', 'up');
  await ip(pc, 'link', 'add', 'phys0', 'type', 'veth', 'peer', 'name', 'gw0');
  await ip(pc, 'link', 'set', 'gw0', 'netns', String(world.pid));
  await ip(pc, 'link', 'add', 'umbra0', 'type', 'veth', 'peer', 'name', 'tun0');
  await ip(pc, 'link', 'set', 'tun0', 'netns', String(world.pid));
  await ip(pc, 'link', 'add', 'br0', 'type', 'veth', 'peer', 'name', 'eth0');
  await ip(pc, 'link', 'set', 'eth0', 'netns', String(box.pid));
  await ip(pc, 'addr', 'add', '192.168.50.2/24', 'dev', 'phys0');
  await ip(pc, 'link', 'set', 'phys0', 'up');
  await ip(world, 'addr', 'add', '192.168.50.1/24', 'dev', 'gw0');
  await ip(world, 'link', 'set', 'gw0', 'up');
  await ip(pc, 'addr', 'add', '10.77.0.2/32', 'dev', 'umbra0');
  await ip(pc, 'link', 'set', 'umbra0', 'up');
  await ip(world, 'addr', 'add', '10.77.0.1/16', 'dev', 'tun0');
  await ip(world, 'link', 'set', 'tun0', 'up');
  await ip(pc, 'addr', 'add', '172.17.0.1/24', 'dev', 'br0');
  await ip(pc, 'link', 'set', 'br0', 'up');
  await ip(box, 'addr', 'add', '172.17.0.2/24', 'dev', 'eth0');
  await ip(box, 'link', 'set', 'eth0', 'up');
  await ip(box, 'route', 'add', 'default', 'via', '172.17.0.1');
  for (const a of WORLD.slice(2)) await ip(world, 'addr', 'add', `${a}/32`, 'dev', 'lo');
  await ip(pc, 'route', 'add', 'default', 'via', '192.168.50.1');
  await ip(world, 'route', 'add', '10.77.0.2/32', 'dev', 'tun0');
  await ip(world, 'route', 'add', '172.17.0.0/24', 'via', '192.168.50.2');
  await pc('sh', ['-c', 'echo 1 > /proc/sys/net/ipv4/ip_forward']);
  if (HAS_V6) {
    for (const w of [pc, world])
      await w('sh', ['-c', 'for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; do echo 0 > $f; done']);
    await ip(pc, '-6', 'addr', 'add', 'fd00:50::2/64', 'dev', 'phys0', 'nodad');
    await ip(world, '-6', 'addr', 'add', 'fd00:50::1/64', 'dev', 'gw0', 'nodad');
    await ip(world, '-6', 'addr', 'add', '2001:db8::10/128', 'dev', 'lo', 'nodad');
    await ip(pc, '-6', 'addr', 'add', 'fd00:77::2/64', 'dev', 'umbra0', 'nodad');
    await ip(world, '-6', 'addr', 'add', 'fd00:77::1/64', 'dev', 'tun0', 'nodad');
    await ip(pc, '-6', 'route', 'add', 'default', 'via', 'fd00:50::1');
    await ip(world, '-6', 'route', 'add', 'fd00:50::/64', 'dev', 'gw0').catch(() => {});
  }
  // the far end of the tunnel, like WireGuard: only what comes from the tunnel's own address
  await load(
    world,
    'table ip wgcheck {\n  chain in {\n    type filter hook prerouting priority -300;\n    iifname "tun0" ip saddr != 10.77.0.2 drop\n  }\n}\n',
  );

  // "world" writes down everything that reaches it
  const seen = [];
  const srv = spawn(
    'nsenter',
    ['-t', String(world.pid), '-n', process.execPath, __filename, '--serve', HAS_V6 ? 'v6' : 'v4'],
    {
      stdio: ['ignore', 'pipe', 'inherit'],
    },
  );
  holders.push(srv);
  await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('the servers did not start')), 10_000);
    srv.stdout.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        if (line === 'ready') {
          clearTimeout(timer);
          resolve();
        } else seen.push(line);
      }
    });
  });

  // something on the pc that listens on every address it has (as most programs do)
  const listener = spawn(
    'nsenter',
    [
      '-t',
      String(pc.pid),
      '-n',
      process.execPath,
      '-e',
      "require('net').createServer((c) => { c.on('error', () => {}); c.end('pc'); }).listen(9000, '0.0.0.0')",
    ],
    { stdio: 'ignore' },
  );
  holders.push(listener);

  const probe = async (where, ...specs) => {
    const out = JSON.parse(await where(process.execPath, [__filename, '--probe', ...specs]));
    return Object.fromEntries(out.map((r) => [r.spec, r]));
  };
  /**
   * What left the pc around the tunnel since the last call: packets that reached "world" from
   * the pc's own address on the home network (or the container's), other than to the home
   * network itself. Through the tunnel they arrive from the tunnel's address.
   */
  const around = () => {
    const out = seen
      .splice(0)
      .map((l) => {
        const [proto, src, dst] = l.split(' ');
        const [addr, port] = [dst.slice(0, dst.lastIndexOf(':')), +dst.slice(dst.lastIndexOf(':') + 1)];
        return { proto, src, addr, port, line: l };
      })
      .filter((p) => p.src === '192.168.50.2' || p.src === '172.17.0.2' || p.src === 'fd00:50::2');
    return {
      all: out,
      // anything that is not the home network; and DNS, wherever it went
      leaks: out.filter(
        (p) => !(p.addr.startsWith('192.168.50.') || p.addr === 'fd00:50::1') || [53, 853].includes(p.port),
      ),
    };
  };
  const refusedFast = (r, what) =>
    assert.ok(
      ['ECONNREFUSED', 'EPERM', 'EHOSTUNREACH', 'ENETUNREACH', 'EACCES'].includes(r.result) && r.ms < 700,
      `${what || r.spec}: expected to be refused at once, got ${r.result} after ${r.ms} ms`,
    );
  const reached = (r, from, to) => {
    assert.equal(r.result, 'open', `${r.spec}: ${r.result}`);
    if (from) assert.ok(r.said.includes(` ${from} `), `${r.spec}: expected to arrive from ${from}, got "${r.said}"`);
    if (to) assert.ok(r.said.includes(` ${to}:`), `${r.spec}: expected to arrive at ${to}, got "${r.said}"`);
  };

  // the helper, with the real nft and the real ip inside "pc"; wg-quick is replaced by what
  // it does to the routes (the interface is there already)
  const routes = { list: [] };
  const exec = async (cmd, args, input) => {
    if (cmd === 'nft') return pc(cmd, args, input);
    if (cmd === 'ip') {
      // (the helper changing the tunnel's routes in place: remembered, since "down" here has no interface to remove them with)
      const out = await pc(cmd, args, input);
      const i = args.indexOf('route');
      if (i >= 0 && args[i + 1] === 'replace' && !routes.list.includes(args[i + 2])) routes.list.push(args[i + 2]);
      if (i >= 0 && args[i + 1] === 'del') routes.list = routes.list.filter((c) => c !== args[i + 2]);
      return out;
    }
    if (cmd === 'wg') return '';
    if (cmd === 'wg-quick') {
      if (args[0] === 'up') {
        const conf = fs.readFileSync(args[1], 'utf8');
        routes.list = /AllowedIPs = (.*)/
          .exec(conf)[1]
          .split(', ')
          .filter((c) => c !== '::/0');
        for (const c of routes.list) await ip(pc, 'route', 'add', c, 'dev', 'umbra0');
      } else {
        for (const c of routes.list) await ip(pc, 'route', 'del', c).catch(() => {});
        routes.list = [];
      }
      return '';
    }
    throw new Error(`${cmd}: not expected here`);
  };
  const stateFile = path.join(tmp, 'helper.json');
  const mkHelper = () =>
    new VpnHelper({ confDir: path.join(tmp, 'wg'), platform: 'linux', has: () => false, exec, stateFile });
  let helper = mkHelper();
  const key = 'A'.repeat(43) + '=';
  const NODE = '198.51.100.7'; // an Umbra node this "app" is linked to, on port 443
  const upCmd = (extra = {}) => ({
    op: 'up',
    privateKey: key,
    address: '10.77.0.2',
    dns: '1.1.1.1',
    // the routes the app really asks for: everything except the node's address
    peer: { publicKey: key, psk: key, endpoint: '127.0.0.1:40000', allowed: wgLib.allowedExcludingAll([NODE]) },
    nodes: [`${NODE}:443`],
    ...extra,
  });
  const rules = () => pc('nft', ['list', 'ruleset']);

  /* 0. nothing loaded: the network works, and everything goes out directly */
  {
    const r = await probe(pc, 'tcp:203.0.113.10:80', 'udp:192.168.50.1:53', 'tcp:198.51.100.7:443');
    reached(r['tcp:203.0.113.10:80'], '192.168.50.2');
    reached(r['udp:192.168.50.1:53'], '192.168.50.2');
    const b = await probe(box, 'tcp:203.0.113.10:80');
    reached(b['tcp:203.0.113.10:80'], '172.17.0.2');
    assert.equal((await rules()).trim(), '');
    around();
    ok('the test network works: with nothing loaded, the pc and a container on it reach everything directly');
  }

  /* 1. kill switch, before the first tunnel exists */
  {
    const g = await helper.run({ op: 'guard', on: true, owner: 'aabbccdd00112233', nodes: [`${NODE}:443`] });
    assert.ok(g.guard.on && g.guard.armed);
    const r = await probe(
      pc,
      'tcp:203.0.113.10:80',
      'tcp:203.0.113.10:443',
      'udp:8.8.8.8:53',
      'tcp:8.8.8.8:53',
      'udp:192.168.50.1:53',
      'tcp:192.168.50.1:53',
      'tcp:192.168.50.1:853',
      'tcp:192.168.50.1:80',
      'udp:192.168.50.1:5353',
      'udp:192.168.50.1:67',
      `tcp:${NODE}:443`,
      `tcp:${NODE}:7447`,
      `tcp:${NODE}:80`,
    );
    for (const s of ['tcp:203.0.113.10:80', 'tcp:203.0.113.10:443', 'udp:8.8.8.8:53', 'tcp:8.8.8.8:53'])
      refusedFast(r[s], `${s} (public, no tunnel)`);
    for (const s of ['udp:192.168.50.1:53', 'tcp:192.168.50.1:53', 'tcp:192.168.50.1:853'])
      refusedFast(r[s], `${s} (DNS on the home network)`);
    reached(r['tcp:192.168.50.1:80'], '192.168.50.2');
    reached(r['udp:192.168.50.1:5353'], '192.168.50.2');
    reached(r['udp:192.168.50.1:67'], '192.168.50.2');
    reached(r[`tcp:${NODE}:443`], '192.168.50.2');
    refusedFast(r[`tcp:${NODE}:7447`], 'the node on another port');
    refusedFast(r[`tcp:${NODE}:80`], 'the node on another port');
    const b = await probe(box, 'tcp:203.0.113.10:80', 'tcp:192.168.50.1:80', 'tcp:8.8.8.8:53');
    refusedFast(b['tcp:203.0.113.10:80'], 'the container (public)');
    refusedFast(b['tcp:8.8.8.8:53'], 'the container (DNS)');
    reached(b['tcp:192.168.50.1:80'], '172.17.0.2');
    const a = around();
    assert.deepEqual(
      a.leaks.map((p) => p.line),
      [`tcp 192.168.50.2 ${NODE}:443`],
      'only the Umbra node, on its port',
    );
    // the list of nodes changes: what was let through no longer is
    await helper.run({ op: 'nodes', nodes: [`${NODE}:7447`] });
    const r2 = await probe(pc, `tcp:${NODE}:443`, `tcp:${NODE}:7447`);
    refusedFast(r2[`tcp:${NODE}:443`]);
    reached(r2[`tcp:${NODE}:7447`], '192.168.50.2');
    await helper.run({ op: 'nodes', nodes: [`${NODE}:443`] });
    around();
    ok(
      'kill switch before the first tunnel: public addresses and every DNS server are refused at once, for the pc and for a container; the home network works; the Umbra node is reached on its own port and on no other',
    );
  }

  /* 2. the tunnel is up */
  let statsBefore = null;
  {
    const u = await helper.run(upCmd());
    assert.ok(u.guard.on && u.guard.dns === '1.1.1.1' && u.dnsBy === 'firewall', JSON.stringify(u));
    const r = await probe(
      pc,
      'tcp:203.0.113.10:80',
      'udp:8.8.8.8:53',
      'udp:192.168.50.1:53',
      'tcp:192.168.50.1:53',
      'tcp:192.168.50.1:853',
      'tcp:192.168.50.1:80',
      `tcp:${NODE}:443`,
      `tcp:${NODE}:80`,
    );
    reached(r['tcp:203.0.113.10:80'], '10.77.0.2');
    reached(r['udp:8.8.8.8:53'], '10.77.0.2', '8.8.8.8');
    // DNS asked of the home router is answered by the tunnel's DNS server, through the tunnel
    reached(r['udp:192.168.50.1:53'], '10.77.0.2', '1.1.1.1');
    reached(r['tcp:192.168.50.1:53'], '10.77.0.2', '1.1.1.1');
    refusedFast(r['tcp:192.168.50.1:853'], 'DNS over TLS to the home router');
    reached(r['tcp:192.168.50.1:80'], '192.168.50.2');
    // the node is routed around the tunnel: its port is let through there, nothing else is
    reached(r[`tcp:${NODE}:443`], '192.168.50.2');
    refusedFast(r[`tcp:${NODE}:80`], "another port of the node's address");
    const b = await probe(
      box,
      'tcp:203.0.113.10:80',
      'udp:192.168.50.1:53',
      'udp:8.8.8.8:53',
      'tcp:172.17.0.1:9000',
      'tcp:10.77.0.2:9000',
    );
    reached(b['tcp:203.0.113.10:80'], '10.77.0.2');
    reached(b['udp:192.168.50.1:53'], '10.77.0.2', '1.1.1.1');
    reached(b['udp:8.8.8.8:53'], '10.77.0.2');
    // The pc's address inside the tunnel answers through the tunnel only. From its other
    // networks it is silent, where without the rule anything listening on the pc would answer
    // there too (how a tunnel is felt for from outside).
    assert.equal(b['tcp:172.17.0.1:9000'].result, 'open', 'the pc is reached at its own address on that network');
    assert.equal(b['tcp:10.77.0.2:9000'].result, 'timeout', "the tunnel's address from outside the tunnel");
    assert.deepEqual(
      around().leaks.map((p) => p.line),
      [`tcp 192.168.50.2 ${NODE}:443`],
    );
    // what the firewall counted meanwhile (the app's VPN page shows it): packets that were
    // stopped before the tunnel, and what went into the tunnel and came back, by kind
    const st = await helper.run({ op: 'stats' });
    assert.ok(st.version >= 3 && st.up && st.counts, JSON.stringify(st).slice(0, 300));
    assert.ok(
      st.counts.kept.packets >= 5,
      `packets stopped while no tunnel was up were counted (${st.counts.kept.packets})`,
    );
    assert.ok(st.counts.out_tcp.packets > 0 && st.counts.out_tcp.bytes > 0, 'TCP into the tunnel');
    assert.ok(st.counts.out_dns.packets > 0, 'DNS into the tunnel');
    assert.ok(st.counts.in_tcp.packets > 0 && st.counts.in_dns.packets > 0, 'and what came back out of it');
    assert.ok(!JSON.stringify(st).match(/[A-Za-z0-9+/]{43}=/), 'no key in the answer');
    statsBefore = st.counts;
    ok(
      "tunnel up: everything goes through it, a container's traffic too; DNS asked of the home router is answered by the tunnel's DNS server through the tunnel; the Umbra node stays outside on its own port, and another port of its address is refused; the tunnel's own address answers through the tunnel only",
    );
  }

  /* 3. the network pushes its own routes (as a DHCP answer can): narrower than the tunnel's */
  {
    await ip(pc, 'route', 'add', '203.0.113.0/24', 'via', '192.168.50.1');
    await ip(pc, 'route', 'add', '1.1.1.1/32', 'via', '192.168.50.1');
    await ip(pc, 'route', 'add', '8.8.8.8/32', 'via', '192.168.50.1');
    const r = await probe(pc, 'tcp:203.0.113.10:80', 'udp:192.168.50.1:53', 'udp:1.1.1.1:53', 'udp:8.8.8.8:53');
    refusedFast(r['tcp:203.0.113.10:80'], 'a public address routed around the tunnel');
    for (const s of ['udp:192.168.50.1:53', 'udp:1.1.1.1:53', 'udp:8.8.8.8:53'])
      assert.notEqual(r[s].result, 'open', `${s}: DNS must not be answered around the tunnel`);
    const b = await probe(box, 'tcp:203.0.113.10:80');
    refusedFast(b['tcp:203.0.113.10:80'], 'the container');
    assert.deepEqual(around().leaks, [], 'nothing left around the tunnel');
    // (what the same routes do without the firewall: this is the leak it is there for)
    const script = await rules();
    await load(pc, 'table inet umbra_guard\ndelete table inet umbra_guard\n');
    const open = await probe(pc, 'tcp:203.0.113.10:80', 'udp:192.168.50.1:53');
    reached(open['tcp:203.0.113.10:80'], '192.168.50.2');
    reached(open['udp:192.168.50.1:53'], '192.168.50.2', '192.168.50.1');
    assert.equal(around().leaks.length, 2, 'without the rules both leave around the tunnel');
    await load(pc, script);
    for (const c of ['203.0.113.0/24', '1.1.1.1/32', '8.8.8.8/32']) await ip(pc, 'route', 'del', c);
    const again = await probe(pc, 'tcp:203.0.113.10:80');
    reached(again['tcp:203.0.113.10:80'], '10.77.0.2');
    around();
    ok(
      'routes pushed by the network around the tunnel (a public range, the DNS servers): refused, nothing leaves; with the rules taken out, the same routes send the site and the DNS question out in the clear',
    );
  }

  /* 4. IPv6: the tunnel carries none, so none leaves, and it fails at once */
  if (HAS_V6) {
    const r = await probe(pc, 'tcp:2001:db8::10:80', 'tcp:fd00:77::1:80', 'tcp:::1:80', 'tcp:fd00:50::1:80');
    refusedFast(r['tcp:2001:db8::10:80'], 'a public IPv6 address');
    refusedFast(r['tcp:fd00:77::1:80'], 'IPv6 into the tunnel');
    refusedFast(r['tcp:fd00:50::1:80'], 'IPv6 on the home network');
    assert.ok(['ECONNREFUSED'].includes(r['tcp:::1:80'].result), "this computer itself is not the firewall's business");
    assert.deepEqual(around().leaks, []);
    ok(
      'IPv6: refused at once everywhere but on this computer itself, instead of leaving around the tunnel or timing out inside it',
    );
  } else console.log('  - IPv6 checks left out: this kernel has no IPv6');

  /* 5. between tunnels (kill switch): no DNS server to send DNS to */
  {
    await helper.run({ op: 'clear-peer' });
    assert.ok(!(await rules()).includes('dnat'));
    const r = await probe(pc, 'udp:192.168.50.1:53', 'tcp:192.168.50.1:80', `tcp:${NODE}:443`);
    refusedFast(r['udp:192.168.50.1:53']);
    reached(r['tcp:192.168.50.1:80']);
    reached(r[`tcp:${NODE}:443`], '192.168.50.2');
    await helper.run({ op: 'set-peer', peer: upCmd().peer });
    assert.ok((await rules()).includes('dnat ip to 1.1.1.1'));
    reached((await probe(pc, 'udp:192.168.50.1:53'))['udp:192.168.50.1:53'], '10.77.0.2', '1.1.1.1');
    around();
    // the table was written anew twice meanwhile (a new table counts from zero): what the
    // helper says it has counted never goes down, and the DNS that was refused is in it
    const st = await helper.run({ op: 'stats' });
    for (const [name, c] of Object.entries(statsBefore))
      assert.ok(
        st.counts[name].packets >= c.packets && st.counts[name].bytes >= c.bytes,
        `${name} went down across a change of the firewall (${c.packets} -> ${st.counts[name].packets})`,
      );
    assert.ok(st.counts.kept.packets > statsBefore.kept.packets, 'the DNS refused between two tunnels was counted');
    assert.ok(st.counts.out_dns.packets > statsBefore.out_dns.packets, 'and the DNS sent into the next one');
    ok('between tunnels DNS is refused like everything else, and sent into the tunnel again with the next one');
  }

  /* 5b. the app answers DNS itself (src/vpn/dns.js): whoever is asked, the question ends at its port */
  {
    const own = spawn(
      'nsenter',
      [
        '-t',
        String(pc.pid),
        '-n',
        process.execPath,
        '-e',
        "const s = require('dgram').createSocket('udp4'); s.on('message', (m, f) => s.send('own udp', f.port, f.address)); s.bind(5533, '127.0.0.1');" +
          "require('net').createServer((c) => { c.on('error', () => {}); c.end('own tcp'); }).listen(5533, '127.0.0.1')",
      ],
      { stdio: 'ignore' },
    );
    holders.push(own);
    await new Promise((r) => {
      setTimeout(r, 700);
    });
    const r5 = await helper.run({ op: 'set-peer', peer: upCmd().peer, dns: '1.1.1.1', dnsPort: 5533 });
    assert.ok(r5.ownDns, JSON.stringify(r5));
    around();
    const r = await probe(
      pc,
      'udp:192.168.50.1:53',
      'udp:8.8.8.8:53',
      'udp:1.1.1.1:53',
      'tcp:192.168.50.1:53',
      'tcp:8.8.8.8:53',
    );
    for (const [spec, x] of Object.entries(r)) assert.equal(x.said, `own ${spec.slice(0, 3)}`, JSON.stringify(x));
    const out = around();
    assert.ok(!out.all.some((p) => p.port === 53) && !out.leaks.length, JSON.stringify(out.all));
    // a container asks through the tunnel as before
    reached((await probe(box, 'udp:8.8.8.8:53'))['udp:8.8.8.8:53'], '10.77.0.2', '1.1.1.1');
    // and everything else goes into the tunnel
    reached((await probe(pc, `tcp:${WORLD[2]}:443`))[`tcp:${WORLD[2]}:443`], '10.77.0.2');
    around();
    await helper.run({ op: 'set-peer', peer: upCmd().peer, dns: '1.1.1.1' });
    reached((await probe(pc, 'udp:192.168.50.1:53'))['udp:192.168.50.1:53'], '10.77.0.2', '1.1.1.1');
    ok(
      'with the app answering DNS itself, no question of this computer leaves it, by UDP or TCP, whichever server a program asks',
    );
  }

  /* 6. the interface goes down with the kill switch on: still blocked; a restarted helper keeps it so */
  {
    const d = await helper.run({ op: 'down' });
    assert.ok(d.guard.on && d.guard.armed);
    let r = await probe(pc, 'tcp:203.0.113.10:80', 'udp:192.168.50.1:53', `tcp:${NODE}:443`);
    refusedFast(r['tcp:203.0.113.10:80']);
    refusedFast(r['udp:192.168.50.1:53']);
    reached(r[`tcp:${NODE}:443`], '192.168.50.2');
    // (the helper is killed with a tunnel up; the next one starts from what it finds)
    await helper.run(upCmd());
    helper = mkHelper();
    await helper.adopt();
    const st = await helper.run({ op: 'status' });
    assert.ok(st.guard.on && st.guard.armed && st.guard.adopted && !st.up && st.owner === 'aabbccdd00112233');
    assert.deepEqual(routes.list, [], "the dead helper's tunnel was taken down");
    r = await probe(pc, 'tcp:203.0.113.10:80', `tcp:${NODE}:443`);
    refusedFast(r['tcp:203.0.113.10:80'], 'after the helper was restarted');
    reached(r[`tcp:${NODE}:443`], '192.168.50.2');
    assert.deepEqual(
      around().leaks.map((p) => p.line),
      [`tcp 192.168.50.2 ${NODE}:443`, `tcp 192.168.50.2 ${NODE}:443`],
    );
    // the VPN is turned off: everything is as it was before
    await helper.run({ op: 'down', disarm: true });
    assert.equal((await rules()).trim(), '', 'no rule is left');
    reached((await probe(pc, 'tcp:203.0.113.10:80'))['tcp:203.0.113.10:80'], '192.168.50.2');
    assert.ok(!fs.existsSync(stateFile));
    around();
    ok(
      'kill switch with no interface: still blocked; a helper that is killed and started again keeps it blocked; turning the VPN off removes every rule',
    );
  }

  /* 7. without the kill switch the firewall comes and goes with the tunnel */
  {
    await helper.run(upCmd());
    assert.ok(helper.guard.on && !helper.guard.armed);
    reached((await probe(pc, 'tcp:203.0.113.10:80'))['tcp:203.0.113.10:80'], '10.77.0.2');
    // (another tool clears every rule on the system: the helper puts its table back when asked how things stand)
    await pc('nft', ['flush', 'ruleset']);
    assert.equal((await rules()).trim(), '');
    const st = await helper.run({ op: 'status' });
    assert.ok(st.guard.on && st.guard.restored === 1, JSON.stringify(st.guard));
    assert.ok((await rules()).includes('dnat ip to 1.1.1.1'));
    reached((await probe(pc, 'udp:192.168.50.1:53'))['udp:192.168.50.1:53'], '10.77.0.2', '1.1.1.1');
    // (the app adds an address to route around the tunnel: routes and list change in place)
    const more = wgLib.allowedExcludingAll([NODE, '203.0.113.10']);
    await helper.run({
      op: 'set-peer',
      peer: { ...upCmd().peer, allowed: more },
      nodes: [`${NODE}:443`, '203.0.113.10:7447'],
    });
    const r = await probe(pc, 'tcp:203.0.113.10:7447', 'tcp:203.0.113.10:80');
    reached(r['tcp:203.0.113.10:7447'], '192.168.50.2');
    refusedFast(r['tcp:203.0.113.10:80'], "the web server at a node's address");
    await helper.run({ op: 'down' });
    assert.equal((await rules()).trim(), '');
    reached((await probe(pc, 'tcp:203.0.113.10:80'))['tcp:203.0.113.10:80'], '192.168.50.2');
    // (and without the rules the tunnel's address answers from any network: what the rule is for)
    assert.equal((await probe(box, 'tcp:10.77.0.2:9000'))['tcp:10.77.0.2:9000'].result, 'open');
    ok(
      "without the kill switch the firewall comes and goes with the tunnel; rules cleared by another tool are put back; an address routed around the tunnel later is let through on the node's port only",
    );
  }

  cleanup();
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\nAll ${passed} firewall checks passed${HAS_V6 ? '' : ' (IPv6 not checked: none in this kernel)'}.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.message);
  cleanup();
  process.exit(1);
});
