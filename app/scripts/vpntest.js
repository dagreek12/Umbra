#!/usr/bin/env node
'use strict';
/**
 * End-to-end test: the command-line wallet's VPN through webhosts behind Apache2.
 *
 *   UMBRA_TEST_CRYPTO=1 node scripts/vpntest.js
 *
 * Two webhosts each sit behind a TLS front (standing in for Apache2 on 443) and are
 * registered on-chain with wss:// addresses. The real CLI wallet runs as a separate
 * process. WireGuard and routing are replaced by a stand-in helper that records what
 * it would have done (the real one needs root); UDP echo servers stand in for each
 * webhost's WireGuard server so traffic through the tunnel can be checked.
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const tls = require('tls');
const path = require('path');
const dgram = require('dgram');
const assert = require('assert');
const { spawn, execFileSync } = require('child_process');

process.env.UMBRA_INSECURE_TLS = '1'; // self-signed certificate on the stand-in fronts
const ROOT = path.resolve(__dirname, '..');
const C = require('../src/core/crypto');
const { Chain } = require('../src/core/chain');
const { Keystore } = require('../src/core/wallet');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { VpnHelper } = require('./vpn-helper');

const BASE = 29100 + Math.floor(Math.random() * 400);
const PASS = 'vpn test passphrase 1';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const FAST = { blockMs: 800, timeouts: { propose: 1200, prevote: 600, precommit: 600, delta: 300 } };
let passed = 0;
const ok = (m) => {
  passed++;
  console.log('  ✓ ' + m);
};
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await sleep(200);
  }
  throw new Error('timed out waiting for ' + what);
}

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}\n`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-vpntest-'));

  // the root helper runs one command at a time: a "down" sent while an "up" is still
  // working comes after it, so the interface ends down (as the last command asked)
  {
    const slow = [];
    const h = new VpnHelper({
      confDir: path.join(tmp, 'wg-order'),
      exec: async (cmd, args) => {
        slow.push(`${cmd} ${args[0]} start`);
        await sleep(cmd === 'wg-quick' && args[0] === 'up' ? 150 : 10);
        slow.push(`${cmd} ${args[0]} end`);
        return '';
      },
    });
    const key = 'A'.repeat(43) + '=';
    const upCmd = {
      op: 'up',
      privateKey: key,
      address: '10.66.0.2',
      peer: { publicKey: key, psk: key, endpoint: '127.0.0.1:51820' },
    };
    await Promise.all([h.run(upCmd), h.run({ op: 'down' })]);
    assert.deepEqual(slow, ['wg-quick up start', 'wg-quick up end', 'wg-quick down start', 'wg-quick down end']);
    assert.equal(h.state.up, false);
    await assert.rejects(h.run({ ...upCmd, address: '10.66.0.2; rm -rf /' }), /invalid interface settings/);
    ok('the root helper runs commands one at a time and refuses anything that fails its checks');
  }

  // a webhost's VPN gives clients the internet only: not each other, not the server, not its
  // private networks or the cloud metadata service (169.254.169.254)
  {
    const { VpnServer, BLOCKED } = require('../src/vpn/server');
    const vdir = path.join(tmp, 'vpn-srv');
    fs.mkdirSync(vdir);
    const srv = new VpnServer({ dataDir: vdir, egress: 'eth0', exec: async () => '' });
    await srv.start();
    const conf = fs.readFileSync(srv.confFile, 'utf8');
    const up = conf.split('\n').find((l) => l.startsWith('PostUp'));
    const down = conf.split('\n').find((l) => l.startsWith('PostDown'));
    for (const net of BLOCKED) {
      assert.ok(up.includes(`iptables -I FORWARD -i umbra-srv -d ${net} -j DROP`), net);
      assert.ok(down.includes(`iptables -D FORWARD -i umbra-srv -d ${net} -j DROP`), net);
    }
    assert.ok(BLOCKED.includes('169.254.0.0/16') && BLOCKED.includes('10.0.0.0/8'));
    assert.ok(
      up.includes('iptables -I INPUT -i umbra-srv -j DROP') && down.includes('iptables -D INPUT -i umbra-srv -j DROP'),
    );
    await srv.stop();
    ok("a webhost's VPN clients reach the internet only: not each other, the server or its private networks");
  }
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=localhost',
      '-keyout',
      path.join(tmp, 'k.pem'),
      '-out',
      path.join(tmp, 'c.pem'),
    ],
    { stdio: 'ignore' },
  );
  const cert = { key: fs.readFileSync(path.join(tmp, 'k.pem')), cert: fs.readFileSync(path.join(tmp, 'c.pem')) };

  // two webhosts behind "Apache": public wss://localhost:<tls>/assets/<secret> -> ws://127.0.0.1:<ws>/assets/<secret>
  const hosts = [1, 2].map((i) => ({
    i,
    ws: BASE + 60 + i,
    tls: BASE + 80 + i,
    wg: 51830 + i,
    path: '/assets/' + require('crypto').randomBytes(8).toString('hex'),
  }));
  for (const h of hosts) h.url = `wss://localhost:${h.tls}${h.path}`;
  const fronts = hosts.map((h) =>
    tls
      .createServer(cert, (s) => {
        const up = net.connect(h.ws, '127.0.0.1');
        s.pipe(up).pipe(s);
        s.on('error', () => up.destroy());
        up.on('error', () => s.destroy());
      })
      .listen(h.tls, '127.0.0.1'),
  );

  // validators: 0 and 3 plain, 1 and 2 are VPN webhosts reachable only as wss:// on-chain
  const ops = [];
  for (let i = 0; i < 4; i++) {
    const dir = path.join(tmp, 'v' + i);
    const kp = new Keystore(dir).create(PASS);
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json'), 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-vpntest',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost:
        i === 1 || i === 2
          ? { endpoint: hosts[i - 1].url, kemPub: o.kemPub, wg: { port: hosts[i - 1].wg } }
          : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
  });
  const fakeServerExec = async (cmd) => (cmd === 'ip' ? 'default via 192.0.2.1 dev eth0 proto dhcp' : '');
  const nodes = [];
  for (let i = 0; i < 4; i++) {
    const h = hosts[i - 1];
    const extra = h
      ? {
          vpnServer: { enabled: true, port: h.wg },
          ws: { host: '127.0.0.1', port: h.ws, path: h.path },
          publicUrl: h.url,
        }
      : {};
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: FAST.blockMs,
      vpnServerExec: fakeServerExec,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i ? [`127.0.0.1:${BASE}`] : [],
        timeouts: FAST.timeouts,
        blockMs: FAST.blockMs,
        ...extra,
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.chain.height >= 3), 40000, 'the network to make blocks');

  // stand-ins for each webhost's WireGuard server: reply with which host answered
  const echoes = hosts.map((h, k) => {
    const s = dgram.createSocket('udp4');
    s.on('message', (m, r) => s.send(Buffer.concat([Buffer.from('ABC'[k] + ':'), m]), r.port, r.address));
    s.bind(h.wg, '127.0.0.1');
    return s;
  });

  // stand-in for the root VPN helper, on its own socket, recording what it was asked to do
  const calls = [];
  const helper = new VpnHelper({
    confDir: path.join(tmp, 'wg'),
    exec: async (cmd, args) => {
      calls.push([cmd, ...args].join(' '));
      return '';
    },
  });
  const sock = path.join(tmp, 'helper.sock');
  const helperServer = net
    .createServer((c) => {
      let buf = '';
      c.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i);
          buf = buf.slice(i + 1);
          helper.run(JSON.parse(line)).then(
            (r) => c.write(JSON.stringify({ ok: true, ...r }) + '\n'),
            (e) => c.write(JSON.stringify({ ok: false, error: e.message }) + '\n'),
          );
        }
      });
      c.on('error', () => {});
    })
    .listen(sock);
  const conf = () => {
    try {
      return fs.readFileSync(path.join(tmp, 'wg', 'umbra0.conf'), 'utf8');
    } catch (_) {
      return '';
    }
  };

  // the customer: a CLI wallet folder whose only seed is webhost 1's HTTPS entrance
  const cdir = path.join(tmp, 'customer');
  fs.mkdirSync(cdir);
  fs.writeFileSync(path.join(cdir, 'genesis.json'), JSON.stringify(genesis));
  fs.writeFileSync(
    path.join(cdir, 'network.json'),
    JSON.stringify({ mode: 'network', light: true, genesis: 'genesis.json', seeds: [hosts[0].url], lightPollMs: 500 }),
  );
  const env = { ...process.env, UMBRA_PASSPHRASE: PASS, UMBRA_VPN_SOCK: sock, UMBRA_INSECURE_TLS: '1' };
  const cli = (args, opts = {}) => {
    const p = spawn(
      process.execPath,
      [
        path.join(ROOT, 'scripts', 'wallet.js'),
        ...args,
        '--network',
        path.join(cdir, 'network.json'),
        '--data',
        path.join(cdir, 'data'),
      ],
      { env, ...opts },
    );
    p.text = '';
    p.stdout.on('data', (d) => {
      p.text += d;
    });
    p.stderr.on('data', (d) => {
      p.text += d;
    });
    p.done = new Promise((r) => p.on('exit', (code) => r(code)));
    return p;
  };
  const run = async (args) => {
    const p = cli(args);
    const code = await p.done;
    return { code, text: p.text };
  };

  let r = await run(['create']);
  assert.equal(r.code, 0, r.text);
  r = await run(['webhosts', '--json']);
  assert.equal(r.code, 0, r.text);
  const listed = JSON.parse(r.text.trim().split('\n').pop());
  assert.equal(listed.filter((w) => w.vpn && w.disguised).length, 2, r.text);
  ok('"webhosts" lists both Apache2 webhosts as VPN + HTTPS, learned from the chain by proof');

  r = await run(['register-webhost', 'ftp://nope']);
  assert.notEqual(r.code, 0);
  assert.match(r.text, /usage: .*wss:\/\/domain\/secret/);
  r = await run(['vpn', 'on', '--via', 'not an address']);
  assert.notEqual(r.code, 0);
  ok('bad webhost addresses are refused before connecting');

  // 1) vpn on --via webhost 2, while only knowing webhost 1 as a seed
  const vpn = cli(['vpn', 'on', '--kill-switch', '--via', hosts[1].url]);
  await waitFor(() => /VPN: connected via/.test(vpn.text), 60000, 'the CLI VPN to connect\n' + vpn.text);
  assert.match(vpn.text, /Using only the webhost at wss:\/\/localhost/);
  assert.match(vpn.text, /inside HTTPS to 127\.0\.0\.1 \(looks like a website visit\)/);
  const c1 = conf();
  const relay = +/Endpoint = 127\.0\.0\.1:(\d+)/.exec(c1)[1];
  assert.ok(relay > 0, c1);
  assert.match(
    c1,
    /AllowedIPs = 0\.0\.0\.0\/2, 64\.0\.0\.0\/3, 96\.0\.0\.0\/4, 112\.0\.0\.0\/5, 120\.0\.0\.0\/6, 124\.0\.0\.0\/7, 126\.0\.0\.0\/8, 127\.0\.0\.0\/32/,
  );
  ok('CLI "vpn on --via wss://…" opened its tunnel through the chosen Apache2 webhost (WireGuard to a local relay)');

  const client = dgram.createSocket('udp4');
  const got = [];
  client.on('message', (m) => got.push(String(m)));
  await new Promise((res) => client.bind(0, '127.0.0.1', res));
  for (let k = 0; k < 5 && !got.length; k++) {
    client.send(Buffer.from('wg-packet'), relay, '127.0.0.1');
    await sleep(300);
  }
  assert.ok(got.includes('B:wg-packet'), 'expected an answer from webhost 2, got ' + JSON.stringify(got));
  ok('WireGuard packets travel inside the HTTPS link and come back from webhost 2 (the --via choice)');

  vpn.kill('SIGINT');
  await vpn.done;
  assert.ok(
    calls.some((x) => x.startsWith('wg-quick down')),
    calls.join('\n'),
  );
  ok('Ctrl+C turned the system VPN off (wg-quick down)');

  // 2) without --via: find VPN webhosts from their on-chain wss:// address, then switch hosts with the kill switch on
  calls.length = 0;
  const lw = new LightEngine(path.join(cdir, 'data'), {
    network: { genesis, seeds: [hosts[0].url], lightPollMs: 500, meshTickMs: 400 },
    ephemeralNodeKey: true,
    vpnHelper: helper,
  });
  const lwLog = [];
  lw.on('event', (e) =>
    lwLog.push(`${new Date().toISOString().slice(17, 23)} ${e.kind || ''} ${e.text || JSON.stringify(e)}`),
  );
  lw.on('vpn', (v) => lwLog.push('vpn ' + JSON.stringify(v)));
  await lw.init();
  lw.unlock(PASS);
  process.on('exit', (code) => {
    if (!code || !process.env.VPNTEST_DEBUG) return;
    console.log(
      lwLog
        .filter((l) => !l.startsWith('vpn {'))
        .slice(-30)
        .join('\n'),
    );
    console.log(
      'webhosts known:',
      lw.webhosts.size,
      'peers:',
      [...lw.p2p.peers.values()]
        .map(
          (p) =>
            `${(p.wallet || '-').slice(0, 10)} webhost=${lw.webhosts.has(p.wallet)} wg=${!!(lw.webhosts.get(p.wallet) || {}).wg} via=${p.dialAddr || 'in'}`,
        )
        .join(' | '),
    );
    console.log(
      'tunnel:',
      JSON.stringify(
        lw.mesh.tunnel && { ok: lw.mesh.tunnel.ok, host: lw.mesh.tunnel.hostAddr, vpn: lw.mesh.tunnel.vpn },
      ),
      'vpn state:',
      lw.vpn.status.state,
      lw.vpn.status.error || '',
    );
  });
  await waitFor(
    () => lw.webhosts.size === 2 && lw.p2p.peers.size >= 1,
    30000,
    'the light wallet to learn the webhosts',
  );
  lw.vpnEnable({ killSwitch: true });
  await waitFor(
    () => [...lw.p2p.peers.values()].some((p) => p.dialAddr === hosts[1].url),
    30000,
    'the wallet to dial webhost 2 at its on-chain wss:// address',
  );
  ok('with the VPN on, the wallet connects to webhosts at the wss:// address they registered (not only seeds)');

  await waitFor(
    () => lw.mesh.tunnel && lw.mesh.tunnel.ok && lw.vpn.status.state === 'connected',
    30000,
    'a first tunnel',
  );
  const first = lw.mesh.tunnel.hostAddr;
  // end tunnels until one opens through the other webhost
  let switched = false;
  for (let k = 0; k < 12 && !switched; k++) {
    const sid = lw.mesh.tunnel.sid;
    lw.mesh.tunnel.expires = Date.now() - 1;
    await waitFor(() => !lw.mesh.tunnel || lw.mesh.tunnel.sid !== sid, 15000, 'the tunnel to end');
    await waitFor(
      () => lw.mesh.tunnel && lw.mesh.tunnel.sid !== sid && lw.mesh.tunnel.ok && lw.vpn.status.state === 'connected',
      30000,
      'the next tunnel',
    );
    switched = lw.mesh.tunnel.hostAddr !== first;
  }
  assert.ok(switched, 'never switched to the other webhost');
  assert.ok(
    calls.some((x) => x.includes('peer') && x.endsWith('remove')),
    'kill switch should have cleared the peer',
  );
  assert.ok(
    calls.filter((x) => x.startsWith('wg-quick up')).length === 1,
    'the interface should stay up between tunnels:\n' + calls.join('\n'),
  );
  ok(
    'kill switch on: tunnel ended, traffic blocked, then the next tunnel opened through the other Apache2 webhost without the interface going down',
  );
  lw.stop();

  // 3) a staked validator registers as an Apache2 webhost from the CLI
  const reg = spawn(
    process.execPath,
    [
      path.join(ROOT, 'scripts', 'wallet.js'),
      'register-webhost',
      'wss://cdn.example.org/assets/0a1b2c3d',
      '--vpn-port',
      '51820',
      '--network',
      path.join(cdir, 'network.json'),
      '--data',
      ops[3].dir,
    ],
    { env },
  );
  let regText = '';
  reg.stdout.on('data', (d) => {
    regText += d;
  });
  reg.stderr.on('data', (d) => {
    regText += d;
  });
  const regCode = await new Promise((res) => reg.on('exit', res));
  if (regCode !== 0 && process.env.VPNTEST_DEBUG) {
    for (const [k, e] of nodes.entries()) {
      const early = e.chain.early
        ? [...e.chain.early.values()].filter((x) => x.tx.from === ops[3].address).map((x) => x.tx.nonce)
        : [];
      const pool = [...e.chain.mempool.values()]
        .filter((t) => t.from === ops[3].address)
        .map((t) => `${t.type}#${t.nonce}`);
      console.log(
        `node ${k}: height ${e.chain.height}, nonce of v3 ${e.chain.state.nonce(ops[3].address)}, mempool ${pool.join(',') || '-'}, early ${early.join(',') || '-'}, peers ${e.p2p.peers.size}, checking ${e.checking ? e.checking.size : 0}`,
      );
    }
  }
  assert.equal(regCode, 0, regText);
  assert.match(
    regText,
    /Registered as a webhost at wss:\/\/cdn\.example\.org\/assets\/0a1b2c3d \(behind HTTPS\), offering VPN tunnels/,
  );
  const w3 = nodes[0].chain.state.webhosts.get(ops[3].address);
  assert.ok(
    w3 && w3.endpoint === 'wss://cdn.example.org/assets/0a1b2c3d' && w3.wg && w3.wg.port === 51820,
    JSON.stringify(w3),
  );
  ok('"register-webhost wss://… --vpn-port 51820" put an HTTPS entrance with a VPN on-chain');

  for (const e of nodes) e.stop();
  fronts.forEach((f) => f.close());
  echoes.forEach((s) => s.close());
  client.close();
  helperServer.close();
  console.log(`\nAll ${passed} Apache2 VPN checks passed.`);
  setTimeout(() => process.exit(0), 300);
})().catch((e) => {
  console.error('\nFAILED: ' + e.message);
  process.exit(1);
});
