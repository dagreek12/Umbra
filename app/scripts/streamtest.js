#!/usr/bin/env node
'use strict';
/*
 * Routes of their own for browser profiles and single programs (src/network/streams.js, src/app/own-route.js).
 *
 *   node scripts/streamtest.js
 *   UMBRA_FIREFOX=/path/to/firefox xvfb-run -a node scripts/streamtest.js   also with a real Firefox
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const http = require('http');
const assert = require('assert');
const nodeCrypto = require('crypto');
const { spawn } = require('child_process');
const C = require('../src/core/crypto');
const wg = require('../src/vpn/wireguard');
const { Keystore } = require('../src/core/wallet');
const { Chain } = require('../src/core/chain');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { Pipe, Mux, Exit, allowed } = require('../src/network/streams');
const { OwnRoute } = require('../src/app/own-route');
const { ProgramProxy } = require('../src/app/program-proxy');
const { FirefoxProfiles } = require('../src/app/firefox');

const PASS = 'a-passphrase-123';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-stream-'));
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
const listen = (s) =>
  new Promise((r) => {
    s.listen(0, '127.0.0.1', () => r(s.address().port));
  });
const readAll = async (c) => {
  const got = [];
  for await (const d of c) got.push(d);
  return Buffer.concat(got);
};
const sha = (b) => nodeCrypto.createHash('sha256').update(b).digest('hex');

(async () => {
  await C.init();
  /* ---------- the inside of a route ---------- */
  {
    const site = net.createServer({ allowHalfOpen: true }, (s) => {
      const h = nodeCrypto.createHash('sha256');
      s.on('data', (d) => h.update(d));
      s.on('end', () => s.end(Buffer.concat([h.digest(), Buffer.alloc(3e6, 7)])));
      s.on('error', () => {});
    });
    const port = await listen(site);
    for (const loss of [0, 0.1]) {
      const [k1, k2] = [nodeCrypto.randomBytes(32), nodeCrypto.randomBytes(32)];
      const seen = [];
      let a = null;
      let b = null;
      const to = (which) => (pkt) => {
        seen.push(pkt);
        if (Math.random() >= loss) setTimeout(() => which().got(Buffer.from(pkt)), 3);
      };
      const exit = new Exit({ may: () => true, lookup: async () => '127.0.0.1' });
      const mb = new Mux({ write: (d) => b.write(d), onOpen: (c, h, p) => exit.open(c, h, p) });
      const ma = new Mux({ write: (d) => a.write(d) });
      a = new Pipe({ sendKey: Buffer.from(k1), recvKey: Buffer.from(k2), send: to(() => b), onData: (d) => ma.got(d) });
      b = new Pipe({ sendKey: Buffer.from(k2), recvKey: Buffer.from(k1), send: to(() => a), onData: (d) => mb.got(d) });
      const idle = await ma.connect('idle.example', port); // (nobody reads this one: it must hold up nobody)
      idle.end('x');
      await Promise.all(
        [1, 2, 3].map(async () => {
          const c = await ma.connect('site.example', port);
          const data = nodeCrypto.randomBytes(1e6);
          c.end(data);
          const all = await readAll(c);
          assert.ok(all.subarray(0, 32).toString('hex') === sha(data) && all.length === 32 + 3e6);
        }),
      );
      assert.ok(seen.every((p) => p.length <= 1452 && (p.length === 1452 || (p.length - 32) % 16 === 0) && p[0] === 4));
      assert.ok(!Buffer.concat(seen.slice(0, 50)).includes('site.example'));
      // packets that were changed, repeated or made up change nothing
      const before = [b.want, b.seen];
      for (const p of seen.slice(0, 40)) {
        b.got(p);
        const x = Buffer.from(p);
        x.writeBigUInt64LE(b.seen + 5n, 8);
        b.got(x);
      }
      for (let i = 0; i < 2000; i++) b.got(nodeCrypto.randomBytes(1 + Math.floor(Math.random() * 1452)));
      assert.deepEqual([b.want, b.seen], before);
      // nothing the wallet can write makes the webhost's side fail
      for (let i = 0; i < 3000; i++) mb.got(nodeCrypto.randomBytes(Math.floor(Math.random() * 60)));
      a.close();
      b.close();
      ma.close();
      mb.close();
    }
    site.close();
    for (const ip of [
      '127.0.0.1',
      '10.1.2.3',
      '192.168.1.1',
      '172.20.0.1',
      '169.254.169.254',
      '100.64.0.1',
      '0.0.0.0',
      '224.0.0.1',
      '255.255.255.255',
      '::1',
      'x',
    ])
      assert.equal(allowed(ip, []), false, ip);
    assert.ok(allowed('1.1.1.1', []) && !allowed('1.1.1.1', ['1.1.1.1']), 'never itself');
    ok(
      'the inside: everything arrives in order with one packet in ten lost, one connection nobody reads holds up no other; changed, repeated and made-up packets count for nothing; outside every packet is WireGuard’s in form; a webhost connects to no private network and not to itself',
    );
  }

  /* ---------- a network ---------- */
  const base = 31_900 + Math.floor(Math.random() * 300);
  const N = 5;
  const ops = Array.from({ length: N }, (_, i) => {
    const dir = path.join(root, 'n' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-stream-test',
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
      vpnServerExec: async () => '',
      network: {
        genesis,
        port: base + i,
        host: '127.0.0.1',
        region: ['DE', 'NL', 'FR', 'SE', 'CH'][i],
        seeds: Array.from({ length: i }, (_, k) => `127.0.0.1:${base + k}`),
        timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 },
        blockMs: 500,
        cover: 'off',
        routeSameHost: true,
        // (the second one is not told to serve the VPN: it is registered for it, src/vpn/server-keeper.js)
        ...(i === 1 ? { vpnAuto: true } : { vpnServer: { enabled: true, port: 51820, egress: 'lo' } }),
        ...(i === 4 ? { ownRoutes: false } : {}),
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= N - 1 && e.chain.height >= 2), 60_000, 'the nodes');
  await waitFor(
    () => nodes.slice(0, 4).every((e) => e.mesh.exitFor && e.vpnServer && e.vpnServer.up),
    10_000,
    'their VPN servers',
  );
  assert.equal(nodes[4].mesh.exitFor, null, '"ownRoutes": false');
  const asked = nodes.map(() => []); // names each webhost looked up
  nodes.slice(0, 4).forEach((e, i) =>
    Object.assign(e.mesh.exitFor, {
      never: () => [], // (here every address is this computer's)
      may: (ip) => ip === '127.0.0.1',
      lookup: async (name) => {
        asked[i].push(name);
        if (name.endsWith('.example')) return '127.0.0.1';
        throw new Error('no such name');
      },
    }),
  );
  const heard = nodes.map(() => []); // everything each node was sent in words
  nodes.forEach((e, i) => e.p2p.prependListener('direct', (t, d, p) => heard[i].push([t, JSON.stringify(d), p.id])));
  const lw = new LightEngine(path.join(root, 'light'), {
    network: {
      genesis,
      seeds: ops.map((_, i) => `127.0.0.1:${base + i}`),
      lightPollMs: 200,
      learnMs: 200,
      routeSameHost: true,
    },
  });
  await lw.init();
  await lw.setup(PASS);
  await waitFor(
    () => lw.webhosts.size === N && ops.slice(0, 4).every((o) => lw.route.streams(o.address)),
    40_000,
    'who opens connections',
  );
  assert.ok(!lw.route.streams(ops[4].address));
  const site = http.createServer((q, r) => {
    let k = 0;
    q.on('data', (d) => (k += d.length));
    q.on('end', () => r.end(q.url === '/big' ? Buffer.alloc(5e6, 1) : `${q.headers.host} got ${k}`));
  });
  const port = await listen(site);
  const used = new Set();
  const routes = [1, 2, 3].map(() => new OwnRoute({ mesh: () => lw.mesh, used, blocked: (x) => x === 'ads.example' }));
  const get = async (r, host, url = '/', body = '') => {
    const c = await r.connect(host, port);
    c.end(`POST ${url} HTTP/1.0\r\nHost: ${host}\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
    return (await readAll(c)).toString('latin1');
  };
  {
    const said = await Promise.all(routes.map((r, i) => get(r, `r${i}.example`, '/', 'x'.repeat(100_000))));
    said.forEach((x, i) => assert.ok(x.endsWith(`r${i}.example got 100000`), x.slice(-60)));
    assert.equal(new Set(routes.map((r) => r.end)).size, 3, 'three routes, three ends');
    routes.forEach((r, i) => {
      const end = ops.findIndex((o) => o.address === r.end);
      assert.ok(asked[end].includes(`r${i}.example`) && end !== 4);
      asked.forEach((l, k) => k === end || assert.ok(!l.includes(`r${i}.example`), 'no other webhost knows the name'));
      assert.equal(r.region, ['DE', 'NL', 'FR', 'SE', 'CH'][end]);
      const entry = nodes.findIndex((e) => e.p2p.id === r.now.peerId);
      assert.ok(entry >= 0 && entry !== end);
      // the end is told nothing that names the wallet or its link
      assert.ok(
        !heard[end].some(([t, d]) => /^hop/.test(t) && (d.includes(lw.p2p.id) || d.includes(lw.wallet.address))),
      );
    });
    const t = Date.now();
    const big = await get(routes[0], 'r0.example', '/big');
    assert.ok(big.length > 5e6);
    const took = Date.now() - t;
    await assert.rejects(get(routes[0], 'ads.example'), /blocked/);
    await assert.rejects(get(routes[0], 'nowhere.test'), (e) => e.reply === 4);
    const c25 = routes[0].connect('r0.example', 25);
    await assert.rejects(c25, (e) => e.reply === 2, 'no mail');
    assert.equal(
      nodes.reduce((a, e) => a + (e.mesh.stats.vpnSessions || 0), 0),
      0,
      'without the VPN',
    );
    ok(
      `on a network: three routes at once end at three webhosts; only the end knows a site's name, only the first webhost the wallet; 5 MB in ${took} ms; blocked names, mail and unknown names are refused`,
    );
  }
  {
    // a route is renewed: new connections on another tunnel, the open one goes on
    const r = routes[1];
    const first = r.now;
    const slow = await r.connect('r1.example', port);
    first.renew = 0;
    await get(r, 'r1.example');
    await waitFor(() => r.now && r.now !== first, 15_000, 'the next tunnel');
    slow.end('GET /big HTTP/1.0\r\n\r\n');
    assert.ok((await readAll(slow)).length > 5e6, 'the one that was open');
    await waitFor(() => !lw.mesh.routes.has(first.sid), 10_000, 'the first tunnel to end');
    // its first webhost disappears in the middle: the next connection finds another way
    const dead = r.now;
    const cut = await r.connect('r1.example', port);
    for (const p of lw.p2p.peers.values()) if (p.id === dead.peerId) p.close('test');
    await waitFor(() => cut.destroyed, 5000, 'the open connection to end');
    // (and it is back at once: the webhosts are to let go of what the lost link carried all the same)
    lw.p2p.dial(`127.0.0.1:${base + nodes.findIndex((e) => e.p2p.id === dead.peerId)}`);
    const end = nodes.find((e) => e.wallet.address === dead.exit.address);
    await waitFor(() => !end.mesh.hosting.has(dead.exit.sid), 2000, 'the second webhost to let go');
    assert.ok((await get(r, 'r1.example')).includes('r1.example'));
    ok(
      'a route changes tunnels for new connections and leaves the open ones; when a webhost is gone, the next connection finds another way',
    );
  }
  {
    // a first webhost that sends an opening again, with the packets it saw: the second one draws
    // other keys, does nothing of what was asked for, and no two packets are sealed alike
    const r = new OwnRoute({ mesh: () => lw.mesh, used });
    await get(r, 'once.example');
    const entry = nodes.find((e) => e.p2p.id === r.now.peerId);
    const end = nodes.find((e) => e.wallet.address === r.end);
    const link = [...end.p2p.peers.values()].find((p) => p.id === entry.p2p.id);
    const opening = heard[nodes.indexOf(end)].filter(([t, d]) => t === 'hop-open' && d.includes(r.now.exit.sid)).at(-1);
    const seen = [];
    const old = end.mesh._binary.bind(end.mesh);
    end.mesh._binary = (p, b) => {
      if (b.toString('hex', 1, 17) === r.now?.exit.sid) seen.push(Buffer.from(b));
      return old(p, b);
    };
    await get(r, 'once.example', '/', 'pay=1');
    const sid = r.now.exit.sid;
    const first = end.mesh.hosting.get(sid);
    const key = Buffer.from(first.pipe.sendKey);
    const asks = () => asked[nodes.indexOf(end)].filter((x) => x === 'once.example').length;
    const before = asks();
    end.mesh._closeHosted(sid, first);
    await end.mesh._hopServe(JSON.parse(opening[1]), link);
    const again = end.mesh.hosting.get(sid);
    assert.ok(again && again.pipe && !again.pipe.sendKey.equals(key), 'other keys');
    assert.ok(seen.length > 0);
    for (const b of [...seen]) old(link, b);
    await sleep(500);
    assert.equal(asks(), before, 'nothing is asked for again');
    assert.equal(again.pipe.seen, -1n, 'not one of its packets counts');
    end.mesh._closeHosted(sid, again);
    delete end.mesh._binary;
    r.close();
    ok('an opening that is sent again gets other keys, and the packets that went with it count for nothing');
  }
  {
    // the same end each time, as a profile that stays signed in has it
    let end = null;
    const mk = () => new OwnRoute({ mesh: () => lw.mesh, used, stay: { get: () => end, set: (a) => (end = a) } });
    const ends = new Set();
    for (let k = 0; k < 4; k++) {
      const r = mk();
      await get(r, 'stay.example');
      r.now.renew = 0;
      await get(r, 'stay.example');
      await waitFor(() => r.now && r.now.renew > 0, 15_000, 'the next tunnel');
      ends.add(r.end);
      r.close();
    }
    assert.equal(ends.size, 1);
    assert.equal(asked.filter((l) => l.includes('stay.example')).length, 1, 'one webhost has seen it all');
    ok('a route that keeps its end has the same one in every tunnel and after each start');
  }
  {
    // the proxy for single programs, spoken to by curl
    const proxy = new ProgramProxy({
      file: path.join(root, 'proxy.json'),
      port: base + 50,
      route: () => new OwnRoute({ mesh: () => lw.mesh, used }),
    });
    assert.equal(proxy.view().on, false);
    const v = await proxy.change({ on: true });
    const curl = (...a) =>
      new Promise((resolve) => {
        const p = spawn('curl', ['-s', '-m', '20', '--noproxy', '', '--proxy', `socks5h://127.0.0.1:${v.port}`, ...a]);
        let out = '';
        p.stdout.on('data', (d) => (out += d));
        p.on('error', () => resolve(null));
        p.on('close', (code) => resolve({ code, out }));
      });
    const a = await curl('-d', 'hello', `http://prog.example:${port}/`);
    if (a) assert.ok(a.out.endsWith('got 5'), JSON.stringify(a));
    assert.equal(asked.filter((l) => l.includes('prog.example')).length, a ? 1 : 0);
    await proxy.change({ on: false });
    if (a) assert.notEqual((await curl(`http://prog.example:${port}/`)).code, 0);
    ok(
      'the proxy for single programs: a program that uses it goes through two webhosts; switched off, it gets nowhere',
    );
  }
  if (process.env.UMBRA_FIREFOX) {
    const f = new FirefoxProfiles({
      dir: path.join(root, 'ff'),
      vpn: () => ({ enabled: false, state: 'off' }),
      inside: () => false,
      home: root,
      route: () => new OwnRoute({ mesh: () => lw.mesh, used }),
      start: (file, args, o) => {
        fs.appendFileSync(path.join(args.at(-1), 'user.js'), 'user_pref("dom.security.https_only_mode", false);\n');
        return spawn(file, [...args, `http://firefox.example:${port}/`], o);
      },
    });
    f.choose(process.env.UMBRA_FIREFOX);
    f.create({ name: 'Own', way: 'own' });
    const [p] = f.view().profiles;
    await f.launch({ id: p.id });
    await waitFor(() => asked.flat().includes('firefox.example'), 60_000, 'Firefox to ask for the page');
    await sleep(1500);
    assert.ok(/^[A-Z]{2}$/.test(f.view().profiles[0].region));
    process.kill(f.open.get(p.id).child.pid);
    await waitFor(() => !f.view().profiles[0].open, 20_000, 'Firefox to end');
    ok('a real Firefox profile on a route of its own, with the VPN off');
  } else console.log('  (UMBRA_FIREFOX is not set: the part with a real Firefox is left out)');
  for (const r of routes) r.close();
  await waitFor(() => !lw.mesh.routes.size, 3000, 'the routes to close');
  await waitFor(
    () => nodes.every((e) => ![...e.mesh.hosting.values()].some((h) => h.pipe)),
    5000,
    'the webhosts to let go',
  );
  site.close();
  lw.stop();
  for (const e of nodes) await e.stop();
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} route checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
