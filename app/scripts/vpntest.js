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
const { VpnController } = require('../src/vpn/controller');
const { keepLinksOutside, showsSender } = require('../src/vpn/outside');
const wgLib = require('../src/vpn/wireguard');
const { signTx, PARAMS, DECIMALS } = require('../src/core/chain');
const { EventEmitter } = require('events');
const { P2PNode } = require('../src/p2p/node');
const { TxRelay } = require('../src/network/txrelay');
const { newKeypair } = require('../src/core/wallet');

const BASE = 29100 + Math.floor(Math.random() * 400);
const PASS = 'vpn test passphrase 1';
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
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
  // Umbra's own links stay outside the tunnel: what the controller routes where, and what
  // the engines do with that (the rule itself, on stand-ins; a running wallet follows below)
  {
    const asked = [];
    const fake = {
      up: false,
      fail: null,
      handle: async (cmd) => {
        asked.push(cmd);
        if (cmd.op === 'status') return { up: fake.up };
        if (fake.fail === cmd.op) throw new Error('helper said no');
        if (cmd.op === 'up') fake.up = true;
        if (cmd.op === 'down') fake.up = false;
        return { ok: true };
      },
    };
    const lan = (ip) => ip.startsWith('127.') || ip.startsWith('192.168.1.');
    const v = new VpnController({ helper: fake, local: lan });
    v.platformSupported = () => true;
    const wgInfo = { pub: wgLib.genKeypair().publicKey, port: 51820, ip: '10.66.0.2', dns: '1.1.1.1' };
    const psk = wgLib.genKeypair().publicKey;
    const n = (x) => x.split('.').reduce((t, o) => t * 256 + +o, 0);
    /** Whether the routes last given to the helper send this address into the tunnel. */
    const routed = (ip) => {
      const last = [...asked].reverse().find((c) => c.peer && c.peer.allowed);
      return last.peer.allowed.some((c) => {
        if (c === '::/0') return false;
        const [base, len] = c.split('/');
        const size = 2 ** (32 - +len);
        return Math.floor(n(ip) / size) === Math.floor(n(base) / size);
      });
    };
    assert.equal(v.inside('203.0.113.5'), false, 'VPN off: nothing goes into a tunnel');
    await v.enable({ killSwitch: true });
    assert.equal(v.inside('203.0.113.5'), false, 'waiting for a tunnel: still direct');
    assert.equal(await v.keepOutside(['203.0.113.77']), true, 'nothing to do while no tunnel is up');
    // a tunnel straight to the webhost's WireGuard port would take every link with it: refused
    await v.onTunnel({ label: 'w', host: '203.0.113.5', wgInfo, psk });
    assert.equal(v.status.state, 'error');
    assert.match(v.status.error, /inside its link/);
    assert.ok(!asked.some((c) => c.op === 'up') && !v.routing);
    // a tunnel inside the link: the webhost, the peers and the seeds are routed around it,
    // and the engines are told which addresses those are before anything changes
    const told = [];
    v.on('routes', (list) => told.push({ list, askedBefore: asked.filter((c) => c.op !== 'status').length }));
    await v.onTunnel({
      label: 'w',
      host: '203.0.113.5',
      wgInfo,
      psk,
      relayEndpoint: '127.0.0.1:40000',
      keep: ['203.0.113.6', '203.0.113.7', '203.0.113.5', '203.0.113.6', '192.168.1.20'],
    });
    assert.equal(v.status.state, 'connected');
    assert.deepEqual(v.excluded, ['203.0.113.5', '203.0.113.6', '203.0.113.7']);
    assert.deepEqual(told, [{ list: v.excluded, askedBefore: 0 }], 'told before the helper was asked for anything');
    for (const ip of v.excluded) assert.ok(!v.inside(ip) && !routed(ip), ip);
    assert.ok(v.inside('203.0.113.8') && routed('203.0.113.8') && routed('8.8.8.8'));
    assert.ok(v.inside('2001:db8::1') && v.inside('never-looked-up.example'), 'IPv6 and unknown names count as inside');
    // this computer and the network it is attached to are outside as they are: no route of the
    // tunnel is narrower than theirs, because no address among them is ever left out one by one
    assert.ok(!v.inside('127.0.0.1') && !v.inside('192.168.1.20') && !v.excluded.includes('192.168.1.20'));
    assert.ok(v.outsideWith(['203.0.113.5'], '192.168.1.9') && v.outsideWith(['203.0.113.5'], '203.0.113.5'));
    assert.ok(!v.outsideWith(['203.0.113.5'], '203.0.113.6') && !v.outsideWith([], 'never-looked-up.example'));
    const widest = (ip) => {
      const last = [...asked].reverse().find((c) => c.peer && c.peer.allowed);
      const covering = last.peer.allowed.filter((c) => {
        if (c === '::/0') return false;
        const [base, len] = c.split('/');
        const size = 2 ** (32 - +len);
        return Math.floor(n(ip) / size) === Math.floor(n(base) / size);
      });
      return Math.max(...covering.map((c) => +c.split('/')[1]));
    };
    assert.ok(widest('192.168.1.20') < 24 && widest('192.168.1.1') < 24, 'the home network keeps the narrower route');
    // a node this wallet is about to dial: routed around the tunnel first
    assert.equal(await v.keepOutside(['203.0.113.8']), true);
    assert.ok(!v.inside('203.0.113.8') && !routed('203.0.113.8') && routed('203.0.113.9'));
    assert.equal(asked[asked.length - 1].op, 'set-peer');
    const n0 = asked.length;
    assert.equal(await v.keepOutside(['203.0.113.8', '203.0.113.5', '192.168.1.30', '127.0.0.1']), true);
    assert.equal(asked.length, n0, 'already outside: nothing is asked of the helper');
    // the helper fails: the address still counts as inside, and nothing else has changed
    fake.fail = 'set-peer';
    assert.equal(await v.keepOutside(['203.0.113.50']), false);
    assert.ok(v.inside('203.0.113.50') && !v.inside('203.0.113.8') && v.status.state === 'connected');
    fake.fail = null;
    // several at once, one after another; the list has room for 12 addresses and no more
    const more = Array.from({ length: 8 }, (_, i) => `203.0.113.${20 + i}`);
    assert.deepEqual(
      await Promise.all(more.map((ip) => v.keepOutside([ip]))),
      more.map(() => true),
    );
    assert.equal(v.excluded.length, wgLib.MAX_EXCLUDED);
    assert.equal(await v.keepOutside(['203.0.113.99']), false, 'no room: the link is left alone');
    assert.ok(v.inside('203.0.113.99') && routed('203.0.113.99'));
    assert.ok(more.every((ip) => !routed(ip)));
    // the engines' side of it
    const p2p = Object.assign(new EventEmitter(), { peers: new Map(), pending: new Set(), gate: null, allow: null });
    const closed = [];
    const peer = (id, remoteHost) => ({
      id,
      remoteHost,
      initiator: true,
      close: (why) => {
        closed.push([id, why]);
        p2p.peers.delete(id);
      },
    });
    const log = [];
    const rule = keepLinksOutside({ vpn: v, p2p, log: (k, t) => log.push(t) });
    const a = peer('node-a', '203.0.113.6');
    const b = peer('node-b', '198.51.100.9');
    const home = peer('node-home', '192.168.1.20');
    assert.ok(!rule.viaVpn(a) && rule.viaVpn(b) && !rule.viaVpn(home));
    assert.deepEqual(rule.outside([a, b, home]), [a, home]);
    // before a link says who this node is: asked by the address it is really connected to
    assert.equal(p2p.allow(a), true);
    assert.equal(p2p.allow(b), false);
    assert.match(log[log.length - 1], /Did not link with node-b/);
    p2p.peers.set('node-a', a).set('node-b', b).set('node-home', home);
    p2p.emit('peer', a);
    p2p.emit('peer', b);
    assert.deepEqual(
      closed,
      [['node-b', 'link would run through the VPN']],
      'a link that runs through the tunnel is closed',
    );
    // before a link is opened: the gate names the address the link must go to
    assert.equal(await p2p.gate('203.0.113.6:7447'), '203.0.113.6');
    assert.equal(await p2p.gate('192.168.1.40:7447'), '192.168.1.40');
    assert.equal(await p2p.gate('203.0.113.200:7447'), false, 'no room left: not dialled while the tunnel is up');
    assert.equal(await p2p.gate(''), false, 'an address without a host');
    // a full node's own payment that shows its address is not announced on a link inside the
    // tunnel, should one exist after all (payments it only passes on are announced as always)
    {
      const said = new Map();
      const mk = (id, remoteHost) => ({
        id,
        remoteHost,
        caps: new Set(['txrelay2']),
        send: (t, d) => said.set(id, [...(said.get(id) || []), ...(t === 'inv' ? d : [])]),
      });
      const net2 = Object.assign(new EventEmitter(), { peers: new Map() });
      net2.peers.set('out', mk('out', '203.0.113.6')).set('in', mk('in', '198.51.100.44'));
      const relay = new TxRelay({
        p2p: net2,
        chainId: 'x',
        txId: (t) => t.id,
        find: () => null,
        have: () => true,
        receive: () => {},
      });
      relay.announce('own-public', null, (p) => rule.viaVpn(p));
      relay.announce('someone-elses', null, null);
      relay._flush();
      relay.stop();
      assert.deepEqual(said.get('out'), ['own-public', 'someone-elses']);
      assert.deepEqual(said.get('in'), ['someone-elses']);
    }
    // which payments show the wallet's address
    assert.ok(
      showsSender({ type: 'transfer' }) && showsSender({ type: 'stake' }) && showsSender({ type: 'multi_transfer' }),
    );
    assert.ok(showsSender({ type: 'shielded', amount: 5 }), 'coins moved in from the public balance');
    assert.ok(!showsSender({ type: 'shielded' }) && !showsSender({ type: 'shielded', amount: 0, data: { out: 3 } }));
    // kill switch between two tunnels: what was outside stays outside, nothing new can be added
    await v.onTunnelClosed();
    assert.equal(v.status.state, 'blocked');
    assert.ok(v.routing && !v.inside('203.0.113.6') && v.inside('198.51.100.9') && !v.inside('192.168.1.20'));
    assert.equal(await v.keepOutside(['198.51.100.9']), false);
    assert.equal(await p2p.gate('198.51.100.9:7447'), false);
    assert.equal(await p2p.gate('203.0.113.6:7447'), '203.0.113.6');
    // the next tunnel starts a new list from the peers of that moment. A link to an address
    // that is not on it is closed before the routes change, and while they change only what
    // is outside both before and after counts as outside
    closed.length = 0;
    told.length = 0;
    const c = peer('node-c', '203.0.113.7');
    p2p.peers.set('node-c', c);
    let during = null;
    const realHandle = fake.handle;
    fake.handle = async (cmd) => {
      if (cmd.op === 'set-peer') during = { excluded: [...v.excluded], closed: closed.map((x) => x[0]) };
      return realHandle(cmd);
    };
    await v.onTunnel({
      label: 'x',
      host: '203.0.113.6',
      wgInfo,
      psk,
      relayEndpoint: '127.0.0.1:40001',
      keep: ['198.51.100.9'],
    });
    fake.handle = realHandle;
    assert.deepEqual(v.excluded, ['203.0.113.6', '198.51.100.9']);
    assert.deepEqual(during, { excluded: ['203.0.113.6'], closed: ['node-c'] });
    assert.deepEqual(
      closed.map((x) => x[0]),
      ['node-c'],
      'node-a and the one at home stay',
    );
    assert.ok(routed('203.0.113.5') && routed('203.0.113.7') && !routed('198.51.100.9'));
    // a change of routes that fails partway, kill switch on: the interface stays as it is, and
    // only what is certainly outside counts as outside
    fake.fail = 'set-peer';
    await v.onTunnelClosed();
    await v.onTunnel({
      label: 'y',
      host: '198.51.100.9',
      wgInfo,
      psk,
      relayEndpoint: '127.0.0.1:40002',
      keep: ['203.0.113.77'],
    });
    assert.equal(v.status.state, 'error');
    assert.ok(v.routing && fake.up, 'blocked rather than open');
    assert.deepEqual(v.excluded, ['198.51.100.9']);
    assert.ok(v.inside('203.0.113.77') && v.inside('203.0.113.6') && !v.inside('198.51.100.9'));
    assert.deepEqual(
      closed.map((x) => x[0]),
      ['node-c', 'node-a'],
      'the link that may no longer be outside was closed',
    );
    fake.fail = null;
    // turning the VPN off: everything is direct again, unless the interface could not be taken down
    fake.fail = 'down';
    await v.disable();
    assert.ok(v.status.state === 'error' && v.routing && v.inside('8.8.8.8'), 'still up: still said to be');
    fake.fail = null;
    await v.disable();
    assert.ok(
      v.status.state === 'off' && !v.routing && !v.inside('8.8.8.8') && (await p2p.gate('8.8.8.8:7447')) === true,
    );
    // without the kill switch a failed change takes the interface down: traffic flows as before the VPN
    await v.enable({ killSwitch: false });
    fake.fail = 'up';
    await v.onTunnel({ label: 'z', host: '203.0.113.5', wgInfo, psk, relayEndpoint: '127.0.0.1:40003' });
    assert.ok(v.status.state === 'error' && !v.routing && !fake.up && !v.inside('8.8.8.8'));
    fake.fail = null;
    await v.onTunnel({ label: 'z', host: '192.168.1.20', wgInfo, psk, relayEndpoint: '127.0.0.1:40003' });
    assert.deepEqual(v.excluded, [], 'a webhost on the home network needs no route of its own');
    assert.deepEqual(asked[asked.length - 1].peer.allowed, ['0.0.0.0/1', '128.0.0.0/1', '::/0']);
    await v.disable();
    ok(
      "Umbra's own links stay outside the tunnel: the webhost, peers and seeds are routed around it; a node is dialled only once its address is too (12 addresses fit); a link that would run through it is closed before the routes change; a failed change leaves only what is certain; only a tunnel inside the link is taken",
    );
  }

  // a link says nothing before it has been asked about, and goes to the address it was let
  // through for: the two things the rule above leans on, here on real sockets
  {
    const node = (o) =>
      new P2PNode({ chainId: 'vpn-rule-test', genesisHash: 'ab'.repeat(32), identity: newKeypair(), ...o });
    const port = BASE + 380;
    const server = node({ port, host: '127.0.0.1', ws: { port: port + 1, host: '127.0.0.1', path: '/assets/x' } });
    const client = node({ listen: false, wallet: newKeypair() });
    await server.start();
    await client.start();
    // what arrives at each side
    const listen = (n) => {
      const got = [];
      const realTrack = n._track.bind(n);
      n._track = (p) => {
        const d = p._data.bind(p);
        p._data = (buf) => {
          got.push(buf.length);
          return d(buf);
        };
        return realTrack(p);
      };
      return got;
    };
    const heard = listen(server);
    const heardByClient = listen(client);
    for (const addr of [`127.0.0.1:${port}`, `ws://127.0.0.1:${port + 1}/assets/x`]) {
      // not allowed: connected, asked with the address it is really connected to, closed unsaid
      const asked = [];
      client.allow = (p) => {
        asked.push([p.remoteHost, p.socket.remoteAddress ? 'connected' : 'not yet']);
        return false;
      };
      heard.length = 0;
      client.dial(addr);
      await waitFor(() => asked.length === 1, 5000, `the link to ${addr} to be asked about`);
      await sleep(300);
      assert.deepEqual(asked, [['127.0.0.1', 'connected']]);
      assert.deepEqual(heard, [], 'nothing was said on the link');
      assert.equal(client.peers.size + client.pending.size, 0, 'and it is closed');
      // allowed: the same link forms, and names the wallet as always
      client.allow = () => true;
      client.dial(addr);
      await waitFor(() => client.peers.size === 1 && server.peers.size === 1, 5000, `the link to ${addr}`);
      assert.equal([...server.peers.values()][0].wallet, client.wallet.address);
      [...client.peers.values()][0].close('test');
      await waitFor(() => client.peers.size === 0 && server.peers.size === 0, 5000, 'the link to close');
    }
    // the side that is dialled is asked too, before it answers
    let askedServer = 0;
    server.allow = () => !++askedServer;
    heardByClient.length = 0;
    client.dial(`127.0.0.1:${port}`);
    await waitFor(() => askedServer === 1, 5000, 'the server to be asked');
    await sleep(300);
    assert.deepEqual(heardByClient, [], 'the server said nothing');
    assert.equal(server.peers.size + client.peers.size, 0);
    server.allow = null;
    // a gate that names an address: the link goes there, whatever the name would give
    client.gate = async (addr) => (addr.startsWith('node.invalid') ? '127.0.0.1' : false);
    client.dial(`node.invalid:${port}`);
    client.dial(`127.0.0.1:${port}`); // (refused by this gate)
    await waitFor(() => client.peers.size === 1, 5000, 'the link to the address the gate named');
    await sleep(200);
    assert.equal(client.peers.size + client.pending.size, 1);
    assert.equal([...client.peers.values()][0].remoteHost, '127.0.0.1');
    [...client.peers.values()][0].close('test');
    client.gate = async (addr) => (addr.startsWith('ws://node.invalid') ? '127.0.0.1' : false);
    client.dial(`ws://node.invalid:${port + 1}/assets/x`);
    await waitFor(
      () => client.peers.size === 1 && [...client.peers.values()][0].ready,
      5000,
      'the same over WebSocket',
    );
    assert.equal([...client.peers.values()][0].remoteHost, '127.0.0.1');
    client.stop();
    server.stop();
    ok(
      'a link says nothing before it has been asked about: one that is not allowed is closed without a word (TCP and WebSocket, either side), and a dialled link goes to exactly the address it was let through for',
    );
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
    p.done = new Promise((r) => {
      p.on('exit', (code) => r(code));
    });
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
  // (the webhost is on this computer, which is outside any tunnel as it is: no address has to
  // be left out one by one; the wallet further down treats 127.0.0.1 as any other address)
  assert.match(c1, /AllowedIPs = 0\.0\.0\.0\/1, 128\.0\.0\.0\/1, ::\/0\n/);
  ok('CLI "vpn on --via wss://…" opened its tunnel through the chosen Apache2 webhost (WireGuard to a local relay)');

  const client = dgram.createSocket('udp4');
  const got = [];
  client.on('message', (m) => got.push(String(m)));
  await new Promise((res) => {
    client.bind(0, '127.0.0.1', res);
  });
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
  // (in this test every node is on this computer: its address is treated as any other, so
  // that it has to be routed around the tunnel like a real one)
  const lw = new LightEngine(path.join(cdir, 'data'), {
    network: { genesis, seeds: [hosts[0].url], lightPollMs: 500, meshTickMs: 400 },
    ephemeralNodeKey: true,
    vpnController: new VpnController({ helper, local: () => false }),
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
  // every route goes into the tunnel except the address the wallet's own links go to
  assert.match(
    conf(),
    /AllowedIPs = 0\.0\.0\.0\/2, 64\.0\.0\.0\/3, 96\.0\.0\.0\/4, 112\.0\.0\.0\/5, 120\.0\.0\.0\/6, 124\.0\.0\.0\/7, 126\.0\.0\.0\/8, 127\.0\.0\.0\/32/,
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

  // 2b) with the tunnel up, the wallet's own links are outside it, and a payment that shows
  // the wallet's address only ever leaves on those
  {
    const peers = [...lw.p2p.peers.values()].filter((p) => p.ready);
    assert.ok(peers.length >= 2, 'the wallet is linked to both webhosts');
    assert.ok(
      peers.every((p) => !lw.outsideVpn.viaVpn(p)),
      'no link of the wallet runs through the tunnel',
    );
    assert.ok(lw.vpn.excluded.includes('127.0.0.1'));
    const sent = new Map();
    for (const p of peers) {
      const real = p.sendTxBatch.bind(p);
      p.sendTxBatch = (buf) => {
        sent.set(p, (sent.get(p) || 0) + 1);
        return real(buf);
      };
    }
    const tx = signTx(
      { type: 'transfer', to: 'umb1' + 'ab'.repeat(20), amount: DECIMALS, nonce: 1, fee: PARAMS.MIN_FEE },
      lw.wallet,
      genesis.chainId,
    );
    lw._sendTx(tx);
    assert.ok(
      peers.every((p) => sent.get(p) === 1),
      'outside the tunnel: to every node it is linked to',
    );
    // stand-in for a link that runs through the tunnel: a peer at an address that isn't routed around it
    const real = peers[0].remoteHost;
    peers[0].remoteHost = '198.51.100.7';
    assert.ok(lw.outsideVpn.viaVpn(peers[0]));
    lw._sendTx(tx);
    assert.equal(sent.get(peers[0]), 1, 'not on the link inside the tunnel');
    assert.ok(peers.slice(1).every((p) => sent.get(p) === 2));
    // (a payment between private notes shows no address of the wallet: any link will do)
    const priv = { ...tx, type: 'shielded', amount: undefined };
    delete priv.amount;
    lw._sendTx(priv);
    assert.equal(sent.get(peers[0]), 2);
    // every link inside: the payment is not sent, and the wallet says why
    const hostsBefore = peers.map((p) => p.remoteHost);
    peers.forEach((p, i) => (p.remoteHost = `198.51.100.${10 + i}`));
    assert.throws(() => lw._sendTx(tx), /runs through the VPN/);
    peers.forEach((p, i) => (p.remoteHost = hostsBefore[i]));
    peers[0].remoteHost = real;
    // a node the wallet dials now is routed around the tunnel before anything is sent to it
    // (the order of the two is what matters: the route is set, then the link is opened)
    calls.length = 0;
    const order = [];
    const realDial = lw.p2p._dial.bind(lw.p2p);
    lw.p2p._dial = (addr) => {
      if (addr === '203.0.113.9:7447') return void order.push(`dial inside=${lw.vpn.inside('203.0.113.9')}`);
      return realDial(addr);
    };
    lw.p2p.dial('203.0.113.9:7447');
    assert.deepEqual(order, [], 'not before its route is set');
    await waitFor(() => order.length > 0, 10000, 'the link to be opened');
    assert.deepEqual(order, ['dial inside=false'], 'the address was outside the tunnel when the link was opened');
    assert.ok(
      calls.some((x) => x.startsWith('wg set umbra0 peer') && x.includes('allowed-ips')),
      calls.join('\n'),
    );
    lw.p2p._dial = realDial;
    ok(
      "with the VPN up: every link of the wallet is outside the tunnel; a payment that shows the wallet's address goes on those links only, and is not sent at all when there is none; a node dialled now is routed around the tunnel first",
    );
  }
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
  const regCode = await new Promise((res) => {
    reg.on('exit', res);
  });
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
