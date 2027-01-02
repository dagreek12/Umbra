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
      platform: 'linux',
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
    // (on Linux the firewall goes on before the interface comes up, and off after it is down;
    // before a loaded table is taken away, the helper reads what it has counted: nft -j. The marks
    // for two tunnels taking turns come after the interface, and go before it: each its own step)
    const marks = slow.slice(6, slow.indexOf('wg-quick down start'));
    assert.ok(marks.length && marks.every((l, i) => (i % 2 ? / end$/ : / start$/).test(l)), marks.join(','));
    assert.deepEqual([...slow.slice(0, 6), ...slow.slice(6 + marks.length)].filter((l) => !/^(ip|sysctl|nft delete) /.test(l)), [
      'nft --version start',
      'nft --version end',
      'nft -f start',
      'nft -f end',
      'wg-quick up start',
      'wg-quick up end',
      'wg-quick down start',
      'wg-quick down end',
      'nft -j start',
      'nft -j end',
      'nft -f start',
      'nft -f end',
    ]);
    assert.equal(h.state.up, false);
    assert.equal(h.guard.on, false);
    await assert.rejects(h.run({ ...upCmd, address: '10.66.0.2; rm -rf /' }), /invalid interface settings/);
    ok('the root helper runs commands one at a time and refuses anything that fails its checks');
  }

  // on and off pressed quickly: whatever the helper is still busy with, the last press is what stays
  {
    const { VpnController } = require('../src/vpn/controller');
    let wall = false;
    const helper = {
      handle: async ({ op, on, disarm }) => {
        await sleep(op === 'status' ? 60 : 30);
        if (op === 'guard') wall = !!on;
        if (op === 'down' && disarm) wall = false;
        return { ok: true, up: false, version: 5, guard: { available: true, on: wall } };
      },
    };
    const make = () => new VpnController({ helper, dataDir: fs.mkdtempSync(path.join(tmp, 'turn-')), firewall: true });
    let v = make();
    await Promise.all([v.enable({ killSwitch: true }), sleep(10).then(() => v.disable())]);
    assert.deepEqual([v.enabled, v.status.state, wall], [false, 'off', false], 'on, off');
    v = make();
    await Promise.all([v.enable({ killSwitch: true }), v.disable(), v.enable({ killSwitch: true })]);
    assert.deepEqual([v.enabled, v.status.state, wall], [true, 'waiting', true], 'on, off, on');
    await v.disable();
    assert.equal(wall, false);
    ok('on and off pressed quickly: the last press is what stays, and no kill switch is left behind');
  }

  // the tunnel in use closes while the next one is being set up: the next one stands
  {
    const { VpnController } = require('../src/vpn/controller');
    const wgLib = require('../src/vpn/wireguard');
    for (const gap of [0, 40, 90]) {
      let line = Promise.resolve();
      const sys = { up: false, peer: null };
      const helper = {
        handle: (c) =>
          (line = line.then(async () => {
            await sleep(c.op === 'set-peer' ? 100 : 15); // (Windows takes its time)
            if (c.op === 'up') sys.up = true;
            if (c.op === 'up' || c.op === 'set-peer') sys.peer = c.peer.publicKey;
            if (c.op === 'clear-peer') sys.peer = null;
            return { version: 6, up: sys.up, address: '10.77.0.2', guard: { available: true, on: true } };
          })),
      };
      const v = new VpnController({ helper, platform: 'win32', local: () => false });
      v.platformSupported = () => true;
      await v.enable({ killSwitch: true });
      const tun = () => {
        const k = wgLib.genKeypair();
        const wgInfo = { pub: k.publicKey, port: 1, ip: '10.77.0.2', dns: '1.1.1.1', relay: true };
        return { label: 'w', host: '203.0.113.9', wgInfo, psk: k.privateKey, relayEndpoint: '127.0.0.1:40000' };
      };
      await v.onTunnel(tun());
      const b = tun();
      const change = v.onTunnel(b);
      await sleep(gap);
      await v.onTunnelClosed();
      await change;
      await sleep(60);
      assert.deepEqual([v.status.state, sys.peer], ['connected', b.wgInfo.pub], `closed after ${gap} ms`);
      await v.onTunnelClosed();
      assert.deepEqual([v.status.state, sys.peer], ['blocked', null]);
    }
    ok('a tunnel that closes while the next one is being set up does not take that one with it');
  }

  // how long after the press the block is up, with a DNS server that is slow or answers nothing
  {
    const dns = require('dns');
    const { remember } = require('../src/p2p/dns-cache');
    const { VpnController } = require('../src/vpn/controller');
    const wgLib = require('../src/vpn/wireguard');
    const real = dns.lookup;
    let asked = 0;
    // @ts-ignore (only what dns-cache.js uses)
    dns.lookup = (name, o, cb) => {
      asked++;
      const n = +(/^quick(\d)/.exec(name) || [])[1];
      if (n) setTimeout(cb, 50, null, `203.0.113.${n}`, 4);
      else setTimeout(cb, 9000, new Error('no answer')).unref();
    };
    try {
      let at = 0;
      const helper = {
        handle: async (c) => {
          if (c.op === 'guard') at = Date.now();
          return { version: 6, up: false, guard: { available: true, on: c.op !== 'status' } };
        },
      };
      const after = async (hosts) => {
        const v = new VpnController({ helper, platform: 'win32', local: () => false });
        v.platformSupported = () => true;
        const t = Date.now();
        await v.enable({ killSwitch: true, hosts });
        return [at - t, v];
      };
      // four of them answer: the rest is not waited for
      const names = [
        'quick1.example',
        'quick2.example',
        'quick3.example',
        'quick4.example',
        'dead1.example',
        'dead2.example',
      ];
      const [first] = await after(names);
      assert.ok(first < 1000, `${first} ms`);
      // the next time nobody is asked at all
      asked = 0;
      const [again, v] = await after(names);
      assert.ok(again < 200 && asked === 0, `${again} ms, ${asked} questions`);
      // an earlier run's addresses count too; nothing known and no answer: four seconds, no more
      for (let i = 0; i < 4; i++) remember(`old${i}.example`, `198.51.100.${i + 1}`);
      assert.ok(
        (await after(['old0.example', 'old1.example', 'old2.example', 'old3.example', 'dead3.example']))[0] < 200,
      );
      const [worst] = await after(['dead4.example']);
      assert.ok(worst >= 3900 && worst < 5000, `${worst} ms`);
      // and the first tunnel does not wait for each name in turn
      const k = wgLib.genKeypair();
      const t = Date.now();
      await v.onTunnel({
        label: 'w',
        host: 'quick1.example',
        wgInfo: { pub: k.publicKey, port: 1, ip: '10.77.0.2', dns: '1.1.1.1', relay: true },
        psk: k.privateKey,
        relayEndpoint: '127.0.0.1:40000',
        keep: [...names, 'dead5.example', 'dead6.example', 'dead7.example'],
      });
      assert.equal(v.status.state, 'connected');
      assert.ok(Date.now() - t < 2500, `${Date.now() - t} ms`);
      assert.deepEqual(v.excluded.slice().sort(), ['203.0.113.1', '203.0.113.2', '203.0.113.3', '203.0.113.4']);
      ok(
        `the kill switch is up ${again} ms after the press where the nodes are known, and does not wait for a DNS server that is slow`,
      );
    } finally {
      dns.lookup = real;
    }
  }

  // a webhost's VPN gives clients the internet only: not each other, not the server, not its
  // private networks or the cloud metadata service (169.254.169.254)
  {
    const { VpnServer, BLOCKED } = require('../src/vpn/server');
    const vdir = path.join(tmp, 'vpn-srv');
    fs.mkdirSync(vdir);
    const ran = [];
    const exec = async (cmd, args) => (ran.push([cmd, ...args].join(' ')), '');
    const srv = new VpnServer({ dataDir: vdir, egress: 'eth0', exec });
    await srv.start();
    const live = ran.findIndex((l) => /^ip link set .*up dev umbra-srv/.test(l));
    const added = ran.slice(0, live); // (every rule is there before the interface is up)
    assert.ok(live > 0);
    ran.length = 0;
    await srv.stop();
    const fence = [
      ...BLOCKED.map((net) => ['FORWARD', `-i umbra-srv -d ${net} -j DROP`]),
      ['INPUT', '-i umbra-srv -j DROP'],
    ];
    const firstOpen = added.findIndex((l) => l.includes('-A FORWARD'));
    for (const [chain, rule] of fence) {
      assert.ok(added.indexOf(`iptables -w 10 -t filter -I ${chain} ${rule}`) > firstOpen, rule);
      assert.ok(ran.includes(`iptables -w 10 -t filter -D ${chain} ${rule}`), rule);
    }
    assert.ok(BLOCKED.includes('169.254.0.0/16') && BLOCKED.includes('10.0.0.0/8'));
    assert.ok(![...added, ...ran].some((l) => l.includes(srv.keys.privateKey)), 'the key is on no command line');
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

  // The firewall next to the tunnel (Linux): what the root helper loads and when, on a stand-in
  // for nft that records what it is given. scripts/guardtest.js sends real packets through the
  // same rules.
  {
    const { guardScript, pfScript, nodesScript, COUNTERS } = require('./vpn-helper');
    const key = 'A'.repeat(43) + '=';
    const upCmd = (extra = {}) => ({
      op: 'up',
      privateKey: key,
      address: '10.77.3.4',
      dns: '1.1.1.1',
      peer: { publicKey: key, psk: key, endpoint: '127.0.0.1:40000' },
      ...extra,
    });
    let dirs = 0;
    const mk = (o = {}) => {
      const run = [];
      const st = { missing: new Set(), fail: null, out: null };
      const confDir = path.join(tmp, 'wg-fw-' + ++dirs);
      const h = new VpnHelper({
        confDir,
        platform: 'linux',
        has: () => false,
        exec: async (cmd, args) => {
          // (what nft is given: the file it is pointed at, as it is at that moment)
          const input = cmd === 'nft' && args[0] === '-f' ? fs.readFileSync(args[1], 'utf8') : undefined;
          run.push({ cmd, args, input, line: [cmd, ...args].join(' ') });
          if (st.missing.has(cmd)) throw new Error(`${cmd} ${args[0] || ''}: spawn ${cmd} ENOENT`);
          if (st.fail && st.fail(cmd, args)) throw new Error(`${cmd} ${args[0]}: failed`);
          return st.out ? st.out(cmd, args) : '';
        },
        ...o,
      });
      return { h, run, st, confDir };
    };
    // (the firewall's scripts; not the marks of two tunnels taking turns, which are a table of their own)
    const loaded = (run) =>
      run.filter((r) => r.cmd === 'nft' && r.args[0] === '-f' && !/umbra_turns/.test(r.input || '')).map((r) => r.input);
    // (what the helper did, without its looks at the firewall's counters: nft -j, before a table is replaced)
    // (nor the marks of two tunnels taking turns: their table, rules and routes, set up once a tunnel is up)
    const mark = (r) =>
      r.cmd === 'sysctl' ||
      (r.cmd === 'ip' && (r.args.includes('rule') || r.args.includes('-batch') || r.args.includes('flush'))) ||
      (r.cmd === 'nft' && (/umbra_turns/.test(r.input || '') || r.args.includes('umbra_turns')));
    const acts = (run) => run.filter((r) => !(r.cmd === 'nft' && r.args[0] === '-j') && !mark(r));
    const last = (run) => loaded(run)[loaded(run).length - 1];
    const GONE = 'table inet umbra_guard\ndelete table inet umbra_guard\n';

    // the rules themselves
    const plain = guardScript({ nodes: ['198.51.100.7:443', '203.0.113.9:7447'], inbound: ['198.51.100.8:7447'] });
    assert.ok(plain.startsWith(GONE + 'table inet umbra_guard {'), 'replaced in one step');
    assert.ok(
      plain.includes('elements = { 198.51.100.7 . 443, 203.0.113.9 . 7447 }'),
      'a node: its address and its port',
    );
    assert.ok(plain.includes('ip daddr . tcp dport @umbra_nodes accept'));
    assert.ok(
      plain.includes('ip daddr . tcp sport @umbra_inbound accept') && plain.includes('{ 198.51.100.8 . 7447 }'),
    );
    assert.ok(
      plain.includes('meta nfproto ipv4 oifname { "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" } accept'),
      'IPv4 into the tunnel; IPv6 has no rule for it',
    );
    assert.ok(!/oifname \{ "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" \} accept\n(?!.*nfproto)/.test(plain.replace('meta nfproto ipv4 oifname', 'x')));
    assert.ok(plain.includes('ip daddr @local_nets meta l4proto { tcp, udp } th dport != { 53, 853 } accept'));
    assert.ok(!plain.includes('dnat'), 'no tunnel: DNS is refused, not sent anywhere');
    assert.match(
      plain,
      /chain guard_post \{\n\s+type filter hook postrouting priority filter; policy accept;\n\s+meta nfproto ipv4 oifname \{ "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" \} jump guard_count_out\n\s+jump guard_permit\n\s+counter name kept\n\s+drop\n/,
    );
    assert.match(
      plain,
      /chain guard_out \{[^}]*jump guard_permit\n\s+counter name kept\n\s+meta l4proto tcp reject with tcp reset\n\s+reject with icmpx type admin-prohibited\n/,
    );
    assert.match(
      plain,
      /chain guard_forward \{[^}]*jump guard_permit\n\s+counter name kept\n\s+meta l4proto tcp reject/,
    );
    // what is counted (1.9.0, for the app's VPN page): packets that were stopped, and what went
    // into the tunnel and came out of it, by kind. A counting rule decides nothing: it has no
    // verdict but "return", and the chain that counts what arrives accepts everything
    for (const c of ['kept', 'out_tcp', 'out_udp', 'out_dns', 'out_other', 'in_tcp', 'in_udp', 'in_dns', 'in_other'])
      assert.ok(plain.includes(`  counter ${c} { }`), `the counter ${c}`);
    for (const chain of ['guard_count_out', 'guard_count_in']) {
      const body = new RegExp(`chain ${chain} \\{\\n([^}]*)\\}`).exec(plain)[1];
      assert.ok(!/accept|drop|reject|dnat|masquerade/.test(body), `${chain} only counts`);
    }
    assert.match(
      plain,
      /chain guard_seen \{\n\s+type filter hook prerouting priority filter; policy accept;\n\s+meta nfproto ipv4 iifname \{ "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" \} jump guard_count_in\n\s+\}/,
    );
    const withDns = guardScript({ dns: '10.77.0.1', endpoint: '127.0.0.1:40000' });
    assert.ok(
      withDns.includes('oifname != { "lo", "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" } meta l4proto { tcp, udp } th dport 53 dnat ip to 10.77.0.1'),
    );
    assert.ok(withDns.includes('fib daddr type != local meta l4proto { tcp, udp } th dport 53 dnat ip to 10.77.0.1'));
    assert.ok(withDns.includes('ct status dnat ip daddr 10.77.0.1 meta l4proto { tcp, udp } th dport 53 accept'));
    assert.ok(withDns.includes('oifname { "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" } masquerade') && !withDns.includes('udp dport 40000'));
    assert.ok(guardScript({ endpoint: '203.0.113.5:51820' }).includes('ip daddr 203.0.113.5 udp dport 51820 accept'));
    // the tunnel's own address is reached through the tunnel or from this computer, never from the local network
    assert.match(
      guardScript({ address: '10.77.3.4' }),
      /chain guard_in \{\n\s+type filter hook prerouting priority raw; policy accept;\n\s+iifname != \{ "lo", "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" \} ip daddr 10\.77\.3\.4 fib saddr type != local drop\n/,
    );
    assert.ok(!plain.includes('guard_in'), 'no interface: no address to guard');
    for (const bad of [
      { dns: '1.1.1.1; flush ruleset' },
      { nodes: ['1.2.3.4'] },
      { nodes: ['1.2.3.4:0'] },
      { nodes: ['1.2.3.4:443 }\nflush ruleset'] },
      { inbound: ['host.example:443'] },
      { endpoint: 'x' },
      { address: '10.77.0.2/32' },
      { nodes: Array(257).fill('1.2.3.4:5') },
    ])
      assert.throws(() => guardScript(bad), /invalid/, JSON.stringify(bad).slice(0, 60));
    assert.equal(
      nodesScript({ nodes: ['1.2.3.4:443'], inbound: [] }),
      'flush set inet umbra_guard umbra_nodes\nadd element inet umbra_guard umbra_nodes { 1.2.3.4 . 443 }\nflush set inet umbra_guard umbra_inbound\n',
    );

    // the app answers DNS itself: the firewall sends this computer's questions to its port
    {
      const { h, run } = mk();
      for (const dnsPort of [53, 0, 70000, '5533', 5533.5])
        await assert.rejects(h.run(upCmd({ dnsPort })), /invalid interface settings/);
      let r = await h.run(upCmd({ dnsPort: 5533 }));
      const mine = 'oifname != "lo" meta l4proto { tcp, udp } th dport 53 redirect to :5533';
      assert.ok(
        r.ownDns &&
          last(run).includes(mine) &&
          last(run).includes('ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 5533 accept'),
      );
      assert.ok(
        last(run).includes('fib daddr type != local meta l4proto { tcp, udp } th dport 53 dnat ip to 1.1.1.1'),
        'a container asks as before',
      );
      // the kill switch turned on meanwhile, another link let through: still there
      await h.run({ op: 'guard', on: true });
      assert.ok(last(run).includes(mine));
      // between tunnels DNS goes nowhere; with the next one to the port it names, or to the server again
      await h.run({ op: 'clear-peer' });
      assert.ok(!last(run).includes('redirect') && !last(run).includes('dport 5533'));
      const peer = { publicKey: key, psk: key, endpoint: '127.0.0.1:40001' };
      r = await h.run({ op: 'set-peer', peer, dns: '1.1.1.1', dnsPort: 5544 });
      assert.ok(r.ownDns && last(run).includes('redirect to :5544'));
      r = await h.run({ op: 'set-peer', peer, dns: '1.1.1.1' });
      assert.ok(!r.ownDns && !last(run).includes('redirect') && last(run).includes('dnat ip to 1.1.1.1'));
      // no firewall: nothing can send DNS there, and the answer says so
      const none = mk({ firewall: false });
      assert.equal((await none.h.run(upCmd({ dnsPort: 5533 }))).ownDns, false);
    }
    // macOS: the helper has port 53 of 127.0.0.1 and hands every question on, unread
    {
      const app = dgram.createSocket('udp4');
      app.on('message', (m, from) => app.send(Buffer.concat([Buffer.from('app:'), m]), from.port, '127.0.0.1'));
      const appTcp = net.createServer((s) =>
        s.on('error', () => {}).on('data', (d) => s.end(Buffer.concat([Buffer.from('app:'), d]))),
      );
      await new Promise((res) => {
        app.bind(0, '127.0.0.1', res);
      });
      const to = app.address().port;
      await new Promise((res) => {
        appTcp.listen(to, '127.0.0.1', res);
      });
      const { h } = mk();
      await h._dnsServe(to, 0);
      const at = h.relay.udp.address().port;
      const udp = () =>
        new Promise((res) => {
          const s = dgram.createSocket('udp4');
          const t = setTimeout(() => (s.close(), res(null)), 700);
          s.on('message', (m) => (clearTimeout(t), s.close(), res(String(m))));
          s.send('question', at, '127.0.0.1');
        });
      assert.deepEqual(await Promise.all([udp(), udp(), udp()]), Array(3).fill('app:question'));
      const tcpPort = h.relay.tcp.address().port;
      const tcp = await new Promise((res, rej) => {
        const s = net.connect(tcpPort, '127.0.0.1', () => s.write('question'));
        s.on('data', (d) => res(String(d)));
        s.on('error', rej);
      });
      assert.equal(tcp, 'app:question');
      const macNames = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-names-'));
      fs.writeFileSync(path.join(macNames, 'umbra0.name'), 'utun7\n');
      // what the system was told when the interface came up holds for the tunnels after it
      {
        const { h: m, run } = mk({ platform: 'darwin', nameDir: macNames });
        const serve = m._dnsServe;
        m._dnsServe = (p) => serve.call(m, p, 0);
        let r = await m.run(upCmd({ dnsPort: to }));
        assert.ok(r.ownDns && run.length && m.iface.dns === '127.0.0.1');
        const peer = { publicKey: key, psk: key, endpoint: '127.0.0.1:40001' };
        r = await m.run({ op: 'set-peer', peer, dns: '1.1.1.1', dnsPort: to + 1 });
        assert.ok(r.ownDns && m.relay.to === to + 1 && m.iface.dns === '127.0.0.1');
        await m.run({ op: 'down' });
        assert.ok(!m.relay);
        // the port is taken by another program: DNS as before, for this interface's whole life
        m._dnsServe = () => Promise.reject(new Error('taken'));
        r = await m.run(upCmd({ dnsPort: to }));
        assert.ok(!r.ownDns && m.iface.dns === '1.1.1.1');
        m._dnsServe = (p) => serve.call(m, p, 0);
        assert.ok(!(await m.run({ op: 'set-peer', peer, dns: '1.1.1.1', dnsPort: to })).ownDns && !m.relay);
        await m.run({ op: 'down' });
      }
      h._dnsStop();
      assert.equal(h.relay, null);
      assert.equal(await udp(), null, 'over once the tunnel is down');
      app.close();
      appTcp.close();
    }

    // kill switch: the firewall is there before the first tunnel, between tunnels, and until it is turned off
    {
      const { h, run } = mk();
      let r = await h.run({ op: 'guard', on: true, owner: 'aabbccdd00112233', nodes: ['198.51.100.7:443'] });
      assert.ok(r.guard.on && r.guard.armed && r.guard.nodes === 1);
      assert.equal(loaded(run).length, 1);
      assert.ok(last(run).includes('198.51.100.7 . 443') && !last(run).includes('dnat'));
      assert.ok(!run.some((x) => x.cmd === 'wg-quick'), 'no interface yet');
      assert.deepEqual(fs.readdirSync(h.confDir), [], 'the script is not left lying about');
      run.length = 0;
      r = await h.run(upCmd({ nodes: ['198.51.100.7:443', '203.0.113.9:7447'] }));
      const order = acts(run).map((x) => x.line.replace(/ \/.*$/, ''));
      assert.deepEqual(order, ['nft -f', 'wg-quick up'], 'the firewall first, then the interface');
      assert.ok(last(run).includes('dnat ip to 1.1.1.1') && last(run).includes('203.0.113.9 . 7447'));
      assert.ok(last(run).includes('iifname != { "lo", "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" } ip daddr 10.77.3.4 fib saddr type != local drop'));
      assert.equal(r.dnsBy, 'firewall');
      assert.ok(r.guard.on && r.guard.dns === '1.1.1.1' && r.guard.error === null);
      // the list of nodes changes: only the two sets, in one step
      run.length = 0;
      await h.run({ op: 'nodes', nodes: ['203.0.113.9:7447'], inbound: ['198.51.100.8:7447'] });
      assert.deepEqual(loaded(run), [nodesScript({ nodes: ['203.0.113.9:7447'], inbound: ['198.51.100.8:7447'] })]);
      // between tunnels: no DNS server to send DNS to
      run.length = 0;
      await h.run({ op: 'clear-peer' });
      assert.ok(!last(run).includes('dnat') && last(run).includes('203.0.113.9 . 7447') && h.guard.on);
      assert.ok(last(run).includes('guard_in'), 'the interface is still there, and so is its address');
      await h.run({ op: 'set-peer', peer: { publicKey: key, psk: key, endpoint: '127.0.0.1:40001' } });
      assert.ok(last(run).includes('dnat ip to 1.1.1.1') && last(run).includes('ip daddr 10.77.3.4 fib saddr'));
      // the interface goes down (a tunnel could not be set up): the firewall stays
      run.length = 0;
      r = await h.run({ op: 'down' });
      assert.deepEqual(
        acts(run).map((x) => x.line.replace(/ \/.*$/, '')),
        ['wg-quick down', 'nft -f'],
      );
      assert.ok(r.guard.on && r.guard.armed && !last(run).includes('dnat') && last(run) !== GONE);
      assert.ok(!last(run).includes('guard_in'));
      const st = await h.run({ op: 'status' });
      assert.ok(st.version >= 2 && st.owner === 'aabbccdd00112233' && st.guard.on && !st.up);
      // the VPN is turned off: gone
      run.length = 0;
      r = await h.run({ op: 'down', disarm: true });
      assert.deepEqual(loaded(run), [GONE]);
      assert.ok(!r.guard.on && !r.guard.armed);
    }
    // without the kill switch the firewall goes with the tunnel, and a tunnel that cannot be set up leaves nothing
    {
      const { h, run, st } = mk();
      await h.run(upCmd());
      assert.ok(h.guard.on && !h.guard.armed);
      await h.run({ op: 'guard', on: false });
      assert.ok(h.guard.on, 'still with the tunnel');
      await h.run({ op: 'down' });
      assert.equal(last(run), GONE);
      assert.ok(!h.guard.on);
      st.fail = (cmd, args) => cmd === 'wg-quick' && args[0] === 'up';
      await assert.rejects(h.run(upCmd()), /wg-quick up: failed/);
      assert.equal(last(run), GONE);
      assert.ok(!h.guard.on && !h.state.up);
      // ... and with the kill switch it leaves the firewall as it was: blocked rather than open
      await h.run({ op: 'guard', on: true });
      await assert.rejects(h.run(upCmd()), /wg-quick up: failed/);
      assert.ok(h.guard.on && h.guard.armed && !last(run).includes('dnat') && last(run) !== GONE);
    }
    // no nft on this computer: the tunnel works on its routes as before, and says so
    {
      const { h, run, st } = mk();
      st.missing.add('nft');
      const r = await h.run(upCmd());
      assert.ok(h.state.up && run.some((x) => x.line.startsWith('wg-quick up')));
      assert.ok(r.guard.available === false && !r.guard.on && /nftables/.test(r.guard.reason), JSON.stringify(r.guard));
      assert.equal(r.dnsBy, 'none', 'nobody points DNS into the tunnel here');
      await assert.rejects(h.run({ op: 'guard', on: true }), /cannot be used here/);
      await h.run({ op: 'down' });
      assert.equal(loaded(run).length, 0);
    }
    // something else clears every rule on the system: the helper notices when asked, and puts its table back
    {
      const { h, run, st } = mk();
      await h.run({ op: 'guard', on: true, nodes: ['198.51.100.7:443'] });
      await h.run(upCmd());
      const before = last(run);
      let s1 = await h.run({ op: 'status' });
      assert.ok(s1.guard.on && s1.guard.restored === 0 && last(run) === before, 'there: nothing is written');
      st.fail = (cmd, args) => cmd === 'nft' && args[0] === 'list';
      s1 = await h.run({ op: 'status' });
      assert.ok(s1.guard.on && s1.guard.restored === 1);
      assert.equal(loaded(run).length, 3, 'written again');
      assert.equal(last(run), before, 'as it was: the same links, DNS into the tunnel');
      // (and if it cannot be put back, that is what is said)
      st.fail = (cmd) => cmd === 'nft';
      s1 = await h.run({ op: 'status' });
      assert.ok(!s1.guard.on && s1.guard.available === false && /failed/.test(s1.guard.reason));
    }
    // the system refuses the rules: the same, with the reason
    {
      const { h, st } = mk();
      st.fail = (cmd, args) => cmd === 'nft' && args[0] === '-f';
      const r = await h.run(upCmd());
      assert.ok(h.state.up && !r.guard.on && /nft -f: failed/.test(r.guard.error));
    }
    // macOS, and the firewall turned off: nft is never run
    // (on macOS wg-quick notes in a file which utun stands for the tunnel)
    const macDir = path.join(tmp, 'wg-names');
    fs.mkdirSync(macDir, { recursive: true });
    fs.writeFileSync(path.join(macDir, 'umbra0.name'), 'utun7\n');
    for (const o of [{ platform: 'darwin', nameDir: macDir }, { firewall: false }]) {
      const { h, run } = mk(o);
      await h.run({ op: 'status' });
      await h.run(upCmd());
      await h.run({ op: 'clear-peer' });
      await h.run({ op: 'down', disarm: true });
      // (no firewall; the marks of two tunnels taking turns are a table of their own, not a firewall)
      assert.ok(!run.some((x) => x.cmd === 'nft' && !mark(x)), JSON.stringify(o));
      assert.equal((await h.run({ op: 'status' })).guard.available, false);
      await assert.rejects(h.run({ op: 'guard', on: true }), /cannot be used here/);
    }
    // macOS: WireGuard's own command knows the tunnel by its utun name only ("wg set umbra0"
    // finds nothing there), so a change of webhost and the kill switch name it that way
    {
      const { h, run, st } = mk({ platform: 'darwin', nameDir: macDir });
      await h.run(upCmd());
      const other = Buffer.alloc(32, 9).toString('base64');
      await h.run({ op: 'set-peer', peer: { ...upCmd().peer, publicKey: other } });
      await h.run({ op: 'clear-peer' });
      const sets = run.filter((x) => x.cmd === 'wg' && x.args[0] === 'set');
      assert.equal(sets.length, 3, 'the old webhost out, the new one in, and out again');
      assert.ok(
        sets.every((x) => x.args[1] === 'utun7'),
        sets.map((x) => x.args[1]).join(' '),
      );
      // what the VPN page asks: counts only, and the name of the interface to read them from
      st.out = (cmd, args) => (cmd === 'wg' && args[0] === 'show' ? `${other}\t1766606400\n` : '');
      await h.run({ op: 'set-peer', peer: upCmd().peer });
      const s = await h.run({ op: 'stats' });
      assert.deepEqual(s, { version: 8, up: true, ifname: 'utun7', handshake: 1766606400, counts: null });
      assert.ok(run.some((x) => x.line === 'wg show utun7 latest-handshakes'));
      assert.ok(!run.some((x) => x.cmd === 'wg' && x.args[0] === 'show' && /dump|private|preshared/.test(x.line)));
      // the next webhost's address and the next tunnel's key, on the utun (ifconfig, not ip)
      run.length = 0;
      await h.run({
        op: 'set-peer',
        peer: { ...upCmd().peer, publicKey: other },
        privateKey: key,
        address: '10.77.9.9',
        dns: '1.1.1.1',
      });
      assert.deepEqual(
        run.filter((x) => x.cmd === 'ifconfig').map((x) => x.line),
        ['ifconfig utun7 inet 10.77.9.9/32 10.77.9.9 alias', `ifconfig utun7 inet ${upCmd().address} -alias`],
      );
      const lines = run.map((x) => x.line);
      const gone = lines.findIndex((x) => x.endsWith('-alias'));
      const set = lines.slice(gone).filter((x) => /^route -q -n add -inet \S+ -interface utun7$/.test(x));
      assert.ok(set.length >= 1, 'the routes that went with the old address are set again after it');
      // macOS's own firewall: the rules in an anchor, with the tunnel's name once there is one
      {
        const { h: m, run: did, st: say } = mk({ platform: 'darwin', nameDir: macDir });
        say.out = (cmd, args) =>
          cmd !== 'pfctl'
            ? ''
            : args[0] === '-sr'
              ? 'scrub-anchor "com.apple/*" all\nanchor "com.apple/*" all\n'
              : args[0] === '-E'
                ? 'pf enabled\nToken : 4711\n'
                : args[0] === '-si'
                  ? 'Status: Enabled for 0 days'
                  : 'block return out quick all';
        let g = await m.run({ op: 'guard', on: true, nodes: ['198.51.100.7:443'], inbound: ['198.51.100.8:7447'] });
        assert.ok(g.guard.available && g.guard.on && g.guard.armed);
        const pf = () =>
          did.filter((x) => x.cmd === 'pfctl').map((x) => x.args.filter((a) => !a.endsWith('.pf')).join(' '));
        assert.deepEqual(
          pf(),
          ['-sr', '-a com.apple/umbra_guard -f', '-E', '-F states'],
          'the rules first, then pf on, then what it knew is forgotten',
        );
        await m.run(upCmd());
        assert.equal(pf().filter((x) => x === '-E').length, 1);
        assert.ok(!did.some((x) => x.cmd === 'nft'));
        g = await m.run({ op: 'down', disarm: true });
        assert.ok(!g.guard.on && pf().slice(-2).join('|') === '-a com.apple/umbra_guard -F all|-X 4711');
        const text = pfScript({
          nodes: ['198.51.100.7:443'],
          inbound: ['198.51.100.8:7447'],
          endpoint: '127.0.0.1:4000',
          address: '10.77.3.4',
          ifname: 'utun7',
        });
        assert.ok(text.includes('pass out quick inet proto tcp from any to 198.51.100.7 port 443 no state'));
        assert.ok(text.includes('pass out quick inet proto tcp from any port 7447 to 198.51.100.8 no state'));
        assert.ok(
          text.includes('pass out quick on utun7 inet all no state') &&
            text.includes('block drop in quick on ! utun7 inet from any to 10.77.3.4'),
        );
        assert.ok(text.indexOf('port { 53, 853 }') < text.indexOf('10.0.0.0/8') && !text.includes('4000'));
        assert.ok(!pfScript().includes('utun'));
        for (const bad of [{ ifname: 'en0' }, { nodes: ['x'] }, { address: '1' }, { endpoint: 'a:1' }])
          assert.throws(() => pfScript(bad), /invalid/);
      }
      // the system's DNS servers: set by the helper itself, and what was there before comes back, whatever happens
      {
        const has = { 'Wi-Fi': [['192.0.2.53', '192.0.2.54'], ['home.example']], 'USB LAN': [[], []] };
        const file = path.join(tmp, 'mac-dns.json');
        const net = (cmd, args) => {
          if (cmd !== 'networksetup') return '';
          const [what, name, ...v] = args;
          if (what === '-listallnetworkservices') return `An asterisk (*) denotes\n${Object.keys(has).join('\n*')}\n`;
          if (!has[name]) throw new Error('no such service');
          const k = /search/.test(what) ? 1 : 0;
          if (/^-set/.test(what)) has[name][k] = v[0] === 'Empty' ? [] : v;
          else return has[name][k].join('\n') || `There aren't any DNS Servers set on ${name}.`;
          return '';
        };
        const first = JSON.stringify(has);
        const m = (more = {}) => {
          const x = mk({ platform: 'darwin', nameDir: macDir, dnsFile: file, ...more });
          x.st.out = net;
          return x;
        };
        const a1 = m();
        assert.equal((await a1.h.run(upCmd())).dnsBy, 'the system settings');
        assert.deepEqual(has, { 'Wi-Fi': [['1.1.1.1'], []], 'USB LAN': [['1.1.1.1'], []] });
        assert.ok(!a1.h._conf({ ...upCmd() }).includes('DNS'), 'wg-quick is given none');
        await a1.h.run({ op: 'down', disarm: true });
        assert.ok(JSON.stringify(has) === first && !fs.existsSync(file));
        // the helper dies with the tunnel up: the next one puts it back, also after another network came along
        await m().h.run(upCmd());
        has['New one'] = [['1.1.1.1'], []];
        await m().h.adopt();
        assert.deepEqual(has['New one'][0], ['1.1.1.1'], 'what is not on record is not touched');
        delete has['New one'];
        assert.ok(JSON.stringify(has) === first && !fs.existsSync(file));
        // servers that the user sets while the VPN is on stay
        const b = m();
        await b.h.run(upCmd());
        has['Wi-Fi'][0] = ['203.0.113.53'];
        await b.h.run({ op: 'down', disarm: true });
        assert.deepEqual(has['Wi-Fi'][0], ['203.0.113.53']);
        // the interface does not come up, and wg-quick fails on the way down: the same
        has['Wi-Fi'][0] = ['192.0.2.53', '192.0.2.54'];
        const c = m();
        c.st.fail = (cmd, args) => cmd === 'wg-quick' && args[0] === 'up';
        await assert.rejects(c.h.run(upCmd()));
        c.st.fail = null;
        await c.h.run(upCmd());
        c.st.fail = (cmd, args) => cmd === 'wg-quick' && args[0] === 'down';
        await c.h.run({ op: 'down', disarm: true }).catch(() => {});
        assert.ok(JSON.stringify(has) === first && !fs.existsSync(file));
      }
      // without that note nothing is guessed: the change is refused, as a tunnel that is gone would be
      fs.renameSync(path.join(macDir, 'umbra0.name'), path.join(macDir, 'gone'));
      await assert.rejects(h.run({ op: 'clear-peer' }), /cannot find the tunnel interface/);
      assert.deepEqual(
        { ...(await h.run({ op: 'stats' })), version: 0 },
        { version: 0, up: true, ifname: null, handshake: null, counts: null },
      );
      fs.renameSync(path.join(macDir, 'gone'), path.join(macDir, 'umbra0.name'));
    }
    // Linux: the counts of the firewall, carried over every change of its table
    {
      const { h, run, st } = mk();
      const table = (n) =>
        JSON.stringify({
          nftables: [
            { metainfo: { version: '1.0.9' } },
            { counter: { family: 'inet', name: 'kept', table: 'umbra_guard', packets: n, bytes: n * 60 } },
            { counter: { family: 'inet', name: 'out_tcp', table: 'umbra_guard', packets: 4 * n, bytes: 4000 * n } },
            { counter: { family: 'inet', name: 'someone_elses', table: 'umbra_guard', packets: 99, bytes: 99 } },
            { counter: { family: 'inet', name: 'in_dns', table: 'umbra_guard', packets: 3, bytes: 'many' } },
            { counter: { family: 'inet', name: 'in_udp', table: 'umbra_guard', packets: -1, bytes: 10 } },
          ],
        });
      let n = 5;
      st.out = (cmd, args) => (cmd === 'nft' && args[0] === '-j' ? table(n) : '');
      assert.equal((await h.run({ op: 'stats' })).counts, null, 'no firewall loaded: nothing to count');
      await h.run(upCmd());
      let s = await h.run({ op: 'stats' });
      assert.deepEqual(s.counts.kept, { packets: 5, bytes: 300 });
      assert.deepEqual(s.counts.out_tcp, { packets: 20, bytes: 20000 });
      for (const c of ['in_dns', 'in_udp'])
        assert.deepEqual(s.counts[c], { packets: 0, bytes: 0 }, 'a figure that is not a count is not passed on');
      assert.deepEqual(Object.keys(s.counts).sort(), [...COUNTERS].sort(), 'its own counters and no others');
      assert.equal(s.ifname, 'umbra0');
      // the table is written anew (the kill switch between two tunnels): a new table counts from zero
      await h.run({ op: 'clear-peer' });
      n = 2;
      s = await h.run({ op: 'stats' });
      assert.deepEqual(s.counts.kept, { packets: 7, bytes: 420 }, 'what the table before it counted is kept');
      // an nft that cannot be read (too old for JSON, or failing): no counts, and nothing else breaks
      st.out = () => 'not json';
      s = await h.run({ op: 'stats' });
      assert.equal(s.counts, null, 'a figure with a part missing is not given');
      assert.ok(s.up && s.version === 8);
      await h.run({ op: 'down', disarm: true });
      assert.ok(run.some((x) => x.line === 'nft -j list counters table inet umbra_guard'));
    }
    {
      const { h, run } = mk();
      await h.run(upCmd({ guard: false }));
      assert.ok(h.state.up && !run.some((x) => x.cmd === 'nft' && x.args[0] === '-f' && !mark(x)), 'the app asked for no firewall');
    }
    // nothing the app sends reaches the rules unchecked
    {
      const { h, run } = mk();
      for (const cmd of [
        { op: 'guard', on: true, nodes: ['1.2.3.4:443; drop'] },
        { op: 'guard', on: true, owner: 'not hex' },
        { op: 'nodes', nodes: 'all' },
        { op: 'nodes', inbound: ['::1:80'] },
        upCmd({ nodes: [{ ip: '1.2.3.4' }] }),
      ])
        await assert.rejects(h.run(cmd), /invalid firewall settings/, JSON.stringify(cmd).slice(0, 80));
      assert.equal(run.filter((x) => x.args[0] === '-f').length, 0);
    }
    // where DNS is pointed into the tunnel, and by whom
    {
      const a = mk({ has: (n) => n === 'resolvconf' });
      const r1 = await a.h.run(upCmd());
      assert.ok(fs.readFileSync(path.join(a.confDir, 'umbra0.conf'), 'utf8').includes('DNS = 1.1.1.1'));
      assert.equal(r1.dnsBy, 'wg-quick');
      const b = mk({ has: (n) => n === 'resolvectl' });
      const r2 = await b.h.run(upCmd());
      assert.ok(!fs.readFileSync(path.join(b.confDir, 'umbra0.conf'), 'utf8').includes('DNS ='));
      assert.deepEqual(
        b.run.filter((x) => x.cmd === 'resolvectl').map((x) => x.line),
        ['resolvectl dns umbra0 1.1.1.1', 'resolvectl domain umbra0 ~.'],
      );
      assert.equal(r2.dnsBy, 'resolved');
      const c = mk({ has: (n) => n === 'resolvectl' });
      c.st.fail = (cmd) => cmd === 'resolvectl';
      assert.equal(
        (await c.h.run(upCmd())).dnsBy,
        'firewall',
        'systemd-resolved is not running: the firewall still does it',
      );
    }
    // a helper that was killed: the next one takes its tunnel down, and keeps a kill switch that was on
    {
      const stateFile = path.join(tmp, 'helper-state.json');
      const first = mk({ stateFile });
      await first.h.run({ op: 'guard', on: true, owner: 'aabbccdd00112233', nodes: ['198.51.100.7:443'] });
      await first.h.run(upCmd());
      assert.deepEqual(JSON.parse(fs.readFileSync(stateFile, 'utf8')), {
        owner: 'aabbccdd00112233',
        armed: true,
        guard: true,
        up: true,
        turned: true, // (the marks of two tunnels taking turns are set up: a helper after this one takes them away)
        nodes: ['198.51.100.7:443'],
        inbound: [],
      });
      const next = mk({ stateFile });
      fs.mkdirSync(next.confDir, { recursive: true });
      fs.writeFileSync(path.join(next.confDir, 'umbra0.conf'), 'left behind');
      await next.h.adopt();
      // (then what two tunnels taking turns had set up goes: the marks, their rules and tables, umbra1)
      const after = next.run.filter((x) => !mark(x) && !(x.cmd === 'ip' && x.args[0] === 'link'));
      assert.ok(after[0].line.startsWith('wg-quick down') && !fs.existsSync(path.join(next.confDir, 'umbra0.conf')));
      assert.ok(next.run.some((x) => x.line === 'nft delete table inet umbra_turns'));
      assert.equal(after[1].line, 'nft list table inet umbra_guard');
      assert.equal(loaded(next.run).length, 0, 'the rules are left exactly as they are');
      const st = await next.h.run({ op: 'status' });
      assert.ok(st.guard.on && st.guard.armed && st.guard.adopted && st.owner === 'aabbccdd00112233' && !st.up);
      // (it knows which links the table lets through: written again, the table lets the same ones through)
      assert.equal(st.guard.nodes, 1);
      await next.h.run({ op: 'clear-peer' });
      assert.ok(last(next.run).includes('198.51.100.7 . 443') && !last(next.run).includes('dnat'));
      await next.h.run({ op: 'down', disarm: true });
      assert.equal(last(next.run), GONE);
      assert.ok(!fs.existsSync(stateFile), 'nothing left to remember');
      // (a firewall that only went with a tunnel goes with it)
      fs.writeFileSync(stateFile, JSON.stringify({ owner: null, armed: false, guard: true, up: true }));
      const third = mk({ stateFile });
      await third.h.adopt();
      assert.equal(last(third.run), GONE);
      assert.ok(!third.h.guard.on);
      // (and with no table there is nothing to do)
      const fourth = mk({ stateFile });
      fourth.st.fail = (cmd, args) => cmd === 'nft' && args[0] === 'list';
      await fourth.h.adopt();
      assert.ok(!fourth.h.guard.on && loaded(fourth.run).length === 0);
    }
    ok(
      'the firewall: only the tunnel, the local network (never its DNS) and Umbra nodes by address and port may leave; it is loaded before the interface comes up, stays between tunnels and through a restart of the helper with the kill switch, goes with the tunnel without it; DNS is sent into the tunnel; nothing unchecked reaches the rules; without nft the tunnel works as before and says so',
    );
  }

  // Two tunnels taking turns (Linux, helper version 7): the next tunnel comes up on the other
  // interface and shakes hands while the one in use goes on; then open connections stay where they
  // are (a rule by their source address) and new ones go to the next one. At no step is there a
  // route that leads nowhere, or a firewall that leaves out either tunnel.
  {
    const { guardScript } = require('./vpn-helper');
    const K = (ch) => ch.repeat(42) + 'A=';
    const run = [];
    const links = new Set(['umbra0']);
    const asked = {};
    const h = new VpnHelper({
      confDir: fs.mkdtempSync(path.join(tmp, 'turns-')),
      platform: 'linux',
      has: () => false,
      exec: async (cmd, args, input) => {
        if (cmd === 'nft' && args[0] === '-f') input = fs.readFileSync(args[1], 'utf8');
        run.push({ cmd, args, input, line: [cmd, ...args].join(' ') });
        if (cmd === 'ip' && args[0] === 'link' && args[1] === 'show' && !links.has(args[3])) throw new Error('no device');
        if (cmd === 'ip' && args[0] === 'link' && args[1] === 'add') links.add(args[3]);
        if (cmd === 'ip' && args[0] === 'link' && args[1] === 'del') links.delete(args[3]);
        if (cmd === 'wg' && args[0] === 'show') {
          asked[args[1]] = (asked[args[1]] || 0) + 1;
          return asked[args[1]] > 3 ? `${K('P')}\t1766606400\n` : `${K('P')}\t0\n`;
        }
        return '';
      },
    });
    const tun = (ch, address, port, allowed = ['0.0.0.0/1', '128.0.0.0/2', '192.0.0.0/3']) => ({
      privateKey: K(ch),
      address,
      dns: '10.77.0.1',
      peer: { publicKey: K(ch.toLowerCase()), psk: K('S'), endpoint: `127.0.0.1:${port}`, allowed },
    });
    const at = (f) => run.findIndex(f);
    await h.run({ op: 'guard', on: true });
    const A = tun('B', '10.0.0.2', 40001);
    run.length = 0;
    await h.run({ op: 'up', ...A, killSwitch: true });
    assert.equal((await h.run({ op: 'status' })).turns, true);
    // from the first tunnel on, each connection that begins in a tunnel carries its mark, and goes by its table
    const marks = run.find((r) => r.cmd === 'nft' && /table inet umbra_turns \{/.test(r.input || ''));
    assert.ok(marks && /ct state new oifname "umbra0" ct mark & 0xffff == 0 ct mark set ct mark \| 0x5180/.test(marks.input), 'marked');
    assert.ok(/ct mark & 0xffff == 0x5181 meta mark set 0x5181/.test(marks.input));
    for (const l of ['ip -4 rule add priority 5180 fwmark 0x5180/0xffff lookup 51828', 'ip -4 rule add priority 5181 fwmark 0x5181/0xffff lookup 51829'])
      assert.ok(run.some((r) => r.line === l), l);
    assert.ok(run.some((r) => r.cmd === 'ip' && /route replace 192\.0\.0\.0\/3 dev umbra0 table 51828/.test(r.input || '')), 'its table');
    // the next one: made, shaken hands with, then the move
    run.length = 0;
    const B = tun('C', '10.0.0.9', 40002, ['0.0.0.0/1', '128.0.0.0/2', '224.0.0.0/3']);
    const r1 = await h.run({ op: 'take', ...B });
    assert.ok(r1.turned && r1.shook, JSON.stringify(r1));
    const made = at((r) => r.line === 'ip link add dev umbra1 type wireguard');
    const peerSet = at((r) => r.line.startsWith(`wg set umbra1 peer ${B.peer.publicKey}`));
    const addr = at((r) => r.line === 'ip -4 address replace 10.0.0.9/32 dev umbra1');
    const fw = at((r) => r.cmd === 'nft' && r.args[0] === '-f');
    const shake = run.filter((r) => r.line === 'wg show umbra1 latest-handshakes').length;
    const filled = at((r) => r.cmd === 'ip' && r.args.includes('-batch') && /table 51829/.test(r.input));
    const moved = at((r) => r.cmd === 'ip' && r.args.includes('-batch') && /dev umbra1\n/.test(r.input) && !/table/.test(r.input));
    assert.ok(made >= 0 && made < peerSet && peerSet < addr && addr < fw, run.map((r) => r.line).join('\n'));
    assert.ok(shake >= 4, 'it waited for the handshake');
    assert.ok(fw < filled && filled < moved, 'its table is there before the main routes lead to it');
    assert.ok(!run.some((r) => /flush table 51828/.test(r.line)), 'the old one keeps its table: its connections go by it');
    assert.ok(run.some((r) => r.line === 'sysctl -qw net.ipv4.conf.umbra1.rp_filter=2'));
    const main = run[moved].input;
    assert.ok(/route replace 224\.0\.0\.0\/3 dev umbra1/.test(main) && /route del 192\.0\.0\.0\/3/.test(main));
    assert.ok(/ip daddr \{ 10\.0\.0\.9, 10\.0\.0\.2 \}/.test(run[fw].input), 'both tunnels in the firewall');
    assert.ok(/oifname \{ "umbra0", "umbra1", "umbra2", "umbra3", "umbra4", "umbra5" \} accept/.test(run[fw].input));
    let st = await h.run({ op: 'status' });
    assert.deepEqual(st.old, { address: '10.0.0.2' });
    assert.equal(st.address, '10.0.0.9');
    assert.equal((await h.run({ op: 'stats' })).ifname, 'umbra1');
    // a word about another tunnel never takes the one that is kept, nor the one in use
    run.length = 0;
    assert.equal((await h.run({ op: 'drop', address: '10.0.0.9', publicKey: B.peer.publicKey })).dropped, false);
    assert.equal((await h.run({ op: 'drop', address: '10.0.0.2', publicKey: B.peer.publicKey })).dropped, false);
    assert.equal(run.length, 0);
    assert.equal((await h.run({ op: 'drop', address: '10.0.0.2', publicKey: A.peer.publicKey })).dropped, true);
    for (const l of [
      'ip -4 route flush table 51828',
      `wg set umbra0 peer ${A.peer.publicKey} remove`,
      'ip -4 address del 10.0.0.2/32 dev umbra0',
    ])
      assert.ok(run.some((r) => r.line === l), l);
    assert.equal((await h.run({ op: 'status' })).old, null);
    // the next turn goes back to umbra0, which is there already
    run.length = 0;
    const C = tun('D', '10.0.0.17', 40003);
    await h.run({ op: 'take', ...C });
    assert.ok(!run.some((r) => r.line.startsWith('ip link add')));
    assert.ok(run.some((r) => r.line.startsWith(`wg set umbra0 peer ${C.peer.publicKey}`)));
    assert.ok(run.some((r) => r.cmd === 'ip' && /table 51828/.test(r.input || '')), 'its table filled again');
    assert.equal((await h.run({ op: 'stats' })).ifname, 'umbra0');
    // the next one turns out no good and the one before is taken back: nothing is set up again, and
    // the one that failed is what is kept now (and dropped by name)
    const D = tun('E', '10.0.0.33', 40004);
    await h.run({ op: 'take', ...D });
    run.length = 0;
    const back = await h.run({ op: 'take', ...C });
    assert.ok(back.turned && !run.some((r) => r.cmd === 'wg' && r.args[0] === 'set'), run.map((r) => r.line).join('\n'));
    st = await h.run({ op: 'status' });
    assert.ok(st.address === '10.0.0.17' && st.old.address === '10.0.0.33');
    assert.equal((await h.run({ op: 'drop', address: '10.0.0.33', publicKey: D.peer.publicKey })).dropped, true);
    // the tunnel in use goes dead while one before is kept: the next takes its place on the same
    // interface, and the one before goes on
    await h.run({ op: 'take', ...tun('F', '10.0.0.41', 40005) });
    await h.run({ op: 'clear-peer' });
    run.length = 0;
    await h.run({ op: 'take', ...tun('G', '10.0.0.49', 40006) });
    assert.ok(!run.some((r) => /link add|table 5182/.test(r.line + (r.input || ''))), 'no turn: the one in use is set up anew');
    st = await h.run({ op: 'status' });
    assert.ok(st.address === '10.0.0.49' && st.old.address === '10.0.0.17', JSON.stringify(st));
    // two webhosts that give this computer the same address: connections go by their mark, not their address
    await h.run({ op: 'drop', address: '10.0.0.17', publicKey: K('D'.toLowerCase()) });
    const same = await h.run({ op: 'take', ...tun('H', '10.0.0.49', 40007) });
    assert.ok(same.turned, 'a turn with one address on both');
    st = await h.run({ op: 'status' });
    assert.ok(st.address === '10.0.0.49' && st.old && st.old.address === '10.0.0.49', JSON.stringify(st));
    // off: the second interface and every rule of it go
    run.length = 0;
    await h.run({ op: 'down', disarm: true });
    assert.ok(run.some((r) => r.line === 'ip link del dev umbra1') && !links.has('umbra1'));
    assert.ok(run.some((r) => r.line.startsWith('ip -4 rule del priority 5180')));
    assert.ok(run.some((r) => r.line.startsWith('wg-quick down')));
    // macOS: a second utun made by wg-quick, the old routes scoped to the old utun, pf lets both through
    {
      const mrun = [];
      const macDir = fs.mkdtempSync(path.join(tmp, 'turns-mac-'));
      const m = new VpnHelper({
        confDir: macDir,
        nameDir: macDir,
        platform: 'darwin',
        has: () => false,
        firewall: true,
        dnsFile: path.join(macDir, 'dns.json'),
        exec: async (cmd, args) => {
          const input = cmd === 'pfctl' && args[2] === '-f' ? fs.readFileSync(args[3], 'utf8') : undefined;
          mrun.push({ line: [cmd, ...args].join(' '), input });
          if (cmd === 'wg-quick' && args[0] === 'up' && args[1].endsWith('umbra1.conf'))
            fs.writeFileSync(path.join(macDir, 'umbra1.name'), 'utun9\n');
          if (cmd === 'wg-quick' && args[0] === 'up' && args[1].endsWith('umbra0.conf'))
            fs.writeFileSync(path.join(macDir, 'umbra0.name'), 'utun7\n');
          if (cmd === 'pfctl' && args[0] === '-E') return 'Token : 123';
          if (cmd === 'pfctl' && args.length === 1 && args[0] === '-sr') return 'anchor "com.apple/*" all';
          if (cmd === 'pfctl' && args.includes('-sr')) return 'block return out quick all';
          if (cmd === 'pfctl' && args[0] === '-si') return 'Status: Enabled';
          if (cmd === 'wg' && args[0] === 'show') return `${K('P')}\t1766606400\n`;
          return '';
        },
      });
      await m.run({ op: 'guard', on: true });
      await m.run({ op: 'up', ...A });
      assert.equal((await m.run({ op: 'status' })).turns, true);
      mrun.length = 0;
      const r = await m.run({ op: 'take', ...B });
      assert.ok(r.turned && r.shook, JSON.stringify(r));
      const L = mrun.map((x) => x.line);
      const made = L.findIndex((l) => l.startsWith('wg-quick up') && l.endsWith('umbra1.conf'));
      const scoped = L.findIndex((l) => l === 'route -q -n add -inet -ifscope utun7 192.0.0.0/3 -interface utun7');
      const moved = L.findIndex((l) => l === 'route -q -n change -inet 224.0.0.0/3 -interface utun9');
      const pf = mrun.findIndex((x) => x.input && /pass out quick on utun9/.test(x.input) && /pass out quick on utun7/.test(x.input));
      assert.ok(made >= 0 && made < pf && pf < scoped && scoped < moved, L.join('\n'));
      assert.ok(L.includes('route -q -n delete -inet 192.0.0.0/3'), 'what the next one leaves outside goes from the main routes');
      const conf = fs.existsSync(path.join(macDir, 'umbra1.conf')) ? fs.readFileSync(path.join(macDir, 'umbra1.conf'), 'utf8') : '';
      assert.ok(conf.includes('Table = off') && conf.includes('Address = 10.0.0.9/32'));
      mrun.length = 0;
      assert.equal((await m.run({ op: 'drop', address: A.address, publicKey: A.peer.publicKey })).dropped, true);
      const D = mrun.map((x) => x.line);
      assert.ok(D.includes('route -q -n delete -inet -ifscope utun7 192.0.0.0/3 -interface utun7'));
      assert.ok(D.includes(`wg set utun7 peer ${A.peer.publicKey} remove`) && D.includes('ifconfig utun7 inet 10.0.0.2 -alias'));
      mrun.length = 0;
      await m.run({ op: 'down', disarm: true });
      assert.ok(mrun.some((x) => x.line.startsWith('wg-quick down') && x.line.endsWith('umbra1.conf')));
    }
    // pf with two tunnels: both utuns let out, what reaches their addresses on anything else dropped
    {
      const { pfScript } = require('./vpn-helper');
      const two = pfScript({ ifname: ['utun7', 'utun9'], address: ['10.0.0.9', '10.0.0.2'] });
      assert.ok(two.includes('pass out quick on utun7 inet all no state') && two.includes('pass out quick on utun9 inet all no state'));
      assert.ok(two.includes('pass in quick on utun9 inet from any to { 10.0.0.9, 10.0.0.2 } no state'));
      assert.ok(two.includes('block drop in quick inet from any to { 10.0.0.9, 10.0.0.2 }'));
      assert.ok(pfScript({ ifname: 'utun7', address: '10.0.0.9' }).includes('block drop in quick on ! utun7 inet from any to 10.0.0.9'));
      assert.throws(() => pfScript({ ifname: ['utun7', 'eth0'] }), /invalid/);
    }
    // the firewall with two tunnels: both addresses, both endpoints where they are not on this computer
    const g2 = guardScript({ address: ['10.0.0.9', '10.0.0.2'], endpoint: ['203.0.113.5:51820', '203.0.113.6:51820'] });
    assert.ok(g2.includes('ip daddr { 10.0.0.9, 10.0.0.2 } fib saddr type != local drop'));
    assert.ok(g2.includes('ip daddr 203.0.113.5 udp dport 51820 accept') && g2.includes('ip daddr 203.0.113.6 udp dport 51820 accept'));
    assert.throws(() => guardScript({ address: Array.from({ length: 7 }, (_, i) => '10.0.0.' + (i + 1)) }), /invalid/);
    assert.throws(() => guardScript({ endpoint: ['203.0.113.5:51820', 'x'] }), /invalid/);
    ok(
      'two tunnels taking turns: the next one is set up and shakes hands beside the one in use, the firewall lets both through, open connections stay in theirs (Linux: by a mark of the tunnel they began in, also with one address on both; macOS: routes scoped to the old utun) and new ones move; a late or wrong word drops nothing; going back sets nothing up again; off takes it all away',
    );
  }

  // ... and the app's side of it: "take" where the helper keeps two tunnels, "drop" by name once the
  // mesh is done with the one before, "set-peer" with an older helper
  {
    for (const turns of [true, false]) {
      const ops = [];
      let up = false;
      const helper = {
        handle: async (c) => {
          ops.push(c);
          if (c.op === 'status') return { version: turns ? 7 : 6, up, turns, guard: { available: false } };
          if (c.op === 'up') up = true;
          if (c.op === 'down') up = false;
          return { ok: true, ...(c.op === 'take' ? { turned: true, shook: true, shakeMs: 40 } : {}), ...(c.op === 'drop' ? { dropped: true } : {}) };
        },
      };
      const v = new VpnController({ helper, local: () => false, firewall: false });
      await v.enable({});
      assert.equal(v.turns(), turns);
      const use = (n) => ({
        label: 'peer-' + n,
        host: '203.0.113.' + n,
        wgInfo: { pub: wgLib.genKeypair().publicKey, port: 51820, ip: '10.77.0.' + n, dns: '10.77.0.1' },
        psk: wgLib.genKeypair().privateKey,
        relayEndpoint: '127.0.0.1:4000' + n,
        keys: wgLib.genKeypair(),
      });
      const a = use(1);
      const b = use(2);
      await v.onTunnel(a);
      await v.onTunnel(b);
      assert.equal(v.status.state, 'connected');
      const moved = ops.filter((c) => ['up', 'take', 'set-peer'].includes(c.op)).map((c) => c.op);
      assert.deepEqual(moved, ['up', turns ? 'take' : 'set-peer']);
      const took = ops.find((c) => c.op === 'take' || c.op === 'set-peer');
      assert.ok(took.address === '10.77.0.2' && took.privateKey === b.keys.privateKey && took.peer.publicKey === b.wgInfo.pub);
      assert.equal(await v.dropOld(a), turns);
      const drop = ops.find((c) => c.op === 'drop');
      if (turns) assert.deepEqual(drop, { op: 'drop', address: '10.77.0.1', publicKey: a.wgInfo.pub });
      else assert.ok(!drop, 'an older helper is never asked');
      await v.disable();
      assert.equal(v.turns(), false, 'off: nothing to keep');
    }
    ok('the app asks the helper to take the next tunnel beside the one before, and to drop that one by name; an older helper is asked as before');
  }

  // Circuits (1.17.0): the controller's split of the internet, and the Linux helper's circuits after the first
  {
    const v = new VpnController({ helper: { handle: async () => ({}) }, circuits: 3, local: () => false });
    Object.assign(v, { enabled: true, helperCircuits: 3 });
    const all = wgLib.allowedExcludingAll(['203.0.113.5', '198.51.100.7']).filter((c) => c !== '::/0');
    const shares = [0, 1, 2].map((i) => v._share(all, i));
    // every address of "all" in exactly one share: by /8, with what is smaller than a /8 as it is
    const toN = (ip) => ip.split('.').reduce((a, o) => a * 256 + +o, 0);
    const inside = (c, ip) => {
      const [a, b] = c.split('/');
      const m = b === '0' ? 0 : (0xffffffff << (32 - b)) >>> 0;
      return ((toN(ip) & m) >>> 0) === ((toN(a) & m) >>> 0);
    };
    for (const ip of ['8.8.8.8', '1.1.1.1', '151.101.1.1', '203.0.113.9', '198.51.100.8', '100.64.0.1', '45.1.2.3']) {
      const had = all.some((c) => inside(c, ip));
      const n = shares.filter((sh) => sh.some((c) => inside(c, ip))).length;
      assert.equal(n, had ? 1 : 0, ip);
    }
    assert.ok(shares.every((sh) => sh.length > 40 && sh.length <= 400), shares.map((x) => x.length).join(' '));
    assert.ok(!shares.some((sh) => sh.some((c) => inside(c, '203.0.113.5'))), 'what is kept outside is in none');
    // (another time the VPN turns on: another split)
    const v2 = new VpnController({ helper: { handle: async () => ({}) }, circuits: 3, local: () => false });
    Object.assign(v2, { enabled: true, helperCircuits: 3 });
    assert.notDeepEqual(v2._share(all, 0), shares[0]);
    // the helper: the others' shares lead nowhere at "up"; a circuit's tunnel on its own interfaces,
    // its share into it; another address kept outside, in every share; down takes all of it away
    const run = [];
    const links = new Set(['umbra0']);
    const K = (ch) => ch.repeat(42) + 'A=';
    const h = new VpnHelper({
      confDir: fs.mkdtempSync(path.join(tmp, 'circ-')),
      platform: 'linux',
      has: () => false,
      exec: async (cmd, args, input) => {
        if (cmd === 'nft' && args[0] === '-f') input = fs.readFileSync(args[1], 'utf8');
        run.push({ cmd, args, input, line: [cmd, ...args].join(' ') });
        if (cmd === 'ip' && args[0] === 'link' && args[1] === 'show' && !links.has(args[3])) throw new Error('no device');
        if (cmd === 'ip' && args[0] === 'link' && args[1] === 'add') links.add(args[3]);
        if (cmd === 'ip' && args[0] === 'link' && args[1] === 'del') links.delete(args[3]);
        if (cmd === 'wg' && args[0] === 'show') return `${K('P')}\t1766606400\n`;
        return '';
      },
    });
    const peer = (ch, port, allowed) => ({ publicKey: K(ch.toLowerCase()), psk: K('S'), endpoint: `127.0.0.1:${port}`, allowed });
    await h.run({
      op: 'up',
      privateKey: K('B'),
      address: '10.0.0.2',
      peer: peer('B', 40001, shares[0]),
      hold: { 1: shares[1], 2: shares[2] },
    });
    const st = await h.run({ op: 'status' });
    assert.equal(st.circuits, 3);
    const held = run.filter((r) => r.cmd === 'ip' && /route replace blackhole/.test(r.input || ''));
    assert.equal(held.length, 2, 'both other shares lead nowhere');
    assert.ok(held[0].input.includes(`route replace blackhole ${shares[1][0]}`));
    run.length = 0;
    const r1 = await h.run({ op: 'take', circuit: 1, privateKey: K('C'), address: '10.0.0.9', peer: peer('C', 40002, shares[1]) });
    assert.ok(r1.ok && r1.shook && !r1.turned, JSON.stringify(r1));
    assert.ok(run.some((r) => r.line === 'ip link add dev umbra2 type wireguard'));
    assert.ok(run.some((r) => r.line.startsWith(`wg set umbra2 peer ${K('c')}`)));
    assert.ok(run.some((r) => r.cmd === 'ip' && (r.input || '').includes(`route replace ${shares[1][0]} dev umbra2`) && !/table/.test(r.input)));
    assert.ok(run.some((r) => r.cmd === 'ip' && /dev umbra2 table 51830/.test(r.input || '')), 'its table');
    // its next tunnel: on umbra3, the one before kept for its connections, and dropped by name
    run.length = 0;
    const r2 = await h.run({ op: 'take', circuit: 1, privateKey: K('D'), address: '10.0.0.17', peer: peer('D', 40003, shares[1]) });
    assert.ok(r2.turned && run.some((r) => r.line === 'ip link add dev umbra3 type wireguard'));
    assert.equal((await h.run({ op: 'drop', circuit: 1, address: '10.0.0.9', publicKey: K('c') })).dropped, true);
    // another address kept outside: the held share is cut around it, and nothing of it left in the share
    const cut = wgLib.allowedExcludingAll(['203.0.113.5', '198.51.100.7', '45.1.2.3']).filter((c) => c !== '::/0');
    run.length = 0;
    await h.run({ op: 'reroute', circuit: 2, allowed: v._share(cut, 2) });
    const rr = run.find((r) => r.cmd === 'ip' && r.args.includes('-batch'));
    assert.ok(rr && /route replace blackhole/.test(rr.input), 'still led nowhere');
    // a circuit's tunnel gone: its share leads into its interface without a peer
    run.length = 0;
    await h.run({ op: 'clear-peer', circuit: 1 });
    assert.ok(run.some((r) => r.line === `wg set umbra3 peer ${K('d')} remove`));
    await assert.rejects(h.run({ op: 'clear-peer', circuit: 9 }), /invalid circuit/);
    run.length = 0;
    await h.run({ op: 'down', disarm: true });
    for (const n of ['umbra2', 'umbra3']) assert.ok(!links.has(n), n + ' is gone');
    ok('circuits: each /8 to one circuit by a key drawn anew, what is kept outside in none; the helper leads the others\' shares nowhere until each has its tunnel, gives each circuit its own two interfaces and table, cuts a share around another address, and takes it all away at the end');
  }
  // Circuits on macOS (helper 8): each circuit's tunnels are utuns made by wg-quick, its share held by blackhole routes
  {
    const K = (ch) => ch.repeat(42) + 'A=';
    const names = fs.mkdtempSync(path.join(tmp, 'macnames-'));
    const conf = fs.mkdtempSync(path.join(tmp, 'macconf-'));
    let next = 7;
    const run = [];
    const h = new VpnHelper({
      confDir: conf,
      nameDir: names,
      platform: 'darwin',
      firewall: false,
      has: () => false,
      exec: async (cmd, args) => {
        run.push({ cmd, args, line: [cmd, ...args].join(' ') });
        if (cmd === 'wg-quick' && args[0] === 'up') fs.writeFileSync(path.join(names, path.basename(args[1], '.conf') + '.name'), `utun${next++}\n`);
        if (cmd === 'wg-quick' && args[0] === 'down') fs.rmSync(path.join(names, path.basename(args[1], '.conf') + '.name'), { force: true });
        if (cmd === 'wg' && args[0] === 'show') return `${K('P')}\t1766606400\n`;
        return '';
      },
    });
    const all = wgLib.allowedExcludingAll(['203.0.113.5']).filter((c) => c !== '::/0');
    const v = new VpnController({ helper: { handle: async () => ({}) }, circuits: 3, local: () => false });
    Object.assign(v, { enabled: true, helperCircuits: 3 });
    const sh = [0, 1, 2].map((i) => v._share(all, i));
    const peer = (ch, port, allowed) => ({ publicKey: K(ch.toLowerCase()), psk: K('S'), endpoint: `127.0.0.1:${port}`, allowed });
    await h.run({ op: 'up', privateKey: K('B'), address: '10.0.0.2', peer: peer('B', 40001, sh[0]), hold: { 1: sh[1], 2: sh[2] } });
    assert.equal((await h.run({ op: 'status' })).circuits, 3, 'three circuits on macOS too');
    assert.ok(run.some((r) => r.line === `route -q -n add -inet ${sh[1][0]} 127.0.0.1 -blackhole`), 'the others\' shares lead nowhere');
    assert.ok(run.some((r) => r.line === `route -q -n add -inet ${sh[2][0]} 127.0.0.1 -blackhole`));
    run.length = 0;
    const r1 = await h.run({ op: 'take', circuit: 1, privateKey: K('C'), address: '10.0.0.9', peer: peer('C', 40002, sh[1]) });
    assert.ok(r1.ok && !r1.turned, JSON.stringify(r1));
    assert.ok(run.some((r) => r.line === `wg-quick up ${path.join(conf, 'umbra2.conf')}`), 'its own utun');
    const del = run.findIndex((r) => r.line === `route -q -n delete -inet ${sh[1][0]}`);
    const into = run.findIndex((r) => /^route -q -n (change|add) -inet /.test(r.line) && r.args.includes(sh[1][0]) && r.args.includes('utun8'));
    assert.ok(del >= 0 && into > del, 'the blackhole goes, then the route into its tunnel');
    // the next tunnel of circuit 1: another utun, the one before kept for its connections by scoped routes
    run.length = 0;
    const r2 = await h.run({ op: 'take', circuit: 1, privateKey: K('D'), address: '10.0.0.17', peer: peer('D', 40003, sh[1]) });
    assert.ok(r2.turned && run.some((r) => r.line === `wg-quick up ${path.join(conf, 'umbra3.conf')}`), JSON.stringify(r2));
    assert.ok(run.some((r) => r.line === `route -q -n add -inet -ifscope utun8 ${sh[1][0]} -interface utun8`), 'open connections stay');
    assert.ok(run.some((r) => r.args.includes(sh[1][0]) && r.args.includes('utun9') && /change|add/.test(r.args[2])), 'new ones go to the next');
    run.length = 0;
    assert.equal((await h.run({ op: 'drop', circuit: 1, address: '10.0.0.9', publicKey: K('c') })).dropped, true);
    assert.ok(run.some((r) => r.line === `wg set utun8 peer ${K('c')} remove`));
    assert.ok(run.some((r) => r.line === 'ifconfig utun8 inet 10.0.0.9 -alias'));
    // the same address again: macOS could not tell the two apart, so the one in use takes the next peer in place
    run.length = 0;
    const r3 = await h.run({ op: 'take', circuit: 1, privateKey: K('E'), address: '10.0.0.17', peer: peer('E', 40004, sh[1]) });
    assert.ok(!r3.turned && run.some((r) => r.line === `wg set utun9 peer ${K('d')} remove`), JSON.stringify(r3));
    // a held share cut around another address; a circuit's tunnel gone; everything away at the end
    const cut = wgLib.allowedExcludingAll(['203.0.113.5', '198.51.100.7']).filter((c) => c !== '::/0');
    run.length = 0;
    await h.run({ op: 'reroute', circuit: 2, allowed: v._share(cut, 2) });
    assert.ok(run.some((r) => r.args.includes('-blackhole')), 'still led nowhere');
    run.length = 0;
    await h.run({ op: 'clear-peer', circuit: 1 });
    assert.ok(run.some((r) => r.line === `wg set utun9 peer ${K('e')} remove`));
    run.length = 0;
    await h.run({ op: 'down', disarm: true });
    for (const n of ['umbra2', 'umbra3']) assert.ok(run.some((r) => r.line === `wg-quick down ${path.join(conf, n + '.conf')}`), n);
    assert.ok(run.some((r) => r.line === `route -q -n delete -inet ${v._share(cut, 2)[0]}`), 'the held share\'s blackholes go');
    ok('circuits on macOS: the others\' shares held by blackhole routes until each has its utun; a circuit takes turns on two utuns, the one before kept for its connections; the same address again takes the peer in place; all of it goes at the end');
  }

  // The VPN page's figures (vpn/meter.js): how much goes through the tunnel and at what rate,
  // of what kind, what was stopped outside it, and where this computer's traffic left from in
  // the last half hour. Here on a clock and on counters that are moved by hand.
  {
    const { TunnelMeter, parseNetstat, readLinux, leavesBy } = require('../src/vpn/meter');
    let clock = 1_800_000_000_000;
    let counters = null; // what the interface says of itself; null: there is no interface
    let answer = () => {
      throw new Error('unknown command');
    };
    const asked = [];
    const read = [];
    const vpn = Object.assign(new EventEmitter(), {
      routing: false,
      helper: {
        handle: async (cmd) => {
          asked.push(cmd.op);
          return answer(cmd);
        },
      },
      st: { enabled: false, killSwitch: false, firewall: { on: false }, state: 'off', via: null, since: null },
      info() {
        return this.st;
      },
      set(s) {
        this.st = { ...this.st, ...s };
        this.emit('status', this.st);
      },
    });
    const c0 = {
      rxBytes: 0,
      txBytes: 0,
      rxPackets: 0,
      txPackets: 0,
      rxDropped: 0,
      txDropped: 0,
      rxErrors: 0,
      txErrors: 0,
    };
    const m = new TunnelMeter({
      vpn,
      now: () => clock,
      platform: 'linux',
      read: async (name) => {
        read.push(name);
        // (umbra1: there only while two tunnels take turns, which is not the case here)
        return counters && name === 'umbra0' ? { name, mtu: 1420, ...counters } : null;
      },
    });
    const step = async (ms = 1000) => {
      clock += ms;
      await m.tick();
    };
    const t0 = clock;

    // off: nothing is read and nobody is asked
    await step();
    let s = m.snapshot();
    assert.ok(!s.enabled && s.state === 'off' && s.leaves === 'direct' && s.tunnel === null && s.session === null);
    assert.ok(s.kinds === null && s.kept === null && s.iface === null);
    assert.deepEqual(s.trail, [{ leaves: 'direct', state: 'off', via: null, country: null, from: t0, to: null }]);
    assert.equal(read.length + asked.length, 0, 'with the VPN off nothing is read');

    // turned on, no kill switch: until the first tunnel traffic leaves as before, and the page says so
    vpn.set({ enabled: true, state: 'waiting' });
    await step();
    s = m.snapshot();
    assert.ok(s.enabled && s.state === 'waiting' && s.leaves === 'direct' && s.tunnel === null);
    assert.deepEqual(s.session, {
      since: clock - 1000,
      down: 0,
      up: 0,
      packetsIn: 0,
      packetsOut: 0,
      droppedIn: 0,
      droppedOut: 0,
      errorsIn: 0,
      errorsOut: 0,
    });
    assert.equal(s.helper, 'old', 'a helper from before 1.9.0: no counts by kind, the rest works');
    assert.deepEqual(asked, ['stats']);
    assert.deepEqual(read, ['umbra0', 'umbra1'], 'both interfaces that two tunnels may take turns on');

    // the first tunnel: what the interface has carried since it came up belongs to this session
    vpn.routing = true;
    const since1 = clock;
    vpn.set({
      state: 'connected',
      via: 'peer-a1b2c3',
      since: since1,
      country: 'DE',
      webhostIp: '203.0.113.5',
      webhostHost: 'cdn.example.org',
      webhostAddr: 'umb1host',
      expires: since1 + 240_000,
    });
    counters = { ...c0, rxBytes: 1000, txBytes: 500, rxPackets: 4, txPackets: 3 };
    await step();
    s = m.snapshot();
    assert.ok(s.leaves === 'tunnel' && s.session.down === 1000 && s.session.up === 500 && s.session.packetsIn === 4);
    assert.deepEqual(s.rate, { down: 0, up: 0, peakDown: 0, peakUp: 0 }, 'no rate from a single reading');
    assert.deepEqual(
      { ...s.tunnel },
      {
        via: 'peer-a1b2c3',
        country: 'DE',
        host: 'cdn.example.org',
        ip: '203.0.113.5',
        hostAddr: 'umb1host',
        since: since1,
        expires: since1 + 240_000,
        handshake: null,
        down: 1000,
        up: 500,
        packetsIn: 4,
        packetsOut: 3,
      },
    );
    assert.equal(s.iface.mtu, 1420);
    // a megabit a second down, a tenth of that up: by the time that really passed between two readings
    counters = { ...counters, rxBytes: 126_000, txBytes: 13_000, rxPackets: 104, txPackets: 53 };
    await step(1000);
    s = m.snapshot();
    assert.deepEqual(s.rate, { down: 125_000, up: 12_500, peakDown: 125_000, peakUp: 12_500 });
    counters = { ...counters, rxBytes: 376_000, txBytes: 13_000 };
    await step(2500); // (a reading that came late)
    s = m.snapshot();
    assert.deepEqual(s.rate, { down: 100_000, up: 0, peakDown: 125_000, peakUp: 12_500 });
    assert.deepEqual(s.history.slice(-3), [
      { down: 0, up: 0 },
      { down: 125_000, up: 12_500 },
      { down: 100_000, up: 0 },
    ]);
    assert.ok(s.session.down === 376_000 && s.tunnel.down === 376_000);

    // an older helper is asked again only once a minute; a new one every two seconds while the
    // page is looked at (it asked just now), every twenty otherwise
    const before = asked.length;
    for (let i = 0; i < 20; i++) await step();
    assert.equal(asked.length, before, 'not asked again within the minute');
    let fw = { kept: [40, 2400], out_tcp: [10, 9000], in_tcp: [12, 90_000], out_dns: [2, 140], in_dns: [2, 300] };
    let hs = Math.floor(clock / 1000) - 7;
    answer = () => ({
      version: 3,
      up: true,
      ifname: 'umbra0',
      handshake: hs,
      counts: Object.fromEntries(Object.entries(fw).map(([k, [packets, bytes]]) => [k, { packets, bytes }])),
    });
    for (let i = 0; i < 45; i++) await step();
    assert.equal(asked.length, before + 1, 'asked again after a minute');
    s = m.snapshot();
    assert.equal(s.helper, 'ok');
    assert.equal(s.tunnel.handshake, hs * 1000);
    // (what the firewall counted before the page first saw it is not this session's)
    assert.deepEqual(s.kept, { packets: 0, bytes: 0, last: null });
    assert.deepEqual(s.kinds.tcp, { down: { bytes: 0, packets: 0 }, up: { bytes: 0, packets: 0 } });
    fw = { ...fw, kept: [43, 2580], out_tcp: [110, 99_000], in_tcp: [212, 1_090_000], out_udp: [5, 600] };
    await step(2000);
    m.snapshot();
    await step(2000);
    s = m.snapshot();
    assert.deepEqual(s.kept, { packets: 3, bytes: 180, last: clock - 2000 });
    assert.deepEqual(s.kinds, {
      tcp: { down: { packets: 200, bytes: 1_000_000 }, up: { packets: 100, bytes: 90_000 } },
      udp: { down: { packets: 0, bytes: 0 }, up: { packets: 5, bytes: 600 } },
      dns: { down: { packets: 0, bytes: 0 }, up: { packets: 0, bytes: 0 } },
      other: { down: { packets: 0, bytes: 0 }, up: { packets: 0, bytes: 0 } },
    });
    const polls = asked.length;
    for (let i = 0; i < 6; i++) {
      m.snapshot(); // (someone is looking)
      await step();
    }
    assert.equal(asked.length - polls, 3, 'every two seconds while the page is open');
    for (let i = 0; i < 40; i++) await step();
    assert.equal(asked.length - polls, 3 + 2, 'every twenty seconds while it is not');
    // the helper was started again and counts from zero: nothing is taken away and nothing counted twice
    fw = { kept: [1, 60], out_tcp: [1, 60], in_tcp: [1, 60] };
    m.snapshot();
    await step(2000);
    s = m.snapshot();
    assert.deepEqual(s.kept, { packets: 3, bytes: 180, last: s.kept.last });
    fw = { kept: [2, 120], out_tcp: [1, 60], in_tcp: [1, 60] };
    await step(2000);
    s = m.snapshot();
    assert.deepEqual(s.kept, { packets: 4, bytes: 240, last: clock });
    assert.equal(s.kinds.tcp.down.bytes, 1_000_000);
    // the counters cannot be read for a moment (or no firewall is loaded: macOS, no nftables): the
    // page has no counts by kind meanwhile, and when they can be read again nothing is lost
    const counted = answer;
    const uncounted = () => ({ version: 3, up: true, ifname: 'umbra0', handshake: hs, counts: null });
    answer = uncounted;
    await step(2000);
    s = m.snapshot();
    assert.ok(s.helper === 'ok' && s.kinds === null && s.kept === null);
    answer = counted;
    fw = { kept: [5, 300], out_tcp: [1, 60], in_tcp: [1, 60] };
    await step(2000);
    s = m.snapshot();
    assert.ok(s.kept.packets === 7 && s.kept.bytes === 420 && s.kept.last === clock, JSON.stringify(s.kept));
    assert.equal(s.kinds.tcp.down.bytes, 1_000_000);
    // figures that are not counts are not shown as counts
    answer = () => ({
      version: 3,
      up: true,
      ifname: 'umbra0',
      handshake: 'soon',
      counts: { kept: { packets: -5, bytes: 1e30 }, out_tcp: 'x' },
    });
    await step(2000);
    s = m.snapshot();
    assert.ok(
      s.tunnel.handshake === null && s.kept.packets === 7 && s.kinds.tcp.up.packets === 100,
      JSON.stringify(s.kept),
    );
    answer = uncounted;
    await step(2000);

    // the kill switch between two tunnels: nothing leaves; the next tunnel has its own totals,
    // the session's go on
    const end1 = clock;
    vpn.set({ killSwitch: true, state: 'blocked', via: null, since: null, country: null });
    await step();
    s = m.snapshot();
    assert.ok(s.state === 'blocked' && s.leaves === 'nowhere' && s.tunnel === null && s.session.down === 376_000);
    const since2 = clock;
    vpn.set({
      state: 'connected',
      via: 'peer-d4e5f6',
      since: since2,
      country: null,
      webhostIp: '198.51.100.9',
      webhostHost: null,
    });
    counters = { ...counters, rxBytes: 380_000, txErrors: 3, txDropped: 2 }; // (what was sent into a tunnel with nobody at its end)
    await step();
    s = m.snapshot();
    assert.ok(s.tunnel.via === 'peer-d4e5f6' && s.tunnel.country === null && s.tunnel.host === null);
    assert.ok(s.tunnel.down === 4000 && s.session.down === 380_000, `${s.tunnel.down} ${s.session.down}`);
    assert.ok(s.session.errorsOut === 3 && s.session.droppedOut === 2);
    // the interface was taken down and brought up again (no kill switch): it counts from zero
    counters = { ...c0, rxBytes: 700, txBytes: 90 };
    await step();
    s = m.snapshot();
    assert.ok(s.session.down === 380_700 && s.session.up === 13_090 && s.rate.down === 700, JSON.stringify(s.session));
    counters = null; // gone for a moment
    await step();
    s = m.snapshot();
    assert.ok(s.iface === null && s.rate.down === 0 && s.session.down === 380_700);
    counters = { ...c0, rxBytes: 50 };
    await step();
    assert.equal(m.snapshot().session.down, 380_750);

    // where traffic left from: the last half hour, in order, and nothing older
    s = m.snapshot();
    assert.deepEqual(
      s.trail.map((x) => [x.leaves, x.state, x.via, x.country]),
      [
        ['direct', 'off', null, null],
        ['direct', 'waiting', null, null],
        ['tunnel', 'connected', 'peer-a1b2c3', 'DE'],
        ['nowhere', 'blocked', null, null],
        ['tunnel', 'connected', 'peer-d4e5f6', null],
      ],
    );
    assert.ok(
      s.trail[2].from === since1 && s.trail[2].to === end1 && s.trail[3].to === since2 && s.trail[4].to === null,
    );
    assert.ok(
      s.trail.every((x, i) => i === 0 || x.from === s.trail[i - 1].to),
      'no gap and no overlap',
    );
    // (the same tunnel reported again, as when one more address is left outside it: no new entry)
    vpn.set({ outside: 3 });
    assert.equal(m.snapshot().trail.length, 5);
    await step(29 * 60_000);
    s = m.snapshot();
    assert.deepEqual(
      s.trail.map((x) => x.state),
      ['connected', 'blocked', 'connected'],
    );
    assert.equal(s.trail[0].from, clock - 30 * 60_000, 'cut off at half an hour');
    assert.equal(s.trailMs, 30 * 60_000);

    // turned off, then on again: the totals start anew, the half hour stays
    vpn.routing = false;
    vpn.set({ enabled: false, killSwitch: false, state: 'off', via: null, since: null });
    await step();
    s = m.snapshot();
    assert.ok(!s.enabled && s.session === null && s.tunnel === null && s.leaves === 'direct' && s.rate.down === 0);
    assert.ok(s.history.length === 0 && s.rate.peakDown === 0, 'no tunnel, no speed to show');
    vpn.set({ enabled: true, killSwitch: true, firewall: { on: true }, state: 'waiting' });
    s = m.snapshot();
    assert.ok(s.session.down === 0 && s.history.length === 0 && s.rate.peakDown === 0);
    assert.equal(s.leaves, 'nowhere', 'the kill switch holds from the moment it is turned on');
    assert.deepEqual(
      s.trail.map((x) => x.leaves),
      ['tunnel', 'nowhere', 'tunnel', 'direct', 'nowhere'],
    );
    // a change that failed: blocked where the tunnel's routes or the firewall still stand, open otherwise
    assert.equal(leavesBy({ enabled: true, state: 'error', firewall: { on: false } }, true), 'nowhere');
    assert.equal(leavesBy({ enabled: true, state: 'error', firewall: { on: false } }, false), 'direct');
    assert.equal(leavesBy({ enabled: false, state: 'error', firewall: { on: false } }, true), 'nowhere');
    assert.equal(leavesBy({ enabled: true, state: 'waiting', firewall: { on: false } }, false), 'direct');

    // the page gets these figures and no others: nothing about what this computer talked to
    assert.deepEqual(Object.keys(s).sort(), [
      'at',
      'circuitList', // (how many tunnels at once, how many are up, and each one's countries: 1.17.0)
      'circuits',
      'circuitsUp',
      'circuitsWanted',
      'circuitsWhy',
      'enabled',
      'helper',
      'history',
      'iface',
      'kept',
      'killSwitch',
      'kinds',
      'leaves',
      'rate',
      'session',
      'state',
      'trail',
      'trailMs',
      'tunnel',
    ]);
    m.stop();
    assert.equal(vpn.listenerCount('status'), 0);

    // macOS: the helper says which utun stands for the tunnel, and its counters are netstat's
    {
      const mac = [];
      const v2 = Object.assign(new EventEmitter(), {
        routing: true,
        helper: { handle: async () => ({ version: 3, up: true, ifname: 'utun7', handshake: 0, counts: null }) },
        info: () => ({
          enabled: true,
          killSwitch: false,
          firewall: { on: false },
          state: 'connected',
          via: 'peer-x',
          since: clock,
        }),
      });
      const m2 = new TunnelMeter({
        vpn: v2,
        now: () => clock,
        platform: 'darwin',
        read: async (name) => {
          mac.push(name);
          return null;
        },
      });
      clock += 1000;
      await m2.tick();
      assert.deepEqual(mac, ['utun7']);
      assert.equal(m2.snapshot().tunnel.handshake, null, 'no handshake yet');
      m2.stop();
      const table = [
        'Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll',
        'utun7      1420  <Link#21>                          5321     2    6400123     4100     1     512345     0',
        'utun7      1420  10.77.3/24    10.77.3.4            5321     -    6400123     4100     -     512345     -',
        'utun70     1380  <Link#22>                             1     0         60        1     0         60     0',
      ].join('\n');
      assert.deepEqual(parseNetstat(table, 'utun7'), {
        name: 'utun7',
        mtu: 1420,
        rxBytes: 6_400_123,
        txBytes: 512_345,
        rxPackets: 5321,
        txPackets: 4100,
        rxDropped: 0,
        txDropped: 0,
        rxErrors: 2,
        txErrors: 1,
      });
      assert.equal(parseNetstat(table, 'utun70').rxBytes, 60);
      assert.equal(parseNetstat(table, 'utun8'), null);
      assert.equal(parseNetstat('netstat: interface utun7 does not exist', 'utun7'), null);
      assert.equal(parseNetstat(table.replace('6400123     4100     1', 'lots     4100     1'), 'utun7'), null);
    }
    // Linux: the counters as the system publishes them for any interface
    {
      const sys = path.join(tmp, 'sysnet');
      const names = [
        'rx_bytes',
        'tx_bytes',
        'rx_packets',
        'tx_packets',
        'rx_dropped',
        'tx_dropped',
        'rx_errors',
        'tx_errors',
      ];
      fs.mkdirSync(path.join(sys, 'umbra0', 'statistics'), { recursive: true });
      names.forEach((n, i) => fs.writeFileSync(path.join(sys, 'umbra0', 'statistics', n), `${(i + 1) * 111}\n`));
      fs.writeFileSync(path.join(sys, 'umbra0', 'mtu'), '1420\n');
      assert.deepEqual(await readLinux('umbra0', sys), {
        name: 'umbra0',
        mtu: 1420,
        rxBytes: 111,
        txBytes: 222,
        rxPackets: 333,
        txPackets: 444,
        rxDropped: 555,
        txDropped: 666,
        rxErrors: 777,
        txErrors: 888,
      });
      assert.equal(await readLinux('umbra1', sys), null, 'no such interface');
      assert.equal(await readLinux('../umbra0', sys), null);
      fs.writeFileSync(path.join(sys, 'umbra0', 'statistics', 'rx_bytes'), 'n/a\n');
      assert.equal(await readLinux('umbra0', sys), null);
    }
    ok(
      "the VPN page's figures: rates by the time that really passed, totals for the tunnel and since the VPN was turned on, counts by kind and of packets stopped (carried over a helper that starts again), and the half hour of where traffic left from; with the VPN off nothing is read",
    );
  }

  // moving from one webhost to the next by itself: at every instant a packet goes into a tunnel or
  // nowhere, never around it. The mesh and the controller are the real ones; the system and the
  // webhosts are stand-ins that say, at every step, where a packet would go.
  for (const killSwitch of [true, false]) {
    const { NetMesh } = require('../src/network/net-mesh');
    const { newKeypair } = require('../src/core/wallet');
    const sys = { up: false, peer: null, trail: [], ops: [] };
    const leads = () => (!sys.up ? (sys.guard ? 'nowhere' : 'around') : sys.peer ? 'tunnel' : 'nowhere');
    const note = () => {
      const w = leads();
      if (sys.trail[sys.trail.length - 1] !== w) sys.trail.push(w);
    };
    const helper = {
      handle: async (c) => {
        sys.ops.push(c.op);
        const pause = () => sleep(5);
        if (c.op === 'guard') sys.guard = !!c.on;
        if (c.op === 'up') {
          sys.guard = true;
          note();
          await pause();
          sys.up = true;
          sys.peer = c.peer;
        }
        if (c.op === 'set-peer') {
          if (sys.refuse) throw new Error('wg: no');
          if (sys.peer && sys.peer.publicKey !== c.peer.publicKey) sys.peer = null;
          note();
          await pause();
          sys.peer = c.peer;
        }
        if (c.op === 'clear-peer') sys.peer = null;
        if (c.op === 'down') {
          sys.up = false;
          sys.peer = null;
          if (c.disarm) sys.guard = false;
        }
        note();
        return {
          version: 4,
          up: sys.up,
          address: '10.77.0.2',
          guard: { available: true, on: !!sys.guard, armed: true },
        };
      },
    };
    const vpn = new VpnController({ helper, local: () => false });
    vpn.platformSupported = () => true;
    const p2p = Object.assign(new EventEmitter(), {
      peers: new Map(),
      peerList: () => [...p2p.peers.values()].map((x) => ({ id: x.id, host: x.remoteHost, wallet: x.wallet })),
      netOut: 0,
      sendTo: (id, t, d) => (p2p.peers.has(id) ? (p2p.peers.get(id).send(t, d), true) : false),
    });
    const webhosts = new Map();
    const closedOnes = [];
    const mesh = new NetMesh({ p2p, getWebhosts: () => webhosts, wallet: newKeypair(), vpn, tickMs: 20 });
    mesh.proveMs = 250;
    mesh.silentMs = 400;
    mesh.switchBefore = [1e9, 1e9]; // (a new one is looked for as soon as the last has proved itself)
    const hosts = [1, 2, 3].map((i) => {
      const kem = C.provider().kem.keygen();
      const h = {
        id: `umb1host${i}`,
        remoteHost: `203.0.113.${i}`,
        wallet: 'umb1' + String(i).repeat(40),
        ready: true,
        caps: new Set(),
        answers: true, // is there anything behind its tunnel?
        opened: 0,
        send: (t, d) => {
          if (t === 'tun-close') closedOnes.push([h, d.sid]);
          if (t !== 'tun-open' || h.busy) return;
          h.opened++;
          const wgHere = { pub: h.wg, port: 51820, ip: '10.77.0.' + (h.opened % 200), dns: '1.1.1.1', relay: true };
          setTimeout(() => mesh._direct('tun-ok', { sid: d.sid, wg: wgHere }, h).catch(() => {}), 5);
        },
        sendBinary: (buf) => {
          const sid = buf.subarray(1, 17);
          if (h.answers)
            setTimeout(() => mesh._binary(h, Buffer.concat([Buffer.from([0x10]), sid, Buffer.alloc(148)])), 3);
        },
        wg: wgLib.genKeypair().publicKey,
      };
      webhosts.set(h.wallet, { kemPub: C.toHex(kem.publicKey), endpoint: `203.0.113.${i}:7447`, wg: true });
      p2p.peers.set(h.id, h);
      return h;
    });
    // WireGuard, as far as it matters here: it sends to whatever endpoint its peer has
    const wgSock = dgram.createSocket('udp4');
    await new Promise((res) => {
      wgSock.bind(0, '127.0.0.1', res);
    });
    let talking = true;
    const talk = setInterval(() => {
      if (talking && sys.up && sys.peer) wgSock.send(Buffer.alloc(148), +sys.peer.endpoint.split(':')[1], '127.0.0.1');
    }, 10);
    const at = () => hosts.find((h) => mesh.tunnel && mesh.tunnel.hostAddr === h.wallet);
    const stands = () => mesh.tunnel && mesh.tunnel.ok && mesh.tunnel.heard && vpn.status.state === 'connected';

    await vpn.enable({ killSwitch });
    note();
    mesh.start();
    await waitFor(stands, 5000, 'a first tunnel');
    const start = sys.trail.length - 1; // (from here on nothing may ever go around it)
    // by itself, from webhost to webhost, many times
    await waitFor(() => mesh.stats.switches >= 12, 20000, 'twelve switches');
    assert.ok(
      hosts.every((h) => h.opened >= 2),
      'all of them have their turn',
    );
    assert.ok(
      !sys.ops.includes('clear-peer') && sys.ops.filter((o) => o === 'up').length === 1,
      'with no pause at all',
    );
    // the one before is let go once the new one has answered, and only then
    await waitFor(() => stands() && !mesh.prev && !mesh.next, 20000, 'a quiet moment');
    assert.ok(closedOnes.length >= 12);

    // a new webhost that answers and leads nowhere: back to the one that works
    mesh.switchBefore = [0, 0];
    await waitFor(() => stands() && !mesh.prev && !mesh.next, 20000, 'a quiet moment');
    const good = at();
    const others = hosts.filter((h) => h !== good);
    for (const h of others) h.answers = false;
    const kept = mesh.tunnel;
    kept.expires = Date.now() + 60_000;
    kept.switchAt = 0;
    await waitFor(() => others.every((h) => mesh.badHosts.has(h.wallet)), 8000, 'both of the others to be found out');
    // (after that it stays with the one that works, by a new tunnel with new keys)
    await waitFor(() => stands() && at() === good && mesh.tunnel !== kept, 8000, 'the way back');
    mesh.tunnel.switchAt = Infinity;
    await waitFor(() => stands() && !mesh.prev && !mesh.next, 20000, 'a quiet moment');
    assert.equal(at(), good);
    for (const h of others) h.answers = true;
    mesh.badHosts.clear();
    mesh.tunnel.switchAt = Infinity;

    // the webhost goes quiet in the middle: noticed, and the next one takes over
    const sid = mesh.tunnel.sid;
    good.answers = false;
    await waitFor(() => stands() && mesh.tunnel.sid !== sid && at() !== good, 8000, 'another webhost');
    good.answers = true;
    // the link breaks: at once
    const lost = at();
    const lostSid = mesh.tunnel.sid;
    const t0 = Date.now();
    p2p.peers.delete(lost.id);
    p2p.emit('peer-gone', lost);
    await waitFor(() => stands() && mesh.tunnel.sid !== lostSid, 5000, 'the next one after a broken link');
    const took = Date.now() - t0;
    p2p.peers.set(lost.id, lost);
    // the system refuses the change: traffic waits, and it is tried again
    sys.refuse = true;
    mesh.tunnel.switchAt = 0;
    const st = [];
    vpn.on('status', (x) => st.push(x.state));
    await sleep(400);
    sys.refuse = false;
    mesh.badHosts.clear();
    await waitFor(stands, 8000, 'a tunnel once the system takes it again');
    assert.ok(st.includes('error'));

    const trail = sys.trail.slice(start);
    assert.ok(!trail.includes('around'), `never around the tunnel: ${trail.join(' ')}`);
    // no webhost is left at all: with the kill switch nothing leaves; without it, only after the wait
    vpn.holdMs = 300;
    for (const h of hosts) h.busy = true;
    mesh.tunnel.expires = 0;
    await waitFor(() => vpn.status.state === (killSwitch ? 'blocked' : 'switching'), 3000, 'the wait');
    assert.equal(leads(), 'nowhere');
    await sleep(600);
    assert.equal(leads(), killSwitch ? 'nowhere' : 'around');
    talking = false;
    clearInterval(talk);
    mesh.stop();
    await vpn.disable();
    wgSock.close();
    ok(
      `the VPN moves on by itself (kill switch ${killSwitch ? 'on' : 'off'}): ${mesh.stats.switches} switches between three webhosts, one that led nowhere, one that went quiet, a broken link (${took} ms), a change the system refused, and no instant in which a packet would have gone around the tunnel`,
    );
  }

  // ... and the app's side of it: the kill switch from the moment it is turned on, the list of
  // links kept for the firewall, an older helper, and what an earlier run left behind
  {
    const lan = (ip) => ip.startsWith('127.') || ip.startsWith('192.168.1.');
    const wgInfo = { pub: wgLib.genKeypair().publicKey, port: 51820, ip: '10.66.0.2', dns: '1.1.1.1' };
    const psk = wgLib.genKeypair().publicKey;
    // this app's own DNS server: used where the helper can send DNS to it, and said where not
    for (const [platform, version, available, gives, why] of [
      ['linux', 5, true, { dns: '1.1.1.1', dnsPort: 5533 }, null],
      ['linux', 4, true, { dns: '1.1.1.1' }, /too old/],
      ['linux', 5, false, { dns: '1.1.1.1' }, /nftables/],
      ['darwin', 5, true, { dns: '1.1.1.1', dnsPort: 5533 }, null],
      ['win32', 4, true, { dns: '127.0.0.1' }, null],
      ['win32', 4, true, { dns: '1.1.1.1' }, /another program/],
    ]) {
      const code = platform === 'win32' && why ? 'EADDRINUSE' : null;
      const asked = [];
      const names = {
        stopped: 0,
        start: async () => {
          if (code) throw Object.assign(new Error('taken'), { code });
          return 5533;
        },
        stop() {
          this.stopped++;
        },
        info: () => ({ on: true }),
      };
      const guard = { available, on: available, armed: false };
      const v = new VpnController({
        platform,
        names,
        local: lan,
        helper: {
          handle: async (cmd) => {
            asked.push(cmd);
            if (cmd.op === 'status') return { version, up: false, guard };
            return { ok: true, guard, ...(cmd.op === 'up' && platform !== 'win32' ? { ownDns: !!cmd.dnsPort } : {}) };
          },
        },
      });
      v.platformSupported = () => true;
      await v.enable({});
      await v.onTunnel({ label: 'w', host: '203.0.113.9', wgInfo, psk, relayEndpoint: '127.0.0.1:40000' });
      const up = asked.find((c) => c.op === 'up');
      assert.deepEqual({ dns: up.dns, ...(up.dnsPort ? { dnsPort: up.dnsPort } : {}) }, gives, platform + version);
      assert.equal(v.info().ownDns, !why);
      if (why) assert.match(v.info().dnsWhy, why);
      else assert.equal(v.info().dnsWhy, null);
      await v.disable();
      assert.ok(names.stopped === 1 && !v.info().ownDns);
    }
    const mkHelper = (o = {}) => {
      const fh = {
        asked: [],
        up: false,
        on: false,
        armed: false,
        adopted: false,
        owner: null,
        fail: null,
        old: false,
        ...o,
        handle: async (cmd) => {
          fh.asked.push(cmd);
          if (fh.fail === cmd.op) throw new Error('helper said no');
          const g = () =>
            fh.old ? {} : { guard: { available: true, reason: null, on: fh.on, armed: fh.armed, adopted: fh.adopted } };
          switch (cmd.op) {
            case 'status':
              return fh.old ? { up: fh.up } : { version: 2, up: fh.up, owner: fh.owner, ...g() };
            case 'guard':
              if (fh.old) throw new Error('unknown command');
              fh.armed = !!cmd.on;
              fh.on = fh.armed || fh.up;
              if (cmd.owner) fh.owner = cmd.owner;
              return { ok: true, ...g() };
            case 'nodes':
              if (fh.old) throw new Error('unknown command');
              return { ok: true, ...g() };
            case 'up':
              fh.up = true;
              if (!fh.old && cmd.guard !== false) fh.on = true;
              if (cmd.owner) fh.owner = cmd.owner;
              return { ok: true, dnsBy: 'firewall', ...g() };
            case 'down':
              fh.up = false;
              if (cmd.disarm) fh.armed = false;
              fh.on = fh.armed;
              fh.adopted = false;
              return { ok: true, ...g() };
            default:
              return { ok: true, ...g() };
          }
        },
      };
      return fh;
    };
    const ops = (fh) => fh.asked.filter((c) => c.op !== 'status');
    const mkNet = () => {
      const p2p = Object.assign(new EventEmitter(), { peers: new Map(), pending: new Set(), gate: null, allow: null });
      const peer = (id, o) => ({
        id,
        initiator: true,
        close() {
          this.closed = true;
          p2p.peers.delete(id);
          p2p.pending.delete(this);
        },
        ...o,
      });
      p2p.peers
        .set('a', peer('a', { remoteHost: '203.0.113.6', dialAddr: '203.0.113.6:7447' }))
        .set(
          'w',
          peer('w', { remoteHost: '203.0.113.9', dialAddr: 'wss://203.0.113.9/assets/x', dialIp: '203.0.113.9' }),
        )
        .set('in', peer('in', { remoteHost: '198.51.100.20', initiator: false, socket: { localPort: 7447 } }))
        .set('self', peer('self', { remoteHost: '127.0.0.1', dialAddr: '127.0.0.1:7447' }))
        .set('gone', peer('gone', { remoteHost: '203.0.113.99', dialAddr: '203.0.113.99:7447', closed: true }));
      // (a link still being opened: only the name and the address the gate gave it are known)
      p2p.pending.add(
        peer('p', { remoteHost: 'unresolved.example', dialAddr: 'unresolved.example:7448', dialIp: '203.0.113.11' }),
      );
      return p2p;
    };
    const LINKS = ['203.0.113.11:7448', '203.0.113.6:7447', '203.0.113.9:443'];

    // kill switch on, firewall there: blocked from this moment, with this node's links let through
    const fh = mkHelper();
    const v = new VpnController({ helper: fh, local: lan, owner: 'aabbccdd00112233' });
    v.platformSupported = () => true;
    const p2p = mkNet();
    keepLinksOutside({ vpn: v, p2p });
    assert.deepEqual(v.permits(), { nodes: LINKS, inbound: ['198.51.100.20:7447'] });
    assert.equal(await p2p.gate('203.0.113.50:7447'), true, 'VPN off: links are opened as always');
    let info = await v.enable({ killSwitch: true, hosts: ['203.0.113.6', '203.0.113.6', ''] });
    assert.deepEqual(ops(fh), [
      { op: 'guard', on: true, owner: 'aabbccdd00112233', nodes: LINKS, inbound: ['198.51.100.20:7447'] },
    ]);
    assert.ok(v.guarded && v.armed && !v.routing && info.state === 'waiting');
    assert.deepEqual(info.firewall, { available: true, on: true, reason: null, armed: true });
    // a link is opened only once the firewall lets its address and port through
    fh.asked.length = 0;
    assert.equal(await p2p.gate('203.0.113.50:7447'), '203.0.113.50');
    assert.deepEqual(ops(fh), [
      { op: 'nodes', nodes: ['203.0.113.50:7447', ...LINKS].sort(), inbound: ['198.51.100.20:7447'] },
    ]);
    assert.equal(await p2p.gate('203.0.113.50:7447'), '203.0.113.50');
    assert.equal(ops(fh).length, 1, 'already let through: the helper is not asked again');
    assert.equal(await p2p.gate('wss://203.0.113.60/assets/x'), '203.0.113.60');
    assert.ok(ops(fh)[1].nodes.includes('203.0.113.60:443'), 'an HTTPS entrance: port 443');
    assert.equal(await p2p.gate('203.0.113.70'), false, 'no port: nothing the firewall could let through');
    fh.fail = 'nodes';
    assert.equal(await p2p.gate('203.0.113.80:7447'), false, 'the helper could not be told: not dialled');
    fh.fail = null;
    // the first tunnel: the lists go with it, in the same step
    fh.asked.length = 0;
    await v.onTunnel({
      label: 'w',
      host: '203.0.113.9',
      wgInfo,
      psk,
      relayEndpoint: '127.0.0.1:40000',
      keep: ['203.0.113.6'],
    });
    const up = ops(fh).find((c) => c.op === 'up');
    assert.ok(up && up.owner === 'aabbccdd00112233' && up.guard === undefined);
    assert.ok(up.nodes.includes('203.0.113.9:443') && up.nodes.includes('203.0.113.6:7447'));
    assert.deepEqual(up.inbound, []);
    assert.equal(v.info().dnsBy, 'firewall');
    // (the link from another node, and the one being opened to an address that is not routed
    // around this tunnel, were closed before the routes changed: rule 1)
    assert.ok(!p2p.peers.has('in') && !up.nodes.includes('203.0.113.11:7448'));
    // a link goes: its address comes off the list
    fh.asked.length = 0;
    p2p.peers.get('a').close();
    p2p.emit('peer-gone', {});
    await waitFor(() => ops(fh).some((c) => c.op === 'nodes'), 4000, 'the list to be sent again');
    assert.ok(!ops(fh)[0].nodes.includes('203.0.113.6:7447') && ops(fh)[0].nodes.includes('203.0.113.9:443'));
    // between tunnels the firewall stays, and so does the list
    fh.asked.length = 0;
    await v.onTunnelClosed();
    assert.deepEqual(ops(fh), [{ op: 'clear-peer' }]);
    assert.ok(v.guarded && v.status.state === 'blocked');
    // off: all of it
    await v.disable();
    assert.deepEqual(ops(fh)[1], { op: 'down', disarm: true });
    assert.ok(!v.guarded && !v.armed && !fh.on && v.info().firewall.on === false);

    // no kill switch: nothing before the tunnel, the firewall with it; between two tunnels
    // traffic waits, and goes out directly only when none has come for a while
    fh.asked.length = 0;
    await v.enable({ killSwitch: false });
    assert.deepEqual(ops(fh), []);
    assert.ok(!v.guarded);
    await v.onTunnel({ label: 'w', host: '203.0.113.9', wgInfo, psk, relayEndpoint: '127.0.0.1:40000' });
    assert.ok(v.guarded && !v.armed);
    fh.asked.length = 0;
    await v.onTunnelClosed();
    assert.deepEqual(ops(fh), [{ op: 'clear-peer' }]);
    assert.ok(v.guarded && v.routing && v.status.state === 'switching');
    // (the next one comes in time: nothing was ever open)
    v.holdMs = 150;
    await v.onTunnel({ label: 'w2', host: '203.0.113.9', wgInfo, psk, relayEndpoint: '127.0.0.1:40003' });
    await sleep(300);
    assert.ok(v.guarded && v.status.state === 'connected');
    assert.ok(!ops(fh).some((c) => c.op === 'down'));
    await v.onTunnelClosed();
    await waitFor(() => v.status.state === 'waiting', 3000, 'the wait to be over');
    assert.deepEqual(ops(fh)[ops(fh).length - 1], { op: 'down', disarm: true });
    assert.ok(!v.guarded && !v.routing);
    await v.disable();
    // turned off while it waits: off, and nothing happens later
    await v.enable({ killSwitch: false });
    await v.onTunnel({ label: 'w', host: '203.0.113.9', wgInfo, psk, relayEndpoint: '127.0.0.1:40000' });
    await v.onTunnelClosed();
    await v.disable();
    fh.asked.length = 0;
    await sleep(300);
    assert.deepEqual([ops(fh), v.status.state], [[], 'off']);

    // a helper from before the firewall: everything as it was, and the app knows why
    {
      const old = mkHelper({ old: true });
      const v2 = new VpnController({ helper: old, local: lan, owner: 'aabbccdd00112233' });
      v2.platformSupported = () => true;
      const net2 = mkNet();
      keepLinksOutside({ vpn: v2, p2p: net2 });
      const i2 = await v2.enable({ killSwitch: true, hosts: ['203.0.113.6'] });
      assert.deepEqual(ops(old), []);
      assert.deepEqual(i2.firewall, { available: false, on: false, reason: 'old-helper', armed: false });
      assert.equal(await net2.gate('203.0.113.50:7447'), true);
      await v2.onTunnel({ label: 'w', host: '203.0.113.9', wgInfo, psk, relayEndpoint: '127.0.0.1:40000' });
      const up2 = ops(old).find((c) => c.op === 'up');
      assert.ok(up2 && up2.nodes === undefined && up2.inbound === undefined && !v2.guarded);
      // (a node dialled now is routed around the tunnel first, as before, and that is all)
      assert.equal(await net2.gate('203.0.113.6:7447'), '203.0.113.6');
      const sp = ops(old)[ops(old).length - 1];
      assert.ok(sp.op === 'set-peer' && sp.nodes === undefined && sp.inbound === undefined);
      assert.equal(await net2.gate('203.0.113.9:443'), '203.0.113.9');
      assert.ok(!ops(old).some((c) => c.op === 'nodes' || c.op === 'guard'));
      await v2.onTunnelClosed();
      assert.deepEqual(ops(old)[ops(old).length - 1], { op: 'clear-peer' });
      await v2.disable();
      assert.deepEqual(ops(old)[ops(old).length - 1], { op: 'down', disarm: true });
    }
    // the firewall turned off in network.json: never asked for
    {
      const h3 = mkHelper();
      const v3 = new VpnController({ helper: h3, local: lan, firewall: false });
      v3.platformSupported = () => true;
      await v3.enable({ killSwitch: true });
      await v3.onTunnel({ label: 'w', host: '203.0.113.9', wgInfo, psk, relayEndpoint: '127.0.0.1:40000' });
      const up3 = ops(h3).find((c) => c.op === 'up');
      assert.ok(up3.guard === false && up3.nodes === undefined && !ops(h3).some((c) => c.op === 'guard'));
      await v3.disable();
    }
    // the kill switch could not be loaded: it works on routes between tunnels, as it did
    {
      const h4 = mkHelper({ fail: 'guard' });
      const v4 = new VpnController({ helper: h4, local: lan });
      v4.platformSupported = () => true;
      const i4 = await v4.enable({ killSwitch: true });
      assert.ok(i4.enabled && !v4.guarded && !v4.armed && i4.firewall.reason === 'helper said no');
    }
    // what an earlier run left behind is cleared at start: this app's own, or nobody's; never another app's
    {
      const mine = 'aabbccdd00112233';
      const tidy = async (state, owner = mine) => {
        const h = mkHelper(state);
        const c = new VpnController({ helper: h, owner });
        c.platformSupported = () => true;
        return [await c.tidy(), ops(h)];
      };
      assert.deepEqual(await tidy({ up: true, on: true, owner: mine }), [true, [{ op: 'down', disarm: true }]]);
      assert.deepEqual(await tidy({ on: true, armed: true, owner: mine }), [true, [{ op: 'down', disarm: true }]]);
      assert.deepEqual(await tidy({ up: true, on: true, owner: '0011223344556677' }), [false, []]);
      assert.deepEqual(
        await tidy({ up: true, owner: null }),
        [false, []],
        'no name on it: not known to be left behind',
      );
      assert.deepEqual(await tidy({ on: true, armed: true, adopted: true, owner: null }), [
        true,
        [{ op: 'down', disarm: true }],
      ]);
      assert.deepEqual(await tidy({ owner: mine }), [false, []], 'nothing there');
      assert.deepEqual(
        await tidy({ up: true, old: true }),
        [false, []],
        'an older helper says nothing about whose it is',
      );
      const h = mkHelper({ fail: 'status' });
      const c = new VpnController({ helper: h, owner: mine });
      c.platformSupported = () => true;
      assert.equal(await c.tidy(), false, 'no helper: nothing to clear');
    }
    ok(
      "the kill switch blocks from the moment it is turned on, with this node's links let through by address and port; a link is opened only after the firewall has it; the list follows the links; an older helper, or no firewall, works as before; what an earlier run of the app left behind is cleared at start, and another app's tunnel is left alone",
    );
  }

  // "Is anything getting out around the VPN?": what the check says for what it finds (the look
  // at the system is a stand-in here: DNS servers, IPv6, the address a website sees)
  {
    const { leakCheck, leakText } = require('../src/vpn/leakcheck');
    const lan = (ip) => ip.startsWith('127.') || ip.startsWith('192.168.1.');
    const mk = ({ info = {}, hs = { up: false, guard: { available: true, on: false, dns: null } }, io = {} } = {}) => {
      const vpn = {
        local: lan,
        helper: { handle: async () => hs },
        info: () => ({
          enabled: false,
          killSwitch: false,
          state: 'off',
          via: null,
          webhostIp: null,
          firewall: {
            available: !!(hs && hs.guard && hs.guard.available),
            on: !!(hs && hs.guard && hs.guard.on),
            reason: null,
          },
          dnsBy: null,
          ...info,
        }),
      };
      const calls = { connect6: 0, seen: 0 };
      const sys = {
        dns: () => ({ servers: ['192.168.1.1'], through: null }),
        v6: () => [],
        connect6: async () => {
          calls.connect6++;
          return false;
        },
        seen: async () => {
          calls.seen++;
          return { ip: '198.51.100.44', country: 'NL' };
        },
        helper: async () => {
          if (!hs) throw new Error('helper-missing');
          return hs;
        },
        ...io,
      };
      return { vpn, io: sys, calls };
    };
    const by = (r) => Object.fromEntries(r.checks.map((c) => [c.id, c]));
    const browserLook = {
      mode: 'prefer',
      using: 'browser',
      browser: 'Chrome 158',
      viaNodeTls: 0,
      hello: { looksLike: 'Chrome', chromium: true, ja4: 't13d1516h1_8daaf6152771_x', postQuantum: true },
    };
    const wssPeer = { disguised: true, inbound: false };
    const memory = {};

    // VPN off: nothing to judge, and the address seen is kept for later
    let t = mk();
    let r = await leakCheck({ ...t, memory });
    let c = by(r);
    assert.deepEqual(
      r.checks.map((x) => x.id),
      ['tunnel', 'firewall', 'dns', 'ipv6', 'address', 'links'],
    );
    assert.ok(r.worst === 'info' && !r.connected && !r.blocked);
    assert.ok(
      c.tunnel.status === 'info' && c.dns.status === 'info' && c.address.status === 'info' && c.ipv6.status === 'info',
    );
    assert.match(c.address.title, /198\.51\.100\.44/);
    assert.equal(memory.directIp, '198.51.100.44');
    assert.equal(t.calls.connect6, 0, 'no IPv6 attempt when the answer would mean nothing');

    // tunnel up, firewall on, DNS sent into the tunnel, the webhost's address seen: all good
    const up = { enabled: true, state: 'connected', via: 'webhost-1', webhostIp: '203.0.113.9', dnsBy: 'firewall' };
    const fwOn = { up: true, guard: { available: true, on: true, dns: '1.1.1.1' } };
    t = mk({
      info: up,
      hs: fwOn,
      io: { seen: async () => ({ ip: '203.0.113.9', country: 'DE' }), v6: () => ['2a01:db8::5'] },
    });
    r = await leakCheck({ ...t, memory, look: browserLook, peers: [wssPeer] });
    c = by(r);
    assert.equal(r.worst, 'ok', leakText(r));
    assert.ok(r.connected && c.firewall.status === 'ok' && c.dns.status === 'ok' && /to 1\.1\.1\.1/.test(c.dns.detail));
    assert.ok(c.ipv6.status === 'ok' && /firewall refuses IPv6/.test(c.ipv6.detail) && t.calls.connect6 === 1);
    assert.ok(c.address.status === 'ok' && /webhost, 203\.0\.113\.9/.test(c.address.title));
    assert.ok(c.links.status === 'ok' && /Chrome 158/.test(c.links.title) && /post-quantum/.test(c.links.detail));
    // (rules that something else had cleared, and the helper put back: said, with the firewall on again)
    t = mk({ info: up, hs: { up: true, guard: { available: true, on: true, dns: '1.1.1.1', restored: 2 } } });
    c = by(await leakCheck({ ...t, memory, look: browserLook, peers: [wssPeer] }));
    assert.ok(c.firewall.status === 'warn' && /put them back 2 times/.test(c.firewall.detail) && c.dns.status === 'ok');

    // this app answers DNS itself: said so, whatever server the system names
    t = mk({ info: { ...up, ownDns: true }, hs: fwOn });
    c = by(await leakCheck({ ...t, memory }));
    assert.ok(c.dns.status === 'ok' && /answers DNS itself/.test(c.dns.title));

    // the usual leak: no firewall, and the home router is the DNS server
    const noFw = { up: true }; // (an older helper says nothing of a firewall)
    t = mk({
      info: { ...up, dnsBy: null, firewall: { available: false, on: false, reason: 'old-helper' } },
      hs: noFw,
      io: { seen: async () => ({ ip: '203.0.113.200', country: 'DE' }) },
    });
    r = await leakCheck({ ...t, memory, look: browserLook, peers: [wssPeer] });
    c = by(r);
    assert.equal(r.worst, 'bad');
    assert.ok(c.dns.status === 'bad' && /192\.168\.1\.1 is on your local network/.test(c.dns.detail));
    assert.ok(
      c.firewall.status === 'warn' &&
        /older one/.test(c.firewall.detail) &&
        /Install the VPN helper again/.test(c.firewall.fix),
    );
    // (a webhost that sends traffic out from another address than its entrance's is not a leak)
    assert.ok(c.address.status === 'ok' && /198\.51\.100\.44 with the VPN off/.test(c.address.detail));
    // ... with a public DNS server instead, the routes carry it into the tunnel
    t = mk({
      info: { ...up, firewall: { available: false, on: false, reason: 'nftables (the nft command) is not installed' } },
      hs: { up: true, guard: { available: false, on: false, reason: 'nftables (the nft command) is not installed' } },
      io: { dns: () => ({ servers: ['9.9.9.9', '2620:fe::fe'], through: 'systemd-resolved' }) },
    });
    t.vpn.inside = () => true;
    c = by(await leakCheck({ ...t, memory }));
    assert.ok(c.dns.status === 'ok' && /through systemd-resolved/.test(c.dns.detail));
    assert.ok(/sudo apt install nftables/.test(c.firewall.fix));
    // ... or with systemd-resolved told to ask the tunnel's server (it still lists the router's: that is no leak)
    t = mk({
      info: {
        ...up,
        dnsBy: 'resolved',
        firewall: { available: false, on: false, reason: 'nftables (the nft command) is not installed' },
      },
      hs: {
        up: true,
        dnsBy: 'resolved',
        guard: { available: false, on: false, reason: 'nftables (the nft command) is not installed' },
      },
      io: { dns: () => ({ servers: ['192.168.1.1', '1.1.1.1'], through: 'systemd-resolved' }) },
    });
    c = by(await leakCheck({ ...t, memory }));
    assert.ok(c.dns.status === 'ok' && /told to ask the tunnel's DNS server/.test(c.dns.detail), c.dns.detail);
    // ... and a local program that answers DNS itself cannot be judged
    t = mk({
      info: { ...up, firewall: { available: false, on: false, reason: 'only on Linux in this version' } },
      hs: noFw,
    });
    t.io.dns = () => ({ servers: ['127.0.0.53'], through: null });
    c = by(await leakCheck({ ...t, memory }));
    assert.equal(c.dns.status, 'warn');
    assert.match(c.firewall.detail, /On this operating system the VPN works on routes alone/);

    // IPv6 that connects while a tunnel is up went around it; so did a request that shows the own address
    t = mk({
      info: { ...up, firewall: { available: false, on: false, reason: 'old-helper' } },
      hs: noFw,
      io: {
        connect6: async () => true,
        v6: () => ['2a01:db8::5'],
        seen: async () => ({ ip: '198.51.100.44', country: 'NL' }),
      },
    });
    r = await leakCheck({ ...t, memory });
    c = by(r);
    assert.ok(c.ipv6.status === 'bad' && /from 2a01:db8::5/.test(c.ipv6.detail));
    assert.ok(c.address.status === 'bad' && /your own address, 198\.51\.100\.44/.test(c.address.title));
    assert.equal(r.worst, 'bad');
    // (with nothing to compare with, the address is reported and not judged)
    t = mk({ info: up, hs: fwOn, io: { seen: async () => ({ ip: '203.0.113.77', country: null }) } });
    c = by(await leakCheck({ ...t, memory: {} }));
    assert.ok(c.address.status === 'info' && /once with the VPN off/.test(c.address.detail));
    // (and a tunnel that carries nothing right now is said to)
    t = mk({
      info: up,
      hs: fwOn,
      io: {
        seen: async () => {
          throw new Error('timeout');
        },
      },
    });
    assert.equal(by(await leakCheck({ ...t, memory })).address.status, 'warn');

    // kill switch, no tunnel: nothing must get out, and it is bad news when something does
    const armed = { up: false, guard: { available: true, on: true, armed: true, dns: null } };
    t = mk({ info: { enabled: true, killSwitch: true, state: 'waiting' }, hs: armed, io: { seen: async () => null } });
    r = await leakCheck({ ...t, memory });
    c = by(r);
    assert.ok(r.blocked && r.worst === 'ok', leakText(r));
    assert.ok(
      /blocked/.test(c.tunnel.title) && c.dns.status === 'ok' && c.address.status === 'ok' && c.ipv6.status === 'ok',
    );
    t = mk({
      info: { enabled: true, killSwitch: true, state: 'waiting' },
      hs: armed,
      io: { connect6: async () => true },
    });
    c = by(await leakCheck({ ...t, memory }));
    assert.ok(c.address.status === 'bad' && c.ipv6.status === 'bad');
    // (without a firewall the kill switch holds nothing back before the first tunnel: said plainly)
    t = mk({
      info: {
        enabled: true,
        killSwitch: true,
        state: 'waiting',
        firewall: { available: false, on: false, reason: 'old-helper' },
      },
      hs: noFw && { up: false },
    });
    c = by(await leakCheck({ ...t, memory }));
    assert.ok(c.tunnel.status === 'warn' && /goes out directly/.test(c.tunnel.detail));

    // another Umbra app's tunnel is checked like one's own; no helper at all is said too
    t = mk({ hs: fwOn });
    r = await leakCheck({ ...t, memory });
    assert.ok(r.connected && /Another Umbra app/.test(by(r).tunnel.detail) && by(r).dns.status === 'ok');
    t = mk({ hs: null, info: { firewall: { available: false, on: false, reason: null } } });
    assert.match(by(await leakCheck({ ...t, memory })).firewall.detail, /helper is not installed/);

    // how the links look: Node's TLS (the command-line wallet), plain addresses, both checks off
    t = mk({ info: up, hs: fwOn });
    c = by(
      await leakCheck({
        ...t,
        memory,
        look: { mode: 'node', using: 'node', reason: 'not the desktop app', hello: null, viaNodeTls: 2 },
        peers: [wssPeer],
      }),
    );
    assert.ok(c.links.status === 'warn' && /Node's TLS/.test(c.links.title));
    c = by(
      await leakCheck({ ...t, memory, look: browserLook, peers: [wssPeer, { disguised: false, inbound: false }] }),
    );
    assert.ok(c.links.status === 'warn' && /1 of this wallet's links is to a plain Umbra address/.test(c.links.detail));
    c = by(await leakCheck({ ...t, memory, peers: [{ disguised: false, inbound: false }] }));
    assert.ok(c.links.status === 'warn' && /plain Umbra addresses/.test(c.links.title));
    t = mk({ info: up, hs: fwOn });
    c = by(await leakCheck({ ...t, memory, traceUrl: false, ipv6: false }));
    assert.ok(c.address.status === 'info' && /turned off/.test(c.address.title) && /not tried/.test(c.ipv6.title));
    assert.deepEqual(t.calls, { connect6: 0, seen: 0 });
    assert.match(leakText(r), /^✓ A tunnel is up\n {4}Another Umbra app/);
    ok(
      'the leak check: all clear with the firewall on; DNS that goes to the home router, IPv6 that connects, a website that sees the own address and anything that gets past the kill switch are each called what they are, with what to do; what cannot be judged is not',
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
  const vpn = cli(['vpn', 'on', '--kill-switch', '--one-hop', '--via', hosts[1].url]);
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
  lw.mesh.proveMs = lw.mesh.silentMs = 1e9; // (no WireGuard here that would answer through a tunnel)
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
  // each webhost hands out its own address: the interface has the one its webhost expects
  // (with the kill switch it stayed the first one's until 1.10.0, and nothing came through)
  {
    const hosting = nodes.find((e) => e.wallet.address === lw.mesh.tunnel.hostAddr);
    assert.equal(helper.state.address, hosting.vpnServer.peers.get(lw.mesh.tunnel.sid).ip);
    assert.ok(
      calls.some((x) => x.startsWith('wg set umbra0 private-key')) ||
        lw.vpn.keys.publicKey === lw.mesh.tunnel.keys.publicKey,
    );
    ok(
      'changing webhosts with the kill switch on: the interface takes the address the new webhost gave out, and a key of its own for each tunnel',
    );
  }
  lw.stop();
  await lw.vpnStopping;

  // 2c) two hops
  {
    calls.length = 0;
    const two = new LightEngine(path.join(cdir, 'two'), {
      network: { genesis, seeds: hosts.map((h) => h.url), lightPollMs: 500, meshTickMs: 300, routeSameHost: true },
      vpnController: new VpnController({ helper, local: () => false }),
    });
    await two.init();
    two.setup(PASS);
    two.mesh.proveMs = two.mesh.silentMs = 1e9;
    await waitFor(() => two.webhosts.size === 2 && two.p2p.peers.size >= 2, 30000, 'the wallet to know both webhosts');
    await two.vpnEnable({ killSwitch: true, twoHop: true });
    const said = nodes.map(() => []); // what each webhost is told about tunnels
    nodes.forEach((e, i) =>
      e.p2p.on('direct', (t, d, p) => /^(tun|hop)-/.test(t) && said[i].push({ t, d, from: p.id })),
    );
    const seen = new Set();
    const up = () => two.mesh.tunnel && two.mesh.tunnel.ok && two.vpn.status.state === 'connected';
    for (let k = 0; k < 14 && (k < 3 || seen.size < 2); k++) {
      await waitFor(up, 60000, 'a tunnel over two webhosts');
      const t = two.mesh.tunnel;
      const entry = nodes.find((e) => e.wallet.address === t.hostAddr);
      const exit = nodes.find((e) => e.wallet.address === t.exit.address);
      assert.ok(entry && exit && entry !== exit);
      seen.add(exit.wallet.address);
      // the exit's WireGuard has the customer's key and address, the entry's has nothing of it
      const rec = exit.vpnServer.peers.get(t.exit.sid);
      assert.deepEqual([rec.pub, rec.ip], [t.keys.publicKey, helper.state.address]);
      assert.ok(![...entry.vpnServer.peers.values()].some((x) => x.pub === t.keys.publicKey));
      assert.equal(exit.mesh.hosting.get(t.exit.sid).peerId, entry.p2p.id, 'the exit knows the entry as its customer');
      // packets go to the exit and come back
      const s = dgram.createSocket('udp4');
      const back = [];
      s.on('message', (m) => back.push(String(m)));
      await new Promise((res) => {
        s.bind(0, '127.0.0.1', res);
      });
      for (let j = 0; j < 10 && !back.length; j++) {
        s.send(Buffer.from('two'), t.relay.address().port, '127.0.0.1');
        await sleep(150);
      }
      s.close();
      assert.equal(back[0], `${'ABC'[nodes.indexOf(exit) - 1]}:two`);
      const v = two.vpn.info();
      assert.ok(v.twoHop && v.entry.address === t.hostAddr && v.webhostAddr === t.exit.address);
      t.expires = Date.now() - 1;
      await waitFor(() => two.mesh.tunnel !== t, 15000, 'that tunnel to end');
      await waitFor(
        () => !exit.vpnServer.peers.has(t.exit.sid) && !entry.mesh.hopBack.has(t.exit.sid),
        5000,
        'both webhosts to let go of it',
      );
    }
    assert.equal(seen.size, 2, 'the exit changes');
    // nothing the webhosts told each other names the customer; nothing the entry was told names the WireGuard key or the lifetime inside
    for (const l of said)
      for (const m of l) {
        const text = JSON.stringify(m.d);
        if (m.t.startsWith('hop-'))
          assert.ok(!text.includes(two.p2p.id) && !text.includes(two.wallet.address) && m.from !== two.p2p.id);
        if (m.t === 'tun-open' && m.from === two.p2p.id) {
          // (one with "like" stands in for the VPN and was asked for before it was turned on: the key in it is no
          // one's. One without "via" is a chance tunnel without the VPN, asked for just before too)
          if (m.d.like) {
            assert.ok(l.indexOf(m) < l.findIndex((x) => x.d.via) || !l.some((x) => x.d.via), 'none once the VPN is on');
            continue;
          }
          assert.ok(
            !/wgPub/.test(text) &&
              (m.d.via || (!m.d.relay && l.filter((x) => x.t === 'tun-open' && x.from === m.from).indexOf(m) === 0)),
          );
        }
      }
    // one webhost takes no more tunnels: no exit but it, or no entry. Never one hop instead
    await waitFor(up, 60000, 'one more');
    nodes[2].mesh.refuseTunnels = true;
    two.mesh.tunnel.expires = Date.now() - 1;
    await sleep(6000);
    assert.ok(!up() && two.vpn.status.state === 'blocked', two.vpn.status.state);
    // (the exit's record of an earlier tunnel may still be there: it goes when that tunnel's time is up)
    const direct = [...nodes[1].vpnServer.peers.keys()].filter((sid) => {
      const h = nodes[1].mesh.hosting.get(sid);
      return h && h.peerId === two.p2p.id;
    });
    assert.deepEqual(direct, [], 'no tunnel with one hop from it');
    for (const o of ops) two.mesh.badExits.set(o.address, Date.now()); // (no exit left at all: said)
    await waitFor(() => /two hops need/.test(two.vpn.info().why || ''), 5000, 'the reason to be said');
    nodes[2].mesh.refuseTunnels = false;
    two.mesh.badExits.clear();
    await waitFor(up, 60000, 'tunnels again');
    // the exit goes away under a tunnel: the customer hears of it from the entry
    const t = two.mesh.tunnel;
    const entry = nodes.find((e) => e.wallet.address === t.hostAddr);
    const link = [...entry.p2p.peers.values()].find((p) => p.wallet === t.exit.address);
    link.close('test');
    // (when the two are linked again at once, the tunnel goes on over the new link; when only the
    // exit noticed the break, it says so at the next packet)
    const exit = nodes.find((e) => e.wallet.address === t.exit.address);
    await sleep(3000);
    if (two.mesh.tunnel === t) {
      if (exit.mesh.hosting.has(t.exit.sid)) exit.mesh._closeHosted(t.exit.sid, exit.mesh.hosting.get(t.exit.sid));
      const s = dgram.createSocket('udp4');
      await waitFor(
        () => {
          if (two.mesh.tunnel === t && t.relay)
            s.send(Buffer.from('still there?'), t.relay.address().port, '127.0.0.1');
          return two.mesh.tunnel !== t;
        },
        20000,
        'the tunnel to end with its exit',
      );
      s.close();
    }
    // an entry that answers in the exit's place is found out
    const fake = {
      sid: 'cd'.repeat(16),
      peerId: 'x',
      exit: { sid: 'ab'.repeat(16), back: Buffer.alloc(32, 1) },
      ok: false,
    };
    two.mesh.tunnel = fake;
    await assert.rejects(
      two.mesh._direct(
        'tun-ok',
        { sid: fake.sid, hop: C.aeadSeal(Buffer.alloc(32, 2), Buffer.from('{}'), fake.exit.sid) },
        { id: 'x', send() {} },
      ),
      /not from the exit webhost/,
    );
    assert.equal(two.mesh.tunnel, null);
    two.stop();
    await two.vpnStopping;
    ok(
      "two hops: WireGuard runs to the second webhost and its packets go through the first and back; the exit knows only the entry, the entry has neither key nor address of the tunnel; both let go when it ends; with one webhost out no tunnel opens rather than one with one hop; an answer that is not the exit's own is refused",
    );
  }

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
