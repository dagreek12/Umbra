'use strict';
/*
 * Multi-node network test: starts real Umbra nodes on localhost TCP ports and checks
 * BFT consensus, sync, fault tolerance, slashing, tunnels and the faucet.
 * Run: npm run test:network
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { UmbraEngine } = require('../src/core/engine');
const { LightEngine } = require('../src/light/engine');
const { VpnHelper } = require('./vpn-helper');
const { Chain, DECIMALS, signVote } = require('../src/core/chain');
const { Keystore } = require('../src/core/wallet');

const PASS = 'network test passphrase';
const BASE = 27440 + Math.floor(Math.random() * 400);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-net-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await sleep(100);
  }
  throw new Error('timed out waiting for: ' + what);
}

const FAST = { blockMs: 250, timeouts: { propose: 1500, prevote: 700, precommit: 700, delta: 300 } };

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);

  // 1. "Ceremony": four operators make their own wallets; founder = operator 0.
  const ops = [];
  for (let i = 0; i < 4; i++) {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey });
  }
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-nettest',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      webhost: i === 1 || i === 2 ? { endpoint: `127.0.0.1:${BASE + i}`, kemPub: o.kemPub } : undefined,
    })),
    sites: ['https://www.wikipedia.org'],
    params: { serviceEpoch: 20, serviceGrace: 3 },
  });

  const nodes = [];
  const serverCalls = [];
  const fakeServerExec = async (cmd, args, input) => {
    serverCalls.push({ cmd, args, input });
    return cmd === 'ip' ? 'default via 192.0.2.1 dev eth0 proto dhcp' : '';
  };
  async function startNode(i, extra = {}) {
    if (i === 1 || i === 2) extra = { vpnServer: { enabled: true, port: 51820 + i }, ...extra };
    if (i === 1)
      extra = {
        ws: { host: '127.0.0.1', port: BASE + 60, path: '/static/t3st' },
        publicUrl: `ws://127.0.0.1:${BASE + 60}/static/t3st`,
        ...extra,
      };
    if (i === 0) extra = { faucet: { amountUmb: 1000 }, api: { port: BASE + 50, host: '127.0.0.1' }, ...extra };
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: FAST.blockMs,
      vpnServerExec: fakeServerExec,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        seeds: i === 0 ? [] : [`127.0.0.1:${BASE}`],
        timeouts: FAST.timeouts,
        blockMs: FAST.blockMs,
        ...extra,
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes[i] = e;
    return e;
  }
  for (let i = 0; i < 4; i++) await startNode(i);
  const live = () => nodes.filter((x) => x && x.running);

  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= 2), 40000, 'peers to connect');
  ok('4 validator nodes connected over TCP with ML-KEM + ML-DSA handshakes');

  await waitFor(() => nodes.every((e) => e.chain.height >= 5), 40000, 'height 5 on all nodes');
  const h5 = nodes.map((e) => e.chain.getBlock(5).hash);
  assert.ok(h5.every((x) => x === h5[0]));
  assert.ok([1, 2, 3, 4, 5].every((h) => nodes[0].chain.getBlock(h).commit.sigs.length >= 3));
  ok('BFT consensus: all nodes committed identical blocks, each with >2/3-stake precommit certificates');

  // 2. a transaction gossiped from one node lands everywhere
  const friend = 'umb1' + 'ab'.repeat(20);
  nodes[0].send({ to: friend, amount: 1234 });
  await waitFor(
    () => nodes.every((e) => e.chain.state.bal(friend) === 1234 * DECIMALS),
    20000,
    'transfer to propagate',
  );
  ok('transaction gossiped from node 0 was included and applied on every node');

  // 3. one validator (25% stake) goes offline: chain keeps going
  nodes[3].stop();
  nodes[3].running = false;
  let base = nodes[0].chain.height;
  await waitFor(() => live().every((e) => e.chain.height >= base + 4), 60000, 'progress with 3/4 online');
  ok(
    `one validator offline (25% of stake): chain kept finalizing (#${base} -> #${nodes[0].chain.height}), skipping its turns via round changes`,
  );

  // 4. two offline (50%): chain must halt rather than fork
  nodes[2].stop();
  nodes[2].running = false;
  await sleep(1500);
  base = nodes[0].chain.height;
  await sleep(6000);
  assert.ok(nodes[0].chain.height <= base + 1 && nodes[1].chain.height <= base + 1);
  ok('half the stake offline: no block finalized without a 2/3 quorum (safety over liveness)');

  // 5. they come back, sync and the chain resumes
  await startNode(2);
  await startNode(3);
  base = nodes[0].chain.height;
  await waitFor(() => nodes.every((e) => e.running && e.chain.height >= base + 3), 60000, 'recovery');
  const hh = Math.min(...nodes.map((e) => e.chain.height));
  assert.ok(nodes.every((e) => e.chain.getBlock(hh).hash === nodes[0].chain.getBlock(hh).hash));
  ok(`restarted validators re-verified their saved chain, synced and consensus resumed (#${nodes[0].chain.height})`);

  // 6. a customer LIGHT wallet (headers + proofs only, outbound only) joins late
  const cdir = path.join(root, 'customer');
  const helperCalls = [];
  const confDir = path.join(root, 'wgconf');
  const helper = new VpnHelper({
    confDir,
    exec: async (cmd, args, input) => {
      helperCalls.push({ cmd, args, input });
      return '';
    },
  });
  // the customer knows ONLY the disguised entrance of node 1 (as if Apache2 served it on 443)
  const cust = new LightEngine(cdir, {
    network: {
      genesis,
      seeds: [`ws://127.0.0.1:${BASE + 60}/static/t3st`],
      blockMs: FAST.blockMs,
      lightPollMs: 500,
      meshTickMs: 100000,
    },
    vpnHelper: helper,
  });
  await cust.init();
  cust.setup(PASS);
  await waitFor(
    () => cust.lc.height >= nodes[0].chain.height - 1 && cust.accountHeight > 0,
    30000,
    'light wallet sync',
  );
  assert.ok(cust.p2p.peerList().some((p) => p.disguised));
  ok(
    `light wallet joined through the disguised WebSocket entrance, verified ${cust.lc.height} headers by their commits and its account by Merkle proof`,
  );

  // link shaping on the disguised link: what an observer of the HTTPS stream gets to see
  {
    const link = [...cust.p2p.peers.values()].find((p) => p.shaped);
    assert.ok(link, 'the disguised link is shaped (both ends understand padding and chaff)');
    const sizes = [];
    const write = link.socket.write.bind(link.socket);
    link.socket.write = (buf) => {
      sizes.push(buf.length);
      return write(buf);
    }; // each write = one encrypted frame
    const chaffBefore = link.coverOut;
    link.send('getstatus', {}); // a tiny real message
    await new Promise((r) => setTimeout(r, 3000)); // the link sits idle apart from that
    link.socket.write = write;
    const classes = new Set([1024, 2048, 3072, 4096, 8192, 12288, 16384]);
    const odd = sizes.filter((n) => !classes.has(n - 4 - 16) && (n - 4 - 16) % 16384 !== 0); // length prefix + GCM tag around the padded frame
    assert.deepEqual(odd, [], `frames outside the size classes: ${odd.join(', ')}`);
    assert.ok(sizes.length >= 3, `only ${sizes.length} frames in 3 s: chaff should keep an idle link busy`);
    assert.ok(link.coverOut > chaffBefore);
    const plain = [...nodes[0].p2p.peers.values()].find((p) => !p.shaped);
    assert.ok(plain, 'ordinary TCP links between validators are not shaped (no cost there)');
    ok(
      `link shaping: on the disguised link every frame is padded to a size class (${[...new Set(sizes.map((n) => n - 20))].sort((a, b) => a - b).join(', ')} bytes) and an idle link still carries chaff (${sizes.length} frames in 3 s); validator TCP links are left alone`,
    );
  }

  // 7. testnet faucet, seen by the light wallet through proofs
  cust.requestFaucet();
  await waitFor(() => cust.account.b === 1000 * DECIMALS, 30000, 'faucet');
  cust.requestFaucet();
  await sleep(3000);
  assert.equal(nodes[0].chain.state.bal(cust.wallet.address), 1000 * DECIMALS);
  const friend2 = 'umb1' + 'cd'.repeat(20);
  cust.send({ to: friend2, amount: 10 });
  await waitFor(() => nodes[0].chain.state.bal(friend2) === 10 * DECIMALS, 30000, 'light wallet transfer');
  ok('faucet paid 1,000 test UMB once; the light wallet saw it by proof and sent a transaction the network accepted');

  // 8. system-wide VPN: light wallet meets a webhost; WireGuard keys agreed through the ML-KEM tunnel
  await cust.vpnEnable({ killSwitch: true });
  for (let i = 0; i < 300 && !(cust.mesh.tunnel && cust.mesh.tunnel.vpn); i++) {
    cust.mesh.tick();
    await sleep(40);
  }
  for (let i = 0; i < 10; i++) {
    cust.mesh.tick();
    await sleep(60);
  }
  const ms = cust.mesh.stats;
  assert.ok(ms.tunnelsOpened > 0 && ms.framesVerified > 0 && ms.frameFailures === 0, JSON.stringify(ms));
  const up = helperCalls.find((c) => c.cmd === 'wg-quick' && c.args[0] === 'up');
  assert.ok(up, 'client helper brought the interface up');
  const conf = fs.readFileSync(path.join(confDir, 'umbra0.conf'), 'utf8');
  const clientPsk = /PresharedKey = (\S+)/.exec(conf)[1];
  const add = serverCalls.find((c) => c.cmd === 'wg' && c.args[0] === 'set' && c.args.includes('preshared-key'));
  assert.ok(add && add.input.trim() === clientPsk, 'both ends derived the same pre-shared key');
  assert.ok(add.args.includes(cust.vpn.keys.publicKey));
  const allowed = /AllowedIPs = (.*)/
    .exec(conf)[1]
    .split(', ')
    .filter((c) => c !== '::/0');
  const toN = (ip) => ip.split('.').reduce((n, o) => ((n << 8) >>> 0) + +o, 0) >>> 0;
  const covers = (ip) =>
    allowed.filter((c) => {
      const [b, len] = c.split('/');
      return +len === 0 || toN(ip) >>> (32 - len) === toN(b) >>> (32 - len);
    }).length;
  assert.ok(
    /Endpoint = 127\.0\.0\.1:\d+/.test(conf) &&
      covers('127.0.0.1') === 0 &&
      covers('8.8.8.8') === 1 &&
      covers('203.0.113.9') === 1,
    conf,
  );
  assert.equal(cust.vpn.info().state, 'connected');
  ok(
    'system VPN: webhost added the light wallet as a WireGuard peer; both sides derived the same ML-KEM pre-shared key; all traffic except the link to the webhost routed into the tunnel',
  );

  // WireGuard packets really travel inside the link: fake WireGuard servers echo, a fake local WireGuard sends
  const dgram = require('dgram');
  const echoes = [51821, 51822].map((port) => {
    const s = dgram.createSocket('udp4');
    s.on('message', (m, r) => s.send(Buffer.concat([Buffer.from('echo:'), m]), r.port, r.address));
    s.bind(port, '127.0.0.1');
    return s;
  });
  const relayPort = +/Endpoint = 127\.0\.0\.1:(\d+)/.exec(conf)[1];
  const localWg = dgram.createSocket('udp4');
  const reply = new Promise((res) => localWg.on('message', (m) => res(m.toString())));
  await new Promise((r) => localWg.bind(0, '127.0.0.1', r));
  for (let k = 0; k < 3; k++) {
    localWg.send(Buffer.from('wireguard-handshake'), relayPort, '127.0.0.1');
    await sleep(150);
  }
  assert.equal(await Promise.race([reply, sleep(5000).then(() => 'timeout')]), 'echo:wireguard-handshake');
  localWg.close();
  echoes.forEach((e) => e.close());
  ok(
    'WireGuard UDP packets travelled client -> encrypted link -> webhost -> its WireGuard port and back (no UDP on the wire)',
  );
  cust.mesh.tunnel.expires = 0;
  cust.mesh.tick();
  await sleep(200);
  assert.ok(
    helperCalls.some((c) => c.cmd === 'wg' && c.args.includes('remove')) && cust.vpn.info().state === 'blocked',
  );
  ok('tunnel expiry with the kill switch on removed the peer and blocked traffic until the next tunnel');

  // webhost pool: the receipt the customer signed at tunnel close gets claimed and paid
  assert.ok(cust.mesh.stats.receiptsSigned > 0);
  await waitFor(() => nodes[1].earnings.total + nodes[2].earnings.total > 0, 90000, 'webhost payout');
  const paidHost = nodes[1].earnings.total > 0 ? nodes[1] : nodes[2];
  ok(
    `webhost pool: customer signed a receipt when its tunnel closed; the webhost claimed it and was paid ${paidHost.earnings.lastPayout.amount / DECIMALS} UMB at the end of the period`,
  );

  // public API for the website
  const api = async (p) =>
    JSON.parse(
      await new Promise((res, rej) =>
        require('http')
          .get(`http://127.0.0.1:${BASE + 50}${p}`, (r) => {
            let d = '';
            r.on('data', (c) => (d += c));
            r.on('end', () => res(d));
          })
          .on('error', rej),
      ),
    );
  const status = await api('/api/status');
  const blocks = await api('/api/blocks?limit=5');
  const b2 = await api('/api/block/2');
  assert.ok(
    status.height > 5 &&
      status.validators >= 3 &&
      blocks.length === 5 &&
      b2.signers.length >= 3 &&
      status.service.webhostPercent === 40,
  );
  ok(
    `public API: height #${status.height}, ${status.validators} validators, avg block ${status.avgBlockMs} ms, latest blocks and signers served read-only`,
  );

  // 9. double-signing gets slashed
  const v1 = nodes[1].wallet;
  const victimStake = nodes[0].chain.state.stake(v1.address);
  const H = nodes[0].consensus.h;
  const a = signVote(v1, genesis.chainId, H, 0, 'prevote', 'aa'.repeat(32));
  const b = signVote(v1, genesis.chainId, H, 0, 'prevote', 'bb'.repeat(32));
  for (const vote of [a, b]) {
    const m = { kind: 'vote', ...vote };
    nodes[0].p2p.gossip('cons', m);
    nodes[0].consensus.handle(m);
  }
  await waitFor(() => nodes[0].chain.state.stake(v1.address) === 0, 30000, 'slashing');
  const ub = nodes[0].chain.state.unbonding.filter((u) => u.address === v1.address).reduce((t, u) => t + u.amount, 0);
  assert.equal(ub, victimStake - Math.floor(victimStake * 0.05));
  assert.equal(nodes[0].chain.state.totalSupply(), 1e9 * DECIMALS);
  ok('double-signing validator detected, 5% of its stake slashed to the reserve and the rest ejected');
  base = nodes[0].chain.height;
  await waitFor(() => nodes[0].chain.height >= base + 3, 40000, 'progress after slashing');
  ok('network kept finalizing with the remaining validators');

  // 10. a node from a different genesis is refused
  const evilGen = Chain.buildGenesis({
    ...genesis,
    timestamp: genesis.timestamp + 1,
    bootstrap: genesis.bootstrap.map(({ address, pubKey }) => ({ address, pubKey })),
    sites: [],
  });
  const edir = path.join(root, 'evil');
  const evil = new UmbraEngine(edir, {
    mode: 'network',
    network: { genesis: evilGen, listen: false, seeds: [`127.0.0.1:${BASE}`] },
  });
  await evil.init();
  evil.setup(PASS);
  await sleep(3000);
  assert.equal(evil.p2p.peers.size, 0);
  ok('a node built on a different genesis is refused during the handshake');

  // 11. tampered commit is rejected on reload
  const lines = [0, 1, 2, 3].map((h) => JSON.parse(JSON.stringify(nodes[0].chain.getBlock(h))));
  lines[2].commit.sigs = lines[2].commit.sigs.slice(0, 1);
  assert.throws(() => Chain.fromBlocks(lines), /2\/3/);
  ok('a block whose commit lacks 2/3 of stake is rejected');

  for (const e of [...nodes, cust, evil]) e.stop();
  await sleep(300);
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} network checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
