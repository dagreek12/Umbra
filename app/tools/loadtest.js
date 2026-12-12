#!/usr/bin/env node
'use strict';
/**
 * Throughput test on a real local network, with real post-quantum crypto.
 *
 *   node tools/loadtest.js [--validators 4] [--senders 200] [--per 25] [--block-ms 4000]
 *
 * Starts the validators as separate processes (scripts/node.js), funds the senders from
 * the founder, then floods pre-signed transfers into the network from a separate
 * gossip-only peer (like many wallets would) and measures:
 *   - sustained throughput: transfers included per second while there was a backlog
 *   - bytes each validator received per transfer (network cost, independent of hardware)
 *   - CPU each validator spent per transfer
 * Everything runs on this one machine, so absolute TPS reflects its cores.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const C = require('../src/core/crypto');
const { Chain, signTx, PARAMS, DECIMALS } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { P2PNode } = require('../src/p2p/node');

const args = Object.fromEntries(process.argv.slice(2).reduce((a, x, i, all) => (x.startsWith('--') ? [...a, [x.slice(2), all[i + 1] && !all[i + 1].startsWith('--') ? all[i + 1] : true]] : a), []));
const V = +args.validators || 4;
const SENDERS = +args.senders || 200;
const PER = +args.per || 25;
const BLOCK_MS = +args['block-ms'] || 4000;
const ROOT = path.resolve(__dirname, '..');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const BASE = 31000 + Math.floor(Math.random() * 500);

function cpuOf(pid) { // user+system seconds of a process and its threads
  try { const f = fs.readFileSync(`/proc/${pid}/stat`, "utf8").split(") ")[1].split(" "); return (+f[11] + +f[12]) / 100; } catch (_) { return 0; }
}

(async () => {
  const P = await C.init();
  console.log(`crypto: ${P.name} | ${P.sigAlg}`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-load-'));
  const PASS = 'load test passphrase 1';
  fs.writeFileSync(path.join(tmp, 'pass'), PASS + '\n');
  const ops = [];
  for (let i = 0; i < V; i++) {
    const dir = path.join(tmp, 'v' + i);
    const kp = new Keystore(dir).create(PASS);
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json'), 'utf8'));
    ops.push({ dir, kp, address: kp.address, pubKey: rec.publicKey });
  }
  const genesis = Chain.buildGenesis({ chainId: 'umbra-load', timestamp: Date.now(), founder: ops[0].address, founderPubKey: ops[0].pubKey, bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })), sites: [] });
  fs.writeFileSync(path.join(tmp, 'genesis.json'), JSON.stringify(genesis));
  const procs = ops.map((o, i) => {
    const seeds = ops.map((_, j) => `127.0.0.1:${BASE + j}`).filter((_, j) => j !== i).join(',');
    // --mixed <dir>: the first half of the validators run an older copy of Umbra from <dir>
    const root = args.mixed && i < V / 2 ? path.resolve(String(args.mixed)) : ROOT;
    const a = [path.join(root, 'scripts', 'node.js'), '--data', o.dir, '--genesis', path.join(tmp, 'genesis.json'), '--port', String(BASE + i), '--host', '127.0.0.1', '--seeds', seeds, '--passphrase-file', path.join(tmp, 'pass'), '--api-port', String(BASE + 100 + i), '--api-host', '127.0.0.1', '--verify-threads', String(args.threads || 1), '--block-ms', String(BLOCK_MS)];
    if (root !== ROOT) a.splice(a.indexOf('--block-ms'), 2); // older copies may lack newer flags
    const prof = args.profile && i === 1 ? ['--cpu-prof', '--cpu-prof-dir', path.join(tmp, 'prof')] : [];
    const p = spawn(process.execPath, [...prof, ...a], { stdio: ['ignore', fs.openSync(path.join(tmp, `v${i}.log`), 'a'), fs.openSync(path.join(tmp, `v${i}.log`), 'a')] });
    return p;
  });
  const api = (i, p) => fetch(`http://127.0.0.1:${BASE + 100 + i}${p}`).then((r) => r.json());
  const status = (i) => api(i, '/api/status');
  const stop = () => procs.forEach((p) => { try { p.kill(); } catch (_) {} });
  process.on('exit', stop);
  for (let k = 0; k < 120; k++) { await sleep(500); try { const s = await Promise.all(ops.map((_, i) => status(i))); if (s.every((x) => x.height >= 2 && x.peers >= V - 1)) break; } catch (_) {} }

  // a gossip-only peer, like a wallet would use
  const client = new P2PNode({ chainId: genesis.chainId, genesisHash: genesis.hash, identity: newKeypair(), listen: false, seeds: ops.map((_, j) => `127.0.0.1:${BASE + j}`), maxPeers: V, caps: ['light'] });
  await client.start();
  for (let k = 0; k < 60 && client.peers.size < V; k++) await sleep(250);

  // fund the senders from the founder, 60 per block (pending limit per sender)
  const founder = ops[0].kp;
  const senders = Array.from({ length: SENDERS }, () => newKeypair());
  let nonce = 0;
  for (let b = 0; b < SENDERS; b += 60) {
    for (const k of senders.slice(b, b + 60)) client.gossip('tx', signTx({ type: 'transfer', to: k.address, amount: 1000 * DECIMALS, nonce: ++nonce, fee: PARAMS.MIN_FEE }, founder, genesis.chainId));
    for (let w = 0; w < 120; w++) { await sleep(500); const s = await api(0, `/api/address/${senders[Math.min(b + 59, SENDERS - 1)].address}`); if (+s.balance > 0) break; }
  }
  console.log(`network up: ${V} validators, ${SENDERS} funded senders; block every ${BLOCK_MS} ms`);

  // pre-sign the load so signing doesn't limit the test
  const t0 = Date.now();
  const load = [];
  for (let n = 1; n <= PER; n++) for (const k of senders) load.push(signTx({ type: 'transfer', to: senders[(Math.random() * SENDERS) | 0].address, amount: DECIMALS / 100, nonce: n, fee: PARAMS.MIN_FEE }, k, genesis.chainId, { withPubKey: n === 1 }));
  const bytesPerTx = load.reduce((t, x) => t + JSON.stringify(x).length, 0) / load.length;
  console.log(`signed ${load.length} transfers in ${((Date.now() - t0) / 1000).toFixed(1)} s (avg ${Math.round(bytesPerTx)} bytes each as JSON)`);

  const before = await Promise.all(ops.map((_, i) => status(i)));
  const cpu0 = procs.map((p) => cpuOf(p.pid));
  const h0 = before[0].height;
  const start = Date.now();
  // offer the load in waves, one nonce level at a time, so senders' order is kept
  // each sender talks to one node, as a wallet would; the network spreads it from there
  const entry = [...client.peers.values()];
  // --rate <tx/s>: offer the load at a steady rate, as many wallets would (0 = all at once)
  const RATE = +(args.rate || 0);
  for (let n = 0; n < PER; n++) {
    const wave = load.slice(n * SENDERS, (n + 1) * SENDERS);
    for (let j = 0; j < wave.length; j += 100) {
      wave.slice(j, j + 100).forEach((tx, i) => entry[(j + i) % entry.length].send('gossip', { kind: 'tx', body: tx }));
      if (RATE) { const due = start + ((n * SENDERS + j + 100) / RATE) * 1000; if (due > Date.now()) await sleep(due - Date.now()); }
    }
    if (!RATE) await sleep(50);
  }
  let included = 0; let firstAt = null; let lastAt = null; let h = h0;
  const target = load.length;
  for (let k = 0; k < 2400 && included < target; k++) {
    await sleep(500);
    const s = await status(0);
    if (s.height > h) {
      const blocks = (await api(0, `/api/blocks?limit=50`).catch(() => [])).filter((b) => b.height > h && b.height > h0).sort((x, y) => x.height - y.height);
      for (const b of blocks) { if (b.txCount) { included += b.txCount; if (!firstAt) firstAt = b.timestamp - BLOCK_MS; lastAt = b.timestamp; } h = Math.max(h, b.height); }
    }
  }
  if (args.verbose) {
    const bl = (await api(0, '/api/blocks?limit=50')).filter((b) => b.height > h0).sort((x, y) => x.height - y.height);
    console.log('blocks: ' + bl.map((b, i) => `#${b.height} ${b.txCount} tx${i ? ` +${((b.timestamp - bl[i - 1].timestamp) / 1000).toFixed(1)}s` : ''}`).join(', '));
    console.log('load generator CPU: ' + (process.cpuUsage().user / 1e6).toFixed(1) + ' s user');
  }
  const after = await Promise.all(ops.map((_, i) => status(i)));
  const cpu1 = procs.map((p) => cpuOf(p.pid));
  const secs = Math.max(0.001, (lastAt - firstAt) / 1000);
  const rx = after.map((s, i) => (s.node.bytesIn - before[i].node.bytesIn) / included);
  const cpu = cpu1.map((c, i) => ((c - cpu0[i]) * 1000) / included);
  // steady state: the full blocks in the middle of the run (the first and last are partly empty)
  const bl = (await api(0, '/api/blocks?limit=50')).filter((b) => b.height > h0 && b.txCount).sort((x, y) => x.height - y.height);
  const mid = bl.slice(1, -1);
  const steadyTps = mid.length ? Math.round(mid.reduce((t, b) => t + b.txCount, 0) / ((mid[mid.length - 1].timestamp - bl[0].timestamp) / 1000)) : null;
  const result = {
    crypto: P.name, validators: V, transfers: target, included, seconds: +secs.toFixed(1), tps: Math.round(included / secs), steadyTps,
    avgBlockSec: mid.length ? +(((mid[mid.length - 1].timestamp - bl[0].timestamp) / mid.length) / 1000).toFixed(2) : null,
    bytesReceivedPerTxPerNode: Math.round(rx.reduce((a, b) => a + b, 0) / V), txJsonBytes: Math.round(bytesPerTx),
    cpuMsPerTxPerNode: +(cpu.reduce((a, b) => a + b, 0) / V).toFixed(2), blocks: after[0].height - h0,
  };
  console.log(JSON.stringify(result));
  fs.writeFileSync(path.join(tmp, 'result.json'), JSON.stringify(result));
  client.stop && client.stop();
  if (args.profile) { procs[1].kill('SIGINT'); await sleep(3000); console.log('profile: ' + path.join(tmp, 'prof')); }
  stop();
  setTimeout(() => process.exit(0), 300);
})().catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
