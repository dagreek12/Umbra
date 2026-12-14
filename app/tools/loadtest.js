#!/usr/bin/env node
'use strict';
/**
 * Throughput test on a real local network, with real post-quantum crypto.
 *
 *   node tools/loadtest.js [--validators 4] [--senders 200] [--per 25] [--block-ms 4000]
 *                          [--rate <tx/s>] [--threads <verify threads>] [--sign-threads <n>] [--verbose] [--profile]
 *                          [--block-mb <MB>] [--block-txs <n>]   (test network with another block capacity)
 *                          [--batch <n>]   every transaction pays n recipients (batch payments)
 *                          [--sig ml-dsa-44]   senders' wallets use ML-DSA-44 (default ML-DSA-65)
 *                          [--json]        submit as older wallets do (JSON gossip, not binary frames)
 *                          [--features standard]   the test network has the rules a new network starts with,
 *                                          and its state tree of a million buckets
 *                                          (or a list of names; without it, none)
 *                          [--tree-bits <16-24>]   a state tree of 2^n buckets (65,536 unless --features standard)
 *
 *   node tools/loadtest.js --remote --genesis genesis.json --seeds a.example:7447,b.example:7447
 *                          --api https://a.example/api-base,http://10.0.0.2:8080 --funder <wallet folder>
 *                          [--passphrase-file <f>] [--senders 200] [--per 25] [--rate <tx/s>] [--sig ml-dsa-44]
 *
 * --remote drives a network that is already running on real machines (a testnet: never
 * mainnet). The funder wallet (a folder with founder.keystore.json) pays the test senders;
 * each node in --api must serve the public API (node.js --api-port). Node CPU isn't
 * visible from here: read it from each node's --metrics-port (see LAUNCH.md, "Measuring
 * on real machines").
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
const { Worker } = require('worker_threads');
const C = require('../src/core/crypto');
const { Chain, signTx, PARAMS, DECIMALS } = require('../src/core/chain');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { P2PNode } = require('../src/p2p/node');
const { encodeTx, encodeBatch } = require('../src/core/txcodec');

const args = Object.fromEntries(
  process.argv
    .slice(2)
    .reduce(
      (a, x, i, all) =>
        x.startsWith('--') ? [...a, [x.slice(2), all[i + 1] && !all[i + 1].startsWith('--') ? all[i + 1] : true]] : a,
      [],
    ),
);
const V = +args.validators || 4;
const SENDERS = +args.senders || 200;
const PER = +args.per || 25;
const BLOCK_MS = +args['block-ms'] || 4000;
const ROOT = path.resolve(__dirname, '..');
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
const BASE = 31000 + Math.floor(Math.random() * 500);

function cpuOf(pid) {
  // user+system seconds of a process and its threads
  try {
    const f = fs.readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
    return (+f[11] + +f[12]) / 100;
  } catch (_) {
    return 0;
  }
}

(async () => {
  const P = await C.init();
  console.log(`crypto: ${P.name} | ${P.sigAlg}`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-load-'));
  if (args.remote) return remoteSetup(tmp);
  return localRun(tmp, P);
})().catch((e) => {
  console.error('FAILED:', e.message);
  process.exit(1);
});

/** --remote: connect to a running network instead of starting one. */
async function remoteSetup(tmp) {
  const list = (x) =>
    String(x || '')
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean);
  if (!args.genesis || !args.seeds || !args.api || !args.funder)
    throw new Error('--remote needs --genesis <file> --seeds <host:port,...> --api <url,...> --funder <wallet folder>');
  const genesis = JSON.parse(fs.readFileSync(String(args.genesis), 'utf8'));
  if (/^umbra-1$|main/i.test(genesis.chainId) && !args['i-know-this-is-not-mainnet'])
    throw new Error(`refusing to load-test "${genesis.chainId}": use a test network`);
  const pass = args['passphrase-file']
    ? fs.readFileSync(String(args['passphrase-file']), 'utf8').replace(/\r?\n$/, '')
    : process.env.UMBRA_PASSPHRASE;
  if (!pass) throw new Error('give the funder wallet passphrase with --passphrase-file or UMBRA_PASSPHRASE');
  const founder = new Keystore(path.resolve(String(args.funder))).unlock(pass);
  return run({
    tmp,
    genesis,
    founder,
    seeds: list(args.seeds),
    apis: list(args.api).map((u) => u.replace(/\/$/, '')),
    procs: [],
    P: C.provider(),
  });
}

async function localRun(tmp, P) {
  const PASS = 'load test passphrase 1';
  fs.writeFileSync(path.join(tmp, 'pass'), PASS + '\n');
  const ops = [];
  for (let i = 0; i < V; i++) {
    const dir = path.join(tmp, 'v' + i);
    const kp = new Keystore(dir).create(PASS);
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json'), 'utf8'));
    ops.push({ dir, kp, address: kp.address, pubKey: rec.publicKey });
  }
  // --block-mb / --block-txs: a test network with a different block capacity (genesis rule)
  const params = {};
  if (args['block-mb']) params.maxBlockTxBytes = Math.round(+args['block-mb'] * 1024 * 1024);
  if (args['block-txs']) params.maxTxsPerBlock = +args['block-txs'];
  // --features standard: the rules a network made with this release has from its first block
  // (make-genesis.js), or a list of names. Without it the test network has none switched on,
  // as a network that started before any of them.
  if (args.features)
    params.features =
      args.features === 'standard'
        ? require('../src/core/upgrades').standardFeatures()
        : String(args.features).split(',').filter(Boolean);
  // the size of the state tree: what make-genesis.js writes for a new network, or as asked
  if (args['tree-bits']) params.stateTreeBits = +args['tree-bits'];
  else if (args.features === 'standard') params.stateTreeBits = 20;
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-load',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })),
    sites: [],
    params,
  });
  fs.writeFileSync(path.join(tmp, 'genesis.json'), JSON.stringify(genesis));
  const procs = ops.map((o, i) => {
    const seeds = ops
      .map((_, j) => `127.0.0.1:${BASE + j}`)
      .filter((_, j) => j !== i)
      .join(',');
    // --mixed <dir>: the first half of the validators run an older copy of Umbra from <dir>
    const root = args.mixed && i < V / 2 ? path.resolve(String(args.mixed)) : ROOT;
    const a = [
      path.join(root, 'scripts', 'node.js'),
      '--data',
      o.dir,
      '--genesis',
      path.join(tmp, 'genesis.json'),
      '--port',
      String(BASE + i),
      '--host',
      '127.0.0.1',
      '--seeds',
      seeds,
      '--passphrase-file',
      path.join(tmp, 'pass'),
      '--api-port',
      String(BASE + 100 + i),
      '--api-host',
      '127.0.0.1',
      '--block-ms',
      String(BLOCK_MS),
    ];
    if (args.threads) a.push('--verify-threads', String(args.threads)); // else the node's default
    if (root !== ROOT) a.splice(a.indexOf('--block-ms'), 2); // older copies may lack newer flags
    const prof =
      args.profile && i === Math.min(1, V - 1) ? ['--cpu-prof', '--cpu-prof-dir', path.join(tmp, 'prof')] : [];
    const p = spawn(process.execPath, [...prof, ...a], {
      stdio: ['ignore', fs.openSync(path.join(tmp, `v${i}.log`), 'a'), fs.openSync(path.join(tmp, `v${i}.log`), 'a')],
    });
    return p;
  });
  const api = (i, p) => fetch(`http://127.0.0.1:${BASE + 100 + i}${p}`).then((r) => r.json());
  const status = (i) => api(i, '/api/status');
  const stop = () =>
    procs.forEach((p) => {
      try {
        p.kill();
      } catch (_) {}
    });
  process.on('exit', stop);
  for (let k = 0; k < 120; k++) {
    await sleep(500);
    try {
      const s = await Promise.all(ops.map((_, i) => status(i)));
      if (s.every((x) => x.height >= 2 && x.peers >= V - 1)) break;
    } catch (_) {}
  }

  return run({
    tmp,
    genesis,
    founder: ops[0].kp,
    seeds: ops.map((_, j) => `127.0.0.1:${BASE + j}`),
    apis: ops.map((_, i) => `http://127.0.0.1:${BASE + 100 + i}`),
    procs,
    P,
  });
}

/** Fund the senders, offer the load, measure. */
async function run({ tmp, genesis, founder, seeds, apis, procs, P }) {
  const V = apis.length;
  const ops = apis; // one entry per node whose API is read
  const api = (i, p) => fetch(`${apis[i]}${p}`).then((r) => r.json());
  const status = (i) => api(i, '/api/status');
  const stop = () =>
    procs.forEach((p) => {
      try {
        p.kill();
      } catch (_) {}
    });
  // a gossip-only peer, like a wallet would use
  const client = new P2PNode({
    chainId: genesis.chainId,
    genesisHash: genesis.hash,
    identity: newKeypair(),
    listen: false,
    seeds,
    maxPeers: Math.max(V, seeds.length),
    caps: ['light'],
  });
  await client.start();
  for (let k = 0; k < 60 && client.peers.size < Math.min(V, seeds.length); k++) await sleep(250);

  // --sig ml-dsa-44: the senders' wallets use the smaller parameter set
  const SIG = args.sig && args.sig !== true ? String(args.sig).toLowerCase() : 'ml-dsa-65';
  const senders = Array.from({ length: SENDERS }, () => newKeypair({ sig: SIG }));

  // pre-sign the load on every core (--sign-threads), while the senders are being funded
  const t0 = Date.now();
  const SIGNERS = Math.max(1, Math.min(+args['sign-threads'] || os.availableParallelism(), SENDERS));
  const recipients = senders.map((k) => k.address);
  // --batch <n>: every transaction is a batch payment to n recipients (one signature for n payments)
  const BATCH = Math.max(1, Math.min(500, +args.batch || 1));
  const batchTo = BATCH > 1 ? Array.from({ length: Math.max(5000, BATCH * 4) }, () => newKeypair().address) : null;
  const share = Math.ceil(SENDERS / SIGNERS);
  const signing = Promise.all(
    Array.from(
      { length: SIGNERS },
      (_, w) =>
        new Promise((resolve, reject) => {
          const mine = senders
            .slice(w * share, (w + 1) * share)
            .map((k) => ({ address: k.address, publicKey: k.publicKey, secretKey: k.secretKey }));
          const wk = new Worker(path.join(__dirname, 'loadtest-signer.js'), {
            workerData: {
              senders: mine,
              recipients: batchTo || recipients,
              per: PER,
              chainId: genesis.chainId,
              firstNonce: 1,
              batch: BATCH,
            },
          });
          wk.once('message', (m) => (m && m.error ? reject(new Error(m.error)) : resolve(m)));
          wk.once('error', reject);
        }),
    ),
  );

  // fund the senders through a two-level tree: founder -> distributors -> senders, at most
  // 60 transactions per account per block (the pending limit is 64)
  let fnonce = (await api(0, `/api/address/${founder.address}`).catch(() => ({ nonce: 0 }))).nonce || 0;
  const fee = PARAMS.MIN_FEE;
  const funded = async (list) => {
    for (let w = 0; w < 240; w++) {
      await sleep(500);
      const r = await Promise.all(list.map((k) => api(0, `/api/address/${k.address}`).catch(() => ({ balance: 0 }))));
      if (r.every((x) => +x.balance > 0)) return;
    }
    throw new Error('funding timed out');
  };
  const groups = [];
  for (let b = 0; b < SENDERS; b += 60) groups.push(senders.slice(b, b + 60));
  if (groups.length === 1) {
    for (const k of groups[0])
      client.gossip(
        'tx',
        signTx(
          { type: 'transfer', to: k.address, amount: 1000 * DECIMALS, nonce: ++fnonce, fee },
          founder,
          genesis.chainId,
        ),
      );
    await funded([groups[0][groups[0].length - 1]]);
  } else {
    const dists = groups.map(() => newKeypair());
    for (let b = 0; b < dists.length; b += 60) {
      for (const d of dists.slice(b, b + 60))
        client.gossip(
          'tx',
          signTx(
            { type: 'transfer', to: d.address, amount: 61_000 * DECIMALS, nonce: ++fnonce, fee },
            founder,
            genesis.chainId,
          ),
        );
      await funded(dists.slice(b, b + 60));
    }
    groups.forEach((g, i) =>
      g.forEach((k, j) =>
        client.gossip(
          'tx',
          signTx(
            { type: 'transfer', to: k.address, amount: 1000 * DECIMALS, nonce: j + 1, fee },
            dists[i],
            genesis.chainId,
          ),
        ),
      ),
    );
    await funded(groups.map((g) => g[g.length - 1]));
  }
  console.log(
    `network up: ${V} node API(s), ${SENDERS} funded senders${procs.length ? `; block every ${BLOCK_MS} ms` : ''}`,
  );

  const parts = await signing; // parts[w][n] = worker w's transactions with nonce n+1
  const load = [];
  for (let n = 0; n < PER; n++) for (const part of parts) for (const tx of part[n]) load.push(tx);
  const bytesPerTx = load.reduce((t, x) => t + JSON.stringify(x).length, 0) / load.length;
  console.log(
    `signed ${load.length} transfers on ${SIGNERS} threads in ${((Date.now() - t0) / 1000).toFixed(1)} s, during funding (avg ${Math.round(bytesPerTx)} bytes each as JSON)`,
  );

  // --rate <tx/s>: offer the load at a steady rate, as many wallets would (0 = all at once)
  const RATE = +(args.rate || 0);
  // The load comes from many wallets: one more connection per 1,500 tx/s offered, so no
  // single connection nears the per-peer message limit (60,000 per 10 s) that a node
  // enforces. Each sender always uses the same connection, so its transactions stay in order.
  const wallets = [client];
  const W = Math.max(1, Math.ceil((RATE || 6000) / 1500));
  for (let c = 1; c < W; c++) {
    const cl = new P2PNode({
      chainId: genesis.chainId,
      genesisHash: genesis.hash,
      identity: newKeypair(),
      listen: false,
      seeds,
      maxPeers: Math.max(V, seeds.length),
      caps: ['light'],
    });
    await cl.start();
    wallets.push(cl);
  }
  for (let k = 0; k < 80 && wallets.some((cl) => cl.peers.size < Math.min(V, seeds.length)); k++) await sleep(250);
  const entries = wallets.map((cl) => [...cl.peers.values()]);

  const before = await Promise.all(ops.map((_, i) => status(i)));
  const cpu0 = procs.map((p) => cpuOf(p.pid));
  const h0 = before[0].height;
  const start = Date.now();
  const genCpu0 = process.cpuUsage(); // the load generator's own CPU while it sends
  // each transaction in its own frame, as a wallet sends it: binary to nodes that take it
  // (txin2), the JSON gossip message otherwise (--json forces that, as older wallets do)
  const submit = (peer, tx) => {
    const b = !args.json && peer.caps && peer.caps.has('txin2') ? encodeTx(tx) : null;
    if (b) peer.sendTxBatch(encodeBatch([b]));
    else peer.send('gossip', { kind: 'tx', body: tx });
  };
  // offer the load in waves, one nonce level at a time, so senders' order is kept
  // each sender talks to one node, as a wallet would; the network spreads it from there
  const entryOf = (k) => {
    const e = entries[k % entries.length];
    return e[k % e.length];
  };
  for (let n = 0; n < PER; n++) {
    const wave = load.slice(n * SENDERS, (n + 1) * SENDERS);
    for (let j = 0; j < wave.length; j += 100) {
      wave.slice(j, j + 100).forEach((tx, i) => submit(entryOf(j + i), tx));
      if (RATE) {
        const due = start + ((n * SENDERS + j + 100) / RATE) * 1000;
        if (due > Date.now()) await sleep(due - Date.now());
      }
    }
    if (!RATE) await sleep(50);
  }
  let included = 0;
  let firstAt = null;
  let lastAt = null;
  let h = h0;
  const target = load.length;
  let lastGain = Date.now();
  for (let k = 0; k < 2400 && included < target; k++) {
    await sleep(500);
    if (Date.now() - lastGain > 60_000) {
      console.log(`no new transactions included for 60 s: ${included} of ${target} made it in`);
      break;
    }
    const s = await status(0);
    if (s.height > h) {
      const blocks = (await api(0, `/api/blocks?limit=50`).catch(() => []))
        .filter((b) => b.height > h && b.height > h0)
        .sort((x, y) => x.height - y.height);
      for (const b of blocks) {
        if (b.txCount) {
          included += b.txCount;
          lastGain = Date.now();
          if (!firstAt) firstAt = b.timestamp - BLOCK_MS;
          lastAt = b.timestamp;
        }
        h = Math.max(h, b.height);
      }
    }
  }
  if (args.verbose) {
    const bl = (await api(0, '/api/blocks?limit=50')).filter((b) => b.height > h0).sort((x, y) => x.height - y.height);
    console.log(
      'blocks: ' +
        bl
          .map(
            (b, i) =>
              `#${b.height} ${b.txCount} tx${i ? ` +${((b.timestamp - bl[i - 1].timestamp) / 1000).toFixed(1)}s` : ''}`,
          )
          .join(', '),
    );
    console.log('load generator CPU: ' + (process.cpuUsage().user / 1e6).toFixed(1) + ' s user');
  }
  const after = await Promise.all(ops.map((_, i) => status(i)));
  const cpu1 = procs.map((p) => cpuOf(p.pid));
  const secs = Math.max(0.001, (lastAt - firstAt) / 1000);
  const rx = after.map((s, i) => (s.node.bytesIn - before[i].node.bytesIn) / included);
  const cpu = cpu1.map((c, i) => ((c - cpu0[i]) * 1000) / included);
  // steady state: the full blocks in the middle of the run (the first and last are partly empty)
  const bl = (await api(0, '/api/blocks?limit=50'))
    .filter((b) => b.height > h0 && b.txCount)
    .sort((x, y) => x.height - y.height);
  const mid = bl.slice(1, -1);
  const steadyTps = mid.length
    ? Math.round(mid.reduce((t, b) => t + b.txCount, 0) / ((mid[mid.length - 1].timestamp - bl[0].timestamp) / 1000))
    : null;
  const result = {
    crypto: P.name,
    senderSig: SIG,
    submit: args.json ? 'json' : 'binary',
    validators: V,
    transfers: target,
    included,
    seconds: +secs.toFixed(1),
    tps: Math.round(included / secs),
    steadyTps,
    avgBlockSec: mid.length
      ? +((mid[mid.length - 1].timestamp - bl[0].timestamp) / mid.length / 1000).toFixed(2)
      : null,
    bytesReceivedPerTxPerNode: Math.round(rx.reduce((a, b) => a + b, 0) / V),
    txJsonBytes: Math.round(bytesPerTx),
    cpuMsPerTxPerNode: procs.length ? +(cpu.reduce((a, b) => a + b, 0) / V).toFixed(2) : null, // remote: see each node's metrics
    loadGeneratorCpuMsPerTx: +(
      (process.cpuUsage(genCpu0).user + process.cpuUsage(genCpu0).system) /
      1000 /
      included
    ).toFixed(2),
    blocks: after[0].height - h0,
  };
  if (BATCH > 1)
    Object.assign(result, {
      paymentsPerTx: BATCH,
      paymentsPerSec: result.tps * BATCH,
      steadyPaymentsPerSec: steadyTps * BATCH,
      bytesReceivedPerPayment: Math.round(result.bytesReceivedPerTxPerNode / BATCH),
    });
  console.log(JSON.stringify(result));
  fs.writeFileSync(path.join(tmp, 'result.json'), JSON.stringify(result));
  client.stop && client.stop();
  if (args.profile) {
    procs[Math.min(1, V - 1)].kill('SIGINT');
    await sleep(3000);
    console.log('profile: ' + path.join(tmp, 'prof'));
  }
  stop();
  setTimeout(() => process.exit(0), 300);
}
