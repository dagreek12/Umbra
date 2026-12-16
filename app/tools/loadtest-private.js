#!/usr/bin/env node
'use strict';
/**
 * Throughput of private payments on a real local network, with real crypto.
 *
 *   node tools/loadtest-private.js [--payments 96] [--places 0|1|2|4|8] [--validators 1]
 *                                  [--block-ms 4000] [--per-block <n>] [--zk-threads <n>]
 *                                  [--public <batches>] [--form 1|2] [--verbose] [--keep] [--profile]
 *
 *   --payments    private payments to release (default: three blocks' worth)
 *   --places      notes each payment can spend: 2 (default), 1, 4 or 8; 0 for payments that
 *                 only move coins in from the public balance
 *   --per-block   a test network with another limit (genesis rule maxShieldedPerBlock)
 *   --zk-threads  proof worker threads per validator (default: the node's own, half its cores)
 *   --public      also release this many batch payments of 500 recipients each, to see that
 *                 private payments take no room from ordinary ones
 *   --form        the form of proof (zk/proof.js): 2 (default, the network has "faster-proofs"
 *                 on) or 1 (a network without that rule)
 *   --keep        leave the test network's folder (logs, chain) in the temporary directory
 *   --profile     write CPU profiles of the first validator into that folder (use with --keep)
 *
 * Starts the validators as separate processes (scripts/node.js) on a new chain that has
 * private payments switched on. This process is a full node with a wallet: it moves coins
 * into notes, makes the payments ahead of time (as that many wallets would have, each on
 * its own computer), then releases them and counts what every block takes:
 *   - private payments a second while payments were waiting
 *   - the time blocks took (they should stay at --block-ms)
 *   - CPU each validator spent per private payment, above what it spends idle
 *   - how fast one wallet makes payments one after another
 * Everything runs on this one machine, so the numbers reflect its cores: a proof takes a
 * validator about 0.08 s of one core to check, and every validator here shares them.
 *
 * The payments are real ones from the wallet's own code. To hold them back until the
 * release, the test replaces the wallet's "send to the network" step (see `held` below).
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const C = require('../src/core/crypto');
const { Chain, signTx, PARAMS, DECIMALS } = require('../src/core/chain');
const { UmbraEngine } = require('../src/core/engine');
const { Keystore, newKeypair } = require('../src/core/wallet');
const { batchPayment } = require('../src/core/amount');
const { encodeTx } = require('../src/core/txcodec');
const SH = require('../src/core/shielded');

const args = Object.fromEntries(
  process.argv
    .slice(2)
    .reduce(
      (a, x, i, all) =>
        x.startsWith('--') ? [...a, [x.slice(2), all[i + 1] && !all[i + 1].startsWith('--') ? all[i + 1] : true]] : a,
      [],
    ),
);
const V = +args.validators || 1;
const PLACES = args.places === undefined || args.places === true ? 2 : +args.places;
if (!SH.SHAPES.includes(PLACES)) throw new Error('--places is 0, 1, 2, 4 or 8');
const BLOCK_MS = +args['block-ms'] || 4000;
const PER_BLOCK = args['per-block'] ? +args['per-block'] : SH.PER_BLOCK;
const FORM = args.form === undefined || args.form === true ? 2 : +args.form;
if (FORM !== 1 && FORM !== 2) throw new Error('--form is 1 or 2');
const FITS = Math.floor((SH.UNIT * PER_BLOCK) / SH.unitsOf(PLACES, FORM)); // payments of this size a block holds
const N = +args.payments || 3 * FITS;
const BATCHES = +args.public || 0;
const ROOT = path.resolve(__dirname, '..');
const BASE = 32000 + Math.floor(Math.random() * 500);
const PASS = 'private load test passphrase 1';
const NOTE = 2 * DECIMALS; // every note the test makes
const SPEND = { 0: 1, 1: 1, 2: 3, 4: 5, 8: 9 }[PLACES]; // UMB: an amount that takes 1, 2, 4 or 8 such notes (0: moved in)
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
const T0 = Date.now();
const say = (...a) => console.log(`[${((Date.now() - T0) / 1000).toFixed(1).padStart(6)} s]`, ...a);
const cpuOf = (pid) => {
  // user+system seconds of a process and its threads
  try {
    const f = fs.readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
    return (+f[11] + +f[12]) / 100;
  } catch (_) {
    return 0;
  }
};

let procs = [];
const stop = () => {
  for (const p of procs)
    try {
      p.kill();
    } catch (_) {
      /* gone already */
    }
  procs = [];
};
process.on('exit', stop);

(async () => {
  const P = await C.init();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-private-load-'));
  fs.writeFileSync(path.join(tmp, 'pass'), PASS + '\n');
  const key = (name) => {
    const dir = path.join(tmp, name);
    const kp = new Keystore(dir).create(PASS);
    const rec = JSON.parse(fs.readFileSync(path.join(dir, 'founder.keystore.json'), 'utf8'));
    return { dir, kp, address: kp.address, pubKey: rec.publicKey };
  };
  const ops = Array.from({ length: V }, (_, i) => key('v' + i));
  const me = key('wallet');
  // the rules and the state tree a new network has (make-genesis.js), with private payments on
  const params = {
    features: [...require('../src/core/upgrades').standardFeatures(), 'shielded'].filter(
      (f) => FORM === 2 || f !== SH.FAST,
    ),
    stateTreeBits: 20,
  };
  if (args['per-block']) params.maxShieldedPerBlock = PER_BLOCK;
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-private-load',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o) => ({ address: o.address, pubKey: o.pubKey })),
    sites: [],
    params,
  });
  fs.writeFileSync(path.join(tmp, 'genesis.json'), JSON.stringify(genesis));
  procs = ops.map((o, i) => {
    const a = [
      path.join(ROOT, 'scripts', 'node.js'),
      ...['--data', o.dir, '--genesis', path.join(tmp, 'genesis.json')],
      ...['--port', String(BASE + i), '--host', '127.0.0.1'],
      ...[
        '--seeds',
        ops
          .map((_, j) => `127.0.0.1:${BASE + j}`)
          .filter((_, j) => j !== i)
          .join(','),
      ],
      ...['--passphrase-file', path.join(tmp, 'pass'), '--block-ms', String(BLOCK_MS)],
    ];
    if (args['zk-threads']) a.push('--zk-threads', String(args['zk-threads']));
    // --profile: a CPU profile of the first validator (its main thread and its proof workers), with --keep
    const prof = args.profile && i === 0 ? ['--cpu-prof', '--cpu-prof-dir', path.join(tmp, 'prof')] : [];
    const log = fs.openSync(path.join(tmp, `v${i}.log`), 'a');
    return spawn(process.execPath, [...prof, ...a], { stdio: ['ignore', log, log] });
  });
  const G = new UmbraEngine(me.dir, {
    mode: 'network',
    blockMs: BLOCK_MS,
    network: {
      genesis,
      port: BASE + V,
      host: '127.0.0.1',
      seeds: ops.map((_, j) => `127.0.0.1:${BASE + j}`),
      blockMs: BLOCK_MS,
    },
  });
  await G.init();
  G.unlock(PASS);
  const ch = G.chain;
  say(
    `crypto ${P.name}; ${V} validator(s), a block every ${BLOCK_MS} ms with room for ${ch.maxShieldedPerBlock} two-note private payments (${FITS} of the ${PLACES}-place ones tested here) and ${ch.maxTxsPerBlock.toLocaleString('en-US')} ordinary ones; ${os.availableParallelism()} cores on this machine`,
  );
  for (let i = 0; i < 240 && !(G.p2p.peers.size >= V && ch.height >= 2); i++) await sleep(250);
  if (ch.height < 2) throw new Error(`the network did not start (logs in ${tmp})`);

  // coins for the wallet, straight from the founder's key (the first validator's)
  const founder = ops[0].kp;
  let fnonce = ch.nextNonce(founder.address);
  const submit = (tx) => {
    ch.submitTx(tx);
    G.p2p.gossip('tx', tx);
  };
  const notesNeeded = 2 * Math.ceil((PLACES * N) / 2);
  const need = (notesNeeded / 2) * (2 * NOTE + SH.minFee(0)) + 10 * DECIMALS;
  submit(
    signTx(
      { type: 'transfer', to: me.address, amount: need, nonce: fnonce++, fee: PARAMS.MIN_FEE },
      founder,
      genesis.chainId,
      { withPubKey: !ch.knowsKey(founder.address) },
    ),
  );
  for (let i = 0; i < 120 && ch.state.bal(me.address) < need; i++) await sleep(250);
  if (ch.state.bal(me.address) < need) throw new Error('the wallet was not funded');

  // 1. notes: public coins into two notes at a time, one payment after another, as one wallet does it
  const self = { owner: G._sh.owner, kemPub: G._sh.kem.publicKey };
  const address = G.shieldedOverview().address;
  const tA = Date.now();
  for (let i = 0; i < notesNeeded / 2; i++) {
    for (let tries = 0; ; tries++) {
      try {
        await G._shRun(() =>
          G._shPay({
            nIn: 0,
            outputs: [
              { ...self, value: NOTE },
              { ...self, value: NOTE },
            ],
            publicIn: 2 * NOTE + SH.minFee(0),
            fee: SH.minFee(0),
            entry: { kind: 'made private', amount: (2 * NOTE) / DECIMALS },
          }),
        );
        break;
      } catch (e) {
        if (tries > 40) throw e; // (a full queue of waiting payments clears with the next block)
        await sleep(500);
      }
    }
  }
  const walletRate = notesNeeded ? notesNeeded / 2 / ((Date.now() - tA) / 1000) : 0;
  const spendable = () =>
    G.shieldedOverview().notes.filter((x) => !x.pending && x.hiddenAmong > 0 && x.value === NOTE / DECIMALS).length;
  for (let i = 0; i < 600 && spendable() < notesNeeded; i++) await sleep(250);
  if (spendable() < notesNeeded) throw new Error('the notes did not all arrive');
  if (notesNeeded)
    say(
      `one wallet moved coins in ${notesNeeded / 2} times, one after another, at ${walletRate.toFixed(2)} a second; all were in blocks ${((Date.now() - tA) / 1000).toFixed(0)} s after the first`,
    );
  await sleep(BLOCK_MS + 500);

  // 2. the payments, made ahead of time. `held` stands in for the network until the release.
  const held = new Set();
  const made = [];
  const realPending = G._shxPending;
  G._shxSubmit = async (tx) => {
    held.add(tx.id);
    made.push(tx);
  };
  G._shxPending = (id) => (held.has(id) ? true : realPending.call(G, id));
  const tB = Date.now();
  if (PLACES === 0) {
    // Coins moved in are signed by the account they come from. As that many wallets would:
    // every payment from an account of its own, funded here by the founder in one batch.
    const accounts = Array.from({ length: N }, () => newKeypair({ sig: 'ml-dsa-44' }));
    const fee0 = SH.minFee(0);
    for (let o = 0; o < N; o += 500) {
      const bp = batchPayment(accounts.slice(o, o + 500).map((a) => ({ to: a.address, amount: SPEND + 0.05 })));
      submit(
        signTx({ type: 'multi_transfer', data: bp.data, fee: bp.fee, nonce: fnonce++ }, founder, genesis.chainId, {
          withPubKey: false,
        }),
      );
    }
    const funded = () => ch.state.bal(accounts[N - 1].address) > 0;
    for (let i = 0; i < 120 && !funded(); i++) await sleep(250);
    if (!funded()) throw new Error('the accounts were not funded');
    const realSender = G._shxWalletSender;
    for (let i = 0; i < N; i++) {
      G._shxWalletSender = () => ({ signer: accounts[i], nonce: 1, withPubKey: true });
      await G._shRun(() =>
        G._shPay({
          nIn: 0,
          outputs: [{ ...self, value: SPEND * DECIMALS }],
          publicIn: SPEND * DECIMALS + fee0,
          fee: fee0,
          entry: { kind: 'made private', amount: SPEND },
        }),
      );
    }
    G._shxWalletSender = realSender;
  } else for (let i = 0; i < N; i++) await G.sendShielded({ to: address, amount: SPEND });
  delete G._shxSubmit;
  if (made.some((tx) => tx.data.nf.length !== PLACES)) throw new Error('a payment came out in another size');
  const proofBytes = Buffer.from(made[0].data.proof, 'base64').length;
  const wireBytes = encodeTx(made[0]).length;
  say(
    `${N} payments ready (${((Date.now() - tB) / N / 1000).toFixed(2)} s each to make here): proof ${proofBytes.toLocaleString('en-US')} bytes, ${wireBytes.toLocaleString('en-US')} bytes on the wire, fee ${made[0].fee / DECIMALS} UMB`,
  );
  // ordinary payments to go with them: batches of 500 recipients, signed by the founder
  const batches = [];
  for (let b = 0; b < BATCHES; b++) {
    const outputs = Array.from({ length: 500 }, (_, i) => ({
      to: 'umb1' + (b * 1000 + i + 1).toString(16).padStart(40, '0'),
      amount: 0.01,
    }));
    const bp = batchPayment(outputs);
    batches.push(
      signTx({ type: 'multi_transfer', data: bp.data, fee: bp.fee, nonce: fnonce++ }, founder, genesis.chainId, {
        withPubKey: false,
      }),
    );
  }

  // 3. release, and count what each block takes
  const pids = procs.map((p) => p.pid);
  const idle0 = pids.map(cpuOf);
  await sleep(2 * BLOCK_MS);
  const idle = pids.map((p, i) => (cpuOf(p) - idle0[i]) / ((2 * BLOCK_MS) / 1000)); // CPU seconds a second, doing nothing
  let h = ch.height;
  while (ch.height === h) await sleep(20); // start just after a block
  h = ch.height;
  const ids = new Set(made.map((t) => t.id));
  const bids = new Set(batches.map((t) => t.id));
  const cpu0 = pids.map(cpuOf);
  const t0 = Date.now();
  const waiting = made.slice();
  const release = () => {
    // as many as nodes will hold (three blocks' worth, less a little); the rest follow as blocks take them
    let room = ch.maxShieldedPendingUnits - 8 * SH.UNIT - ch._pending().units;
    while (waiting.length && (room -= SH.unitsOf(PLACES, FORM)) >= 0) {
      const tx = waiting.shift();
      SH.markProof(ch.state, tx.id, true); // made here: this node needn't check its own proof again
      try {
        submit(tx);
      } catch (e) {
        say('not accepted here:', e.message);
        ids.delete(tx.id);
      }
    }
  };
  release();
  for (const tx of batches) submit(tx);
  const rows = [];
  let left = ids.size,
    bleft = bids.size,
    prev = t0;
  while ((left > 0 || bleft > 0) && Date.now() - t0 < 600_000) {
    await sleep(20);
    while (ch.height > h) {
      const b = ch.getBlock(++h);
      const n = b.txs.filter((t) => ids.has(t.id)).length;
      const pub = b.txs.filter((t) => bids.has(t.id)).reduce((a, t) => a + t.data.outputs.length, 0);
      left -= n;
      bleft -= b.txs.filter((t) => bids.has(t.id)).length;
      const now = Date.now();
      rows.push({ h, n, pub, dt: (now - prev) / 1000, backlog: left > 0 });
      prev = now;
      release();
    }
  }
  const took = (Date.now() - t0) / 1000;
  const cpu = pids.map((p, i) => cpuOf(p) - cpu0[i] - idle[i] * took);
  const done = N - left;
  // blocks made while payments were still waiting: what the chain takes when it is asked for more
  const full = rows.filter((r) => r.backlog);
  const rate = full.length ? full.reduce((a, r) => a + r.n, 0) / full.reduce((a, r) => a + r.dt, 0) : done / took;
  const avgBlock = rows.reduce((a, r) => a + r.dt, 0) / rows.length;
  if (args.verbose || rows.length <= 12)
    say(
      'blocks: ' +
        rows
          .map(
            (r) =>
              `#${r.h} ${r.n}${BATCHES ? ` + ${r.pub.toLocaleString('en-US')} ordinary` : ''} (+${r.dt.toFixed(1)} s)`,
          )
          .join(', '),
    );
  say(
    `${done} of ${N} private payments in blocks after ${took.toFixed(1)} s: ${rate.toFixed(2)} a second while payments were waiting (${full.length} such blocks, ${avgBlock.toFixed(2)} s a block on average); validator CPU ${cpu.map((c) => (c / Math.max(1, done)).toFixed(3)).join(', ')} s a payment above idle`,
  );
  console.log(
    JSON.stringify({
      crypto: P.name,
      validators: V,
      cores: os.availableParallelism(),
      places: PLACES,
      perBlockLimit: ch.maxShieldedPerBlock,
      fitsPerBlock: FITS,
      payments: N,
      included: done,
      seconds: +took.toFixed(1),
      privatePerSecond: +rate.toFixed(2),
      avgBlockSec: +avgBlock.toFixed(2),
      ordinaryPaymentsAlongside: BATCHES * 500 - bleft * 500,
      cpuSecPerPaymentPerValidator: +(cpu.reduce((a, c) => a + c, 0) / V / Math.max(1, done)).toFixed(3),
      walletPaymentsPerSecond: +walletRate.toFixed(2),
      proofBytes,
      wireBytes,
      blocks: rows.length,
    }),
  );
  G.stop();
  // (a validator being profiled writes its profile when it is asked to stop: give it the time)
  for (const p of procs) p.kill('SIGINT');
  await sleep(args.profile ? 4000 : 500);
  stop();
  if (args.keep) say(`the test network's folder was kept: ${tmp}`);
  else fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(left ? 1 : 0);
})().catch((e) => {
  console.error('FAILED:', e.message);
  stop();
  process.exit(1);
});
