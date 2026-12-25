'use strict';
/*
 * What a block costs in bandwidth: N validators on this machine, each its own node with real
 * links (TCP on localhost) and real signatures, every node linked to up to P others. After a
 * warm-up it counts, for a number of blocks, the bytes each node sends, by what they are.
 *
 *   node tools/gossip-cost.js [validators=10] [blocks=12] [blockMs=2000] [maxPeers=24]
 *   BIG=4     that many validators get most of the stake, as on the main network (default: equal)
 *   FLOOD=1   every node sends every vote and block whole on every link, as releases before 1.8.0 did
 *   APP=dir   measure another copy of the app (an older release, say)
 *
 * It also shows what a bandwidth limit (--rate-limit, network/bandwidth.js) would leave for a
 * node's optional traffic, its customers' tunnels and its cover traffic: every node's traffic is
 * recorded ten times a second and run through the limiter itself, for a row of limits, with
 * optional traffic that takes all it is given. A validator with a large stake proposes more
 * blocks than one of N equal validators, and a proposal is the largest thing a node sends, so
 * the same is worked out for validators that propose 15% and 25% of the blocks: from the
 * recorded blocks, the ones a node proposed taken that much more often, at even distances as
 * the turns by stake come.
 *   TRACE=file   keep the recording in that file, or, if the file is there, work the limits
 *                out from it again without running the network (LIMITS=2,5,10 chooses them)
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const APP = path.resolve(process.env.APP || path.join(__dirname, '..'));
const N = +process.argv[2] || 10;
const BLOCKS = +process.argv[3] || 12;
const BLOCK_MS = +process.argv[4] || 2000;
const MAX_PEERS = +process.argv[5] || 24;
const BIG = +process.env.BIG || 0;
const FLOOD = process.env.FLOOD === '1';
const C = require(path.join(APP, 'src/core/crypto'));
const { UmbraEngine } = require(path.join(APP, 'src/core/engine'));
const { Chain, DECIMALS, PARAMS } = require(path.join(APP, 'src/core/chain'));
const { Keystore } = require(path.join(APP, 'src/core/wallet'));
const P2P = require(path.join(APP, 'src/p2p/node'));

const PASS = 'gossip cost passphrase';
const BASE = 28440 + Math.floor(Math.random() * 300);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-gc-'));
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await sleep(100);
  }
  throw new Error('timed out waiting for: ' + what);
}

// ---- count what goes out, by kind (the frame's plaintext says what it is) ----
const tally = new Map(); // kind -> { frames, bytes }
let counting = false;
const add = (kind, bytes) => {
  if (!counting) return;
  const t = tally.get(kind) || { frames: 0, bytes: 0 };
  t.frames++;
  t.bytes += bytes;
  tally.set(kind, t);
};
const BIN = { 1: 'vpn packets', 2: 'transactions (binary)', 3: 'catch-up blocks', 4: 'private-route cells' };
const packedBytes = { from: 0, to: 0 }; // what went out packed: as text, and on the wire
const realSend = P2P.Peer.prototype._sendEncrypted;
// (a frame that goes out packed, 1.9.0: counted as what it is, by the text it was packed from)
const realPlain = P2P.Peer.prototype.sendPlain;
P2P.Peer.prototype.sendPlain = function (pt, ...rest) {
  this._costOf = pt;
  try {
    return realPlain.call(this, pt, ...rest);
  } finally {
    this._costOf = null;
  }
};
P2P.Peer.prototype._sendEncrypted = function (kind, ...pts) {
  const before = this.bytesOut;
  const r = realSend.call(this, kind, ...pts);
  const wire = this.bytesOut - before;
  if (wire > 0) {
    let what;
    const packed = kind === 5 && this._costOf;
    if (packed) {
      kind = null;
      pts = [this._costOf];
      packedBytes.from += this._costOf.length;
      packedBytes.to += wire;
    }
    if (kind !== null) what = BIN[kind] || 'binary ' + kind;
    else {
      const head = pts[0].subarray(0, 120).toString('latin1');
      const m = /^\{"t":"gossip","d":\{"kind":"([a-z0-9-]+)"/.exec(head);
      if (m) {
        what = 'gossip: ' + m[1];
        if (m[1] === 'cons') {
          const k = /"body":\{"kind":"([a-z]+)"/.exec(pts[0].subarray(0, 300).toString('latin1'));
          const whole = pts[0].length < 400_000 ? pts[0].toString('latin1') : '';
          const type = /"type":"(prevote|precommit)"/.exec(whole);
          what =
            'gossip: cons ' +
            (k ? k[1] + (type ? ' ' + type[1] : '') : '?') +
            (/"resend":/.test(whole) ? ' (sent again)' : '');
        }
      } else {
        const t = /^\{"t":"([a-z0-9-]+)"/.exec(head);
        what = 'direct: ' + (t ? t[1] : '?');
      }
    }
    add(what, wire);
  }
  return r;
};

/**
 * What a bandwidth limit leaves: each node's recorded traffic through the limiter itself.
 * Optional traffic is greedy here: whenever the limiter has room it takes all there is.
 */
function limitTable(trace, proposers, addresses) {
  let RateBudget;
  try {
    ({ RateBudget } = require(path.join(APP, 'src/network/bandwidth')));
  } catch (_) {
    RateBudget = null;
  }
  if (!RateBudget) return;
  const LIMITS = (process.env.LIMITS || '1,2,3,5,10,20,50').split(',').map(Number);
  const proposerOf = new Map(proposers);
  // a node's samples, block by block; and whether the block was one it proposed
  const windows = trace.map((samples, i) => {
    const byBlock = new Map();
    for (const smp of samples) {
      if (!proposerOf.has(smp[2])) continue;
      if (!byBlock.has(smp[2])) byBlock.set(smp[2], []);
      byBlock.get(smp[2]).push(smp);
    }
    return [...byBlock.entries()].map(([h, w]) => ({ own: proposerOf.get(h) === addresses[i], samples: w }));
  });
  /**
   * One node's samples through a limiter of `mbit`, beside optional traffic that takes all it
   * is given: what is left for it on average, in its worst ten seconds, and how long it waits.
   */
  const through = (samples, mbit) => {
    let now = 1_000_000;
    const b = new RateBudget(mbit, now);
    b.level.out = 0; // (nothing saved up at the start: it would count as left)
    let chain = 0;
    let optional = 0;
    let ms = 0;
    let dry = 0;
    let longest = 0;
    const got = []; // [at, bytes] of optional traffic
    const step = ([out, inn, , dt], counted) => {
      now += dt;
      b.spent('out', out, now);
      b.spent('in', inn, now);
      let take = 0;
      if (b.room('out', now)) {
        take = b.level.out; // tunnels and cover traffic take what there is
        b.used('out', take, now);
        dry = 0;
      } else dry += dt;
      if (!counted) return;
      chain += out;
      optional += take;
      ms += dt;
      got.push([now, take]);
      if (dry > longest) longest = dry;
    };
    // the limiter learns what the chain takes over its first minute: run a minute and a half in first
    for (let lead = 0; lead < 90_000; ) {
      for (const smp of samples) {
        step(smp, false);
        lead += smp[3];
      }
    }
    dry = 0;
    for (const smp of samples) step(smp, true);
    // the ten seconds in which optional traffic got least
    let worst = Infinity;
    let win = 0;
    let from = 0;
    for (let i = 0; i < got.length; i++) {
      win += got[i][1];
      while (got[i][0] - got[from][0] > 10_000) win -= got[from++][1];
      if (got[i][0] - got[0][0] >= 10_000 && win < worst) worst = win;
    }
    const secs = ms / 1000;
    return {
      chainMbit: (chain * 8) / 1e6 / secs,
      leftMbit: (optional * 8) / 1e6 / secs,
      worstMbit: worst === Infinity ? 0 : Math.max(0, (worst * 8) / 1e6 / 10),
      longest: longest / 1000,
    };
  };
  // a deterministic draw (so that two runs over the same recording agree)
  let seed = 12345;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  /**
   * Ten minutes of a node that proposes `share` of the blocks, from its recorded blocks: its
   * turns come at even distances (core/rotation.js: turns by stake), which block of its own
   * and which of the others' is taken for each is drawn.
   */
  const compose = (w, share) => {
    const own = w.filter((x) => x.own);
    const rest = w.filter((x) => !x.own);
    if (!own.length || !rest.length) return null;
    const out = [];
    let turn = rnd();
    for (let k = 0; k < 150; k++) {
      turn += share;
      const pool = turn >= 1 ? own : rest;
      if (turn >= 1) turn -= 1;
      out.push(...pool[(rnd() * pool.length) | 0].samples);
    }
    return out;
  };
  const mean = (xs) => xs.reduce((a, c) => a + c, 0) / (xs.length || 1);
  const cases = [
    [
      'as measured (each proposes 1 block in ' + trace.length + ')',
      (w, i) => trace[i].filter((smp) => proposerOf.has(smp[2])),
    ],
    ['a validator that proposes 15% of the blocks', (w) => compose(w, 0.15)],
    ['a validator that proposes 25% of the blocks', (w) => compose(w, 0.25)],
  ];
  console.log(
    '\nwhat a bandwidth limit (--rate-limit) leaves for tunnels and cover traffic, in Mbit/s sent; blocks and votes always go first:',
  );
  for (const [name, make] of cases) {
    const series = windows.map((w, i) => make(w, i)).filter(Boolean);
    if (!series.length) continue;
    console.log(`  ${name} (${series.length} nodes):`);
    for (const mbit of LIMITS) {
      const r = series.map((x) => through(x, mbit));
      const chain = mean(r.map((x) => x.chainMbit));
      const left = mean(r.map((x) => x.leftMbit));
      console.log(
        `    ${String(mbit).padStart(3)} Mbit/s: blocks and votes take ${chain.toFixed(2)}, ${left.toFixed(2)} left on average (${((100 * left) / mbit).toFixed(0)}%, ` +
          `${(chain + left).toFixed(2)} in all), ${Math.min(...r.map((x) => x.worstMbit)).toFixed(2)} in the worst ten seconds, ` +
          `longest standstill ${Math.max(...r.map((x) => x.longest)).toFixed(1)} s`,
      );
    }
  }
}

(async () => {
  if (process.env.TRACE && fs.existsSync(process.env.TRACE)) {
    const j = JSON.parse(fs.readFileSync(process.env.TRACE, 'utf8'));
    limitTable(j.trace, j.proposers, j.addresses);
    fs.rmSync(root, { recursive: true, force: true });
    return;
  }
  await C.init();
  const ops = [];
  for (let i = 0; i < N; i++) {
    const dir = path.join(root, 'v' + i);
    const ks = new Keystore(dir);
    const kp = ks.create(PASS);
    const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
    ops.push({ dir, address: kp.address, pubKey: rec.publicKey });
  }
  // BIG validators share nearly all of the 40,000,000 staked at genesis; the rest get 12,000 UMB each
  const small = 12_000 * DECIMALS;
  const bigEach = BIG ? Math.floor((PARAMS.BOOTSTRAP_TOTAL - small * (N - BIG)) / BIG) : 0;
  const stakeOf = (i) =>
    i === 0 ? PARAMS.BOOTSTRAP_TOTAL - bigEach * (BIG - 1) - small * (N - BIG) : i < BIG ? bigEach : small;
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-gossipcost',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({ address: o.address, pubKey: o.pubKey, ...(BIG ? { stake: stakeOf(i) } : {}) })),
    sites: ['https://www.wikipedia.org'],
    params: { stateTreeBits: 20 },
  });
  const nodes = [];
  for (let i = 0; i < N; i++) {
    const e = new UmbraEngine(ops[i].dir, {
      mode: 'network',
      blockMs: BLOCK_MS,
      network: {
        genesis,
        port: BASE + i,
        host: '127.0.0.1',
        // every node knows every other: each dials until it has its fill, as on a small network
        seeds: ops.map((_, j) => `127.0.0.1:${BASE + j}`).filter((_, j) => j !== i),
        blockMs: BLOCK_MS,
        maxPeers: MAX_PEERS,
        cover: 'off',
        ...(FLOOD ? { floodGossip: true } : {}),
      },
    });
    await e.init();
    e.unlock(PASS);
    nodes.push(e);
  }
  await waitFor(() => nodes.every((e) => e.p2p.peers.size >= Math.min(N - 1, MAX_PEERS, 3)), 180000, 'links');
  await sleep(8000); // (links settle: twins closed, the rest dialled)
  const peers = nodes.map((e) => e.p2p.peers.size);
  await waitFor(() => nodes.every((e) => e.chain.height >= 3), 600000, 'the first blocks');
  const h0 = Math.max(...nodes.map((e) => e.chain.height));
  await waitFor(() => nodes.every((e) => e.chain.height >= h0 + 1), 300000, 'a block boundary');
  counting = true;
  const start = nodes[0].chain.height;
  const t0 = Date.now();
  const before = nodes.map((e) => ({ ...e.p2p.byteTotals(), dup: e.p2p.dupIn || 0 }));
  const tells0 = nodes.map((e) => ({ ...(e.p2p.lazyStats || {}) }));
  // every node's traffic, ten times a second: [bytes out, bytes in, the block it is working on,
  // the milliseconds this sample covers (a busy machine's timer comes late)]
  const trace = nodes.map(() => []);
  let lastSeen = before.map((b) => ({ out: b.bytesOut, in: b.bytesIn }));
  let lastAt = Date.now();
  const sampler = setInterval(() => {
    const now = nodes.map((e) => e.p2p.byteTotals());
    const at = Date.now();
    nodes.forEach((e, i) => {
      trace[i].push([
        now[i].bytesOut - lastSeen[i].out,
        now[i].bytesIn - lastSeen[i].in,
        e.chain.height + 1,
        at - lastAt,
      ]);
    });
    lastSeen = now.map((b) => ({ out: b.bytesOut, in: b.bytesIn }));
    lastAt = at;
  }, 100);
  await waitFor(
    () => nodes.every((e) => e.chain.height >= start + BLOCKS),
    BLOCKS * BLOCK_MS * 8 + 300000,
    'the counted blocks',
  );
  counting = false;
  clearInterval(sampler);
  const secs = (Date.now() - t0) / 1000;
  const end = nodes[0].chain.height;
  const blocks = end - start;
  const after = nodes.map((e) => ({ ...e.p2p.byteTotals(), dup: e.p2p.dupIn || 0 }));
  const sent = after.map((b, i) => b.bytesOut - before[i].bytesOut);
  const got = after.map((b, i) => b.bytesIn - before[i].bytesIn);
  const dup = after.reduce((a, b, i) => a + b.dup - before[i].dup, 0);
  const total = sent.reduce((a, b) => a + b, 0);
  const sigs = [];
  const rounds = [];
  for (let h = start + 1; h <= end; h++) {
    const b = nodes[0].chain.getBlock(h);
    sigs.push(b.commit.sigs.length);
    rounds.push(b.commit.round || 0);
  }
  const version = require(path.join(APP, 'package.json')).version;
  const kb = (x) => (x / 1024).toFixed(0).padStart(9) + ' KB';
  const day = (x) => ((x * 21600) / 1e9).toFixed(1) + ' GB a day';
  console.log(
    `\nUmbra ${version}${FLOOD ? ' (flooding)' : ''}, ${C.provider().name}: ${N} validators${BIG ? ` (${BIG} with most of the stake)` : ''}, ` +
      `${Math.min(...peers)}-${Math.max(...peers)} links each (mean ${(peers.reduce((a, b) => a + b, 0) / N).toFixed(1)}), ${blocks} blocks in ${secs.toFixed(0)} s`,
  );
  console.log(
    `signatures in a block's certificate: ${Math.min(...sigs)}-${Math.max(...sigs)}; blocks that needed a second round: ${rounds.filter((r) => r > 0).length}`,
  );
  console.log(
    `sent per node per block:     ${kb(total / N / blocks)}   (least ${kb(Math.min(...sent) / blocks).trim()}, most ${kb(Math.max(...sent) / blocks).trim()})`,
  );
  console.log(`received per node per block: ${kb(got.reduce((a, b) => a + b, 0) / N / blocks)}`);
  console.log(
    `at one block every 4 s: ${day(total / N / blocks)} sent per node on average, ${day(Math.max(...sent) / blocks)} by the node that sent most`,
  );
  console.log(`frames that arrived a second time, per node per block: ${Math.round(dup / N / blocks)}`);
  if (packedBytes.from) {
    const st = nodes.reduce(
      (a, e) => {
        const x = e.p2p.packStats || {};
        return {
          byCopy: a.byCopy + (x.byCopy || 0),
          missing: a.missing + (x.missing || 0),
          unsound: a.unsound + (x.unsound || 0),
          dropped: a.dropped + (x.dropped || 0),
        };
      },
      { byCopy: 0, missing: 0, unsound: 0, dropped: 0 },
    );
    console.log(
      `packed (pack1): ${kb(packedBytes.from / N / blocks).trim()} of text per node per block went out as ${kb(packedBytes.to / N / blocks).trim()}; ` +
        `${st.byCopy} frames went as copies of what the peer had, ${st.missing + st.unsound} of them had to be asked for whole ` +
        `(${st.missing} lacked a message that was copied from, ${st.unsound} were not taken as copies); ${st.dropped} more were for a block already decided and dropped`,
    );
  }
  const tells = nodes.reduce(
    (a, e, i) => {
      const x = e.p2p.lazyStats || {};
      return {
        told: a.told + (x.told || 0) - (tells0[i].told || 0),
        spared: a.spared + (x.spared || 0) - (tells0[i].spared || 0),
      };
    },
    { told: 0, spared: 0 },
  );
  if (tells.told > 0)
    console.log(
      `tellings: of ${Math.round(tells.told / N / blocks)} a node had for its peers for a block, ${Math.round(tells.spared / N / blocks)} were never sent (the peer named the message first)`,
    );
  console.log('by kind, per node per block:');
  const rows = [...tally.entries()].sort((a, b) => b[1].bytes - a[1].bytes);
  for (const [k, t] of rows)
    if (t.bytes / total > 0.0005)
      console.log(
        `  ${kb(t.bytes / N / blocks)}  ${((100 * t.bytes) / total).toFixed(1).padStart(5)}%  ${String(Math.round(t.frames / N / blocks)).padStart(6)} frames of ${(t.bytes / t.frames).toFixed(0).padStart(6)} B  ${k}`,
      );
  const proposers = [];
  for (let h = start + 1; h <= end; h++) proposers.push([h, nodes[0].chain.getBlock(h).proposer]);
  const addresses = ops.map((o) => o.address);
  if (process.env.TRACE) fs.writeFileSync(process.env.TRACE, JSON.stringify({ trace, proposers, addresses }));
  limitTable(trace, proposers, addresses);
  console.log(
    JSON.stringify({
      version,
      flood: FLOOD,
      N,
      big: BIG,
      meanPeers: +(peers.reduce((a, b) => a + b, 0) / N).toFixed(1),
      blocks,
      sentPerNodePerBlock: Math.round(total / N / blocks),
      mostPerBlock: Math.round(Math.max(...sent) / blocks),
    }),
  );
  for (const e of nodes) {
    try {
      await e.stop();
    } catch (_) {
      /* stopping */
    }
  }
  fs.rmSync(root, { recursive: true, force: true });
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
