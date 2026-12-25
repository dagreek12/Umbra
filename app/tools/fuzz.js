'use strict';
/**
 * Fuzzing: feed random and mutated input to everything that reads bytes or messages from
 * the network or from users, and check that each one either refuses it with an ordinary
 * error or returns something consistent. Finds crashes, hangs and inputs that parse into
 * something different from what they encode.
 *
 *   node tools/fuzz.js [--seconds 20] [--seed 1234] [--only txcodec,applytx,...]
 *
 * Targets
 *   txcodec      decodeTx / decodeBatch: mutated real encodings; anything accepted must
 *                encode back to exactly the same bytes (when it has an exact form)
 *   blockcodec   decodeBlock / decodeHeader on mutated block records
 *   applytx      applyTx on mutated transactions of every type (shared accounts, notes and
 *                private payments included): a refused one must leave the state exactly as
 *                it was, an accepted one must move exactly its fee out of circulation (the
 *                block pays it to the proposer)
 *   p2p          a peer link before and after the handshake: random frames, random lengths
 *   ws           the WebSocket framing under the disguised links
 *   messages     a full node's replies to random requests (getproof, getblocks, getblock,
 *                getnotes, getnoteenc...)
 *   wallet       payment requests, recovery phrases, private notes, upgrade signals,
 *                private addresses and the encrypted notes of private payments
 *   snap         what a transaction's ID and encoding are remembered by (core/snap.js): a
 *                changed tx.data must never pass for the unchanged one
 *   rotation     whose turn it is to propose (core/rotation.js) while validators join, leave
 *                and change stake at random: the proposer is always a validator, the record
 *                keeps its form and its bounds, and later rounds are the next turns
 *   tip          a light wallet taking a node's newest block in one step (LightClient.skipTo):
 *                the true answer, changed. If it accepts, what it trusts must be the chain's
 *                block at that height
 *   ledger       the pay ledger in leaves of its own (core/state.js, the "pay-leaves" rule): who
 *                counts for whom, the order of the queue, the head counts, clearing, against a model
 *   unbonds      the coins waiting after an unstake (core/state.js: per-address lists and
 *                a queue per height) against a plain model, over runs of blocks that are
 *                committed or thrown away: nothing is released early, late or twice, a
 *                penalty takes its share once, and the tree kept block by block has the
 *                root of one built from scratch
 *   tree         the state tree (core/state-tree.js) under leaves set, changed and removed at
 *                random in crowded buckets, over trees made one from another and sometimes
 *                thrown away: the root is that of a tree built from scratch by a second,
 *                plainer implementation, every proof verifies against it, a missing key has
 *                none, and a tree another was made from never changes
 *   records      a light wallet taking a node's answers about private payments: true
 *                answers, changed. It must never throw, and whatever it keeps must be true
 *                of the chain (its running hash one the chain had, its notes real ones)
 *   cells        cells of the private route (network/onion.js, route.js): a cell changed
 *                anywhere in what its webhost reads must be refused, one changed only in its
 *                padding (or not at all) must open to exactly what went in; and a webhost
 *                handed arbitrary frames and messages must not throw, keep more than its
 *                limits allow, or pass anything on that it could not open
 *   journal      what a validator keeps for a restart (consensus/journal.js): the file with
 *                the block of its lock and the prevotes for it, changed anywhere, is either
 *                refused or read as a block of that hash and height with votes for it (which
 *                consensus then checks like any that arrive); a line of its record of
 *                signatures, changed, is taken or not, and never taken as another slot's
 *   gossip       votes and blocks passed on by telling who has them (p2p/node.js, lazy1): what a
 *                peer tells ('gh'), asks ('gw') and sends, random and changed. A node must not
 *                throw, wait for or remember more than its bounds, tell or ask a peer that
 *                does not understand telling, or send a peer anything but a kept message of
 *                the kind it asked for, once. Two votes get one ID only if they are the same
 *                vote but for the number of one that is sent again; and of a decided block a
 *                node keeps and hands out its own copy alone, never one that came from a peer
 *   packed       packed frames (p2p/node.js, pack1): votes, proposals, blocks, traffic reports and
 *                tells, packed by one node and unpacked by another, come out byte for byte the
 *                frame they were, also as copies of what the taker keeps, and where it lacks
 *                a message that is copied from (or has other bytes under its ID) nothing comes
 *                out and the frame is asked for whole. Frames written by hand and changed ones
 *                are read a second time by a plain reader of the format in this file: the
 *                node must refuse exactly what that refuses and come to the same bytes
 *                otherwise. And one link cannot have more unpacked than its allowance
 *
 * Exit code 1 with the failing input (hex) if any invariant breaks. "Unexpected" errors
 * (TypeError, RangeError) are counted and listed: they are refusals too, but worth a look.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');
const C = require('../src/core/crypto');

const argv = require('../scripts/lib/cli').args();
const SECONDS = +(argv.seconds || 20);
let seed = argv.seed !== undefined ? +argv.seed >>> 0 : (Date.now() ^ (Math.random() * 2 ** 32)) >>> 0;
const ONLY = argv.only ? new Set(String(argv.only).split(',')) : null;

/* ---------- deterministic randomness (xorshift32), so a failure can be replayed with --seed ---------- */
const startSeed = seed;
const rnd = () => {
  seed ^= seed << 13;
  seed >>>= 0;
  seed ^= seed >>> 17;
  seed ^= seed << 5;
  seed >>>= 0;
  return seed / 2 ** 32;
};
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const bytes = (n) => {
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) b[i] = ri(256);
  return b;
};
const INTERESTING = [0, 1, 0x7f, 0x80, 0xff, 0xfe];
/** Mutate a buffer: flip bits, change bytes, insert, delete, splice, set lengths to extremes. */
function mutate(buf) {
  const b = Buffer.from(buf);
  const out = [b];
  const k = 1 + ri(4);
  let cur = b;
  for (let i = 0; i < k; i++) {
    const op = ri(7);
    if (!cur.length) cur = bytes(1 + ri(8));
    const at = ri(cur.length);
    if (op === 0) cur[at] ^= 1 << ri(8);
    else if (op === 1) cur[at] = pick(INTERESTING);
    else if (op === 2) cur = Buffer.concat([cur.subarray(0, at), bytes(1 + ri(16)), cur.subarray(at)]);
    else if (op === 3) cur = Buffer.concat([cur.subarray(0, at), cur.subarray(Math.min(cur.length, at + 1 + ri(16)))]);
    else if (op === 4) cur = cur.subarray(0, at);
    else if (op === 5 && at + 4 <= cur.length)
      cur.writeUInt32BE(pick([0, 1, 0xffffffff, 0x7fffffff, cur.length, ri(2 ** 32)]), at);
    else if (op === 6 && at + 2 <= cur.length)
      cur.writeUInt16BE(pick([0, 1, 0xffff, cur.length & 0xffff, ri(65536)]), at);
  }
  out[0] = cur;
  return out[0];
}
/** Mutate a JSON-able value: change types, drop or add keys, huge numbers, long strings. */
function mutateValue(v, depth = 0) {
  const odd = [
    null,
    undefined,
    0,
    -1,
    1.5,
    NaN,
    2 ** 53,
    -(2 ** 60),
    '',
    'x'.repeat(ri(3000)),
    [],
    {},
    true,
    '__proto__',
    'constructor',
  ];
  if (depth > 4 || rnd() < 0.15) return pick(odd);
  if (Array.isArray(v)) {
    const a = v.map((x) => (rnd() < 0.3 ? mutateValue(x, depth + 1) : x));
    if (rnd() < 0.2) a.push(mutateValue(pick(a.length ? a : [0]), depth + 1));
    if (rnd() < 0.2) a.splice(ri(a.length + 1), 1);
    return a;
  }
  if (v && typeof v === 'object') {
    const o = { ...v };
    for (const k of Object.keys(o)) if (rnd() < 0.3) o[k] = mutateValue(o[k], depth + 1);
    if (rnd() < 0.15) delete o[pick(Object.keys(o).length ? Object.keys(o) : ['x'])];
    if (rnd() < 0.1) o[pick(['x', 'extra', '__proto__', 'constructor', 'id', 'sig'])] = pick(odd);
    return o;
  }
  if (typeof v === 'number') return pick([v + 1, v - 1, -v, v * 1e9, 0, 0.5, NaN, Infinity]);
  if (typeof v === 'string')
    return pick([v.slice(0, ri(v.length + 1)), v + 'x', v.toUpperCase(), '', 'umb1' + '0'.repeat(40)]);
  return pick(odd);
}

/* ---------- bookkeeping ---------- */
const stats = {};
const unexpected = new Map();
function tally(target, kind, err) {
  const s = (stats[target] = stats[target] || { runs: 0, accepted: 0, refused: 0 });
  s.runs++;
  if (kind === 'ok') s.accepted++;
  else s.refused++;
  if (err && !(err instanceof Error)) throw new Error(`${target}: threw a non-Error value: ${String(err)}`);
  if (err && (err instanceof TypeError || err instanceof RangeError)) {
    const key = `${target}: ${err.constructor.name}: ${err.message.slice(0, 120)}`;
    unexpected.set(key, (unexpected.get(key) || 0) + 1);
  }
}
function fail(target, msg, input) {
  console.error(
    `\nFAIL ${target}: ${msg}\n  seed ${startSeed}\n  input ${Buffer.isBuffer(input) ? input.toString('hex').slice(0, 4000) : JSON.stringify(input).slice(0, 4000)}`,
  );
  process.exit(1);
}
const SLOW_MS = 1000;
function timed(target, fn, input, limit = SLOW_MS) {
  const t = Date.now();
  const r = fn();
  if (Date.now() - t > limit) fail(target, `took ${Date.now() - t} ms on one input`, input);
  return r;
}

(async () => {
  await C.init();
  const chainMod = require('../src/core/chain');
  const { Chain, signTx, signVote, PARAMS, DECIMALS, __applyTx: applyTx, txId, canonical } = chainMod;
  const { encodeTx, decodeTx, encodeBatch, decodeBatch, compactClaims } = require('../src/core/txcodec');
  const { encodeBlock, decodeBlock, decodeHeader } = require('../src/storage/blockcodec');
  const { newKeypair } = require('../src/core/wallet');
  const { sharedAddress } = require('../src/core/shared');

  /* a small chain with every feature on, some accounts, a shared account and real blocks */
  const ks = [newKeypair(), newKeypair(), newKeypair()];
  const g = Chain.buildGenesis({
    chainId: 'fuzz',
    timestamp: Date.now() - 1e7,
    founder: ks[0].address,
    founderPubKey: C.toHex(ks[0].publicKey),
    // (the second validator is a webhost too: it has a claim among the samples)
    bootstrap: ks.map((k, i) => ({
      address: k.address,
      pubKey: C.toHex(k.publicKey),
      webhost: i === 1 ? { endpoint: 'fuzz:7447', kemPub: C.toHex(C.provider().kem.keygen().publicKey) } : undefined,
    })),
    sites: [],
    // (unstaked coins wait long enough to still be waiting when the samples below are tried)
    params: {
      features: [
        'shared-accounts',
        'memos',
        'pay-holders',
        'shielded',
        'unstake-wait',
        'key-leaves',
        'pay-leaves',
        'faster-proofs',
      ],
      unbondingBlocks: 5000,
    },
  });
  const ch = new Chain(g);
  let ts = g.timestamp;
  const step = (txs) => {
    for (const t of txs) ch.submitTx(t);
    const signer = ks.find((k) => k.address === ch.expectedProposer(0));
    const b = ch.buildProposal(signer, 0, (ts += 1000));
    b.commit = {
      round: 0,
      sigs: ks.map((k) => ({ v: k.address, s: signVote(k, g.chainId, b.height, 0, 'precommit', b.hash).sig })),
    };
    ch.addBlock(b);
    return b;
  };
  const users = [newKeypair(), newKeypair()];
  const nonce = new Map();
  const mk = (k, f) => {
    const n = (nonce.get(k.address) ?? ch.nextNonce(k.address) - 1) + 1;
    nonce.set(k.address, n);
    return signTx({ fee: PARAMS.MIN_FEE, ...f, nonce: n }, k, g.chainId, { withPubKey: n === 1 });
  };
  const create = mk(ks[0], {
    type: 'shared_create',
    data: { members: [ks[0].address, users[0].address], need: 2 },
    amount: 500 * DECIMALS,
  });
  const acct = sharedAddress(ks[0].address, create.nonce);
  const blocks = [
    step([
      create,
      mk(ks[0], { type: 'transfer', to: users[0].address, amount: 1000 * DECIMALS }),
      mk(ks[0], {
        type: 'multi_transfer',
        data: {
          outputs: [
            [users[0].address, 5],
            [users[1].address, 7],
          ],
        },
        fee: PARAMS.MIN_FEE,
      }),
    ]),
    step([
      mk(ks[0], { type: 'shared_propose', data: { account: acct, to: users[1].address, amount: 10 * DECIMALS } }),
      mk(ks[0], { type: 'transfer', to: ks[1].address, amount: 10 * DECIMALS }),
    ]),
    // a validator takes coins out of its stake: they wait, and a penalty can still reach them
    step([mk(ks[1], { type: 'unstake', amount: 1000 * DECIMALS })]),
    // both users hold enough to count as a webhost's customers, and the webhost has the fee for its claim
    step([
      mk(ks[0], { type: 'transfer', to: users[0].address, amount: 150 * DECIMALS }),
      mk(ks[0], { type: 'transfer', to: users[1].address, amount: 150 * DECIMALS }),
      mk(ks[0], { type: 'transfer', to: ks[1].address, amount: 5 * DECIMALS }),
    ]),
  ];
  const unstakedAt = ch.height - 1; // (the block with the unstake: the one before the last)
  /** Proof that `k` signed two blocks in one slot at `height`. */
  const twoVotes = (k, height, type = 'prevote') => ({
    a: signVote(k, g.chainId, height, 0, type, 'aa'.repeat(32)),
    b: signVote(k, g.chainId, height, 0, type, 'bb'.repeat(32)),
  });
  const claimReceipts = () => {
    const rc = (k, n) =>
      chainMod.signReceipt(k, {
        chainId: g.chainId,
        host: ks[1].address,
        sid: String(n).padStart(32, '0'),
        epoch: 0,
        bytes: 4096,
      });
    const { clientPub, ...slim } = rc(users[1], 2);
    void clientPub;
    return [rc(users[0], 1), slim];
  };
  // sample transactions of every kind, signed, to mutate
  const samples = [
    ...blocks.flatMap((b) => b.txs),
    mk(users[0], { type: 'shared_approve', data: { account: acct, id: 1 } }),
    mk(ks[0], { type: 'stake', amount: 5 }),
    mk(ks[0], { type: 'unstake', amount: 5 }),
    mk(ks[0], { type: 'register_site', data: { url: 'https://example.org' } }),
    mk(ks[0], {
      type: 'transfer',
      to: users[1].address,
      amount: 3,
      data: { memo: Buffer.alloc(1300, 7).toString('base64') },
    }),
    mk(users[0], { type: 'shared_cancel', data: { account: acct, id: 1 } }),
    // signing twice: one whose penalty reaches the coins that left the stake in that block, one
    // from before they left, and one against an address that never staked
    mk(ks[0], { type: 'evidence', data: twoVotes(ks[1], unstakedAt) }),
    mk(ks[0], { type: 'evidence', data: twoVotes(ks[1], unstakedAt - 1, 'precommit') }),
    mk(ks[0], { type: 'evidence', data: twoVotes(users[0], unstakedAt) }),
    mk(ks[1], { type: 'unstake', amount: 7 }),
    // a webhost's claim: one receipt with its customer's key, one without
    mk(ks[1], { type: 'service_claim', data: { receipts: claimReceipts() } }),
  ];
  nonce.clear();
  compactClaims(false);
  const encoded = samples.map((t) => encodeTx(t)).filter(Boolean);
  // the claim in its shorter form too (as a network with "pay-leaves" writes it)
  compactClaims(true);
  for (const t of samples) if (t.type === 'service_claim') encoded.push(encodeTx({ ...t }));
  if (!(encoded[encoded.length - 1][2] & 128)) throw new Error('the claim sample has no short form');
  compactClaims(false);
  /*
   * Private payments (core/shielded.js): seven real ones, each with a valid proof, in every
   * shape. Two are in blocks (replays), two spend their notes (one in the one-note shape),
   * three are fresh deposits (with two places, with four, and with none). They are mutated
   * less often than the rest: one that still has the right shape costs a proof check.
   */
  const SH = require('../src/core/shielded');
  const Z = require('../src/zk/transfer');
  const SW = require('../src/core/shielded-wallet');
  const zkKeys = (() => {
    const k = require('../src/core/hd').shieldedKeys({ seed: bytes(32), alg: 'ml-dsa-65' });
    const sk = Buffer.from(k.spend);
    return { sk, owner: Z.ownerOf(sk), kem: k.kem };
  })();
  const private_ = ({ signer, note, value, amount = 0, nIn = 2, form = 1 }) => {
    const st = ch.state;
    const ref = SH.ringsFor(note ? note.i : Math.max(0, st.zk.sealed - 1), st.zk.sealed)[0] || [0, 0];
    const fee = SH.minFee(nIn);
    const sg = signer || newKeypair({ sig: 'ml-dsa-44' });
    const txNonce = ch.nextNonce(sg.address);
    // (a payment that spends no note numbers its notes from its sender and transaction number)
    const anchor = nIn === 0 ? SH.anchorOf(g.chainId, sg.address, txNonce) : undefined;
    const plan = Z.planTransfer({
      nIn,
      anchor,
      inputs: note
        ? [{ sk: zkKeys.sk, value: note.value, rho: note.rho, r: note.r, index: note.i - ref[0] * SH.STEP }]
        : [],
      outputs: [{ value, owner: zkKeys.owner }],
    });
    const data = {
      nf: plan.nf.map((x) => x.toString('hex')),
      cm: plan.cm.map((x) => x.toString('hex')),
      rings: Array.from({ length: nIn }, () => ref),
      enc: plan.notes.map((n) =>
        SW.sealNote(zkKeys.kem.publicKey, n.cm, { value: n.value, r: n.r }).toString('base64'),
      ),
    };
    const fields = { type: 'shielded', fee, nonce: txNonce, timestamp: (ts += 1), data };
    if (amount) fields.amount = amount;
    const ring = SH.ringOf(st, ref[0], ref[1]);
    data.proof = Z.proveTransfer(SH.stmt(nIn, form), {
      inputs: plan.ins,
      outputs: plan.outs,
      rings: Array.from({ length: nIn }, () => ring),
      pin: amount,
      pout: fee,
      anchor,
      message: SH.bindingOf({ ...fields, from: sg.address }, g.chainId),
    }).proof.toString('base64');
    const tx = signTx(fields, sg, g.chainId, { withPubKey: !ch.knowsKey(sg.address) });
    return { tx, signer: sg, note: { ...plan.notes[0], i: st.zk.count } };
  };
  const dep = private_({ signer: ks[0], value: 50 * DECIMALS, amount: 50 * DECIMALS + SH.MIN_FEE });
  blocks.push(step([dep.tx]));
  // coins moved in without spending a note (the shortest proof), in a block as well
  const dep0 = private_({ signer: ks[0], value: 20 * DECIMALS, amount: 20 * DECIMALS + SH.minFee(0), nIn: 0 });
  blocks.push(step([dep0.tx]));
  const spend = private_({ note: dep.note, value: dep.note.value - SH.MIN_FEE });
  // its note spent by a payment with one place
  const spend1 = private_({ note: dep0.note, value: dep0.note.value - SH.minFee(1), nIn: 1 });
  // (proofs of both forms: this chain has "faster-proofs" on)
  const dep2 = private_({ signer: ks[0], value: 7 * DECIMALS, amount: 7 * DECIMALS + SH.MIN_FEE, form: 2 });
  // one with four places (a longer proof, a higher fee), and a fresh one with none
  const dep4 = private_({ signer: ks[0], value: 9 * DECIMALS, amount: 9 * DECIMALS + SH.minFee(4), nIn: 4 });
  const dep0b = private_({
    signer: ks[0],
    value: 3 * DECIMALS,
    amount: 3 * DECIMALS + SH.minFee(0),
    nIn: 0,
    form: 2,
  });
  const privateSamples = [dep, spend, dep2, dep4, dep0, spend1, dep0b];
  const privateEncoded = privateSamples.map((p) => encodeTx(p.tx)).filter(Boolean);
  const sampleNote = SW.sealNote(zkKeys.kem.publicKey, bytes(32), { value: 5, r: bytes(32), memo: 'fuzz' });
  const sampleAddress = SW.encodeAddress(zkKeys.owner, zkKeys.kem.publicKey);

  // what the transaction memos remember tx.data by (core/snap.js)
  const { snapshot, unchanged } = require('../src/core/snap');
  const snapSamples = [
    ...samples.filter((t) => t.data !== undefined).map((t) => t.data),
    // (a private payment's data with its proof cut short: the shape matters here, not 200 KB of text)
    ...privateSamples.map((p) => ({ ...p.tx.data, proof: p.tx.data.proof.slice(0, 64) })),
    { a: [1, 2, { b: 'c' }], d: null, e: [[0, 5]], f: 1.5 },
    [],
    'text',
    7,
  ];

  // the proposer rotation (core/rotation.js) over a validator set that keeps changing
  const ROT = require('../src/core/rotation');
  const rotAddr = (i) => 'umb1' + String(i).padStart(40, '0');
  let rotSet = new Map([[0, 5e11]]);
  let rotRec = null;
  let rotStill = 0; // turns since the set last changed
  let rotCalm = 0; // turns still to go without a change
  let rotCount = new Map();
  /** `k` turns from a record, written out plainly: in range, centred, then k times add stake, pick, pay. */
  const rotReference = (rec, k) => {
    const v = rec.vals.map(([a, st, p]) => ({ a, st: BigInt(st), p: BigInt(p) }));
    const n = BigInt(v.length);
    const total = v.reduce((t, x) => t + x.st, 0n);
    const max = v.reduce((m, x) => (x.p > m ? x.p : m), v[0].p);
    const min = v.reduce((m, x) => (x.p < m ? x.p : m), v[0].p);
    if (max - min > 2n * total) {
      const ratio = (max - min + 2n * total - 1n) / (2n * total);
      for (const x of v) x.p = x.p / ratio;
    }
    const sum = v.reduce((t, x) => t + x.p, 0n);
    const avg = (sum - (((sum % n) + n) % n)) / n; // rounded down
    for (const x of v) x.p -= avg;
    let who = null;
    for (let i = 0; i < k; i++) {
      for (const x of v) x.p += x.st;
      who = v.reduce((b, x) => (x.p > b.p || (x.p === b.p && x.a < b.a) ? x : b));
      who.p -= total;
    }
    return who.a;
  };

  const { Journal, readValid, validRecord } = require('../src/consensus/journal');
  const jrn = new Map(); // a sample block -> the file a validator would keep for it

  const targets = {
    rotation() {
      // bursts of change (someone joins, leaves, or changes stake by a little or a lot), with
      // calm stretches in between
      let changed = false;
      if (rotCalm > 0) rotCalm--;
      else {
        const r = rnd();
        if (r < 0.35 && rotSet.size < 40) rotSet.set(ri(64), pick([1e11, 3e11, 1e12, 4e13, 2e14]) + ri(1e9));
        else if (r < 0.6 && rotSet.size > 1) rotSet.delete(pick([...rotSet.keys()]));
        else if (r < 0.95) {
          const k = pick([...rotSet.keys()]);
          rotSet.set(k, Math.max(1e11, Math.round(rotSet.get(k) * pick([0.5, 0.999, 1.001, 2, 10]))));
        } else {
          rotSet = new Map([[ri(64), 1e11 + ri(1e12)]]);
          if (rnd() < 0.5) rotRec = null;
        }
        changed = true;
        if (rnd() < 0.3) rotCalm = pick([1, 5, 50, 700, 2500]);
      }
      const vals = [...rotSet].map(([i, st]) => [rotAddr(i), st]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
      if (vals.reduce((t, v) => t + v[1], 0) > 1e15) {
        // more than the whole supply staked: start over
        rotSet = new Map([[0, 5e11]]);
        rotRec = null;
        rotStill = rotCalm = 0;
        rotCount = new Map();
        return;
      }
      const before = rotRec;
      let rec;
      try {
        rec = ROT.advance(rotRec, vals);
      } catch (e) {
        fail('rotation', 'advance threw: ' + e.message, { rotRec, vals });
      }
      if (!ROT.wellFormed(rec)) fail('rotation', 'the record lost its form', rec);
      if (JSON.stringify(rec.vals.map((v) => [v[0], v[1]])) !== JSON.stringify(vals))
        fail('rotation', "the record's validators are not the set's", { rec, vals });
      if (!vals.some((v) => v[0] === rec.who)) fail('rotation', 'the proposer is not a validator', rec);
      const ps = rec.vals.map((v) => BigInt(v[2]));
      const total = BigInt(vals.reduce((t, v) => t + v[1], 0));
      const sum = ps.reduce((a, b) => a + b, 0n);
      if (sum < 0n || sum >= BigInt(ps.length)) fail('rotation', 'priorities are not centred', rec);
      const span = ps.reduce((a, b) => (a > b ? a : b)) - ps.reduce((a, b) => (a < b ? a : b));
      if (span > 4n * total) fail('rotation', 'priorities drifted apart', rec);
      // later rounds against a second, plainer implementation of the same turns, and asking
      // for them changes nothing. (Round 1 is always the next block's proposer when the set
      // stays as it is; further rounds are too unless priorities had to be pulled back in.)
      const text = JSON.stringify(rec);
      const far = 1 + ri(6);
      for (let k = 1; k <= far; k++)
        if (ROT.proposerAt(rec, k) !== rotReference(rec, k))
          fail('rotation', `round ${k} differs from the reference`, { rec, vals });
      if (ROT.advance(rec, vals).who !== ROT.proposerAt(rec, 1))
        fail('rotation', 'round 1 is not the turn that follows', { rec, vals });
      if (JSON.stringify(rec) !== text) fail('rotation', 'reading a later round changed the record', rec);
      if (ROT.advance(before, vals).who !== rec.who) fail('rotation', 'the same input gave another proposer', rec);
      // once the set has stayed as it is for a while, turns follow stake: nobody is more than
      // a few turns from their exact share, however long it goes on
      if (changed) {
        rotStill = 0;
        rotCount = new Map();
      } else if (++rotStill > 50) {
        rotCount.set(rec.who, (rotCount.get(rec.who) || 0) + 1);
        const turnsCounted = rotStill - 50;
        for (const [a, st] of vals) {
          const share = (turnsCounted * st) / Number(total);
          if (Math.abs((rotCount.get(a) || 0) - share) > 4.5)
            fail('rotation', 'a validator is far from its share of turns', {
              a,
              got: rotCount.get(a) || 0,
              share,
              turnsCounted,
              rec,
            });
        }
      }
      // a record changed at random is refused or still usable, never a crash
      const bad = mutateValue(JSON.parse(text));
      if (ROT.wellFormed(bad)) {
        try {
          ROT.proposerAt(bad, ri(4));
          ROT.advance(bad, vals);
        } catch (e) {
          fail('rotation', 'a well-formed record made the rotation throw: ' + e.message, bad);
        }
      }
      rotRec = rec;
      tally('rotation', 'ok');
    },
    unbonds() {
      const { State } = require('../src/core/state');
      const addrs = Array.from({ length: 1 + ri(5) }, (_, i) => 'umb1' + String(i).padStart(40, '0'));
      const wait = pick([1, 2, 5, 20]);
      let st = new State();
      st.treeV2 = true; // (the tree that is kept from block to block)
      let h = ri(1000);
      // the model: per address, a plain list of what waits; balances; what penalties took
      let model = {
        lists: new Map(addrs.map((a) => [a, []])),
        bal: new Map(addrs.map((a) => [a, 0])),
        taken: 0,
        put: 0,
      };
      const copy = (m) => ({
        lists: new Map([...m.lists].map(([a, l]) => [a, l.map((e) => ({ ...e }))])),
        bal: new Map(m.bal),
        taken: m.taken,
        put: m.put,
      });
      const log = [];
      const keyLeavesAt = rnd() < 0.5 ? h + 1 + ri(20) : -1; // the block that switches "key-leaves" on, if any
      for (let block = 0, blocks = 4 + ri(50); block < blocks; block++) {
        const s = st.clone();
        const m = copy(model);
        const at = h + 1;
        // a block begins by releasing what is due
        s.releaseDue(at);
        // public keys arrive as accounts are used, and at some block the validators switch on
        // "key-leaves" (the tree is then made anew: _syncTree)
        if (rnd() < 0.3) s.pubkeys.set(pick(addrs) + (rnd() < 0.5 ? '' : 'x'), 'ab'.repeat(8 + ri(8)));
        if (keyLeavesAt === at) s.upgrades = { ...s.upgrades, active: { ...s.upgrades.active, 'key-leaves': at } };
        s.height = at;
        for (const [a, l] of m.lists) {
          for (const e of l) if (e.release <= at) m.bal.set(a, m.bal.get(a) + e.amount);
          m.lists.set(
            a,
            l.filter((e) => e.release > at),
          );
        }
        for (let k = ri(5); k > 0; k--) {
          const a = pick(addrs);
          if (rnd() < 0.65) {
            // coins leave a stake (cut 1: what an ejection leaves, its penalty paid)
            const amount = 1 + ri(pick([30, 1e6, 1e13]));
            const release = at + (rnd() < 0.8 ? wait : 1 + ri(30));
            const cut = rnd() < 0.15 ? 1 : 0;
            log.push(['unbond', at, a, amount, release, cut]);
            s.unbond(a, amount, release, at, cut);
            const l = m.lists.get(a);
            const last = l[l.length - 1];
            if (last && last.release === release && last.since === at && last.cut === cut) last.amount += amount;
            else l.push({ amount, release, since: at, cut });
            m.put += amount;
          } else {
            const since = at - ri(40);
            const percent = pick([5, 5, 5, 1, 100]);
            log.push(['cut', at, a, since, percent]);
            // (whether there is anything for a penalty to act on: no stakes here, so coins that wait)
            if (s.answerable(a, since) !== m.lists.get(a).some((e) => !e.cut && e.since >= since))
              fail('unbonds', 'the state and the model disagree on whether a penalty finds anything', log);
            const got = s.cutUnbonds(a, since, percent);
            let want = 0;
            for (const e of m.lists.get(a))
              if (!e.cut && e.since >= since) {
                const c = Math.floor((e.amount * percent) / 100);
                e.amount -= c;
                e.cut = 1;
                want += c;
              }
            if (got !== want) fail('unbonds', `a penalty took ${got}, the model says ${want}`, log);
            m.taken += got;
          }
        }
        if (rnd() < 0.2) {
          // the block is not the one that gets committed: the state it was run on is as before
          tally('unbonds', 'refused');
          continue;
        }
        s.commitFork();
        st = s;
        model = m;
        h = at;
        tally('unbonds', 'ok');
        let waiting = 0;
        let balances = 0;
        const slots = new Map(); // "release address" -> how many entries
        for (const a of addrs) {
          const l = model.lists.get(a);
          const want = l.map((e) => [e.amount, e.release, e.since, e.cut]);
          if (JSON.stringify(st.unbondsOf(a)) !== JSON.stringify(want))
            fail('unbonds', `the list of ${a} differs from the model at block ${h}`, {
              log,
              have: st.unbondsOf(a),
              want,
            });
          if (!l.length && st.unbonds.has(a)) fail('unbonds', 'an empty list was left in the tree', log);
          if (st.bal(a) !== model.bal.get(a)) fail('unbonds', 'a balance differs from the model', log);
          for (const e of l) {
            if (e.release <= h) fail('unbonds', 'something that was due is still waiting', log);
            waiting += e.amount;
            slots.set(`${e.release} ${a}`, (slots.get(`${e.release} ${a}`) || 0) + 1);
          }
          balances += st.bal(a);
        }
        if (st.waiting !== waiting) fail('unbonds', 'the running total of what waits is off', log);
        if (balances + waiting + model.taken !== model.put) fail('unbonds', 'coins appeared or vanished', log);
        // the queues: every entry has its place in its height's queue, and there is nothing else
        const counts = new Map();
        for (const [k, v] of st.due) {
          const [release, i] = k.split(':');
          if (i === undefined) counts.set(release, (counts.get(release) || 0) + v * 1000);
          else {
            counts.set(release, (counts.get(release) || 0) + 1);
            const key = `${release} ${v}`;
            if (!slots.get(key)) fail('unbonds', 'a place in a queue has no entry', { log, k, v });
            slots.set(key, slots.get(key) - 1);
          }
        }
        for (const [key, left] of slots) if (left) fail('unbonds', 'an entry has no place in its queue', { log, key });
        for (const [release, c] of counts)
          if (c % 1000 !== Math.floor(c / 1000)) fail('unbonds', `the queue of ${release} miscounts its places`, log);
        // the tree kept from block to block against one built from what a node would save
        if (rnd() < 0.3) {
          const again = State.fromJSON(JSON.parse(JSON.stringify(st.toJSON())), true);
          if (again.waiting !== st.waiting) fail('unbonds', 'a saved state came back with another total', log);
          if (again.root() !== st.root()) fail('unbonds', 'the incremental tree differs from a rebuilt one', log);
        }
      }
    },
    ledger() {
      // the pay ledger in leaves of its own ("pay-leaves": core/state.js) against a plain model:
      // who counts for whom, in what order, the head counts, and what clearing leaves behind
      const { State } = require('../src/core/state');
      const { PARAMS } = require('../src/core/params');
      const addr = (c, i) => 'umb1' + c + String(i).padStart(39, '0');
      const customers = Array.from({ length: 1 + ri(pick([3, 40, 200])) }, (_, i) => addr('c', i));
      const hosts = Array.from({ length: 1 + ri(5) }, (_, i) => addr('f', i));
      let st = new State();
      st.treeV2 = true;
      // model: period -> { order: [customer], hosts: Map customer -> [webhost], pool }, and the periods being cleared
      let model = { periods: new Map(), old: [] };
      const copy = (m) => ({
        periods: new Map(
          [...m.periods].map(([p, x]) => [
            p,
            { order: x.order.slice(), hosts: new Map([...x.hosts].map(([c, l]) => [c, l.slice()])), pool: x.pool },
          ]),
        ),
        old: m.old.slice(),
      });
      const log = [];
      let period = ri(50);
      if (rnd() < 0.3) {
        // a ledger of the older kind, taken over
        const svc = {};
        for (const ep of [period, period + 1].slice(0, 1 + ri(2))) {
          const L = (svc[ep] = { pool: ri(1000), clients: {}, sids: {} });
          // (in no particular order, as the older ledger kept them: the order they were claimed in)
          const some = customers.filter(() => rnd() < 0.5);
          for (let i = some.length - 1; i > 0; i--) {
            const j = ri(i + 1);
            [some[i], some[j]] = [some[j], some[i]];
          }
          for (const c of some)
            L.clients[c] = hosts
              .filter(() => rnd() < 0.6)
              .slice(0, 3)
              .concat(hosts[0])
              .filter((h, i, a) => a.indexOf(h) === i);
          const m = { order: Object.keys(L.clients).sort(), hosts: new Map(), pool: L.pool };
          for (const c of m.order) m.hosts.set(c, L.clients[c].slice());
          model.periods.set(ep, m);
        }
        st.service = svc;
        st.payAdopt();
        log.push('adopt');
      }
      for (let block = 0, blocks = 3 + ri(40); block < blocks; block++) {
        const s = st.clone();
        const m = copy(model);
        const periodWas = period;
        for (let k = ri(12); k > 0; k--) {
          const op = rnd();
          if (op < 0.7) {
            const ep = period + ri(2);
            const c = pick(customers);
            const h = pick(hosts);
            if (m.old.includes(ep)) continue;
            const x = m.periods.get(ep) || { order: [], hosts: new Map(), pool: 0 };
            const have = x.hosts.get(c) || [];
            if (JSON.stringify(s.payHosts(ep, c)) !== JSON.stringify(have))
              fail('ledger', 'the webhosts of a customer differ from the model', log);
            if (have.includes(h) || have.length >= PARAMS.MAX_HOSTS_PER_CUSTOMER) continue;
            s.payAdd(ep, c, h);
            if (!have.length) x.order.push(c);
            x.hosts.set(c, [...have, h]);
            m.periods.set(ep, x);
            log.push(`add ${ep} ${c.slice(4, 8)} ${h.slice(4, 8)}`);
          } else if (op < 0.85) {
            const ep = period + ri(2);
            if (m.old.includes(ep)) continue;
            const n = 1 + ri(50);
            s.pools.addTo(String(ep), n);
            const x = m.periods.get(ep) || { order: [], hosts: new Map(), pool: 0 };
            x.pool += n;
            m.periods.set(ep, x);
          } else if (op < 0.95) {
            // a period is paid out: everybody in the order they came, then closed
            const ep = period;
            const x = m.periods.get(ep);
            const seen = [];
            s.payEach(ep, (c, hs) => seen.push([c, hs]));
            if (JSON.stringify(seen) !== JSON.stringify(x ? x.order.map((c) => [c, x.hosts.get(c)]) : []))
              fail('ledger', 'a pay-out would not see the customers the model has, in their order', { log, seen });
            if (x) {
              s.payClose(ep);
              x.pool = 0;
              if (x.order.length) m.old.push(ep);
              else m.periods.delete(ep);
            }
            period++;
            log.push(`close ${ep}`);
          }
        }
        // every block clears some of what was paid out: the newest of the oldest period first
        let budget = pick([1, 3, 64, 65, PARAMS.PAY_CLEAR_PER_BLOCK]);
        s.payClear(budget);
        log.push(`clear ${budget}`);
        while (budget > 0 && m.old.length) {
          const x = m.periods.get(m.old[0]);
          const take = Math.min(budget, x.order.length);
          for (const c of x.order.splice(x.order.length - take, take)) x.hosts.delete(c);
          budget -= take;
          if (x.order.length) break;
          m.periods.delete(m.old.shift());
        }
        // the state after the block against the model
        let served = 0;
        let chunks = 0;
        let pools = 0;
        for (const [ep, x] of m.periods) {
          served += x.order.length;
          chunks += Math.ceil(x.order.length / 64);
          pools += x.pool;
          if (s.payCount(ep) !== x.order.length)
            fail('ledger', `period ${ep} counts ${s.payCount(ep)} customers, the model ${x.order.length}`, log);
          if ((s.pools.get(String(ep)) || 0) !== x.pool) fail('ledger', 'a pool differs from the model', log);
          const seen = [];
          s.payEach(ep, (c, hs) => seen.push([c, hs]));
          if (JSON.stringify(seen) !== JSON.stringify(x.order.map((c) => [c, x.hosts.get(c)])))
            fail('ledger', `the queue of period ${ep} differs from the model`, log);
          if (!m.old.includes(ep))
            for (const h of hosts) {
              const want = x.order.filter((c) => x.hosts.get(c).includes(h)).length;
              if (s.payCountOf(ep, h) !== want)
                fail('ledger', `the head count of a webhost is ${s.payCountOf(ep, h)}, the model says ${want}`, log);
            }
        }
        if (JSON.stringify(s.payq.get('old') || []) !== JSON.stringify(m.old))
          fail('ledger', 'the list of periods being cleared differs', log);
        if (!m.old.length && s.payq.has('old'))
          fail('ledger', 'an empty list of periods being cleared was left in the tree', log);
        if ([...s.served.keys()].length !== served)
          fail('ledger', 'entries of customers without a place in a queue (or the other way round)', log);
        const q = [...s.payq.keys()];
        if (q.filter((k) => /^\d+:\d+$/.test(k)).length !== chunks)
          fail('ledger', 'queue leaves that no count covers', log);
        if (q.filter((k) => /^\d+$/.test(k)).length !== [...m.periods.values()].filter((x) => x.order.length).length)
          fail('ledger', 'a count without a queue, or a queue without a count', log);
        for (const k of q.filter((k) => k.includes('#'))) {
          const ep = Number(k.split(':')[0]);
          if (!m.periods.has(ep)) fail('ledger', 'a head count of a period that is gone', { log, k });
        }
        if (s.pools.sum !== pools) fail('ledger', 'the running total of the pools is off', log);
        if (rnd() < 0.25) {
          const again = State.fromJSON(JSON.parse(JSON.stringify(s.toJSON())), true);
          if (again.root() !== s.root()) fail('ledger', 'the incremental tree differs from a rebuilt one', log);
          if (again.pools.sum !== s.pools.sum) fail('ledger', 'a saved state came back with another pool total', log);
        }
        if (rnd() < 0.8) {
          s.root();
          s.commitFork();
          st = s;
          model = m;
        } else {
          // a block that is not committed leaves nothing behind (checked through the next block's comparison)
          period = periodWas;
          log.push('dropped');
        }
        tally('ledger', 'ok');
      }
    },
    tree() {
      const M = require('../src/core/merkle');
      const { Tree, bucketOf, emptyAt, verifyAbsence } = require('../src/core/state-tree');
      // keys that crowd a few buckets (found once), and some spread over the rest
      if (!targets.tree.pool) {
        const pool = [];
        for (let i = 0; pool.length < 400; i++) if (bucketOf('key' + i) < 40) pool.push('key' + i);
        for (let i = 0; i < 300; i++) pool.push('spread' + i);
        targets.tree.pool = pool;
      }
      const pool = targets.tree.pool;
      const bits = pick([16, 16, 17, 18, 19, 20, 20, 22, 24]); // how many buckets this tree has: 2^bits
      /** The root of these leaves (Map key -> leaf hash), built from nothing, level by level. */
      const plainRoot = (leaves) => {
        const buckets = new Map();
        for (const [k, h] of leaves) {
          const b = bucketOf(k, bits);
          if (!buckets.has(b)) buckets.set(b, []);
          buckets.get(b).push([k, h]);
        }
        let level = new Map();
        for (const [b, l] of buckets) {
          l.sort((x, y) => (x[0] < y[0] ? -1 : 1));
          level.set(b, M.root(l.map((x) => x[1])));
        }
        for (let d = 1; d <= bits; d++) {
          const next = new Map();
          for (const i of level.keys()) {
            const j = i >> 1;
            if (next.has(j)) continue;
            next.set(j, M.nodeHash(level.get(2 * j) ?? emptyAt(d - 1), level.get(2 * j + 1) ?? emptyAt(d - 1)));
          }
          level = next;
        }
        return level.get(0) ?? emptyAt(bits);
      };
      const model = new Map();
      let tree = new Tree(null, bits);
      const kept = []; // trees made on the way, with the root and leaves each had
      const log = [bits];
      for (let step = 0, steps = 3 + ri(12); step < steps; step++) {
        const changes = new Map();
        for (let k = 1 + ri(rnd() < 0.1 ? 300 : 30); k > 0; k--) {
          const key = pick(pool);
          const r = rnd();
          if (r < 0.25) changes.set(key, null);
          else if (r < 0.35 && model.has(key))
            changes.set(key, model.get(key)); // set to what it is
          else changes.set(key, bytes(32).toString('hex'));
        }
        log.push([...changes]);
        const was = tree.root;
        const next = new Tree(tree);
        next.apply(changes);
        if (tree.root !== was) fail('tree', 'making a tree from another changed the other', log);
        if (rnd() < 0.2) {
          tally('tree', 'refused');
          continue; // thrown away, as a block that is not committed
        }
        kept.push([tree, was, new Map(model)]);
        for (const [k, h] of changes) {
          if (h === null) model.delete(k);
          else model.set(k, h);
        }
        tree = next;
        const want = plainRoot(model);
        if (tree.root !== want) fail('tree', 'the root differs from a tree built from scratch', log);
        for (let q = 0; q < 6; q++) {
          const key = pick(pool);
          const p = tree.proof(key);
          if (model.has(key) ? !p || !M.verify(model.get(key), p, want) : p !== null)
            fail('tree', `the proof for ${key} is wrong`, log);
          const mine = [...model.keys()].filter((k) => bucketOf(k, bits) === bucketOf(key, bits)).sort();
          const bp = tree.bucketProof(key);
          if (JSON.stringify(bp.keys) !== JSON.stringify(mine))
            fail('tree', `the bucket of ${key} lists other keys than it holds`, log);
          // absence: the path from the key's bucket, and that a light wallet's check holds it to this tree's size
          if (!model.has(key)) {
            if (bp.path.length !== bits) fail('tree', 'a bucket path of another length than the tree has levels', log);
            if (!M.verify(mine.length ? M.root(mine.map((k) => model.get(k))) : M.EMPTY, bp.path, want))
              fail('tree', "the path of a missing key's bucket does not reach the root", log);
            // with the wrong number of bits no proof passes
            const wrong = bits === 24 ? 23 : bits + 1;
            if (verifyAbsence(want, key, [], bp.path, (e) => e[1], wrong))
              fail('tree', 'an absence proof passed for another number of buckets', log);
          }
        }
        // a tree that another was made from keeps its root and its proofs
        if (kept.length && rnd() < 0.3) {
          const [t, r, m] = pick(kept);
          const key = pick(pool);
          const p = t.proof(key);
          if (t.root !== r || (m.has(key) ? !p || !M.verify(m.get(key), p, r) : p !== null))
            fail('tree', 'a tree changed after another was made from it', log);
        }
        tally('tree', 'ok');
      }
    },
    snap() {
      // A value is the same as its own snapshot; and nothing whose JSON differs is ever taken
      // for the value a snapshot was made from (the memos would then answer for another
      // transaction). The other way round is allowed: to be told "changed" costs only time.
      const a = JSON.parse(JSON.stringify(pick(snapSamples)));
      const s = snapshot(a);
      if (!unchanged(a, s)) fail('snap', 'a value does not match its own snapshot', a);
      const b = rnd() < 0.25 ? JSON.parse(JSON.stringify(a)) : mutateValue(a);
      const same = unchanged(b, s);
      if (same && JSON.stringify(a) !== JSON.stringify(b))
        fail('snap', 'a changed value was taken for the one the snapshot was made from', [a, b]);
      // and editing in place is noticed just the same
      if (a && typeof a === 'object') {
        const keys = Object.keys(a);
        if (keys.length) {
          const k = pick(keys);
          const before = JSON.stringify(a);
          a[k] = mutateValue(a[k]);
          if (unchanged(a, s) && JSON.stringify(a) !== before)
            fail('snap', 'an edit in place went unnoticed', [JSON.parse(before), a]);
        }
      }
      tally('snap', same ? 'ok' : 'refused');
    },
    txcodec() {
      compactClaims(rnd() < 0.5); // (a node writes claims the long way or the short way; it reads both)
      const src = rnd() < 0.01 ? pick(privateEncoded) : pick(encoded); // 200 KB each: now and then
      const input = rnd() < 0.1 ? bytes(ri(400)) : mutate(src);
      let tx;
      try {
        tx = timed('txcodec', () => decodeTx(input, g.chainId, { remember: pick([false, true, 'view']) }), input);
      } catch (e) {
        return tally('txcodec', 'refused', e);
      }
      tally('txcodec', 'ok');
      if (!tx || typeof tx !== 'object') fail('txcodec', 'decoded to a non-object', input);
      const again = encodeTx(tx);
      // accepted bytes either are the exact encoding of what they decoded to, or have none
      if (again && !again.equals(input)) {
        const back = decodeTx(again, g.chainId);
        if (txId(back) !== txId(tx)) fail('txcodec', 're-encoding changed the transaction', input);
      }
      // batches
      const batch = mutate(encodeBatch(encoded.slice(0, 1 + ri(encoded.length))));
      try {
        timed('txcodec', () => decodeBatch(batch), batch);
        tally('batch', 'ok');
      } catch (e) {
        tally('batch', 'refused', e);
      }
    },
    journal() {
      const b = pick(blocks);
      if (!jrn.has(b)) {
        const round = ri(4);
        const votes = ks.map((k) => signVote(k, g.chainId, b.height, round, 'prevote', b.hash));
        const prop = {
          round,
          validRound: round ? ri(round) : -1,
          proposer: b.proposer,
          sig: 'ab'.repeat(30),
          block: b,
        };
        jrn.set(b, { round, whole: Buffer.concat(validRecord(g.chainId, ks[0].address, b.height, prop, votes)) });
      }
      const { round, whole } = jrn.get(b);
      const same = rnd() < 0.05;
      const input = same ? whole : rnd() < 0.1 ? bytes(ri(600)) : mutate(whole);
      try {
        const r = timed(
          'journal',
          () => readValid(input, { chainId: g.chainId, address: ks[0].address, height: b.height, txId, maxTxs: 1000 }),
          input,
        );
        const p = r.proposal;
        if (
          p.kind !== 'proposal' ||
          p.height !== b.height ||
          p.block.height !== b.height ||
          !Number.isSafeInteger(p.round)
        )
          fail('journal', 'a kept block was read for another height or round than its own', input);
        if (typeof p.block.hash !== 'string' || r.prevotes.some((v) => v.hash !== p.block.hash || v.round !== p.round))
          fail('journal', 'a kept block was read with votes that are not for it', input);
        if (r.prevotes.some((v) => v.type !== 'prevote' || v.height !== b.height || !/^([0-9a-f]{2})*$/.test(v.sig)))
          fail('journal', 'a kept vote was read as something else than a prevote of that height', input);
        if (same && (p.round !== round || canonical(p.block) !== canonical(b) || r.prevotes.length !== ks.length))
          fail('journal', 'an unchanged file did not give back what went in', input);
        tally('journal', 'ok');
      } catch (e) {
        if (same) fail('journal', `an unchanged file was refused: ${e.message}`, input);
        tally('journal', 'refused', e);
      }
      // a line of the record of signatures
      const slot = {
        h: ri(50),
        r: ri(4),
        t: pick(['proposal', 'prevote', 'precommit']),
        x: pick([null, b.hash, 'aa']),
      };
      if (slot.t === 'proposal') Object.assign(slot, { x: b.hash, vr: ri(3) - 1 });
      const line = rnd() < 0.3 ? JSON.stringify(slot) : mutate(Buffer.from(JSON.stringify(slot))).toString('utf8');
      const j = new Journal(os.tmpdir(), 'fuzz', 'nobody'); // (never opened: lines are taken into memory only)
      let took;
      try {
        took = timed('journal', () => j._take(line), Buffer.from(line));
      } catch (e) {
        fail('journal', `a line of the record threw: ${e.message}`, Buffer.from(line));
      }
      if (took) {
        // what was taken is one slot, and the last thing signed at that height is that slot
        const hs = [...j.heights.entries()].filter(([, m]) => m.size);
        const last = hs.length === 1 ? j.last(hs[0][0]) : null;
        const [key, rec] = hs.length === 1 ? [...hs[0][1]][0] : [];
        const okKey = key && /^\d+:(proposal|prevote|precommit)$/.test(key);
        if (
          hs.length !== 1 ||
          hs[0][1].size !== 1 ||
          !okKey ||
          !last ||
          `${last.round}:` !== key.slice(0, key.indexOf(':') + 1)
        )
          fail('journal', 'a line was taken as something else than one slot', Buffer.from(line));
        if (
          !(rec.x === null || typeof rec.x === 'string') ||
          (key.endsWith(':proposal') && !Number.isSafeInteger(rec.vr))
        )
          fail('journal', 'a line was taken with a content no signature has', Buffer.from(line));
      }
      tally('journal', took ? 'ok' : 'refused');
    },
    blockcodec() {
      const rec = encodeBlock(pick(blocks));
      const input = rnd() < 0.1 ? bytes(ri(600)) : mutate(rec);
      try {
        timed('blockcodec', () => decodeBlock(input, { txId, maxTxs: 1000 }), input);
        tally('blockcodec', 'ok');
      } catch (e) {
        tally('blockcodec', 'refused', e);
      }
      try {
        timed('blockcodec', () => decodeHeader(input), input);
        tally('header', 'ok');
      } catch (e) {
        tally('header', 'refused', e);
      }
    },
    applytx() {
      const priv = rnd() < 0.02 ? pick(privateSamples) : null;
      const base = priv ? priv.tx : pick(samples);
      let t =
        priv && rnd() < 0.3
          ? { ...base } // as it is: the replay is refused, the other two are accepted
          : rnd() < 0.5
            ? mutateValue(base)
            : { ...base, data: mutateValue(base.data) };
      if (!t || typeof t !== 'object') t = { ...base };
      if (rnd() < 0.5) {
        // re-sign so the mutation reaches the rules, not just the signature check
        const k = (priv && priv.signer) || [...ks, ...users].find((x) => x.address === base.from) || ks[0];
        const { sig: _s, id: _i, pubKey: _p, ...rest } = t;
        try {
          t = signTx({ ...rest, v: undefined }, k, g.chainId);
        } catch (_) {
          /* unsignable shape */
        }
      }
      const s = ch.state.clone();
      const before = s.root();
      const supply = s.totalSupply();
      try {
        // a private payment may have its proof checked here: about 0.2 s, more on a busy machine
        const fee = timed(
          'applytx',
          () => applyTx(s, t, ch.height + 1, g.chainId, ch.params),
          t,
          priv ? 8000 : SLOW_MS,
        );
        tally('applytx', 'ok');
        // the fee leaves the sender here; the block hands it to its proposer
        if (s.totalSupply() + fee !== supply) fail('applytx', 'an accepted transaction changed the total supply', t);
      } catch (e) {
        tally('applytx', 'refused', e);
        if (s.root() !== before) fail('applytx', 'a refused transaction changed the state', t);
      }
    },
    p2p() {
      const { Peer } = require('../src/p2p/node');
      const node = new EventEmitter();
      Object.assign(node, {
        chainId: g.chainId,
        genesisHash: g.hash,
        id: 'umb1' + 'aa'.repeat(20),
        caps: ['shape1', 'txin2', 'blocks2'],
        inflight: 0,
        _hello: () => ({ v: 1 }),
        _onClose: () => {},
        _onMessage: () => {},
      });
      const sock = new EventEmitter();
      Object.assign(sock, { remoteAddress: '127.0.0.1', write: () => true, destroy: () => {}, setNoDelay: () => {} });
      const peer = new Peer(node, sock, rnd() < 0.5);
      sock.emit('connect'); // (a link this side opened says hello once connected)
      clearTimeout(peer.timer);
      const chunks = [];
      for (let i = 0, k = 1 + ri(6); i < k; i++) {
        const body =
          rnd() < 0.5
            ? Buffer.from(
                JSON.stringify(
                  mutateValue({
                    v: 1,
                    chainId: g.chainId,
                    genesis: g.hash,
                    nodeId: 'x',
                    dsaPub: 'ab',
                    caps: ['txin2'],
                  }),
                ) ?? 'null',
              )
            : bytes(ri(200));
        const len = Buffer.alloc(4);
        len.writeUInt32BE(rnd() < 0.8 ? body.length : ri(2 ** 32), 0);
        chunks.push(Buffer.concat([len, body]));
      }
      const input = Buffer.concat(chunks);
      try {
        // fed in random pieces, as TCP would
        let o = 0;
        while (o < input.length && !peer.closed) {
          const n = 1 + ri(input.length - o);
          timed('p2p', () => peer._data(input.subarray(o, o + n)), input);
          o += n;
        }
        tally('p2p', peer.closed ? 'refused' : 'ok');
      } catch (e) {
        fail('p2p', `an exception escaped the link: ${e.stack}`, input);
      }
      // after the handshake: authenticated plaintext from a hostile peer
      const pt =
        rnd() < 0.5
          ? Buffer.concat([Buffer.from([pick([1, 2, 3, 4, 5, 0x7b, 0])]), bytes(ri(100))])
          : Buffer.from(JSON.stringify(mutateValue({ t: 'getproof', d: { keys: ['a:x'] } })) ?? 'null');
      try {
        peer.closed = false;
        peer.caps = new Set(['txrelay2']);
        timed('p2p', () => peer._plain(pt, pt.length + 16), pt);
        tally('p2p-plain', 'ok');
      } catch (e) {
        tally('p2p-plain', 'refused', e);
      }
      peer.closed = true;
    },
    ws() {
      const { WsSocket } = require('../src/p2p/ws');
      const w = new WsSocket({ client: rnd() < 0.5, remoteAddress: '127.0.0.1' });
      w.sock = { write: () => true, destroy: () => {}, end: () => {}, cork: () => {}, uncork: () => {} };
      w.on('error', () => {});
      w.on('data', () => {});
      const frames = [];
      for (let i = 0, k = 1 + ri(5); i < k; i++) {
        const payload = bytes(ri(300));
        const len = payload.length;
        const hdr =
          len < 126
            ? Buffer.from([0x80 | pick([0, 1, 2, 8, 9, 10, 3, 15]), (rnd() < 0.5 ? 0x80 : 0) | len])
            : Buffer.from([0x82, 126, len >> 8, len & 255]);
        const mask = rnd() < 0.5 ? bytes(4) : Buffer.alloc(0);
        frames.push(mutate(Buffer.concat([hdr, mask, payload])));
      }
      const input = Buffer.concat(frames);
      try {
        let o = 0;
        while (o < input.length && !w.closed) {
          const n = 1 + ri(input.length - o);
          timed('ws', () => w._data(input.subarray(o, o + n)), input);
          o += n;
        }
        tally('ws', w.closed ? 'refused' : 'ok');
      } catch (e) {
        fail('ws', `an exception escaped the WebSocket parser: ${e.stack}`, input);
      }
      w.closed = true;
    },
    wallet() {
      const { parseRequest, makeRequest } = require('../src/core/payreq');
      const { fromPhrase, WORDS } = require('../src/core/phrase');
      const { openMemo } = require('../src/core/memo');
      const U = require('../src/core/upgrades');
      const req = makeRequest({
        address: users[0].address,
        chainId: 'fuzz',
        amount: 1.5,
        label: 'x',
        kemPub: bytes(64),
      });
      const r =
        rnd() < 0.5
          ? mutate(Buffer.from(req)).toString('latin1')
          : req.replace(/[?&=]/g, () => pick(['?', '&', '=', '%', '#', '']));
      try {
        timed('wallet', () => parseRequest(r, 'fuzz'), r);
        tally('payreq', 'ok');
      } catch (e) {
        tally('payreq', 'refused', e);
      }
      const words = Array.from({ length: pick([23, 24, 24, 25]) }, () =>
        rnd() < 0.9 ? pick(WORDS) : bytes(3).toString('hex'),
      ).join(pick([' ', '  ', ',', '\n']));
      try {
        timed('wallet', () => fromPhrase(words), words);
        tally('phrase', 'ok');
      } catch (e) {
        tally('phrase', 'refused', e);
      }
      const memo = rnd() < 0.5 ? bytes(ri(2000)).toString('base64') : mutateValue('x');
      const k = C.provider().kem.keygen();
      const out = timed('wallet', () => openMemo(k.secretKey, users[0].address, memo), memo);
      if (out !== null) fail('wallet', 'random bytes opened as a note', memo);
      tally('memo', 'refused');
      // private addresses and encrypted notes: mutated ones are refused, never misread
      const addr =
        rnd() < 0.5
          ? mutate(Buffer.from(sampleAddress)).toString('latin1')
          : sampleAddress.slice(0, ri(sampleAddress.length));
      try {
        const d = timed('wallet', () => SW.decodeAddress(addr), addr);
        if (addr.trim() !== sampleAddress && SW.encodeAddress(d.owner, d.kemPub) !== addr.trim())
          fail('wallet', 'a changed private address was accepted as a different one', addr);
        tally('address', 'ok');
      } catch (e) {
        tally('address', 'refused', e);
      }
      const enc = rnd() < 0.2 ? bytes(SH.ENC_BYTES) : mutate(sampleNote);
      const opened = timed('wallet', () => SW.openNote(zkKeys.kem.secretKey, bytes(32), enc), enc);
      if (opened !== null) fail('wallet', 'an encrypted note opened under another commitment', enc);
      tally('note', 'refused');
      const u = U.initial({});
      const P = { upgradeWindow: 10, upgradeThreshold: 80, upgradeDelay: 5 };
      for (let h = 1; h <= 30; h++) {
        U.activateDue(u, h);
        U.countBlock(u, { height: h, signal: mutateValue(7) }, P);
      }
      tally('signals', 'ok');
    },
  };

  // messages: a full node (devnet engine) answering random requests from a peer
  const { UmbraEngine } = require('../src/core/engine');
  const edir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-fuzz-'));
  const eng = new UmbraEngine(edir, { autostart: false });
  await eng.init();
  eng.setup('fuzzing passphrase!');
  for (let i = 0; i < 3; i++) eng.tryProduce();
  // a few private payments, so the node has records to send light wallets: coins moved in
  // (records with an anchor and no nullifier), then a payment one note covers and one that
  // takes several
  for (const amount of [5, 3, 2]) {
    await eng.shield({ amount });
    eng.tryProduce();
  }
  for (const amount of [1, 7.5]) {
    await eng.sendShielded({ to: eng.shieldedOverview().address, amount });
    eng.tryProduce();
  }
  eng.p2p = { peers: new Map(), gossip: () => {}, peerList: () => [], stop: () => {} }; // a devnet node has no links; requests may look at them
  targets.messages = () => {
    const t = pick([
      'getstatus',
      'getheaders',
      'getproof',
      'getsites',
      'getblock',
      'getblocks',
      'gettxs',
      'txs',
      'blocks',
      'status',
      'getnotes',
      'getnoteenc',
      'gettip',
      'nonsense',
    ]);
    const d = mutateValue(
      pick([
        { from: 1, to: 3 },
        { keys: ['a:' + users[0].address, 'x:upgrades', 'x:shielded', 'r:0', 'm:' + acct] },
        { height: 1, id: 'q' },
        { ids: ['00'] },
        { id: 4, chunk: 0, from: 1 },
        { id: 5, from: 0, n: 2 },
        {},
      ]),
    );
    const sent = [];
    const peer = {
      id: 'fuzz-peer',
      caps: new Set(),
      heavyOk: () => rnd() < 0.9, // (mostly let through, so the handlers behind it are reached)
      send: (k, body) => sent.push([k, body]),
      close: () => {},
      sendRaw: () => {},
      ready: true,
    };
    try {
      timed('messages', () => eng._direct(t, d, peer), { t, d });
      tally('messages', 'ok');
    } catch (e) {
      tally('messages', 'refused', e);
    }
  };

  /*
   * tip: a light wallet that was away, taking a node's newest block in one step
   * (LightClient.skipTo). The answer starts out true and is then changed. Whatever arrives,
   * the wallet must not throw anything but an ordinary error, and if it accepts, what it
   * trusts afterwards must be the chain's real block at that height.
   */
  {
    const { LightClient } = require('../src/light/client');
    const { valHashOf } = require('../src/core/chain');
    const trueTip = JSON.stringify(eng._tipItem());
    const tipBlock = eng.chain.tip;
    targets.tip = () => {
      const item = rnd() < 0.05 ? JSON.parse(trueTip) : mutateValue(JSON.parse(trueTip));
      const lc = new LightClient(eng.chain.genesis);
      try {
        timed('tip', () => lc.skipTo(item), item, 5000);
      } catch (e) {
        if (lc.height !== 0) fail('tip', 'a refused block changed what the wallet trusts', item);
        return tally('tip', 'refused', e);
      }
      const t = lc.trusted;
      if (
        t.height !== tipBlock.height ||
        t.hash !== tipBlock.hash ||
        t.stateRoot !== tipBlock.stateRoot ||
        valHashOf(t.valList) !== tipBlock.valHash
      )
        fail('tip', 'the wallet trusts something that is not the chain', item);
      tally('tip', 'ok');
    };
  }

  /*
   * records: a light wallet (light/shielded.js) taking a node's answers about private
   * payments. The answers start out true (from the engine above) and are then changed.
   * Whatever arrives, the wallet must not throw, and what it holds afterwards must be
   * true of the chain: its running hash one the chain really had, its notes real ones.
   */
  {
    const { addShieldedWallet } = require('../src/core/shielded-wallet');
    const { addLightShielded } = require('../src/light/shielded');
    const { LightClient } = require('../src/light/client');
    const { IDX } = require('../src/storage/notelog');
    const total = eng.chain.state.zk.count / 2;
    const st = eng.chain.state;
    const lc = {
      height: st.height,
      headers: [{ timestamp: Date.now() }],
      rootAt: (h) => (h === st.height ? st.root() : null),
      verifyProofs: LightClient.prototype.verifyProofs,
    };
    class Wallet {
      constructor() {
        this.dir = edir;
        this.genesis = { hash: eng.chain.genesis.hash, params: {} };
        this.keystore = { publicInfo: () => ({ created: '2020-01-01T00:00:00.000Z', restored: true }) };
        this.hd = eng.hd; // the engine's own wallet: all three notes are this wallet's
        this.meta = {};
        this.running = true;
        this.upgradesLeaf = { shielded: 0 };
        this._treeV2 = !!st.treeV2;
        this.pendingTx = new Map();
        this.account = { b: 0, n: 0, k: false };
        this.accountHeight = 1;
        this.wallet = { address: eng.wallet.address };
        this.p2p = { peers: new Map(), gossip() {} };
        this.lc = lc;
        this._shInit();
        this._lsInit();
      }
      _log() {}
      _wtSaveMeta() {}
    }
    addShieldedWallet(Wallet);
    addLightShielded(Wallet);
    const ask = (type, body) => {
      let out = null;
      eng._shServe(type, body, { send: (t, d) => (out = JSON.parse(JSON.stringify(d))) });
      return out;
    };
    // what is true: the running hash after each payment, and every commitment on the chain
    const trueAcc = new Set([SH.chunkStart(0).toString('hex')]);
    let acc = SH.chunkStart(0);
    for (const r of eng.noteLog.read(0, total)) {
      acc = SH.chunkNext(acc, r);
      trueAcc.add(acc.toString('hex'));
    }
    const trueCm = new Set([...st.notes.values()]);
    const changeB64 = (b64) => mutate(Buffer.from(b64, 'base64')).toString('base64');
    targets.records = () => {
      const w = new Wallet();
      const peer = {
        id: 'node',
        ready: true,
        caps: new Set(['notes1', 'absent1']),
        height: st.height,
        send() {},
        close() {
          w.p2p.peers.delete('node');
        },
      };
      w.p2p.peers.set('node', peer);
      w._lsSeen(st.height, { count: st.zk.count, pool: st.zk.pool }); // the wallet asks for chunk 0 from its start
      // a true answer to that question, changed in one of several ways
      const notes = ask('getnotes', { id: w._ls.req.id, chunk: 0, from: 0 });
      const how = ri(6);
      let d = notes;
      if (how === 0) d = { ...notes, recs: changeB64(notes.recs) };
      else if (how === 1) d = mutateValue(notes);
      else if (how === 2) d = { ...notes, recs: notes.recs.slice(0, 4 * Math.ceil((ri(total) * IDX) / 3)) };
      else if (how === 3) d = { ...notes, items: mutateValue(notes.items) };
      else if (how === 4) d = { ...notes, height: mutateValue(notes.height) };
      const input = { how, d };
      try {
        timed('records', () => w._lsOnNotes(d, peer), input);
        // the true answer (how 5) moves on to the encrypted notes: those are changed instead
        if (w._ls.req && w._ls.req.type === 'getnoteenc') {
          const enc = ask('getnoteenc', { id: w._ls.req.id, from: w._ls.req.from, n: w._ls.req.n });
          const e2 = rnd() < 0.5 ? { ...enc, enc: changeB64(enc.enc) } : rnd() < 0.5 ? mutateValue(enc) : enc;
          timed('records', () => w._lsOnEnc(e2, peer), e2);
        }
      } catch (e) {
        fail('records', `a light wallet threw on a node's answer: ${e && e.stack}`, input);
      }
      const m = w.meta.shielded;
      for (const cs of Object.values((m.light || { chunks: {} }).chunks))
        if (!trueAcc.has(cs.acc)) fail('records', 'a light wallet took records the chain does not hold', input);
      for (const x of m.notes)
        if (!trueCm.has(x.cm)) fail('records', 'a light wallet credited a note that is not on the chain', input);
      if (m.count > st.zk.count) fail('records', 'a light wallet counted more notes than exist', input);
      tally('records', m.count ? 'ok' : 'refused');
    };
  }

  {
    // cells of the private route: the format, and a webhost that is handed anything at all
    const ONION = require('../src/network/onion');
    const { PrivateRoute, CELL_IN, CELL_HOP } = require('../src/network/route');
    const FUZZ_CHAIN = 'umbra-fuzz';
    const hosts = [0, 1, 2].map((i) => {
      const k = C.provider().kem.keygen();
      return {
        address: 'umb1' + String(i).repeat(40),
        kemPub: k.publicKey,
        keys: { kemSecret: k.secretKey, kemPub: k.publicKey, chainId: FUZZ_CHAIN },
        kemSecretKey: k.secretKey,
        kemPublicKey: k.publicKey,
      };
    });
    // webhost 0, with a customer (and its tunnel) and webhost 1 linked to it
    const p2p = new EventEmitter();
    const sentCells = [];
    const peerOf = (id, wallet, caps) => ({
      id,
      wallet,
      ready: true,
      caps: new Set(caps),
      send() {},
      sendCell: (b) => sentCells.push(b),
      heavyOk: () => true,
    });
    const customer = peerOf('umb1' + 'c'.repeat(40), 'umb1' + 'd'.repeat(40), ['light']);
    const other = peerOf('umb1' + 'e'.repeat(40), hosts[1].address, ['mix1']);
    Object.assign(p2p, { peers: new Map([customer, other].map((x) => [x.id, x])), book: new Set(), dial() {} });
    const sid = '5'.repeat(32);
    const mesh = {
      plain: false,
      refuseTunnels: false,
      tunnel: null,
      hosting: new Map([[sid, { peerId: customer.id }]]),
    };
    const webhosts = new Map(
      hosts.map((h) => [h.address, { kemPub: C.toHex(h.kemPub), endpoint: `${h.address}.example:7447` }]),
    );
    let handed = 0;
    const node = new PrivateRoute({
      p2p,
      mesh,
      wallet: hosts[0],
      chainId: FUZZ_CHAIN,
      getWebhosts: () => webhosts,
      getHeight: () => 1000,
      deliver: () => {
        handed++;
        return true;
      },
      relay: true,
      coverMs: 0,
      delayMs: 0,
    });
    targets.cells = () => {
      const hops = 1 + ri(3);
      const cls = pick([0, 0, 0, 0, 1, 2]);
      const payload = rnd() < 0.2 ? null : bytes(1 + ri(rnd() < 0.95 ? 3000 : ONION.ROOMS[cls]));
      const cell = ONION.build({
        hops: hosts.slice(0, hops),
        chainId: FUZZ_CHAIN,
        payload,
        cls,
        expiry: 1000 + ri(1024),
        delays: [0, 0, 0],
      });
      // what webhost 0 reads of it: its layer, and all that is inside
      const own = ONION.LAYER * hops + 4 + ONION.ROOMS[cls];
      const how = ri(6);
      let input = cell;
      if (how === 1) {
        input = Buffer.from(cell);
        input[ri(own)] ^= 1 << ri(8);
      } else if (how === 2 && own < cell.length) {
        input = Buffer.from(cell);
        input[own + ri(cell.length - own)] ^= 1 << ri(8);
      } else if (how === 3) input = mutate(cell);
      else if (how === 4) input = bytes(pick([0, 1, 17, 1186, ONION.SIZES[0]]));
      const whole = input.length === cell.length && input.subarray(0, own).equals(cell.subarray(0, own));
      let o = null;
      let err = null;
      try {
        o = timed('cells', () => ONION.open(input, hosts[0].keys), input.subarray(0, 2000));
      } catch (e) {
        err = e;
      }
      tally('cells', o ? 'ok' : 'refused', err);
      if (o && !whole) fail('cells', 'a cell that was changed opened', input.subarray(0, 2000));
      if (!o && whole) fail('cells', `a whole cell was refused: ${err && err.message}`, input.subarray(0, 2000));
      if (o) {
        const kind = hops > 1 ? ONION.KIND.FORWARD : payload ? ONION.KIND.EXIT : ONION.KIND.DROP;
        if (o.kind !== kind || o.left !== hops - 1 || o.cls !== cls)
          fail('cells', 'a cell opened to something else', input.subarray(0, 2000));
        if (hops === 1 && payload && !o.body.equals(payload))
          fail('cells', 'another payment came out than went in', payload);
        if (hops > 1 && o.next !== hosts[1].address)
          fail('cells', 'another webhost is named than was chosen', input.subarray(0, 2000));
      }
      // the same bytes at a webhost, as a customer's cell and as another webhost's; then anything at all
      const before = { sent: sentCells.length, handed, taken: node.stats.taken };
      node.buckets = new WeakMap();
      node.seen.clear();
      node.exits = [];
      const frames = [
        [customer, Buffer.concat([Buffer.from([CELL_IN]), Buffer.from(sid, 'hex'), bytes(4), input])],
        [other, Buffer.concat([Buffer.from([CELL_HOP]), input])],
        [
          pick([customer, other]),
          mutate(Buffer.concat([Buffer.from([pick([CELL_IN, CELL_HOP, 0, 9])]), input.subarray(0, 600)])),
        ],
      ];
      try {
        for (const [from, frame] of frames)
          timed('cells', () => p2p.emit('cell', from, frame), frame.subarray(0, 2000));
        for (const t of ['getrelays', 'relays', 'mix-ack'])
          p2p.emit(
            'direct',
            t,
            mutateValue({ v: 1, list: [hosts[1].address], tag: 'abcd0123', ok: false, why: 'next' }),
            pick([customer, other]),
          );
        node._release(); // (what it took is due at once: the cells asked for no delay)
        node.tick();
      } catch (e) {
        fail('cells', `a webhost threw on what a peer sent: ${e && e.stack}`, input.subarray(0, 2000));
      }
      // it took the cell at most once (the second copy is a replay), and passed on or handed
      // over only what it took
      const took = node.stats.taken - before.taken;
      if (took > (whole ? 1 : 0)) fail('cells', `a webhost took a cell ${took} times`, input.subarray(0, 2000));
      const out = sentCells.length - before.sent + (handed - before.handed);
      if (out > took) fail('cells', 'a webhost passed on more than it took', input.subarray(0, 2000));
      if (node.heldBytes < 0 || node.heldBytes > 64 * 1024 * 1024)
        fail('cells', 'a webhost lost count of what it holds', input.subarray(0, 64));
      // (and of whose it holds: nothing waits here now, so no webhost has a share of the room)
      if (!node.held.length && node.heldBy.size)
        fail('cells', "a webhost lost count of one webhost's share of what it holds", input.subarray(0, 64));
      for (const c of sentCells.splice(0))
        if (c.length !== 1 + ONION.SIZES[cls])
          fail('cells', 'a cell left a webhost at another size than its class', c.subarray(0, 64));
    };
  }

  {
    // ---- gossip passed on by telling (p2p/node.js: lazy1) and its IDs (network/gossip-ids.js)
    const nodeCrypto = require('crypto');
    const P2P = require('../src/p2p/node');
    const { consId, blockId, blockHeightOf } = require('../src/network/gossip-ids');
    const gk = C.provider().dsa.keygen();
    const ident = { address: C.addressFromPub(gk.publicKey), publicKey: gk.publicKey, secretKey: gk.secretKey };
    const sha = (b) => nodeCrypto.createHash('sha256').update(b).digest('base64');
    const ID_RE = /^[A-Za-z0-9+/:=_-]{8,100}$/;
    const KINDS = ['cons', 'block', 'netstat', 'tx', 'other'];
    let gnode = null;
    let gpeers = [];
    let gruns = 0;
    const known = []; // IDs that went round lately, to tell and ask with
    let ownBlocks = new Set(); // IDs of the decided blocks this node made a copy of itself
    const fresh = () => {
      if (gnode) gnode.stop();
      gnode = new P2P.P2PNode({ chainId: 'fuzz', genesisHash: 'g', identity: ident, listen: false });
      gnode.lazy.set('cons', { push: true, id: consId });
      gnode.lazy.set('block', { push: false, id: blockId, has: (id) => blockHeightOf(id) <= 5 });
      gnode.lazy.set('netstat', { push: true });
      gnode.lazyPrefer = (x) => x === gpeers[0];
      gpeers = [true, true, true, false].map((lazy) => {
        const x = {
          id: 'umb1' + bytes(20).toString('hex'),
          caps: new Set(lazy ? ['lazy1'] : []),
          lazy,
          closed: false,
          ready: true,
          have: 0,
          need: -1,
          lazyKnows: new Set(),
          lazyTold: new Set(),
          lazySent: new Set(),
          lazyMiss: 0,
          lazyMissAt: 0,
          lazyOut: null,
          lazyTimer: null,
          lazyHeld: null,
          lazyHoldTimer: null,
          lazyLate: new Set(),
          lazyAskedAt: 0,
          lazyWhole: new Set(),
          got: [],
          served: new Set(), // frames it was sent because it asked
          heavyOk: () => true,
          close() {},
        };
        for (const m of ['_knows', '_tell', '_tellNow', '_tellHeld', '_sendTells', '_holds', '_misses', '_missed'])
          x[m] = P2P.Peer.prototype[m];
        x.node = gnode;
        x.send = (t, d) => x.got.push([t, d]);
        x.sendPlain = (pt) => x.got.push(['frame', pt]);
        gnode.peers.set(x.id, x);
        return x;
      });
      known.length = 0;
      ownBlocks = new Set();
    };
    const vote = () => ({
      kind: 'vote',
      type: pick(['prevote', 'precommit']),
      height: ri(9),
      round: ri(3),
      hash: bytes(32).toString('hex'),
      validator: 'umb1' + bytes(20).toString('hex'),
      sig: bytes(40 + ri(200)).toString('hex'),
    });
    const frameOf = (kind, body) => Buffer.from(JSON.stringify({ t: 'gossip', d: { kind, body } }));
    // what may stand where a vote's "sent again" number stands, and what may not
    const TAILS = [
      () => String(rnd()),
      () => String(ri(10)),
      () => '1e999',
      () => '-0',
      () => '0.5e-7',
      () => '9'.repeat(1 + ri(40)),
      () => '1}}},"resend":2',
      () => '1},"resend":2',
      () => '"x"',
      () => 'null',
      () => '[1]',
      () => '{"resend":1}',
      () => '1,"more":2',
      () => '1 ',
    ];
    const withTail = (pt) =>
      Buffer.from(pt.toString('latin1').replace(/\}\}\}$/, `,"resend":${pick(TAILS)()}}}}`), 'latin1');
    /** A frame as it would reach _onMessage: parsed, or null if it is no JSON object. */
    const parsed = (pt) => {
      try {
        const m = JSON.parse(pt.toString('utf8'));
        return m && typeof m === 'object' && !Array.isArray(m) ? m : null;
      } catch (_) {
        return null;
      }
    };
    const sameButResend = (x, y) => {
      // (a decided block goes by height and hash: its copies differ, and the chain judges them)
      const blockOf = (m) => (m.d && m.d.kind === 'block' && m.d.body ? `${m.d.body.height}:${m.d.body.hash}` : null);
      if (blockOf(x) !== null || blockOf(y) !== null) return blockOf(x) === blockOf(y);
      const strip = (m) => {
        const d = m.d && typeof m.d === 'object' ? m.d : {};
        const body = d.body && typeof d.body === 'object' && !Array.isArray(d.body) ? { ...d.body } : d.body;
        if (body && typeof body === 'object' && !Array.isArray(body)) delete body.resend;
        return JSON.stringify([d.kind, body]);
      };
      return strip(x) === strip(y);
    };
    const check = (what, input) => {
      if (gnode.lazyWant.size > 8192) fail('gossip', `${what}: waits for ${gnode.lazyWant.size} messages`, input);
      if (gnode.lazyHave.size > 50_001) fail('gossip', `${what}: remembers ${gnode.lazyHave.size} IDs`, input);
      if (gnode.lazyBytes > 96 * 1024 * 1024 || gnode.lazyBytes < 0)
        fail('gossip', `${what}: keeps ${gnode.lazyBytes} bytes`, input);
      for (const [id, e] of gnode.lazyStore)
        if (e.kind === 'block' && !ownBlocks.has(id))
          fail('gossip', `${what}: keeps a copy of a block that came from a peer`, input);
      for (const x of gpeers) {
        if (x.lazyKnows.size > 8192 || x.lazyTold.size > 8192 || x.lazySent.size > 8192)
          fail('gossip', `${what}: remembers too much for one link`, input);
        if (!x.lazy && x.got.some((g) => g[0] === 'gh' || g[0] === 'gw'))
          fail('gossip', `${what}: told or asked a peer that does not understand it`, input);
        for (const g of x.got)
          if (
            (g[0] === 'gh' || g[0] === 'gw') &&
            !(g[1] && g[1].ids.every((id) => typeof id === 'string' && ID_RE.test(id)))
          )
            fail('gossip', `${what}: sent an ID that is none`, input);
          else if (
            g[0] === 'gh' &&
            g[1].n !== undefined &&
            !(
              Array.isArray(g[1].n) &&
              g[1].n.length === g[1].ids.length &&
              g[1].n.every((n) => Number.isSafeInteger(n) && (n === 0 || n >= 32 * 1024)) &&
              g[1].n.some((n) => n > 0)
            )
          )
            fail('gossip', `${what}: told of sizes that are none`, input);
      }
    };
    targets.gossip = () => {
      if (!gnode || ++gruns % 3000 === 0) fresh();
      const p = pick(gpeers);
      const how = ri(9);
      let changed = false;
      if (how === 8) {
        // ---- its own: a vote it sends, a block its chain decided or took
        const kind = pick(['cons', 'block', 'block']);
        const body = kind === 'block' ? { height: ri(12), hash: bytes(32).toString('hex'), txIds: [] } : vote();
        const before = gnode.lazyStore.size;
        if (kind === 'block') ownBlocks.add(`${body.height}:${body.hash}`);
        try {
          if (kind === 'block' && rnd() < 0.5) gnode.offer(kind, body);
          else gnode.gossip(kind, body);
        } catch (e) {
          fail('gossip', `sending its own threw: ${e && e.stack}`, body);
        }
        if (gnode.lazyStore.size !== before) changed = true;
        if (kind === 'block' && known.length < 400) known.push(['block', `${body.height}:${body.hash}`]);
        check('its own', body);
      } else if (how <= 2) {
        // ---- frames: a vote, a block, a report; whole, sent again, changed
        const kind = pick(KINDS);
        const body = kind === 'block' ? { height: ri(12), hash: bytes(32).toString('hex'), txCount: 0 } : vote();
        const base = frameOf(kind, body);
        const variants = [base, withTail(base), withTail(base), mutate(base)];
        if (rnd() < 0.3) variants.push(withTail(withTail(base)));
        const ids = [];
        for (const pt of variants) {
          const m = parsed(pt);
          if (!m) continue;
          const d = m.d && typeof m.d === 'object' ? m.d : {};
          let id;
          try {
            id = timed('gossip', () => gnode._lazyId(d.kind, d.body, pt, sha(pt)), pt.subarray(0, 2000));
          } catch (e) {
            fail('gossip', `an ID threw: ${e && e.stack}`, pt.subarray(0, 2000));
          }
          if (id !== null && !(typeof id === 'string' && ID_RE.test(id)))
            fail('gossip', 'an ID that is none', pt.subarray(0, 2000));
          if (id !== null) {
            for (const [otherId, other, otherPt] of ids)
              if (otherId === id && !otherPt.equals(pt) && !sameButResend(m, other))
                fail(
                  'gossip',
                  'two different messages got one ID',
                  Buffer.concat([pt.subarray(0, 1500), otherPt.subarray(0, 1500)]),
                );
            ids.push([id, m, pt]);
            if (known.length < 400) known.push([d.kind, id]);
            else known[ri(400)] = [d.kind, id];
          }
          if (m.t !== 'gossip') continue;
          const before = gnode.lazyStore.size + gnode.lazyHave.size;
          try {
            timed('gossip', () => gnode._onMessage(p, m, pt), pt.subarray(0, 2000));
          } catch (e) {
            fail('gossip', `a frame of gossip threw: ${e && e.stack}`, pt.subarray(0, 2000));
          }
          if (gnode.lazyStore.size + gnode.lazyHave.size !== before) changed = true;
          check('a frame', pt.subarray(0, 2000));
        }
      } else if (how <= 4) {
        // ---- told: IDs that went round, IDs that never did, junk
        const some = Array.from({ length: ri(6) }, () =>
          known.length && rnd() < 0.7 ? pick(known) : ['cons', sha(bytes(8)).slice(0, 22)],
        );
        const d = { k: some.length ? some[0][0] : pick(KINDS), ids: some.map((x) => x[1]) };
        if (rnd() < 0.7) d.n = some.map(() => pick([0, 1, 6876, 218291, 2 ** 31, -1, 1.5, 'x', null]));
        const input = rnd() < 0.5 ? d : mutateValue(d);
        // (a frame is arriving from some peer, of any length, any part of it here)
        const busy = pick(gpeers);
        busy.need = pick([-1, 0, 1, 6892, 218307, 234000, 2 ** 31]);
        busy.have = ri(300000);
        const before = gnode.lazyWant.size;
        try {
          timed('gossip', () => gnode._onHave(p, input), input);
        } catch (e) {
          fail('gossip', `being told threw: ${e && e.stack}`, input);
        }
        if (gnode.lazyWant.size !== before) {
          changed = true;
          if (!p.lazy) fail('gossip', 'a peer that does not understand telling was believed', input);
        }
        for (const [id, w] of gnode.lazyWant) {
          if (!ID_RE.test(id) || !gnode.lazy.has(w.kind))
            fail('gossip', 'a wait for something that is no message of a told kind', input);
          if (!Number.isSafeInteger(w.size) || w.size < 0 || w.size > 32 * 1024 * 1024)
            fail('gossip', 'a size that is none was believed', input);
          if (!(w.slow >= 0 && w.slow <= 2))
            fail('gossip', 'waited more often than its bound for a frame that is arriving', input);
        }
        check('told', input);
      } else if (how <= 6) {
        // ---- asked: for what it keeps, for what it does not, of the right kind and the wrong
        const stored = [...gnode.lazyStore.keys()];
        const some = Array.from({ length: ri(6) }, () =>
          stored.length && rnd() < 0.7 ? pick(stored) : sha(bytes(8)).slice(0, 22),
        );
        const d = { k: pick(KINDS), ids: some };
        const input = rnd() < 0.5 ? d : mutateValue(d);
        const sentBefore = p.got.length;
        try {
          timed('gossip', () => gnode._onWant(p, input), input);
        } catch (e) {
          fail('gossip', `being asked threw: ${e && e.stack}`, input);
        }
        const frames = p.got.slice(sentBefore).filter((g) => g[0] === 'frame');
        if (p.got.length - sentBefore !== frames.length)
          fail('gossip', 'asked, it sent something that is no message', input);
        if (frames.length && !p.lazy) fail('gossip', 'a peer that cannot have been told was sent a message', input);
        for (const [, pt] of frames) {
          const e = [...gnode.lazyStore.values()].find((x) => x.pt === pt);
          if (!e) fail('gossip', 'asked, it sent something it does not keep', input);
          if (!input || e.kind !== input.k) fail('gossip', 'asked for one kind, it sent another', input);
          if (p.served.has(pt)) fail('gossip', 'one message twice to a peer that asked', input);
          p.served.add(pt);
          changed = true;
        }
        check('asked', input);
      } else {
        // ---- the node asks for what it waits for; and what it tells goes out
        const waits = [...gnode.lazyWant.keys()];
        if (waits.length) {
          const id = pick(waits);
          const w = gnode.lazyWant.get(id);
          const from = new Set(w.from);
          const asked = new Set(w.asked);
          const marks = gpeers.map((x) => x.got.length);
          try {
            gnode._lazyAsk(id);
          } catch (e) {
            fail('gossip', `asking threw: ${e && e.stack}`, Buffer.from(id));
          }
          gpeers.forEach((x, i) => {
            for (const g of x.got.slice(marks[i])) {
              if (g[0] !== 'gw') continue;
              changed = true;
              if (!from.has(x.id)) fail('gossip', 'asked a peer that never said it has the message', Buffer.from(id));
              if (asked.has(x.id)) fail('gossip', 'asked the same peer twice for one message', Buffer.from(id));
            }
          });
        }
        for (const x of gpeers) {
          clearTimeout(x.lazyTimer);
          try {
            x._tellNow();
          } catch (e) {
            fail('gossip', `telling threw: ${e && e.stack}`, Buffer.alloc(0));
          }
        }
        check('asking', Buffer.alloc(0));
        for (const x of gpeers) if (x.got.length > 2000) x.got.length = 0;
      }
      tally('gossip', changed ? 'ok' : 'refused', null);
    };
  }

  {
    // ---- packed frames (p2p/node.js: pack1). One node makes them, another takes them, and a
    // plain second reading of the format (below) says what every frame must come to.
    const nodeCrypto = require('crypto');
    const zlib = require('zlib');
    const P2P = require('../src/p2p/node');
    const { consId } = require('../src/network/gossip-ids');
    const sha = (x) => nodeCrypto.createHash('sha256').update(x).digest('base64');
    const ID_RE = /^[A-Za-z0-9+/:=_-]{8,100}$/;
    const MAX = 32 * 1024 * 1024;
    const mk = () => {
      const k = C.provider().dsa.keygen();
      const n = new P2P.P2PNode({
        chainId: 'fuzz',
        genesisHash: 'g',
        identity: { address: C.addressFromPub(k.publicKey), publicKey: k.publicKey, secretKey: k.secretKey },
        listen: false,
      });
      const sigs = (x) => (x && Array.isArray(x.sigs) ? x.sigs : null);
      const consts = (x) => (x ? [x.dsaPub, x.walletSig] : null);
      n.lazy.set('cons', { push: true, id: consId, part: (x) => (x && x.kind === 'vote' ? x.sig : null), parts: sigs });
      n.lazy.set('block', {
        push: false,
        id: (x) => (x && typeof x.hash === 'string' ? `${x.height}:${x.hash}` : null),
        has: () => false,
        parts: sigs,
      });
      n.lazy.set('netstat', { push: true, part: consts, parts: consts, renew: true });
      return n;
    };
    let a = null; // makes packed frames
    let b = null; // takes them
    let kept = []; // messages a keeps, and b too unless `only`
    let reporters = [];
    let pruns = 0;
    const link = () => ({
      id: 'umb1' + bytes(20).toString('hex'),
      caps: new Set(['lazy1', 'pack1']),
      packRoom: null,
      lazyMiss: 0,
      lazyMissAt: 0,
      _misses: P2P.Peer.prototype._misses,
    });
    const fresh = () => {
      for (const n of [a, b]) if (n) n.stop();
      a = mk();
      b = mk();
      kept = [];
      reporters = Array.from({ length: 3 }, () => ({
        node: 'umb1' + bytes(20).toString('hex'),
        dsaPub: bytes(1952).toString('base64'),
        walletSig: bytes(pick([2420, 3309])).toString('base64'),
      }));
    };
    const hex = (n) => bytes(n).toString('hex');
    const frameOf = (kind, body) => Buffer.from(JSON.stringify({ t: 'gossip', d: { kind, body } }));
    const keep = (kind, body, only = false) => {
      const pt = frameOf(kind, body);
      const id = a._lazyId(kind, body, pt, sha(pt));
      if (!id) return null;
      a._lazyKeep(kind, id, pt, body);
      if (!only) b._lazyKeep(kind, id, pt, body);
      kept.push({ kind, id, pt, body });
      if (kept.length > 40) kept.shift();
      return { kind, id, pt, body };
    };
    const vote = () => ({
      kind: 'vote',
      type: pick(['prevote', 'precommit']),
      height: ri(99),
      round: ri(3),
      hash: rnd() < 0.1 ? null : hex(32),
      validator: 'umb1' + hex(20),
      sig: hex(pick([40, 255, 256, 257, 300, 1200, 3309])),
    });
    // text with hex of every awkward length in it, capitals, quotes, and letters of more than one byte
    const oddText = () => {
      const part = () =>
        pick([
          () => hex(pick([1, 31, 32, 63, 64, 65, 200])),
          () => hex(64).slice(0, pick([127, 128, 129, 255])),
          () => hex(70).toUpperCase(),
          () => 'g' + hex(64) + 'z' + hex(64),
          () => '"\\\n\u00e9\u4e2d' + hex(8),
          () => bytes(ri(90)).toString('base64'),
          () => '',
        ])();
      return Array.from({ length: 1 + ri(6) }, part);
    };
    /** A frame to pack: [kind, body, pt]. */
    const some = () => {
      const r = ri(10);
      if (r < 3) {
        const m = keep('cons', vote(), rnd() < 0.15);
        return [m.kind, m.body, m.pt];
      }
      if (r < 6) {
        // a proposal or a decided block: signatures of kept votes (in their order, or not), and others
        const votes = kept.filter((m) => m.kind === 'cons' && m.body.kind === 'vote');
        let sigs = Array.from({ length: ri(12) }, () =>
          votes.length && rnd() < 0.8 ? pick(votes).body.sig : hex(300),
        );
        if (rnd() < 0.2) sigs = sigs.concat(sigs.slice(0, 2));
        const kind = pick(['cons', 'cons', 'block']);
        const body =
          kind === 'block'
            ? { height: ri(50), hash: hex(32), sigs, sig: hex(3309), odd: oddText() }
            : { kind: 'proposal', height: ri(50), sigs, own: hex(pick([64, 3309])), odd: oddText() };
        if (kind === 'cons' && rnd() < 0.5) {
          const m = keep(kind, body, rnd() < 0.2);
          return [m.kind, m.body, m.pt];
        }
        return [kind, body, frameOf(kind, body)];
      }
      if (r < 8) {
        const who = pick(reporters);
        const body = {
          v: 3,
          node: who.node,
          t: ri(1e9),
          up: ri(1e9),
          via: Object.fromEntries(Array.from({ length: ri(5) }, () => ['umb1' + hex(20), ri(1e6)])),
          dsaPub: who.dsaPub,
          walletSig: rnd() < 0.1 ? bytes(3309).toString('base64') : who.walletSig,
          sig: bytes(3309).toString('base64'),
        };
        const m = keep('netstat', body, rnd() < 0.15);
        return [m.kind, m.body, m.pt];
      }
      if (r < 9) {
        const pt = Buffer.from(
          JSON.stringify({
            t: 'gh',
            d: { k: 'cons', ids: Array.from({ length: 1 + ri(40) }, () => sha(bytes(8)).slice(0, 22)) },
          }),
        );
        return [null, null, pt];
      }
      const body = { odd: oddText(), more: oddText() };
      return ['other', body, frameOf('other', body)];
    };
    const wire = (body) => Buffer.concat([Buffer.from([5]), body]);
    /** What a node made of a packed frame: the frame, or null. */
    const frameOut = (got) => {
      if (got === null) return null;
      if (!got || !Buffer.isBuffer(got.pt) || typeof got.copied !== 'boolean')
        throw new TypeError('an answer that is none');
      return got.pt;
    };

    /**
     * The format read a second time, as plainly as it can be: what a packed frame comes to on
     * a node that keeps `store`. { bad } it is not written as packed frames are, { missing }
     * it copies from what is not there or does not come to what it says, or { frame }.
     */
    const model = (pt, store, kinds, inflate) => {
      const bad = { bad: true };
      if (pt.length < 3) return bad; // (the first byte is the link's to look at)
      const flags = pt[1];
      if (flags < 1 || flags > 3) return bad;
      let script = pt.subarray(2);
      let raw = Buffer.alloc(0);
      if (flags & 2) {
        if (script.length < 4) return bad;
        const n = script.readUInt32BE(0);
        if (n > script.length - 4) return bad;
        raw = script.subarray(4 + n);
        script = script.subarray(4, 4 + n);
      }
      if (flags & 1) {
        const most = Math.min(MAX, Math.max(4096, 4 * script.length));
        try {
          script = inflate(script, most);
        } catch (_) {
          return bad;
        }
      }
      if (!(flags & 2)) return script[0] === 0x7b ? { frame: script } : bad;
      if (script.length < 5 || script[0] > 1) return bad;
      const hashed = script[0] === 1;
      const total = script.readUInt32BE(1);
      if (total < 2 || total > MAX) return bad;
      let o = 5;
      let hash = null;
      const str = () => {
        const n = script[o];
        if (n === undefined || n === 0 || o + 1 + n > script.length) return null;
        const v = script.toString('latin1', o + 1, o + 1 + n);
        o += 1 + n;
        return v;
      };
      if (hashed) {
        if (o + 32 > script.length) return bad;
        hash = script.subarray(o, o + 32);
        o += 32;
        const kind = str();
        const id = kind === null ? null : str();
        if (id === null || !kinds.has(kind) || !ID_RE.test(id)) return bad;
      }
      const out = [];
      let n = 0;
      let r = 0;
      let ops = 0;
      let missing = false;
      while (o < script.length) {
        const op = script[o++];
        if (++ops > 4096) return bad;
        if (op === 1 || op === 3) {
          if (o + 4 > script.length) return bad;
          const len = script.readUInt32BE(o);
          o += 4;
          if (len === 0 || len > MAX) return bad;
          if (op === 1) {
            if (o + len > script.length) return bad;
            out.push(script.subarray(o, o + len));
            o += len;
            n += len;
          } else {
            if (r + len > raw.length) return bad;
            out.push(Buffer.from(raw.subarray(r, r + len).toString('hex'), 'latin1'));
            r += len;
            n += 2 * len;
          }
        } else if (op === 2) {
          if (!hashed) return bad;
          const from = str();
          if (from === null || !ID_RE.test(from) || o + 8 > script.length) return bad;
          const off = script.readUInt32BE(o);
          const len = script.readUInt32BE(o + 4);
          o += 8;
          if (len === 0 || len > MAX) return bad;
          const e = store.get(from);
          if (!e || e.kind === 'block' || off + len > e.pt.length) missing = true;
          else out.push(e.pt.subarray(off, off + len));
          n += len;
        } else return bad;
        if (n > total) return bad;
      }
      if (n !== total || r !== raw.length) return bad;
      if (missing) return { missing: true };
      const frame = Buffer.concat(out);
      if (frame[0] !== 0x7b) return bad;
      if (hashed && !nodeCrypto.createHash('sha256').update(frame).digest().equals(hash)) return { missing: true };
      return { frame };
    };
    /** Pieces written by hand (not deflated, or deflated without the words a node starts from). */
    const crafted = (pt) => {
      const u32 = (n) => {
        const x = Buffer.alloc(4);
        x.writeUInt32BE(n >>> 0, 0);
        return x;
      };
      const ops = [];
      const raw = [];
      const comes = []; // what the pieces come to here, while every piece is one that can be had
      let known = true;
      let total = 0;
      const stored = [...b.lazyStore.entries()].filter(([, e]) => e.kind !== 'block');
      for (let i = 1 + ri(7); i > 0; i--) {
        const op = ops.length ? pick([1, 1, 2, 2, 3, 3, 9]) : pick([1, 1, 1, 2, 3]);
        if (op === 1) {
          const t = Buffer.from(
            ops.length ? pick([hex(1 + ri(40)), '"}}}', 'x', '']) : pick(['{"t":"gossip","d":', '{', 'x']),
          );
          ops.push(Buffer.from([1]), u32(t.length), t);
          comes.push(t);
          total += t.length;
        } else if (op === 3) {
          const t = bytes(ri(80));
          ops.push(Buffer.from([3]), u32(t.length));
          if (rnd() < 0.95) raw.push(t);
          else known = false;
          comes.push(Buffer.from(t.toString('hex'), 'latin1'));
          total += 2 * t.length;
        } else if (op === 2) {
          const there = stored.length && rnd() < 0.85;
          const [id, e] = there ? pick(stored) : [sha(bytes(4)).slice(0, 22), { pt: Buffer.alloc(100) }];
          const off = rnd() < 0.9 ? ri(e.pt.length) : ri(2 ** 32);
          const len = rnd() < 0.9 ? ri(e.pt.length - Math.min(off, e.pt.length) + 2) : ri(2 ** 32);
          ops.push(Buffer.from([2, id.length]), Buffer.from(id, 'latin1'), u32(off), u32(len));
          if (there && len > 0 && off + len <= e.pt.length) comes.push(e.pt.subarray(off, off + len));
          else known = false;
          total += len;
        } else {
          ops.push(bytes(1 + ri(3)));
          known = false;
        }
      }
      const hashed = rnd() < 0.75;
      const said = rnd() < 0.85 ? total : pick([0, 1, total + 1, total - 1, MAX + 1, 2 ** 32 - 1]);
      const head = [Buffer.from([hashed ? 1 : pick([0, 0, 0, 2])]), u32(said)];
      if (hashed) {
        const id = rnd() < 0.95 ? sha(pt).slice(0, 22) : 'no id';
        const kind = pick(['cons', 'cons', 'netstat', 'block', 'nope', '']);
        // (the hash of what the pieces come to, or another)
        const h =
          known && rnd() < 0.85 ? nodeCrypto.createHash('sha256').update(Buffer.concat(comes)).digest() : bytes(32);
        head.push(h, Buffer.from([kind.length]), Buffer.from(kind), Buffer.from([id.length]), Buffer.from(id));
      }
      let script = Buffer.concat([...head, ...ops]);
      let flags = 2;
      if (rnd() < 0.3) {
        script = zlib.deflateRawSync(script);
        flags = 3;
      }
      return wire(
        Buffer.concat([Buffer.from([flags]), u32(rnd() < 0.95 ? script.length : ri(2 ** 16)), script, ...raw]),
      );
    };
    targets.packed = () => {
      if (!a || ++pruns % 2000 === 0) fresh();
      const [kind, body, pt] = some();
      const p = link();
      const kinds = new Set(b.lazy.keys());
      let ok = false;
      // 1. what a node packs comes out the frame it was, byte for byte, and smaller on the way
      let z;
      try {
        z = timed('packed', () => a._packed(pt), pt.subarray(0, 2000));
      } catch (e) {
        fail('packed', `packing threw: ${e && e.stack}`, pt.subarray(0, 2000));
      }
      if (z) {
        if (z.length + 1 > pt.length * 0.9) fail('packed', 'packed a frame to no gain', pt.subarray(0, 2000));
        let out;
        try {
          out = frameOut(timed('packed', () => b._unpack(p, wire(z)), pt.subarray(0, 2000)));
        } catch (e) {
          fail('packed', `what a node packed, a node refused: ${e && e.stack}`, pt.subarray(0, 2000));
        }
        if (!Buffer.isBuffer(out) || !out.equals(pt))
          fail('packed', 'packed and unpacked, a frame came out another', pt.subarray(0, 2000));
        ok = true;
      }
      // 2. as copies of what the taker keeps: the frame, or nothing and it asks for the frame whole
      const id = kind ? a._lazyId(kind, body, pt, sha(pt)) : null;
      let ref = null;
      if (id) {
        try {
          ref = timed('packed', () => a._pieces(kind, body, pt, id), pt.subarray(0, 2000));
        } catch (e) {
          fail('packed', `making pieces threw: ${e && e.stack}`, pt.subarray(0, 2000));
        }
      }
      if (ref) {
        // (sometimes the taker has other bytes under an ID than the maker)
        if (rnd() < 0.15) {
          const x = b.lazyStore.get(pick(ref.ids));
          if (x) {
            const other = rnd() < 0.5 ? mutate(x.pt) : Buffer.concat([x.pt, bytes(3)]);
            b.lazyBytes += other.length - x.pt.length;
            x.pt = other;
          }
        }
        const has = ref.ids.every((x) => b.lazyStore.has(x) && b.lazyStore.get(x).pt.equals(a.lazyStore.get(x).pt));
        for (const w of b.lazyWant.values()) clearTimeout(w.timer);
        b.lazyWant.clear();
        let out;
        try {
          const got = timed('packed', () => b._unpack(p, wire(ref.buf)), pt.subarray(0, 2000));
          if (got && !(got.copied === true && got.kind === kind && got.id === id))
            fail('packed', 'a frame put together from copies was not marked as one', pt.subarray(0, 2000));
          out = frameOut(got);
        } catch (e) {
          fail('packed', `pieces a node made, a node refused: ${e && e.stack}`, pt.subarray(0, 2000));
        }
        if (has && !(Buffer.isBuffer(out) && out.equals(pt)))
          fail('packed', 'pieces of what the taker has did not come to the frame', pt.subarray(0, 2000));
        if (out !== null && !(Buffer.isBuffer(out) && out.equals(pt)))
          fail('packed', 'pieces came to another frame than the one they were made from', pt.subarray(0, 2000));
        if (out === null && !b._lazyHas(kind, id)) {
          const w = b.lazyWant.get(id);
          if (!w || w.whole !== true || w.from[0] !== p.id)
            fail('packed', 'a frame that could not be put together was not asked for whole', pt.subarray(0, 2000));
        }
        if (ref.buf.length >= pt.length) fail('packed', 'pieces larger than the frame', pt.subarray(0, 2000));
        ok = true;
      }
      // 3. whatever arrives as a packed frame comes to what the format says, or is refused
      for (let i = 0; i < 3; i++) {
        const base = ref && rnd() < 0.5 ? wire(ref.buf) : z ? wire(z) : crafted(pt);
        const bad = pick([() => mutate(base), () => crafted(pt), () => crafted(pt), () => wire(bytes(ri(40)))])();
        const want = model(bad, b.lazyStore, kinds, (x, most) =>
          zlib.inflateRawSync(x, { maxOutputLength: most, dictionary: P2P.PACK_DICT }),
        );
        const q = link();
        for (const w of b.lazyWant.values()) clearTimeout(w.timer);
        b.lazyWant.clear();
        let out;
        let err = null;
        try {
          out = frameOut(timed('packed', () => b._unpack(q, bad), bad.subarray(0, 2000)));
        } catch (e) {
          err = e;
        }
        if (err && !(err instanceof Error)) fail('packed', 'threw something that is no error', bad.subarray(0, 2000));
        if (err && (err instanceof TypeError || err instanceof RangeError))
          fail('packed', `a packed frame made it throw ${err.constructor.name}: ${err.message}`, bad.subarray(0, 2000));
        if (want.bad ? !err : !!err)
          fail(
            'packed',
            want.bad
              ? 'a frame not written as packed frames are was taken'
              : `a well-written frame was refused: ${err.message}`,
            bad.subarray(0, 2000),
          );
        if (!err) {
          if (want.missing ? out !== null : !(Buffer.isBuffer(out) && out.equals(want.frame)))
            fail('packed', 'a packed frame came to something other than the format says', bad.subarray(0, 2000));
          if (out && (out[0] !== 0x7b || out.length > MAX))
            fail('packed', 'something that is no message came out', bad.subarray(0, 2000));
        }
        tally('packed', err ? 'refused' : 'ok', null);
      }
      // 4. now and then: one link cannot have more unpacked than its allowance
      if (pruns % 2000 === 1) {
        const chunk = () => bytes(360).toString('base64') + 'umbra'.repeat(80);
        const big = Buffer.from(
          JSON.stringify({ t: 'gossip', d: { kind: 'other', body: Array.from({ length: 1200 }, chunk) } }),
        );
        const zz = wire(Buffer.concat([Buffer.from([1]), zlib.deflateRawSync(big, { level: 1 })]));
        const q = link();
        const t0 = Date.now();
        let taken = 0;
        let stopped = false;
        for (let i = 0; i < 400 && !stopped; i++) {
          try {
            const out = b._unpack(q, zz).pt;
            if (!out.equals(big)) fail('packed', 'a large frame came out another', zz.subarray(0, 200));
            taken += out.length;
          } catch (e) {
            if (!/more packed frames than a link may send/.test(e.message))
              fail(
                'packed',
                `a large frame was refused: ${e.message} (${big.length} bytes from ${zz.length})`,
                zz.subarray(0, 200),
              );
            stopped = true;
          }
        }
        const may = 64 * 1024 * 1024 + (16 * 1024 * 1024 * (Date.now() - t0 + 50)) / 1000 + big.length;
        if (!stopped || taken > may)
          fail(
            'packed',
            `one link had ${taken} bytes unpacked where ${Math.round(may)} are its allowance`,
            zz.subarray(0, 200),
          );
      }
      tally('packed', ok ? 'ok' : 'refused', null);
    };
  }

  const names = Object.keys(targets).filter((x) => !ONLY || ONLY.has(x));
  const per = (SECONDS * 1000) / names.length;
  console.log(`fuzzing ${names.join(', ')} for ${SECONDS} s (seed ${startSeed})`);
  for (const name of names) {
    const end = Date.now() + per;
    while (Date.now() < end) targets[name]();
  }
  eng.stop();
  fs.rmSync(edir, { recursive: true, force: true });
  for (const [k, s] of Object.entries(stats))
    console.log(
      `  ${k.padEnd(11)} ${String(s.runs).padStart(8)} inputs  ${String(s.accepted).padStart(7)} accepted  ${String(s.refused).padStart(8)} refused`,
    );
  if (unexpected.size) {
    console.log('\nrefused with TypeError/RangeError (no invariant broke, but worth a look):');
    for (const [k, n] of [...unexpected].sort((a, b) => b[1] - a[1]).slice(0, 25))
      console.log(`  ${String(n).padStart(6)}x  ${k}`);
  }
  console.log('\nno invariant broke');
  process.exit(0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
