// @ts-check
'use strict';
/**
 * Private payments (network feature "shielded"; experimental until audited).
 *
 * Coins can be moved into notes. A note is a value and an owner that only the people
 * involved know; the chain stores its commitment (a hash) and nothing else. Spending a
 * note publishes its nullifier, a second hash that marks it spent without saying which
 * commitment it belongs to, together with a zero-knowledge proof (src/zk) that
 *   - each note spent is one of the 16,384 commitments of a "ring" the spender points to,
 *     and the spender knows its key;
 *   - the new notes, plus what leaves publicly, add up to the notes spent, plus what came
 *     in publicly.
 * So the ledger shows that a payment happened and what fee it paid, but not who paid whom
 * or how much. PRIVACY-DESIGN.md has the full design and what it does not hide.
 *
 * One transaction type, "shielded", covers every case:
 *
 *   tx.amount        coins moved in from the sender's public balance (0 for none)
 *   tx.data.out      coins moved out to the public address tx.to (left out for none)
 *   tx.fee           paid out of the private side of the equation, never from the balance:
 *                    notes in + amount = notes out + out + fee
 *   tx.data.nf       the nullifiers: 0, 1, 2, 4 or 8, one per note the payment can spend
 *                    (none only when coins come in from the public balance, tx.amount > 0)
 *   tx.data.cm       two new note commitments
 *   tx.data.rings    [[k, n], ...]: for each note spent, ring k with its first n notes
 *   tx.data.enc      the two new notes, encrypted to their recipients (core/shielded-wallet.js)
 *   tx.data.proof    the proof, bound to every other field of the transaction
 *
 * The transaction's ID covers the proof by its hash: the ID is computed as if tx.data.proof
 * were replaced by tx.data.ph, the SHA3-256 of the proof's bytes (idForm below). A block
 * that is final (signed by more than 2/3 of stake, who checked every proof in it) can
 * therefore be kept, and handed to a node that is catching up, with the hash in the
 * proof's place: the IDs, the block's transaction root and so its hash still check out
 * while 96% of the payment's bytes are gone. That is how signatures are removed from old
 * blocks already (storage/blockstore.js). A payment in that form is only ever accepted
 * inside such a block, never as a new payment or in a proposal.
 *
 * A payment that spends more notes carries a longer proof (about 51 KB a note, on top of
 * 41 KB for the two notes it makes), and its fee and the room it takes in a block grow in
 * step with the work of checking it. Coins moved in from a public balance spend no note at
 * all; a payment that one note covers spends one. Blocks have their own room for private
 * payments (core/chain.js), apart from the room for ordinary ones.
 *
 * The notes a payment makes need a number of their own that no other note has (their
 * "rho", zk/transfer.js): it comes from the payment's nullifiers, which the chain accepts
 * once. A payment without nullifiers takes it from its sender and transaction number
 * instead (anchorOf below). Those are accepted once as well, because coins moved in come
 * from an account whose transaction numbers only go up.
 *
 * A payment between notes moves no public coins, so its sender can be an address made for
 * that one transaction; such an address leaves nothing behind in the state.
 *
 * Rings: notes are numbered in the order they are made. Ring k holds notes k * 8,192 up to
 * k * 8,192 + 16,383, so every note is in two rings. A ring may only use notes that
 * existed before the current block, and its unused places hold a value no note can have.
 *
 * The coins held in notes are counted (state.zk.pool) and can never go below zero: even a
 * broken proof system could not take out more than was put in.
 *
 * For wallets that don't hold the chain: every private payment adds one record (its
 * nullifiers, its commitments and the hashes of its encrypted notes) to a running hash,
 * one per 4,096 payments, kept in the state tree (leaf "r:<n>"). A light wallet that is
 * sent the records can check them against that leaf, so a node can neither hide a payment
 * from it nor hand it a false ring (light/shielded.js).
 */
const C = require('./crypto');
const { canonical } = require('./canonical');
const { proofBytesOf } = require('./txcodec');
const { DECIMALS } = require('./params');
const Z = require('../zk/transfer');

const U = require('./upgrades');

const SEG = 4; // Keccak rounds between committed states
const FAST = 'faster-proofs'; // the rule that allows proofs of the second form (zk/proof.js)
const RING_BITS = 14;
const RING = 1 << RING_BITS;
const STEP = RING >> 1;
const CHUNK = STEP >> 1; // payments per record chunk: the 8,192 notes between two ring starts
const SHAPES = Object.freeze([0, 1, 2, 4, 8]); // notes one payment may spend (none: coins moved in)
const SPEND_SHAPES = Object.freeze(SHAPES.filter((n) => n > 0)); // the shapes that spend notes
/*
 * A payment's cost follows the hashes its proof covers: three per note spent, one per note
 * made. A payment that can spend two notes (8 hashes) pays MIN_FEE and takes UNIT of a
 * block's room for private payments; a block has room for PER_BLOCK of those unless its
 * genesis says otherwise (maxShieldedPerBlock). The others pay and take in proportion:
 * coins moved in (2 hashes) a quarter, a one-note payment (5 hashes) five eighths.
 *
 * PER_BLOCK follows what a validator with four cores can do, with room to spare for slower
 * processors than the one this was measured on: checking a two-note payment's proof takes
 * about 0.08 s of one core, so a full block's proofs take two cores about 1.3 of the block's
 * 4 seconds, and a node that is catching up checks them three times as fast as the chain can
 * add them. A network of validators with a single core should start with a lower number.
 */
const MIN_FEE = DECIMALS / 10; // 0.1 UMB: a proof takes about 500 times a signature's work to check
const PER_BLOCK = 32; // of the two-note payments with first-form proofs: 8 a second at 4 s blocks (12 of the one-note ones, 32 of coins moved in)
/*
 * With "private-limit" on (core/upgrades.js) the private pool holds at most this much: a
 * payment that adds to it is refused when the pool would hold more afterwards. The pool's
 * own count already keeps a fault in the proof system from making new money: at worst,
 * someone takes out what others put in. The ceiling says how much that can be. Payments
 * between notes and coins going out are never refused for it, also if the pool held more
 * than this when the rule switched on.
 */
const LIMIT = 'private-limit';
const POOL_LIMIT = 1_000_000 * DECIMALS;
/*
 * With "private-expiry" on, a payment names the last block it may be in (data.exp), and its
 * proof is bound to that like to every other field. Without it a payment that got lost can
 * turn up at any time: a webhost that passes payments on could keep one back and hand it in
 * after its sender has given it up and paid again from other notes. The wallet holds the
 * notes of a payment until its last block has passed, and from then on it knows.
 *
 * The number stays on the ledger, so it must say nothing about the sender: it is always a
 * multiple of EXP_STEP, every wallet works it out with expiryFor(), and it is the same for
 * a payment sent at once and one that waits hours for a cover cell to take the place of
 * (network/route.js). What it does tell, to the hour, is when the payment was made; the
 * rings do already, by how many notes they hold.
 */
const EXPIRY = 'private-expiry';
const EXP_STEP = 900; // an hour at 4 s blocks
const EXP_WAIT = 5400; // six hours: longer than the longest wait for a cover cell (four)
const EXP_MAX = 21_600; // no payment may name a block further ahead (a day)
/** The last block a payment made at this height should name. */
const expiryFor = (height) => Math.ceil((height + EXP_WAIT) / EXP_STEP) * EXP_STEP;
const NOTE_PAGE = 256; // payments whose encrypted notes a node sends a light wallet per reply (650 KB)
const hashesOf = (nIn) => 3 * nIn + 2;
/*
 * The room is counted in tenths of a hash's checking work with a first-form proof: 10 per
 * hash. A second-form proof takes what it was measured to take of that (tools/zk-bench.js,
 * median checks, rounded up): 8 tenths with no note spent, 7 with one, 6 with two, four or
 * eight. A payment whose proof was removed from an old block counts as the second form: such
 * a block is final already, and the count must never refuse a block that was valid.
 */
const COST2 = Object.freeze({ 0: 8, 1: 7, 2: 6, 4: 6, 8: 6 });
/** What it takes of a block's room for private payments: 20, 50, 80, 140 or 260 with a first-form proof, 16, 35, 48, 84 or 156 with the second. */
const unitsOf = (nIn, form = 1) => hashesOf(nIn) * (form === 2 ? COST2[nIn] || 10 : 10);
const UNIT = unitsOf(2); // a two-note payment with a first-form proof
/** The least fee for a payment that can spend nIn notes: 0.025, 0.0625, 0.1, 0.175 or 0.325 UMB (either form). */
const minFee = (nIn) => (MIN_FEE * hashesOf(nIn)) / hashesOf(2);
const MIN_UNITS = unitsOf(0, 2); // of the smallest kind: coins moved in, second form
const KEM_ROOM = 1088; // an ML-KEM-768 ciphertext
const NOTE_BODY = 160; // value, blinding, a short message
const ENC_BYTES = 2 + KEM_ROOM + 12 + 16 + NOTE_BODY;
const MAX_VALUE = 2 ** Z.VALUE_BITS;

const b64Len = (n) => 4 * Math.ceil(n / 3);
const HEX64 = /^[0-9a-f]{64}$/;
const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const DATA_KEYS = new Set(['cm', 'enc', 'exp', 'nf', 'out', 'proof', 'ph', 'rings']);

const _stmts = new Map();
/** The statement a proof is for: one per number of notes a payment can spend and form of proof. */
function stmt(nIn = 2, form = 1) {
  if (!SHAPES.includes(nIn)) throw new Error('a private payment spends 0, 1, 2, 4 or 8 notes');
  if (form !== 1 && form !== 2) throw new Error('a proof has form 1 or 2');
  const k = nIn + ':' + form;
  if (!_stmts.has(k)) _stmts.set(k, new Z.Transfer({ seg: SEG, ringBits: RING_BITS, nIn, form }));
  return _stmts.get(k);
}
const PROOF_BYTES = (nIn = 2, form = 1) => stmt(nIn, form).proofBytes;
/** The form of proof a network takes at this height: 2 once "faster-proofs" is on. */
const formAt = (upgrades, height) => (U.isOn(upgrades, FAST, height) ? 2 : 1);
/** The form a payment's proof says it has (its first bytes): 1 or 2; 2 for a removed proof (see COST2), 1 when it has neither. */
function formOf(tx) {
  const d = tx && tx.data;
  const p = d && d.proof;
  if (typeof p !== 'string') return d && typeof d.ph === 'string' && p === undefined ? 2 : 1;
  return Buffer.from(p.slice(0, 8), 'base64').subarray(0, 4).toString('latin1') === 'UZK2' ? 2 : 1;
}
/** A transaction's share of a block's room (0 unless it is a private payment). A malformed one counts as a two-note payment of the first form. */
const unitsOfTx = (tx) => {
  if (!tx || tx.type !== 'shielded') return 0;
  const n = tx.data && Array.isArray(tx.data.nf) && SHAPES.includes(tx.data.nf.length) ? tx.data.nf.length : 2;
  return unitsOf(n, formOf(tx));
};
/** Room a private payment needs in tx.data beyond the usual limit (the largest proof in base64, and the rest). */
const DATA_ROOM = 640 * 1024;

const amountOk = (x) => Number.isSafeInteger(x) && x >= 0 && x < MAX_VALUE;
const pair = (a, test) => Array.isArray(a) && a.length === 2 && test(a[0]) && test(a[1]);
const canonB64 = (s, bytes) => {
  if (typeof s !== 'string' || s.length !== b64Len(bytes)) return null;
  // exactly the standard encoding of `bytes` bytes: decoding and encoding again must give the
  // same text (which no other alphabet, padding or stray character survives)
  const b = Buffer.from(s, 'base64');
  return b.length === bytes && b.toString('base64') === s ? b : null;
};

/*
 * A proof's bytes and their hash, worked out once per transaction data and kept with the
 * exact text they were worked out from. The bytes come from the transaction's binary
 * encoding when it arrived that way (no base64 to undo), else from the text, which must be
 * exactly the standard base64 of them.
 */
const PROOF = new WeakMap(); // tx.data -> { s: proof text, bytes: Buffer | null, ph: hex }
function proofOf(tx) {
  const d = tx.data;
  const s = d.proof;
  let c = PROOF.get(d);
  if (!c || c.s !== s) {
    let bytes = proofBytesOf(tx);
    if (!bytes) {
      const b = Buffer.from(s, 'base64');
      bytes = s.length === b64Len(b.length) && b.toString('base64') === s ? b : null;
    }
    c = { s, bytes, ph: bytes ? C.hashHex(bytes) : null };
    PROOF.set(d, c);
  }
  return c.bytes ? c : null;
}
const plain = (d) => d !== null && typeof d === 'object' && !Array.isArray(d);
/**
 * The transaction as its ID is computed: tx.data.proof replaced by tx.data.ph, the hash of
 * the proof's bytes. null when there is nothing to replace, and the transaction is hashed
 * as it stands: no proof text, a proof that isn't standard base64 (two texts for the same
 * bytes must not share an ID), or a `ph` already there. A payment whose proof was removed
 * is one of those, and as it stands it gives the very same ID.
 */
function idForm(tx) {
  const d = tx.data;
  if (!plain(d) || typeof d.proof !== 'string' || d.ph !== undefined) return null;
  const p = proofOf(tx);
  if (!p) return null;
  const { proof: _proof, ...rest } = d;
  return { ...tx, data: { ...rest, ph: p.ph } };
}
/** Whether this is a private payment whose proof was removed (its hash stands in its place). */
const proofRemoved = (tx) =>
  !!tx && tx.type === 'shielded' && plain(tx.data) && tx.data.proof === undefined && tx.data.ph !== undefined;
/**
 * The same transaction without its proof, for a block that is final: same ID, 4% of the
 * size. Anything that isn't a private payment with a well-formed proof is returned as it is.
 */
function withoutProof(tx) {
  if (!tx || tx.type !== 'shielded') return tx;
  const f = idForm(tx);
  return f ? { ...tx, data: f.data } : tx;
}

/*
 * Checks that depend only on the transaction's own content, done once per content: the
 * record is tied to the transaction's ID, which changes if any field does. (The ID is the
 * same with the proof and with its hash in its place, so the record also says which it saw.)
 */
const SHAPE = new WeakMap(); // tx -> { id, proof: Buffer, or null when it was removed, nIn }
function checkShape(tx, id) {
  const known = SHAPE.get(tx);
  if (known && known.id === id && (known.proof === null) === (!tx.data || tx.data.proof === undefined)) return known;
  const d = tx.data;
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Error('a private payment needs its data');
  for (const k of Object.keys(d)) if (!DATA_KEYS.has(k)) throw new Error(`unknown field "${k}" in a private payment`);
  const nIn = Array.isArray(d.nf) ? d.nf.length : -1;
  if (!SHAPES.includes(nIn) || !d.nf.every((x) => typeof x === 'string' && HEX64.test(x)) || new Set(d.nf).size !== nIn)
    throw new Error('a private payment has 0, 1, 2, 4 or 8 different nullifiers (64 hex characters each)');
  if (!pair(d.cm, (x) => typeof x === 'string' && HEX64.test(x)))
    throw new Error('a private payment has two note commitments (64 hex characters each)');
  const ringOk = (r) =>
    Array.isArray(r) &&
    r.length === 2 &&
    Number.isSafeInteger(r[0]) &&
    r[0] >= 0 &&
    r[0] < 2 ** 32 &&
    Number.isInteger(r[1]) &&
    r[1] >= 0 &&
    r[1] <= RING;
  if (!Array.isArray(d.rings) || d.rings.length !== nIn || !d.rings.every(ringOk))
    throw new Error('a private payment names one ring per nullifier, as [ring, notes used]');
  if (!pair(d.enc, (x) => canonB64(x, ENC_BYTES) !== null))
    throw new Error(`a private payment carries two encrypted notes of ${ENC_BYTES} bytes`);
  const amt = tx.amount === undefined ? 0 : tx.amount;
  if (!amountOk(amt)) throw new Error('bad amount');
  // No note spent means no nullifier to make the new notes' rho unique: it then comes from
  // the sender and transaction number (anchorOf), which are only unique for an account that
  // pays in. (A payment between notes may come from a one-time address, which leaves no
  // transaction number behind.)
  if (nIn === 0 && amt === 0)
    throw new Error('a private payment that spends no note moves coins in from the public balance');
  if (d.out !== undefined) {
    if (!amountOk(d.out) || d.out === 0) throw new Error('bad public amount out (leave it out when there is none)');
    if (typeof tx.to !== 'string' || !ADDR_RE.test(tx.to)) throw new Error('bad recipient');
  } else if (tx.to !== undefined)
    throw new Error('a private payment names a public recipient only when coins leave to it');
  if (!Number.isSafeInteger(tx.fee) || tx.fee < minFee(nIn))
    throw new Error(
      `fee too low for a private payment${nIn === 2 ? '' : nIn === 0 ? ' that spends no note' : nIn === 1 ? ' that spends one note' : ` that spends up to ${nIn} notes`} (at least ${minFee(nIn) / DECIMALS} UMB)`,
    );
  if (!amountOk((d.out || 0) + tx.fee)) throw new Error('bad public amount out');
  if (d.exp !== undefined && !(Number.isInteger(d.exp) && d.exp > 0 && d.exp < 2 ** 32 && d.exp % EXP_STEP === 0))
    throw new Error(`the last block a private payment may be in is a multiple of ${EXP_STEP}`);
  let proof = null,
    form = 0;
  if (d.proof !== undefined) {
    if (d.ph !== undefined) throw new Error("a private payment carries its proof or a removed proof's hash, not both");
    const p = typeof d.proof === 'string' ? proofOf(tx) : null;
    form = p && p.bytes.subarray(0, 4).toString('latin1') === 'UZK2' ? 2 : 1;
    if (!p || p.bytes.length !== PROOF_BYTES(nIn, form))
      throw new Error(
        `a private payment with ${nIn} nullifiers carries a proof of ${PROOF_BYTES(nIn, 1)} bytes (or ${PROOF_BYTES(nIn, 2)} in the second form)`,
      );
    proof = p.bytes;
  } else if (typeof d.ph !== 'string' || !HEX64.test(d.ph)) throw new Error('a private payment needs its proof');
  const rec = { id, proof, nIn, form };
  SHAPE.set(tx, rec);
  return rec;
}

/**
 * What a proof is bound to: every field of the transaction except the proof itself and the
 * signature. Changing the sender, the fee, an output or anything else makes the proof invalid.
 */
function bindingOf(tx, chainId) {
  const { proof: _proof, ...data } = tx.data;
  return Buffer.from(
    C.hash(
      canonical({
        bind: 'umbra-shielded-v1',
        chainId,
        from: tx.from,
        to: tx.to === undefined ? null : tx.to,
        amount: tx.amount || 0,
        fee: tx.fee,
        nonce: tx.nonce,
        timestamp: tx.timestamp,
        data,
      }),
    ),
  );
}

/**
 * The anchor of a payment that spends no note: what the rho of its two new notes is made
 * from (zk/transfer.js). Different for every such payment a chain accepts: the sender pays
 * coins in, so it is an account, and an account's transaction numbers are used once each.
 */
function anchorOf(chainId, from, nonce) {
  return Buffer.from(C.hash(canonical({ anchor: 'umbra-shielded-in-v1', chainId, from, nonce })));
}

/**
 * Ring k with its first n notes, as RING commitments of 32 bytes (unused places are zero).
 * Payments made a block apart name the same ring with a few more notes each time, so the
 * longest version made so far is kept per ring: a shorter one is a copy of its start, a
 * longer one reads only the notes after it. (Notes below `sealed` never change.)
 */
function ringOf(state, k, n) {
  const zc = state._zkc;
  const key = k + ':' + n;
  let r = zc.rings.get(key);
  if (r) return r;
  if (k * STEP + n > state.zk.sealed) throw new Error('a ring reaches past the notes that existed before this block');
  // in shared memory where there is such a thing, so the worker threads that check proofs
  // read it where it is (a ring is 524 KB, and a payment names up to eight)
  r = typeof SharedArrayBuffer === 'function' ? Buffer.from(new SharedArrayBuffer(RING * 32)) : Buffer.alloc(RING * 32);
  const base = k * STEP;
  const have = zc.full.get(k);
  let from = 0;
  if (have) {
    from = Math.min(have.n, n);
    have.buf.copy(r, 0, 0, 32 * from);
  }
  for (let j = from; j < n; j++) r.write(state.notes.get(String(base + j)), 32 * j, 'hex');
  if (!have || n > have.n) {
    zc.full.delete(k);
    zc.full.set(k, { n, buf: r });
    if (zc.full.size > 4) zc.full.delete(zc.full.keys().next().value);
  }
  zc.rings.set(key, r);
  if (zc.rings.size > 8) zc.rings.delete(zc.rings.keys().next().value);
  return r;
}

/** Everything a proof is checked against, from the transaction and the notes on the chain. */
function publicOf(state, tx, chainId) {
  const d = tx.data;
  const pub = {
    rings: d.rings.map(([k, n]) => ringOf(state, k, n)),
    nf: d.nf.map((x) => Buffer.from(x, 'hex')),
    cm: d.cm.map((x) => Buffer.from(x, 'hex')),
    pin: tx.amount || 0,
    pout: (d.out || 0) + tx.fee,
    message: bindingOf(tx, chainId),
  };
  if (!d.nf.length) pub.anchor = anchorOf(chainId, tx.from, tx.nonce);
  return pub;
}

const remember = (m, id, max) => {
  m.delete(id); // (again at the end: the entries used last are the ones kept)
  m.set(id, true);
  if (m.size > max) m.delete(m.keys().next().value);
};
/** Record a proof checked elsewhere (a worker thread) for this chain. */
function markProof(state, id, ok) {
  remember(ok ? state._zkc.ok : state._zkc.bad, id, ok ? 16384 : 1024);
}
const proofKnown = (state, id) => (state._zkc.ok.has(id) ? true : state._zkc.bad.has(id) ? false : null);

/** Why coins can't be moved in when the pool holds `pool` (wallets say the same before they make a proof). */
const overLimit = (pool) => {
  const left = Math.max(0, POOL_LIMIT - pool);
  return `private notes hold at most ${(POOL_LIMIT / DECIMALS).toLocaleString('en-US')} UMB on this network for now, and there is room for ${(left / DECIMALS).toLocaleString('en-US', { maximumFractionDigits: 6 })} UMB more`;
};

/**
 * Every rule for a private payment except its proof: cheap, so it runs first, and a node
 * runs it before a worker spends 0.08 s or more on the proof of a payment it has just been
 * sent. `unlocked(address)` is the sender's balance that isn't vesting. Throws, or returns
 * the proof's bytes and what the private pool would hold afterwards.
 * allowPruned: the payment is in a block that is final, and its proof may have been removed
 * (the bytes are then null). Never set for a new payment or a proposal.
 * height: the block it is for, which says which rules apply.
 */
function precheck(state, tx, id, unlocked, height, allowPruned = false) {
  const { proof } = checkShape(tx, id);
  if (!proof && !allowPruned) throw new Error('a private payment needs its proof');
  const d = tx.data;
  if (U.isOn(state.upgrades, EXPIRY, height)) {
    if (d.exp === undefined) throw new Error('a private payment names the last block it may be in');
    if (height > d.exp) throw new Error('this private payment has expired');
    if (d.exp > height + EXP_MAX) throw new Error('a private payment expires within a day');
  } else if (d.exp !== undefined) throw new Error('private payments do not expire on this network yet');
  const z = state.zk;
  const amt = tx.amount || 0;
  if (amt > 0 && unlocked(tx.from) < amt)
    throw new Error(amt > state.bal(tx.from) ? 'insufficient balance' : 'amount exceeds unlocked balance');
  for (const [k, n] of d.rings)
    if (k * STEP + n > z.sealed) throw new Error('a ring reaches past the notes that existed before this block');
  for (const nf of d.nf)
    if (state.nullifiers.has(nf)) throw new Error('a note in this private payment was already spent');
  const pool = z.pool + amt - (d.out || 0) - tx.fee;
  if (pool < 0) throw new Error('more would leave the private pool than it holds');
  if (pool > POOL_LIMIT && pool > z.pool && U.isOn(state.upgrades, LIMIT, height)) throw new Error(overLimit(z.pool));
  return { proof, pool };
}

/**
 * The record of a private payment: everything a wallet needs to follow the pool without
 * the proofs. { nf, cm: the nullifiers and commitments; eh: the SHA3-256 of each encrypted
 * note; enc: the encrypted notes; h, id: the block and transaction it is in } (buffers).
 * A payment that spent no note has no nullifiers; its record carries its anchor instead
 * (`anchor`, see anchorOf), which is what a wallet needs to know the number (rho) of a note
 * it was paid that way.
 */
function noteRecord(tx, height, chainId, id = tx.id) {
  const d = tx.data;
  const enc = d.enc.map((x) => Buffer.from(x, 'base64'));
  const rec = {
    nf: d.nf.map((x) => Buffer.from(x, 'hex')),
    cm: d.cm.map((x) => Buffer.from(x, 'hex')),
    eh: enc.map((x) => Buffer.from(C.hash(x))),
    enc,
    h: height,
    id: Buffer.from(id, 'hex'),
  };
  if (!rec.nf.length) rec.anchor = anchorOf(chainId, tx.from, tx.nonce);
  return rec;
}
/**
 * What a record adds to the running hash of its chunk: how many notes it could spend, its
 * block (4 bytes, little-endian) and transaction, the nullifiers (the anchor, for a payment
 * that has none), the commitments and the hashes of the encrypted notes. The notes go in
 * by their hash, so a wallet can check the records first and fetch the notes themselves
 * afterwards.
 */
const recordBytes = (r) => {
  const head = Buffer.alloc(5);
  head[0] = r.nf.length;
  head.writeUInt32LE(r.h >>> 0, 1);
  if (!r.nf.length && !(Buffer.isBuffer(r.anchor) && r.anchor.length === 32))
    throw new Error('the record of a payment that spent no note carries its anchor');
  return Buffer.concat([head, r.id, ...(r.nf.length ? r.nf : [r.anchor]), ...r.cm, ...r.eh]);
};
/** The running hash of chunk n before its first record. */
const chunkStart = (n) => Buffer.from(C.hash(Buffer.from(`umbra-shielded-chunk/${n}`)));
/** The running hash after one more record (the same step for the chain and for wallets). */
const chunkNext = (acc, r) => Buffer.from(C.hash(Buffer.concat([acc, recordBytes(r)])));

/**
 * The rules for one private payment, as part of applyTx (which has checked the signature,
 * nonce and chain already). Throws without changing anything; otherwise applies it.
 * Returns true when the sender is a one-time address that should leave no account behind.
 */
function applyShielded(state, tx, id, height, chainId, unlocked, allowPruned = false) {
  const { proof, pool } = precheck(state, tx, id, unlocked, height, allowPruned);
  const form = proof ? checkShape(tx, id).form : 0;
  if (form === 2 && formAt(state.upgrades, height) !== 2)
    throw new Error('this network does not take proofs of the second form yet ("faster-proofs" is not on)');
  const d = tx.data;
  const z = state.zk;
  const amt = tx.amount || 0;
  const out = d.out || 0;
  // A removed proof (only in a block that is final, see precheck) was checked by the
  // validators whose signatures make the block final; there is nothing left here to check.
  if (proof) {
    const known = proofKnown(state, id);
    if (known === false) throw new Error('invalid proof');
    if (known === true)
      markProof(state, id, true); // still in use: a payment that waits long isn't checked a second time
    else {
      const pub = publicOf(state, tx, chainId);
      const ok = Z.verifyTransfer(stmt(d.nf.length, form), { ...pub, proof });
      markProof(state, id, ok);
      if (!ok) throw new Error('invalid proof');
    }
  }
  // every check has passed: apply
  const oneTime =
    amt === 0 &&
    state.nonce(tx.from) === 0 &&
    !state.pubkeys.has(tx.from) &&
    state.bal(tx.from) === 0 &&
    state.stake(tx.from) === 0;
  for (const nf of d.nf) state.nullifiers.set(nf, 1);
  state.notes.set(String(z.count), d.cm[0]);
  state.notes.set(String(z.count + 1), d.cm[1]);
  const chunk = String(Math.floor(z.count / STEP));
  const before = state.chunks.get(chunk);
  state.chunks.set(
    chunk,
    chunkNext(before ? Buffer.from(before, 'hex') : chunkStart(chunk), noteRecord(tx, height, chainId, id)).toString(
      'hex',
    ),
  );
  state.zk = { count: z.count + 2, sealed: z.sealed, pool };
  if (amt) state.add(tx.from, -amt);
  if (out) state.add(tx.to, out);
  return oneTime;
}

/**
 * What the ledger shows of a private payment, for the app's and the explorer's block
 * views: coins entering or leaving in public, the fee, the size. `fmt` turns micro-UMB
 * into the numbers the views show.
 */
function viewOf(t, fmt) {
  const d = t.data || {};
  return {
    id: t.id,
    type: t.type,
    from: t.amount ? t.from : null, // a payment between notes is sent from a one-time address
    to: t.to || null,
    amount: t.amount ? fmt(t.amount) : d.out ? fmt(d.out) : 0,
    fee: fmt(t.fee),
    nonce: t.nonce,
    data: {
      private: true,
      publicIn: t.amount ? fmt(t.amount) : 0,
      publicOut: d.out ? fmt(d.out) : 0,
      ...(d.exp ? { lastBlock: d.exp } : {}), // the last block it could be in
      // (once a proof is gone its size is not known: it depends on its form, which only the proof said)
      proofBytes: typeof d.proof === 'string' ? Buffer.byteLength(d.proof, 'base64') : null,
      proofForm: typeof d.proof === 'string' ? formOf(t) : null,
      proofRemoved: proofRemoved(t), // an old block, or a wallet's copy: only the proof's hash is held
      places: Array.isArray(d.nf) ? d.nf.length : 0, // notes it could spend: 0, 1, 2, 4 or 8
    },
  };
}

/** End of a block: the notes it made may be spent from the next block on. */
function sealNotes(state) {
  if (state.zk.sealed !== state.zk.count) state.zk = { ...state.zk, sealed: state.zk.count };
}

/**
 * What a worker thread needs to check a proof (src/zk/worker.js), or null when the
 * transaction can't be valid right now anyway (the chain gives the exact reason).
 */
function proofJob(state, tx, id, chainId) {
  try {
    const { proof, nIn, form } = checkShape(tx, id);
    if (!proof || proofKnown(state, id) !== null) return null;
    // The bytes may lie inside the network frame the payment arrived in, and what is sent to
    // a worker is copied with everything its memory block holds: copy the proof out first
    // when that block is much more than the proof.
    const own = proof.buffer.byteLength > proof.length + 65536 ? Buffer.from(proof) : proof;
    return { ...publicOf(state, tx, chainId), proof: own, nIn, form };
  } catch (_) {
    return null;
  }
}

/** The rings a note at `index` is in, best first: [[k, notes usable], ...] (wallets pick from these). */
function ringsFor(index, sealed) {
  const out = [];
  const hi = Math.floor(index / STEP);
  for (const k of [hi - 1, hi]) {
    if (k < 0) continue;
    const n = Math.min(RING, sealed - k * STEP);
    if (index - k * STEP < n) out.push([k, n]);
  }
  return out.sort((a, b) => b[1] - a[1]);
}

module.exports = {
  applyShielded,
  precheck,
  sealNotes,
  checkShape,
  idForm,
  withoutProof,
  proofRemoved,
  bindingOf,
  anchorOf,
  ringOf,
  ringsFor,
  publicOf,
  proofJob,
  markProof,
  proofKnown,
  stmt,
  viewOf,
  noteRecord,
  recordBytes,
  chunkStart,
  chunkNext,
  minFee,
  unitsOf,
  unitsOfTx,
  formOf,
  formAt,
  COST2,
  FAST,
  LIMIT,
  POOL_LIMIT,
  overLimit,
  EXPIRY,
  EXP_STEP,
  EXP_WAIT,
  EXP_MAX,
  expiryFor,
  UNIT,
  MIN_UNITS,
  PER_BLOCK,
  SHAPES,
  SPEND_SHAPES,
  CHUNK,
  NOTE_PAGE,
  SEG,
  RING_BITS,
  RING,
  STEP,
  MIN_FEE,
  KEM_ROOM,
  NOTE_BODY,
  ENC_BYTES,
  DATA_ROOM,
  MAX_VALUE,
  PROOF_BYTES,
};
