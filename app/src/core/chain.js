'use strict';
/**
 * Umbra proof-of-stake ledger.
 *
 * Fixed supply: 1,000,000,000 UMB (no inflation; block rewards are paid out of
 * the genesis reserve until it runs dry, after which validators earn fees only).
 *
 * Genesis allocation
 *   100,000,000  founder wallet (liquid, owner-controlled)
 *   860,000,000  protocol reserve (block rewards / ecosystem; no private key)
 *    40,000,000  bootstrap validators (split between the genesis validators, staked)
 *
 * Block header = everything except the tx list, signatures and commit:
 *   txRoot     Merkle root of the tx ids
 *   stateRoot  Merkle root of the state after the block (one leaf per account,
 *              webhost, site...) - light wallets verify balances against it
 *   valHash    hash of the validator set after the block - light wallets use it to
 *              know who must sign the next block
 *   lastCommit the >2/3 precommit certificate for the previous block, so every node
 *              agrees on who signed (used for downtime penalties)
 *
 * Finality: a block is only accepted with a commit certificate - ML-DSA precommit
 * signatures from validators holding more than 2/3 of the stake (Tendermint-style).
 */
const nodeCrypto = require('crypto');
const C = require('./crypto');
const M = require('./merkle');
const { encodeTx, sigBytesOf, roomBytes, compactClaims } = require('./txcodec');
const U = require('./upgrades');
const R = require('./rotation');
const Rec = require('./recovery'); // network recovery points
const SH = require('./shielded');
const { snapshot, unchanged } = require('./snap');
const { applyShared } = require('./shared');
const HL = require('./htlc');

const { DECIMALS, UMB, PARAMS, DEFAULT_LIVENESS, DEFAULT_PARAMS, MAX_BLOCK_TX_BYTES } = require('./params');
const EARLY_MAX = 5000; // txs held because an earlier nonce from the same sender hasn't arrived yet
const EARLY_TTL_MS = 60_000;

const RESERVE_ADDRESS = 'umb1' + '0'.repeat(36) + 'fee5'; // unspendable: no key hashes to it
const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const HEX_RE = /^[0-9a-f]+$/;

/* ------------------------------------------------------------------ signature cache
 * A signature is checked when a tx reaches the mempool and then again while building,
 * validating and committing blocks. ML-DSA verification is the most expensive step a
 * node does, so successful checks are remembered: the key is a hash of the exact
 * (public key, message, signature) bytes, so a cached "valid" can never be reused for
 * anything other than those exact bytes. Only successes are cached. */
const VERIFIED = new Map();
const VERIFIED_MAX = 200_000;
const LEN = Buffer.alloc(12);
function verifySig(pub, msg, sig) {
  LEN.writeUInt32BE(pub.length, 0);
  LEN.writeUInt32BE(msg.length, 4);
  LEN.writeUInt32BE(sig.length, 8);
  const k = nodeCrypto.createHash('sha256').update(LEN).update(pub).update(msg).update(sig).digest('base64');
  if (VERIFIED.has(k)) return true;
  const ok = C.provider().dsa.verify(pub, msg, sig);
  if (ok) {
    if (VERIFIED.size >= VERIFIED_MAX) VERIFIED.delete(VERIFIED.keys().next().value);
    VERIFIED.set(k, 1);
  }
  return ok;
}

/* Transaction encoding. v2 (current): signature and public key in base64, and the
 * public key only on an address's first transaction (the chain remembers it after
 * that). That cuts a transfer from about 10.8 KB to about 4.7 KB. Older transactions
 * with no "v" use hex and always carry the key; they stay valid. */
const TX_VERSION = 2;
function decodeBin(str, b64) {
  if (typeof str !== 'string' || !str.length) throw new Error('unsigned tx');
  if (b64) {
    // decoding then re-encoding must give back the same text: that alone proves it is
    // canonical base64 (a pattern check on top cost a quarter of the node's CPU time)
    const b = Buffer.from(str, 'base64');
    if (b.toString('base64') !== str) throw new Error('non-canonical base64');
    return new Uint8Array(b);
  }
  if (!HEX_RE.test(str) || str.length % 2) throw new Error('unsigned tx');
  return C.fromHex(str);
}
const toB64 = (u8) => Buffer.from(u8).toString('base64');
/** Record a signature checked elsewhere (the worker pool) so the chain's own check is free. */
function markVerified(pub, msg, sig) {
  LEN.writeUInt32BE(pub.length, 0);
  LEN.writeUInt32BE(msg.length, 4);
  LEN.writeUInt32BE(sig.length, 8);
  const k = nodeCrypto.createHash('sha256').update(LEN).update(pub).update(msg).update(sig).digest('base64');
  if (VERIFIED.size >= VERIFIED_MAX) VERIFIED.delete(VERIFIED.keys().next().value);
  VERIFIED.set(k, 1);
}
/**
 * What a worker thread needs to check a gossiped transaction's signature, as plain strings
 * (the decoding happens on the worker too), or null if the tx is malformed or its key is
 * unknown. key: 'hex' = a key the chain already has; 'b64' = the tx's own (or a pending)
 * key, which must also hash to the sender's address.
 */
function txSigJob(tx, knownPub, pendingKey) {
  try {
    if (!tx || typeof tx.id !== 'string' || typeof tx.sig !== 'string' || txId(tx) !== tx.id) return null;
    const v2 = tx.v === TX_VERSION;
    // the signature's bytes, when the tx came in binary and still matches them (no base64 to undo)
    const sigBytes = v2 ? sigBytesOf(tx) : null;
    const base = { from: tx.from, msg: tx.id, sig: tx.sig, v2, sigBytes };
    if (tx.pubKey !== undefined)
      return typeof tx.pubKey === 'string' ? { kenc: v2 ? 'b64' : 'hex', key: tx.pubKey, own: true, ...base } : null;
    // (the chain's own key for the sender: its bytes, as the state keeps them; hex text from an older caller)
    const known = knownPub(tx.from);
    if (known) return { kenc: typeof known === 'string' ? 'hex' : 'raw', key: known, own: false, ...base };
    const p = pendingKey && pendingKey(tx.from); // the sender's first tx is still being checked
    if (p) return { kenc: p.v2 ? 'b64' : 'hex', key: p.key, own: true, ...base };
    return null;
  } catch (_) {
    return null;
  }
}
/** Older interface (tests, tools): decoded (public key, message, signature) or null. */
function txSigInputs(tx, knownPub) {
  const j = txSigJob(tx, knownPub);
  if (!j) return null;
  try {
    const pub = j.kenc === 'raw' ? j.key : decodeBin(j.key, j.kenc === 'b64');
    if (j.own && C.addressFromPub(pub) !== tx.from) return null;
    return { pub, msg: C.fromHex(tx.id), sig: decodeBin(tx.sig, j.v2) };
  } catch (_) {
    return null;
  }
}

const { canonical } = require('./canonical');

const stripSig = (o) => {
  const { sig: _sig, hash: _hash, id: _id, ...rest } = o;
  return rest;
};
/*
 * The canonical text of a transaction without sig/id/hash, written straight out when it has
 * only the usual fields: their sorted order is fixed, so no copy, no key sort. Byte-for-byte
 * what canonical(stripSig(tx)) gives (scripts/selftest compares them on random objects);
 * anything unusual goes the general way.
 */
const TX_KEYS = ['amount', 'chainId', 'data', 'fee', 'from', 'nonce', 'pubKey', 'timestamp', 'to', 'type', 'v'];
if (TX_KEYS.join() !== [...TX_KEYS].sort().join()) throw new Error('TX_KEYS must be in sorted order');
const TX_KEY_OK = new Set([...TX_KEYS, 'sig', 'id', 'hash']);
/*
 * The fields a transaction has. Its ID covers every one but `sig` and `id` itself (stripSig
 * also leaves out `hash`, because blocks are hashed the same way). Anything else on the
 * object is covered by nothing: whoever passes the transaction on could add it, megabytes
 * of it, and it would still be "the same" transaction with a valid signature. So nodes
 * don't take such a transaction from anyone (txFieldsOk), and with "strict-blocks" on no
 * block may hold one.
 */
const TX_FIELDS = new Set([...TX_KEYS, 'sig', 'id']);
/** The stake a webhost needs at this height: 2,000 UMB once "webhost-stake-2k" is on, 10,000 once
 * "webhost-stake-10k" is, 100,000 before. */
const webhostStakeAt = (state, height) =>
  U.isOn(state.upgrades, 'webhost-stake-2k', height)
    ? PARAMS.MIN_WEBHOST_STAKE_2K
    : U.isOn(state.upgrades, 'webhost-stake-10k', height)
      ? PARAMS.MIN_WEBHOST_STAKE_LOW
      : PARAMS.MIN_WEBHOST_STAKE;

const txFieldsOk = (tx) => {
  for (const k in tx) if (!TX_FIELDS.has(k)) return false;
  return true;
};
const NO_EXTRAS = 'a transaction carries only its own fields';
/** A block's header without the previous block's commit may be this long as canonical JSON ("strict-blocks"; today's are about 4,500). */
const MAX_HEADER_CHARS = 16 * 1024;
const TX_KEY_TEXT = TX_KEYS.map((k) => JSON.stringify(k) + ':');
const ownEnumerable = Object.prototype.propertyIsEnumerable; // exactly the keys Object.keys lists
function txCanonical(tx) {
  // a private payment's ID covers its proof by the proof's hash (core/shielded.js)
  if (tx.type === 'shielded') tx = SH.idForm(tx) || tx;
  for (const k of Object.keys(tx)) if (!TX_KEY_OK.has(k)) return canonical(stripSig(tx));
  let s = '{';
  let first = true;
  for (let i = 0; i < TX_KEYS.length; i++) {
    const k = TX_KEYS[i];
    if (!ownEnumerable.call(tx, k)) continue;
    const x = tx[k];
    if (x === undefined) continue;
    if (!first) s += ',';
    first = false;
    s += TX_KEY_TEXT[i] + canonical(x);
  }
  return s + '}';
}
// Each transaction object remembers its ID, its key check and whether its signature
// checked out, so the several checks a transaction goes through don't redo the work.
// Every cached answer remembers the exact field values it was computed from (compared by
// identity, so the check costs a few pointer comparisons): if anything in the object were
// changed afterwards, the values differ and the work is simply done again. A field that is
// an object (tx.data) is remembered by its shape and its leaves (core/snap.js).
const TX_ID = new WeakMap(); // tx -> { ks: [keys], vs: [values], id }
const TX_SIG_OK = new WeakMap(); // tx -> { id, sig, pub }
const TX_KEY = new WeakMap(); // tx -> { b, from, pub }: tx.pubKey hashes to tx.from
/** A public key as a Buffer, from bytes or (as worker threads and older callers hand it over) hex text. */
const pubBytes = (p) =>
  typeof p === 'string'
    ? Buffer.from(p, 'hex')
    : Buffer.isBuffer(p)
      ? p
      : Buffer.from(p.buffer, p.byteOffset, p.length);
/** Whether two keys are the same key (nearly always the very same object: the one the state holds). */
const samePub = (a, b) => a === b || (a.length === b.length && a.equals(b));
const TX_STATIC = new WeakMap(); // tx -> { id, dataLen }: the ID whose content-only checks passed (see applyTx)
const SKIP_IN_ID = (k) => k === 'sig' || k === 'id' || k === 'hash';
const fieldSnap = (tx) => {
  const ks = [];
  const vs = [];
  for (const k in tx) {
    if (SKIP_IN_ID(k)) continue;
    const v = tx[k];
    ks.push(k);
    vs.push(v !== null && typeof v === 'object' ? { s: snapshot(v) } : v); // objects compared by their content
  }
  return { ks, vs };
};
const sameFields = (tx, c) => {
  const { ks, vs } = c;
  let i = 0;
  for (const k in tx) {
    if (SKIP_IN_ID(k)) continue;
    if (i >= ks.length || ks[i] !== k) return false;
    const v = tx[k];
    const w = vs[i];
    if (v !== null && typeof v === 'object') {
      if (w === null || typeof w !== 'object' || !unchanged(v, w.s)) return false;
    } else if (v !== w) return false;
    i++;
  }
  return i === ks.length;
};
const txId = (tx) => {
  const c = TX_ID.get(tx);
  if (c && sameFields(tx, c)) return c.id;
  const snap = fieldSnap(tx);
  const id = C.hashHex(txCanonical(tx));
  TX_ID.set(tx, { ks: snap.ks, vs: snap.vs, id });
  return id;
};
/** A tx's own public key (its bytes), checked against its sender address once per tx object. */
function ownKey(tx, v2) {
  const c = TX_KEY.get(tx);
  if (c && c.b === tx.pubKey && c.from === tx.from) return c.pub;
  const pub = pubBytes(decodeBin(tx.pubKey, v2));
  if (C.addressFromPub(pub) !== tx.from) throw new Error('pubKey does not match sender');
  TX_KEY.set(tx, { b: tx.pubKey, from: tx.from, pub });
  return pub;
}
/**
 * Record a signature check done on a worker thread (see core/sig-check.js), so the chain's
 * own check of this tx object is free. The record names the exact ID, signature text and
 * key it covers; applyTx only uses it when all three still match.
 */
function markTxVerified(tx, id, key, ownKeyB64) {
  const pub = pubBytes(key);
  if (ownKeyB64 !== undefined) TX_KEY.set(tx, { b: ownKeyB64, from: tx.from, pub });
  TX_SIG_OK.set(tx, { id, sig: tx.sig, pub });
}
/**
 * A transaction's signature, checked outside any block: true (and remembered with the
 * transaction, so the chain's own check of it is free), false when it is wrong or the
 * transaction's own key isn't its sender's, or null when it can't be judged here (the
 * sender's key isn't known yet: the chain decides inside the block).
 * knownPub(address): the key the chain has for an address (bytes, or hex text), if any.
 */
function checkTxSig(tx, knownPub) {
  if (!tx || typeof tx !== 'object' || typeof tx.sig !== 'string') return false;
  try {
    const id = txId(tx);
    const v2 = tx.v === TX_VERSION;
    const key = tx.pubKey !== undefined ? ownKey(tx, v2) : knownPub(tx.from);
    if (!key) return null;
    const pub = pubBytes(key);
    const ok = TX_SIG_OK.get(tx);
    if (ok && ok.id === id && ok.sig === tx.sig && samePub(ok.pub, pub)) return true;
    if (!verifySig(pub, C.fromHex(id), decodeBin(tx.sig, v2))) return false;
    TX_SIG_OK.set(tx, { id, sig: tx.sig, pub });
    return true;
  } catch (_) {
    return false; // a key that isn't the sender's, or text that isn't the encoding it claims
  }
}
/** The header is the block without txs, signatures and its own commit. */
const headerOf = (b) => {
  const { txs: _t, txIds: _ti, sig: _s, hash: _h, id: _i, commit: _c, vals: _v, _txn, ...h } = b;
  return h;
}; // _txn: local tx count, never hashed
const blockHash = (b) => C.hashHex(canonical(b.height === 0 ? stripSig({ ...b, commit: undefined }) : headerOf(b)));
const txRootOf = (txs) => M.root(txs.map((t) => M.leafHash(txId(t))));

/* ------------------------------------------------------------------ votes */
const VOTE_TYPES = ['prevote', 'precommit'];
function voteBytes(chainId, height, round, type, hash) {
  return C.hash(canonical({ c: chainId, h: height, r: round, t: type, x: hash || 'nil' }));
}
function signVote(signer, chainId, height, round, type, hash) {
  return {
    type,
    height,
    round,
    hash: hash || null,
    validator: signer.address,
    sig: C.toHex(C.provider().dsa.sign(signer.secretKey, voteBytes(chainId, height, round, type, hash))),
  };
}
/*
 * Votes whose signature checked out, by the signature's text. A commit is read several times
 * while a block is checked (as the previous block's commit, for the downtime count, in its
 * plain form, and as the block's own), and each reading used to decode the key and the
 * signature and hash them to find the earlier answer: 36 µs a validator each time. An
 * entry answers only for the same key and the same signed values (compared as plain
 * numbers and strings), so it can never stand in for another vote. Only successes are kept.
 */
const VOTE_OK = new Map(); // signature (hex) -> { pub, c, h, r, t, x }
const VOTE_OK_MAX = 8192;
function verifyVote(pubHex, chainId, v) {
  if (!pubHex || !v || typeof v.sig !== 'string') return false;
  const x = v.hash || 'nil';
  const plain = typeof v.height === 'number' && typeof v.round === 'number' && typeof v.type === 'string';
  if (plain && typeof x === 'string') {
    const k = VOTE_OK.get(v.sig);
    if (k && k.pub === pubHex && k.c === chainId && k.h === v.height && k.r === v.round && k.t === v.type && k.x === x)
      return true;
  }
  if (!HEX_RE.test(v.sig)) return false;
  const ok = verifySig(C.fromHex(pubHex), voteBytes(chainId, v.height, v.round, v.type, v.hash), C.fromHex(v.sig));
  if (ok && plain && typeof x === 'string' && typeof chainId === 'string') {
    if (VOTE_OK.size >= VOTE_OK_MAX) VOTE_OK.delete(VOTE_OK.keys().next().value);
    VOTE_OK.set(v.sig, { pub: pubHex, c: chainId, h: v.height, r: v.round, t: v.type, x });
  }
  return ok;
}

/* ------------------------------------------------------------------ service receipts
 * When a tunnel ends, the CUSTOMER signs a receipt for the webhost that served it.
 * Webhosts submit receipts in a service_claim tx; each epoch's webhost pool is paid
 * out by them: every eligible customer is worth one equal share per epoch, split
 * across the webhosts it used. */
const receiptBytes = (r) =>
  C.hash(canonical({ t: 'umbra-receipt', c: r.chainId, h: r.host, u: r.client, s: r.sid, e: r.epoch, b: r.bytes }));
function signReceipt(wallet, { chainId, host, sid, epoch, bytes }) {
  const r = { chainId, host, client: wallet.address, clientPub: C.toHex(wallet.publicKey), sid, epoch, bytes };
  r.sig = C.toHex(C.provider().dsa.sign(wallet.secretKey, receiptBytes(r)));
  return r;
}
/**
 * knownPub(address): the key the chain has for an address (its bytes), given only where a receipt
 * may leave the customer's key out (the "pay-leaves" rule: the key is 4 KB of a receipt's
 * 10, and the chain has it for every customer that has ever sent a payment).
 */
function verifyReceipt(r, chainId, knownPub = null) {
  if (
    !r ||
    r.chainId !== chainId ||
    !ADDR_RE.test(r.host) ||
    typeof r.sid !== 'string' ||
    !/^[0-9a-f]{32}$/.test(r.sid)
  )
    return false;
  if (!Number.isInteger(r.epoch) || r.epoch < 0 || !Number.isInteger(r.bytes) || r.bytes < 0) return false;
  if (typeof r.sig !== 'string' || !HEX_RE.test(r.sig)) return false;
  let pub;
  if (r.clientPub === undefined && knownPub) {
    if (!ADDR_RE.test(r.client) || r.client === r.host) return false;
    pub = knownPub(r.client);
    if (!pub) return false; // (a customer the chain has no key for: its receipt carries the key)
  } else {
    if (typeof r.clientPub !== 'string' || !HEX_RE.test(r.clientPub)) return false;
    pub = C.fromHex(r.clientPub);
    if (C.addressFromPub(pub) !== r.client || r.client === r.host) return false;
  }
  return verifySig(pub, receiptBytes(r), C.fromHex(r.sig));
}
const epochOf = (height, P) => Math.floor(height / P.serviceEpoch);

/**
 * A validator set: { stakes: Map addr->stake, pubkeys: Map addr->pubHex, total }.
 * checkCommit returns the set of signers if they hold > 2/3 of the stake, else throws.
 */
function checkCommit(vs, chainId, height, hash, commit) {
  if (
    !commit ||
    !Number.isInteger(commit.round) ||
    commit.round < 0 ||
    !Array.isArray(commit.sigs) ||
    commit.sigs.length > 1000
  )
    throw new Error('missing commit');
  const signers = new Set();
  let power = 0;
  for (const { v, s } of commit.sigs) {
    if (signers.has(v) || !vs.stakes.has(v)) continue;
    const vote = { type: 'precommit', height, round: commit.round, hash, validator: v, sig: s };
    if (verifyVote(vs.pubkeys.get(v), chainId, vote)) {
      signers.add(v);
      power += vs.stakes.get(v);
    }
  }
  if (!(power * 3 > vs.total * 2)) throw new Error('commit lacks 2/3 of stake');
  return signers;
}

/** The precommit a commit entry stands for. */
const precommitOf = (commit, height, hash, v, s) => ({
  type: 'precommit',
  height,
  round: commit.round,
  hash,
  validator: v,
  sig: s,
});
/**
 * A commit with nothing in it but what counts: the first valid precommit of each
 * validator, as {v, s}. A commit isn't covered by its block's hash (each node collects its
 * own), so whoever passes a block on could hang anything on it; this is what a node keeps
 * and passes on. For a commit that checkCommit accepted.
 */
function cleanCommit(vs, chainId, height, hash, commit) {
  const sigs = [];
  const seen = new Set();
  for (const e of commit.sigs) {
    if (!e || typeof e !== 'object') continue;
    const { v, s } = e;
    if (typeof v !== 'string' || typeof s !== 'string' || seen.has(v) || !vs.stakes.has(v)) continue;
    if (!verifyVote(vs.pubkeys.get(v), chainId, precommitOf(commit, height, hash, v, s))) continue;
    seen.add(v);
    sigs.push({ v, s });
  }
  return { round: commit.round, sigs };
}
/**
 * Whether a commit is in that form already: {round, sigs} and nothing else, every entry
 * {v, s} and nothing else, a valid precommit of a validator not listed before. With
 * "strict-blocks" on, the previous block's commit inside a block (which the block's hash
 * does cover, and its proposer chooses) must be.
 */
function commitIsClean(vs, chainId, height, hash, commit) {
  if (!commit || typeof commit !== 'object' || Object.keys(commit).length !== 2) return false;
  if (!Number.isInteger(commit.round) || !Array.isArray(commit.sigs)) return false;
  const seen = new Set();
  for (const e of commit.sigs) {
    if (!e || typeof e !== 'object' || Object.keys(e).length !== 2) return false;
    const { v, s } = e;
    if (typeof v !== 'string' || typeof s !== 'string' || seen.has(v) || !vs.stakes.has(v)) return false;
    if (!verifyVote(vs.pubkeys.get(v), chainId, precommitOf(commit, height, hash, v, s))) return false;
    seen.add(v);
  }
  return true;
}

const { State, valHashOf, valSetFromList, verifyStateProof, verifyAbsence } = require('./state'); // the ledger's state and its Merkle tree

/* ------------------------------------------------------------------ txs */
function validateUrl(u) {
  try {
    const x = new URL(u);
    return (x.protocol === 'https:' || x.protocol === 'http:') && u.length <= 200 && !x.username && !x.password;
  } catch (_) {
    return false;
  }
}

/**
 * Proof that a validator signed two different blocks for one slot.
 *
 * wait: null under the first rule (the slot may lie 10,000 blocks back, whatever the
 * validator has at stake by now). With the "unstake-wait" rule, the blocks that unstaked
 * coins wait: the slot may lie one block less than that back (as long as the coins that
 * stood behind the votes are sure to be there still), its height and round must be whole
 * numbers as in every real vote, and proof that would find nothing to act on is refused,
 * so that each one a block takes has cost somebody a stake.
 */
function checkEvidence(state, chainId, ev, height, wait = null) {
  const { a, b } = ev || {};
  if (!a || !b) throw new Error('evidence needs two votes');
  if (a.validator !== b.validator || a.height !== b.height || a.round !== b.round || a.type !== b.type)
    throw new Error('votes are not for the same slot');
  if (!VOTE_TYPES.includes(a.type)) throw new Error('bad vote type');
  if ((a.hash || null) === (b.hash || null)) throw new Error('votes agree; no double-sign');
  const whole = (x) => Number.isSafeInteger(x) && x >= 0;
  if (wait !== null && !(typeof a.validator === 'string' && whole(a.height) && whole(a.round)))
    throw new Error('bad vote in evidence');
  // (one block less than the wait: coins that left the stake in the block of the offence, at
  // height H, are released at the start of block H + wait; the last block that takes proof
  // of it is H + wait - 1)
  const maxAge = wait === null ? PARAMS.EVIDENCE_MAX_AGE : wait - 1;
  if (!(a.height <= height && a.height >= height - maxAge)) throw new Error('evidence too old');
  const pub = state.pubkeys.get(a.validator);
  if (!verifyVote(pub, chainId, a) || !verifyVote(pub, chainId, b)) throw new Error('evidence signature invalid');
  const key = `${a.validator}:${a.height}:${a.round}:${a.type}`;
  if (state.slashed.has(key) || state.proven.has(key)) throw new Error('already slashed for this');
  if (wait !== null && !state.answerable(a.validator, a.height))
    throw new Error('nothing at stake behind these votes: the penalty has been paid, or the coins left before them');
  return { offender: a.validator, key };
}

/**
 * A pay-ledger epoch this state may change in place. A copy made by State.clone() shares
 * the epoch's client and receipt lists with the state it was copied from; they are copied
 * here, once, before the first change. States not made by clone() own everything.
 */
function serviceEpochForWrite(state, ep) {
  const key = String(ep);
  let L = state.service[key];
  if (!L) {
    L = state.service[key] = { pool: 0, clients: {}, sids: {} };
    if (state._svcOwn) state._svcOwn.add(key);
    return L;
  }
  if (state._svcOwn && !state._svcOwn.has(key)) {
    const clients = {};
    for (const c of Object.keys(L.clients)) clients[c] = L.clients[c].slice();
    L.clients = clients;
    L.sids = { ...L.sids };
    state._svcOwn.add(key);
  }
  return L;
}

/**
 * Pay the webhost pool of period `ep` out at height h. each(fn) calls fn(customer, webhosts)
 * for every customer counted in the period. Every eligible customer is worth one equal
 * share of the pool, split across the webhosts it counts for; what is left (nobody
 * counted, rounding) goes back to the reserve. Adds to `payouts` what each webhost got.
 */
function payOutPool(s, P, h, ep, pool, each, payouts) {
  // with "pay-holders" on, a customer counts only if its wallet still holds the minimum
  // now: at claim time the same coins could be moved from wallet to wallet and counted
  // for each, but they can't be in two wallets in this one block
  const minBal = U.isOn(s.upgrades, 'pay-holders', h) ? Math.round(P.receiptMinBalanceUmb * DECIMALS) : 0;
  // (in any order: every customer is worth the same, and what a webhost gets is a sum)
  const lists = [];
  each((c, hosts) => {
    if (!minBal || s.bal(c) + s.stake(c) >= minBal) lists.push(hosts);
  });
  let paid = 0;
  if (lists.length) {
    const perClient = Math.floor(pool / lists.length);
    const byHost = new Map(); // webhost -> [amount, customers]
    for (const hosts of lists) {
      const share = Math.floor(perClient / hosts.length);
      for (const host of hosts) {
        const e = byHost.get(host);
        if (e) {
          e[0] += share;
          e[1]++;
        } else byHost.set(host, [share, 1]);
      }
    }
    for (const host of [...byHost.keys()].sort()) {
      const [amt, customers] = byHost.get(host);
      s.add(host, amt);
      paid += amt;
      payouts.push({ epoch: ep, host, amount: amt, customers });
    }
  }
  s.add(RESERVE_ADDRESS, pool - paid); // unclaimed pool and rounding dust go back to the reserve
}

const WG_KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/; // 32-byte base64 WireGuard public key

/**
 * allowPruned: the transaction comes from a finalized block whose commit has already been
 * checked, and its signature may have been removed to save space (see storage/blockstore).
 * Never set for new proposals or the mempool.
 */
/*
 * A transfer may carry data: up to MAX_TX_DATA_BYTES of it as before, or, once "memos" is
 * on, an encrypted note as exactly {memo: base64} up to MAX_TX_DATA_BYTES + MEMO_ROOM
 * (an ML-KEM-768 ciphertext alone is 1,088 bytes; see core/memo.js).
 */
const MEMO_ROOM = 1024;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
/** For a transfer whose data is longer than MAX_TX_DATA_BYTES (applyTx has measured it). */
function checkTransferData(d, state, height) {
  if (!U.isOn(state.upgrades, 'memos', height)) throw new Error('tx data too large');
  const keys = d && typeof d === 'object' && !Array.isArray(d) ? Object.keys(d) : [];
  if (keys.length !== 1 || keys[0] !== 'memo' || typeof d.memo !== 'string' || !B64_RE.test(d.memo))
    throw new Error('a payment note this long must be an encrypted memo ({memo: base64})');
}

// A transaction's size for the block limit: its binary size, the bytes that actually travel
// between nodes (txcodec), or its JSON size if it has no binary form (older formats).
const TX_SIZE = new WeakMap();
const txBytes = (tx) => {
  let n = TX_SIZE.get(tx);
  if (n === undefined) {
    const b = encodeTx(tx);
    // (a claim counts by the form its receipts take as JSON, whichever form this node writes: core/txcodec.js)
    n = b ? roomBytes(tx, b) : JSON.stringify(tx).length;
    TX_SIZE.set(tx, n);
  }
  return n;
};

/**
 * The least fee for the room a transaction takes of a block ("fee-by-size"): MIN_FEE for
 * every started FEE_BYTES of txBytes. (A private payment has a fee of its own, by the work
 * its proof takes to check: core/shielded.js.)
 */
const sizeFee = (tx) => (tx.type === 'shielded' ? 0 : PARAMS.MIN_FEE * Math.ceil(txBytes(tx) / PARAMS.FEE_BYTES));

function applyTx(state, tx, height, chainId, P = DEFAULT_PARAMS, allowPruned = false) {
  // Every check comes before any change to `state`: a tx that throws leaves it untouched.
  const id = txId(tx);
  if (tx.id && tx.id !== id) throw new Error('tx id mismatch');
  if (tx.v !== undefined && tx.v !== TX_VERSION) throw new Error('unknown tx version');
  const v2 = tx.v === TX_VERSION;
  const pruned = tx.sig === undefined && allowPruned;
  if ((!pruned && typeof tx.sig !== 'string') || (!v2 && typeof tx.pubKey !== 'string')) throw new Error('unsigned tx');
  if (tx.chainId !== chainId) throw new Error('tx for another chain');
  if (!txFieldsOk(tx) && U.isOn(state.upgrades, 'strict-blocks', height)) throw new Error(NO_EXTRAS);
  // Checks that depend only on the transaction's own content run once per content: the
  // record is tied to its ID, which changes if any field does (signatures aside, and
  // those are checked separately below).
  let fixed = TX_STATIC.get(tx);
  if (!fixed || fixed.id !== id) {
    if (!ADDR_RE.test(tx.from)) throw new Error('bad sender');
    // room for post-quantum keys and signatures carried in data: a webhost's ML-KEM key is
    // 2,368 hex characters, an ML-DSA signature 6,618
    const extra =
      tx.type === 'evidence'
        ? 16384
        : tx.type === 'service_claim'
          ? 320 * 1024
          : tx.type === 'register_webhost'
            ? 4096
            : tx.type === 'multi_transfer'
              ? 48 * 1024
              : tx.type === 'transfer'
                ? MEMO_ROOM // only with "memos" on, and only as {memo}: checked below
                : tx.type === 'shielded'
                  ? SH.DATA_ROOM // a proof and two encrypted notes (core/shielded.js checks their exact sizes)
                  : 0;
    const dataLen = tx.data === undefined ? 0 : JSON.stringify(tx.data).length;
    if (dataLen > PARAMS.MAX_TX_DATA_BYTES + extra) throw new Error('tx data too large');
    if (tx.type === 'transfer' && !ADDR_RE.test(tx.to)) throw new Error('bad recipient');
    fixed = { id, dataLen }; // (the length is kept: a payment with a note is checked for it on every pass)
    TX_STATIC.set(tx, fixed);
  }
  if (tx.type === 'transfer' && fixed.dataLen > PARAMS.MAX_TX_DATA_BYTES) checkTransferData(tx.data, state, height);
  if (tx.nonce !== state.nonce(tx.from) + 1) throw new Error(`bad nonce (expected ${state.nonce(tx.from) + 1})`);
  let pub; // the sender's key, as bytes
  if (tx.pubKey !== undefined)
    pub = ownKey(tx, v2); // checked once per tx object
  else {
    pub = state.pubkeys.bytes(tx.from);
    if (!pub) throw new Error('the first transaction from an address must include its public key');
  }
  if (!pruned) {
    const ok = TX_SIG_OK.get(tx);
    if (!(ok && ok.id === id && ok.sig === tx.sig && samePub(ok.pub, pub))) {
      // decode only when the signature really has to be checked
      if (!verifySig(pub, C.fromHex(id), decodeBin(tx.sig, v2))) throw new Error('bad signature');
      TX_SIG_OK.set(tx, { id, sig: tx.sig, pub }); // same contents, signature and key: skip next time
    }
  }
  if (!Number.isSafeInteger(tx.fee) || tx.fee < PARAMS.MIN_FEE) throw new Error('fee too low');
  if (tx.type !== 'shielded' && U.isOn(state.upgrades, 'fee-by-size', height)) {
    const need = sizeFee(tx);
    if (tx.fee < need)
      throw new Error(`fee too low for its size: ${txBytes(tx)} bytes of a block pay at least ${need / DECIMALS} UMB`);
  }
  const amt = tx.amount || 0;
  if (!Number.isSafeInteger(amt) || amt < 0) throw new Error('bad amount');
  // a private payment pays its fee out of the notes it spends, not from the sender's balance
  // (and a hash lock's recipient may pay a claim's fee out of what the claim pays: core/htlc.js)
  if (
    tx.type !== 'shielded' &&
    state.bal(tx.from) < tx.fee &&
    !(tx.type === 'htlc_claim' && state.bal(tx.from) + HL.claimPays(state, tx, height) >= tx.fee)
  )
    throw new Error('insufficient balance for fee');

  switch (tx.type) {
    case 'transfer': // its recipient address was checked with the content-only checks above
      if (amt <= 0 || state.bal(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
      if (state.bal(tx.from) - amt - tx.fee < state.locked(tx.from, height))
        throw new Error(
          `amount exceeds unlocked balance (${state.locked(tx.from, height) / DECIMALS} UMB still vesting)`,
        );
      state.add(tx.from, -amt);
      state.add(tx.to, amt);
      break;
    case 'multi_transfer': {
      // a batch payment: one signature for up to MAX_BATCH_OUTPUTS recipients (signatures are
      // ~95% of a transfer's bytes and most of its checking cost, so this is where they are
      // shared); every check comes before any change, as everywhere in applyTx
      const d = tx.data;
      const outs = d && d.outputs;
      if (!d || typeof d !== 'object' || Object.keys(d).length !== 1 || !Array.isArray(outs))
        throw new Error('a batch payment needs data.outputs: [[address, amount], ...]');
      if (outs.length < 2 || outs.length > PARAMS.MAX_BATCH_OUTPUTS)
        throw new Error(`a batch payment has 2 to ${PARAMS.MAX_BATCH_OUTPUTS} recipients`);
      if (amt !== 0) throw new Error('a batch payment carries its amounts in its outputs');
      const minFee = PARAMS.MIN_FEE * Math.ceil(outs.length / PARAMS.BATCH_OUTPUTS_PER_FEE);
      if (tx.fee < minFee)
        throw new Error(`fee too low for ${outs.length} recipients (at least ${minFee / DECIMALS} UMB)`);
      const seen = new Set();
      let total = 0;
      for (const o of outs) {
        if (
          !Array.isArray(o) ||
          o.length !== 2 ||
          typeof o[0] !== 'string' ||
          !ADDR_RE.test(o[0]) ||
          !Number.isSafeInteger(o[1]) ||
          o[1] <= 0
        )
          throw new Error('bad batch output (each is [address, amount > 0])');
        if (seen.has(o[0])) throw new Error('the same recipient twice in one batch');
        seen.add(o[0]);
        total += o[1];
      }
      if (!Number.isSafeInteger(total) || state.bal(tx.from) < total + tx.fee) throw new Error('insufficient balance');
      if (state.bal(tx.from) - total - tx.fee < state.locked(tx.from, height))
        throw new Error(
          `amount exceeds unlocked balance (${state.locked(tx.from, height) / DECIMALS} UMB still vesting)`,
        );
      state.add(tx.from, -total);
      for (const [to, a] of outs) state.add(to, a);
      break;
    }
    case 'stake':
      if (amt <= 0 || state.bal(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
      state.add(tx.from, -amt);
      state.setStake(tx.from, state.stake(tx.from) + amt);
      break;
    case 'unstake': {
      if (amt <= 0 || state.stake(tx.from) < amt) throw new Error('not enough staked');
      // With the "unstake-wait" rule the coins wait unbondingBlocks (21 days), and for as
      // long a penalty for signing twice can still reach them (the 'evidence' case below).
      const wait = U.isOn(state.upgrades, 'unstake-wait', height) ? P.unbondingBlocks : null;
      // (a second unstake in the same block joins the first: it takes no place of its own)
      if (
        wait !== null &&
        state.unbondsOf(tx.from).length >= PARAMS.MAX_UNSTAKES_WAITING &&
        !state.unbondJoins(tx.from, height + wait, height)
      )
        throw new Error(
          `${PARAMS.MAX_UNSTAKES_WAITING} unstakes of this address are waiting already: the next can follow when one of them has been released`,
        );
      state.setStake(tx.from, state.stake(tx.from) - amt);
      if (wait === null)
        state.unbonding.push({ address: tx.from, amount: amt, release: height + PARAMS.UNBONDING_BLOCKS });
      else state.unbond(tx.from, amt, height + wait, height);
      if (state.stake(tx.from) < webhostStakeAt(state, height)) state.webhosts.delete(tx.from);
      break;
    }
    case 'register_webhost': {
      if (state.stake(tx.from) < webhostStakeAt(state, height))
        throw new Error(
          `webhost requires ${(webhostStakeAt(state, height) / DECIMALS).toLocaleString('en-US')} UMB staked`,
        );
      const d = tx.data || {};
      if (typeof d.endpoint !== 'string' || d.endpoint.length > 100) throw new Error('bad endpoint');
      if (typeof d.kemPub !== 'string' || !HEX_RE.test(d.kemPub)) throw new Error('bad KEM key');
      const w = { endpoint: d.endpoint, kemPub: d.kemPub, since: height };
      if (d.wg !== undefined) {
        if (
          !d.wg ||
          typeof d.wg.port !== 'number' ||
          !Number.isInteger(d.wg.port) ||
          d.wg.port < 1 ||
          d.wg.port > 65535
        )
          throw new Error('bad WireGuard port');
        w.wg = { port: d.wg.port };
      }
      state.webhosts.set(tx.from, w);
      break;
    }
    case 'register_site': {
      if (!state.webhosts.has(tx.from)) throw new Error('only registered webhosts may list sites');
      const url = tx.data && tx.data.url;
      if (!validateUrl(url)) throw new Error('bad url');
      if (state.sites.size >= PARAMS.MAX_SITES) throw new Error('site registry full');
      state.sites.set(url, { addedBy: tx.from, height });
      break;
    }
    case 'evidence': {
      // With the "unstake-wait" rule, the penalty takes its share of the offender's stake
      // and of every amount that left the stake at the height of the offence or later: the
      // coins that stood behind the two signatures, wherever they are by now. (Before, it
      // took its share of the stake as it was when the proof arrived: a validator that
      // unstaked in time lost nothing.) What left the stake before the offence did not
      // stand behind it, and no coin pays twice: several proofs of one incident are usual
      // (a prevote and a precommit, a second round), and the first one settles it.
      const wait = U.isOn(state.upgrades, 'unstake-wait', height) ? P.unbondingBlocks : null;
      const { offender, key } = checkEvidence(state, chainId, tx.data, height, wait);
      let penalty = Math.floor((state.stake(offender) * PARAMS.SLASH_PERCENT) / 100);
      state.setStake(offender, state.stake(offender) - penalty);
      if (wait !== null) penalty += state.cutUnbonds(offender, tx.data.a.height, PARAMS.SLASH_PERCENT);
      state.add(RESERVE_ADDRESS, penalty);
      state.eject(offender, height, wait); // (after the cut: what is left of the stake has paid)
      state.jailed.delete(offender);
      // (remembered, so that the same two votes cannot be used against coins staked later)
      if (wait === null) state.slashed.add(key);
      else state.proven.set(key, 1);
      break;
    }
    case 'service_claim': {
      if (!state.webhosts.has(tx.from)) throw new Error('only registered webhosts can claim service');
      const rs = tx.data && tx.data.receipts;
      if (!Array.isArray(rs) || !rs.length || rs.length > P.maxReceiptsPerClaim)
        throw new Error(`claim 1 to ${P.maxReceiptsPerClaim} receipts`);
      const cur = epochOf(height, P);
      const minBal = Math.round(P.receiptMinBalanceUmb * DECIMALS);
      // With the "pay-leaves" rule a customer counts once for a webhost in a period, and a
      // receipt that would count it again is refused, whatever its number. Before, every
      // receipt with a number of its own was taken and its number kept: a customer signs one
      // for every tunnel (every 45 seconds), each is 10 KB of block for nothing, and a webhost
      // with one customer wallet of its own could fill every block with them for the fee of a
      // few hundred payments. With the rule, each receipt in a block is a customer more.
      const leaves = U.isOn(state.upgrades, 'pay-leaves', height);
      const knownPub = leaves ? (a) => state.pubkeys.bytes(a) : null;
      const inClaim = new Set();
      for (const r of rs) {
        // check everything first...
        if (!verifyReceipt(r, chainId, knownPub)) throw new Error('invalid receipt signature');
        if (r.host !== tx.from) throw new Error('receipt is for another webhost');
        if (!(r.epoch === cur || (r.epoch === cur - 1 && height % P.serviceEpoch < P.serviceGrace)))
          throw new Error('receipt epoch is closed');
        if (state.bal(r.client) + state.stake(r.client) < minBal)
          throw new Error(`customer wallet holds less than ${P.receiptMinBalanceUmb} UMB`);
        if (leaves) {
          const hosts = state.payHosts(r.epoch, r.client);
          const pair = r.epoch + ':' + r.client; // (every receipt of a claim is for the webhost that sends it)
          if (hosts.includes(r.host) || inClaim.has(pair))
            throw new Error('receipt already claimed: this customer counts for this webhost in that period');
          if (hosts.length >= PARAMS.MAX_HOSTS_PER_CUSTOMER)
            throw new Error(
              `this customer counts for ${PARAMS.MAX_HOSTS_PER_CUSTOMER} webhosts in that period already`,
            );
          inClaim.add(pair);
          continue;
        }
        const seen = state.service[r.epoch];
        if ((seen && seen.sids[r.sid]) || inClaim.has(r.epoch + ':' + r.sid))
          throw new Error('receipt already claimed');
        inClaim.add(r.epoch + ':' + r.sid);
      }
      for (const r of rs) {
        // ...then record
        if (leaves) {
          state.payAdd(r.epoch, r.client, r.host);
          continue;
        }
        const L = serviceEpochForWrite(state, r.epoch);
        L.sids[r.sid] = 1;
        const hosts = L.clients[r.client] || (L.clients[r.client] = []);
        if (!hosts.includes(r.host)) hosts.push(r.host);
      }
      break;
    }
    case 'shared_create':
    case 'shared_propose':
    case 'shared_approve':
    case 'shared_cancel':
      if (!U.isOn(state.upgrades, 'shared-accounts', height))
        throw new Error('shared accounts are not switched on for this network yet');
      applyShared(state, tx, height, (a) => state.bal(a) - state.locked(a, height));
      break;
    case 'htlc_lock':
    case 'htlc_claim':
    case 'htlc_refund':
      if (!U.isOn(state.upgrades, 'hash-locks', height))
        throw new Error('hash locks are not switched on for this network yet');
      HL.applyHtlc(state, tx, height, (a) => state.bal(a) - state.locked(a, height));
      break;
    case 'shielded': {
      if (!U.isOn(state.upgrades, 'shielded', height))
        throw new Error('private payments are not switched on for this network yet');
      const oneTime = SH.applyShielded(
        state,
        tx,
        id,
        height,
        chainId,
        (a) => state.bal(a) - state.locked(a, height),
        allowPruned,
      );
      // a sender made for this one payment leaves no account behind: the notes it spent can
      // never be spent again, so the transaction can't be replayed without a nonce either
      if (!oneTime) {
        state.nonces.set(tx.from, tx.nonce);
        if (!state.pubkeys.has(tx.from)) state.pubkeys.set(tx.from, pub);
      }
      return tx.fee;
    }
    case 'unjail': {
      const until = state.jailed.get(tx.from);
      if (until === undefined) throw new Error('not jailed');
      if (height < until) throw new Error(`still jailed until block ${until}`);
      state.jailed.delete(tx.from);
      break;
    }
    default:
      throw new Error('unknown tx type');
  }
  state.add(tx.from, -tx.fee);
  state.nonces.set(tx.from, tx.nonce);
  if (!state.pubkeys.has(tx.from)) state.pubkeys.set(tx.from, pub);
  return tx.fee;
}

/**
 * Sign a transaction. Pass `withPubKey: false` once the chain already knows the
 * sender's key (any earlier transaction from the address has been included); the
 * default includes it, which is always accepted.
 */
function signTx(unsigned, keypair, chainId, { withPubKey = true } = {}) {
  const tx = {
    ...unsigned,
    v: TX_VERSION,
    chainId,
    from: keypair.address,
    timestamp: unsigned.timestamp || Date.now(),
  };
  if (withPubKey) tx.pubKey = toB64(keypair.publicKey);
  const id = txId(tx);
  tx.sig = toB64(C.provider().dsa.sign(keypair.secretKey, C.fromHex(id)));
  tx.id = id;
  return tx;
}
/**
 * A transaction's weight towards the block limit: one per payment it makes (a batch payment
 * counts once per recipient). A private payment weighs nothing here: a block has separate
 * room for those, counted by the size of their proofs (shieldedUnits), so neither kind of
 * payment can take the other's place however full its own side is.
 */
const txWeight = (tx) =>
  tx && tx.type === 'multi_transfer' && tx.data && Array.isArray(tx.data.outputs)
    ? Math.max(1, tx.data.outputs.length)
    : tx && tx.type === 'shielded'
      ? 0
      : 1;
/**
 * What a transaction takes of a block's room for private payments: nothing unless it is
 * one, then by the notes it can spend and the form of its proof (core/shielded.js unitsOf;
 * a malformed one counts as a two-note payment of the first form; the chain refuses it for
 * its own reason).
 */
const shieldedUnits = (tx) => SH.unitsOfTx(tx);

/**
 * Sign a transaction with the least fee it needs, or with unsigned.fee if that is more.
 * The fee is the one "fee-by-size" asks for whether or not that rule is in force yet: a
 * transaction made around the block where it switches on is good on both sides of it, and
 * paying for size early costs only a webhost's claim a few thousandths of a UMB (every
 * ordinary payment is under 8 KB). A signature has a fixed length and the fee a fixed
 * width, so the size does not change when the fee does.
 */
function signTxWithFee(unsigned, keypair, chainId, opts) {
  const base = { ...unsigned, timestamp: unsigned.timestamp || Date.now() };
  let tx = signTx({ ...base, fee: unsigned.fee ?? PARAMS.MIN_FEE }, keypair, chainId, opts);
  for (let i = 0; i < 3 && tx.fee < sizeFee(tx); i++)
    tx = signTx({ ...base, fee: sizeFee(tx) }, keypair, chainId, opts);
  return tx;
}

/**
 * Block building: the mempool as one queue per sender (nonce order), in a binary heap keyed
 * by each queue's next transaction: higher fee first, then the lower nonce (equal fees go
 * nonce level by nonce level across senders, as before), then the sender seen first.
 */
class SenderHeap {
  static of(txs) {
    const by = new Map();
    let seq = 0;
    let shielded = 0;
    for (const tx of txs) {
      let e = by.get(tx.from);
      if (!e) by.set(tx.from, (e = { q: [], i: 0, seq: seq++ }));
      e.q.push(tx);
      if (tx.type === 'shielded') shielded++;
    }
    const h = new SenderHeap();
    h.shielded = shielded; // private payments among them (they have their own room in a block)
    for (const e of by.values()) {
      if (e.q.length > 1) e.q.sort((a, b) => a.nonce - b.nonce || b.fee - a.fee);
      h.a.push(e);
    }
    for (let i = (h.a.length >> 1) - 1; i >= 0; i--) h._down(i);
    return h;
  }
  constructor() {
    this.a = [];
  }
  get size() {
    return this.a.length;
  }
  top() {
    return this.a[0];
  }
  /** The top queue's next transaction changed. */
  changedTop() {
    this._down(0);
  }
  pop() {
    const last = this.a.pop();
    if (this.a.length) {
      this.a[0] = last;
      this._down(0);
    }
  }
  static better(a, b) {
    const x = a.q[a.i];
    const y = b.q[b.i];
    return x.fee > y.fee || (x.fee === y.fee && (x.nonce < y.nonce || (x.nonce === y.nonce && a.seq < b.seq)));
  }
  _down(i) {
    const a = this.a;
    const n = a.length;
    for (;;) {
      const l = 2 * i + 1;
      let m = i;
      if (l < n && SenderHeap.better(a[l], a[m])) m = l;
      if (l + 1 < n && SenderHeap.better(a[l + 1], a[m])) m = l + 1;
      if (m === i) return;
      const t = a[i];
      a[i] = a[m];
      a[m] = t;
      i = m;
    }
  }
}

/* ------------------------------------------------------------------ PoS */
/** The proposer turns after a recovery point: started over, over the validators with nobody jailed. */
function recoveryRot(state) {
  if (!state._recRot) state._recRot = R.advance(null, state.validators());
  return state._recRot;
}
function selectProposer(state, prevHash, height, round = 0) {
  // at a recovery point (core/recovery.js): the turns start over, over the whole set
  if (state.recover && state.rot) return R.proposerAt(recoveryRot(state), round);
  // "proposer-rotation" on: turns by stake, from the state alone (core/rotation.js)
  if (state.rot) return R.proposerAt(state.rot, round);
  // Before it: a draw seeded with the previous block's hash. The proposer of that block
  // chooses its timestamp, and so the hash, and can keep drawing itself; kept only so that
  // chains that began under this rule stay valid until they switch.
  const vals = state.validators();
  if (!vals.length) return null;
  const total = state.stakeTotalBig ? state.stakeTotalBig() : vals.reduce((t, [, s]) => t + BigInt(s), 0n);
  let r = BigInt('0x' + C.hashHex(`${prevHash}:${height}:${round}`)) % total;
  for (const [addr, s] of vals) {
    if (r < BigInt(s)) return addr;
    r -= BigInt(s);
  }
  return vals[vals.length - 1][0];
}
const isQuorum = (part, total) => part * 3 > total * 2;

/* ------------------------------------------------------------------ storage */
/** In-memory block store (tests, light use). The file-backed one is src/storage/blockstore.js. */
class MemoryStore {
  constructor() {
    this.blocks = [];
  }
  count() {
    return this.blocks.length;
  }
  get(h) {
    return this.blocks[h] || null;
  }
  getHeader(h) {
    const b = this.blocks[h];
    return b ? headerWithCount(b) : null;
  }
  getRaw(h) {
    const b = this.blocks[h];
    return b ? require('../storage/blockcodec').blockRecord(b) : null;
  }
  append(b) {
    if (b.height !== this.blocks.length) throw new Error('store out of order');
    this.blocks.push(b);
  }
}
/** A block without its transactions, with txCount (cheap to keep and to send). */
function headerWithCount(b) {
  const { txs, ...rest } = b;
  rest._txn = Array.isArray(txs) ? txs.length : rest.txCount || 0; // local only: headerOf() strips it, so hashes never change
  return rest;
}

/* ------------------------------------------------------------------ chain */
class Chain {
  /**
   * store    : block store; if empty, genesis is written into it
   * snapshot : optional {state, prevVals, height} to resume from instead of genesis
   */
  constructor(genesis, { store = new MemoryStore(), snapshot = null } = {}) {
    this.genesis = genesis;
    this.chainId = genesis.chainId;
    this.params = { ...DEFAULT_LIVENESS, ...U.DEFAULTS, ...(genesis.params || {}) };
    const P = this.params;
    U.checkParams(P);
    this.noSignal = new Set(); // features this validator leaves out of its blocks' signal (setSignal)
    this.alsoSignal = new Set(); // experimental features its operator asked it to signal for
    // An operator's stop for private payments: this validator leaves them out of its own
    // blocks and does not vote for a new block that has any (consensus/tendermint.js). It
    // changes no rule: blocks that the network has decided are followed as ever. With a third
    // of the stake paused, no private payment gets into a block, in or out of the pool.
    this.pausePrivate = false;
    if (!Number.isInteger(P.stakingRewardPercent) || P.stakingRewardPercent < 0 || P.stakingRewardPercent > 100)
      throw new Error('stakingRewardPercent must be a whole number 0-100');
    // (21 days is 453,600 blocks at one every 4 s; tests use less. Under 10 there would be
    // no time to get proof of a double signature into a block.)
    if (!Number.isInteger(P.unbondingBlocks) || P.unbondingBlocks < 10 || P.unbondingBlocks > 10_000_000)
      throw new Error('unbondingBlocks must be a whole number 10-10,000,000');
    if (
      !Number.isInteger(P.serviceEpoch) ||
      P.serviceEpoch < 2 ||
      !Number.isInteger(P.serviceGrace) ||
      P.serviceGrace < 0 ||
      P.serviceGrace >= P.serviceEpoch
    )
      throw new Error('bad service epoch settings');
    if (
      !Number.isInteger(P.livenessWindow) ||
      P.livenessWindow < 2 ||
      !(P.receiptMinBalanceUmb >= 0) ||
      !(P.maxReceiptsPerClaim >= 1 && P.maxReceiptsPerClaim <= 50)
    )
      throw new Error('bad network params');
    if (P.stateTree !== undefined && P.stateTree !== 1 && P.stateTree !== 2)
      throw new Error('stateTree must be 1 or 2');
    // How many buckets the state tree has (2^stateTreeBits): part of how every state root is
    // worked out, so it is the genesis's to say, once (core/state-tree.js).
    if (
      P.stateTreeBits !== undefined &&
      !(P.stateTree === 2 && Number.isInteger(P.stateTreeBits) && P.stateTreeBits >= 16 && P.stateTreeBits <= 24)
    )
      throw new Error('stateTreeBits must be 16 to 24, with stateTree 2');
    // Block capacity is a network rule (every validator must use the same), so it lives in
    // genesis. Defaults: 25,000 payments and 80 MB of transactions per block, so 5,000+
    // transactions a second fit with either signature set at 4 s blocks (about 23,600
    // ML-DSA-65 transfers or 25,000 ML-DSA-44 ones). At full load each validator then needs
    // about 20 MB/s in and out; bigger blocks raise that in proportion, so the bounds stop a
    // network from asking for the impossible.
    this.maxBlockTxBytes = P.maxBlockTxBytes ?? MAX_BLOCK_TX_BYTES;
    this.maxTxsPerBlock = P.maxTxsPerBlock ?? PARAMS.MAX_TXS_PER_BLOCK;
    if (
      !Number.isInteger(this.maxBlockTxBytes) ||
      this.maxBlockTxBytes < 1024 * 1024 ||
      this.maxBlockTxBytes > 128 * 1024 * 1024
    )
      throw new Error('maxBlockTxBytes must be 1-128 MB');
    if (!Number.isInteger(this.maxTxsPerBlock) || this.maxTxsPerBlock < 100 || this.maxTxsPerBlock > 50_000)
      throw new Error('maxTxsPerBlock must be 100-50,000');
    this.maxMempool = Math.max(PARAMS.MAX_MEMPOOL, 2 * this.maxTxsPerBlock); // room for two full blocks
    // Private payments have their own room in a block, counted in two-note payments: each of
    // those takes a validator about 0.08 s of one core to check, whatever else the block
    // holds, so they are limited by that work and take none of the room for ordinary
    // payments. 32 a block suits validators with four cores; see core/shielded.js. Smaller
    // payments take less of the room (a block holds four times as many payments that only
    // move coins in), larger ones more.
    this.maxShieldedPerBlock = P.maxShieldedPerBlock ?? SH.PER_BLOCK;
    // (at least 4, so that the largest private payment fits a block)
    if (!Number.isInteger(this.maxShieldedPerBlock) || this.maxShieldedPerBlock < 4 || this.maxShieldedPerBlock > 256)
      throw new Error('maxShieldedPerBlock must be 4-256');
    this.shieldedRoomBase = SH.UNIT * this.maxShieldedPerBlock; // (twice as much once "private-room" is on: the getters below)
    // The stake that makes a validator is the genesis's to say: who signs blocks follows from
    // it, so a network keeps it for good. A genesis that names none has 100,000 UMB (every
    // network made before 1.2.0); make-genesis writes 2,000 UMB from 1.2.0 on.
    this.minValidatorStake = P.minValidatorStake ?? PARAMS.MIN_VALIDATOR_STAKE;
    if (
      !Number.isInteger(this.minValidatorStake) ||
      this.minValidatorStake < DECIMALS ||
      this.minValidatorStake > PARAMS.BOOTSTRAP_TOTAL
    )
      throw new Error('minValidatorStake must be a whole number of micro-UMB from 1 UMB to 40,000,000 UMB');
    // ...and how many validators sign blocks at most: those with the largest stakes (none
    // named: no limit, as on every network made before 1.2.0; make-genesis writes 100)
    this.maxValidators = P.maxValidators ?? 0;
    if (
      P.maxValidators !== undefined &&
      !(Number.isInteger(P.maxValidators) && P.maxValidators >= 4 && P.maxValidators <= 1000)
    )
      throw new Error('maxValidators must be a whole number from 4 to 1,000');
    const treeV2 = P.stateTree === 2;
    const treeBits = P.stateTreeBits === undefined ? 16 : P.stateTreeBits;
    this.treeBits = treeBits;
    this.store = store;
    this.mempool = new Map();
    this.cache = new Map();
    this.prevVals = null;
    this.state = new State();
    this.state.treeV2 = treeV2;
    this.state.treeBits = treeBits;
    this.state.setValidatorRules(this.minValidatorStake, this.maxValidators);
    this._applyGenesis(genesis);
    if (store.count() === 0) store.append(genesis);
    else if (store.get(0).hash !== genesis.hash) throw new Error('stored chain belongs to a different genesis');
    // The committed state keeps its public keys in the block store's key log (2 KB less
    // memory per account): a store without one (tests, tools) leaves them in memory.
    const keyLog = typeof store.keyStore === 'function' ? store.keyStore() : null;
    if (snapshot) {
      this.state = State.fromJSON(snapshot.state, treeV2, treeBits, keyLog);
      this.state.setValidatorRules(this.minValidatorStake, this.maxValidators);
      this.prevVals = snapshot.prevVals ? valSetFromList(snapshot.prevVals) : null;
      const b = store.get(this.state.height);
      if (!b || b.hash !== this.state.lastHash) throw new Error('snapshot does not match stored blocks');
      if (!this.state.upgrades)
        this.state.upgrades = U.rebuild(P, this.state.height, (h) =>
          store.getHeader ? store.getHeader(h) : store.get(h),
        );
      if (this.state.root() !== b.stateRoot) throw new Error('snapshot state root mismatch');
    }
    if (keyLog && !this.state.pubkeys.store) this.state.pubkeys.attach(keyLog);
    if (treeV2) this.state.root(); // build the tree once; later blocks only update it
    this._tip = store.get(this.state.height);
    this._codec();
    this._markRecovery();
  }

  /** At a recovery point (core/recovery.js) the state says so: it changes who signs the next block. Not part of the state root. */
  _markRecovery() {
    if (Rec.pointAt(this.chainId, this.state.height, this.state.lastHash)) {
      this.state.recover = true;
      this.state._recRot = null;
    }
  }

  static buildGenesis({ chainId, timestamp, founder, founderPubKey, bootstrap, sites, params, founderLock }) {
    if (!bootstrap.length) throw new Error('need at least one genesis validator');
    const each = Math.floor(PARAMS.BOOTSTRAP_TOTAL / bootstrap.length);
    const g = {
      height: 0,
      chainId,
      timestamp,
      prevHash: '0'.repeat(64),
      founder,
      founderPubKey: founderPubKey || null,
      reserve: RESERVE_ADDRESS,
      bootstrap: bootstrap.map((b, i) => ({
        address: b.address,
        pubKey: b.pubKey,
        stake: b.stake || (i === 0 ? PARAMS.BOOTSTRAP_TOTAL - each * (bootstrap.length - 1) : each),
        webhost: b.webhost,
      })),
      // New networks use the incremental state tree; a genesis saved before it existed keeps the old one.
      sites,
      params: { stateTree: 2, ...(params || {}) },
      founderLock: founderLock || undefined,
      txs: [],
    };
    g.hash = blockHash(g);
    return g;
  }

  _applyGenesis(g) {
    const s = this.state;
    s.upgrades = U.initial(this.params);
    s.add(g.founder, PARAMS.FOUNDER_ALLOCATION);
    if (g.founderPubKey) {
      if (C.addressFromPub(C.fromHex(g.founderPubKey)) !== g.founder) throw new Error('founder key mismatch');
      s.pubkeys.set(g.founder, g.founderPubKey);
    }
    let staked = 0;
    for (const b of g.bootstrap) {
      if (C.addressFromPub(C.fromHex(b.pubKey)) !== b.address) throw new Error('bootstrap key mismatch');
      s.setStake(b.address, s.stake(b.address) + b.stake);
      s.pubkeys.set(b.address, b.pubKey);
      staked += b.stake;
      if (b.webhost) s.webhosts.set(b.address, { ...b.webhost, since: 0 });
    }
    if (staked !== PARAMS.BOOTSTRAP_TOTAL) throw new Error('bootstrap stake must total 40,000,000 UMB');
    if (g.founderLock) {
      const { amount, endHeight } = g.founderLock;
      if (
        !Number.isSafeInteger(amount) ||
        amount <= 0 ||
        amount > PARAMS.FOUNDER_ALLOCATION ||
        !Number.isSafeInteger(endHeight) ||
        endHeight < 1
      )
        throw new Error('bad founder lock');
      s.locks.set(g.founder, { amount, endHeight });
    }
    s.add(RESERVE_ADDRESS, PARAMS.TOTAL_SUPPLY - PARAMS.FOUNDER_ALLOCATION - staked);
    for (const url of g.sites) s.sites.set(url, { addedBy: 'genesis', height: 0 });
    if (s.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('genesis supply mismatch');
    if (blockHash(g) !== g.hash) throw new Error('genesis hash mismatch');
    if (U.isOn(s.upgrades, 'proposer-rotation', 0)) s.rot = R.advance(null, s.validators());
    s.height = 0;
    s.lastHash = g.hash;
  }

  get height() {
    return this.state.height;
  }
  /**
   * A precommit for the newest block that came in after its commit was cut (the moment
   * 2/3 of the stake had signed). Kept with the block so the next block's lastCommit, which
   * this node builds if it proposes next, lists it: a validator far from the others signs
   * every block, but its precommit always arrives after the near ones have made 2/3, and
   * downtime is counted from lastCommit. The caller has checked the signature; it is
   * checked again (with every other) when the next block is built, by cleanCommit.
   */
  addTipPrecommit(height, hash, round, v, s) {
    const t = this._tip;
    if (!t || t.height !== height || t.hash !== hash || !t.commit || t.commit.round !== round) return false;
    if (!Array.isArray(t.commit.sigs) || t.commit.sigs.some((e) => e && e.v === v)) return false;
    t.commit = { round: t.commit.round, sigs: [...t.commit.sigs, { v, s }] };
    return true;
  }
  get tip() {
    return this._tip;
  }
  getBlock(h) {
    return h === this.height ? this._tip : this.store.get(h);
  }
  /** A block without its transactions: reads only the header from disk. */
  getHeader(h) {
    if (h === this.height) {
      if (!this._tipHeader || this._tipHeader.hash !== this._tip.hash) this._tipHeader = headerWithCount(this._tip);
      return this._tipHeader;
    }
    return this.store.getHeader ? this.store.getHeader(h) : this.store.get(h) && headerWithCount(this.store.get(h));
  }
  /** One transaction of a stored block, without reading the whole block (when the store can). */
  getTx(h, i) {
    if (h === this.height) return this._tip.txs[i] || null;
    if (this.store.getTx) return this.store.getTx(h, i);
    const b = this.store.get(h);
    return (b && b.txs[i]) || null;
  }
  /** The stored form of a block (binary or JSON), for peers catching up. */
  getRaw(h) {
    return this.store.getRaw ? this.store.getRaw(h) : null;
  }
  recent(n) {
    const out = [];
    for (let h = this.height; h >= 0 && out.length < n; h--) out.push(this.getBlock(h));
    return out;
  }
  /**
   * The newest n headers, newest first. Fewer where the node doesn't have the blocks: one that
   * started from a checkpoint (state sync) has none below it, so the list stops at the first gap.
   */
  recentHeaders(n) {
    const out = [];
    for (let h = this.height; h >= 0 && out.length < n; h--) {
      const x = this.getHeader(h);
      if (!x) break;
      out.push(x);
    }
    return out;
  }
  expectedProposer(round = 0) {
    return selectProposer(this.state, this.state.lastHash, this.state.height + 1, round);
  }
  totalStake() {
    return this.state.valSet().total;
  }
  /** A validator's public key, hex. (From the validator set's own copy: the same text every time it is asked for.) */
  validatorPub(addr) {
    return this.state.valSet().pubkeys.get(addr) || this.state.pubkeys.get(addr);
  }

  /** Run a block against a copy of state. */
  _execute(block, base, allowPruned = false) {
    const s = this._beginBlock(block, base);
    let fees = 0;
    for (const tx of block.txs) fees += applyTx(s, tx, block.height, this.chainId, this.params, allowPruned);
    return this._finishBlock(block, s, fees);
  }

  /** A copy of `base` with the start-of-block effects applied (before any transaction). */
  _beginBlock(block, base) {
    const s = base.clone();
    const h = block.height;
    if (s.recover) {
      // the block after a recovery point (core/recovery.js): every jail and this window's
      // missed-block counts are cleared, and the proposer turns start over the whole set
      // (as they picked this block's proposer)
      const rot = s.rot ? recoveryRot(s) : null;
      s.jailed.clear();
      s.missed.clear();
      if (rot) s.rot = rot;
      s.recover = false;
      s._recRot = null;
    }
    if (U.activateDue(s.upgrades, h)) s._dirty.add('x:upgrades'); // locked-in features whose time has come
    s.unbonding = s.unbonding.filter((u) => {
      if (u.release <= h) {
        s.add(u.address, u.amount);
        return false;
      }
      return true;
    });
    s.releaseDue(h); // (the "unstake-wait" rule's own queue; the list above empties for good 30 blocks after it starts)
    // the block that switches "pay-leaves" on moves the pay ledger into leaves of its own, once
    if (U.isOn(s.upgrades, 'pay-leaves', h) && Object.keys(s.service).length) s.payAdopt();
    // downtime accounting from the (hash-committed) lastCommit. Only signatures that verify
    // count as signed: checkCommit skips entries that don't, so a proposer could otherwise
    // list a validator that never signed and spare it from downtime jailing. (The checks are
    // cached from validating the commit, so this costs a hash per signature.)
    if (block.lastCommit && this.prevVals) {
      const signed = checkCommit(this.prevVals, this.chainId, h - 1, base.lastHash, block.lastCommit);
      for (const a of this.prevVals.stakes.keys())
        if (!signed.has(a) && !s.jailed.has(a)) s.missed.set(a, (s.missed.get(a) || 0) + 1);
    }
    return s;
  }

  /** The end-of-block effects (rewards, payouts, downtime), after the transactions. */
  _finishBlock(block, s, fees) {
    const h = block.height;
    const P = this.params;
    const reward = Math.min(PARAMS.BLOCK_REWARD, s.bal(RESERVE_ADDRESS));
    const toStaking = Math.floor((reward * P.stakingRewardPercent) / 100);
    const toPool = reward - toStaking;
    s.add(RESERVE_ADDRESS, -reward);
    s.add(block.proposer, toStaking + fees);
    const payLeaves = U.isOn(s.upgrades, 'pay-leaves', h);
    if (toPool > 0) {
      const ep = epochOf(h, P);
      if (payLeaves) s.pools.addTo(String(ep), toPool);
      else {
        const L = s.service[ep] || serviceEpochForWrite(s, ep); // only its pool changes here: the epoch object is this copy's own
        L.pool += toPool;
      }
    }
    s.proposed.set(block.proposer, (s.proposed.get(block.proposer) || 0) + 1);
    // pay out the epoch that closed `serviceGrace` blocks ago
    const payouts = [];
    if (h >= P.serviceEpoch + P.serviceGrace && (h - P.serviceGrace) % P.serviceEpoch === 0) {
      const ep = (h - P.serviceGrace) / P.serviceEpoch - 1;
      if (payLeaves) {
        if (s.pools.has(String(ep)) || s.payCount(ep)) {
          payOutPool(s, P, h, ep, s.pools.get(String(ep)) || 0, (fn) => s.payEach(ep, fn), payouts);
          s.payClose(ep);
        }
      } else {
        const L = s.service[ep];
        if (L) {
          const each = (fn) => {
            for (const c of Object.keys(L.clients)) fn(c, L.clients[c]);
          };
          payOutPool(s, P, h, ep, L.pool, each, payouts);
          delete s.service[ep];
        }
      }
    }
    // (entries of periods that have been paid out go a few a block: see State.payClear)
    if (payLeaves) s.payClear(PARAMS.PAY_CLEAR_PER_BLOCK);
    const jailedNow = [];
    if (h % P.livenessWindow === 0) {
      const maxMissed = Math.floor((P.livenessWindow * (100 - P.minSignedPercent)) / 100);
      // After a recovery (core/recovery.js): one window's jailing never takes a third of the
      // signing stake out at once. That many validators missing together is a network
      // problem, not theirs, and jailing them all stops the chain: the rest can't make 2/3.
      let jailable = null;
      if (Rec.recoveredBefore(this.chainId, h)) {
        const vs = s.valSet();
        let out = 0;
        for (const [a, m] of s.missed)
          if (m > maxMissed && vs.stakes.has(a) && !s.jailed.has(a)) out += vs.stakes.get(a);
        if (out * 3 >= vs.total) jailable = new Set();
      }
      for (const [a, m] of s.missed) {
        if (jailable && !jailable.has(a)) continue;
        if (m > maxMissed && s.stake(a) > 0 && !s.jailed.has(a)) {
          const penalty = Math.floor((s.stake(a) * P.downtimeSlashBps) / 10_000);
          s.setStake(a, s.stake(a) - penalty);
          s.add(RESERVE_ADDRESS, penalty);
          s.jailed.set(a, h + P.jailBlocks);
          jailedNow.push({ address: a, missed: m, penalty });
        }
      }
      s.missed.clear();
    }
    U.countBlock(s.upgrades, block, P); // this block's upgrade signal; lock-ins at the end of a window
    SH.sealNotes(s); // notes made in this block can be spent from the next one
    // whose turn the next block is, from the validator set as this block leaves it
    if (U.isOn(s.upgrades, 'proposer-rotation', h)) s.rot = R.advance(s.rot, s.validators());
    s.height = h;
    s.lastHash = block.hash;
    return { state: s, reward, fees, jailedNow, payouts, toStaking, toPool };
  }

  /**
   * Build, execute and sign this validator's block in one pass: transactions are chosen
   * by applying them to the very state that becomes the block's result (start-of-block
   * effects first, exactly as validation runs them), so the block is never executed
   * again: not to finish it, not when this validator votes on it, not when it commits.
   */
  buildProposal(signer, round = 0, timestamp = Date.now()) {
    const height = this.height + 1;
    if (signer.address !== this.expectedProposer(round)) throw new Error("not this validator's turn");
    const txs = [];
    const block = {
      height,
      chainId: this.chainId,
      prevHash: this.state.lastHash,
      round,
      timestamp: Math.max(timestamp, this.tip.timestamp + 1),
      proposer: signer.address,
      proposerPub: C.toHex(signer.publicKey),
      // (in the exact form "strict-blocks" asks for, whatever an older release stored)
      lastCommit:
        height > 1
          ? this.prevVals
            ? cleanCommit(this.prevVals, this.chainId, height - 1, this.state.lastHash, this.tip.commit)
            : this.tip.commit
          : null,
      txRoot: '',
      txCount: 0,
      stateRoot: '',
      valHash: '',
      txs,
    };
    const signal = U.signalFor(this.state.upgrades, this.noSignal, this.alsoSignal); // upgrades this release is ready for
    if (signal) block.signal = signal;
    const s = this._beginBlock(block, this.state);
    // Highest fee first, each sender's transactions in nonce order: one queue per sender and a
    // heap of the queues by the fee of their next transaction (see SenderHeap). Linear in the
    // mempool: sorting it all and re-scanning what had to wait for an earlier nonce took one
    // pass per nonce level when fees rose with the nonce (100+ passes over 50,000 txs).
    // applyTx never half-applies, so a tx that doesn't fit leaves the state untouched.
    const heap = SenderHeap.of(this.mempool.values());
    let bytes = 0;
    let fees = 0;
    let weight = 0;
    let units = 0; // of the room for private payments
    const maxWeight = this.maxTxsPerBlock;
    const maxBytes = this.maxBlockTxBytes;
    const maxUnits = this.pausePrivate ? 0 : this.shieldedRoom;
    let privLeft = heap.shielded; // private payments not looked at yet
    // until the block is full: of ordinary payments, and of private ones if any are waiting
    while (heap.size && (weight < maxWeight || (privLeft > 0 && units < maxUnits))) {
      const e = heap.top();
      const tx = e.q[e.i];
      if (tx.type === 'shielded') privLeft--;
      if (tx.nonce === s.nonce(tx.from) + 1) {
        const n = txBytes(tx);
        const w = txWeight(tx);
        const u = shieldedUnits(tx);
        if (bytes + n <= maxBytes && weight + w <= maxWeight && units + u <= maxUnits) {
          try {
            fees += applyTx(s, tx, height, this.chainId, this.params);
            txs.push(tx);
            bytes += n;
            weight += w;
            units += u;
          } catch (_) {
            /* not valid now */
          }
        }
      }
      // this sender's next candidate: past anything now stale; it stays only if that one has
      // the nonce that comes next (a tx that didn't fit or failed blocks its later nonces)
      e.i++;
      const next = s.nonce(tx.from) + 1;
      while (e.i < e.q.length && e.q[e.i].nonce < next) e.i++;
      if (e.i < e.q.length && e.q[e.i].nonce === next) heap.changedTop();
      else heap.pop();
    }
    block.txRoot = txRootOf(txs);
    block.txCount = txs.length;
    const res = this._finishBlock(block, s, fees);
    if (res.state.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('supply invariant broken');
    block.stateRoot = res.state.root();
    block.valHash = res.state.valHash();
    block.hash = blockHash(block);
    res.state.lastHash = block.hash;
    block.sig = C.toHex(C.provider().dsa.sign(signer.secretKey, C.fromHex(block.hash)));
    this._rememberValid(block, res);
    return block;
  }

  /**
   * Results of blocks already executed on the current state, by hash. A block is usually
   * checked when it is proposed and again when it commits (as a copy with the commit
   * attached), so the second check reuses the first: same hash, same header fields, the
   * very same transaction objects, same base state.
   */
  _rememberValid(block, res) {
    if (!this._validated || this._validated.base !== this.state)
      this._validated = { base: this.state, byHash: new Map() };
    const m = this._validated.byHash;
    m.set(block.hash, { block, txs: block.txs, n: block.txs.length, res });
    if (m.size > 4) m.delete(m.keys().next().value);
  }
  _validResult(block) {
    const v = this._validated;
    if (!v || v.base !== this.state || !block || typeof block.hash !== 'string') return null;
    const e = v.byHash.get(block.hash);
    if (!e || e.txs !== block.txs || e.n !== block.txs.length) return null;
    for (const k in e.block) if (k !== 'commit' && k !== 'vals' && e.block[k] !== block[k]) return null;
    for (const k in block) if (k !== 'commit' && k !== 'vals' && !(k in e.block)) return null;
    return e.res;
  }

  /** Whether this validator's operator has it withhold its vote from this new block (see pausePrivate). */
  heldBack(block) {
    return this.pausePrivate && Array.isArray(block.txs) && block.txs.some((t) => t && t.type === 'shielded');
  }

  validateProposal(block, { now = Date.now(), checkClock = true, allowPruned = false } = {}) {
    const known = this._validResult(block);
    if (known) {
      if (checkClock && block.timestamp > now + PARAMS.MAX_CLOCK_DRIFT_MS) throw new Error('timestamp in the future');
      return known;
    }
    if (!block || block.height !== this.height + 1) throw new Error('non-sequential block');
    if (block.prevHash !== this.state.lastHash) throw new Error('prevHash mismatch');
    if (block.chainId !== this.chainId) throw new Error('wrong chain');
    if (!Number.isInteger(block.round) || block.round < 0) throw new Error('bad round');
    if (!Array.isArray(block.txs) || block.txs.length > this.maxBlockTxs) throw new Error('bad tx list');
    let size = 0;
    let weight = 0;
    let units = 0;
    for (const t of block.txs) {
      if (!t || typeof t !== 'object') throw new Error('bad tx list');
      size += txBytes(t);
      weight += txWeight(t);
      units += shieldedUnits(t);
    }
    if (size > this.maxBlockTxBytes) throw new Error('block too large'); // same measure the proposer used
    if (weight > this.maxTxsPerBlock) throw new Error('block has too many payments');
    if (units > this.shieldedRoom) throw new Error('block has too many private payments'); // (before any proof is looked at)
    if (blockHash(block) !== block.hash) throw new Error('block hash mismatch');
    if (txRootOf(block.txs) !== block.txRoot || block.txCount !== block.txs.length) throw new Error('txRoot mismatch');
    // (expectedProposer is null when nobody may propose: no validators, or a round past the last one)
    if (typeof block.proposer !== 'string' || block.proposer !== this.expectedProposer(block.round))
      throw new Error('wrong proposer for slot');
    const pub = C.fromHex(block.proposerPub);
    if (C.addressFromPub(pub) !== block.proposer) throw new Error('proposer key mismatch');
    if (!verifySig(pub, C.fromHex(block.hash), C.fromHex(block.sig))) throw new Error('bad block signature');
    if (block.timestamp <= this.tip.timestamp) throw new Error('timestamp not after parent');
    if (checkClock && block.timestamp > now + PARAMS.MAX_CLOCK_DRIFT_MS) throw new Error('timestamp in the future');
    // "strict-blocks": a block carries nothing that no rule reads. Its header is limited in
    // size, the previous block's commit in it lists valid precommits only, and (in applyTx)
    // its transactions have no fields of their own invention. All of it is covered by the
    // block's hash, so only the proposer could have put it there; every node would store it.
    const strict = U.isOn(this.state.upgrades, 'strict-blocks', block.height);
    if (strict) {
      const { lastCommit: _lc, ...head } = headerOf(block);
      if (canonical(head).length > MAX_HEADER_CHARS) throw new Error('block header too large');
    }
    if (block.height > 1) {
      if (!this.prevVals) throw new Error('previous validator set unknown');
      checkCommit(this.prevVals, this.chainId, block.height - 1, this.state.lastHash, block.lastCommit);
      if (
        strict &&
        !commitIsClean(this.prevVals, this.chainId, block.height - 1, this.state.lastHash, block.lastCommit)
      )
        throw new Error("the previous block's commit must list valid precommits only, one per validator");
    } else if (block.lastCommit) throw new Error('first block has no previous commit');
    const res = this._execute(block, this.state, allowPruned === true);
    if (res.state.root() !== block.stateRoot) throw new Error(this._rootMismatch(block.height));
    if (res.state.valHash() !== block.valHash) throw new Error('valHash mismatch');
    if (res.state.totalSupply() !== PARAMS.TOTAL_SUPPLY) throw new Error('supply invariant broken');
    this._rememberValid(block, res);
    return res;
  }

  /** The stateRoot mismatch error, saying so when an upgrade this release doesn't know has switched on. */
  _rootMismatch(height) {
    const P = this.params;
    const due = Object.values(this.state.upgrades.foreign || {}).filter((at) => at + P.upgradeDelay <= height);
    return due.length
      ? `stateRoot mismatch: the network switched on an upgrade this release doesn't know (locked in at block ${Math.min(...due)}). Update Umbra to keep following the chain`
      : 'stateRoot mismatch';
  }

  /** The room for private payments in the next block, in units (core/shielded.js). */
  get shieldedRoom() {
    return this.shieldedRoomBase * (this.featureOn('private-room') ? 2 : 1);
  }
  /** The most private payments a block can hold, and the most transactions. */
  get maxShieldedTxs() {
    return Math.floor(this.shieldedRoom / SH.MIN_UNITS);
  }
  get maxBlockTxs() {
    return this.maxTxsPerBlock + this.maxShieldedTxs;
  }
  /**
   * Waiting private payments a node holds, by the room they would take in blocks (their size
   * follows it: about 18 KB a unit): three blocks' worth, at least 64 two-note payments'.
   */
  get maxShieldedPendingUnits() {
    return Math.max(64 * SH.UNIT, 3 * this.shieldedRoom);
  }
  get maxShieldedPending() {
    return Math.floor(this.maxShieldedPendingUnits / SH.MIN_UNITS); // (as a count, at most)
  }

  /* ---------- upgrades (core/upgrades.js) ---------- */
  /** Whether a feature's rules apply to the next block (or to `height`). */
  featureOn(name, height = this.height + 1) {
    return U.isOn(this.state.upgrades, name, height);
  }
  /** Blocks that coins taken out of a stake wait before they are released, by the rules of the next block. */
  unstakeWait() {
    return this.featureOn('unstake-wait') ? this.params.unbondingBlocks : PARAMS.UNBONDING_BLOCKS;
  }
  /** Features this validator won't signal for: 'all', 'none'/'' or a list of names. */
  setSignal(noSignal, also) {
    this.noSignal = noSignal === 'none' ? new Set() : U.skipSet(noSignal);
    if (also !== undefined) this.alsoSignal = U.alsoSet(also); // experimental features are signalled only when named
  }
  upgradeStatus() {
    return U.status(this.state.upgrades, this.height, this.params, this.noSignal, this.alsoSignal);
  }

  verifyCommit(block) {
    return checkCommit(this.state.valSet(), this.chainId, block.height, block.hash, block.commit);
  }

  /** Validate + commit a block. `persist:false` is used when replaying blocks already in the store. */
  addBlock(block, opts = {}) {
    // The commit is checked first, always: a block that more than 2/3 of stake didn't sign
    // is turned away for the price of a few signature checks, before any of its (up to
    // thousands of) transactions are run. A finalized block whose transaction signatures
    // were removed (old blocks, see storage/blockstore) is accepted on the strength of that
    // commit: the validators signed this exact block after checking every signature. The same
    // goes for the proofs of private payments, which an old block keeps only the hashes of.
    if (!block || !Array.isArray(block.txs)) throw new Error('bad tx list');
    this.verifyCommit(block);
    const pruned = block.txs.some((t) => t && (t.sig === undefined || SH.proofRemoved(t)));
    const res = this.validateProposal(block, { checkClock: false, ...opts, allowPruned: pruned });
    // What the block's hash doesn't cover is kept in its plain form only: the commit as the
    // valid precommits and nothing else, no stray fields on the block, none on a transaction.
    // Whoever passed the block on could have added any of that, and this node would store it
    // and pass it on in turn.
    block.commit = cleanCommit(this.state.valSet(), this.chainId, block.height, block.hash, block.commit);
    for (const k of ['id', '_txn', 'txIds']) delete block[k];
    if (!block.txs.every(txFieldsOk))
      block.txs = block.txs.map((t) => {
        if (txFieldsOk(t)) return t;
        const plain = {};
        for (const k of Object.keys(t)) if (TX_FIELDS.has(k)) plain[k] = t[k];
        return plain;
      });
    // (against the previous block's own record: at a recovery point the state's view of the
    // set already has the jailed validators back, but light wallets know the set as it was)
    const prevValHash = this._tip && this._tip.valHash ? this._tip.valHash : this.state.valHash();
    if (res.state.valHash() !== prevValHash) {
      const keys = res.state.valSet().pubkeys;
      block.vals = res.state.validators().map(([a, st]) => [a, st, keys.get(a)]);
    } else delete block.vals;
    if (opts.persist !== false) this.store.append(block);
    this.prevVals = this.state.valSet(); // before the merge below: it reads the current state
    res.state.commitFork();
    this.state = res.state;
    this._tip = block;
    this._markRecovery();
    this._validated = null;
    for (const tx of block.txs) this.mempool.delete(tx.id);
    this._rebuildPending();
    this._codec();
    return res;
  }
  /** With "pay-leaves" on, this node writes claims in their shorter form (core/txcodec.js); every node reads both. */
  _codec() {
    compactClaims(U.isOn(this.state.upgrades, 'pay-leaves', this.height + 1));
  }

  /** Replay blocks that are already in the store (after a snapshot). */
  replayStored() {
    const n = this.store.count();
    for (let h = this.height + 1; h < n; h++) this.addBlock(this.store.get(h), { persist: false });
  }

  /**
   * Snapshot of the current state, for fast restarts. rawKeys: public keys as bytes, for the
   * block store (as text, the default, a snapshot can be turned into JSON).
   */
  snapshot({ rawKeys = false } = {}) {
    return {
      height: this.height,
      state: this.state.toJSON({ rawKeys }),
      prevVals: this.prevVals ? [...this.prevVals.stakes].map(([a, s]) => [a, s, this.prevVals.pubkeys.get(a)]) : null,
    };
  }

  /** Devnet helper: every local validator signs at once (all keys live on one machine). */
  produceBlock(signer, localSigners, timestamp) {
    const block = this.buildProposal(signer, 0, timestamp);
    const vs = this.state.valSet();
    const sigs = [];
    for (const s of localSigners) {
      if (!s || !vs.stakes.has(s.address)) continue;
      sigs.push({ v: s.address, s: signVote(s, this.chainId, block.height, 0, 'precommit', block.hash).sig });
    }
    block.commit = { round: 0, sigs };
    return { block, res: this.addBlock(block) };
  }

  /**
   * The mempool keeps one "pending" state: the chain state with every waiting tx
   * applied in order. A new tx is checked against it directly, so accepting a tx
   * costs one tx's worth of work instead of a copy of the whole state.
   * After each block it is rebuilt once from the new state; txs that no longer fit
   * are dropped.
   */
  _pending() {
    if (!this._pend) this._rebuildPending();
    return this._pend;
  }
  _rebuildPending() {
    const s = this.state.clone({ track: false }); // its root is never computed
    const h = this.height + 1;
    const counts = new Map();
    let shielded = 0;
    let units = 0;
    // In the order they were accepted: each was checked against all the ones before it (a
    // payment received from another pending transaction included), and a sender's are in
    // nonce order. No sort needed; deleting the entry being visited is safe in a Map loop.
    for (const tx of this.mempool.values()) {
      try {
        applyTx(s, tx, h, this.chainId, this.params);
        counts.set(tx.from, (counts.get(tx.from) || 0) + 1);
        if (tx.type === 'shielded') {
          shielded++;
          units += shieldedUnits(tx);
        }
      } catch (_) {
        this.mempool.delete(tx.id);
      }
    }
    // (shielded: the private payments among them; units: the room they would take in blocks)
    this._pend = { state: s, height: h, counts, shielded, units };
    this._releaseEarly();
  }

  submitTx(tx) {
    if (!tx || typeof tx.id !== 'string') throw new Error('bad transaction');
    if (!txFieldsOk(tx)) throw new Error(NO_EXTRAS); // (whatever the network's rules: see TX_FIELDS)
    if (this.mempool.has(tx.id)) return tx.id;
    if (this.mempool.size >= this.maxMempool) throw new Error('mempool full, try again shortly');
    const p = this._pending();
    if ((p.counts.get(tx.from) || 0) >= PARAMS.MAX_PENDING_PER_SENDER)
      throw new Error('too many pending transactions from this sender');
    if (tx.type === 'shielded' && p.units + shieldedUnits(tx) > this.maxShieldedPendingUnits)
      throw new Error('too many private payments are waiting already, try again in a few blocks');
    try {
      applyTx(p.state, tx, p.height, this.chainId, this.params);
    } catch (e) {
      // Gossip can deliver a sender's nonce 5 before nonce 4. Hold such txs briefly
      // and retry them when the gap fills, instead of dropping them.
      const want = p.state.nonce(tx.from) + 1;
      if (
        /^bad nonce/.test(e.message) &&
        tx.type !== 'shielded' && // 200 KB each: a wallet resends rather than have nodes hold them
        Number.isInteger(tx.nonce) &&
        tx.nonce > want &&
        tx.nonce <= want + PARAMS.MAX_PENDING_PER_SENDER
      )
        this._holdEarly(tx);
      throw e;
    }
    p.counts.set(tx.from, (p.counts.get(tx.from) || 0) + 1);
    if (tx.type === 'shielded') {
      p.shielded++;
      p.units += shieldedUnits(tx);
    }
    this.mempool.set(tx.id, tx);
    if (this.onAccept) this.onAccept(tx); // e.g. announce it to peers
    this._releaseEarly(tx.from);
    return tx.id;
  }

  /*
   * Transactions that arrived before an earlier nonce from the same sender. They are held
   * (at most EARLY_MAX, for EARLY_TTL_MS) and indexed by sender, so a sender's next
   * transaction is found directly instead of by scanning every held one.
   */
  _holdEarly(tx) {
    if (!this.early) {
      this.early = new Map();
      this.earlyBy = new Map();
    } // id -> {tx, at}; sender -> Map(nonce -> id)
    if (this.early.has(tx.id)) return;
    this.early.set(tx.id, { tx, at: Date.now() });
    let by = this.earlyBy.get(tx.from);
    if (!by) {
      by = new Map();
      this.earlyBy.set(tx.from, by);
    }
    if (!by.has(tx.nonce)) by.set(tx.nonce, tx.id);
    if (this.early.size > EARLY_MAX) this._dropEarly(this.early.keys().next().value);
  }
  _dropEarly(id) {
    const e = this.early.get(id);
    if (!e) return;
    this.early.delete(id);
    const by = this.earlyBy.get(e.tx.from);
    if (by && by.get(e.tx.nonce) === id) {
      by.delete(e.tx.nonce);
      if (!by.size) this.earlyBy.delete(e.tx.from);
    }
  }
  _releaseEarly(from) {
    if (!this.early || !this.early.size) return;
    const now = Date.now();
    if (from === undefined) {
      // after a block: clear out stale ones, then try every sender once
      for (const [id, e] of this.early) if (now - e.at > EARLY_TTL_MS) this._dropEarly(id);
      for (const f of [...this.earlyBy.keys()]) this._releaseEarly(f);
      return;
    }
    const by = this.earlyBy.get(from);
    const p = this._pend;
    // eslint-disable-next-line no-unmodified-loop-condition -- (_dropEarly takes from it)
    while (by && by.size) {
      const id = by.get(p.state.nonce(from) + 1);
      if (id === undefined) return;
      const e = this.early.get(id);
      this._dropEarly(id);
      if (!e || now - e.at > EARLY_TTL_MS) continue;
      try {
        this.submitTx(e.tx);
      } catch (_) {
        return;
      } // no longer valid (submitTx releases the next one itself)
      return;
    }
  }

  /** Transactions from `address` waiting in the mempool (kept by submitTx, no scan). */
  pendingCount(address) {
    return (this._pend && this._pend.counts.get(address)) || 0;
  }

  nextNonce(address) {
    // the pending state has every waiting tx applied in order, so its nonce is the last one waiting
    return Math.max(this.state.nonce(address), this._pending().state.nonce(address)) + 1;
  }

  /** True once the chain (or a waiting tx) has the address's public key, so new txs can leave it out. */
  knowsKey(address) {
    return this.state.pubkeys.has(address);
  }
  /** Public key from the chain or from a waiting tx. */
  pubKeyOf(address) {
    // (its bytes, as the state keeps them: what a signature check takes)
    return this.state.pubkeys.bytes(address) || (this._pend && this._pend.state.pubkeys.bytes(address));
  }

  static fromBlocks(blocks) {
    const chain = new Chain(blocks[0]);
    for (const b of blocks.slice(1)) chain.addBlock(b);
    return chain;
  }
}

module.exports = {
  webhostStakeAt,
  Chain,
  State,
  MemoryStore,
  headerWithCount,
  PARAMS,
  DEFAULT_LIVENESS,
  DEFAULT_PARAMS,
  signReceipt,
  verifyReceipt,
  epochOf,
  DECIMALS,
  UMB,
  RESERVE_ADDRESS,
  ADDR_RE,
  WG_KEY_RE,
  signTx,
  signTxWithFee,
  sizeFee,
  txId,
  txBytes,
  txWeight,
  shieldedUnits,
  verifySig,
  markVerified,
  markTxVerified,
  checkTxSig,
  txFieldsOk,
  cleanCommit,
  txSigInputs,
  txSigJob,
  txCanonical,
  stripSig,
  decodeBin,
  TX_VERSION,
  MAX_BLOCK_TX_BYTES,
  blockHash,
  headerOf,
  txRootOf,
  canonical,
  selectProposer,
  validateUrl,
  voteBytes,
  signVote,
  verifyVote,
  checkEvidence,
  checkCommit,
  isQuorum,
  valHashOf,
  valSetFromList,
  verifyStateProof,
  verifyAbsence,
  __applyTx: applyTx, // for benchmarks
};
