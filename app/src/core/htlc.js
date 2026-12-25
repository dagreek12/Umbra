// @ts-check
'use strict';
/**
 * Hash locks: a payment that waits for a secret (feature "hash-locks").
 *
 * The sender sets coins aside for one recipient under the SHA-256 hash of a 32-byte secret
 * and a block height. Before that height, whoever shows the secret releases the coins to
 * the recipient. From that height on, they go back to the sender. Nothing else can move
 * them. Two chains that both have this can trade without trusting anyone: the same hash
 * locks a payment on each, and claiming one shows the secret that claims the other.
 *
 *   htlc_lock    to, amount, data {hash, until}   sets `amount` aside for `to`
 *   htlc_claim   data {id, secret}                before block `until`: pays `to`
 *   htlc_refund  data {id}                        from block `until`: pays the sender back
 *
 * A lock's id is an address derived from the transaction that made it (sender and nonce),
 * and the coins sit on that address while the lock is open. No key signs for it, so the
 * supply check counts them like any other balance and nothing new holds coins. Anyone may
 * send the claim or the refund: the coins only ever go to the address the lock names. A
 * recipient with an empty wallet can so claim: the claim's fee is taken from what it pays
 * (core/chain.js, the fee check).
 *
 * Stored in the state tree as "t:<id>" -> {from, to, amount, hash, until} while the lock is
 * open, and removed when it closes. Records are replaced, never changed in place.
 */
const nodeCrypto = require('crypto');
const C = require('./crypto');

const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HTLC_TYPES = new Set(['htlc_lock', 'htlc_claim', 'htlc_refund']);
const LIMITS = Object.freeze({
  MIN_BLOCKS: 2, // a lock is open for at least this many blocks
  MAX_BLOCKS: 1_296_000, // and at most this many: 60 days at 4 s blocks
});

/** Id (an address) of the lock an htlc_lock transaction makes. */
const lockId = (sender, nonce) => 'umb1' + C.hashHex(C.utf8(`umbra/hash-lock/v1:${sender}:${nonce}`)).slice(0, 40);
/** SHA-256 of a secret given as 64 hex characters, as hex. */
const hashOf = (secretHex) => nodeCrypto.createHash('sha256').update(Buffer.from(secretHex, 'hex')).digest('hex');

function keysAre(d, keys) {
  const k = Object.keys(d);
  return k.length === keys.length && keys.every((x) => Object.prototype.hasOwnProperty.call(d, x));
}
const dataOf = (tx) => (tx.data && typeof tx.data === 'object' && !Array.isArray(tx.data) ? tx.data : null);

/**
 * What an htlc_claim would pay its own sender, 0 if nothing (not a valid claim, or the
 * recipient is someone else). The fee check uses it: see the top of this file.
 */
function claimPays(state, tx, height) {
  const d = dataOf(tx);
  if (tx.type !== 'htlc_claim' || !d || typeof d.id !== 'string') return 0;
  const rec = state.htlcs.get(d.id);
  if (!rec || rec.to !== tx.from || height >= rec.until) return 0;
  if (typeof d.secret !== 'string' || !HEX64.test(d.secret) || hashOf(d.secret) !== rec.hash) return 0;
  return rec.amount;
}

/**
 * Apply one hash-lock transaction. Every check comes before any change to `state`.
 * spendable(address): what that address may spend at this height.
 * Returns {id, to, amount}: the lock, and who was paid how much (to: null for a new lock).
 */
function applyHtlc(state, tx, height, spendable) {
  const d = dataOf(tx);
  if (!d) throw new Error('missing hash-lock details');
  const amt = tx.amount || 0;

  if (tx.type === 'htlc_lock') {
    if (!keysAre(d, ['hash', 'until'])) throw new Error('htlc_lock takes data {hash, until}');
    if (typeof d.hash !== 'string' || !HEX64.test(d.hash))
      throw new Error('hash: the SHA-256 of the secret, 64 hex characters');
    if (typeof tx.to !== 'string' || !ADDR_RE.test(tx.to)) throw new Error('bad recipient');
    if (!Number.isSafeInteger(d.until) || d.until < height + LIMITS.MIN_BLOCKS || d.until > height + LIMITS.MAX_BLOCKS)
      throw new Error(
        `until: a block height from ${height + LIMITS.MIN_BLOCKS} to ${height + LIMITS.MAX_BLOCKS} (this block is ${height})`,
      );
    if (amt <= 0) throw new Error('a lock holds an amount');
    const id = lockId(tx.from, tx.nonce);
    if (tx.to === id || tx.from === id) throw new Error('bad recipient');
    // (not an account, a shared account or another lock. Coins someone sent to the address
    // beforehand don't stop the lock, or anyone could block a payment by guessing its id:
    // they are not part of it, and stay there.)
    if (state.htlcs.has(id) || state.pubkeys.has(id) || state.shared.has(id) || state.nonce(id))
      throw new Error('hash-lock address already in use');
    if (spendable(tx.from) < amt + tx.fee) throw new Error('insufficient balance');
    state.htlcs.set(id, { from: tx.from, to: tx.to, amount: amt, hash: d.hash, until: d.until });
    state.add(tx.from, -amt);
    state.add(id, amt);
    return { id, to: null, amount: amt };
  }

  if (amt !== 0 || tx.to !== undefined) throw new Error('a claim or refund names the lock only');
  if (typeof d.id !== 'string' || !ADDR_RE.test(d.id)) throw new Error('bad hash-lock id');
  const rec = state.htlcs.get(d.id);
  if (!rec) throw new Error('no such open hash lock');

  let to;
  if (tx.type === 'htlc_claim') {
    if (!keysAre(d, ['id', 'secret'])) throw new Error('htlc_claim takes data {id, secret}');
    if (typeof d.secret !== 'string' || !HEX64.test(d.secret)) throw new Error('secret: 32 bytes as 64 hex characters');
    if (height >= rec.until) throw new Error(`too late to claim: the lock ended at block ${rec.until}`);
    if (hashOf(d.secret) !== rec.hash) throw new Error('that is not the secret of this lock');
    to = rec.to;
  } else if (tx.type === 'htlc_refund') {
    if (!keysAre(d, ['id'])) throw new Error('htlc_refund takes data {id}');
    if (height < rec.until) throw new Error(`too early to refund: the lock ends at block ${rec.until}`);
    to = rec.from;
  } else throw new Error('unknown hash-lock transaction');

  state.htlcs.delete(d.id);
  state.add(d.id, -rec.amount);
  state.add(to, rec.amount);
  return { id: d.id, to, amount: rec.amount };
}

/**
 * What an explorer or a wallet shows of a hash-lock transaction.
 *
 * A claim or a refund names only the lock's id: who is paid, and how much, are the lock's
 * terms. `lockOf(id)` returns what the caller knows of that lock ({from, to, amount, hash,
 * until}), or null. A closed lock is gone from the state, so only something that has read
 * the lock's own transaction can know it; without it the view shows the id alone.
 *
 * The secret of a claim is shown: it is public from the moment the claim is in a block,
 * and reading it is how the other side of a swap claims its own payment.
 */
function viewOf(tx, fmt, lockOf) {
  const d = dataOf(tx) || {};
  const base = { id: tx.id, type: tx.type, from: tx.from, fee: fmt(tx.fee), nonce: tx.nonce };
  if (tx.type === 'htlc_lock')
    return {
      ...base,
      to: tx.to,
      amount: tx.amount ? fmt(tx.amount) : 0,
      data: { lock: lockId(tx.from, tx.nonce), hash: d.hash, until: d.until },
    };
  const id = typeof d.id === 'string' && ADDR_RE.test(d.id) ? d.id : null;
  const rec = id && lockOf ? lockOf(id) : null;
  const data = { lock: id };
  if (tx.type === 'htlc_claim' && typeof d.secret === 'string' && HEX64.test(d.secret)) data.secret = d.secret;
  if (rec) Object.assign(data, { lockedBy: rec.from, lockedFor: rec.to, hash: rec.hash, until: rec.until });
  // a claim pays the lock's recipient; a refund pays its sender back
  return {
    ...base,
    to: rec ? (tx.type === 'htlc_claim' ? rec.to : rec.from) : null,
    amount: rec ? fmt(rec.amount) : 0,
    data,
  };
}

module.exports = { applyHtlc, claimPays, lockId, hashOf, viewOf, HTLC_TYPES, LIMITS };
