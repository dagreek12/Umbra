// @ts-check
'use strict';
/**
 * Keys derived from a wallet's seed (the 32 bytes its recovery phrase holds).
 *
 *   account 0          the wallet key itself: FIPS 204 KeyGen from the seed
 *   receive address i  ML-DSA key from HKDF-SHA256(seed, "umbra/hd/v1", "receive/<set>/<i>"), i >= 1
 *   note key i         ML-KEM-768 key from HKDF-SHA256(seed, "umbra/hd/v1", "memo/<i>") (64 bytes: d || z)
 *   wallet-file key    AES-256 key from HKDF-SHA256(seed, "umbra/hd/v1", "wallet-file")
 *   private payments   spending key: 32 bytes from HKDF-SHA256(seed, "umbra/hd/v1", "shielded/spend/0");
 *                      note key: ML-KEM-768 from HKDF-SHA256(seed, "umbra/hd/v1", "shielded/kem/0")
 *   private address i  the same two with i in place of 0, i >= 1: nothing in one address says
 *                      that another is the same wallet's
 *
 * A fresh receive address per payment request means payers can't see each other's
 * payments, or what else the wallet holds, by looking the address up. Everything comes
 * back from the 24 words alone: restoring a wallet re-derives the same addresses.
 * HKDF and the standards' own seed-based key generation do all the work; nothing here
 * is new cryptography.
 */
const C = require('./crypto');

const SALT = C.utf8('umbra/hd/v1');
const P = () => C.provider();

/** The wallet's seed and parameter set, or null for a key stored in the old expanded form. */
function masterOf(secretKey) {
  const s = P().dsa.seedOf ? P().dsa.seedOf(secretKey) : C.dsaSeedOf(secretKey);
  return s ? { alg: s[0], seed: new Uint8Array(s[1]) } : null;
}

function withAddress(kp, extra) {
  return { address: C.addressFromPub(kp.publicKey), publicKey: kp.publicKey, secretKey: kp.secretKey, ...extra };
}

/** Account 0: the wallet key, re-made from its seed (restoring from a phrase). */
const mainKey = (seed, alg) => withAddress(P().dsa.fromSeed(alg, seed), { index: 0 });

/** Receive address i (i >= 1). */
function receiveKey(master, i) {
  if (!Number.isSafeInteger(i) || i < 1) throw new Error('receive addresses are numbered from 1');
  return withAddress(P().dsa.fromSeed(master.alg, P().hkdf(master.seed, SALT, `receive/${master.alg}/${i}`, 32)), {
    index: i,
  });
}

/** Key pair i for private notes (index 0 belongs to the main address). */
const memoKey = (master, i) => P().kem.fromSeed(P().hkdf(master.seed, SALT, `memo/${i}`, 64));

/** Key that encrypts the wallet's own records (labels, contacts) on disk. */
const fileKey = (master) => P().hkdf(master.seed, SALT, 'wallet-file', 32);

/**
 * Keys for private payments (core/shielded-wallet.js): the secret that spends the wallet's
 * notes, and the ML-KEM key that notes sent to it are encrypted to. i: which of the wallet's
 * private addresses (0: the one every wallet has).
 */
const shieldedKeys = (master, i = 0) => {
  if (!Number.isSafeInteger(i) || i < 0) throw new Error('private addresses are numbered from 0');
  const view = P().hkdf(master.seed, SALT, `shielded/kem/${i}`, 64);
  return {
    spend: P().hkdf(master.seed, SALT, `shielded/spend/${i}`, 32),
    view, // what the next one is made from: enough to read what arrives, not to spend (core/shielded-view.js)
    kem: P().kem.fromSeed(view),
  };
};

module.exports = { masterOf, mainKey, receiveKey, memoKey, fileKey, shieldedKeys };
