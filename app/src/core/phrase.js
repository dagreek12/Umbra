// @ts-check
'use strict';
/**
 * Recovery phrase: a wallet key's 32-byte seed written as 24 words.
 *
 * The encoding is BIP-39's (256 bits of seed and an 8-bit checksum, 11 bits per word, the
 * standard English list), so a phrase can be checked for typos before it is used. The
 * seed is the key itself: FIPS 204 makes the same ML-DSA key from it every time, and the
 * wallet's other keys (receive addresses, private-note keys) are derived from it too
 * (core/hd.js). Other wallets can't use it: they would derive unrelated keys from it.
 *
 * Which parameter set the key uses is part of the checksum: ML-DSA-65 phrases carry the
 * plain BIP-39 checksum, ML-DSA-44 ones a checksum over the seed and "umbra:ml-dsa-44".
 * One phrase in 256 fits both; reading it then lists both and the wallet asks.
 */
const nodeCrypto = require('crypto');
const WORDS = require('./bip39-english');

const LIST_SHA256 = '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda';
if (
  WORDS.length !== 2048 ||
  nodeCrypto
    .createHash('sha256')
    .update(WORDS.join('\n') + '\n')
    .digest('hex') !== LIST_SHA256
)
  throw new Error('the recovery-phrase word list is damaged (core/bip39-english.js)');
const INDEX = new Map(WORDS.map((w, i) => [w, i]));
const TAGS = { 'ml-dsa-65': '', 'ml-dsa-44': 'umbra:ml-dsa-44' };

function checksum(seed, alg) {
  if (!(alg in TAGS)) throw new Error(`no recovery phrase for ${alg} keys`);
  const h = nodeCrypto.createHash('sha256').update(seed);
  if (TAGS[alg]) h.update(TAGS[alg]);
  return h.digest()[0];
}

/** 24 words for a 32-byte seed. */
function toPhrase(seed, alg = 'ml-dsa-65') {
  if (!seed || seed.length !== 32) throw new Error('a recovery phrase holds a 32-byte seed');
  const bytes = Buffer.concat([Buffer.from(seed), Buffer.from([checksum(seed, alg)])]); // 264 bits
  const words = [];
  for (let i = 0; i < 24; i++) {
    let v = 0;
    for (let b = 0; b < 11; b++) {
      const bit = i * 11 + b;
      v = (v << 1) | ((bytes[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
    words.push(WORDS[v]);
  }
  return words;
}

/** A typed word: the full word, or its first four letters or more (unique in the list). */
function wordIndex(w, pos) {
  const exact = INDEX.get(w);
  if (exact !== undefined) return exact;
  if (w.length >= 4) {
    const hits = WORDS.filter((x) => x.startsWith(w));
    if (hits.length === 1) return INDEX.get(hits[0]);
  }
  throw new Error(`word ${pos} ("${w}") is not in the recovery-phrase word list`);
}

/**
 * The seed in a phrase and the parameter set(s) its checksum fits: { seed, algs }.
 * Throws if a word is unknown or the checksum fits neither (a typo or a missing word).
 */
function fromPhrase(text) {
  const words = String(text || '')
    .toLowerCase()
    .split(/[\s,]+/)
    .filter(Boolean);
  if (words.length !== 24) throw new Error(`a recovery phrase has 24 words (got ${words.length})`);
  const bytes = Buffer.alloc(33);
  words.forEach((w, i) => {
    const v = wordIndex(w, i + 1);
    for (let b = 0; b < 11; b++) {
      const bit = i * 11 + b;
      if ((v >> (10 - b)) & 1) bytes[bit >> 3] |= 1 << (7 - (bit & 7));
    }
  });
  const seed = new Uint8Array(bytes.subarray(0, 32));
  const algs = Object.keys(TAGS).filter((alg) => checksum(seed, alg) === bytes[32]);
  if (!algs.length)
    throw new Error("that phrase has a mistake in it (its checksum doesn't match): check each word and their order");
  return { seed, algs };
}

/** The parameter set to restore with: the one the checksum fits, or `sig` when it fits both. */
function chooseAlg(algs, sig) {
  const want = sig ? String(sig).toLowerCase() : null;
  if (want && !algs.includes(want)) throw new Error(`that phrase isn't for an ${want.toUpperCase()} wallet`);
  if (want) return want;
  if (algs.length === 1) return algs[0];
  throw new Error(
    'this phrase fits both ML-DSA-65 and ML-DSA-44 wallets (one phrase in 256 does): choose the one this wallet used',
  );
}

module.exports = { toPhrase, fromPhrase, chooseAlg, WORDS };
