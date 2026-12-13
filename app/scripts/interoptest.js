#!/usr/bin/env node
'use strict';
/**
 * Native (OpenSSL) and JavaScript (noble) post-quantum crypto must be interchangeable:
 * the same seed gives the same keys, and each accepts the other's signatures and key
 * exchanges. Needs Node 24+ with `npm install` done, so both are present.
 *
 *   node scripts/interoptest.js            (fails if either implementation is missing)
 *   node scripts/interoptest.js --optional (skips instead)
 */
const assert = require('assert');
const nodeCrypto = require('crypto');
const C = require('../src/core/crypto');

(async () => {
  await C.init();
  const { native, noble } = C.implementations();
  if (!native || !noble) {
    const why = `${!native ? 'native ML-DSA (needs Node 24+)' : ''}${!native && !noble ? ' and ' : ''}${!noble ? 'noble (run npm install)' : ''} not available`;
    if (process.argv.includes('--optional')) {
      console.log('skipped: ' + why);
      return;
    }
    throw new Error(why);
  }
  const impls = { native, noble };
  let n = 0;
  const ok = (m) => {
    n++;
    console.log('  ✓ ' + m);
  };
  const msg = C.utf8('umbra interop ' + Date.now());

  // ML-DSA-65: same seed -> same public key
  for (let i = 0; i < 5; i++) {
    const seed = new Uint8Array(nodeCrypto.randomBytes(32));
    assert.equal(C.toHex(native.dsa.publicOf(seed)), C.toHex(noble.dsa.publicOf(seed)));
  }
  ok('ML-DSA-65: the same seed gives the same public key in both');

  // each signs, both verify; tampering fails in both
  for (const [a, A] of Object.entries(impls)) {
    const kp = A.dsa.keygen();
    const sig = A.dsa.sign(kp.secretKey, msg);
    assert.equal(sig.length, 3309);
    for (const [b, B] of Object.entries(impls)) {
      assert.ok(B.dsa.verify(kp.publicKey, msg, sig), `${b} must accept ${a}'s signature`);
      assert.ok(!B.dsa.verify(kp.publicKey, C.utf8('tampered'), sig), `${b} must refuse a tampered message`);
      const bad = sig.slice();
      bad[100] ^= 1;
      assert.ok(!B.dsa.verify(kp.publicKey, msg, bad), `${b} must refuse a tampered signature`);
    }
  }
  ok("ML-DSA-65: each verifies the other's signatures and refuses tampered ones");

  // ML-DSA-44 (wallets that choose it): the same, and its secret key (byte 44 + seed) works in both
  for (let i = 0; i < 5; i++) {
    const sk = new Uint8Array([44, ...nodeCrypto.randomBytes(32)]);
    assert.equal(C.toHex(native.dsa.publicOf(sk)), C.toHex(noble.dsa.publicOf(sk)));
  }
  for (const [a, A] of Object.entries(impls)) {
    const kp = A.dsa.keygen('ml-dsa-44');
    assert.equal(kp.publicKey.length, 1312);
    const sig = A.dsa.sign(kp.secretKey, msg);
    assert.equal(sig.length, 2420);
    for (const [b, B] of Object.entries(impls)) {
      assert.ok(B.dsa.verify(kp.publicKey, msg, sig), `${b} must accept ${a}'s ML-DSA-44 signature`);
      assert.ok(!B.dsa.verify(kp.publicKey, C.utf8('tampered'), sig), `${b} must refuse a tampered message`);
      const other = B.dsa.sign(B.dsa.keygen().secretKey, msg); // an ML-DSA-65 signature
      assert.ok(!B.dsa.verify(kp.publicKey, msg, other), `${b} must refuse a signature of the other set`);
    }
  }
  ok('ML-DSA-44: same keys from the same seed, signatures accepted across implementations, sets never mixed');

  // a key stored in the old expanded format (noble) still signs, for both to verify
  const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js');
  const old = ml_dsa65.keygen(new Uint8Array(nodeCrypto.randomBytes(32)));
  assert.equal(old.secretKey.length, 4032);
  const oldSig = C.provider().dsa.sign(old.secretKey, msg); // active provider (native) hands it to noble
  assert.ok(native.dsa.verify(old.publicKey, msg, oldSig) && noble.dsa.verify(old.publicKey, msg, oldSig));
  ok('keys from before the change (expanded format) still sign through the active implementation');

  // ML-KEM-768: either side can encapsulate to the other's key
  for (const [a, A] of Object.entries(impls)) {
    const kp = A.kem.keygen();
    for (const [b, B] of Object.entries(impls)) {
      const e = B.kem.encapsulate(kp.publicKey);
      assert.equal(e.cipherText.length, 1088);
      assert.equal(
        C.toHex(A.kem.decapsulate(e.cipherText, kp.secretKey)),
        C.toHex(e.sharedSecret),
        `${a} must open ${b}'s key exchange`,
      );
    }
  }
  ok('ML-KEM-768: each opens key exchanges made by the other');

  // hashing and key derivation agree
  for (const v of ['', 'umbra', 'x'.repeat(5000)]) assert.equal(C.toHex(native.hash(v)), C.toHex(noble.hash(v)));
  assert.equal(
    C.toHex(native.hkdf(C.utf8('ikm'), C.utf8('salt'), 'info', 32)),
    C.toHex(noble.hkdf(C.utf8('ikm'), C.utf8('salt'), 'info', 32)),
  );
  ok('SHA3-256 and HKDF agree');

  console.log(`\nAll ${n} interoperability checks passed.`);
})().catch((e) => {
  console.error('FAILED: ' + e.message);
  process.exit(1);
});
