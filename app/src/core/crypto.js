'use strict';
/**
 * Umbra post-quantum crypto layer.
 *
 *  Signatures : ML-DSA-65  (FIPS 204, formerly CRYSTALS-Dilithium)
 *  Key exchange: ML-KEM-768 (FIPS 203, formerly CRYSTALS-Kyber)
 *  Hashing    : SHA3-256   (FIPS 202)
 *  KDF        : HKDF-SHA256
 *  Symmetric  : AES-256-GCM (256-bit keys keep ~128-bit security against Grover)
 *
 * Implementations come from @noble/post-quantum and @noble/hashes (audited,
 * pure JS, run in both Node and Electron). The noble packages are ESM-only, so
 * they are loaded with dynamic import() from this CommonJS module.
 *
 * A "test" provider (Ed25519/X25519 stand-ins) exists ONLY so the core logic can
 * be unit-tested where the noble packages are not installed. It is NOT quantum
 * safe and is refused unless UMBRA_TEST_CRYPTO=1 is set explicitly.
 */
const nodeCrypto = require('crypto');

// noble needs globalThis.crypto.getRandomValues; Node 18 and older don't expose it globally
if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
  try { Object.defineProperty(globalThis, 'crypto', { value: nodeCrypto.webcrypto, configurable: true, writable: true }); } catch (_) { /* best effort */ }
}

let P = null; // active provider

const utf8 = (s) => new TextEncoder().encode(s);
const toHex = (u8) => Buffer.from(u8).toString('hex');
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));

/** noble's sign/verify argument order changed between releases; detect it. */
function adaptDsa(alg) {
  const k = alg.keygen(nodeCrypto.randomBytes(32));
  const m = utf8('umbra-dsa-selftest');
  const keygen = () => {
    const kp = alg.keygen(nodeCrypto.randomBytes(32));
    return { publicKey: kp.publicKey, secretKey: kp.secretKey };
  };
  let firstError = null;
  try {
    const s = alg.sign(m, k.secretKey);
    if (alg.verify(s, m, k.publicKey)) {
      return { keygen, sign: (sk, msg) => alg.sign(msg, sk), verify: (pk, msg, sig) => safe(() => alg.verify(sig, msg, pk)) };
    }
    firstError = new Error('signature did not verify');
  } catch (e) { firstError = e; }
  try {
    const s = alg.sign(k.secretKey, m); // older noble releases took (secretKey, msg)
    if (alg.verify(k.publicKey, m, s)) {
      return { keygen, sign: (sk, msg) => alg.sign(sk, msg), verify: (pk, msg, sig) => safe(() => alg.verify(pk, msg, sig)) };
    }
  } catch (_) { /* report the first, more relevant error */ }
  throw new Error(`ML-DSA self-test failed on Node ${process.version}: ${firstError && firstError.message}`);
}

function safe(fn) { try { return !!fn(); } catch (_) { return false; } }

async function loadNoble() {
  const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js');
  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { sha3_256 } = await import('@noble/hashes/sha3.js');
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const { hkdf } = await import('@noble/hashes/hkdf.js');
  const dsa = adaptDsa(ml_dsa65);

  // KEM self-test
  const kk = ml_kem768.keygen(nodeCrypto.randomBytes(64));
  const enc = ml_kem768.encapsulate(kk.publicKey);
  const dec = ml_kem768.decapsulate(enc.cipherText, kk.secretKey);
  if (toHex(dec) !== toHex(enc.sharedSecret)) throw new Error('ML-KEM self-test failed');

  return {
    name: 'noble',
    quantumSafe: true,
    sigAlg: 'ML-DSA-65 (FIPS 204)',
    kemAlg: 'ML-KEM-768 (FIPS 203)',
    hash: (data) => sha3_256(typeof data === 'string' ? utf8(data) : data),
    hkdf: (ikm, salt, info, len) => hkdf(sha256, ikm, salt, utf8(info), len),
    dsa,
    kem: {
      keygen: () => { const kp = ml_kem768.keygen(nodeCrypto.randomBytes(64)); return { publicKey: kp.publicKey, secretKey: kp.secretKey }; },
      encapsulate: (pk) => { const r = ml_kem768.encapsulate(pk); return { cipherText: r.cipherText, sharedSecret: r.sharedSecret }; },
      decapsulate: (ct, sk) => ml_kem768.decapsulate(ct, sk),
    },
  };
}

/** TEST ONLY: classical stand-ins so chain logic can run in CI without noble. */
function loadTestProvider() {
  const der = (k) => new Uint8Array(k.export({ format: 'der', type: k.type === 'public' ? 'spki' : 'pkcs8' }));
  const pub = (u8) => nodeCrypto.createPublicKey({ key: Buffer.from(u8), format: 'der', type: 'spki' });
  const priv = (u8) => nodeCrypto.createPrivateKey({ key: Buffer.from(u8), format: 'der', type: 'pkcs8' });
  return {
    name: 'test-classical',
    quantumSafe: false,
    sigAlg: 'Ed25519 (TEST ONLY - not quantum safe)',
    kemAlg: 'X25519 (TEST ONLY - not quantum safe)',
    hash: (data) => new Uint8Array(nodeCrypto.createHash('sha3-256').update(typeof data === 'string' ? data : Buffer.from(data)).digest()),
    hkdf: (ikm, salt, info, len) => new Uint8Array(nodeCrypto.hkdfSync('sha256', Buffer.from(ikm), Buffer.from(salt), info, len)),
    dsa: {
      keygen: () => { const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519'); return { publicKey: der(publicKey), secretKey: der(privateKey) }; },
      sign: (sk, msg) => new Uint8Array(nodeCrypto.sign(null, Buffer.from(msg), priv(sk))),
      verify: (pk, msg, sig) => safe(() => nodeCrypto.verify(null, Buffer.from(msg), pub(pk), Buffer.from(sig))),
    },
    kem: {
      keygen: () => { const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('x25519'); return { publicKey: der(publicKey), secretKey: der(privateKey) }; },
      encapsulate: (pk) => {
        const eph = nodeCrypto.generateKeyPairSync('x25519');
        const ss = nodeCrypto.diffieHellman({ privateKey: eph.privateKey, publicKey: pub(pk) });
        return { cipherText: der(eph.publicKey), sharedSecret: new Uint8Array(ss) };
      },
      decapsulate: (ct, sk) => new Uint8Array(nodeCrypto.diffieHellman({ privateKey: priv(sk), publicKey: pub(ct) })),
    },
  };
}

async function init() {
  if (P) return P;
  try {
    P = await loadNoble();
  } catch (err) {
    if (process.env.UMBRA_TEST_CRYPTO === '1') {
      console.warn('[umbra] @noble/post-quantum unavailable - using TEST classical crypto. NOT QUANTUM SAFE.');
      P = loadTestProvider();
    } else {
      throw new Error('Post-quantum crypto unavailable. Run `npm install` first. (' + err.message + ')');
    }
  }
  setupFastHash();
  return P;
}

function provider() {
  if (!P) throw new Error('crypto.init() has not completed');
  return P;
}

/* SHA3-256. Node's built-in OpenSSL SHA3 is used when present (servers, CLI): same
 * output as the library version, many times faster. Electron's BoringSSL has no SHA3,
 * so the app falls back to the provider's implementation. Checked against it on init. */
let fastSha3 = null;
function setupFastHash() {
  fastSha3 = null;
  try {
    const nc = require('crypto');
    if (!nc.getHashes().includes('sha3-256')) return;
    const f = (d) => new Uint8Array(nc.createHash('sha3-256').update(typeof d === 'string' ? Buffer.from(d, 'utf8') : d).digest());
    for (const v of ['', 'umbra', 'x'.repeat(1000), new Uint8Array([0, 1, 2, 255])]) {
      if (Buffer.compare(Buffer.from(f(v)), Buffer.from(P.hash(v))) !== 0) return;
    }
    fastSha3 = f;
  } catch (_) { fastSha3 = null; }
}
const hash = (d) => (fastSha3 ? fastSha3(d) : provider().hash(d));
const hashHex = (d) => toHex(hash(d));

/** Address = "umb1" + first 20 bytes of SHA3-256(public key). */
const addressFromPub = (pubU8) => 'umb1' + toHex(hash(pubU8).slice(0, 20));

/* ---------- symmetric layer: AES-256-GCM ---------- */
function aeadSeal(key32, plaintext, aad = '') {
  const iv = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(key32), iv);
  if (aad) c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(Buffer.from(plaintext)), c.final()]);
  return { iv: iv.toString('hex'), tag: c.getAuthTag().toString('hex'), ct: ct.toString('hex') };
}

function aeadOpen(key32, box, aad = '') {
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', Buffer.from(key32), Buffer.from(box.iv, 'hex'));
  if (aad) d.setAAD(Buffer.from(aad));
  d.setAuthTag(Buffer.from(box.tag, 'hex'));
  return new Uint8Array(Buffer.concat([d.update(Buffer.from(box.ct, 'hex')), d.final()]));
}

/* ---------- password-based keystore encryption (scrypt + AES-256-GCM) ---------- */
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };

function encryptWithPassword(password, plaintextU8) {
  const salt = nodeCrypto.randomBytes(16);
  const key = nodeCrypto.scryptSync(password, salt, 32, SCRYPT);
  return { kdf: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: salt.toString('hex'), ...aeadSeal(key, plaintextU8, 'umbra-keystore') };
}

function decryptWithPassword(password, box) {
  const key = nodeCrypto.scryptSync(password, Buffer.from(box.salt, 'hex'), 32, { N: box.N, r: box.r, p: box.p, maxmem: SCRYPT.maxmem });
  return aeadOpen(key, box, 'umbra-keystore');
}

module.exports = {
  init, provider, hash, hashHex, addressFromPub, utf8, toHex, fromHex,
  aeadSeal, aeadOpen, encryptWithPassword, decryptWithPassword,
};
