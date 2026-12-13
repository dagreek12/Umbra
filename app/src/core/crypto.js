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
 * Two implementations, used interchangeably:
 *  - native: Node 24+ with OpenSSL 3.5 has ML-DSA and ML-KEM built in. About 15x
 *    faster to verify than the JavaScript version; used on servers when available.
 *  - noble: @noble/post-quantum and @noble/hashes (audited, pure JS). Works
 *    everywhere, including Electron. ESM-only, so loaded with dynamic import().
 * Both use the standards' raw key and signature encodings, so either one verifies the
 * other's signatures and opens the other's key exchanges.
 *
 * Secret keys: new keys are stored as their seed (32 bytes for ML-DSA, 64 for ML-KEM),
 * which both implementations expand into the same key (FIPS 204 KeyGen from xi, FIPS 203
 * KeyGen from d||z). Keys made before this were stored expanded (4032 / 2400 bytes);
 * those still work, signed through noble.
 *
 * A "test" provider (Ed25519/X25519 stand-ins) exists ONLY so the core logic can
 * be unit-tested where the noble packages are not installed. It is NOT quantum
 * safe and is refused unless UMBRA_TEST_CRYPTO=1 is set explicitly.
 */
const nodeCrypto = require('crypto');

// noble needs globalThis.crypto.getRandomValues; Node 18 and older don't expose it globally
if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
  try {
    Object.defineProperty(globalThis, 'crypto', { value: nodeCrypto.webcrypto, configurable: true, writable: true });
  } catch (_) {
    /* best effort */
  }
}

let P = null; // active provider
let N = null; // noble, when installed (also needed by native for keys stored expanded)

const DSA_SEED = 32;
const KEM_SEED = 64;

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
      return {
        keygen,
        sign: (sk, msg) => alg.sign(msg, sk),
        verify: (pk, msg, sig) => safe(() => alg.verify(sig, msg, pk)),
      };
    }
    firstError = new Error('signature did not verify');
  } catch (e) {
    firstError = e;
  }
  try {
    const s = alg.sign(k.secretKey, m); // older noble releases took (secretKey, msg)
    if (alg.verify(k.publicKey, m, s)) {
      return {
        keygen,
        sign: (sk, msg) => alg.sign(sk, msg),
        verify: (pk, msg, sig) => safe(() => alg.verify(pk, msg, sig)),
      };
    }
  } catch (_) {
    /* report the first, more relevant error */
  }
  throw new Error(`ML-DSA self-test failed on Node ${process.version}: ${firstError && firstError.message}`);
}

function safe(fn) {
  try {
    return !!fn();
  } catch (_) {
    return false;
  }
}

/* Small bounded cache, for key objects that are reused (validators' and senders' keys). */
function lru(max) {
  const m = new Map();
  return (k, make) => {
    let v = m.get(k);
    if (v !== undefined) {
      m.delete(k);
      m.set(k, v);
      return v;
    }
    v = make();
    m.set(k, v);
    if (m.size > max) m.delete(m.keys().next().value);
    return v;
  };
}

/** Native ML-DSA-65 / ML-KEM-768 (Node 24+ built on OpenSSL 3.5). Throws if unavailable. */
function loadNative() {
  const c = nodeCrypto;
  const B = (u8) => (Buffer.isBuffer(u8) ? u8 : Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength));
  const pubKeys = lru(8_192);
  const secKeys = lru(256);
  const kemPub = lru(1_000);
  // keyed by a SHA-256 fingerprint of the key (collision-resistant, so a cached key object
  // can only ever be used for the exact key it was made from); hashing 1,952 bytes is
  // cheaper than turning them into a 2,604-character string and looking that up
  const fp =
    typeof c.hash === 'function'
      ? (b) => c.hash('sha256', b, 'base64')
      : (b) => c.createHash('sha256').update(b).digest('base64');
  const dsaPub = (pk) =>
    pubKeys(fp(B(pk)), () => c.createPublicKey({ key: B(pk), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' }));
  const dsaSec = (seed) =>
    secKeys('d' + B(seed).toString('base64'), () =>
      c.createPrivateKey({ key: B(seed), format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' }),
    );
  const kemSec = (seed) =>
    secKeys('k' + B(seed).toString('base64'), () =>
      c.createPrivateKey({ key: B(seed), format: 'raw-seed', asymmetricKeyType: 'ml-kem-768' }),
    );
  const needNoble = (what) => {
    if (!N)
      throw new Error(
        `this ${what} was stored in the older expanded format; run "npm install" so the noble library can use it`,
      );
    return N;
  };
  const dsa = {
    keygen: () => {
      const seed = c.randomBytes(DSA_SEED);
      return {
        publicKey: new Uint8Array(c.createPublicKey(dsaSec(seed)).export({ format: 'raw-public' })),
        secretKey: new Uint8Array(seed),
      };
    },
    sign: (sk, msg) =>
      sk.length === DSA_SEED
        ? new Uint8Array(c.sign(null, B(msg), dsaSec(sk)))
        : needNoble('signing key').dsa.sign(sk, msg),
    verify: (pk, msg, sig) => safe(() => pk.length === 1952 && c.verify(null, B(msg), dsaPub(pk), B(sig))),
    publicOf: (sk) =>
      sk.length === DSA_SEED ? new Uint8Array(c.createPublicKey(dsaSec(sk)).export({ format: 'raw-public' })) : null,
  };
  const kem = {
    keygen: () => {
      const seed = c.randomBytes(KEM_SEED);
      return {
        publicKey: new Uint8Array(c.createPublicKey(kemSec(seed)).export({ format: 'raw-public' })),
        secretKey: new Uint8Array(seed),
      };
    },
    encapsulate: (pk) => {
      const k = kemPub(B(pk).toString('base64'), () =>
        c.createPublicKey({ key: B(pk), format: 'raw-public', asymmetricKeyType: 'ml-kem-768' }),
      );
      const r = c.encapsulate(k);
      return { cipherText: new Uint8Array(r.ciphertext), sharedSecret: new Uint8Array(r.sharedKey) };
    },
    decapsulate: (ct, sk) =>
      sk.length === KEM_SEED
        ? new Uint8Array(c.decapsulate(kemSec(sk), B(ct)))
        : needNoble('key-exchange key').kem.decapsulate(ct, sk),
  };
  // self-test: sign/verify, a tampered message must fail, KEM round trip
  const kp = dsa.keygen();
  const m = utf8('umbra-native-selftest');
  const sig = dsa.sign(kp.secretKey, m);
  if (
    sig.length !== 3309 ||
    kp.publicKey.length !== 1952 ||
    !dsa.verify(kp.publicKey, m, sig) ||
    dsa.verify(kp.publicKey, utf8('other'), sig)
  )
    throw new Error('native ML-DSA self-test failed');
  const kk = kem.keygen();
  const e = kem.encapsulate(kk.publicKey);
  if (
    kk.publicKey.length !== 1184 ||
    e.cipherText.length !== 1088 ||
    toHex(kem.decapsulate(e.cipherText, kk.secretKey)) !== toHex(e.sharedSecret)
  )
    throw new Error('native ML-KEM self-test failed');
  return {
    name: 'native',
    quantumSafe: true,
    sigAlg: 'ML-DSA-65 (FIPS 204, OpenSSL ' + process.versions.openssl + ')',
    kemAlg: 'ML-KEM-768 (FIPS 203, OpenSSL ' + process.versions.openssl + ')',
    hash: (data) =>
      new Uint8Array(
        c
          .createHash('sha3-256')
          .update(typeof data === 'string' ? Buffer.from(data, 'utf8') : B(data))
          .digest(),
      ),
    hkdf: (ikm, salt, info, len) => new Uint8Array(c.hkdfSync('sha256', B(ikm), B(salt), info, len)),
    dsa,
    kem,
  };
}

async function loadNoble() {
  const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js');
  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { sha3_256 } = await import('@noble/hashes/sha3.js');
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const { hkdf } = await import('@noble/hashes/hkdf.js');
  const raw = adaptDsa(ml_dsa65);
  const dsaExpand = lru(256);
  const kemExpand = lru(256);
  const dsaSk = (sk) => (sk.length === DSA_SEED ? dsaExpand(toHex(sk), () => ml_dsa65.keygen(sk).secretKey) : sk);
  const kemSk = (sk) => (sk.length === KEM_SEED ? kemExpand(toHex(sk), () => ml_kem768.keygen(sk).secretKey) : sk);
  const dsa = {
    keygen: () => {
      const seed = new Uint8Array(nodeCrypto.randomBytes(DSA_SEED));
      return { publicKey: ml_dsa65.keygen(seed).publicKey, secretKey: seed };
    },
    sign: (sk, msg) => raw.sign(dsaSk(sk), msg),
    verify: raw.verify,
    publicOf: (sk) => (sk.length === DSA_SEED ? ml_dsa65.keygen(sk).publicKey : null),
  };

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
      keygen: () => {
        const seed = new Uint8Array(nodeCrypto.randomBytes(KEM_SEED));
        return { publicKey: ml_kem768.keygen(seed).publicKey, secretKey: seed };
      },
      encapsulate: (pk) => {
        const r = ml_kem768.encapsulate(pk);
        return { cipherText: r.cipherText, sharedSecret: r.sharedSecret };
      },
      decapsulate: (ct, sk) => ml_kem768.decapsulate(ct, kemSk(sk)),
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
    hash: (data) =>
      new Uint8Array(
        nodeCrypto
          .createHash('sha3-256')
          .update(typeof data === 'string' ? data : Buffer.from(data))
          .digest(),
      ),
    hkdf: (ikm, salt, info, len) =>
      new Uint8Array(nodeCrypto.hkdfSync('sha256', Buffer.from(ikm), Buffer.from(salt), info, len)),
    dsa: {
      keygen: () => {
        const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519');
        return { publicKey: der(publicKey), secretKey: der(privateKey) };
      },
      sign: (sk, msg) => new Uint8Array(nodeCrypto.sign(null, Buffer.from(msg), priv(sk))),
      verify: (pk, msg, sig) => safe(() => nodeCrypto.verify(null, Buffer.from(msg), pub(pk), Buffer.from(sig))),
    },
    kem: {
      keygen: () => {
        const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('x25519');
        return { publicKey: der(publicKey), secretKey: der(privateKey) };
      },
      encapsulate: (pk) => {
        const eph = nodeCrypto.generateKeyPairSync('x25519');
        const ss = nodeCrypto.diffieHellman({ privateKey: eph.privateKey, publicKey: pub(pk) });
        return { cipherText: der(eph.publicKey), sharedSecret: new Uint8Array(ss) };
      },
      decapsulate: (ct, sk) => new Uint8Array(nodeCrypto.diffieHellman({ privateKey: priv(sk), publicKey: pub(ct) })),
    },
  };
}

/**
 * Picks the implementation: native when this Node has it (UMBRA_CRYPTO=noble forces
 * the JavaScript one), otherwise noble. noble is loaded alongside native when installed,
 * for keys stored in the older expanded format.
 */
async function init() {
  if (P) return P;
  let nobleErr = null;
  try {
    N = await loadNoble();
  } catch (e) {
    nobleErr = e;
  }
  if (process.env.UMBRA_TEST_CRYPTO === '1' && process.env.UMBRA_TEST_CRYPTO_FORCE === '1') P = loadTestProvider();
  if (!P && process.env.UMBRA_CRYPTO !== 'noble') {
    try {
      P = loadNative();
    } catch (_) {
      /* this Node has no native ML-DSA */
    }
  }
  if (!P && N) P = N;
  if (!P) {
    if (process.env.UMBRA_TEST_CRYPTO === '1') {
      console.warn('[umbra] no post-quantum crypto available - using TEST classical crypto. NOT QUANTUM SAFE.');
      P = loadTestProvider();
    } else {
      throw new Error(
        'Post-quantum crypto unavailable. Use Node.js 24 or newer, or run `npm install`. (' +
          (nobleErr && nobleErr.message) +
          ')',
      );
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
let fastSha3Hex = null;
function setupFastHash() {
  fastSha3 = null;
  fastSha3Hex = null;
  try {
    const nc = require('crypto');
    if (!nc.getHashes().includes('sha3-256')) return;
    // one-shot crypto.hash (Node 20.12+/21.7+) skips the Hash object: ~0.5 µs less per call,
    // which adds up over the ~60,000 hashes in a full block (tx IDs, Merkle and state trees)
    const oneShot = typeof nc.hash === 'function';
    const f = oneShot
      ? (d) => {
          const b = nc.hash('sha3-256', d, 'buffer');
          return new Uint8Array(b.buffer, b.byteOffset, b.length);
        }
      : (d) =>
          new Uint8Array(
            nc
              .createHash('sha3-256')
              .update(typeof d === 'string' ? Buffer.from(d, 'utf8') : d)
              .digest(),
          );
    const fh = oneShot ? (d) => nc.hash('sha3-256', d, 'hex') : (d) => toHex(f(d));
    for (const v of ['', 'umbra', 'x'.repeat(1000), 'é☃\u0000', new Uint8Array([0, 1, 2, 255])]) {
      const want = Buffer.from(P.hash(v));
      if (Buffer.compare(Buffer.from(f(v)), want) !== 0 || fh(v) !== want.toString('hex')) return;
    }
    fastSha3 = f;
    fastSha3Hex = fh;
  } catch (_) {
    fastSha3 = null;
    fastSha3Hex = null;
  }
}
const hash = (d) => (fastSha3 ? fastSha3(d) : provider().hash(d));
const hashHex = (d) => (fastSha3Hex ? fastSha3Hex(d) : toHex(provider().hash(d)));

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
  return {
    kdf: 'scrypt',
    N: SCRYPT.N,
    r: SCRYPT.r,
    p: SCRYPT.p,
    salt: salt.toString('hex'),
    ...aeadSeal(key, plaintextU8, 'umbra-keystore'),
  };
}

function decryptWithPassword(password, box) {
  const key = nodeCrypto.scryptSync(password, Buffer.from(box.salt, 'hex'), 32, {
    N: box.N,
    r: box.r,
    p: box.p,
    maxmem: SCRYPT.maxmem,
  });
  return aeadOpen(key, box, 'umbra-keystore');
}

/** For tests: both implementations, when present. */
const implementations = () => ({
  active: P,
  noble: N,
  native: (() => {
    try {
      return loadNative();
    } catch (_) {
      return null;
    }
  })(),
});

module.exports = {
  init,
  provider,
  implementations,
  hash,
  hashHex,
  addressFromPub,
  utf8,
  toHex,
  fromHex,
  aeadSeal,
  aeadOpen,
  encryptWithPassword,
  decryptWithPassword,
};
