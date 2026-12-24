'use strict';
/**
 * Umbra post-quantum crypto layer.
 *
 *  Signatures : ML-DSA-65  (FIPS 204, formerly CRYSTALS-Dilithium), or ML-DSA-44 for accounts
 *               that choose the smaller, faster parameter set (see "parameter sets" below)
 *  Key exchange: ML-KEM-768 (FIPS 203, formerly CRYSTALS-Kyber)
 *  Hashing    : SHA3-256   (FIPS 202)
 *  KDF        : HKDF-SHA256
 *  Symmetric  : AES-256-GCM (256-bit keys keep ~128-bit security against Grover)
 *
 * Two implementations, used interchangeably:
 *  - native: Node 24+ with OpenSSL 3.5 has ML-DSA and ML-KEM built in. About 15x
 *    faster to verify than the JavaScript version; used on servers when available.
 *  - noble: @noble/post-quantum and @noble/hashes (audited, pure JS). Works
 *    everywhere, and is what the desktop app uses: Electron's crypto is BoringSSL, not
 *    OpenSSL (see nativeFits). ESM-only, so loaded with dynamic import().
 * Both use the standards' raw key and signature encodings, so either one verifies the
 * other's signatures and opens the other's key exchanges.
 *
 * Secret keys: new keys are stored as their seed (32 bytes for ML-DSA, 64 for ML-KEM),
 * which both implementations expand into the same key (FIPS 204 KeyGen from xi, FIPS 203
 * KeyGen from d||z). Keys made before this were stored expanded (4032 / 2400 bytes);
 * those still work, signed through noble.
 *
 * Parameter sets: ML-DSA-65 (NIST category 3) is the default for every key. ML-DSA-44
 * (category 2: 2,420-byte signatures instead of 3,309, about 35% less time to verify) can
 * be chosen for wallet accounts. A public key's length says which set it is (1,952 or
 * 1,312 bytes), and an address is a hash of the key, so an address can never change set.
 * ML-DSA-44 secret keys are stored as the byte 44 followed by the 32-byte seed.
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
const DSA44_TAG = 44;
const DSA_PUB = { 'ml-dsa-65': 1952, 'ml-dsa-44': 1312 };
const DSA_SIG = { 'ml-dsa-65': 3309, 'ml-dsa-44': 2420 };
/** The parameter set a public key belongs to, from its length, or null. */
const dsaAlgOfPub = (pk) => (pk && pk.length === 1952 ? 'ml-dsa-65' : pk && pk.length === 1312 ? 'ml-dsa-44' : null);
/** [parameter set, 32-byte seed] for a secret key, or null for a key stored expanded (older format). */
const dsaSeedOf = (sk) =>
  sk.length === DSA_SEED
    ? ['ml-dsa-65', sk]
    : sk.length === DSA_SEED + 1 && sk[0] === DSA44_TAG
      ? ['ml-dsa-44', sk.subarray(1)]
      : null;
const DSA_ALGS = Object.keys(DSA_PUB);
const checkAlg = (alg) => {
  if (!DSA_ALGS.includes(alg)) throw new Error(`unknown signature parameter set "${alg}" (use ml-dsa-65 or ml-dsa-44)`);
  return alg;
};
/** A new secret key for a parameter set, from a fresh 32-byte seed. */
const dsaSecretFromSeed = (alg, seed) =>
  alg === 'ml-dsa-44' ? new Uint8Array([DSA44_TAG, ...seed]) : new Uint8Array(seed);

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

/** Native ML-DSA-65 + ML-DSA-44 / ML-KEM-768 (Node 24+ built on OpenSSL 3.5). Throws if unavailable. */
/**
 * Whether "native" may be used here: Node's own OpenSSL, with ML-DSA, ML-KEM and SHA-3 from
 * the one library. Electron's Node is built on BoringSSL. Up to Electron 39 it had no ML-DSA
 * and the app used the JavaScript implementation without being asked; from Electron 45 it has
 * ML-DSA and ML-KEM but still no SHA-3, so "native" would start and then fail on the first
 * hash. And BoringSSL's ML-DSA and ML-KEM have not been through this project's interop test
 * (scripts/interoptest.js). So the desktop app keeps to the JavaScript implementation, as
 * every release of it has, and so does any other Node whose crypto has no SHA-3.
 */
function nativeFits() {
  if (process.versions.electron) return false;
  try {
    return nodeCrypto.getHashes().includes('sha3-256') && nodeCrypto.createHash('sha3-256').digest().length === 32;
  } catch (_) {
    return false;
  }
}

function loadNative() {
  if (!nativeFits()) throw new Error("this Node's crypto is not OpenSSL with SHA-3 (Electron's is BoringSSL)");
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
  /** A key object for a raw public key (no cache), or null if it isn't an ML-DSA key we know. */
  const importPublic = (pk) => {
    const alg = dsaAlgOfPub(pk);
    return alg ? c.createPublicKey({ key: B(pk), format: 'raw-public', asymmetricKeyType: alg }) : null;
  };
  const dsaPub = (pk) => pubKeys(fp(B(pk)), () => importPublic(pk));
  const dsaSec = (sk) => {
    const s = dsaSeedOf(sk);
    return secKeys('d' + B(sk).toString('base64'), () =>
      c.createPrivateKey({ key: B(s[1]), format: 'raw-seed', asymmetricKeyType: s[0] }),
    );
  };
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
    keygen: (alg = 'ml-dsa-65') => {
      const sk = dsaSecretFromSeed(checkAlg(alg), c.randomBytes(DSA_SEED));
      return {
        publicKey: new Uint8Array(c.createPublicKey(dsaSec(sk)).export({ format: 'raw-public' })),
        secretKey: sk,
      };
    },
    sign: (sk, msg) =>
      dsaSeedOf(sk) ? new Uint8Array(c.sign(null, B(msg), dsaSec(sk))) : needNoble('signing key').dsa.sign(sk, msg),
    verify: (pk, msg, sig) =>
      safe(() => {
        const alg = dsaAlgOfPub(pk);
        return !!alg && sig.length === DSA_SIG[alg] && c.verify(null, B(msg), dsaPub(pk), B(sig));
      }),
    publicOf: (sk) =>
      dsaSeedOf(sk) ? new Uint8Array(c.createPublicKey(dsaSec(sk)).export({ format: 'raw-public' })) : null,
    /** [parameter set, seed] of a secret key, or null for one stored expanded (no recovery phrase). */
    seedOf: dsaSeedOf,
    /** The key pair FIPS 204 KeyGen makes from a 32-byte seed (wallet keys derived from a recovery phrase). */
    fromSeed: (alg, seed) => {
      if (!seed || seed.length !== DSA_SEED) throw new Error('an ML-DSA seed is 32 bytes');
      const sk = dsaSecretFromSeed(checkAlg(alg), seed);
      return {
        publicKey: new Uint8Array(c.createPublicKey(dsaSec(sk)).export({ format: 'raw-public' })),
        secretKey: sk,
      };
    },
    importPublic,
    /**
     * Verify on libuv's thread pool: OpenSSL does the work off the main thread and the
     * callback gets (err, ok). key: a key object from importPublic.
     */
    verifyAsync: (key, msg, sig, cb) => c.verify(null, B(msg), key, B(sig), cb),
  };
  const kemFromSeed = (seed) => {
    if (!seed || seed.length !== KEM_SEED) throw new Error('an ML-KEM seed is 64 bytes');
    return {
      publicKey: new Uint8Array(c.createPublicKey(kemSec(seed)).export({ format: 'raw-public' })),
      secretKey: new Uint8Array(seed),
    };
  };
  const kem = {
    keygen: () => kemFromSeed(c.randomBytes(KEM_SEED)),
    /** The key pair FIPS 203 KeyGen makes from a 64-byte seed (d || z). */
    fromSeed: kemFromSeed,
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
  // self-test: sign/verify with both parameter sets, a tampered message must fail, KEM round trip
  const m = utf8('umbra-native-selftest');
  for (const alg of DSA_ALGS) {
    const kp = dsa.keygen(alg);
    const sig = dsa.sign(kp.secretKey, m);
    if (
      sig.length !== DSA_SIG[alg] ||
      kp.publicKey.length !== DSA_PUB[alg] ||
      !dsa.verify(kp.publicKey, m, sig) ||
      dsa.verify(kp.publicKey, utf8('other'), sig)
    )
      throw new Error(`native ${alg} self-test failed`);
  }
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
    asyncVerify: true,
    sigAlg: 'ML-DSA-65 (FIPS 204, OpenSSL ' + process.versions.openssl + ')',
    sigAlgs: ['ML-DSA-65', 'ML-DSA-44'],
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
  const { ml_dsa65, ml_dsa44 } = await import('@noble/post-quantum/ml-dsa.js');
  const { ml_kem768 } = await import('@noble/post-quantum/ml-kem.js');
  const { sha3_256 } = await import('@noble/hashes/sha3.js');
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const { hkdf } = await import('@noble/hashes/hkdf.js');
  // [noble implementation, its sign/verify adapted to this release's argument order]
  const algs = { 'ml-dsa-65': [ml_dsa65, adaptDsa(ml_dsa65)], 'ml-dsa-44': [ml_dsa44, adaptDsa(ml_dsa44)] };
  const dsaExpand = lru(256);
  const kemExpand = lru(256);
  const kemSk = (sk) => (sk.length === KEM_SEED ? kemExpand(toHex(sk), () => ml_kem768.keygen(sk).secretKey) : sk);
  const dsa = {
    keygen: (alg = 'ml-dsa-65') => {
      const seed = new Uint8Array(nodeCrypto.randomBytes(DSA_SEED));
      return { publicKey: algs[checkAlg(alg)][0].keygen(seed).publicKey, secretKey: dsaSecretFromSeed(alg, seed) };
    },
    sign: (sk, msg) => {
      const s = dsaSeedOf(sk);
      if (!s) return algs['ml-dsa-65'][1].sign(sk, msg); // stored expanded (older format)
      const [m, raw] = algs[s[0]];
      return raw.sign(
        dsaExpand(s[0] + toHex(s[1]), () => m.keygen(s[1]).secretKey),
        msg,
      );
    },
    verify: (pk, msg, sig) => {
      const alg = dsaAlgOfPub(pk);
      return !!alg && sig.length === DSA_SIG[alg] && algs[alg][1].verify(pk, msg, sig);
    },
    publicOf: (sk) => {
      const s = dsaSeedOf(sk);
      return s ? algs[s[0]][0].keygen(s[1]).publicKey : null;
    },
    seedOf: dsaSeedOf,
    fromSeed: (alg, seed) => {
      if (!seed || seed.length !== DSA_SEED) throw new Error('an ML-DSA seed is 32 bytes');
      const sk = dsaSecretFromSeed(checkAlg(alg), seed);
      return { publicKey: algs[alg][0].keygen(new Uint8Array(seed)).publicKey, secretKey: sk };
    },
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
    sigAlgs: ['ML-DSA-65', 'ML-DSA-44'],
    kemAlg: 'ML-KEM-768 (FIPS 203)',
    hash: (data) => sha3_256(typeof data === 'string' ? utf8(data) : data),
    hkdf: (ikm, salt, info, len) => hkdf(sha256, ikm, salt, utf8(info), len),
    dsa,
    kem: {
      keygen: () => {
        const seed = new Uint8Array(nodeCrypto.randomBytes(KEM_SEED));
        return { publicKey: ml_kem768.keygen(seed).publicKey, secretKey: seed };
      },
      fromSeed: (seed) => {
        if (!seed || seed.length !== KEM_SEED) throw new Error('an ML-KEM seed is 64 bytes');
        return { publicKey: ml_kem768.keygen(new Uint8Array(seed)).publicKey, secretKey: new Uint8Array(seed) };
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
  // stand-in keys from a seed: the PKCS#8 form of an Ed25519 / X25519 key is a fixed prefix + 32 bytes
  const fromSeed32 = (prefixHex, seed) => {
    const sk = nodeCrypto.createPrivateKey({
      key: Buffer.concat([Buffer.from(prefixHex, 'hex'), Buffer.from(seed).subarray(0, 32)]),
      format: 'der',
      type: 'pkcs8',
    });
    return { publicKey: der(nodeCrypto.createPublicKey(sk)), secretKey: der(sk) };
  };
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
      keygen: (alg = 'ml-dsa-65') => {
        checkAlg(alg); // stand-in keys whichever set is asked for
        const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519');
        return { publicKey: der(publicKey), secretKey: der(privateKey) };
      },
      sign: (sk, msg) => new Uint8Array(nodeCrypto.sign(null, Buffer.from(msg), priv(sk))),
      verify: (pk, msg, sig) => safe(() => nodeCrypto.verify(null, Buffer.from(msg), pub(pk), Buffer.from(sig))),
      publicOf: (sk) => der(nodeCrypto.createPublicKey(priv(sk))),
      // a stand-in key's PKCS#8 form ends with its 32-byte seed
      seedOf: (sk) => (sk && sk.length === 48 ? ['ml-dsa-65', sk.subarray(16)] : null),
      fromSeed: (alg, seed) => {
        checkAlg(alg);
        if (!seed || seed.length !== DSA_SEED) throw new Error('an ML-DSA seed is 32 bytes');
        return fromSeed32('302e020100300506032b657004220420', seed);
      },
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
      fromSeed: (seed) => {
        if (!seed || seed.length !== KEM_SEED) throw new Error('an ML-KEM seed is 64 bytes');
        return fromSeed32('302e020100300506032b656e04220420', seed);
      },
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
let fastOneShot = false; // Node's one-shot hash is there: its hex form is the cheapest way to get a digest
function setupFastHash() {
  fastSha3 = null;
  fastSha3Hex = null;
  fastOneShot = false;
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
    fastOneShot = oneShot;
  } catch (_) {
    fastSha3 = null;
    fastSha3Hex = null;
    fastOneShot = false;
  }
}
const hash = (d) => (fastSha3 ? fastSha3(d) : provider().hash(d));
const hashHex = (d) => (fastSha3Hex ? fastSha3Hex(d) : toHex(provider().hash(d)));
/**
 * SHA3-256 of `d`, written into `target` (a Buffer) at `offset`. For the state tree, which
 * keeps its hashes as bytes: with Node's one-shot hash the digest is taken as hex text and
 * written from that (0.6 µs; taking it as a Buffer costs 1.7 µs, most of it making the Buffer).
 */
const hashInto = (d, target, offset) => {
  if (fastOneShot) target.write(fastSha3Hex(d), offset, 'hex');
  else target.set(fastSha3 ? fastSha3(d) : provider().hash(d), offset);
};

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
  // the full 16-byte tag only: without authTagLength, GCM would accept a tag cut down to 4
  // bytes from whoever supplied the box (tunnel frames come from peers)
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', Buffer.from(key32), Buffer.from(box.iv, 'hex'), {
    authTagLength: 16,
  });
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
  hashInto,
  addressFromPub,
  dsaAlgOfPub,
  dsaSeedOf,
  DSA_ALGS,
  DSA_PUB,
  DSA_SIG,
  utf8,
  toHex,
  fromHex,
  aeadSeal,
  aeadOpen,
  encryptWithPassword,
  decryptWithPassword,
};
