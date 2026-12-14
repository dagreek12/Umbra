'use strict';
/**
 * Wallet / keystore.
 *
 * The founder wallet (100M UMB) is the owner's private wallet. Its ML-DSA secret
 * key is stored ONLY encrypted (scrypt -> AES-256-GCM) in founder.keystore.json
 * and is decrypted into memory when the owner unlocks the app.
 *
 * Devnet bootstrap validator keys are kept in devnet-validators.json, unencrypted,
 * because they exist only to run the local test network. Never reuse them on a
 * public network.
 */
const fs = require('fs');
const path = require('path');
const C = require('./crypto');

/**
 * A new key pair. sig: 'ml-dsa-65' (default, NIST category 3) or 'ml-dsa-44' (category 2:
 * 27% smaller signatures, about a third less work to verify; see core/crypto.js).
 */
function newKeypair({ sig = 'ml-dsa-65' } = {}) {
  const kp = C.provider().dsa.keygen(sig);
  return { address: C.addressFromPub(kp.publicKey), publicKey: kp.publicKey, secretKey: kp.secretKey };
}
/** The signature parameter set of a public key, for display: 'ML-DSA-65', 'ML-DSA-44' or the provider's name. */
function sigName(publicKey) {
  const a = C.dsaAlgOfPub(publicKey);
  return a ? a.toUpperCase() : C.provider().sigAlg;
}

function serializePlain(kp) {
  return { address: kp.address, publicKey: C.toHex(kp.publicKey), secretKey: C.toHex(kp.secretKey) };
}

function deserializePlain(o) {
  return { address: o.address, publicKey: C.fromHex(o.publicKey), secretKey: C.fromHex(o.secretKey) };
}

/**
 * Write a file that must never be found half written: to a file beside it, made durable,
 * then renamed over it. excl: refuse if the file is there already (a keystore is never
 * written over).
 */
function writeDurably(file, text, { mode = 0o600, excl = false } = {}) {
  if (excl && fs.existsSync(file)) throw new Error(`${path.basename(file)} exists already`);
  const tmp = `${file}.${process.pid}.tmp`;
  const fd = fs.openSync(tmp, 'w', mode);
  try {
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (excl && fs.existsSync(file)) {
    fs.rmSync(tmp, { force: true });
    throw new Error(`${path.basename(file)} exists already`);
  }
  fs.renameSync(tmp, file);
}

/**
 * A node's network identity (not a wallet: it holds no coins), kept in `file`; made anew if
 * the file is missing or damaged, rather than leaving the node unable to start.
 */
function loadNodeKey(file, log = () => {}) {
  if (fs.existsSync(file)) {
    try {
      const k = deserializePlain(JSON.parse(fs.readFileSync(file, 'utf8')));
      if (k.address === C.addressFromPub(k.publicKey) && k.secretKey.length) return k;
      throw new Error('its keys do not belong together');
    } catch (e) {
      log(`${path.basename(file)} could not be read (${e.message}): this node gets a new network identity`);
    }
  }
  const k = newKeypair();
  writeDurably(file, JSON.stringify(serializePlain(k), null, 2));
  return k;
}

class Keystore {
  constructor(dir) {
    this.dir = dir;
    this.file = path.join(dir, 'founder.keystore.json');
  }

  exists() {
    return fs.existsSync(this.file);
  }

  publicInfo() {
    if (!this.exists()) return null;
    const j = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    return { address: j.address, publicKey: j.publicKey, alg: j.alg, created: j.created, restored: !!j.restored };
  }

  /** opts.sig: the signature parameter set for this wallet ('ml-dsa-65' by default, or 'ml-dsa-44'). */
  create(password, { sig } = {}) {
    return this._write(password, newKeypair({ sig }));
  }

  /**
   * A wallet re-made from its recovery phrase (core/phrase.js): the same key and address,
   * a new passphrase. The webhost key-exchange key is new (it isn't derived from the phrase;
   * a webhost re-registers to publish it).
   */
  restore(password, seed, sig = 'ml-dsa-65') {
    const kp = C.provider().dsa.fromSeed(sig, seed);
    return this._write(password, { address: C.addressFromPub(kp.publicKey), ...kp }, { restored: true });
  }

  _write(password, kp, { restored = false } = {}) {
    if (this.exists()) throw new Error('keystore already exists');
    if (typeof password !== 'string' || password.length < 10)
      throw new Error('passphrase must be at least 10 characters');
    const kem = C.provider().kem.keygen(); // used if the owner runs a webhost
    kp.kemPublicKey = kem.publicKey;
    kp.kemSecretKey = kem.secretKey;
    const record = {
      version: 1,
      alg: sigName(kp.publicKey),
      kemAlg: C.provider().kemAlg,
      address: kp.address,
      publicKey: C.toHex(kp.publicKey),
      kemPublicKey: C.toHex(kem.publicKey),
      created: new Date().toISOString(),
      // these keys existed before this file: a wallet looking for private notes can't skip the past
      ...(restored ? { restored: true } : {}),
      crypto: C.encryptWithPassword(password, kp.secretKey),
      kemCrypto: C.encryptWithPassword(password, kem.secretKey),
    };
    fs.mkdirSync(this.dir, { recursive: true });
    // never half written, and never written over another wallet's keystore
    writeDurably(this.file, JSON.stringify(record, null, 2), { excl: true });
    return kp;
  }

  unlock(password) {
    const j = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    let sk, kemSk;
    try {
      sk = C.decryptWithPassword(password, j.crypto);
      kemSk = C.decryptWithPassword(password, j.kemCrypto);
    } catch (_) {
      throw new Error('wrong passphrase');
    }
    return {
      address: j.address,
      publicKey: C.fromHex(j.publicKey),
      secretKey: sk,
      kemPublicKey: C.fromHex(j.kemPublicKey),
      kemSecretKey: kemSk,
    };
  }
}

module.exports = { Keystore, newKeypair, sigName, serializePlain, deserializePlain, writeDurably, loadNodeKey };
