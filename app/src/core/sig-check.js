'use strict';
/**
 * The signature check for one gossiped transaction, from the plain strings a worker
 * thread receives (see chain.txSigJob): decode the key and signature (rejecting
 * non-canonical encodings, as the chain does), check that a key carried by the
 * transaction hashes to its sender's address, then verify ML-DSA over the tx ID.
 *
 * Doing all of this on a worker keeps the decoding (about 10 µs of base64 and hex work per
 * transaction) off the main thread too, not just the ~180 µs verification itself.
 */
const C = require('./crypto');

const HEX_RE = /^[0-9a-f]+$/;
function bin(str, b64, trusted = false) {
  if (typeof str !== 'string' || !str.length) throw new Error('empty');
  let b;
  if (b64) {
    b = Buffer.from(str, 'base64');
    if (b.toString('base64') !== str) throw new Error('non-canonical base64');
  } else {
    // a key taken from the chain's own state was validated when it was stored; anything
    // that came from a peer gets the full check (a regex over 3,904 characters costs ~20 µs)
    if (!trusted && (str.length % 2 || !HEX_RE.test(str))) throw new Error('bad hex');
    b = Buffer.from(str, 'hex');
    if (b.length * 2 !== str.length) throw new Error('bad hex');
  }
  return new Uint8Array(b.buffer, b.byteOffset, b.length);
}

// keys from the chain's own state, decoded once (they repeat: every transaction from a
// sender after its first uses the same one)
const known = new Map();
function knownPub(hex) {
  let p = known.get(hex);
  if (!p) {
    p = new Uint8Array(bin(hex, false, true)); // a copy: never a view into a shared buffer
    known.set(hex, p);
    if (known.size > 4096) known.delete(known.keys().next().value);
  }
  return p;
}

/**
 * job: { kenc: 'bin'|'raw'|'hex'|'b64', key, own, from, msg (tx id hex), sig, v2 } -> { ok, pubHex }
 * 'bin', 'raw': the chain's stored key, as a one-byte text (how it comes to a worker thread) or
 * as bytes; 'hex' without `own`: the same as hex text.
 */
function checkJob(j) {
  try {
    const pub =
      j.kenc === 'bin' && !j.own
        ? new Uint8Array(Buffer.from(j.key, 'latin1'))
        : j.kenc === 'raw' && !j.own
          ? j.key
          : j.kenc === 'hex' && !j.own
            ? knownPub(j.key)
            : bin(j.key, j.kenc === 'b64');
    let pubHex;
    if (j.own) {
      if (C.addressFromPub(pub) !== j.from) return { ok: false };
      pubHex = j.kenc === 'b64' ? Buffer.from(pub.buffer, pub.byteOffset, pub.length).toString('hex') : j.key;
    }
    if (typeof j.msg !== 'string' || j.msg.length !== 64 || !HEX_RE.test(j.msg)) return { ok: false };
    const sig = bin(j.sig, j.v2);
    const ok = C.provider().dsa.verify(pub, bin(j.msg, false), sig);
    return { ok: !!ok, pubHex };
  } catch (_) {
    return { ok: false };
  }
}

module.exports = { checkJob, bin, HEX_RE };
