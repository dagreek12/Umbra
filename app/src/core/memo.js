// @ts-check
'use strict';
/**
 * Private notes on payments (feature "memos").
 *
 * The payer encrypts a short note (up to 256 bytes of text) to the recipient's note key,
 * which arrives with the payment request (core/payreq.js):
 *
 *   ML-KEM-768 encapsulation to the recipient's key -> shared secret
 *   key = HKDF-SHA256(shared secret, "umbra/memo/v1", recipient address)
 *   AES-256-GCM over the note padded to 256 bytes, bound to the recipient address
 *
 * Every note is the same size, so its length says nothing about what it says. The note
 * travels in the payment's data as {memo: base64}; the payment's own signature covers it,
 * and only the recipient's key opens it (a wrong key fails the GCM check).
 *
 * Layout: u16 ciphertext length | KEM ciphertext | 12-byte IV | 16-byte tag | 258 bytes
 * (u16 text length, text, zero padding), all base64 in the transaction.
 */
const C = require('./crypto');

const NOTE_MAX = 256;
const BODY = 2 + NOTE_MAX;
const SALT = C.utf8('umbra/memo/v1');
const aad = (to) => 'umbra-memo:' + to;

function sealMemo(kemPub, to, text) {
  const t = Buffer.from(String(text), 'utf8');
  if (!t.length) throw new Error('the note is empty');
  if (t.length > NOTE_MAX) throw new Error(`a note holds at most ${NOTE_MAX} bytes (this one is ${t.length})`);
  const P = C.provider();
  const e = P.kem.encapsulate(kemPub);
  const key = P.hkdf(e.sharedSecret, SALT, to, 32);
  const body = Buffer.alloc(BODY);
  body.writeUInt16BE(t.length, 0);
  t.copy(body, 2);
  const box = C.aeadSeal(key, body, aad(to));
  const ct = Buffer.from(e.cipherText);
  const head = Buffer.alloc(2);
  head.writeUInt16BE(ct.length, 0);
  return Buffer.concat([
    head,
    ct,
    Buffer.from(box.iv, 'hex'),
    Buffer.from(box.tag, 'hex'),
    Buffer.from(box.ct, 'hex'),
  ]).toString('base64');
}

/** The note's text, or null if it isn't for this key (or isn't a note at all). */
function openMemo(kemSecret, to, memo) {
  try {
    const b = Buffer.from(String(memo), 'base64');
    if (b.length < 2) return null;
    const n = b.readUInt16BE(0);
    if (b.length !== 2 + n + 12 + 16 + BODY) return null;
    const ct = b.subarray(2, 2 + n);
    const iv = b.subarray(2 + n, 14 + n);
    const tag = b.subarray(14 + n, 30 + n);
    const body = b.subarray(30 + n);
    const P = C.provider();
    const key = P.hkdf(P.kem.decapsulate(new Uint8Array(ct), kemSecret), SALT, to, 32);
    const plain = Buffer.from(
      C.aeadOpen(key, { iv: iv.toString('hex'), tag: tag.toString('hex'), ct: body.toString('hex') }, aad(to)),
    );
    const len = plain.readUInt16BE(0);
    if (len < 1 || len > NOTE_MAX) return null;
    return plain.subarray(2, 2 + len).toString('utf8');
  } catch (_) {
    return null;
  }
}

module.exports = { sealMemo, openMemo, NOTE_MAX };
