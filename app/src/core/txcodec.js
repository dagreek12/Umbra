// @ts-check
'use strict';
/**
 * Binary wire encoding for transactions.
 *
 * Transactions on the chain are unchanged (v2 objects; their ID is the hash of their
 * canonical JSON). This is only how they travel between nodes: about 30% smaller than
 * JSON with base64 signatures, and cheaper to parse. The receiver rebuilds the exact
 * same object and recomputes its ID, so nothing is trusted on the way.
 *
 * Only plain v2 transactions with the usual fields are encoded; anything else returns
 * null and travels as JSON, so no transaction can ever be altered by the encoding.
 *
 * Layout (big-endian):
 *   u8  version (2)      u8  type code         u8  flags (1 = to, 2 = pubKey, 4 = data, 8 = amount,
 *                                                         16 = no signature: removed from an old block;
 *                                                         only accepted when reading stored or synced
 *                                                         blocks, never on the relay;
 *                                                         32 = batch outputs, binary: data is exactly
 *                                                         {outputs: [[address, amount], ...]})
 *   20B from             [20B to]               f64 amount   f64 fee   f64 nonce   f64 timestamp
 *   [u16 len + pubKey]   [u32 len + data JSON | u16 n + n x (20B address + f64 amount)]   [u16 len + signature]
 * chainId is not sent: a link only ever carries one chain.
 */
const { snapshot, unchanged } = require('./snap');

const TYPES = [
  'transfer',
  'stake',
  'unstake',
  'register_webhost',
  'register_site',
  'evidence',
  'unjail',
  'service_claim',
  'multi_transfer',
  // shared accounts (core/shared.js); new types only ever go at the end
  'shared_create',
  'shared_propose',
  'shared_approve',
  'shared_cancel',
  'shielded', // private payments (core/shielded.js)
];
// no prototype: `'constructor' in CODE` would otherwise be true and encode as type 0
const CODE = Object.assign(Object.create(null), Object.fromEntries(TYPES.map((t, i) => [t, i])));
const KNOWN = new Set([
  'v',
  'type',
  'chainId',
  'from',
  'to',
  'amount',
  'fee',
  'nonce',
  'timestamp',
  'data',
  'pubKey',
  'sig',
  'id',
]);
const ADDR = /^umb1[0-9a-f]{40}$/;

const num = (x) => typeof x === 'number' && Number.isFinite(x);
/** A batch payment's data in exactly the shape that has a binary form (28 bytes per recipient instead of ~60 as JSON). */
function batchOutputs(tx) {
  const d = tx.data;
  if (tx.type !== 'multi_transfer' || !d || typeof d !== 'object' || Array.isArray(d)) return null;
  const keys = Object.keys(d);
  if (keys.length !== 1 || keys[0] !== 'outputs' || !Array.isArray(d.outputs) || d.outputs.length > 65535) return null;
  for (const o of d.outputs)
    if (
      !Array.isArray(o) ||
      o.length !== 2 ||
      typeof o[0] !== 'string' ||
      !ADDR.test(o[0]) ||
      !num(o[1]) ||
      Object.is(o[1], -0)
    )
      return null;
  return d.outputs;
}

/*
 * A transaction is encoded several times on its way through a node: for its size when a
 * block is built or checked, for each peer that fetches it, and for the block store. The
 * encoding is remembered per object together with the exact values it was made from
 * (compared by identity; data by content); if anything in the object changed, the values
 * differ and it is simply encoded again. The block store forgets the transactions it has
 * written (forgetEncoded), so what is held is about one mempool's worth.
 * A transaction decoded from bytes that it would encode back to exactly (decodeTx with
 * remember) starts out with those bytes remembered, so it is never encoded at all, and its
 * signature's bytes are at hand for checking it (sigBytesOf) without any base64 work.
 * The returned buffer is shared: callers copy from it and never modify it.
 */
const ENC = new WeakMap();
// the key count leaves out 'id', which isn't encoded (it is added after decoding)
const keyCount = (tx) => {
  let n = 0;
  for (const k in tx) {
    if (!KNOWN.has(k)) return -1;
    if (k !== 'id') n++;
  }
  return n;
};
function encodedHit(tx, c) {
  if (
    tx.sig !== c.sig ||
    tx.from !== c.from ||
    tx.to !== c.to ||
    tx.type !== c.type ||
    tx.v !== c.v ||
    tx.pubKey !== c.pubKey ||
    !Object.is(tx.amount, c.amount) ||
    !Object.is(tx.fee, c.fee) ||
    !Object.is(tx.nonce, c.nonce) ||
    !Object.is(tx.timestamp, c.timestamp)
  )
    return false;
  if ((tx.data !== undefined || c.ds !== undefined) && (tx.data === undefined || !unchanged(tx.data, c.ds)))
    return false;
  return keyCount(tx) === c.n;
}
/** b: the encoding; sl: its signature's length (the signature is the last field). */
function remember(tx, b, sl) {
  const { sig, from, to, type, v, pubKey, amount, fee, nonce, timestamp } = tx;
  const ds = tx.data === undefined ? undefined : snapshot(tx.data); // (core/snap.js)
  ENC.set(tx, { sig, from, to, type, v, pubKey, amount, fee, nonce, timestamp, ds, n: keyCount(tx), b, sl });
}
/** The signature's bytes, if this transaction's encoding is remembered and still matches it; else null. */
function sigBytesOf(tx) {
  const c = tx && typeof tx === 'object' ? ENC.get(tx) : undefined;
  return c && encodedHit(tx, c) ? c.b.subarray(c.b.length - c.sl) : null;
}
/** Drop the remembered encodings of transactions that are done with (written to a block). */
function forgetEncoded(txs) {
  if (Array.isArray(txs)) for (const t of txs) if (t && typeof t === 'object') ENC.delete(t);
}

/** Encode a v2 transaction, or null when it can't be represented exactly. */
function encodeTx(tx, opts) {
  if (tx && typeof tx === 'object' && typeof tx.sig === 'string') {
    const c = ENC.get(tx);
    if (c && encodedHit(tx, c)) return c.b;
    const b = encodeTxFresh(tx, opts);
    if (b) remember(tx, b, Buffer.byteLength(tx.sig, 'base64')); // canonical base64 (encodeTxFresh checked)
    return b;
  }
  return encodeTxFresh(tx, opts);
}

function encodeTxFresh(tx, { allowNoSig = false } = {}) {
  const noSig = tx && tx.sig === undefined && allowNoSig;
  if (!tx || tx.v !== 2 || !(tx.type in CODE) || !ADDR.test(tx.from) || (!noSig && typeof tx.sig !== 'string'))
    return null;
  for (const k of Object.keys(tx)) if (!KNOWN.has(k)) return null;
  if (![tx.amount ?? 0, tx.fee, tx.nonce, tx.timestamp].every(num)) return null;
  if (tx.amount === undefined && tx.type === 'transfer') return null;
  if (tx.to !== undefined && !ADDR.test(tx.to)) return null;
  if (tx.pubKey !== undefined && typeof tx.pubKey !== 'string') return null;
  const sig = noSig ? null : Buffer.from(tx.sig, 'base64');
  if (sig && sig.toString('base64') !== tx.sig) return null;
  let pub = null;
  if (tx.pubKey !== undefined) {
    pub = Buffer.from(tx.pubKey, 'base64');
    if (pub.toString('base64') !== tx.pubKey) return null;
  }
  const outs = batchOutputs(tx);
  const data = tx.data === undefined || outs ? null : Buffer.from(JSON.stringify(tx.data), 'utf8');
  if (data && JSON.stringify(JSON.parse(data.toString('utf8'))) !== data.toString('utf8')) return null;
  const hasAmount = tx.amount !== undefined;
  const flags =
    (tx.to !== undefined ? 1 : 0) |
    (pub ? 2 : 0) |
    (data ? 4 : 0) |
    (hasAmount ? 8 : 0) |
    (sig ? 0 : 16) |
    (outs ? 32 : 0);
  const size =
    3 +
    20 +
    (flags & 1 ? 20 : 0) +
    32 +
    (pub ? 2 + pub.length : 0) +
    (data ? 4 + data.length : 0) +
    (outs ? 2 + 28 * outs.length : 0) +
    (sig ? 2 + sig.length : 0);
  const b = Buffer.allocUnsafe(size);
  let o = 0;
  b[o++] = 2;
  b[o++] = CODE[tx.type];
  b[o++] = flags;
  b.write(tx.from.slice(4), o, 'hex');
  o += 20;
  if (flags & 1) {
    b.write(tx.to.slice(4), o, 'hex');
    o += 20;
  }
  b.writeDoubleBE(hasAmount ? tx.amount : 0, o);
  o += 8;
  b.writeDoubleBE(tx.fee, o);
  o += 8;
  b.writeDoubleBE(tx.nonce, o);
  o += 8;
  b.writeDoubleBE(tx.timestamp, o);
  o += 8;
  if (pub) {
    b.writeUInt16BE(pub.length, o);
    o += 2;
    pub.copy(b, o);
    o += pub.length;
  }
  if (data) {
    b.writeUInt32BE(data.length, o);
    o += 4;
    data.copy(b, o);
    o += data.length;
  }
  if (outs) {
    b.writeUInt16BE(outs.length, o);
    o += 2;
    for (const [addr, amount] of outs) {
      b.write(addr.slice(4), o, 'hex');
      o += 20;
      b.writeDoubleBE(amount, o);
      o += 8;
    }
  }
  if (sig) {
    b.writeUInt16BE(sig.length, o);
    o += 2;
    sig.copy(b, o);
    o += sig.length;
  }
  return b;
}

/**
 * Decode one transaction for this chain. Throws on anything malformed.
 * remember: when the bytes are exactly what the transaction encodes to (checked field by
 * field below), keep a copy of them as its encoding (see ENC above); 'view' keeps the bytes
 * without copying them.
 */
/**
 * @param {Buffer} b
 * @param {string} chainId
 * @param {{allowNoSig?: boolean, remember?: boolean | 'view'}} [opts]
 */
function decodeTx(b, chainId, { allowNoSig = false, remember: keep = false } = {}) {
  // keep === 'view': remember b itself, not a copy (for a small frame that can live as long
  // as its transactions do)
  let o = 0;
  const need = (n) => {
    if (o + n > b.length) throw new Error('truncated transaction');
  };
  need(3);
  const v = b[o++];
  const code = b[o++];
  const flags = b[o++];
  if (v !== 2 || code >= TYPES.length || flags > 63 || (flags & 16 && !allowNoSig) || (flags & 4 && flags & 32))
    throw new Error('bad transaction encoding');
  need(20);
  const from = 'umb1' + b.toString('hex', o, o + 20);
  o += 20;
  let to;
  if (flags & 1) {
    need(20);
    to = 'umb1' + b.toString('hex', o, o + 20);
    o += 20;
  }
  need(32);
  const amount = b.readDoubleBE(o);
  o += 8;
  const fee = b.readDoubleBE(o);
  o += 8;
  const nonce = b.readDoubleBE(o);
  o += 8;
  const timestamp = b.readDoubleBE(o);
  o += 8;
  let pubKey;
  let data;
  if (flags & 2) {
    need(2);
    const n = b.readUInt16BE(o);
    o += 2;
    need(n);
    pubKey = b.toString('base64', o, o + n);
    o += n;
  }
  if (flags & 4) {
    need(4);
    const n = b.readUInt32BE(o);
    o += 4;
    need(n);
    data = JSON.parse(b.toString('utf8', o, o + n));
    o += n;
  }
  if (flags & 32) {
    need(2);
    const n = b.readUInt16BE(o);
    o += 2;
    need(28 * n);
    const outputs = new Array(n);
    for (let i = 0; i < n; i++) {
      outputs[i] = ['umb1' + b.toString('hex', o, o + 20), b.readDoubleBE(o + 20)];
      o += 28;
    }
    data = { outputs };
  }
  let sig;
  let sigAt = b.length;
  if (!(flags & 16)) {
    need(2);
    const n = b.readUInt16BE(o);
    o += 2;
    need(n);
    sig = b.toString('base64', o, o + n);
    sigAt = o;
    o += n;
  }
  if (o !== b.length) throw new Error('trailing bytes in transaction');
  const tx = { type: TYPES[code], v: 2, chainId, from, nonce, fee, timestamp };
  if (sig !== undefined) tx.sig = sig;
  if (to !== undefined) tx.to = to;
  if (flags & 8) tx.amount = amount;
  if (pubKey !== undefined) tx.pubKey = pubKey;
  if (data !== undefined) tx.data = data;
  // These bytes are this transaction's encoding exactly when nothing in them is ignored or
  // written differently by encodeTxFresh: a signature, no JSON data (its text could differ),
  // finite numbers, an amount field of +0 when the flag says there is none (and a transfer has
  // one), batch outputs only on a batch payment and with amounts that encode as they are.
  if (
    keep &&
    sig !== undefined &&
    !(flags & 4) &&
    Number.isFinite(fee) &&
    Number.isFinite(nonce) &&
    Number.isFinite(timestamp) &&
    (flags & 8 ? Number.isFinite(amount) : amount === 0 && !Object.is(amount, -0) && tx.type !== 'transfer') &&
    (!(flags & 32) ||
      (tx.type === 'multi_transfer' && data.outputs.every((x) => Number.isFinite(x[1]) && !Object.is(x[1], -0))))
  )
    remember(tx, keep === 'view' ? b : Buffer.from(b), b.length - sigAt);
  return tx;
}

/** Many transactions in one buffer: u32 count, then u32 length + bytes for each. */
function encodeBatch(bufs) {
  const total = 4 + bufs.reduce((t, x) => t + 4 + x.length, 0);
  const b = Buffer.allocUnsafe(total);
  b.writeUInt32BE(bufs.length, 0);
  let o = 4;
  for (const x of bufs) {
    b.writeUInt32BE(x.length, o);
    o += 4;
    x.copy(b, o);
    o += x.length;
  }
  return b;
}
function decodeBatch(b, max = 20_000) {
  if (b.length < 4) throw new Error('truncated batch');
  const n = b.readUInt32BE(0);
  if (n > max) throw new Error('batch too large');
  const out = [];
  let o = 4;
  for (let i = 0; i < n; i++) {
    if (o + 4 > b.length) throw new Error('truncated batch');
    const len = b.readUInt32BE(o);
    o += 4;
    if (o + len > b.length) throw new Error('truncated batch');
    out.push(b.subarray(o, o + len));
    o += len;
  }
  if (o !== b.length) throw new Error('trailing bytes in batch');
  return out;
}

module.exports = { encodeTx, decodeTx, encodeBatch, decodeBatch, forgetEncoded, sigBytesOf };
