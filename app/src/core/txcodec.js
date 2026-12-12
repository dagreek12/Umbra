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
 *   u8  version (2)      u8  type code         u8  flags (1 = to, 2 = pubKey, 4 = data)
 *   20B from             [20B to]               f64 amount   f64 fee   f64 nonce   f64 timestamp
 *   [u16 len + pubKey]   [u32 len + data JSON]  u16 len + signature
 * chainId is not sent: a link only ever carries one chain.
 */
const TYPES = ['transfer', 'stake', 'unstake', 'register_webhost', 'register_site', 'evidence', 'unjail', 'service_claim'];
const CODE = Object.fromEntries(TYPES.map((t, i) => [t, i]));
const KNOWN = new Set(['v', 'type', 'chainId', 'from', 'to', 'amount', 'fee', 'nonce', 'timestamp', 'data', 'pubKey', 'sig', 'id']);
const ADDR = /^umb1[0-9a-f]{40}$/;

const num = (x) => typeof x === 'number' && Number.isFinite(x);

/** Encode a v2 transaction, or null when it can't be represented exactly. */
function encodeTx(tx) {
  if (!tx || tx.v !== 2 || !(tx.type in CODE) || !ADDR.test(tx.from) || typeof tx.sig !== 'string') return null;
  for (const k of Object.keys(tx)) if (!KNOWN.has(k)) return null;
  if (![tx.amount ?? 0, tx.fee, tx.nonce, tx.timestamp].every(num)) return null;
  if (tx.amount === undefined && tx.type === 'transfer') return null;
  if (tx.to !== undefined && !ADDR.test(tx.to)) return null;
  if (tx.pubKey !== undefined && typeof tx.pubKey !== 'string') return null;
  const sig = Buffer.from(tx.sig, 'base64');
  if (sig.toString('base64') !== tx.sig) return null;
  let pub = null;
  if (tx.pubKey !== undefined) { pub = Buffer.from(tx.pubKey, 'base64'); if (pub.toString('base64') !== tx.pubKey) return null; }
  const data = tx.data === undefined ? null : Buffer.from(JSON.stringify(tx.data), 'utf8');
  if (data && JSON.stringify(JSON.parse(data.toString('utf8'))) !== data.toString('utf8')) return null;
  const hasAmount = tx.amount !== undefined;
  const flags = (tx.to !== undefined ? 1 : 0) | (pub ? 2 : 0) | (data ? 4 : 0) | (hasAmount ? 8 : 0);
  const size = 3 + 20 + (flags & 1 ? 20 : 0) + 32 + (pub ? 2 + pub.length : 0) + (data ? 4 + data.length : 0) + 2 + sig.length;
  const b = Buffer.allocUnsafe(size);
  let o = 0;
  b[o++] = 2; b[o++] = CODE[tx.type]; b[o++] = flags;
  b.write(tx.from.slice(4), o, 'hex'); o += 20;
  if (flags & 1) { b.write(tx.to.slice(4), o, 'hex'); o += 20; }
  b.writeDoubleBE(hasAmount ? tx.amount : 0, o); o += 8;
  b.writeDoubleBE(tx.fee, o); o += 8;
  b.writeDoubleBE(tx.nonce, o); o += 8;
  b.writeDoubleBE(tx.timestamp, o); o += 8;
  if (pub) { b.writeUInt16BE(pub.length, o); o += 2; pub.copy(b, o); o += pub.length; }
  if (data) { b.writeUInt32BE(data.length, o); o += 4; data.copy(b, o); o += data.length; }
  b.writeUInt16BE(sig.length, o); o += 2; sig.copy(b, o); o += sig.length;
  return b;
}

/** Decode one transaction for this chain. Throws on anything malformed. */
function decodeTx(b, chainId) {
  let o = 0;
  const need = (n) => { if (o + n > b.length) throw new Error('truncated transaction'); };
  need(3);
  const v = b[o++]; const code = b[o++]; const flags = b[o++];
  if (v !== 2 || code >= TYPES.length || flags > 15) throw new Error('bad transaction encoding');
  need(20); const from = 'umb1' + b.toString('hex', o, o + 20); o += 20;
  let to;
  if (flags & 1) { need(20); to = 'umb1' + b.toString('hex', o, o + 20); o += 20; }
  need(32);
  const amount = b.readDoubleBE(o); o += 8; const fee = b.readDoubleBE(o); o += 8;
  const nonce = b.readDoubleBE(o); o += 8; const timestamp = b.readDoubleBE(o); o += 8;
  let pubKey; let data;
  if (flags & 2) { need(2); const n = b.readUInt16BE(o); o += 2; need(n); pubKey = b.toString('base64', o, o + n); o += n; }
  if (flags & 4) { need(4); const n = b.readUInt32BE(o); o += 4; need(n); data = JSON.parse(b.toString('utf8', o, o + n)); o += n; }
  need(2); const n = b.readUInt16BE(o); o += 2; need(n); const sig = b.toString('base64', o, o + n); o += n;
  if (o !== b.length) throw new Error('trailing bytes in transaction');
  const tx = { type: TYPES[code], v: 2, chainId, from, nonce, fee, timestamp, sig };
  if (to !== undefined) tx.to = to;
  if (flags & 8) tx.amount = amount;
  if (pubKey !== undefined) tx.pubKey = pubKey;
  if (data !== undefined) tx.data = data;
  return tx;
}

/** Many transactions in one buffer: u32 count, then u32 length + bytes for each. */
function encodeBatch(bufs) {
  const total = 4 + bufs.reduce((t, x) => t + 4 + x.length, 0);
  const b = Buffer.allocUnsafe(total);
  b.writeUInt32BE(bufs.length, 0);
  let o = 4;
  for (const x of bufs) { b.writeUInt32BE(x.length, o); o += 4; x.copy(b, o); o += x.length; }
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
    const len = b.readUInt32BE(o); o += 4;
    if (o + len > b.length) throw new Error('truncated batch');
    out.push(b.subarray(o, o + len)); o += len;
  }
  if (o !== b.length) throw new Error('trailing bytes in batch');
  return out;
}

module.exports = { encodeTx, decodeTx, encodeBatch, decodeBatch };
