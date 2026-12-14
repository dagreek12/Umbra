// @ts-check
'use strict';
/**
 * Binary form of a block, used by the block store and for catch-up between nodes.
 *
 *   u8       1 (format)
 *   u32      header length H
 *   u32      transaction count N
 *   H        the block without its transactions, as JSON (hash, signature, commit, ...)
 *   N+1 x    u32 offset of each transaction in the area below, then the area's length
 *   ...      the transactions, in the binary form of core/txcodec.js, back to back
 *
 * The header comes first, so a header or block summary is read without touching the
 * transactions, and the offset table lets one transaction be read on its own (the
 * explorer looks transactions up that way: three small reads, not a whole block). A transfer takes ~3.4 KB here against ~4.7 KB as JSON (and ~80 bytes
 * against ~210 once its signature has been removed from an old block).
 *
 * Transactions keep their exact content: decoding gives back the same objects (their IDs
 * are recomputed from the content, never read from the record). A block holding any
 * transaction without an exact binary form is stored as plain JSON instead, which is
 * also how blocks written by older versions look. Records starting with '{' are JSON.
 */
const { encodeTx, decodeTx } = require('../core/txcodec');

const FORMAT = 1;
const JSON_START = 0x7b; // '{'
const MAX_HEADER = 32 * 1024 * 1024;

/** Binary record for a block, or null if it must be stored as JSON. */
function encodeBlock(block) {
  const txs = Array.isArray(block.txs) ? block.txs : [];
  const bufs = new Array(txs.length);
  let total = 0;
  for (let i = 0; i < txs.length; i++) {
    const t = txs[i];
    if (!t || typeof t !== 'object' || t.chainId !== block.chainId) return null; // the record doesn't repeat chainId per tx
    const b = encodeTx(t, { allowNoSig: true });
    if (!b) return null;
    bufs[i] = b;
    total += b.length;
  }
  const { txs: _omit, ...head } = block;
  const hj = Buffer.from(JSON.stringify(head));
  const N = txs.length;
  const table = 9 + hj.length;
  const area = table + 4 * (N + 1);
  const out = Buffer.allocUnsafe(area + total);
  out[0] = FORMAT;
  out.writeUInt32BE(hj.length, 1);
  out.writeUInt32BE(N, 5);
  hj.copy(out, 9);
  let o = 0;
  for (let i = 0; i < N; i++) {
    out.writeUInt32BE(o, table + 4 * i);
    bufs[i].copy(out, area + o);
    o += bufs[i].length;
  }
  out.writeUInt32BE(o, table + 4 * N);
  return out;
}

/** A block as stored: binary if possible, else JSON. */
function blockRecord(block) {
  return encodeBlock(block) || Buffer.from(JSON.stringify(block));
}

function readPrefix(buf) {
  if (buf.length < 9) throw new Error('truncated block record');
  const H = buf.readUInt32BE(1);
  const N = buf.readUInt32BE(5);
  if (H > MAX_HEADER || 9 + H > buf.length) throw new Error('bad block record');
  return { H, N };
}

/**
 * The block in a record. txId(tx) computes a transaction's ID (core/chain.js); it is set
 * on every transaction, as on blocks kept as JSON. maxTxs bounds the work for untrusted input.
 */
/**
 * @param {Buffer} buf
 * @param {{txId?: (tx: object) => string, maxTxs?: number, remember?: boolean | 'view'}} [opts]
 *   remember: keep each transaction's bytes as its encoding (core/txcodec.js); 'view' keeps
 *   `buf` itself alive for as long as the transactions live
 */
function decodeBlock(buf, { txId, maxTxs = 200_000, remember = false } = {}) {
  if (!buf || !buf.length) throw new Error('empty block record');
  if (buf[0] === JSON_START) return JSON.parse(buf.toString('utf8'));
  if (buf[0] !== FORMAT) throw new Error('unknown block record format');
  const { H, N } = readPrefix(buf);
  if (N > maxTxs) throw new Error('too many transactions in block record');
  const block = JSON.parse(buf.toString('utf8', 9, 9 + H));
  if (!block || typeof block !== 'object' || Array.isArray(block)) throw new Error('bad block header');
  const table = 9 + H;
  const area = table + 4 * (N + 1);
  if (area > buf.length || buf.readUInt32BE(table + 4 * N) !== buf.length - area) throw new Error('bad block record');
  const txs = new Array(N);
  let prev = 0;
  for (let i = 0; i < N; i++) {
    const start = buf.readUInt32BE(table + 4 * i);
    const end = buf.readUInt32BE(table + 4 * (i + 1));
    if (start !== prev || end < start) throw new Error('bad block record');
    const tx = decodeTx(buf.subarray(area + start, area + end), block.chainId, { allowNoSig: true, remember });
    if (txId) tx.id = txId(tx);
    txs[i] = tx;
    prev = end;
  }
  block.txs = txs;
  return block;
}

/** Bytes needed to read just the header of a binary record (after its first 9 bytes). */
function headerLength(prefix9) {
  if (prefix9[0] !== FORMAT) return -1;
  return prefix9.readUInt32BE(1);
}

/** The block without its transactions (with _txn = their number), from a whole or header-only record. */
function decodeHeader(buf) {
  if (buf[0] === JSON_START) {
    const b = JSON.parse(buf.toString('utf8'));
    b._txn = Array.isArray(b.txs) ? b.txs.length : 0; // local count; core/chain headerOf() strips it
    delete b.txs;
    return b;
  }
  if (buf[0] !== FORMAT) throw new Error('unknown block record format');
  const { H, N } = readPrefix(buf);
  const b = JSON.parse(buf.toString('utf8', 9, 9 + H));
  b._txn = N;
  return b;
}

/** Where transaction i sits in a binary record whose first 9 bytes are prefix9: byte offsets to read. */
function txSlot(prefix9, i) {
  const H = prefix9.readUInt32BE(1);
  const N = prefix9.readUInt32BE(5);
  if (!Number.isInteger(i) || i < 0 || i >= N) return null;
  return { tableAt: 9 + H + 4 * i, areaAt: 9 + H + 4 * (N + 1) };
}

module.exports = { encodeBlock, blockRecord, decodeBlock, decodeHeader, headerLength, txSlot, decodeTx, FORMAT };
