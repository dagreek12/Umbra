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
 *
 * Format 2 (from 1.4.6) takes the signatures out of the header text and keeps them as
 * bytes, and stores once what a block repeats from the one before it:
 *
 *   u8       2 (format)
 *   u32      header length H
 *   u32      transaction count N
 *   u32      signature area length S
 *   H        the block without its transactions, as JSON, each signature (the proposer's
 *            `sig`, and every `s` in `commit` and `lastCommit`) replaced by a number: its
 *            place in the signature area, or -1 for a lastCommit signature that is the same
 *            as the previous block's commit has for that validator
 *   S        the signatures: u32 length + bytes, one after another
 *   ...      the offset table and transactions, as in format 1
 *
 * A validator signature is 3,309 bytes, and as hex text in JSON it took 6,618; each block
 * also repeated the previous block's commit as its lastCommit. With six validators an
 * empty block went from about 91 KB to about 25 KB. Decoding gives back the same block,
 * text for text. A record with -1 entries needs the previous block's commit to be read
 * (prevCommit: a Map of validator -> signature), so the store never makes one at the
 * start of a segment, and peers are sent format 1 (toFormat1).
 */
const { encodeTx, decodeTx } = require('../core/txcodec');

const FORMAT = 1;
const FORMAT2 = 2;
const JSON_START = 0x7b; // '{'
const HEX_RE = /^(?:[0-9a-f]{2})+$/;
const SAME = -1; // "as the previous block's commit has it"

/**
 * The header with its signatures moved out (format 2): { head, sigs: [Buffer] }. The
 * block itself is not changed. prevCommit: Map validator -> signature, or null.
 */
function splitSigs(head, prevCommit) {
  const sigs = [];
  const put = (x) => {
    if (typeof x !== 'string' || !HEX_RE.test(x)) return x;
    sigs.push(Buffer.from(x, 'hex'));
    return sigs.length - 1;
  };
  const out = { ...head };
  if (out.sig !== undefined) out.sig = put(out.sig);
  for (const f of ['commit', 'lastCommit']) {
    const c = out[f];
    if (!c || typeof c !== 'object' || !Array.isArray(c.sigs)) continue;
    out[f] = {
      ...c,
      sigs: c.sigs.map((e) => {
        if (!e || typeof e !== 'object' || typeof e.s !== 'string') return e;
        if (f === 'lastCommit' && prevCommit && prevCommit.get(e.v) === e.s) return { ...e, s: SAME };
        const i = put(e.s);
        return i === e.s ? e : { ...e, s: i };
      }),
    };
  }
  return { head: out, sigs };
}

/** The signatures put back (format 2). resolve false: leave -1 entries as they are. */
function joinSigs(head, sigs, prevCommit, resolve = true) {
  const get = (i) => {
    if (typeof i !== 'number') return i;
    if (!Number.isInteger(i) || i < 0 || i >= sigs.length) throw new Error('bad signature reference in block record');
    return sigs[i];
  };
  if (head.sig !== undefined) head.sig = get(head.sig);
  for (const f of ['commit', 'lastCommit']) {
    const c = head[f];
    if (!c || typeof c !== 'object' || !Array.isArray(c.sigs)) continue;
    for (const e of c.sigs) {
      if (!e || typeof e !== 'object' || typeof e.s !== 'number') continue;
      if (e.s === SAME) {
        if (!resolve) continue;
        const s = f === 'lastCommit' && prevCommit ? prevCommit.get(e.v) : undefined;
        if (typeof s !== 'string') throw new Error('block record needs the previous block');
        e.s = s;
      } else e.s = get(e.s);
    }
  }
  return head;
}

function readSigArea(buf, at, S) {
  const sigs = [];
  const end = at + S;
  if (end > buf.length) throw new Error('bad block record');
  while (at < end) {
    if (at + 4 > end) throw new Error('bad block record');
    const n = buf.readUInt32BE(at);
    at += 4;
    if (at + n > end) throw new Error('bad block record');
    sigs.push(buf.toString('hex', at, at + n));
    at += n;
  }
  return sigs;
}
const MAX_HEADER = 32 * 1024 * 1024;

/**
 * Binary record for a block, or null if it must be stored as JSON. prevCommit (format 2):
 * the previous block's commit as a Map validator -> signature, or null; format: 1 (the
 * default: what other nodes read) or 2 (the block store's own).
 */
function encodeBlock(block, { prevCommit = null, format = FORMAT } = {}) {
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
  const { txs: _omit, ...head0 } = block;
  let head = head0;
  let sigArea = null;
  if (format === FORMAT2) {
    const sp = splitSigs(head0, prevCommit);
    head = sp.head;
    let S = 0;
    for (const b of sp.sigs) S += 4 + b.length;
    sigArea = Buffer.allocUnsafe(S);
    let o = 0;
    for (const b of sp.sigs) {
      sigArea.writeUInt32BE(b.length, o);
      b.copy(sigArea, o + 4);
      o += 4 + b.length;
    }
  }
  const hj = Buffer.from(JSON.stringify(head));
  const N = txs.length;
  const pre = sigArea ? 13 : 9;
  const table = pre + hj.length + (sigArea ? sigArea.length : 0);
  const area = table + 4 * (N + 1);
  const out = Buffer.allocUnsafe(area + total);
  out[0] = sigArea ? FORMAT2 : FORMAT;
  out.writeUInt32BE(hj.length, 1);
  out.writeUInt32BE(N, 5);
  if (sigArea) {
    out.writeUInt32BE(sigArea.length, 9);
    hj.copy(out, 13);
    sigArea.copy(out, 13 + hj.length);
  } else hj.copy(out, 9);
  let o = 0;
  for (let i = 0; i < N; i++) {
    out.writeUInt32BE(o, table + 4 * i);
    bufs[i].copy(out, area + o);
    o += bufs[i].length;
  }
  out.writeUInt32BE(o, table + 4 * N);
  return out;
}

/** A block as stored: binary if possible, else JSON. opts: as encodeBlock's. */
function blockRecord(block, opts) {
  return encodeBlock(block, opts) || Buffer.from(JSON.stringify(block));
}

/** { H, N, S, at }: header length, transaction count, signature area length, where the header starts. */
function readPrefix(buf) {
  const two = buf[0] === FORMAT2;
  const at = two ? 13 : 9;
  if (buf.length < at) throw new Error('truncated block record');
  const H = buf.readUInt32BE(1);
  const N = buf.readUInt32BE(5);
  const S = two ? buf.readUInt32BE(9) : 0;
  if (H > MAX_HEADER || S > MAX_HEADER || at + H + S > buf.length) throw new Error('bad block record');
  return { H, N, S, at };
}

/** The header object of a binary record (format 1 or 2), signatures put back. */
function headOf(buf, prevCommit, resolve = true) {
  const { H, S, at } = readPrefix(buf);
  const head = JSON.parse(buf.toString('utf8', at, at + H));
  if (!head || typeof head !== 'object' || Array.isArray(head)) throw new Error('bad block header');
  if (buf[0] === FORMAT2) joinSigs(head, readSigArea(buf, at + H, S), prevCommit, resolve);
  return head;
}

/**
 * A format-2 record as format 1 (what peers are sent: older versions read only that, and
 * a format-2 record may need the previous block). The transactions are copied as they are.
 */
function toFormat1(buf, prevCommit) {
  if (!buf || buf[0] !== FORMAT2) return buf;
  const { H, N, S, at } = readPrefix(buf);
  const hj = Buffer.from(JSON.stringify(headOf(buf, prevCommit)));
  const rest = buf.subarray(at + H + S); // offset table + transactions
  const out = Buffer.allocUnsafe(9 + hj.length + rest.length);
  out[0] = FORMAT;
  out.writeUInt32BE(hj.length, 1);
  out.writeUInt32BE(N, 5);
  hj.copy(out, 9);
  rest.copy(out, 9 + hj.length);
  return out;
}

/**
 * A record (format 1 or 2) as format 2, against `writePrev` (the previous block's commit as
 * the new record will be read with it, or null); `readPrev` reads the old record. The
 * transactions are copied as they are. JSON records are returned unchanged.
 */
function toFormat2(buf, readPrev, writePrev) {
  if (!buf || (buf[0] !== FORMAT && buf[0] !== FORMAT2)) return buf;
  const { H, N, S, at } = readPrefix(buf);
  const { head, sigs } = splitSigs(headOf(buf, readPrev), writePrev);
  const hj = Buffer.from(JSON.stringify(head));
  let S2 = 0;
  for (const b of sigs) S2 += 4 + b.length;
  const rest = buf.subarray(at + H + S);
  const out = Buffer.allocUnsafe(13 + hj.length + S2 + rest.length);
  out[0] = FORMAT2;
  out.writeUInt32BE(hj.length, 1);
  out.writeUInt32BE(N, 5);
  out.writeUInt32BE(S2, 9);
  hj.copy(out, 13);
  let o = 13 + hj.length;
  for (const b of sigs) {
    out.writeUInt32BE(b.length, o);
    b.copy(out, o + 4);
    o += 4 + b.length;
  }
  rest.copy(out, o);
  return out;
}

/**
 * The block in a record. txId(tx) computes a transaction's ID (core/chain.js); it is set
 * on every transaction, as on blocks kept as JSON. maxTxs bounds the work for untrusted input.
 */
/**
 * @param {Buffer} buf
 * @param {{txId?: (tx: object) => string, maxTxs?: number, remember?: boolean | 'view', prevCommit?: {get: (v: string) => (string | undefined)} | null}} [opts]
 *   remember: keep each transaction's bytes as its encoding (core/txcodec.js); 'view' keeps
 *   `buf` itself alive for as long as the transactions live; prevCommit: the previous block's
 *   commit (format 2 records whose lastCommit refers to it)
 */
function decodeBlock(buf, { txId, maxTxs = 200_000, remember = false, prevCommit = null } = {}) {
  if (!buf || !buf.length) throw new Error('empty block record');
  if (buf[0] === JSON_START) return JSON.parse(buf.toString('utf8'));
  if (buf[0] !== FORMAT && buf[0] !== FORMAT2) throw new Error('unknown block record format');
  const { H, N, S, at } = readPrefix(buf);
  if (N > maxTxs) throw new Error('too many transactions in block record');
  const block = headOf(buf, prevCommit);
  const table = at + H + S;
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

/** Bytes of a record to read for its header (from its first 13 bytes; 9 suffice for format 1), or -1 for JSON. */
function headerLength(prefix) {
  if (prefix[0] === FORMAT) return 9 + prefix.readUInt32BE(1);
  if (prefix[0] === FORMAT2) return prefix.length < 13 ? -2 : 13 + prefix.readUInt32BE(1) + prefix.readUInt32BE(9);
  return -1;
}

/**
 * The block without its transactions (with _txn = their number), from a whole or
 * header-only record. prevCommit: for format-2 records that need it; resolve false
 * leaves lastCommit's -1 entries unread (the store reads a block's own commit that way).
 */
function decodeHeader(buf, prevCommit = null, resolve = true) {
  if (buf[0] === JSON_START) {
    const b = JSON.parse(buf.toString('utf8'));
    b._txn = Array.isArray(b.txs) ? b.txs.length : 0; // local count; core/chain headerOf() strips it
    delete b.txs;
    return b;
  }
  if (buf[0] !== FORMAT && buf[0] !== FORMAT2) throw new Error('unknown block record format');
  const { N } = readPrefix(buf);
  const b = headOf(buf, prevCommit, resolve);
  b._txn = N;
  return b;
}

/** Where transaction i sits in a binary record whose first 13 bytes are prefix: byte offsets to read. */
function txSlot(prefix, i) {
  const N = prefix.readUInt32BE(5);
  const start = headerLength(prefix); // header (and signatures) end here
  if (start < 0 || !Number.isInteger(i) || i < 0 || i >= N) return null;
  return { tableAt: start + 4 * i, areaAt: start + 4 * (N + 1) };
}

module.exports = {
  encodeBlock,
  blockRecord,
  decodeBlock,
  decodeHeader,
  headerLength,
  txSlot,
  decodeTx,
  toFormat1,
  toFormat2,
  FORMAT,
  FORMAT2,
};
