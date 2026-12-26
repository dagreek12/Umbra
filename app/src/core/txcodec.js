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
 *                                                         {outputs: [[address, amount], ...]};
 *                                                         64 = a private payment's data, binary;
 *                                                         128 = a claim's receipts, binary)
 *   20B from             [20B to]               f64 amount   f64 fee   f64 nonce   f64 timestamp
 *   [u16 len + pubKey]   [u32 len + data JSON | u16 n + n x (20B address + f64 amount) | private data | receipts]
 *   [u16 len + signature]
 * chainId is not sent: a link only ever carries one chain.
 *
 * A private payment's data (core/shielded.js) is nearly all proof: 143 to 448 KB, which JSON
 * can only carry as base64, a third longer. Its binary form holds the bytes themselves:
 *   u8  marks (1 = `out` present, 2 = the proof was removed from an old block and its
 *              SHA3-256 `ph` stands in its place; like a missing signature, only accepted
 *              when reading stored or synced blocks)
 *   u8 n + n x 32B nullifiers     u8 n + n x 32B commitments     u8 n + n x (u32 ring, u16 notes used)
 *   [f64 out]     u8 n + n x (u16 len + encrypted note)     u32 len + proof  |  32B ph
 * The codec doesn't judge the payment (how many of each, what sizes: the chain does that); it
 * takes any data of this shape that it can give back exactly, and anything else goes as JSON.
 *
 * A webhost's claim (service_claim) is nearly all receipts, and a receipt nearly all key and
 * signature, which JSON carries as hex: 10.6 KB for 5.3 KB of bytes. The binary form:
 *   u8 n, then n x ( 20B customer   u8 marks (1 = the customer's key is there)
 *                    [u16 len + key]   16B receipt number   f64 period   f64 bytes
 *                    u16 len + signature )
 * (the chain and the webhost are the transaction's own, and not repeated). It is written
 * only once the network has the "pay-leaves" rule (compactClaims): releases before 1.0.0
 * cannot read it, and with that rule on none of them is following the chain any more. It is
 * read whenever it comes. What a claim takes of a block's room is counted by the JSON form
 * either way (roomBytes), so nodes that write the two forms agree on every block.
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
  // hash locks (core/htlc.js)
  'htlc_lock',
  'htlc_claim',
  'htlc_refund',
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

const HEX64 = /^[0-9a-f]{64}$/;

const num = (x) => typeof x === 'number' && Number.isFinite(x);
/** The bytes of exactly-standard base64 text, or null. */
const b64 = (s) => {
  if (typeof s !== 'string') return null;
  const b = Buffer.from(s, 'base64');
  return s.length === 4 * Math.ceil(b.length / 3) && b.toString('base64') === s ? b : null;
};
const hexList = (a) => Array.isArray(a) && a.length <= 255 && a.every((x) => typeof x === 'string' && HEX64.test(x));
const PRIVATE_KEYS = new Set(['cm', 'enc', 'exp', 'nf', 'out', 'proof', 'ph', 'rings']);
/** A private payment's data in exactly the shape that has a binary form, as the pieces to write, or null. */
function privateData(tx) {
  const d = tx.data;
  if (tx.type !== 'shielded' || !d || typeof d !== 'object' || Array.isArray(d)) return null;
  for (const k of Object.keys(d)) if (!PRIVATE_KEYS.has(k) || d[k] === undefined) return null;
  if (!hexList(d.nf) || !hexList(d.cm)) return null;
  if (!Array.isArray(d.rings) || d.rings.length > 255) return null;
  for (const r of d.rings)
    if (
      !Array.isArray(r) ||
      r.length !== 2 ||
      !Number.isInteger(r[0]) ||
      r[0] < 0 ||
      r[0] > 0xffffffff ||
      !Number.isInteger(r[1]) ||
      r[1] < 0 ||
      r[1] > 0xffff ||
      Object.is(r[0], -0) ||
      Object.is(r[1], -0)
    )
      return null;
  const hasOut = d.out !== undefined;
  if (hasOut && (!num(d.out) || Object.is(d.out, -0))) return null;
  const hasExp = d.exp !== undefined; // (the last block it may be in: core/shielded.js "private-expiry")
  if (hasExp && !(Number.isInteger(d.exp) && d.exp >= 0 && d.exp <= 0xffffffff && !Object.is(d.exp, -0))) return null;
  if (!Array.isArray(d.enc) || d.enc.length > 255) return null;
  const enc = [];
  let size = 4 + 32 * (d.nf.length + d.cm.length) + 6 * d.rings.length + (hasOut ? 8 : 0) + (hasExp ? 4 : 0) + 1;
  for (const e of d.enc) {
    const b = b64(e);
    if (!b || b.length > 0xffff) return null;
    enc.push(b);
    size += 2 + b.length;
  }
  let proof = null;
  if (d.proof !== undefined) {
    if (d.ph !== undefined) return null;
    proof = b64(d.proof);
    if (!proof) return null;
    size += 4 + proof.length;
  } else {
    if (typeof d.ph !== 'string' || !HEX64.test(d.ph)) return null;
    size += 32;
  }
  return { d, hasOut, hasExp, enc, proof, size };
}
let CLAIMS = false;
/** Write claims in their binary form from now on (the chain says when: "pay-leaves" is on). */
function compactClaims(on) {
  CLAIMS = !!on;
}
const RECEIPT_KEYS = new Set(['chainId', 'host', 'client', 'clientPub', 'sid', 'epoch', 'bytes', 'sig']);
const SID = /^[0-9a-f]{32}$/;
/** The bytes of lower-case hex text of 1 to 65,535 bytes, or null. */
const lowHex = (s) => {
  if (typeof s !== 'string' || !s.length || s.length % 2 || s.length > 131070) return null;
  const b = Buffer.from(s, 'hex');
  return b.length * 2 === s.length && s.toLowerCase() === s ? b : null;
};
const count = (x) => Number.isSafeInteger(x) && x >= 0 && !Object.is(x, -0);
/** A claim's data in exactly the shape that has a binary form, as the pieces to write, or null. */
function claimReceipts(tx) {
  const d = tx.data;
  if (tx.type !== 'service_claim' || !d || typeof d !== 'object' || Array.isArray(d)) return null;
  const keys = Object.keys(d);
  if (keys.length !== 1 || keys[0] !== 'receipts' || !Array.isArray(d.receipts)) return null;
  if (!d.receipts.length || d.receipts.length > 255) return null;
  const list = [];
  let size = 1;
  for (const r of d.receipts) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
    for (const k of Object.keys(r)) if (!RECEIPT_KEYS.has(k) || r[k] === undefined) return null;
    if (r.chainId !== tx.chainId || r.host !== tx.from || typeof r.client !== 'string' || !ADDR.test(r.client))
      return null;
    if (typeof r.sid !== 'string' || !SID.test(r.sid) || !count(r.epoch) || !count(r.bytes)) return null;
    const sig = lowHex(r.sig);
    const pub = r.clientPub === undefined ? null : lowHex(r.clientPub);
    if (!sig || (r.clientPub !== undefined && !pub)) return null;
    list.push({ r, pub, sig });
    size += 20 + 1 + (pub ? 2 + pub.length : 0) + 16 + 8 + 8 + 2 + sig.length;
  }
  return { list, size };
}
/**
 * What a transaction takes of a block's room, given its encoding b: the length of b, except
 * for a claim written in the binary form, which counts as the form with its receipts in
 * JSON does (so that every node, whichever form it holds, counts the same).
 */
function roomBytes(tx, b) {
  if (!(b[2] & 128)) return b.length;
  const c = claimReceipts(tx);
  return b.length - c.size + 4 + Buffer.byteLength(JSON.stringify(tx.data), 'utf8');
}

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
/**
 * b: the encoding; sl: its signature's length (the signature is the last field); pl: the
 * length of a private payment's proof, which sits just before the signature's length (0: none).
 */
function remember(tx, b, sl, pl = 0) {
  const { sig, from, to, type, v, pubKey, amount, fee, nonce, timestamp } = tx;
  const ds = tx.data === undefined ? undefined : snapshot(tx.data); // (core/snap.js)
  ENC.set(tx, { sig, from, to, type, v, pubKey, amount, fee, nonce, timestamp, ds, n: keyCount(tx), b, sl, pl });
}
/** The signature's bytes, if this transaction's encoding is remembered and still matches it; else null. */
function sigBytesOf(tx) {
  const c = tx && typeof tx === 'object' ? ENC.get(tx) : undefined;
  return c && encodedHit(tx, c) ? c.b.subarray(c.b.length - c.sl) : null;
}
/**
 * The bytes of a private payment's proof, if this transaction's encoding is remembered and
 * still matches it (then its proof text is the base64 of exactly these bytes); else null.
 */
function proofBytesOf(tx) {
  const c = tx && typeof tx === 'object' ? ENC.get(tx) : undefined;
  if (!c || !c.pl || !encodedHit(tx, c)) return null;
  const end = c.b.length - c.sl - 2;
  return c.b.subarray(end - c.pl, end);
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
    const out = { pl: 0 };
    const b = encodeTxFresh(tx, opts, out);
    if (b) remember(tx, b, Buffer.byteLength(tx.sig, 'base64'), out.pl); // canonical base64 (encodeTxFresh checked)
    return b;
  }
  return encodeTxFresh(tx, opts);
}

function encodeTxFresh(tx, { allowNoSig = false } = {}, out = null) {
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
  const priv = outs ? null : privateData(tx);
  const claim = CLAIMS && !outs && !priv ? claimReceipts(tx) : null;
  const data = tx.data === undefined || outs || priv || claim ? null : Buffer.from(JSON.stringify(tx.data), 'utf8');
  if (data && JSON.stringify(JSON.parse(data.toString('utf8'))) !== data.toString('utf8')) return null;
  const hasAmount = tx.amount !== undefined;
  const flags =
    (tx.to !== undefined ? 1 : 0) |
    (pub ? 2 : 0) |
    (data ? 4 : 0) |
    (hasAmount ? 8 : 0) |
    (sig ? 0 : 16) |
    (outs ? 32 : 0) |
    (priv ? 64 : 0) |
    (claim ? 128 : 0);
  const size =
    3 +
    20 +
    (flags & 1 ? 20 : 0) +
    32 +
    (pub ? 2 + pub.length : 0) +
    (data ? 4 + data.length : 0) +
    (outs ? 2 + 28 * outs.length : 0) +
    (priv ? priv.size : 0) +
    (claim ? claim.size : 0) +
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
  if (priv) {
    const d = priv.d;
    b[o++] = (priv.hasOut ? 1 : 0) | (priv.proof ? 0 : 2) | (priv.hasExp ? 4 : 0);
    for (const list of [d.nf, d.cm]) {
      b[o++] = list.length;
      for (const x of list) {
        b.write(x, o, 'hex');
        o += 32;
      }
    }
    b[o++] = d.rings.length;
    for (const [k, n] of d.rings) {
      b.writeUInt32BE(k, o);
      b.writeUInt16BE(n, o + 4);
      o += 6;
    }
    if (priv.hasOut) {
      b.writeDoubleBE(d.out, o);
      o += 8;
    }
    if (priv.hasExp) {
      b.writeUInt32BE(d.exp, o);
      o += 4;
    }
    b[o++] = priv.enc.length;
    for (const e of priv.enc) {
      b.writeUInt16BE(e.length, o);
      o += 2;
      e.copy(b, o);
      o += e.length;
    }
    if (priv.proof) {
      b.writeUInt32BE(priv.proof.length, o);
      o += 4;
      b.set(priv.proof, o);
      o += priv.proof.length;
      if (out) out.pl = priv.proof.length;
    } else {
      b.write(d.ph, o, 'hex');
      o += 32;
    }
  }
  if (claim) {
    b[o++] = claim.list.length;
    for (const { r, pub, sig: rs } of claim.list) {
      b.write(r.client.slice(4), o, 'hex');
      o += 20;
      b[o++] = pub ? 1 : 0;
      if (pub) {
        b.writeUInt16BE(pub.length, o);
        o += 2;
        pub.copy(b, o);
        o += pub.length;
      }
      b.write(r.sid, o, 'hex');
      o += 16;
      b.writeDoubleBE(r.epoch, o);
      b.writeDoubleBE(r.bytes, o + 8);
      o += 16;
      b.writeUInt16BE(rs.length, o);
      o += 2;
      rs.copy(b, o);
      o += rs.length;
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
  // (at most one kind of data: JSON, batch outputs, a private payment's or a claim's receipts)
  const kinds = (flags & 4 ? 1 : 0) + (flags & 32 ? 1 : 0) + (flags & 64 ? 1 : 0) + (flags & 128 ? 1 : 0);
  if (v !== 2 || code >= TYPES.length || flags > 255 || (flags & 16 && !allowNoSig) || kinds > 1)
    throw new Error('bad transaction encoding');
  if (flags & 64 && TYPES[code] !== 'shielded') throw new Error('bad transaction encoding');
  if (flags & 128 && TYPES[code] !== 'service_claim') throw new Error('bad transaction encoding');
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
  let proofLen = 0;
  if (flags & 64) {
    need(1);
    const marks = b[o++];
    // a removed proof is like a removed signature: only in stored or synced blocks
    if (marks > 7 || (marks & 2 && !allowNoSig)) throw new Error('bad transaction encoding');
    const hexes = () => {
      need(1);
      const n = b[o++];
      need(32 * n);
      const list = new Array(n);
      for (let i = 0; i < n; i++) {
        list[i] = b.toString('hex', o, o + 32);
        o += 32;
      }
      return list;
    };
    const nf = hexes();
    const cm = hexes();
    need(1);
    const nr = b[o++];
    need(6 * nr);
    const rings = new Array(nr);
    for (let i = 0; i < nr; i++) {
      rings[i] = [b.readUInt32BE(o), b.readUInt16BE(o + 4)];
      o += 6;
    }
    let out;
    if (marks & 1) {
      need(8);
      out = b.readDoubleBE(o);
      o += 8;
      // (the encoder writes neither, so bytes holding one are nobody's encoding)
      if (!Number.isFinite(out) || Object.is(out, -0)) throw new Error('bad transaction encoding');
    }
    let exp;
    if (marks & 4) {
      need(4);
      exp = b.readUInt32BE(o);
      o += 4;
    }
    need(1);
    const ne = b[o++];
    const enc = new Array(ne);
    for (let i = 0; i < ne; i++) {
      need(2);
      const n = b.readUInt16BE(o);
      o += 2;
      need(n);
      enc[i] = b.toString('base64', o, o + n);
      o += n;
    }
    /** @type {Record<string, any>} */
    const d = { cm, enc, nf };
    data = d;
    if (marks & 1) data.out = out;
    if (marks & 4) data.exp = exp;
    if (marks & 2) {
      need(32);
      data.ph = b.toString('hex', o, o + 32);
      o += 32;
    } else {
      need(4);
      proofLen = b.readUInt32BE(o);
      o += 4;
      need(proofLen);
      data.proof = b.toString('base64', o, o + proofLen);
      o += proofLen;
    }
    data.rings = rings;
  }
  if (flags & 128) {
    need(1);
    const n = b[o++];
    // (the encoder writes neither no receipts nor a count that is not a whole number: such bytes are nobody's encoding)
    if (!n) throw new Error('bad transaction encoding');
    const receipts = new Array(n);
    for (let i = 0; i < n; i++) {
      need(21);
      const client = 'umb1' + b.toString('hex', o, o + 20);
      const marks = b[o + 20];
      o += 21;
      if (marks > 1) throw new Error('bad transaction encoding');
      let clientPub;
      if (marks & 1) {
        need(2);
        const len = b.readUInt16BE(o);
        o += 2;
        if (!len) throw new Error('bad transaction encoding');
        need(len);
        clientPub = b.toString('hex', o, o + len);
        o += len;
      }
      need(34);
      const sid = b.toString('hex', o, o + 16);
      const epoch = b.readDoubleBE(o + 16);
      const bytes = b.readDoubleBE(o + 24);
      const len = b.readUInt16BE(o + 32);
      o += 34;
      if (!count(epoch) || !count(bytes) || !len) throw new Error('bad transaction encoding');
      need(len);
      /** @type {Record<string, any>} */
      const r = { chainId, host: from, client };
      if (clientPub !== undefined) r.clientPub = clientPub;
      r.sid = sid;
      r.epoch = epoch;
      r.bytes = bytes;
      r.sig = b.toString('hex', o, o + len);
      o += len;
      receipts[i] = r;
    }
    data = { receipts };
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
      (tx.type === 'multi_transfer' && data.outputs.every((x) => Number.isFinite(x[1]) && !Object.is(x[1], -0)))) &&
    // (a claim's binary form is this node's encoding of it only while it writes that form itself)
    (!(flags & 128) || CLAIMS)
  )
    remember(tx, keep === 'view' ? b : Buffer.from(b), b.length - sigAt, proofLen);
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

module.exports = {
  encodeTx,
  decodeTx,
  encodeBatch,
  decodeBatch,
  forgetEncoded,
  sigBytesOf,
  proofBytesOf,
  compactClaims,
  roomBytes,
};
