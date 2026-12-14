// @ts-check
'use strict';
/**
 * The record of every private payment, in order, as two files of fixed-size slots.
 *
 * A node keeps it so that
 *   - wallets that don't hold the chain can be sent what they need to find their notes and
 *     to build rings (core/engine.js answers "getnotes" and "getnoteenc" from here), and
 *   - its own wallet can find its notes again without reading old blocks.
 * Nothing here is consensus: every record is copied from a transaction in a finalized
 * block, and a wallet that receives records checks them against the state tree (leaf
 * "r:<chunk>", see core/shielded.js).
 *
 *   notes.idx   424 bytes a payment: how many notes it could spend, the block and transaction
 *               it is in, up to 8 nullifiers, 2 commitments, the hashes of 2 encrypted notes
 *   notes.enc   2,556 bytes a payment: the two encrypted notes
 *
 * Slot n belongs to private payment number n. A node that lacks old blocks (it prunes
 * them, or started from a checkpoint) has empty slots for the payments it never saw.
 *
 *   notes.json  which chain the files belong to, and `filling`: the first payment number
 *               being filled in from old blocks, while that is under way (so that a node
 *               stopped in the middle starts it again)
 */
const fs = require('fs');
const path = require('path');

const NF_MAX = 8;
const IDX = 8 + 32 + NF_MAX * 32 + 64 + 64; // 424
const ENC_ONE = 1278;
const ENC = 2 * ENC_ONE;

/**
 * A record as the rest of the code uses it. (anchor: only for a payment that spent no note;
 * it is kept where the first nullifier would be.)
 * @typedef {{ nf: Buffer[], cm: Buffer[], eh: Buffer[], enc?: Buffer[] | null, h: number, id: Buffer, anchor?: Buffer }} NoteRecord
 */

/**
 * One 424-byte slot: the number of nullifiers, a byte that is 1 in every slot written since
 * payments can spend no note (so that one with a count of 0 is not taken for an empty slot;
 * older slots have 0 there and a count of 2, 4 or 8), two unused bytes, the block, ...
 */
function packIdx(r) {
  const b = Buffer.alloc(IDX);
  b[0] = r.nf.length;
  b[1] = 1;
  b.writeUInt32LE(r.h >>> 0, 4);
  r.id.copy(b, 8);
  r.nf.forEach((x, i) => x.copy(b, 40 + 32 * i));
  if (!r.nf.length) r.anchor.copy(b, 40);
  r.cm[0].copy(b, 40 + NF_MAX * 32);
  r.cm[1].copy(b, 72 + NF_MAX * 32);
  r.eh[0].copy(b, 104 + NF_MAX * 32);
  r.eh[1].copy(b, 136 + NF_MAX * 32);
  return b;
}
/** A slot back into a record, or null for an empty or malformed one. */
function unpackIdx(b, o = 0) {
  const n = b[o];
  const used = b[o + 1];
  if (used === 1 ? n !== 0 && n !== 1 && n !== 2 && n !== 4 && n !== 8 : used !== 0 || (n !== 2 && n !== 4 && n !== 8))
    return null;
  const at = (x, len = 32) => Buffer.from(b.subarray(o + x, o + x + len));
  const base = 40 + NF_MAX * 32;
  /** @type {NoteRecord} */
  const rec = {
    nf: Array.from({ length: n }, (_, i) => at(40 + 32 * i)),
    cm: [at(base), at(base + 32)],
    eh: [at(base + 64), at(base + 96)],
    h: b.readUInt32LE(o + 4),
    id: at(8),
  };
  if (n === 0) rec.anchor = at(40);
  return rec;
}

class NoteLog {
  /** dir: where the two files live. chainKey: the genesis hash; another chain's files are discarded. */
  constructor(dir, chainKey) {
    fs.mkdirSync(dir, { recursive: true });
    this.tagFile = path.join(dir, 'notes.json');
    this.tag = { chain: chainKey, format: 1 };
    let keep = false;
    try {
      const t = JSON.parse(fs.readFileSync(this.tagFile, 'utf8'));
      keep = t.chain === chainKey && t.format === 1;
      if (keep && Number.isSafeInteger(t.filling) && t.filling >= 0) this.tag.filling = t.filling;
    } catch (_) {
      /* first run */
    }
    this.idxFile = path.join(dir, 'notes.idx');
    this.encFile = path.join(dir, 'notes.enc');
    if (!keep) {
      for (const f of [this.idxFile, this.encFile]) fs.rmSync(f, { force: true });
      this._saveTag();
    }
    this.idx = fs.openSync(this.idxFile, 'a+');
    this.enc = fs.openSync(this.encFile, 'a+');
    fs.closeSync(this.idx);
    fs.closeSync(this.enc);
    this.idx = fs.openSync(this.idxFile, 'r+');
    this.enc = fs.openSync(this.encFile, 'r+');
    // whole slots present in both files (a crash can leave one file ahead of the other)
    this.count = Math.min(Math.floor(fs.fstatSync(this.idx).size / IDX), Math.floor(fs.fstatSync(this.enc).size / ENC));
    this.setCount(this.count);
  }

  _saveTag() {
    const tmp = this.tagFile + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.tag));
    fs.renameSync(tmp, this.tagFile);
  }
  /** The first payment number being filled in from old blocks, or null. */
  get filling() {
    return this.tag.filling ?? null;
  }
  set filling(from) {
    if (from === null) delete this.tag.filling;
    else this.tag.filling = this.tag.filling === undefined ? from : Math.min(from, this.tag.filling);
    this._saveTag();
  }

  /** Cut both files to n payments (or extend them with empty slots). */
  setCount(n) {
    fs.ftruncateSync(this.idx, n * IDX);
    fs.ftruncateSync(this.enc, n * ENC);
    this.count = n;
  }

  /** Write records into slots `at`, `at + 1`, ... (appending when `at` is the count). */
  write(at, recs) {
    if (!recs.length) return;
    const a = Buffer.concat(recs.map(packIdx));
    const e = Buffer.alloc(recs.length * ENC);
    recs.forEach((r, i) => {
      if (!r.enc || r.enc[0].length !== ENC_ONE || r.enc[1].length !== ENC_ONE)
        throw new Error('a record needs both encrypted notes');
      r.enc[0].copy(e, i * ENC);
      r.enc[1].copy(e, i * ENC + ENC_ONE);
    });
    if (at + recs.length > this.count) this.setCount(at + recs.length);
    // the notes first: a slot whose index is written always has its notes
    fs.writeSync(this.enc, e, 0, e.length, at * ENC);
    fs.writeSync(this.idx, a, 0, a.length, at * IDX);
  }
  append(recs) {
    this.write(this.count, recs);
  }

  /** The raw index slots of payments [from, from + n), clipped to what exists. */
  rawIdx(from, n) {
    const k = Math.max(0, Math.min(n, this.count - from));
    const b = Buffer.alloc(k * IDX);
    if (k) fs.readSync(this.idx, b, 0, b.length, from * IDX);
    return b;
  }
  /** The encrypted notes of payments [from, from + n), clipped to what exists. */
  rawEnc(from, n) {
    const k = Math.max(0, Math.min(n, this.count - from));
    const b = Buffer.alloc(k * ENC);
    if (k) fs.readSync(this.enc, b, 0, b.length, from * ENC);
    return b;
  }
  /**
   * Payments [from, from + n) as records without their encrypted notes; an empty slot is null.
   * @returns {(NoteRecord | null)[]}
   */
  readIdx(from, n) {
    const a = this.rawIdx(from, n);
    const out = [];
    for (let i = 0; i * IDX < a.length; i++) out.push(unpackIdx(a, i * IDX));
    return out;
  }
  /**
   * Payments [from, from + n) as records, with their encrypted notes; an empty slot is null.
   * @returns {(NoteRecord | null)[]}
   */
  read(from, n) {
    const a = this.rawIdx(from, n);
    const e = this.rawEnc(from, n);
    const out = [];
    for (let i = 0; i * IDX < a.length; i++) {
      const r = unpackIdx(a, i * IDX);
      if (r)
        r.enc = [
          Buffer.from(e.subarray(i * ENC, i * ENC + ENC_ONE)),
          Buffer.from(e.subarray(i * ENC + ENC_ONE, (i + 1) * ENC)),
        ];
      out.push(r);
    }
    return out;
  }
  /** The last record that isn't an empty slot, or null. */
  last() {
    for (let t = this.count - 1; t >= 0 && t >= this.count - 64; t--) {
      const r = unpackIdx(this.rawIdx(t, 1));
      if (r) return { t, ...r };
    }
    return null;
  }

  close() {
    for (const k of ['idx', 'enc'])
      if (this[k] !== null) {
        try {
          fs.closeSync(this[k]);
        } catch (_) {
          /* already closed */
        }
        this[k] = null;
      }
  }
}

module.exports = { NoteLog, packIdx, unpackIdx, IDX, ENC, ENC_ONE, NF_MAX };
