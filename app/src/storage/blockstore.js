'use strict';
/**
 * File-backed block database, in segments.
 *
 *   blocks/seg-<first height>.log   append-only records: [4-byte length][block JSON]
 *   blocks/seg-<first height>.idx   8-byte offset of each block in its .log
 *   blocks/seg-<first height>.p.*   the same segment with transaction signatures removed
 *   snapshots/                      state snapshots (written atomically: tmp + rename)
 *
 * Each segment holds `segmentSize` consecutive blocks (default 1,000). Only the newest is
 * written to. Crash safety for appends: a block is written and fsynced before its index
 * entry, so after a crash the newest segment may hold one unindexed tail record, which
 * open() cuts off.
 *
 * Signature pruning: ML-DSA signatures are most of a transaction's size, and once a block
 * is final they aren't needed to trust it (its commit, signed by more than 2/3 of stake,
 * covers the transactions, and a transaction's ID doesn't include its signature). Once every
 * block in a segment is older than `keepSignatures` blocks, pruneStep() rewrites that
 * segment without transaction signatures, a few blocks at a time, into temporary files, and
 * then swaps them in by rename. A crash at any point leaves either the old segment or the
 * complete new one. With `archive` set, nothing is pruned.
 *
 * A database in the older single-file layout (blocks.log + blocks.idx) is converted to
 * segments the first time it is opened; that is crash-safe too (built in blocks.tmp/,
 * then renamed).
 */
const fs = require('fs');
const path = require('path');

const CACHE = 512;
const OPEN_SEGMENTS = 16;
const pad = (n) => String(n).padStart(12, '0');

class BlockStore {
  constructor(dir, { segmentSize = 1000, keepSignatures = 10_000, archive = false } = {}) {
    this.dir = dir;
    this.segmentSize = segmentSize;
    this.keepSignatures = keepSignatures;
    this.archive = archive;
    this.blocksDir = path.join(dir, 'blocks');
    this.snapDir = path.join(dir, 'snapshots');
    this.cache = new Map();
    this.segs = new Map(); // segment number -> open handles
    this.pruneJob = null;
    this.stats = { prunedSegments: 0, bytesFreed: 0 };
    this.open();
  }

  /* ---------- layout ---------- */
  _base(k, pruned) { return path.join(this.blocksDir, `seg-${pad(k * this.segmentSize)}${pruned ? '.p' : ''}`); }

  open() {
    fs.mkdirSync(this.snapDir, { recursive: true });
    this._migrateLegacy();
    fs.mkdirSync(this.blocksDir, { recursive: true });
    // finish or undo an interrupted prune
    const files = fs.readdirSync(this.blocksDir);
    for (const f of files) if (f.endsWith('.tmp')) fs.rmSync(path.join(this.blocksDir, f), { force: true });
    const nums = new Set();
    for (const f of fs.readdirSync(this.blocksDir)) {
      const m = /^seg-(\d{12})(\.p)?\.(log|idx)$/.exec(f);
      if (m) nums.add(parseInt(m[1], 10) / this.segmentSize);
    }
    for (const k of nums) {
      const p = this._base(k, true);
      if (fs.existsSync(p + '.idx') && fs.existsSync(p + '.log')) { // complete: the original can go
        for (const e of ['.log', '.idx']) fs.rmSync(this._base(k, false) + e, { force: true });
      } else {
        for (const e of ['.log', '.idx']) fs.rmSync(p + e, { force: true }); // incomplete: keep the original
      }
    }
    const ks = [...nums].filter((k) => fs.existsSync(this._base(k, false) + '.log') || fs.existsSync(this._base(k, true) + '.log')).sort((a, b) => a - b);
    for (let i = 0; i < ks.length; i++) if (ks[i] !== i) throw new Error(`block database is missing segment ${i}`);
    this.nSegs = ks.length;
    this.n = 0;
    if (this.nSegs) {
      const last = this._seg(this.nSegs - 1, true);
      this._repairTail(last);
      this.n = (this.nSegs - 1) * this.segmentSize + last.n;
      if (last.n === 0 && this.nSegs > 1) { this._closeSeg(this.nSegs - 1); this.nSegs--; this.n = this.nSegs * this.segmentSize; }
    }
  }

  /** Older single-file layout -> segments (once). */
  _migrateLegacy() {
    const log = path.join(this.dir, 'blocks.log');
    const idx = path.join(this.dir, 'blocks.idx');
    const tmp = path.join(this.dir, 'blocks.tmp');
    if (!fs.existsSync(log) || fs.existsSync(this.blocksDir)) { fs.rmSync(tmp, { recursive: true, force: true }); return; }
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.mkdirSync(tmp);
    const lfd = fs.openSync(log, 'r');
    const ifd = fs.openSync(idx, 'r');
    const logSize = fs.fstatSync(lfd).size;
    const count = Math.floor(fs.fstatSync(ifd).size / 8);
    const out = { k: -1, lfd: null, ifd: null, size: 0 };
    const b8 = Buffer.alloc(8); const b4 = Buffer.alloc(4);
    for (let h = 0; h < count; h++) {
      fs.readSync(ifd, b8, 0, 8, h * 8);
      const off = Number(b8.readBigUInt64BE(0));
      if (fs.readSync(lfd, b4, 0, 4, off) < 4) break;
      const len = b4.readUInt32BE(0);
      if (off + 4 + len > logSize) break; // torn tail
      const rec = Buffer.alloc(4 + len);
      fs.readSync(lfd, rec, 0, 4 + len, off);
      const k = Math.floor(h / this.segmentSize);
      if (k !== out.k) {
        if (out.lfd !== null) { fs.fsyncSync(out.lfd); fs.fsyncSync(out.ifd); fs.closeSync(out.lfd); fs.closeSync(out.ifd); }
        const base = path.join(tmp, `seg-${pad(k * this.segmentSize)}`);
        out.k = k; out.lfd = fs.openSync(base + '.log', 'w'); out.ifd = fs.openSync(base + '.idx', 'w'); out.size = 0;
      }
      fs.writeSync(out.lfd, rec);
      const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(out.size), 0); fs.writeSync(out.ifd, ib);
      out.size += rec.length;
    }
    if (out.lfd !== null) { fs.fsyncSync(out.lfd); fs.fsyncSync(out.ifd); fs.closeSync(out.lfd); fs.closeSync(out.ifd); }
    fs.closeSync(lfd); fs.closeSync(ifd);
    fs.renameSync(tmp, this.blocksDir); // the switch-over point
    fs.rmSync(log, { force: true }); fs.rmSync(idx, { force: true });
  }

  _seg(k, writable = false) {
    let s = this.segs.get(k);
    if (s) { this.segs.delete(k); this.segs.set(k, s); return s; }
    const pruned = fs.existsSync(this._base(k, true) + '.log');
    const base = this._base(k, pruned);
    const mode = writable && !pruned ? 'a+' : 'r';
    if (mode === 'a+' || fs.existsSync(base + '.log')) {
      s = { k, pruned, logFd: fs.openSync(base + '.log', mode), idxFd: fs.openSync(base + '.idx', mode) };
      s.logSize = fs.fstatSync(s.logFd).size;
      const idxSize = fs.fstatSync(s.idxFd).size;
      s.n = Math.floor(idxSize / 8);
      this.segs.set(k, s);
      while (this.segs.size > OPEN_SEGMENTS) { const old = this.segs.keys().next().value; if (old === this.nSegs - 1) { const t = this.segs.get(old); this.segs.delete(old); this.segs.set(old, t); continue; } this._closeSeg(old); }
    }
    return s;
  }

  _closeSeg(k) { const s = this.segs.get(k); if (!s) return; try { fs.closeSync(s.logFd); fs.closeSync(s.idxFd); } catch (_) { /* closed */ } this.segs.delete(k); }

  _repairTail(s) {
    let idxSize = s.n * 8;
    if (fs.fstatSync(s.idxFd).size !== idxSize) fs.ftruncateSync(s.idxFd, idxSize);
    while (s.n > 0) {
      const off = this._offset(s, s.n - 1);
      const end = off + 4 + this._len(s, off);
      if (off + 4 <= s.logSize && end <= s.logSize) { if (end < s.logSize) { fs.ftruncateSync(s.logFd, end); s.logSize = end; } break; }
      s.n--; idxSize = s.n * 8; fs.ftruncateSync(s.idxFd, idxSize);
    }
    if (s.n === 0 && s.logSize > 0) { fs.ftruncateSync(s.logFd, 0); s.logSize = 0; }
  }

  _offset(s, i) { const b = Buffer.alloc(8); fs.readSync(s.idxFd, b, 0, 8, i * 8); return Number(b.readBigUInt64BE(0)); }
  _len(s, off) { const b = Buffer.alloc(4); if (fs.readSync(s.logFd, b, 0, 4, off) < 4) return Infinity; return b.readUInt32BE(0); }
  _read(s, i) {
    const off = this._offset(s, i);
    const len = this._len(s, off);
    const buf = Buffer.alloc(len);
    fs.readSync(s.logFd, buf, 0, len, off + 4);
    return buf;
  }

  /* ---------- blocks ---------- */
  count() { return this.n; }

  get(h) {
    if (!Number.isInteger(h) || h < 0 || h >= this.n) return null;
    if (this.cache.has(h)) return this.cache.get(h);
    const s = this._seg(Math.floor(h / this.segmentSize));
    const b = JSON.parse(this._read(s, h % this.segmentSize).toString());
    this._remember(h, b);
    return b;
  }

  _remember(h, b) {
    this.cache.set(h, b);
    if (this.cache.size > CACHE) this.cache.delete(this.cache.keys().next().value);
  }

  append(block) {
    if (block.height !== this.n) throw new Error(`store expects block #${this.n}, got #${block.height}`);
    const k = Math.floor(this.n / this.segmentSize);
    if (k >= this.nSegs) this.nSegs = k + 1;
    const s = this._seg(k, true);
    const data = Buffer.from(JSON.stringify(block));
    const rec = Buffer.alloc(4 + data.length);
    rec.writeUInt32BE(data.length, 0);
    data.copy(rec, 4);
    fs.writeSync(s.logFd, rec, 0, rec.length, s.logSize);
    fs.fsyncSync(s.logFd);
    const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(s.logSize), 0);
    fs.writeSync(s.idxFd, ib, 0, 8, s.n * 8);
    fs.fsyncSync(s.idxFd);
    s.logSize += rec.length;
    s.n++;
    this.n++;
    this._remember(block.height, block);
  }

  /* ---------- signature pruning ---------- */
  /** Height below which transaction signatures have been removed (0 = none). */
  prunedBelow() {
    let k = 0;
    while (k < this.nSegs - 1 && fs.existsSync(this._base(k, true) + '.log')) k++;
    return k * this.segmentSize;
  }

  /**
   * Does a bounded amount of pruning work (about `budgetBytes` read). Call it now and
   * then; returns true while there is more to do. tip = current chain height.
   */
  pruneStep(tip, budgetBytes = 32 * 1024 * 1024) {
    if (this.archive) return false;
    if (!this.pruneJob) {
      const limit = tip - this.keepSignatures;
      let k = -1;
      for (let i = 0; i < this.nSegs - 1; i++) {
        if ((i + 1) * this.segmentSize > limit) break;
        if (!fs.existsSync(this._base(i, true) + '.log')) { k = i; break; }
      }
      if (k < 0) return false;
      const base = this._base(k, true);
      this.pruneJob = { k, i: 0, logFd: fs.openSync(base + '.log.tmp', 'w'), idxFd: fs.openSync(base + '.idx.tmp', 'w'), size: 0, before: 0 };
    }
    const j = this.pruneJob;
    const s = this._seg(j.k);
    let read = 0;
    while (j.i < s.n && read < budgetBytes) {
      const raw = this._read(s, j.i);
      read += raw.length; j.before += raw.length + 4;
      const b = JSON.parse(raw.toString());
      if (Array.isArray(b.txs)) b.txs = b.txs.map((t) => { if (!t || typeof t !== 'object' || t.sig === undefined) return t; const { sig, ...rest } = t; return rest; });
      const data = Buffer.from(JSON.stringify(b));
      const rec = Buffer.alloc(4 + data.length); rec.writeUInt32BE(data.length, 0); data.copy(rec, 4);
      fs.writeSync(j.logFd, rec);
      const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(j.size), 0); fs.writeSync(j.idxFd, ib);
      j.size += rec.length;
      j.i++;
    }
    if (j.i < s.n) return true;
    // swap in: tmp -> .p (log first; the .p.idx appearing marks it complete), then drop the original
    fs.fsyncSync(j.logFd); fs.fsyncSync(j.idxFd); fs.closeSync(j.logFd); fs.closeSync(j.idxFd);
    const p = this._base(j.k, true);
    fs.renameSync(p + '.log.tmp', p + '.log');
    fs.renameSync(p + '.idx.tmp', p + '.idx');
    this._closeSeg(j.k);
    for (const e of ['.log', '.idx']) fs.rmSync(this._base(j.k, false) + e, { force: true });
    for (let h = j.k * this.segmentSize; h < (j.k + 1) * this.segmentSize; h++) this.cache.delete(h);
    this.stats.prunedSegments++;
    this.stats.bytesFreed += Math.max(0, j.before - j.size);
    this.pruneJob = null;
    return true;
  }

  /* ---------- snapshots ---------- */
  saveSnapshot(snap, keep = 2) {
    const file = path.join(this.snapDir, `snap-${String(snap.height).padStart(12, '0')}.json`);
    fs.writeFileSync(file + '.tmp', JSON.stringify(snap));
    fs.renameSync(file + '.tmp', file);
    const all = fs.readdirSync(this.snapDir).filter((f) => /^snap-\d+\.json$/.test(f)).sort();
    for (const f of all.slice(0, Math.max(0, all.length - keep))) fs.rmSync(path.join(this.snapDir, f), { force: true });
  }

  latestSnapshot(maxHeight = Infinity) {
    const all = fs.readdirSync(this.snapDir).filter((f) => /^snap-\d+\.json$/.test(f)).sort().reverse();
    for (const f of all) {
      const h = parseInt(f.slice(5, 17), 10);
      if (h > maxHeight) continue;
      try { return JSON.parse(fs.readFileSync(path.join(this.snapDir, f), 'utf8')); } catch (_) { /* corrupt: try older */ }
    }
    return null;
  }

  sizeBytes() {
    let t = 0;
    try { for (const f of fs.readdirSync(this.blocksDir)) t += fs.statSync(path.join(this.blocksDir, f)).size; } catch (_) { /* none */ }
    return t;
  }

  close() {
    if (this.pruneJob) { try { fs.closeSync(this.pruneJob.logFd); fs.closeSync(this.pruneJob.idxFd); } catch (_) { /* closed */ } this.pruneJob = null; }
    for (const k of [...this.segs.keys()]) this._closeSeg(k);
  }
}

module.exports = { BlockStore };
