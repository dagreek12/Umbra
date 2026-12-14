'use strict';
/**
 * File-backed block database, in segments.
 *
 *   blocks/seg-<first height>.log   records: [4-byte length][block record]
 *   blocks/seg-<first height>.idx   8-byte offset of each record in its .log
 *   blocks/seg-<first height>.p.*   the same segment with transaction signatures and proofs removed
 *   snapshots/                      state snapshots (written atomically: tmp + rename)
 *
 * A block record is binary (storage/blockcodec.js: header first, then the transactions)
 * or JSON (blocks written by older versions, or holding older transaction formats).
 * Each segment holds `segmentSize` consecutive blocks (default 1,000); only the newest is
 * written to.
 *
 * Durability without stalling the node: a block is written to the log at once (the OS
 * keeps it), and is readable from then on. Making it durable happens in the background,
 * in this order: the log data is flushed to disk, and only then is the block's index
 * entry written and flushed. So the index never points at data that might not be on disk.
 * After a crash, blocks that were written but not yet indexed are cut off when the store
 * opens (the node gets them again from its peers); a block that was indexed is whole.
 * Flushing a 30 MB block on the main thread used to hold up everything else for as long
 * as the disk took.
 *
 * Signature pruning: ML-DSA signatures are most of a transaction's size, and once a block
 * is final they aren't needed to trust it (its commit, signed by more than 2/3 of stake,
 * covers the transactions, and a transaction's ID doesn't include its signature). Once every
 * block in a segment is older than `keepSignatures` blocks, pruneStep() rewrites that
 * segment without transaction signatures, a few blocks at a time, into temporary files,
 * flushes them in the background, and then swaps them in by rename. A crash at any point
 * leaves either the old segment or the complete new one. With `archive` set, nothing is
 * pruned.
 * The proofs of private payments go the same way at the same time: a proof is 96% of such a
 * payment (143 to 448 KB), its ID covers the proof by its hash, and the hash is what stays
 * (core/shielded.js). A node catching up from a store like this takes those blocks on the
 * strength of their commits, as it does without the signatures.
 *
 * Body pruning (keepBodies, off by default): segments older than that keep only their
 * block headers (seg-<n>.h.log/.idx, JSON records), which is what light wallets, the
 * explorer's block list and header checks need. Their blocks can't be served to nodes
 * catching up from genesis any more; such nodes use an archive node or start from a
 * checkpoint instead.
 *
 * Starting from a checkpoint (initBase): a node that synced its state from peers
 * (scripts/lib/state-sync.js) stores blocks from the checkpoint height on. blocks/base.json
 * holds that height and the genesis block; nothing below the checkpoint is stored.
 *
 * A database in the oldest single-file layout (blocks.log + blocks.idx) is converted to
 * segments the first time it is opened; that is crash-safe too (built in blocks.tmp/,
 * then renamed).
 */
const fs = require('fs');
const path = require('path');
const { blockRecord, decodeBlock, decodeHeader, headerLength, txSlot, decodeTx } = require('./blockcodec');
const { forgetEncoded } = require('../core/txcodec');
const { withoutProof } = require('../core/shielded');

const CACHE_BYTES = 96 * 1024 * 1024; // recently used blocks, counted by record size
const HEADER_CACHE_MAX = 4096; // recently used headers
const OPEN_SEGMENTS = 16;
const pad = (n) => String(n).padStart(12, '0');
let txIdFn = null;
const txIdOf = (t) => (txIdFn || (txIdFn = require('../core/chain').txId))(t);

class BlockStore {
  /**
   * keepSignatures: newest blocks that keep their transaction signatures (and the proofs of private payments)
   * archive: never remove signatures or proofs
   * syncWrites: make every block durable before append() returns (tests, tools)
   */
  constructor(
    dir,
    { segmentSize = 1000, keepSignatures = 1000, keepBodies = 0, archive = false, syncWrites = false } = {},
  ) {
    this.dir = dir;
    this.segmentSize = segmentSize;
    this.keepSignatures = keepSignatures;
    this.keepBodies = keepBodies; // 0: keep every block's transactions
    this.archive = archive;
    this.syncWrites = syncWrites;
    this.blocksDir = path.join(dir, 'blocks');
    this.snapDir = path.join(dir, 'snapshots');
    this.cache = new Map();
    this.cacheBytes = 0; // height -> { b, size }
    this.hcache = new Map(); // height -> header
    this.segs = new Map(); // segment number -> open handles
    this.pending = []; // { s, i, off }: in the log, not yet in the index
    this.inflight = null; // the entries a background flush is working on
    this.flushing = false;
    this.closed = false;
    this.pruneJob = null;
    this.stats = { prunedSegments: 0, bytesFreed: 0, writeError: null };
    this.bytesWritten = 0;
    this.open();
  }

  /* ---------- layout ---------- */
  _base(k, pruned) {
    return path.join(this.blocksDir, `seg-${pad(k * this.segmentSize)}${pruned === 'h' ? '.h' : pruned ? '.p' : ''}`);
  }
  _hasLog(k, kind) {
    return fs.existsSync(this._base(k, kind) + '.log');
  }

  open() {
    fs.mkdirSync(this.snapDir, { recursive: true });
    this._migrateLegacy();
    fs.mkdirSync(this.blocksDir, { recursive: true });
    // finish or undo an interrupted prune
    for (const f of fs.readdirSync(this.blocksDir))
      if (f.endsWith('.tmp')) fs.rmSync(path.join(this.blocksDir, f), { force: true });
    this.baseInfo = null;
    const baseFile = path.join(this.blocksDir, 'base.json');
    if (fs.existsSync(baseFile)) this.baseInfo = JSON.parse(fs.readFileSync(baseFile, 'utf8'));
    const nums = new Set();
    for (const f of fs.readdirSync(this.blocksDir)) {
      const m = /^seg-(\d{12})(\.p|\.h)?\.(log|idx)$/.exec(f);
      if (m) nums.add(parseInt(m[1], 10) / this.segmentSize);
    }
    for (const k of nums) {
      // a header-only copy, once complete, replaces everything else of its segment
      const hb = this._base(k, 'h');
      if (fs.existsSync(hb + '.idx') && fs.existsSync(hb + '.log')) {
        for (const kind of [false, true])
          for (const e of ['.log', '.idx']) fs.rmSync(this._base(k, kind) + e, { force: true });
        continue;
      }
      for (const e of ['.log', '.idx']) fs.rmSync(hb + e, { force: true });
      const p = this._base(k, true);
      if (fs.existsSync(p + '.idx') && fs.existsSync(p + '.log')) {
        // complete: the original can go
        for (const e of ['.log', '.idx']) fs.rmSync(this._base(k, false) + e, { force: true });
      } else {
        for (const e of ['.log', '.idx']) fs.rmSync(p + e, { force: true }); // incomplete: keep the original
      }
    }
    const ks = [...nums]
      .filter((k) => this._hasLog(k, false) || this._hasLog(k, true) || this._hasLog(k, 'h'))
      .sort((a, b) => a - b);
    this.first = this.baseInfo ? this.baseInfo.height / this.segmentSize : 0; // first segment stored
    for (let i = 0; i < ks.length; i++)
      if (ks[i] !== this.first + i) throw new Error(`block database is missing segment ${this.first + i}`);
    this.nSegs = ks.length ? ks[ks.length - 1] + 1 : this.first;
    this.n = this.first * this.segmentSize;
    this.headerSegs = this.first; // segments below this hold headers only (or nothing, below a checkpoint)
    while (this.headerSegs < this.nSegs - 1 && this._hasLog(this.headerSegs, 'h')) this.headerSegs++;
    this.prunedSegs = this.headerSegs;
    while (this.prunedSegs < this.nSegs - 1 && this._hasLog(this.prunedSegs, true)) this.prunedSegs++;
    if (this.nSegs > this.first) {
      const last = this._seg(this.nSegs - 1, true);
      this._repairTail(last);
      this.n = (this.nSegs - 1) * this.segmentSize + last.n;
      if (last.n === 0 && this.nSegs > this.first + 1) {
        this._closeSeg(this.nSegs - 1, true);
        this.nSegs--;
        this.n = this.nSegs * this.segmentSize;
      }
    }
  }

  /**
   * Start an empty database at a checkpoint: `block` (at a segment boundary) becomes the
   * first stored block; below it only the genesis block is kept (in base.json).
   */
  initBase(genesis, block) {
    if (this.n !== 0 || this.nSegs !== 0) throw new Error('the block database is not empty');
    if (!block || !Number.isInteger(block.height) || block.height <= 0 || block.height % this.segmentSize !== 0)
      throw new Error(`a checkpoint must be at a multiple of ${this.segmentSize} blocks`);
    this.baseInfo = { height: block.height, genesis };
    const f = path.join(this.blocksDir, 'base.json');
    fs.writeFileSync(f + '.tmp', JSON.stringify(this.baseInfo));
    fs.renameSync(f + '.tmp', f);
    this.first = this.headerSegs = this.prunedSegs = this.nSegs = block.height / this.segmentSize;
    this.n = block.height;
    this.append(block);
    this.flushSync();
  }

  /** The lowest height whose transactions this database still has (0 = all). */
  firstFullBlock() {
    return this.headerSegs * this.segmentSize;
  }

  /** Oldest single-file layout -> segments (once). */
  _migrateLegacy() {
    const log = path.join(this.dir, 'blocks.log');
    const idx = path.join(this.dir, 'blocks.idx');
    const tmp = path.join(this.dir, 'blocks.tmp');
    if (!fs.existsSync(log) || fs.existsSync(this.blocksDir)) {
      fs.rmSync(tmp, { recursive: true, force: true });
      return;
    }
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.mkdirSync(tmp);
    const lfd = fs.openSync(log, 'r');
    const ifd = fs.openSync(idx, 'r');
    const logSize = fs.fstatSync(lfd).size;
    const count = Math.floor(fs.fstatSync(ifd).size / 8);
    const out = { k: -1, lfd: null, ifd: null, size: 0 };
    const b8 = Buffer.alloc(8);
    const b4 = Buffer.alloc(4);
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
        if (out.lfd !== null) {
          fs.fsyncSync(out.lfd);
          fs.fsyncSync(out.ifd);
          fs.closeSync(out.lfd);
          fs.closeSync(out.ifd);
        }
        const base = path.join(tmp, `seg-${pad(k * this.segmentSize)}`);
        out.k = k;
        out.lfd = fs.openSync(base + '.log', 'w');
        out.ifd = fs.openSync(base + '.idx', 'w');
        out.size = 0;
      }
      fs.writeSync(out.lfd, rec);
      const ib = Buffer.alloc(8);
      ib.writeBigUInt64BE(BigInt(out.size), 0);
      fs.writeSync(out.ifd, ib);
      out.size += rec.length;
    }
    if (out.lfd !== null) {
      fs.fsyncSync(out.lfd);
      fs.fsyncSync(out.ifd);
      fs.closeSync(out.lfd);
      fs.closeSync(out.ifd);
    }
    fs.closeSync(lfd);
    fs.closeSync(ifd);
    fs.renameSync(tmp, this.blocksDir); // the switch-over point
    fs.rmSync(log, { force: true });
    fs.rmSync(idx, { force: true });
  }

  _seg(k, writable = false) {
    let s = this.segs.get(k);
    if (s) {
      this.segs.delete(k);
      this.segs.set(k, s);
      return s;
    }
    const headerOnly = this._hasLog(k, 'h');
    const pruned = headerOnly ? 'h' : this._hasLog(k, true);
    const base = this._base(k, pruned);
    const rw = writable && !pruned;
    // read-write WITHOUT append mode: on Linux, append mode sends every positioned write to
    // the end of the file, which would duplicate index entries that get written again
    const mode = rw ? fs.constants.O_RDWR | fs.constants.O_CREAT : 'r';
    if (rw || fs.existsSync(base + '.log')) {
      s = {
        k,
        pruned: !!pruned,
        headerOnly,
        logFd: fs.openSync(base + '.log', mode, 0o644),
        idxFd: fs.openSync(base + '.idx', mode, 0o644),
        pins: 0,
        offs: null,
      };
      s.logSize = fs.fstatSync(s.logFd).size;
      s.n = Math.floor(fs.fstatSync(s.idxFd).size / 8);
      if (rw) {
        // the segment being written: offsets kept in memory (its index lags behind)
        s.offs = new Array(s.n);
        if (s.n) {
          const all = Buffer.alloc(s.n * 8);
          fs.readSync(s.idxFd, all, 0, all.length, 0);
          for (let i = 0; i < s.n; i++) s.offs[i] = Number(all.readBigUInt64BE(i * 8));
        }
      }
      this.segs.set(k, s);
      for (const [old, t] of this.segs) {
        if (this.segs.size <= OPEN_SEGMENTS) break;
        if (t.pins || old === k || (t.offs && old === this.nSegs - 1)) continue; // in use by a flush, or being written
        this._closeSeg(old);
      }
    }
    return s;
  }

  _closeSeg(k, force = false) {
    const s = this.segs.get(k);
    if (!s || (s.pins && !force)) return;
    try {
      fs.closeSync(s.logFd);
      fs.closeSync(s.idxFd);
    } catch (_) {
      /* closed */
    }
    this.segs.delete(k);
  }

  _repairTail(s) {
    if (fs.fstatSync(s.idxFd).size !== s.n * 8) fs.ftruncateSync(s.idxFd, s.n * 8);
    while (s.n > 0) {
      const off = this._offset(s, s.n - 1);
      const end = off + 4 + this._len(s, off);
      if (off + 4 <= s.logSize && end <= s.logSize) {
        if (end < s.logSize) {
          fs.ftruncateSync(s.logFd, end);
          s.logSize = end;
        }
        break;
      }
      s.n--;
      if (s.offs) s.offs.length = s.n;
      fs.ftruncateSync(s.idxFd, s.n * 8);
    }
    if (s.n === 0 && s.logSize > 0) {
      fs.ftruncateSync(s.logFd, 0);
      s.logSize = 0;
    }
  }

  _offset(s, i) {
    if (s.offs) return s.offs[i];
    const b = Buffer.alloc(8);
    fs.readSync(s.idxFd, b, 0, 8, i * 8);
    return Number(b.readBigUInt64BE(0));
  }
  _len(s, off) {
    const b = Buffer.alloc(4);
    if (fs.readSync(s.logFd, b, 0, 4, off) < 4) return Infinity;
    return b.readUInt32BE(0);
  }
  _read(s, i) {
    const off = this._offset(s, i);
    const len = this._len(s, off);
    if (!Number.isFinite(len) || off + 4 + len > s.logSize) throw new Error('block record out of bounds');
    const buf = Buffer.allocUnsafe(len);
    fs.readSync(s.logFd, buf, 0, len, off + 4);
    return buf;
  }
  _segFor(h) {
    const s = this._seg(Math.floor(h / this.segmentSize));
    if (!s) throw new Error(`block #${h} missing from the database`);
    return s;
  }

  /* ---------- blocks ---------- */
  _hasBody(h) {
    return Number.isInteger(h) && h >= this.headerSegs * this.segmentSize && h < this.n;
  }
  count() {
    return this.n;
  }

  /** A stored block, or null (not stored, or only its header kept). */
  get(h) {
    if (h === 0 && this.baseInfo) return this.baseInfo.genesis;
    if (h === 0 && this.headerSegs > 0) {
      const { _txn, ...g } = this.getHeader(0); // genesis has no transactions: its header is all of it
      return { ...g, txs: [] };
    }
    if (!this._hasBody(h)) return null;
    const c = this.cache.get(h);
    if (c) {
      this.cache.delete(h);
      this.cache.set(h, c);
      return c.b;
    }
    const raw = this._read(this._segFor(h), h % this.segmentSize);
    const b = decodeBlock(raw, { txId: txIdOf });
    this._remember(h, b, raw.length);
    return b;
  }

  /** The stored record, as it is on disk (sent as is to peers catching up). */
  getRaw(h) {
    if (!this._hasBody(h)) return null;
    return this._read(this._segFor(h), h % this.segmentSize);
  }

  /**
   * Transaction i of block h, read on its own (three small reads for binary records), or
   * null. Its id is recomputed from its content.
   */
  getTx(h, i) {
    if (!this._hasBody(h)) return null;
    const c = this.cache.get(h);
    if (c) return (c.b.txs && c.b.txs[i]) || null;
    const s = this._segFor(h);
    const off = this._offset(s, h % this.segmentSize);
    const len = this._len(s, off);
    if (!Number.isFinite(len) || len < 9) return null;
    const pre = Buffer.alloc(9);
    fs.readSync(s.logFd, pre, 0, 9, off + 4);
    if (headerLength(pre) < 0) {
      const b = this.get(h);
      return (b && b.txs[i]) || null;
    } // JSON record
    const slot = txSlot(pre, i);
    if (!slot) return null;
    const se = Buffer.alloc(8);
    fs.readSync(s.logFd, se, 0, 8, off + 4 + slot.tableAt);
    const start = se.readUInt32BE(0);
    const end = se.readUInt32BE(4);
    if (end < start || slot.areaAt + end > len) throw new Error('block record out of bounds');
    const tb = Buffer.allocUnsafe(end - start);
    fs.readSync(s.logFd, tb, 0, tb.length, off + 4 + slot.areaAt + start);
    const hd = this.getHeader(h);
    const tx = decodeTx(tb, hd.chainId, { allowNoSig: true });
    tx.id = txIdOf(tx);
    return tx;
  }

  /** The block without its transactions (_txn = their number): cheap, reads only the header. */
  getHeader(h) {
    if (h === 0 && this.baseInfo) {
      const { txs, ...g } = this.baseInfo.genesis;
      return { ...g, _txn: Array.isArray(txs) ? txs.length : 0 };
    }
    if (!Number.isInteger(h) || h < this.first * this.segmentSize || h >= this.n) return null;
    let hd = this.hcache.get(h);
    if (hd) return hd;
    if (Math.floor(h / this.segmentSize) < this.headerSegs) {
      hd = decodeHeader(this._read(this._segFor(h), h % this.segmentSize)); // header-only record (JSON)
      hd._txn = hd.txCount || 0;
      this.hcache.set(h, hd);
      if (this.hcache.size > HEADER_CACHE_MAX) this.hcache.delete(this.hcache.keys().next().value);
      return hd;
    }
    const c = this.cache.get(h);
    if (c) {
      const { txs, ...rest } = c.b;
      hd = rest;
      hd._txn = Array.isArray(txs) ? txs.length : 0;
    } else {
      const s = this._segFor(h);
      const off = this._offset(s, h % this.segmentSize);
      const len = this._len(s, off);
      const pre = Buffer.alloc(Math.min(9, len));
      fs.readSync(s.logFd, pre, 0, pre.length, off + 4);
      const H = pre.length === 9 ? headerLength(pre) : -1;
      if (H < 0)
        hd = decodeHeader(this._read(s, h % this.segmentSize)); // JSON record: whole thing
      else {
        if (9 + H > len) throw new Error('block record out of bounds');
        const buf = Buffer.allocUnsafe(9 + H);
        fs.readSync(s.logFd, buf, 0, 9 + H, off + 4);
        hd = decodeHeader(buf);
      }
    }
    this.hcache.set(h, hd);
    if (this.hcache.size > HEADER_CACHE_MAX) this.hcache.delete(this.hcache.keys().next().value);
    return hd;
  }

  _remember(h, b, size) {
    const old = this.cache.get(h);
    if (old) {
      this.cacheBytes -= old.size;
      this.cache.delete(h);
    }
    this.cache.set(h, { b, size });
    this.cacheBytes += size;
    // bounded by bytes, not blocks: 512 full blocks would be over 15 GB
    while (this.cacheBytes > CACHE_BYTES && this.cache.size > 1) {
      const [k, v] = this.cache.entries().next().value;
      this.cache.delete(k);
      this.cacheBytes -= v.size;
    }
  }

  append(block) {
    if (this.closed) throw new Error('block database is closed');
    if (block.height !== this.n) throw new Error(`store expects block #${this.n}, got #${block.height}`);
    const k = Math.floor(this.n / this.segmentSize);
    if (k >= this.nSegs) this.nSegs = k + 1;
    const s = this._seg(k, true);
    if (s.offs === null) throw new Error('segment is not writable');
    const payload = blockRecord(block);
    forgetEncoded(block.txs); // written: the transactions' remembered encodings aren't needed any more
    const len = Buffer.allocUnsafe(4);
    len.writeUInt32BE(payload.length, 0);
    const off = s.logSize;
    fs.writeSync(s.logFd, len, 0, 4, off);
    fs.writeSync(s.logFd, payload, 0, payload.length, off + 4);
    s.logSize += 4 + payload.length;
    this.bytesWritten += 12 + payload.length; // length prefix + record + index entry
    s.offs.push(off);
    s.n++;
    this.n++;
    s.pins++;
    this.pending.push({ s, i: s.n - 1, off });
    this._remember(block.height, block, payload.length);
    if (this.syncWrites) this.flushSync();
    else this._flushSoon();
  }

  /* ---------- durability (see the top of this file) ---------- */
  _flushSoon() {
    if (this.flushing || this.closed) return;
    this.flushing = true;
    setImmediate(() => this._flushAsync());
  }

  _flushAsync() {
    if (this.closed) return this._finishAfterClose();
    const batch = this.pending.splice(0);
    if (!batch.length) {
      this.flushing = false;
      return;
    }
    this.inflight = batch;
    const segs = [...new Set(batch.map((e) => e.s))];
    const fail = (err) => {
      // keep the entries for the next attempt; nothing points past durable data
      if (this.closed) return this._finishAfterClose();
      this.stats.writeError = String((err && err.message) || err);
      this.pending.unshift(...batch);
      this.inflight = null;
      this.flushing = false;
      setTimeout(() => this._flushSoon(), 1000).unref?.();
    };
    let i = 0;
    const syncLogs = () => {
      if (this.closed) return this._finishAfterClose();
      if (i < segs.length) return fs.fdatasync(segs[i++].logFd, (err) => (err ? fail(err) : syncLogs()));
      try {
        this._writeIndex(batch);
      } catch (e) {
        return fail(e);
      }
      let j = 0;
      const syncIdx = () => {
        if (this.closed) return this._finishAfterClose();
        if (j < segs.length) return fs.fdatasync(segs[j++].idxFd, (err) => (err ? fail(err) : syncIdx()));
        for (const e of batch) e.s.pins--;
        this.inflight = null;
        this.stats.writeError = null;
        if (this.pending.length) setImmediate(() => this._flushAsync());
        else this.flushing = false;
      };
      syncIdx();
    };
    syncLogs();
  }

  _writeIndex(entries) {
    const ib = Buffer.allocUnsafe(8);
    for (const e of entries) {
      ib.writeBigUInt64BE(BigInt(e.off), 0);
      fs.writeSync(e.s.idxFd, ib, 0, 8, e.i * 8);
    }
  }

  /** Make everything written so far durable, now (blocking). */
  flushSync() {
    const entries = [...(this.inflight || []), ...this.pending];
    if (!entries.length) return;
    const segs = [...new Set(entries.map((e) => e.s))];
    for (const s of segs) fs.fdatasyncSync(s.logFd);
    this._writeIndex(entries);
    for (const s of segs) fs.fdatasyncSync(s.idxFd);
    for (const e of this.pending) e.s.pins--; // a running background flush unpins its own entries
    this.pending = [];
  }

  _finishAfterClose() {
    // a background flush that was running when close() happened: close() already made its
    // entries durable; now that its last disk operation has returned, the files can close
    this.inflight = null;
    this.flushing = false;
    this._closeFiles();
  }

  /* ---------- signature and proof pruning ---------- */
  /** Height below which transaction signatures and proofs have been removed (0 = none). */
  prunedBelow() {
    return this.prunedSegs * this.segmentSize;
  }

  /**
   * Does a bounded amount of pruning work (about `budgetBytes` read). Call it now and
   * then; returns true while there is more to do. tip = current chain height.
   */
  pruneStep(tip, budgetBytes = 32 * 1024 * 1024) {
    if (this.archive || this.closed) return false;
    if (this.pruneJob && this.pruneJob.syncing) return true; // flushing in the background
    if (!this.pruneJob && this._pruneBodies(tip)) return true;
    if (!this.pruneJob) {
      const limit = tip - this.keepSignatures;
      let k = -1;
      for (let i = this.prunedSegs; i < this.nSegs - 1; i++) {
        if ((i + 1) * this.segmentSize > limit) break;
        if (!fs.existsSync(this._base(i, true) + '.log')) {
          k = i;
          break;
        }
      }
      if (k < 0) return false;
      const base = this._base(k, true);
      this.pruneJob = {
        k,
        i: 0,
        logFd: fs.openSync(base + '.log.tmp', 'w'),
        idxFd: fs.openSync(base + '.idx.tmp', 'w'),
        size: 0,
        before: 0,
        syncing: false,
      };
    }
    const j = this.pruneJob;
    const s = this._seg(j.k);
    let read = 0;
    const ib = Buffer.allocUnsafe(8);
    const lb = Buffer.allocUnsafe(4);
    while (j.i < s.n && read < budgetBytes) {
      const raw = this._read(s, j.i);
      read += raw.length;
      j.before += raw.length + 4;
      // (the record's own bytes stand behind each transaction, so a proof is hashed where it lies)
      const b = decodeBlock(raw, { remember: 'view' });
      if (Array.isArray(b.txs))
        b.txs = b.txs.map((t) => {
          if (!t || typeof t !== 'object') return t;
          t = withoutProof(t); // a private payment keeps the hash of its proof (same ID)
          if (t.sig === undefined) return t;
          const { sig, ...rest } = t;
          return rest;
        });
      const rec = blockRecord(b);
      lb.writeUInt32BE(rec.length, 0);
      fs.writeSync(j.logFd, lb);
      fs.writeSync(j.logFd, rec);
      ib.writeBigUInt64BE(BigInt(j.size), 0);
      fs.writeSync(j.idxFd, ib);
      j.size += 4 + rec.length;
      j.i++;
    }
    if (j.i < s.n) return true;
    // flush in the background, then swap in: tmp -> .p (log first; the .p.idx appearing
    // marks it complete), then drop the original
    j.syncing = true;
    fs.fdatasync(j.logFd, (e1) =>
      fs.fdatasync(j.idxFd, (e2) => {
        try {
          fs.closeSync(j.logFd);
          fs.closeSync(j.idxFd);
        } catch (_) {
          /* closed */
        }
        if (this.closed || e1 || e2) {
          this.pruneJob = null;
          if (e1 || e2) this.stats.writeError = String((e1 || e2).message);
          return;
        }
        const open = this.segs.get(j.k);
        if (open && open.pins) {
          this.pruneJob = null;
          return;
        } // still being flushed (can't happen this old): try again later
        this._closeSeg(j.k, true); // no handle may stay on the original, or its space is never freed
        const p = this._base(j.k, true);
        fs.renameSync(p + '.log.tmp', p + '.log');
        fs.renameSync(p + '.idx.tmp', p + '.idx');
        for (const e of ['.log', '.idx']) fs.rmSync(this._base(j.k, false) + e, { force: true });
        for (let h = j.k * this.segmentSize; h < (j.k + 1) * this.segmentSize; h++) {
          const c = this.cache.get(h);
          if (c) {
            this.cache.delete(h);
            this.cacheBytes -= c.size;
          }
        }
        while (this.prunedSegs < this.nSegs - 1 && fs.existsSync(this._base(this.prunedSegs, true) + '.log'))
          this.prunedSegs++;
        this.stats.prunedSegments++;
        this.stats.bytesFreed += Math.max(0, j.before - j.size);
        this.pruneJob = null;
      }),
    );
    return true;
  }

  /**
   * keepBodies: replace the oldest segment that is entirely older than that with its
   * headers only. One segment per call (about 1,000 small reads); true if one was done.
   */
  _pruneBodies(tip) {
    if (!this.keepBodies || this.archive) return false;
    const k = this.headerSegs;
    if (k >= this.nSegs - 1 || (k + 1) * this.segmentSize > tip - this.keepBodies) return false;
    const s = this._seg(k);
    if (!s || s.pins) return false;
    const base = this._base(k, 'h');
    const logFd = fs.openSync(base + '.log.tmp', 'w');
    const idxFd = fs.openSync(base + '.idx.tmp', 'w');
    let size = 0;
    let before = 0;
    const ib = Buffer.allocUnsafe(8);
    const lb = Buffer.allocUnsafe(4);
    for (let i = 0; i < s.n; i++) {
      const h = k * this.segmentSize + i;
      const { _txn, ...hd } = this.getHeader(h);
      if (h > 0) hd.txCount = hd.txCount ?? _txn;
      else hd.txs = []; // genesis: kept whole (it has no transactions)
      const rec = Buffer.from(JSON.stringify(hd));
      before += 4 + this._len(s, this._offset(s, i));
      lb.writeUInt32BE(rec.length, 0);
      fs.writeSync(logFd, lb);
      fs.writeSync(logFd, rec);
      ib.writeBigUInt64BE(BigInt(size), 0);
      fs.writeSync(idxFd, ib);
      size += 4 + rec.length;
    }
    fs.fsyncSync(logFd);
    fs.fsyncSync(idxFd);
    fs.closeSync(logFd);
    fs.closeSync(idxFd);
    this._closeSeg(k, true);
    fs.renameSync(base + '.log.tmp', base + '.log');
    fs.renameSync(base + '.idx.tmp', base + '.idx'); // complete from here (see open())
    for (const kind of [false, true])
      for (const e of ['.log', '.idx']) fs.rmSync(this._base(k, kind) + e, { force: true });
    for (let h = k * this.segmentSize; h < (k + 1) * this.segmentSize; h++) {
      const c = this.cache.get(h);
      if (c) {
        this.cache.delete(h);
        this.cacheBytes -= c.size;
      }
      this.hcache.delete(h);
    }
    this.headerSegs++;
    if (this.prunedSegs < this.headerSegs) this.prunedSegs = this.headerSegs;
    this.stats.bodiesPrunedSegments = (this.stats.bodiesPrunedSegments || 0) + 1;
    this.stats.bytesFreed += Math.max(0, before - size);
    return true;
  }

  /* ---------- snapshots ---------- */
  /**
   * Save a state snapshot. The text is made at once (a consistent copy of the state); the
   * write to disk happens in the background (tmp file, then rename, so a crash leaves the
   * old snapshot or the new one), so a large state doesn't hold up the node while it writes.
   * sync: write before returning (tests, tools).
   */
  saveSnapshot(snap, keep = 2, { sync = false } = {}) {
    const file = path.join(this.snapDir, `snap-${String(snap.height).padStart(12, '0')}.json`);
    const text = JSON.stringify(snap);
    const tidy = () => {
      const all = fs
        .readdirSync(this.snapDir)
        .filter((f) => /^snap-\d+\.json$/.test(f))
        .sort();
      // also kept: the 3 newest at a segment boundary, which other nodes can start from (state sync)
      const boundary = all.filter((f) => parseInt(f.slice(5, 17), 10) % this.segmentSize === 0).slice(-3);
      for (const f of all.slice(0, Math.max(0, all.length - keep)))
        if (!boundary.includes(f)) fs.rmSync(path.join(this.snapDir, f), { force: true });
    };
    if (sync || this.syncWrites) {
      fs.writeFileSync(file + '.tmp', text);
      fs.renameSync(file + '.tmp', file);
      tidy();
      return;
    }
    if (this.snapWriting) return; // the previous one is still being written: skip this one
    this.snapWriting = true;
    fs.writeFile(file + '.tmp', text, (err) => {
      try {
        if (!err) {
          fs.renameSync(file + '.tmp', file);
          tidy();
        }
      } catch (_) {
        /* the next snapshot will do */
      }
      this.snapWriting = false;
    });
  }

  /** The saved snapshot's text at exactly height h (for peers starting from a checkpoint), or null. */
  snapshotText(h) {
    try {
      return fs.readFileSync(path.join(this.snapDir, `snap-${String(h).padStart(12, '0')}.json`), 'utf8');
    } catch (_) {
      return null;
    }
  }
  /** Heights of saved snapshots at segment boundaries (checkpoints this node can serve). */
  checkpointHeights() {
    return fs
      .readdirSync(this.snapDir)
      .filter((f) => /^snap-\d+\.json$/.test(f))
      .map((f) => parseInt(f.slice(5, 17), 10))
      .filter((h) => h > 0 && h % this.segmentSize === 0 && h >= this.firstFullBlock())
      .sort((a, b) => a - b);
  }

  latestSnapshot(maxHeight = Infinity) {
    const all = fs
      .readdirSync(this.snapDir)
      .filter((f) => /^snap-\d+\.json$/.test(f))
      .sort()
      .reverse();
    for (const f of all) {
      const h = parseInt(f.slice(5, 17), 10);
      if (h > maxHeight) continue;
      try {
        return JSON.parse(fs.readFileSync(path.join(this.snapDir, f), 'utf8'));
      } catch (_) {
        /* corrupt: try older */
      }
    }
    return null;
  }

  /**
   * Bytes on disk. A long chain has thousands of segment files, so the directory is scanned at
   * most every 30 s (or after pruning freed space); in between, what was written since is added.
   */
  sizeBytes() {
    const now = Date.now();
    const c = this._sizeCache;
    if (c && now - c.at < 30_000 && c.freed === this.stats.bytesFreed) return c.bytes + (this.bytesWritten - c.written);
    let t = 0;
    try {
      for (const f of fs.readdirSync(this.blocksDir)) t += fs.statSync(path.join(this.blocksDir, f)).size;
    } catch (_) {
      /* none */
    }
    this._sizeCache = { at: now, bytes: t, written: this.bytesWritten, freed: this.stats.bytesFreed };
    return t;
  }

  close() {
    if (this.closed) return;
    try {
      this.flushSync();
    } catch (e) {
      this.stats.writeError = String(e.message);
    }
    this.closed = true;
    const j = this.pruneJob;
    if (j && !j.syncing) {
      try {
        fs.closeSync(j.logFd);
        fs.closeSync(j.idxFd);
      } catch (_) {
        /* closed */
      }
      this.pruneJob = null;
    } // tmp files go at next open
    if (!this.flushing) this._closeFiles(); // else the running flush closes them once its disk call returns
  }

  _closeFiles() {
    for (const [k] of [...this.segs]) this._closeSeg(k, true);
  }
}

module.exports = { BlockStore };
