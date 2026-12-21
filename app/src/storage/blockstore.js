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
const {
  blockRecord,
  decodeBlock,
  decodeHeader,
  headerLength,
  txSlot,
  decodeTx,
  toFormat1,
  toFormat2,
  FORMAT2,
} = require('./blockcodec');

/** A commit's signatures by validator (blockcodec.js format 2: what lastCommit is stored against). */
const commitMap = (c) =>
  new Map(c && Array.isArray(c.sigs) ? c.sigs.filter((e) => e && typeof e.s === 'string').map((e) => [e.v, e.s]) : []);
const { forgetEncoded } = require('../core/txcodec');
const { withoutProof } = require('../core/shielded');
const {
  PLACE,
  keyRecord,
  readKeys,
  readKeyPlaces,
  readFully,
  snapshotLines,
  readSnapshotLines,
  readSnapshotHead,
  olderText,
} = require('./snapfile');

const CACHE_BYTES = 96 * 1024 * 1024; // recently used blocks, counted by record size
const HEADER_CACHE_MAX = 4096; // recently used headers
const OPEN_SEGMENTS = 16;
const pad = (n) => String(n).padStart(12, '0');
let txIdFn = null;
const txIdOf = (t) => (txIdFn || (txIdFn = require('../core/chain').txId))(t);

/**
 * The key log (snapshots/keys.bin) as the place where a node's committed state keeps its
 * public keys (core/layer-map.js, KeyMap with a store): in memory it holds only where each
 * key lies, one number (2 KB fewer per account than the keys themselves). Keys are added in
 * the order the chain commits them, which every node shares, so the log always holds the
 * keys of the newest committed state, and a snapshot only says how much of it is its own.
 *
 * Keys come in through append (written out by flush, once a block is merged) and go out
 * through read. reset(count, bytes) cuts the log back to that much: a node that starts from
 * a snapshot cuts it to the snapshot's, then adds the keys of the blocks after it again as
 * it applies them. Nothing read here is trusted: the state root covers every key.
 *
 * One chain at a time: a store's log is handed to the newest chain opened on it, and the
 * handle an older chain holds stops working.
 */
class KeyLogHandle {
  constructor(k, readOnly = false) {
    this.k = k; // the store's {fd, count, bytes, last}
    this.dead = false; // taken over by a chain opened on the same store after this one's
    this.closed = readOnly; // the store was closed, or the log is only to be read: reads only
    this.pending = []; // records added and not yet written
    this.pendingBytes = 0;
    this.flushed = k.bytes; // how much of the log is written
  }
  _alive(write = true) {
    if (this.dead) throw new Error('the key log was taken over by a chain opened after this one');
    if (write && this.closed) throw new Error('the block store is closed');
  }
  /**
   * A log that is only read: a snapshot's keys being checked before they are kept (a node
   * starting from a checkpoint: scripts/lib/state-sync.js). fd: open for reading; keys:
   * {count, bytes}, all of the file.
   */
  static readOnly(fd, keys) {
    return new KeyLogHandle({ fd, count: keys.count, bytes: keys.bytes, last: null }, true);
  }
  /** Cut the log back to its first `count` records (`bytes` bytes, the last for `last`). */
  reset(count, bytes, last = null) {
    if (this.closed && !this.dead && count === this.k.count && bytes === this.k.bytes) {
      this.k.last = last; // (read only: the log stays as it is)
      return;
    }
    this._alive();
    fs.ftruncateSync(this.k.fd, bytes);
    Object.assign(this.k, { count, bytes, last });
    this.pending = [];
    this.pendingBytes = 0;
    this.flushed = bytes;
  }
  /** Add a key at the end; returns its place (a number), or null for a value kept as it is. */
  append(address, value) {
    this._alive();
    const rec = keyRecord(address, value);
    const al = rec[0];
    const kind = rec[1 + al];
    const len = rec.readUInt32BE(2 + al);
    const at = this.k.bytes + 6 + al;
    this.pending.push(rec);
    this.pendingBytes += rec.length;
    this.k.bytes += rec.length;
    this.k.count++;
    this.k.last = address;
    if (this.pendingBytes >= 8 * 1024 * 1024) this.flush();
    return kind === 0 && len < PLACE ? at * PLACE + len : null;
  }
  /** Write what was added. (Made durable with the next snapshot, which fsyncs the log first.) */
  flush() {
    if (!this.pendingBytes) return;
    this._alive();
    const b = this.pending.length === 1 ? this.pending[0] : Buffer.concat(this.pending, this.pendingBytes);
    let done = 0;
    while (done < b.length) done += fs.writeSync(this.k.fd, b, done, b.length - done, this.flushed + done);
    this.flushed += b.length;
    this.pending = [];
    this.pendingBytes = 0;
  }
  /** The key at `place`, as a buffer of its own. */
  read(place) {
    this._alive(false);
    const at = Math.floor(place / PLACE);
    const len = place % PLACE;
    const out = Buffer.allocUnsafeSlow(len);
    if (at < this.flushed) readFully(this.k.fd, out, 0, len, at);
    else {
      // (added and not yet written: still among the records waiting)
      let o = this.flushed;
      let found = false;
      for (const rec of this.pending) {
        if (at + len <= o + rec.length) {
          rec.copy(out, 0, at - o, at - o + len);
          found = true;
          break;
        }
        o += rec.length;
      }
      if (!found) throw new Error('no key at that place of the key log');
    }
    return out;
  }
  /**
   * A reader for keys asked for in the order they lie in the log (all of them, to build the
   * state tree): it reads ahead 4 MB at a time. Each key it gives is good for as long as it
   * is kept.
   */
  reader() {
    this._alive(false);
    if (!this.closed) this.flush();
    let win = null;
    let from = 0;
    return (place) => {
      const at = Math.floor(place / PLACE);
      const len = place % PLACE;
      if (!win || at < from || at + len > from + win.length) {
        const size = Math.max(len, Math.min(4 * 1024 * 1024, this.flushed - at));
        win = Buffer.allocUnsafeSlow(size);
        readFully(this.k.fd, win, 0, size, at);
        from = at;
      }
      return win.subarray(at - from, at - from + len);
    };
  }
  /** How much of the log the keys of the committed state take: { count, bytes } (written first). */
  position() {
    if (!this.closed) this.flush();
    return { count: this.k.count, bytes: this.k.bytes };
  }
}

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
    const b = decodeBlock(raw, { txId: txIdOf, prevCommit: this._prev(h) });
    this._remember(h, b, raw.length);
    return b;
  }

  /**
   * The previous block's commit, read only if a record asks for it (blockcodec.js format
   * 2: a lastCommit signature stored once, in that commit). Never across a segment's start.
   */
  _prev(h) {
    let m = null;
    return { get: (v) => (m || (m = h % this.segmentSize === 0 ? new Map() : this._commitOf(h - 1))).get(v) };
  }

  /** Block h's commit as it is stored (its own commit never refers back). */
  _commitOf(h) {
    if (this._written && this._written.h === h) return this._written.map;
    const c = this.cache.get(h);
    if (c && !c.late) return commitMap(c.b.commit);
    const raw = this._read(this._segFor(h), h % this.segmentSize);
    return commitMap(decodeHeader(raw, null, false).commit);
  }

  /**
   * The stored record, sent to peers catching up: format 1 (or JSON), which every version
   * reads, and which never needs another block (blockcodec.js toFormat1).
   */
  getRaw(h) {
    if (!this._hasBody(h)) return null;
    const raw = this._read(this._segFor(h), h % this.segmentSize);
    return raw[0] === FORMAT2 ? toFormat1(raw, this._prev(h)) : raw;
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
    const pre = Buffer.alloc(Math.min(13, len));
    fs.readSync(s.logFd, pre, 0, pre.length, off + 4);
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
      const pre = Buffer.alloc(Math.min(13, len));
      fs.readSync(s.logFd, pre, 0, pre.length, off + 4);
      const H = pre.length >= 9 ? headerLength(pre) : -1; // bytes up to the transactions
      if (H < 0)
        hd = decodeHeader(this._read(s, h % this.segmentSize), this._prev(h)); // JSON record: whole thing
      else {
        if (H > len) throw new Error('block record out of bounds');
        const buf = Buffer.allocUnsafe(H);
        fs.readSync(s.logFd, buf, 0, H, off + 4);
        hd = decodeHeader(buf, this._prev(h));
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
    // format 2 (blockcodec.js): signatures as bytes, and lastCommit's stored once, in the
    // previous block's commit when it is the same (not across a segment's start)
    const h = block.height;
    let prevCommit = null;
    if (h % this.segmentSize !== 0 && h > 0) {
      if (!this._written || this._written.h !== h - 1) this._written = { h: h - 1, map: this._commitOf(h - 1) };
      prevCommit = this._written.map;
    }
    const payload = blockRecord(block, { format: FORMAT2, prevCommit });
    this._written = { h, map: commitMap(block.commit) }; // as written: later additions to the tip's commit aren't on disk
    forgetEncoded(block.txs); // written: the transactions' remembered encodings aren't needed any more
    const len = Buffer.allocUnsafe(4);
    len.writeUInt32BE(payload.length, 0);
    const off = s.logSize;
    // (length and record in one call to the system; a short write is finished off below)
    let done = fs.writevSync(s.logFd, [len, payload], off);
    while (done < 4 + payload.length) {
      const rest = done < 4 ? Buffer.concat([len.subarray(done), payload]) : payload.subarray(done - 4);
      done += fs.writeSync(s.logFd, rest, 0, rest.length, off + done);
    }
    s.logSize += 4 + payload.length;
    this.bytesWritten += 12 + payload.length; // length prefix + record + index entry
    s.offs.push(off);
    s.n++;
    this.n++;
    s.pins++;
    this.pending.push({ s, i: s.n - 1, off });
    this._remember(block.height, block, payload.length);
    this.cache.get(block.height).late = true; // its commit may grow in memory (consensus/tendermint.js)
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
      const h = j.k * this.segmentSize + j.i;
      const b = decodeBlock(raw, { remember: 'view', prevCommit: this._prev(h) });
      if (Array.isArray(b.txs))
        b.txs = b.txs.map((t) => {
          if (!t || typeof t !== 'object') return t;
          t = withoutProof(t); // a private payment keeps the hash of its proof (same ID)
          if (t.sig === undefined) return t;
          const { sig: _sig, ...rest } = t;
          return rest;
        });
      const rec = blockRecord(b, { format: FORMAT2, prevCommit: j.i === 0 ? null : j.prevCommit });
      j.prevCommit = commitMap(b.commit);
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

  /**
   * Every block record rewritten in one format (blockcodec.js), with the node stopped:
   *   1: for going back to a release before 1.4.6, which reads only that
   *      (tools/blocks-to-format1.js);
   *   2: blocks stored before 1.4.6 made as small as new ones (tools/compact-blocks.js).
   * Each segment is rewritten beside itself and swapped in, so a stop half way leaves a
   * folder this release still reads. Returns { segments, records, before, after } (bytes).
   */
  rewriteFormat(format) {
    if (this.closed) throw new Error('block database is closed');
    if (format !== 1 && format !== 2) throw new Error('format 1 or 2');
    this.flushSync();
    const r = { segments: 0, records: 0, before: 0, after: 0 };
    const lb = Buffer.allocUnsafe(4);
    const ib = Buffer.allocUnsafe(8);
    for (let k = this.first; k < this.nSegs; k++) {
      const s = this._seg(k);
      if (!s || s.headerOnly) continue; // header-only segments are JSON
      const recs = [];
      let todo = false;
      for (let i = 0; i < s.n; i++) {
        const raw = this._read(s, i);
        if ((format === 1) === (raw[0] === FORMAT2) && raw[0] !== 0x7b) todo = true;
        recs.push(raw);
      }
      if (!todo) continue;
      const base = this._base(k, s.pruned);
      const logFd = fs.openSync(base + '.log.tmp', 'w');
      const idxFd = fs.openSync(base + '.idx.tmp', 'w');
      let size = 0;
      let prevWritten = null; // the commit before, as the new segment holds it
      for (let i = 0; i < recs.length; i++) {
        const h = k * this.segmentSize + i;
        const raw = recs[i];
        let rec = raw;
        if (format === 1 && raw[0] === FORMAT2) rec = toFormat1(raw, this._prev(h));
        else if (format === 2 && raw[0] !== 0x7b) rec = toFormat2(raw, this._prev(h), i === 0 ? null : prevWritten);
        if (format === 2) prevWritten = commitMap(decodeHeader(raw, this._prev(h), true).commit);
        if (rec !== raw) r.records++;
        r.before += 4 + raw.length;
        r.after += 4 + rec.length;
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
      fs.renameSync(base + '.idx.tmp', base + '.idx');
      r.segments++;
    }
    this.cache.clear();
    this.cacheBytes = 0;
    this.hcache.clear();
    this._written = null;
    return r;
  }

  /** (tools/blocks-to-format1.js) */
  toFormat1() {
    return this.rewriteFormat(1);
  }

  /* ---------- snapshots ---------- *
   * A snapshot is two files (storage/snapfile.js): snapshots/keys.bin, to which every
   * public key is appended once, and snapshots/snap-<height>.jsonl with the rest of the
   * state. Snapshots written before 1.0.0 (snap-<height>.json: one text of everything) are
   * still read.
   */
  _snapName(h, ext = 'jsonl') {
    return path.join(this.snapDir, `snap-${pad(h)}.${ext}`);
  }
  /** Saved snapshots, oldest first: [{ h, name }] (of two at one height, the newer format last). */
  _snapList() {
    const out = [];
    for (const f of fs.readdirSync(this.snapDir)) {
      const m = /^snap-(\d{12})\.(json|jsonl)$/.exec(f);
      if (m) out.push({ h: parseInt(m[1], 10), name: f });
    }
    return out.sort((x, y) => x.h - y.h || (x.name < y.name ? -1 : 1));
  }

  /**
   * The key log: { fd, count, bytes, last }. Its first `count` records (`bytes` bytes) are
   * the first `count` public keys of the state this node works with, the last of them for
   * address `last`. They get there in two ways: a snapshot was read (latestSnapshot), or
   * one was written (_logKeys).
   */
  _keyLog() {
    if (!this.keys) {
      const file = path.join(this.snapDir, 'keys.bin');
      let fd;
      try {
        fd = fs.openSync(file, 'r+');
      } catch (_) {
        fd = fs.openSync(file, 'w+');
      }
      this.keys = { fd, count: 0, bytes: 0, last: null };
    }
    return this.keys;
  }
  /**
   * The key log as the home of the committed state's keys (see KeyLogHandle): for the chain
   * opened on this store. A chain opened later takes it over.
   */
  keyStore() {
    const k = this._keyLog();
    if (k.handle) k.handle.dead = true;
    k.handle = new KeyLogHandle(k);
    return k.handle;
  }
  /**
   * The key log no longer matches the state (a snapshot read from it was not used after
   * all): the next snapshot writes every key out again.
   */
  forgetKeys() {
    if (this.keys) Object.assign(this.keys, { count: 0, bytes: 0, last: null });
  }
  /**
   * Bring the key log up to `entries`, the state's [address, key] pairs in the state's own
   * order: the order the keys came in, which never changes, since no key is ever replaced
   * or dropped. So what the log lacks is the end of the list, and only that is written.
   * (Should the list ever not be the one the log was written from, all of it is written
   * again; and whatever is read back from here is checked against a state root before it is
   * used.) Returns how much of the log belongs to this list: { count, bytes }.
   */
  _logKeys(entries) {
    const k = this._keyLog();
    const n = entries.length;
    if (k.handle && !k.handle.dead) {
      // the log is the state's own (KeyLogHandle): it already holds these keys, in this order
      if (n !== k.count || (n && entries[n - 1][0] !== k.last))
        throw new Error('these keys are not the ones of the state that keeps its keys in this log');
      return k.handle.position();
    }
    if (k.count > n || (k.count > 0 && entries[k.count - 1][0] !== k.last)) Object.assign(k, { count: 0, bytes: 0 });
    let parts = [];
    let size = 0;
    const flush = () => {
      if (!size) return;
      const b = parts.length === 1 ? parts[0] : Buffer.concat(parts, size);
      let done = 0;
      while (done < b.length) done += fs.writeSync(k.fd, b, done, b.length - done, k.bytes + done);
      k.bytes += b.length;
      parts = [];
      size = 0;
    };
    for (let i = k.count; i < n; i++) {
      const rec = keyRecord(entries[i][0], entries[i][1]);
      parts.push(rec);
      size += rec.length;
      if (size >= 4 * 1024 * 1024) flush();
    }
    flush();
    k.count = n;
    k.last = n ? entries[n - 1][0] : null;
    return { count: k.count, bytes: k.bytes };
  }

  /**
   * Keep a snapshot that came as its two files, fetched and checked by a node that starts
   * from a checkpoint (scripts/lib/state-sync.js), as they are: no key is written again.
   * files: {lines, keys}, in this store's folder. The key log is made durable and put in
   * place first, then the snapshot that names it.
   */
  adoptSnapshotFiles(h, files) {
    if (this.keys) {
      if (this.keys.handle) this.keys.handle.dead = true;
      fs.closeSync(this.keys.fd);
      this.keys = null;
    }
    for (const f of [files.keys, files.lines]) {
      const fd = fs.openSync(f, 'r+');
      try {
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    }
    fs.renameSync(files.keys, path.join(this.snapDir, 'keys.bin'));
    fs.renameSync(files.lines, this._snapName(h));
  }

  /** The part of the key log a state that keeps its keys there says is its own: checked against the log. */
  _loggedKeys(lg) {
    const k = this._keyLog();
    if (!k.handle || k.handle.dead) throw new Error('no state keeps its keys in this key log');
    const at = k.handle.position();
    if (lg.count !== at.count || lg.bytes !== at.bytes) throw new Error('the key log has moved on since that snapshot');
    return at;
  }

  /**
   * Save a state snapshot ({height, state, prevVals}: core/chain.js). What the key log lacks
   * is added to it, and the rest of the state is turned into lines of text, at once (a
   * consistent copy of the state). Writing those lines to disk happens in the background:
   * the key log is made durable first, then the lines go to a tmp file that is renamed, so
   * a crash leaves the old snapshot or the new one, and a snapshot never names keys that
   * are not on disk. Returns false if the snapshot before this one is still being written
   * (this one is then skipped). sync: write before returning (tests, tools).
   */
  saveSnapshot(snap, keep = 2, { sync = false } = {}) {
    const now = sync || this.syncWrites;
    if (!now && this.snapWriting) return false;
    const file = this._snapName(snap.height);
    const tmp = file + '.tmp';
    const pk = snap.state.pubkeys;
    // (a state that keeps its keys in the log says how much of it is its own: {logged})
    const keys = pk && !Array.isArray(pk) && pk.logged ? this._loggedKeys(pk.logged) : this._logKeys(pk || []);
    const lines = snapshotLines(snap, keys);
    const tidy = () => {
      fs.rmSync(this._snapName(snap.height, 'json'), { force: true }); // the same height in the older format
      const all = this._snapList();
      // also kept: the 3 newest at a segment boundary, which other nodes can start from (state sync)
      const boundary = all.filter((x) => x.h % this.segmentSize === 0).slice(-3);
      for (const x of all.slice(0, Math.max(0, all.length - keep)))
        if (!boundary.includes(x)) fs.rmSync(path.join(this.snapDir, x.name), { force: true });
    };
    if (now) {
      fs.fsyncSync(this.keys.fd);
      const fd = fs.openSync(tmp, 'w');
      try {
        for (const l of lines) fs.writeSync(fd, l);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmp, file);
      tidy();
      return true;
    }
    this.snapWriting = true;
    const finish = (err, fd) => {
      const end = () => {
        try {
          if (!err) {
            fs.renameSync(tmp, file);
            tidy();
          } else fs.rmSync(tmp, { force: true });
        } catch (_) {
          /* the next snapshot will do */
        }
        this.snapWriting = false;
      };
      if (fd === undefined) return end();
      fs.close(fd, end);
    };
    fs.fsync(this.keys.fd, (e0) => {
      if (e0 || this.closed) return finish(e0 || new Error('closed'));
      fs.open(tmp, 'w', (e1, fd) => {
        if (e1) return finish(e1);
        // a few megabytes at a time, each write after the one before it
        let i = 0;
        const next = (err) => {
          if (err) return finish(err, fd);
          if (i >= lines.length) return fs.fsync(fd, (e2) => finish(e2, fd));
          const part = [];
          let size = 0;
          while (i < lines.length && size < 8 * 1024 * 1024) {
            size += lines[i].length;
            part.push(lines[i++]);
          }
          fs.write(fd, part.join(''), next);
        };
        next(null);
      });
    });
    return true;
  }

  /** Read the snapshot saved at exactly height h, or null: { height, state, prevVals }. */
  readSnapshot(h, { keyBytes = false } = {}) {
    for (const ext of ['jsonl', 'json']) {
      try {
        return this._readSnapFile(`snap-${pad(h)}.${ext}`, keyBytes).snap;
      } catch (_) {
        /* not there, or damaged */
      }
    }
    return null;
  }
  /**
   * keyBytes: false, keys as hex text; true, as bytes; 'places': where each lies in the key
   * log, for a state that keeps them there (then state.pubkeys is {logged, places, last}).
   */
  _readSnapFile(name, keyBytes = false) {
    const file = path.join(this.snapDir, name);
    if (name.endsWith('.json')) return { snap: JSON.parse(fs.readFileSync(file, 'utf8')), keys: null };
    const s = readSnapshotLines(file);
    const fd = this._keyLog().fd;
    if (keyBytes === 'places') {
      const places = readKeyPlaces(fd, s.keys.count, s.keys.bytes);
      s.state.pubkeys = {
        logged: { count: s.keys.count, bytes: s.keys.bytes },
        places,
        last: places.length ? places[places.length - 1][0] : null,
      };
    } else s.state.pubkeys = readKeys(fd, s.keys.count, s.keys.bytes, keyBytes);
    return { snap: { height: s.height, state: s.state, prevVals: s.prevVals }, keys: s.keys };
  }

  /**
   * The snapshot at height h as one JSON text, for a node of a release before 1.0.0 that
   * starts from a checkpoint: a snapshot in that older form as it is, or one made from the
   * two files (storage/snapfile.js, olderText; o as there). Resolves to { parts, state }
   * (state: without its keys, or null for a snapshot sent as it is), or null if there is
   * no snapshot at h. Throws if the text would be too long, or if o.check refuses.
   */
  async olderSnapshotText(h, o) {
    const old = this._snapName(h, 'json');
    if (fs.existsSync(old)) {
      // (written by a release before 1.0.0, under that release's rules)
      if (fs.statSync(old).size > o.maxChars)
        throw new Error('the state is too large for the form releases before 1.0.0 read');
      const text = fs.readFileSync(old, 'utf8');
      const parts = [];
      for (let i = 0; i < text.length || !parts.length; i += o.part) parts.push(text.slice(i, i + o.part));
      return { parts, state: null };
    }
    const file = this._snapName(h);
    if (!fs.existsSync(file)) return null;
    return olderText(file, this._keyLog().fd, o);
  }

  /**
   * The two files of the snapshot at height h, for sending to a node that starts from that
   * checkpoint: { height, lines: bytes of the .jsonl file, keys: bytes of the key log that
   * belong to it }, or null (no snapshot there, or only one in the older format).
   */
  snapshotInfo(h) {
    try {
      const file = this._snapName(h);
      const s = readSnapshotHead(file); // (a file under this name is whole: it was renamed into place when it was)
      const k = this._keyLog();
      if (fs.fstatSync(k.fd).size < s.keys.bytes) return null;
      return { height: h, lines: fs.statSync(file).size, keys: s.keys.bytes, keyCount: s.keys.count };
    } catch (_) {
      return null;
    }
  }
  /** Up to `length` bytes of one of those two files ('lines' or 'keys') from `offset`, or null. */
  snapshotPart(h, which, offset, length, limit) {
    if (!Number.isSafeInteger(offset) || offset < 0 || offset >= limit) return null;
    const len = Math.min(length, limit - offset);
    const b = Buffer.allocUnsafe(len);
    let fd = null;
    try {
      fd = which === 'keys' ? this._keyLog().fd : fs.openSync(this._snapName(h), 'r');
      readFully(fd, b, 0, len, offset);
      return b;
    } catch (_) {
      return null;
    } finally {
      if (fd !== null && which !== 'keys') fs.closeSync(fd);
    }
  }

  /** Heights of saved snapshots at segment boundaries (checkpoints this node can serve). */
  checkpointHeights() {
    const first = this.firstFullBlock();
    const hs = this._snapList()
      .filter((x) => x.name.endsWith('.jsonl') && x.h > 0 && x.h % this.segmentSize === 0 && x.h >= first)
      .map((x) => x.h);
    return [...new Set(hs)];
  }

  /**
   * The newest usable snapshot at or below maxHeight, or null (its public keys as bytes,
   * unless keyBytes is false: then as hex text, as JSON would carry them). The key log is then in step
   * with that snapshot's state: a chain that resumes from it adds its new keys after those.
   * (A caller that does not use what it gets calls forgetKeys.)
   */
  latestSnapshot(maxHeight = Infinity, { keyBytes = true } = {}) {
    const all = this._snapList().reverse();
    for (const x of all) {
      if (x.h > maxHeight) continue;
      try {
        // (public keys as bytes, which is how the state keeps them: as hex text a million are 4 GB)
        const { snap, keys } = this._readSnapFile(x.name, keyBytes);
        const k = this._keyLog();
        const pk = snap.state.pubkeys;
        const list = Array.isArray(pk) ? pk : pk.places;
        if (keys)
          Object.assign(k, {
            count: keys.count,
            bytes: keys.bytes,
            last: list.length ? list[list.length - 1][0] : null,
          });
        else Object.assign(k, { count: 0, bytes: 0, last: null });
        return snap;
      } catch (_) {
        /* damaged: try an older one */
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
    const h = this.keys && this.keys.handle;
    if (h && !h.dead) {
      // a chain still keeps its keys here: they stay readable (its state can still be
      // looked at), and nothing more is written; the file is closed when the process ends
      h.flush();
      h.closed = true;
    } else if (this.keys) {
      try {
        fs.closeSync(this.keys.fd);
      } catch (_) {
        /* closed */
      }
      this.keys = null;
    }
  }

  _closeFiles() {
    for (const [k] of [...this.segs]) this._closeSeg(k, true);
  }
}

module.exports = { KeyLogHandle, BlockStore };
