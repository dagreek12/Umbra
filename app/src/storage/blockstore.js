'use strict';
/**
 * File-backed block database.
 *
 *   blocks.log   append-only records: [4-byte length][block JSON]
 *   blocks.idx   8-byte offset of each block in blocks.log, by height
 *   snapshots/   state snapshots every N blocks (written atomically: tmp + rename)
 *
 * Crash safety: a block is written to the log and fsynced before its index entry,
 * so after a crash the log may hold one unindexed tail record, which open()
 * truncates. Reads are random access by height with a small cache, so the node
 * never has to hold the whole chain in memory, and a restart loads the newest
 * snapshot and replays only the blocks after it.
 */
const fs = require('fs');
const path = require('path');

const CACHE = 512;

class BlockStore {
  constructor(dir) {
    this.dir = dir;
    this.logPath = path.join(dir, 'blocks.log');
    this.idxPath = path.join(dir, 'blocks.idx');
    this.snapDir = path.join(dir, 'snapshots');
    this.cache = new Map();
    this.open();
  }

  open() {
    fs.mkdirSync(this.snapDir, { recursive: true });
    this.logFd = fs.openSync(this.logPath, 'a+');
    this.idxFd = fs.openSync(this.idxPath, 'a+');
    let idxSize = fs.fstatSync(this.idxFd).size;
    if (idxSize % 8) { idxSize -= idxSize % 8; fs.ftruncateSync(this.idxFd, idxSize); }
    this.n = idxSize / 8;
    this.logSize = fs.fstatSync(this.logFd).size;
    // drop index entries that point past the end of the log, then cut any unindexed tail
    while (this.n > 0) {
      const off = this._offset(this.n - 1);
      const end = off + 4 + this._len(off);
      if (off + 4 <= this.logSize && end <= this.logSize) { if (end < this.logSize) { fs.ftruncateSync(this.logFd, end); this.logSize = end; } break; }
      this.n--; fs.ftruncateSync(this.idxFd, this.n * 8);
    }
    if (this.n === 0 && this.logSize > 0) { fs.ftruncateSync(this.logFd, 0); this.logSize = 0; }
  }

  _offset(h) { const b = Buffer.alloc(8); fs.readSync(this.idxFd, b, 0, 8, h * 8); return Number(b.readBigUInt64BE(0)); }
  _len(off) { const b = Buffer.alloc(4); if (fs.readSync(this.logFd, b, 0, 4, off) < 4) return Infinity; return b.readUInt32BE(0); }

  count() { return this.n; }

  get(h) {
    if (!Number.isInteger(h) || h < 0 || h >= this.n) return null;
    if (this.cache.has(h)) return this.cache.get(h);
    const off = this._offset(h);
    const len = this._len(off);
    const buf = Buffer.alloc(len);
    fs.readSync(this.logFd, buf, 0, len, off + 4);
    const b = JSON.parse(buf.toString());
    this._remember(h, b);
    return b;
  }

  _remember(h, b) {
    this.cache.set(h, b);
    if (this.cache.size > CACHE) this.cache.delete(this.cache.keys().next().value);
  }

  append(block) {
    if (block.height !== this.n) throw new Error(`store expects block #${this.n}, got #${block.height}`);
    const data = Buffer.from(JSON.stringify(block));
    const rec = Buffer.alloc(4 + data.length);
    rec.writeUInt32BE(data.length, 0);
    data.copy(rec, 4);
    fs.writeSync(this.logFd, rec);
    fs.fsyncSync(this.logFd);
    const ib = Buffer.alloc(8); ib.writeBigUInt64BE(BigInt(this.logSize), 0);
    fs.writeSync(this.idxFd, ib);
    fs.fsyncSync(this.idxFd);
    this.logSize += rec.length;
    this.n++;
    this._remember(block.height, block);
  }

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

  sizeBytes() { return this.logSize + this.n * 8; }

  close() { try { fs.closeSync(this.logFd); fs.closeSync(this.idxFd); } catch (_) { /* already closed */ } }
}

module.exports = { BlockStore };
