'use strict';
/**
 * What a validator has signed, and the block it is locked on, kept on disk.
 *
 * The consensus algorithm (consensus/tendermint.js) is safe as long as a validator never
 * forgets two things: what it has signed (one proposal or vote for a height, round and
 * step, and nothing for a step it has left behind), and the block it is locked on. The
 * paper's processes never stop; a real validator is stopped, updated and started again.
 * One that came back into the height it had left with an empty memory voted there a second
 * time: a different vote for the same slot, which is the offence the chain punishes (part
 * of the stake, and out of the validator set). And it no longer knew its lock, nor could
 * it check the lock of the validators that had stayed, so the two groups could wait for
 * each other for ever. (CometBFT keeps the same things: its validator's "last sign state",
 * and its consensus write-ahead log.)
 *
 *   <dir>/<chain>.<address>.signed
 *       One line of JSON for every proposal and vote this validator signs:
 *       {"h":height,"r":round,"t":"prevote","x":hash or null} (a proposal also has "vr",
 *       its valid round). The line is written and flushed to the disk (fsync) BEFORE the
 *       signature is made, so nothing leaves that is not recorded. Signatures are not
 *       kept: asked again, the validator signs the same content again. The last KEEP
 *       heights stay in the file, because a machine that crashes can lose its newest
 *       blocks and then passes those heights a second time.
 *
 *   <dir>/<chain>.<address>.valid
 *       The newest block this validator saw 2/3 of the stake prevote for, as its proposer
 *       signed it, with those prevotes. A validator locks on such a block when it
 *       precommits it, so this is the block of its lock, and what it needs to propose that
 *       block again and to show validators that were not there that it may (the proof of
 *       the lock). Written before the precommit is recorded. A block of more than
 *       BIG_BLOCK_TXS payments is written a quarter of a second later, and not at all if
 *       it has been decided by then, as nearly every block has: writing 80 MB before
 *       every precommit would cost a full network several percent of its speed. A node
 *       that is stopped in the usual way writes it on its way out; one that is killed in
 *       that quarter second knows the hash of its lock and not the block, and waits for a
 *       validator that has the block to propose it again.
 *
 * Both files hold public data only (votes and a proposed block).
 */
const fs = require('fs');
const path = require('path');
const { blockRecord, decodeBlock } = require('../storage/blockcodec');

/** Heights whose records are kept. */
const KEEP = 512;
/** The order of the steps in a round: a validator never signs for a step before its last one. */
const STEPS = { proposal: 1, prevote: 2, precommit: 3 };
const MAGIC = Buffer.from('UMBVALID');
/** A block up to this size is flushed to the disk with its proof; a larger one is left to the system's cache. */
const SYNC_BYTES = 4 * 1024 * 1024;
/** A block with more payments than this is kept a moment later (putValidLater). */
const BIG_BLOCK_TXS = 1000;
const LATER_MS = 250;
const HEX_RE = /^(?:[0-9a-f]{2})+$/;

const safeName = (s) => String(s).replace(/[^A-Za-z0-9._-]/g, '_');
const whole = (x) => Number.isSafeInteger(x) && x >= 0;

function writeAll(fd, buf) {
  let done = 0;
  while (done < buf.length) done += fs.writeSync(fd, buf, done, buf.length - done);
}

function syncDir(dir) {
  // (so that a new or renamed file is in its folder after a crash; Windows has no such call)
  try {
    const fd = fs.openSync(dir, 'r');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch (_) {
    // not supported here
  }
}

class Journal {
  constructor(dir, chainId, address) {
    this.dir = dir;
    this.chainId = chainId;
    this.address = address;
    const base = path.join(dir, `${safeName(chainId)}.${safeName(address)}`);
    this.file = base + '.signed';
    this.validFile = base + '.valid';
    this.heights = new Map(); // height -> Map("round:type" -> { x, vr? })
    this.fd = null;
    this.size = 0; // bytes of whole lines in the file
    this.stale = 0; // lines in the file for heights no longer kept
    /** No file was there when it was opened: nothing is known of what this key signed before. */
    this.isNew = false;
    /** A line in the middle could not be read: what was signed at the heights up to `highest()` is not certain. */
    this.unsure = false;
    this.opened = false; // open() has read the file (and close() has not been called since)
    this.later = null; // a large block that is still to be written (putValidLater)
    this.onError = null; // (e) => void: a write that was put off has failed
  }

  /** Read what is on disk (and make the folder and the file if they are not there). */
  open() {
    if (this.fd !== null) return this;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    let text = null;
    try {
      text = fs.readFileSync(this.file, 'utf8');
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
    this.isNew = text === null;
    this.heights.clear();
    this.unsure = false;
    let good = 0; // bytes up to the end of the last whole line
    if (text !== null) {
      const end = text.lastIndexOf('\n') + 1; // (after it: a line that was being written when the node stopped; it was never signed)
      good = Buffer.byteLength(text.slice(0, end));
      for (const line of text.slice(0, end).split('\n')) {
        if (!line) continue;
        if (!this._take(line)) this.unsure = true;
      }
    }
    if (text !== null && good !== Buffer.byteLength(text)) fs.truncateSync(this.file, good);
    this.fd = fs.openSync(this.file, 'a', 0o600);
    if (this.isNew) {
      fs.fsyncSync(this.fd);
      syncDir(this.dir);
    }
    this.size = good;
    this.opened = true;
    return this;
  }

  _take(line) {
    let e;
    try {
      e = JSON.parse(line);
    } catch (_) {
      return false;
    }
    if (!e || typeof e !== 'object' || !whole(e.h) || !whole(e.r) || !STEPS[e.t]) return false;
    if (!(e.x === null || (typeof e.x === 'string' && e.x.length <= 128))) return false;
    if (e.t === 'proposal' && !(Number.isSafeInteger(e.vr) && e.vr >= -1 && typeof e.x === 'string')) return false;
    const at = this.at(e.h);
    const key = `${e.r}:${e.t}`;
    const had = at.get(key);
    const rec = e.t === 'proposal' ? { x: e.x, vr: e.vr } : { x: e.x };
    if (had) return had.x === rec.x && had.vr === rec.vr; // (the same line twice is harmless; two different ones must never be)
    at.set(key, rec);
    return true;
  }

  /** What was signed at a height: Map "round:type" -> { x: hash or null, vr } (the journal's own, kept up to date). */
  at(height) {
    let m = this.heights.get(height);
    if (!m) this.heights.set(height, (m = new Map()));
    return m;
  }

  /** The last thing signed at a height, { round, step } (step: 1 proposal, 2 prevote, 3 precommit), or null. */
  last(height) {
    const m = this.heights.get(height);
    if (!m || !m.size) return null;
    let round = -1;
    let step = 0;
    for (const key of m.keys()) {
      const i = key.indexOf(':');
      const r = +key.slice(0, i);
      const s = STEPS[key.slice(i + 1)];
      if (r > round || (r === round && s > step)) {
        round = r;
        step = s;
      }
    }
    return { round, step };
  }

  /** The highest height anything is recorded for, or -1. */
  highest() {
    let top = -1;
    for (const [h, m] of this.heights) if (m.size && h > top) top = h;
    return top;
  }

  /**
   * Record a signature that is about to be made. On disk when this returns; throws if it
   * could not be written (then nothing must be signed).
   */
  record(height, round, type, hash, validRound) {
    if (this.fd === null && this.opened) this.fd = fs.openSync(this.file, 'a', 0o600); // (see _rewrite)
    if (this.fd === null) throw new Error('journal is not open');
    if (!whole(height) || !whole(round) || !STEPS[type]) throw new Error('bad journal entry');
    const rec = type === 'proposal' ? { x: hash, vr: validRound } : { x: hash || null };
    // (one thing for a slot, whoever asks: the caller looks first, and this is the last word)
    const had = this.at(height).get(`${round}:${type}`);
    if (had) {
      if (had.x === rec.x && had.vr === rec.vr) return had;
      throw new Error(`something else is recorded for the ${type} of round ${round} at #${height}`);
    }
    const line = Buffer.from(JSON.stringify({ h: height, r: round, t: type, ...rec }) + '\n');
    try {
      writeAll(this.fd, line);
      fs.fsyncSync(this.fd);
    } catch (e) {
      // (part of a line may be in the file: cut it off, so that the next line stands alone)
      try {
        fs.truncateSync(this.file, this.size);
      } catch (_) {
        // the next open() drops a line that has no end
      }
      throw e;
    }
    this.size += line.length;
    this.at(height).set(`${round}:${type}`, rec);
    return rec;
  }

  /** Forget heights more than KEEP below `height` (the file is written anew when enough of it is stale). */
  prune(height) {
    for (const [h, m] of this.heights) {
      if (h >= height - KEEP) continue;
      this.stale += m.size;
      this.heights.delete(h);
    }
    if (this.stale >= 2048 && this.fd !== null) this._rewrite();
  }

  _rewrite() {
    const lines = [];
    for (const h of [...this.heights.keys()].sort((a, b) => a - b))
      for (const [key, rec] of this.heights.get(h)) {
        const i = key.indexOf(':');
        lines.push(JSON.stringify({ h, r: +key.slice(0, i), t: key.slice(i + 1), ...rec }) + '\n');
      }
    const data = Buffer.from(lines.join(''));
    const tmp = `${this.file}.${process.pid}.tmp`;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      writeAll(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    // (up to here the file in use is untouched; from the rename on, the old handle points
    // at a file that is no longer there, so it is closed whatever happens next, and
    // record() opens the new file itself if that could not be done here)
    fs.renameSync(tmp, this.file);
    this.stale = 0;
    this.size = data.length;
    const old = this.fd;
    this.fd = null;
    try {
      fs.closeSync(old);
    } catch (_) {
      // closed already
    }
    syncDir(this.dir);
    this.fd = fs.openSync(this.file, 'a', 0o600);
  }

  /**
   * Keep a block that 2/3 of the stake prevoted, with its proof.
   * proposal: { round, validRound, proposer, sig, block } as the proposer signed it;
   * prevotes: the votes for it in that round, [{ validator, sig }].
   */
  putValid(height, proposal, prevotes) {
    this.cancelValid(); // (an older one that was still waiting to be written)
    const parts = validRecord(this.chainId, this.address, height, proposal, prevotes);
    const total = parts.reduce((n, b) => n + b.length, 0);
    const tmp = `${this.validFile}.${process.pid}.tmp`;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      for (const b of parts) writeAll(fd, b);
      if (total <= SYNC_BYTES) fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.validFile); // (the one before it stays whole until this one is)
    if (total <= SYNC_BYTES) syncDir(this.dir);
  }

  /** As putValid, a moment later: for a large block, which is not written at all if cancelValid() comes first. */
  putValidLater(height, proposal, prevotes, delayMs = LATER_MS) {
    this.cancelValid();
    const timer = setTimeout(() => this.flushValid(), delayMs);
    if (timer.unref) timer.unref();
    this.later = { height, proposal, prevotes, timer };
  }
  /** Write now what putValidLater put off (also on the way out: close()). */
  flushValid() {
    const l = this.later;
    if (!l) return;
    this.later = null;
    clearTimeout(l.timer);
    try {
      this.putValid(l.height, l.proposal, l.prevotes);
    } catch (e) {
      if (this.onError) this.onError(e);
    }
  }
  /** The block that was to be written is not needed any more (it has been decided). */
  cancelValid() {
    if (!this.later) return;
    clearTimeout(this.later.timer);
    this.later = null;
  }

  /**
   * The block kept for this height with its proof, or null (none, another height's, or
   * unreadable): { proposal: { kind, height, round, validRound, block, proposer, sig },
   * prevotes: [{ type, height, round, hash, validator, sig }] }. Nothing in it is trusted
   * by the reader: consensus checks the proposer's signature, the block and every vote as
   * it does those from the network. opts: txId (core/chain.js), maxTxs, maxBytes.
   */
  valid(height, { txId, maxTxs = 200_000, maxBytes = 512 * 1024 * 1024 } = {}) {
    let buf;
    try {
      const st = fs.statSync(this.validFile);
      if (st.size > maxBytes) return null;
      buf = fs.readFileSync(this.validFile);
    } catch (_) {
      return null;
    }
    try {
      return readValid(buf, { chainId: this.chainId, address: this.address, height, txId, maxTxs });
    } catch (_) {
      return null;
    }
  }

  close() {
    this.flushValid();
    this.opened = false;
    if (this.fd === null) return;
    try {
      fs.closeSync(this.fd);
    } catch (_) {
      // closed already
    }
    this.fd = null;
  }
}

/** A .valid file's content, as the buffers to write one after another (see Journal.putValid). */
function validRecord(chainId, address, height, proposal, prevotes) {
  const block = blockRecord(proposal.block);
  const sigs = [];
  const who = [];
  for (const v of prevotes) {
    if (!v || typeof v.validator !== 'string' || typeof v.sig !== 'string' || !HEX_RE.test(v.sig)) continue;
    who.push(v.validator);
    sigs.push(Buffer.from(v.sig, 'hex'));
  }
  const meta = Buffer.from(
    JSON.stringify({
      v: 1,
      chain: chainId,
      address,
      height,
      round: proposal.round,
      validRound: proposal.validRound,
      proposer: proposal.proposer,
      sig: proposal.sig,
      hash: proposal.block.hash,
      who,
      sigBytes: sigs.map((x) => x.length),
      blockBytes: block.length,
    }),
  );
  const head = Buffer.alloc(MAGIC.length + 4);
  MAGIC.copy(head, 0);
  head.writeUInt32BE(meta.length, MAGIC.length);
  return [head, meta, Buffer.concat(sigs), block];
}

/** The content of a .valid file (see Journal.valid); throws on anything that is not one for this chain, address and height. */
function readValid(buf, { chainId, address, height, txId, maxTxs = 200_000 }) {
  const P = MAGIC.length;
  if (!Buffer.isBuffer(buf) || buf.length < P + 4 || !buf.subarray(0, P).equals(MAGIC))
    throw new Error('not a kept block');
  const M = buf.readUInt32BE(P);
  if (M > 16 * 1024 * 1024 || P + 4 + M > buf.length) throw new Error('bad kept block');
  const meta = JSON.parse(buf.toString('utf8', P + 4, P + 4 + M));
  if (!meta || typeof meta !== 'object' || meta.v !== 1) throw new Error('bad kept block');
  if (meta.chain !== chainId || meta.address !== address || meta.height !== height)
    throw new Error('kept for another height');
  if (!whole(meta.round) || !Number.isSafeInteger(meta.validRound) || meta.validRound < -1)
    throw new Error('bad kept block');
  if (typeof meta.proposer !== 'string' || typeof meta.sig !== 'string' || typeof meta.hash !== 'string')
    throw new Error('bad kept block');
  if (!Array.isArray(meta.who) || !Array.isArray(meta.sigBytes) || meta.who.length !== meta.sigBytes.length)
    throw new Error('bad kept block');
  if (meta.who.length > 100_000 || !whole(meta.blockBytes)) throw new Error('bad kept block');
  let o = P + 4 + M;
  const prevotes = [];
  for (let i = 0; i < meta.who.length; i++) {
    const n = meta.sigBytes[i];
    if (typeof meta.who[i] !== 'string' || !whole(n) || n > 64 * 1024 || o + n > buf.length)
      throw new Error('bad kept block');
    prevotes.push({
      type: 'prevote',
      height,
      round: meta.round,
      hash: meta.hash,
      validator: meta.who[i],
      sig: buf.toString('hex', o, o + n),
    });
    o += n;
  }
  if (o + meta.blockBytes !== buf.length) throw new Error('bad kept block'); // (a file that was cut short)
  const block = decodeBlock(buf.subarray(o), { txId, maxTxs });
  if (!block || typeof block !== 'object' || block.hash !== meta.hash || block.height !== height)
    throw new Error('bad kept block');
  return {
    proposal: {
      kind: 'proposal',
      height,
      round: meta.round,
      validRound: meta.validRound,
      block,
      proposer: meta.proposer,
      sig: meta.sig,
    },
    prevotes,
  };
}

module.exports = { Journal, readValid, validRecord, STEPS, KEEP, BIG_BLOCK_TXS };
