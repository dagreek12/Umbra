// @ts-check
'use strict';
/**
 * How a state snapshot is kept on disk (storage/blockstore.js) and sent to a node that
 * starts from a checkpoint (scripts/lib/state-sync.js).
 *
 * Until 1.0.0 a snapshot was one JSON text of the whole state. Nearly all of it was the
 * accounts' public keys (4 KB each as hex, and a key never changes), written out again
 * with every snapshot: 387 MB of text, and a second and a half of the node standing still,
 * for every 100,000 accounts that had ever sent a payment. Past about 138,000 of them there
 * was no snapshot at all, because a text cannot be longer than 512 MB; reading one back and
 * sending one to a new node failed at the same size.
 *
 * Now a snapshot is two files:
 *
 *   keys.bin             every public key the chain knows, in the order they came: each
 *                        written once, as bytes, and never again. A record is
 *                          u8 length of the address | address | u8 kind | u32 length | value
 *                        kind 0: a key, kept in the state as lower-case hex, here as its bytes
 *                        kind 1: any other text, as it is
 *   snap-<height>.jsonl  the rest of the state, a line at a time, none longer than a few
 *                        megabytes. Its first line says how much of keys.bin belongs to it
 *                        (how many keys, how many bytes); its last line closes it, so a
 *                        file that was cut short is never taken for a whole one.
 *
 * Lines:
 *   {"umbraSnapshot":2,"height":h,"keys":{"count":n,"bytes":b}}
 *   {"f":"<field of the state>","v":<value>}                    a field in one piece
 *   {"f":"<field>","part":[...]}                                 a long list, a piece of it
 *   {"f":"service","ep":"<period>","pool":n}                     the older pay ledger, one period:
 *   {"f":"service","ep":"<period>","clients":[[address,[webhosts]],...]}
 *   {"f":"service","ep":"<period>","sids":[...]}
 *   {"prevVals":[...]}
 *   {"end":true,"lines":<number of lines, this one included>}
 *
 * Nothing read from these files is trusted for what it says: a node that loads a snapshot
 * works out the state root from it and compares that with the block's (core/chain.js), and
 * the root covers every key.
 */
const fs = require('fs');
const { StringDecoder } = require('string_decoder');

const FORMAT = 2;
const LINE_ENTRIES = 2000; // entries of a list in one line
const READ_BYTES = 4 * 1024 * 1024;
const MAX_VALUE = 16 * 1024 * 1024; // no key is anywhere near this: a longer record is damage
// Where a key lies in keys.bin, as one number: where its bytes start * PLACE + how many there
// are (a node that keeps its keys on disk holds this number for each: storage/blockstore.js).
const PLACE = 8192;

/** One record of keys.bin. value: a key as hex text or as bytes, or any other text. */
function keyRecord(address, value) {
  const a = Buffer.from(String(address), 'utf8');
  if (!a.length || a.length > 255) throw new Error('an address of 1 to 255 bytes is needed for the key log');
  let kind = 0;
  let val;
  if (value instanceof Uint8Array) val = value;
  else if (typeof value === 'string') {
    // (decoding stops at the first character that is not hex, so a full-length result
    // means all of it was; and only lower case comes back as it went in)
    val = Buffer.from(value, 'hex');
    if (!val.length || val.length * 2 !== value.length || value.toLowerCase() !== value) {
      kind = 1;
      val = Buffer.from(value, 'utf8');
    }
  } else throw new Error('a public key is text or bytes');
  if (val.length > MAX_VALUE) throw new Error('public key too long for the key log');
  const rec = Buffer.allocUnsafe(1 + a.length + 5 + val.length);
  rec[0] = a.length;
  a.copy(rec, 1);
  rec[1 + a.length] = kind;
  rec.writeUInt32BE(val.length, 2 + a.length);
  rec.set(val, 6 + a.length);
  return rec;
}

/** Read exactly `length` bytes at `position`, or throw. */
function readFully(fd, buf, offset, length, position) {
  let done = 0;
  while (done < length) {
    const n = fs.readSync(fd, buf, offset + done, length - done, position + done);
    if (n <= 0) throw new Error('the file ends before the bytes this snapshot names');
    done += n;
  }
}

function checkPosition(count, bytes) {
  if (!Number.isSafeInteger(count) || !Number.isSafeInteger(bytes) || count < 0 || bytes < 0)
    throw new Error('bad key log position');
}

/**
 * The first `count` records of a key log, which must take exactly `bytes` bytes, a few
 * megabytes at a time: each step gives [[address, kind, value, where the value starts in
 * the file], ...], the values as views that are good until the next step. Throws where the
 * log is damaged or does not end where it should.
 * @returns {Generator<Array<[string, number, Buffer, number]>>}
 */
function* keyChunks(fd, count, bytes) {
  checkPosition(count, bytes);
  let n = 0;
  let pos = 0;
  let carry = Buffer.alloc(0);
  while (pos < bytes) {
    const len = Math.min(READ_BYTES, bytes - pos);
    const b = Buffer.allocUnsafe(carry.length + len);
    carry.copy(b, 0);
    const start = pos - carry.length; // (where b begins in the file)
    readFully(fd, b, carry.length, len, pos);
    pos += len;
    /** @type {Array<[string, number, Buffer, number]>} */
    const got = [];
    let o = 0;
    for (;;) {
      if (b.length - o < 1) break;
      const al = b[o];
      if (!al) throw new Error('damaged key log');
      if (b.length - o < al + 6) break;
      const kind = b[o + 1 + al];
      const vl = b.readUInt32BE(o + 2 + al);
      if (kind > 1 || vl > MAX_VALUE) throw new Error('damaged key log');
      const end = o + al + 6 + vl;
      if (end > b.length) break;
      if (n >= count) throw new Error('the key log holds more keys than this snapshot names');
      got.push([b.toString('utf8', o + 1, o + 1 + al), kind, b.subarray(o + al + 6, end), start + o + al + 6]);
      n++;
      o = end;
    }
    carry = b.subarray(o);
    yield got;
  }
  if (carry.length || n !== count) throw new Error('the key log does not end where this snapshot says');
}

/**
 * The first `count` records of a key log, which must take exactly `bytes` bytes:
 * [[address, key], ...] with keys as hex text (or as bytes with asBytes).
 */
function readKeys(fd, count, bytes, asBytes = false) {
  checkPosition(count, bytes);
  if (count > bytes) throw new Error('bad key log position'); // (a record takes at least 7 bytes)
  const out = new Array(count);
  let n = 0;
  for (const got of keyChunks(fd, count, bytes))
    for (const [address, kind, val] of got)
      out[n++] = [address, kind === 1 ? val.toString('utf8') : asBytes ? Buffer.from(val) : val.toString('hex')];
  return out;
}

/**
 * The first `count` records of a key log, for keeping the keys where they are: [[address,
 * place], ...] with each key's place (see PLACE), or the text itself for the odd value that
 * is not a key in hex (and the bytes for one too long for a place, which no key is).
 */
function readKeyPlaces(fd, count, bytes) {
  checkPosition(count, bytes);
  if (count > bytes) throw new Error('bad key log position');
  const out = new Array(count);
  let n = 0;
  for (const got of keyChunks(fd, count, bytes))
    for (const [address, kind, val, at] of got)
      out[n++] = [
        address,
        kind === 1 ? val.toString('utf8') : val.length < PLACE ? at * PLACE + val.length : Buffer.from(val),
      ];
  return out;
}

/**
 * The lines of a snapshot's .jsonl file, each ending with a newline. snap: {height, state,
 * prevVals} as core/chain.js makes it; state.pubkeys is left out (keys.bin has them, and
 * `keys` says how much of it: {count, bytes}).
 */
function snapshotLines(snap, keys) {
  const out = [];
  const put = (o) => out.push(JSON.stringify(o) + '\n');
  put({ umbraSnapshot: FORMAT, height: snap.height, keys: { count: keys.count, bytes: keys.bytes } });
  const st = snap.state;
  for (const f of Object.keys(st)) {
    const v = st[f];
    if (f === 'pubkeys' || v === undefined) continue;
    if (f === 'service' && v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length) {
      // the pay ledger before the "pay-leaves" rule: one object for a whole period
      for (const ep of Object.keys(v)) {
        const L = v[ep];
        put({ f, ep, pool: L.pool });
        const clients = Object.keys(L.clients || {});
        for (let i = 0; i < clients.length; i += LINE_ENTRIES)
          put({ f, ep, clients: clients.slice(i, i + LINE_ENTRIES).map((c) => [c, L.clients[c]]) });
        const sids = Object.keys(L.sids || {});
        for (let i = 0; i < sids.length; i += 4 * LINE_ENTRIES)
          put({ f, ep, sids: sids.slice(i, i + 4 * LINE_ENTRIES) });
      }
      continue;
    }
    if (Array.isArray(v) && v.length > LINE_ENTRIES) {
      for (let i = 0; i < v.length; i += LINE_ENTRIES) put({ f, part: v.slice(i, i + LINE_ENTRIES) });
      continue;
    }
    put({ f, v });
  }
  put({ prevVals: snap.prevVals === undefined ? null : snap.prevVals });
  put({ end: true, lines: out.length + 1 });
  return out;
}

/**
 * Read a .jsonl snapshot: { height, keys: {count, bytes}, state (without pubkeys), prevVals }.
 * Throws if the file is not a whole snapshot.
 */
function readSnapshotLines(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const dec = new StringDecoder('utf8');
    const buf = Buffer.allocUnsafe(READ_BYTES);
    /** @type {any} */
    let head = null;
    /** @type {any} */
    const state = {};
    let prevVals = null;
    let n = 0;
    let ended = false;
    const line = (text) => {
      if (ended) throw new Error('snapshot file goes on after its end');
      const o = JSON.parse(text);
      n++;
      if (!o || typeof o !== 'object') throw new Error('bad line in snapshot file');
      if (n === 1) {
        const k = o.keys;
        if (
          o.umbraSnapshot !== FORMAT ||
          !Number.isSafeInteger(o.height) ||
          !k ||
          !Number.isSafeInteger(k.count) ||
          !Number.isSafeInteger(k.bytes) ||
          k.count < 0 ||
          k.bytes < 0
        )
          throw new Error('not a snapshot file of this format');
        head = o;
        return;
      }
      if (o.end === true) {
        if (o.lines !== n) throw new Error('snapshot file is missing lines');
        ended = true;
        return;
      }
      if ('prevVals' in o) {
        prevVals = o.prevVals;
        return;
      }
      const f = o.f;
      if (typeof f !== 'string' || f === 'pubkeys' || f === '__proto__') throw new Error('bad line in snapshot file');
      if (f === 'service' && o.ep !== undefined) {
        if (!state.service) state.service = {};
        const ep = String(o.ep);
        if (!/^\d+$/.test(ep)) throw new Error('bad line in snapshot file');
        const L = state.service[ep] || (state.service[ep] = { pool: 0, clients: {}, sids: {} });
        if ('pool' in o) L.pool = o.pool;
        if (o.clients) for (const [c, hosts] of o.clients) L.clients[c] = hosts;
        if (o.sids) for (const s of o.sids) L.sids[s] = 1;
        return;
      }
      if ('part' in o) {
        if (!Array.isArray(o.part)) throw new Error('bad line in snapshot file');
        const a = state[f] || (state[f] = []);
        for (const x of o.part) a.push(x);
        return;
      }
      if ('v' in o) state[f] = o.v;
    };
    let rest = '';
    for (;;) {
      const got = fs.readSync(fd, buf, 0, buf.length, null);
      if (!got) break;
      const text = rest + dec.write(buf.subarray(0, got));
      let from = 0;
      for (;;) {
        const i = text.indexOf('\n', from);
        if (i < 0) break;
        line(text.slice(from, i));
        from = i + 1;
      }
      rest = text.slice(from);
    }
    if (rest.length || !ended || !head) throw new Error('snapshot file is cut short');
    return { height: head.height, keys: head.keys, state, prevVals };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * A snapshot as one JSON text, the form in which releases up to 0.6.2 keep a snapshot and
 * ask another node for one (a node of such a release starting from a checkpoint: see
 * core/engine.js). It is made from the two files; nothing is written.
 *
 * Returns { height, state: the state without its keys, parts }: the text in parts of at
 * most `part` characters, which make the text when joined in order. Throws if the text
 * would be longer than maxChars, or if check(state) throws (it is called before any key is
 * read). pause() is awaited between pieces, so a node goes on with its work meanwhile.
 * @param {string} linesFile
 * @param {number} keysFd
 * @param {{maxChars: number, part: number, pause: () => Promise<any>, check?: (state: any) => void}} o
 */
async function olderText(linesFile, keysFd, { maxChars, part, pause, check }) {
  const s = readSnapshotLines(linesFile);
  if (check) check(s.state);
  const tooLong = () =>
    new Error(`the state is too large for the form releases before 1.0.0 read (over ${maxChars} characters)`);
  // (about what the text will take: two characters per byte of a key, the address and the brackets)
  if (s.keys.bytes * 2 + s.keys.count * 64 + fs.statSync(linesFile).size > maxChars) throw tooLong();
  /** @type {string[]} */
  const pieces = [];
  let size = 0;
  const put = (t) => {
    pieces.push(t);
    size += t.length;
    if (size > maxChars) throw tooLong();
  };
  put('{"height":' + JSON.stringify(s.height) + ',"state":{');
  for (const f of Object.keys(s.state)) {
    put(JSON.stringify(f) + ':' + JSON.stringify(s.state[f]) + ',');
    await pause();
  }
  put('"pubkeys":[');
  let first = true;
  for (const got of keyChunks(keysFd, s.keys.count, s.keys.bytes)) {
    const out = [];
    for (const [address, kind, val] of got) {
      out.push(
        (first ? '[' : ',[') +
          JSON.stringify(address) +
          ',' +
          JSON.stringify(kind === 1 ? val.toString('utf8') : val.toString('hex')) +
          ']',
      );
      first = false;
    }
    put(out.join(''));
    await pause();
  }
  put(']},"prevVals":' + JSON.stringify(s.prevVals === undefined ? null : s.prevVals) + '}');
  // in parts (a part may end inside a character's pair of code units: joining puts it back)
  const parts = [];
  let cur = [];
  let curLen = 0;
  for (let t of pieces) {
    while (t.length) {
      const room = part - curLen;
      const take = t.length <= room ? t : t.slice(0, room);
      cur.push(take);
      curLen += take.length;
      t = t.length <= room ? '' : t.slice(room);
      if (curLen === part) {
        parts.push(cur.join(''));
        cur = [];
        curLen = 0;
      }
    }
  }
  if (curLen || !parts.length) parts.push(cur.join(''));
  return { height: s.height, state: s.state, parts };
}

/** The first line of a .jsonl snapshot: { height, keys: {count, bytes} } (throws if it is not one). */
function readSnapshotHead(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(512);
    const got = fs.readSync(fd, buf, 0, buf.length, 0);
    const text = buf.toString('utf8', 0, got);
    const i = text.indexOf('\n');
    const o = i < 0 ? null : JSON.parse(text.slice(0, i));
    const k = o && o.keys;
    if (
      !o ||
      o.umbraSnapshot !== FORMAT ||
      !Number.isSafeInteger(o.height) ||
      !k ||
      !Number.isSafeInteger(k.count) ||
      !Number.isSafeInteger(k.bytes) ||
      k.count < 0 ||
      k.bytes < 0
    )
      throw new Error('not a snapshot file of this format');
    return { height: o.height, keys: { count: k.count, bytes: k.bytes } };
  } finally {
    fs.closeSync(fd);
  }
}

module.exports = {
  FORMAT,
  PLACE,
  readKeyPlaces,
  keyRecord,
  keyChunks,
  readKeys,
  readFully,
  snapshotLines,
  readSnapshotLines,
  readSnapshotHead,
  olderText,
};
