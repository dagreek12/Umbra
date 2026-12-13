// @ts-check
'use strict';
/**
 * Binary Merkle tree over SHA3-256 with domain separation (0x00 leaf, 0x01 node),
 * so a leaf can never be passed off as an inner node. An odd node at the end of a
 * level is carried up unchanged.
 *
 * Used for the state root (one leaf per account / webhost / site) and the tx root,
 * so a light wallet can check a balance with a short proof instead of the whole state.
 *
 * Hashes are hex strings at the interface. Internally a node hash is written straight
 * into one reused 65-byte buffer (no hex-to-Buffer copies, no concatenation): a full
 * block needs tens of thousands of these.
 */
const C = require('./crypto');

const EMPTY = '0'.repeat(64);
const B0 = Buffer.from([0]);
const B1 = Buffer.from([1]);

// UTF-8 of U+0000 is the single byte 0x00, so '\u0000' + data hashes exactly the bytes
// 0x00 || utf8(data)
const leafHash = (data) =>
  typeof data === 'string' ? C.hashHex('\u0000' + data) : C.hashHex(Buffer.concat([B0, Buffer.from(data)]));

const SCRATCH = Buffer.alloc(65);
SCRATCH[0] = 1;
function nodeHash(l, r) {
  // hex decoding stops at the first non-hex pair, so 32 bytes from 64 characters means
  // every character was hex
  if (l.length === 64 && r.length === 64 && SCRATCH.write(l, 1, 'hex') === 32 && SCRATCH.write(r, 33, 'hex') === 32) {
    return C.hashHex(SCRATCH);
  }
  return C.hashHex(Buffer.concat([B1, Buffer.from(l, 'hex'), Buffer.from(r, 'hex')])); // anything unusual: the original form
}

function levels(leaves) {
  const out = [leaves];
  while (out[out.length - 1].length > 1) {
    const cur = out[out.length - 1];
    const next = new Array((cur.length + 1) >> 1);
    for (let i = 0, j = 0; i < cur.length; i += 2, j++)
      next[j] = i + 1 < cur.length ? nodeHash(cur[i], cur[i + 1]) : cur[i];
    out.push(next);
  }
  return out;
}

function root(leafHashes) {
  if (!leafHashes.length) return EMPTY;
  let cur = leafHashes;
  while (cur.length > 1) {
    const next = new Array((cur.length + 1) >> 1);
    for (let i = 0, j = 0; i < cur.length; i += 2, j++)
      next[j] = i + 1 < cur.length ? nodeHash(cur[i], cur[i + 1]) : cur[i];
    cur = next;
  }
  return cur[0];
}

/** Proof for leaf `index`: list of [side, hash] where side 'L' means the sibling is on the left. */
function proof(leafHashes, index) {
  return proofAt(levels(leafHashes), index);
}

/** Same as proof() but from levels already computed with levels(). */
function proofAt(lv, index) {
  const path = [];
  let i = index;
  for (let d = 0; d < lv.length - 1; d++) {
    const level = lv[d];
    const sib = i ^ 1;
    if (sib < level.length) path.push([i % 2 ? 'L' : 'R', level[sib]]);
    i = Math.floor(i / 2);
  }
  return path;
}

function verify(leafHashHex, path, rootHex) {
  if (!Array.isArray(path) || path.length > 64) return false;
  let h = leafHashHex;
  for (const step of path) {
    if (!Array.isArray(step) || step.length !== 2 || !/^[0-9a-f]{64}$/.test(step[1])) return false;
    h = step[0] === 'L' ? nodeHash(step[1], h) : step[0] === 'R' ? nodeHash(h, step[1]) : null;
    if (!h) return false;
  }
  return h === rootHex;
}

module.exports = { leafHash, nodeHash, root, proof, proofAt, levels, verify, EMPTY };
