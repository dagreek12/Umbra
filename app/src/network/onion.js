// @ts-check
'use strict';
/**
 * Cells: a private payment wrapped once for each webhost on its way to the network
 * (network/route.js sends and passes them on; PRIVACY-DESIGN.md section 9 says what this is
 * for and what it does not do).
 *
 * This is layered public-key encryption as in Chaum's mixes (1981) and onion routing: the
 * sender wraps the payment for the last webhost, wraps the result for the one before it, and
 * so on. Each webhost can open exactly one layer. It learns which webhost comes next and how
 * long to hold the cell, and nothing about what is inside or where the cell began.
 *
 * One layer, for the webhost with ML-KEM-768 key K (the key it registered on the chain):
 *
 *   head    u16 n | the n key-exchange bytes | zeros to 1,088          (1,090 bytes)
 *           an ML-KEM-768 encapsulation to K -> shared secret
 *   keys    HKDF-SHA256(shared secret, salt = SHA-256(head | K), "umbra/route/v1/<chain id>")
 *           -> key and nonce for the route, key and nonce for the body, a 16-byte cell number
 *   route   AES-256-GCM, 64 bytes:  version, kind, delay, last block it is good for,
 *           length of the body, the next webhost's address                (tag first)
 *   body    AES-256-GCM: the next layer, or at the last webhost the payment (tag first)
 *
 * Every key is used for one message. Both parts are authenticated, so a cell that was
 * changed anywhere on its way opens at no honest webhost: a webhost cannot mark a cell for
 * another one to recognise further on. The cell number comes from the shared secret, so the
 * same cell is known again however it is sent, and is passed on once (route.js).
 *
 * A cell has one of three sizes, whatever it holds and however many layers are left: the
 * sender pads the payment to its class inside the innermost layer, and every webhost fills
 * what it took off with random bytes at the end. So a webhost sees the class (a payment
 * that spends up to 2, up to 4 or up to 8 notes) and how many webhosts follow it, and no
 * more. A cover cell (kind "drop") is a class-0 cell with random bytes for a payment.
 *
 * What it rests on: ML-KEM-768 (FIPS 203) being secure against chosen ciphertexts, HKDF
 * (RFC 5869) and AES-256-GCM. The way a key-exchange secret becomes one-message keys follows
 * HPKE's single-shot mode (RFC 9180). Nothing here is a new assumption.
 *
 * Forward secrecy (1.13.0): the keys in a cell are the webhosts' keys of the last twelve hours
 * where the sender knows them (network/fresh-keys.js), which are erased soon after. Where it
 * does not, a layer is made for the key on the chain, as all were before: someone who was on
 * the cell's way, kept it, and later obtains that key can open it then.
 */
const nodeCrypto = require('crypto');
const C = require('../core/crypto');

const VERSION = 1;
const KEM_ROOM = 1088; // an ML-KEM-768 ciphertext (core/shielded.js uses the same room for notes)
const HEAD = 2 + KEM_ROOM;
const ROUTE = 64;
const TAG = 16;
const LAYER = HEAD + TAG + ROUTE + TAG; // what one layer adds: 1,186 bytes
const MAX_HOPS = 4;
const KIND = Object.freeze({ FORWARD: 1, EXIT: 2, DROP: 3 });
/*
 * Room for the payment, by class. A payment's size is its proof's (core/shielded.js,
 * PROOF_BYTES) plus about 7 KB; these leave 12 KB and are rounded up to 4 KB:
 *   0: spends up to 2 notes (a 151,848-byte proof in the second form)
 *   1: up to 4 notes (259,832)
 *   2: up to 8 notes (475,800)
 * Payments that spend one note and two travel in the same class on purpose: they are the
 * common ones, and a webhost on the way cannot tell them apart.
 */
const ROOMS = Object.freeze([167_936, 274_432, 491_520]);
const bodyOf = (cls) => 4 + ROOMS[cls]; // u32 length, the payment, zeros
const sizeOf = (cls) => bodyOf(cls) + MAX_HOPS * LAYER; // of a cell on the wire, at every webhost
const SIZES = Object.freeze(ROOMS.map((_, c) => sizeOf(c)));
const DELAY_UNIT = 10; // milliseconds
const ADDR_RE = /^umb1[0-9a-f]{40}$/;
const LABEL = 'umbra/route/v1';

/** The smallest class a payment of n bytes fits, or -1. */
const classFor = (n) => ROOMS.findIndex((room) => n <= room);
/** The class of a cell of n bytes on the wire, or -1. */
const classOfSize = (n) => SIZES.indexOf(n);

const sha256 = (...parts) => {
  const h = nodeCrypto.createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};

/** The one-message keys of a layer, from its key-exchange secret. */
function keysOf(secret, head, kemPub, chainId) {
  const okm = Buffer.from(
    C.provider().hkdf(secret, sha256(head, kemPub), `${LABEL}/${chainId}`, 32 + 12 + 32 + 12 + 16),
  );
  return {
    routeKey: okm.subarray(0, 32),
    routeIv: okm.subarray(32, 44),
    bodyKey: okm.subarray(44, 76),
    bodyIv: okm.subarray(76, 88),
    id: okm.subarray(88, 104).toString('hex'),
  };
}
const aadOf = (cls, part) => Buffer.concat([Buffer.from(LABEL), Buffer.from([VERSION, cls, part])]);

function gcmSeal(key, iv, aad, plain) {
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return [c.getAuthTag(), ct];
}
function gcmOpen(key, iv, aad, tag, ct) {
  // (the whole 16-byte tag: without authTagLength GCM takes a shortened one)
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG });
  d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]); // (throws unless the tag is right)
}

/** One layer around `body`, for the webhost with this key. */
function wrap({ kemPub, chainId, cls, kind, delayMs = 0, expiry, next = null, body }) {
  const e = C.provider().kem.encapsulate(kemPub);
  const ct = Buffer.from(e.cipherText);
  if (!ct.length || ct.length > KEM_ROOM) throw new Error('unexpected key-exchange size');
  const head = Buffer.alloc(HEAD);
  head.writeUInt16BE(ct.length, 0);
  ct.copy(head, 2);
  const k = keysOf(e.sharedSecret, head, kemPub, chainId);
  const route = Buffer.alloc(ROUTE);
  route[0] = VERSION;
  route[1] = kind;
  route.writeUInt16BE(Math.max(0, Math.min(0xffff, Math.round(delayMs / DELAY_UNIT))), 2);
  route.writeUInt32BE(expiry >>> 0, 4);
  route.writeUInt32BE(body.length, 8);
  if (kind === KIND.FORWARD) {
    if (!ADDR_RE.test(String(next))) throw new Error('a cell is passed on to a webhost address');
    Buffer.from(next.slice(4), 'hex').copy(route, 12);
  }
  return Buffer.concat([
    head,
    ...gcmSeal(k.routeKey, k.routeIv, aadOf(cls, 1), route),
    ...gcmSeal(k.bodyKey, k.bodyIv, aadOf(cls, 2), body),
  ]);
}

/** Fill a cell that lost a layer up to its class's size again, with random bytes at the end. */
function pad(inner, cls) {
  const size = SIZES[cls];
  if (size === undefined || inner.length > size) throw new Error('a cell longer than its class');
  const out = Buffer.allocUnsafe(size);
  inner.copy(out, 0);
  nodeCrypto.randomFillSync(out, inner.length);
  return out;
}

/**
 * A cell for these webhosts, the first one first: [{ address, kemPub (bytes) }], one to
 * four. payload: the payment's bytes, or null for a cover cell. expiry: the last block
 * height at which a webhost takes it. delays: how long each webhost holds it, in ms.
 * @param {{hops: {address: string, kemPub: Uint8Array}[], chainId: string, payload: Buffer | null, cls?: number, expiry: number, delays?: number[]}} o
 */
function build({ hops, chainId, payload, cls, expiry, delays = [] }) {
  if (!Array.isArray(hops) || hops.length < 1 || hops.length > MAX_HOPS)
    throw new Error(`a cell goes through 1 to ${MAX_HOPS} webhosts`);
  if (cls === undefined) cls = payload ? classFor(payload.length) : 0;
  if (!(cls >= 0 && cls < ROOMS.length) || (payload && payload.length > ROOMS[cls]))
    throw new Error('this payment is too large for a cell');
  if (!Number.isInteger(expiry) || expiry < 0 || expiry > 0xffffffff) throw new Error('bad expiry');
  const body = Buffer.alloc(bodyOf(cls));
  if (payload) {
    body.writeUInt32BE(payload.length, 0);
    payload.copy(body, 4);
  } else nodeCrypto.randomFillSync(body);
  const last = hops.length - 1;
  let cell = wrap({
    kemPub: hops[last].kemPub,
    chainId,
    cls,
    kind: payload ? KIND.EXIT : KIND.DROP,
    delayMs: delays[last] || 0,
    expiry,
    body,
  });
  for (let i = last - 1; i >= 0; i--)
    cell = wrap({
      kemPub: hops[i].kemPub,
      chainId,
      cls,
      kind: KIND.FORWARD,
      delayMs: delays[i] || 0,
      expiry,
      next: hops[i + 1].address,
      body: cell,
    });
  return pad(cell, cls);
}

/**
 * Take this webhost's layer off a cell. Throws unless the cell is whole, was made for this
 * key and chain, and is written the one way a cell can be written.
 * Returns { id, cls, kind, delayMs, expiry, next, left, body }:
 *   id      the cell's number (the same whenever this cell arrives)
 *   left    webhosts after this one
 *   body    kind FORWARD: the next webhost's cell, without padding (pad() it before sending);
 *           kind EXIT: the payment's bytes; kind DROP: nothing
 * @param {Buffer} cell
 * @param {{kemSecret: Uint8Array, kemPub: Uint8Array, chainId: string}} keys
 */
function open(cell, { kemSecret, kemPub, chainId }) {
  if (!Buffer.isBuffer(cell)) throw new Error('not a cell');
  const cls = classOfSize(cell.length);
  if (cls < 0) throw new Error('not the size of a cell');
  const head = cell.subarray(0, HEAD);
  const n = head.readUInt16BE(0);
  if (n < 1 || n > KEM_ROOM) throw new Error('bad cell');
  for (let i = 2 + n; i < HEAD; i++) if (head[i] !== 0) throw new Error('bad cell'); // one way to write each
  const secret = C.provider().kem.decapsulate(new Uint8Array(head.subarray(2, 2 + n)), kemSecret);
  const k = keysOf(secret, head, kemPub, chainId);
  let o = HEAD;
  const route = gcmOpen(
    k.routeKey,
    k.routeIv,
    aadOf(cls, 1),
    cell.subarray(o, o + TAG),
    cell.subarray(o + TAG, o + TAG + ROUTE),
  );
  o += TAG + ROUTE;
  const kind = route[1];
  const len = route.readUInt32BE(8);
  const left = (len - bodyOf(cls)) / LAYER;
  if (route[0] !== VERSION || !Number.isInteger(left) || left < 0 || left >= MAX_HOPS) throw new Error('bad cell');
  if (kind === KIND.FORWARD ? left < 1 : (kind !== KIND.EXIT && kind !== KIND.DROP) || left !== 0)
    throw new Error('bad cell');
  for (let i = kind === KIND.FORWARD ? 32 : 12; i < ROUTE; i++) if (route[i] !== 0) throw new Error('bad cell');
  if (o + TAG + len > cell.length) throw new Error('bad cell');
  const plain = gcmOpen(
    k.bodyKey,
    k.bodyIv,
    aadOf(cls, 2),
    cell.subarray(o, o + TAG),
    cell.subarray(o + TAG, o + TAG + len),
  );
  const out = {
    id: k.id,
    cls,
    kind,
    delayMs: route.readUInt16BE(2) * DELAY_UNIT,
    expiry: route.readUInt32BE(4),
    next: kind === KIND.FORWARD ? 'umb1' + route.subarray(12, 32).toString('hex') : null,
    left,
    body: /** @type {Buffer | null} */ (plain),
  };
  if (kind === KIND.EXIT) {
    const m = plain.readUInt32BE(0);
    if (m < 1 || m > ROOMS[cls]) throw new Error('bad cell');
    out.body = plain.subarray(4, 4 + m);
  } else if (kind === KIND.DROP) out.body = null;
  return out;
}

module.exports = {
  build,
  open,
  pad,
  classFor,
  classOfSize,
  KIND,
  ROOMS,
  SIZES,
  LAYER,
  MAX_HOPS,
  VERSION,
};
