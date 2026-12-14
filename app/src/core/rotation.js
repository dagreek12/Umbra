// @ts-check
'use strict';
/**
 * Whose turn it is to propose a block (network feature "proposer-rotation").
 *
 * Validators take turns in proportion to their stake, in an order that depends only on
 * who the validators are and what they have staked. Every validator has a priority. Each
 * turn, every priority grows by its validator's stake; the validator with the highest
 * priority proposes, and its priority drops by the total stake. A validator with 10% of
 * the stake therefore proposes one block in ten, spread evenly, and nothing a proposer
 * writes into its block changes whose turn is next.
 *
 * This is the proposer rotation of Tendermint (CometBFT, types/validator_set.go), with its
 * rules for validators that join or leave, followed step for step (it has not been run
 * against that implementation):
 *
 *   - a validator that joins starts 1.125 x the total stake behind, so that leaving and
 *     joining again doesn't bring a turn forward;
 *   - priorities are kept within 2 x the total stake of each other (all are divided by a
 *     whole number when they drift further apart) and centred on zero (the average,
 *     rounded down, is taken off each);
 *   - ties go to the lower address.
 *
 * Why it exists. Without this feature the proposer is drawn with the previous block's hash
 * as the seed. A proposer decides its block's timestamp and the order of its transactions,
 * and with them the hash: trying a few timestamps is enough to draw itself again, block
 * after block. One validator with a small stake could propose nearly every block, take
 * every proposer reward and decide alone which transactions get in. (Blocks would still
 * have been valid, and safe from being reversed: the other validators sign them.)
 *
 * What it costs: the order of proposers is known in advance. A validator that is offline
 * or under attack when its turn comes loses the round, and the next validator in the same
 * rotation proposes (round 1, 2, ...); the network loses a few seconds, not its liveness.
 *
 * The state holds the rotation as one record, replaced after every block:
 *
 *   { who: address of the proposer of the next block (round 0), or null without validators,
 *     vals: [[address, stake, priority], ...] }   sorted by address; priority as a decimal string
 *
 * `vals` is the validator set of the next block with the priorities after `who` was
 * chosen. All arithmetic is exact (BigInt), so no size of stake can round a priority.
 */

/** Priorities stay within this many times the total stake of each other. */
const WINDOW = 2n;

/** @typedef {{a: string, s: bigint, p: bigint}} Entry */
/** @typedef {{who: string | null, vals: [string, number, string][]}} Rotation */

/** x / n rounded down, for n > 0 (BigInt division itself rounds toward zero). @param {bigint} x @param {bigint} n */
const floorDiv = (x, n) => {
  const q = x / n;
  return x % n !== 0n && x < 0n ? q - 1n : q;
};
/** @param {Entry[]} list */
const totalOf = (list) => {
  let t = 0n;
  for (const v of list) t += v.s;
  return t;
};

/**
 * Divide every priority by one whole number when the highest and lowest are more than 2 x total apart.
 * @param {Entry[]} list
 * @param {bigint} total
 */
function rescale(list, total) {
  const most = WINDOW * total;
  if (!list.length || most <= 0n) return;
  let max = list[0].p;
  let min = list[0].p;
  for (const v of list) {
    if (v.p > max) max = v.p;
    if (v.p < min) min = v.p;
  }
  const diff = max - min;
  if (diff <= most) return;
  const ratio = (diff + most - 1n) / most; // rounded up
  for (const v of list) v.p /= ratio; // toward zero
}

/** Take the average priority (rounded down) off every validator. @param {Entry[]} list */
function centre(list) {
  if (!list.length) return;
  let sum = 0n;
  for (const v of list) sum += v.p;
  const avg = floorDiv(sum, BigInt(list.length));
  if (avg !== 0n) for (const v of list) v.p -= avg;
}

/**
 * One turn: everyone gains their stake, the highest priority (lowest address on a tie) proposes and pays the total.
 * @param {Entry[]} list a validator set that isn't empty
 * @param {bigint} total
 * @returns {Entry}
 */
function turn(list, total) {
  /** @type {Entry | null} */
  let best = null;
  for (const v of list) {
    v.p += v.s;
    if (best === null || v.p > best.p || (v.p === best.p && v.a < best.a)) best = v;
  }
  if (best === null) throw new Error('no validators');
  best.p -= total;
  return best;
}

/**
 * `times` turns (at least one), after bringing the priorities back in range. Returns the last proposer.
 * @param {Entry[]} list a validator set that isn't empty
 * @param {number} times
 * @returns {Entry}
 */
function turns(list, times) {
  const total = totalOf(list);
  rescale(list, total);
  centre(list);
  let who = turn(list, total);
  for (let i = 1; i < times; i++) who = turn(list, total);
  return who;
}

/** @param {Rotation} rot @returns {Entry[]} */
const entries = (rot) => rot.vals.map(([a, s, p]) => ({ a, s: BigInt(s), p: BigInt(p) }));

/**
 * The rotation after a block: `vals` is the validator set for the next block, as
 * state.validators() gives it ([address, stake], sorted by address); `rot` is the record
 * before the block (null when the rotation starts, at genesis or when the feature switches on).
 * @param {Rotation | null} rot
 * @param {ReadonlyArray<readonly [string, number]>} vals
 * @returns {Rotation}
 */
function advance(rot, vals) {
  if (!vals.length) return { who: null, vals: [] };
  const old = new Map();
  if (rot) for (const [a, s, p] of rot.vals) old.set(a, { s, p: BigInt(p) });
  // Stake after every change and arrival, with the validators that left still counted: a
  // newcomer starts 1.125 times that behind.
  let before = 0n;
  let changed = old.size !== vals.length;
  const staying = new Set();
  for (const [a, s] of vals) {
    before += BigInt(s);
    staying.add(a);
    const o = old.get(a);
    if (!o || o.s !== s) changed = true;
  }
  for (const [a, o] of old) if (!staying.has(a)) before += BigInt(o.s);
  const start = -(before + (before >> 3n));
  /** @type {Entry[]} */
  const list = vals.map(([a, s]) => ({ a, s: BigInt(s), p: old.has(a) ? old.get(a).p : start }));
  if (changed) {
    rescale(list, totalOf(list));
    centre(list);
  }
  const who = turns(list, 1);
  return { who: who.a, vals: list.map((v) => [v.a, Number(v.s), v.p.toString()]) };
}

// Later rounds are worked out one turn at a time and remembered with the record, so asking
// for rounds in order costs one turn each, and a message naming a far round (they are
// bounded, as in consensus/tendermint.js) can cost one pass over them per block at most.
const LATER = new WeakMap(); // record -> { list, total, seq }: seq[r - 1] is the proposer of round r
const MAX_ROUND = 10_000;

/**
 * The proposer of the next block in `round`: round 0 is the record's own; each later round
 * is one more turn of the same rotation. null when there are no validators, and for a round
 * that isn't one (consensus counts rounds up to MAX_ROUND and no further): nobody may
 * propose then, and nothing here throws inside a consensus timer.
 * @param {Rotation} rot
 * @param {number} [round]
 * @returns {string | null}
 */
function proposerAt(rot, round = 0) {
  if (!Number.isInteger(round) || round < 0 || round > MAX_ROUND) return null;
  if (!rot.vals.length) return null;
  if (round === 0) return rot.who;
  let c = LATER.get(rot);
  if (!c) {
    const list = entries(rot);
    const total = totalOf(list);
    rescale(list, total);
    centre(list);
    LATER.set(rot, (c = { list, total, seq: [] }));
  }
  while (c.seq.length < round) c.seq.push(turn(c.list, c.total).a);
  return c.seq[round - 1];
}

/**
 * Whether a record read from a file or sent by a peer has the right form. (What it says is
 * checked against the state root it was saved under, like the rest of a snapshot.)
 */
function wellFormed(rot) {
  if (!rot || typeof rot !== 'object' || Array.isArray(rot)) return false;
  if (Object.keys(rot).sort().join() !== 'vals,who' || !Array.isArray(rot.vals)) return false;
  let last = '';
  for (const e of rot.vals) {
    if (!Array.isArray(e) || e.length !== 3) return false;
    const [a, s, p] = e;
    if (typeof a !== 'string' || a <= last) return false; // sorted, no address twice
    if (!Number.isSafeInteger(s) || s <= 0) return false;
    if (typeof p !== 'string' || !/^(0|-?[1-9][0-9]{0,39})$/.test(p)) return false;
    last = a;
  }
  return rot.vals.length ? rot.vals.some((e) => e[0] === rot.who) : rot.who === null;
}

module.exports = { advance, proposerAt, wellFormed, MAX_ROUND };
