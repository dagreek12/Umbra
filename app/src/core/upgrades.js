// @ts-check
'use strict';
/**
 * Network upgrades without a flag day.
 *
 * A change to the network's rules is a "feature" with a fixed bit. It switches on in
 * three steps, so nobody has to update at one agreed moment:
 *
 *  1. Signal. A release that knows a feature has its validators set the feature's bit
 *     in the `signal` field of every block they propose (operators can leave a feature
 *     out with --no-signal). Older releases hash the field like any other header field
 *     and ignore it, so they keep following the chain.
 *  2. Lock in. Blocks are counted in windows of `upgradeWindow` blocks (heights 1-W,
 *     W+1 to 2W, ...). Proposers are picked in proportion to stake, so the share of a
 *     window's blocks that signal is the share of active stake running the release. When
 *     it reaches `upgradeThreshold` percent at the end of a window, the feature locks in.
 *  3. Activate. `upgradeDelay` blocks later its rules apply. That gap is for everyone
 *     else (webhosts, explorers, nodes that don't validate) to update.
 *
 * The count and any locked-in feature live with the state but outside its Merkle root,
 * so nodes that haven't updated keep agreeing on every block until a feature activates.
 * From that block on the state tree holds the active features (leaf "x:upgrades"): an
 * old node stops there (its state root differs) instead of following different rules,
 * and light wallets can prove which rules are in force.
 *
 * A genesis can switch features on from the start (genesis.params.features), which is
 * how new networks and tests get them.
 *
 * Changing a feature's bit, or a default below, changes the rules: never do it for a
 * network that is running. New features take new bits; a bit is never reused.
 */

/**
 * experimental: known to this release but not signalled for (or switched on in a new
 * genesis) unless an operator names it.
 * voted: experimental, but voted for by default from 1.15.1 (the decision of 28 December 2026 to
 *   switch private payments on for mainnet); --no-signal leaves it out. Still not in a new genesis.
 * after: another feature that has to be agreed on first. A validator asked to vote for this
 *   one votes for that one until it has locked in, so that the two can only switch on in
 *   that order.
 * @type {Readonly<Record<string, Readonly<{bit: number, title: string, about: string, experimental?: boolean, voted?: boolean, after?: string}>>>}
 */
const FEATURES = Object.freeze({
  'pay-holders': Object.freeze({
    bit: 0,
    title: 'Webhost pay goes to real customers',
    about:
      "A customer counts toward a webhost's share of the pay pool only if the wallet still holds the minimum balance when the pool is paid out, so the same coins can't stand in for many wallets.",
  }),
  'shared-accounts': Object.freeze({
    bit: 1,
    title: 'Shared accounts',
    about:
      'Accounts that no single key controls: a payment leaves only when enough members approve it (for example 2 of 3). For treasury and founder funds.',
  }),
  memos: Object.freeze({
    bit: 2,
    title: 'Private notes on payments',
    about: 'Room on a payment for a note that only the recipient can read (ML-KEM-768 and AES-256-GCM).',
  }),
  // Bits 3 and 4 were private payments as 0.6.0 and 0.6.1 had them (0.6.0: sharing a block's
  // room with ordinary payments; 0.6.1: a transaction ID over the whole proof, so that no
  // proof could ever be removed from storage). The rules are different now, so the feature
  // signals on a bit of its own, and an older validator's signal never counts towards it.
  // Bits 3 and 4 stay retired.
  shielded: Object.freeze({
    bit: 6,
    title: 'Private payments',
    about:
      'Payments that hide who paid whom and how much, proved correct with a zero-knowledge proof built from hash functions only (PRIVACY-DESIGN.md). Experimental until it has had an outside audit: validators signal for it only when their operator asks them to.',
    experimental: true,
    voted: true,
    after: 'private-expiry',
  }),
  'strict-blocks': Object.freeze({
    bit: 7,
    title: 'Nothing extra in blocks and transactions',
    about:
      "A transaction may carry only its own fields, a block's record of the previous block's signatures only valid ones, and a block's header is limited in size. Before, data that no rule reads could ride along (in a transaction, added by anyone who passed it on; in a block, added by its proposer), and every node stored it.",
  }),
  'proposer-rotation': Object.freeze({
    bit: 5,
    title: 'Proposers take turns by stake',
    about:
      "The validator that proposes each block is picked by a rotation weighted by stake, which nothing in a block can influence. Before, the pick was drawn from the previous block's hash, and a proposer could choose its block's timestamp so that the draw fell on itself again.",
  }),
  'key-leaves': Object.freeze({
    bit: 9,
    title: "An account's public key in a leaf of its own",
    about:
      "The state tree keeps an account's public key in a leaf of its own, written once; the account's leaf only says that the key is known. Before, every account's leaf carried its whole key (4 KB), which was read and hashed again whenever the balance changed, and sent to light wallets with every proof of a balance: most of the work of a full block's state root, and three quarters of a light wallet's balance check.",
  }),
  'pay-leaves': Object.freeze({
    bit: 10,
    title: 'The webhost pay ledger in leaves of its own',
    about:
      'Each customer of a pay period is a leaf of its own in the state tree, a customer counts once for a webhost in a period, and a receipt that would count it again is refused. Before, the whole ledger was one leaf that every node read and hashed again for every block, it kept the number of every receipt ever claimed in the period, and a webhost could have the same customer counted block after block: 10 KB of block each time, for a fee that did not grow with them.',
  }),
  'fee-by-size': Object.freeze({
    bit: 11,
    title: 'Fees by size',
    about:
      "A transaction pays the least fee, 0.001 UMB, for every 8 KB of a block's room it takes (counted as a block counts it). Every ordinary payment is smaller than that and pays as before; a webhost's claim of many receipts pays for the room it takes. Before, a transaction of 200 KB paid what a payment of 3 KB pays. Private payments keep the fee they have, which already pays for the work of checking their proof.",
  }),
  'webhost-stake-2k': Object.freeze({
    bit: 14,
    title: 'Webhosts from 2,000 UMB staked',
    about:
      'A webhost needs 2,000 UMB staked to register and to stay registered, the same as a validator, instead of 10,000 or 100,000. Webhosts already registered stay so.',
  }),
  'webhost-stake-10k': Object.freeze({
    bit: 13,
    title: 'Webhosts from 10,000 UMB staked',
    about:
      'A webhost needs 10,000 UMB staked to register and to stay registered, instead of 100,000. More people can carry tunnels for the network; running many webhosts to draw more of the pay pool gets cheaper by the same factor. Webhosts already registered stay so.',
  }),
  'faster-proofs': Object.freeze({
    bit: 12,
    title: 'Private payment proofs that check faster',
    about:
      "A private payment may carry its proof in a second form, FAEST's current layout (17 trees, one of 256 leaves and 16 of 128, with 8 bits paid for in work by the prover) and FAEST's AES-based stream for stretching the longer seed strings: checking it takes 47% to 76% of the time of the first form, by size, so a block's room holds more (53 two-note payments where it held 32). The rules proved are the same; payments in the first form stay valid and take the room they took before.",
  }),
  'unstake-wait': Object.freeze({
    bit: 8,
    title: 'Unstaked coins wait 21 days',
    about:
      'Coins taken out of a stake are released after 21 days instead of two minutes, proof that a validator signed twice is accepted for as long, and the penalty also takes its share of coins that left the stake after the offence. Before, a validator could sign twice, unstake, and have its coins back long before the proof was in a block.',
  }),
  'hash-locks': Object.freeze({
    bit: 15,
    title: 'Payments that wait for a secret',
    about:
      'A payment can be set aside under the hash of a secret and a block height: whoever shows the secret before that height releases it to the recipient, and after it the coins go back to the sender (core/htlc.js). It lets UMB be traded for coins of other chains without a middleman. Experimental: validators vote for it only if their operators ask (--signal hash-locks).',
    experimental: true,
  }),
  'private-limit': Object.freeze({
    bit: 16,
    title: 'A ceiling on coins held privately',
    about:
      'Private notes hold at most 1,000,000 UMB together: a payment that would put more in is refused, and coins can always be taken out. It bounds what a fault in the new proof system could cost the people using it, until it has had an outside audit. Raising the ceiling takes another vote. A validator that is asked to vote for private payments votes for this first.',
    experimental: true,
    voted: true,
  }),
  'private-expiry': Object.freeze({
    bit: 17,
    title: 'Private payments that expire',
    about:
      'Every private payment names the last block it may be in, about six hours ahead and rounded to the hour. One that got lost on the way can then never turn up later, after its sender has paid again. A validator that is asked to vote for private payments votes for this first, after the ceiling.',
    experimental: true,
    voted: true,
    after: 'private-limit',
  }),
  'private-room': Object.freeze({
    bit: 18,
    title: 'Twice the room for private payments',
    about:
      'A block holds twice as many private payments as its genesis says (on umbra-5 about 106 two-note payments a block instead of 53, some 26 a second). Validators that check proofs with the native code of 1.15.1 do that with a third of the work. One without it, or with fewer than four cores, can fall behind when blocks are full of them. Voted for after private payments, and by default from 1.15.1.',
    experimental: true,
    voted: true,
    after: 'shielded',
  }),
});

const BITS = 31; // signal is a whole number below 2^31
/** @type {Map<number, string>} */
const BY_BIT = new Map(Object.entries(FEATURES).map(([name, f]) => [f.bit, name]));
const DEFAULTS = Object.freeze({
  upgradeWindow: 1000, // blocks per count, about 67 minutes at 4 s blocks
  upgradeThreshold: 80, // percent of a window's blocks; stake that hasn't updated stays below 20%
  upgradeDelay: 21_600, // blocks from lock-in to activation: about a day at 4 s blocks
});

/** Throw if a genesis has unusable upgrade settings (P has the defaults merged in). */
function checkParams(P) {
  const int = (x, lo, hi) => Number.isInteger(x) && x >= lo && x <= hi;
  if (!int(P.upgradeWindow, 10, 100_000)) throw new Error('upgradeWindow must be 10-100,000 blocks');
  // over two thirds: once a feature is active, blocks need validators running it to commit
  if (!int(P.upgradeThreshold, 67, 100)) throw new Error('upgradeThreshold must be 67-100 percent');
  if (!int(P.upgradeDelay, 1, 10_000_000)) throw new Error('upgradeDelay must be at least 1 block');
  if (P.features !== undefined) {
    if (!Array.isArray(P.features)) throw new Error('features must be a list of names');
    const seen = new Set();
    for (const f of P.features) {
      if (!Object.prototype.hasOwnProperty.call(FEATURES, f))
        throw new Error(`this genesis switches on "${f}", which this release doesn't know: update Umbra`);
      if (seen.has(f)) throw new Error(`feature "${f}" listed twice`);
      seen.add(f);
    }
  }
}

/** Upgrade bookkeeping for a new chain: features the genesis switches on are active from block 0. */
function initial(P) {
  const u = { active: {}, pending: {}, counts: {}, foreign: {} };
  for (const f of P.features || []) u.active[f] = 0;
  return u;
}

const copy = (u) => ({
  active: { ...u.active },
  pending: { ...u.pending },
  counts: { ...u.counts },
  foreign: { ...(u.foreign || {}) },
});

/** The block's signal bits; anything that isn't a whole number below 2^31 counts as none (never a reason to refuse a block). */
const signalOf = (block) =>
  block && Number.isInteger(block.signal) && block.signal > 0 && block.signal < 2 ** BITS ? block.signal : 0;

/**
 * Start of block h: locked-in features whose time has come become active.
 * True if the active set changed (the state tree's "x:upgrades" leaf).
 */
function activateDue(u, h) {
  let changed = false;
  for (const name of Object.keys(u.pending)) {
    if (u.pending[name] <= h) {
      u.active[name] = u.pending[name];
      delete u.pending[name];
      changed = true;
    }
  }
  return changed;
}

/** End of a block: count its signal; at the end of a window, lock in what reached the threshold. */
function countBlock(u, block, P) {
  const sig = signalOf(block);
  if (sig) for (let b = 0; b < BITS; b++) if (sig & (1 << b)) u.counts[b] = (u.counts[b] || 0) + 1;
  const h = block.height;
  if (h % P.upgradeWindow !== 0) return;
  const need = Math.ceil((P.upgradeWindow * P.upgradeThreshold) / 100);
  for (const [b, n] of Object.entries(u.counts)) {
    if (n < need) continue;
    const name = BY_BIT.get(Number(b));
    if (name === undefined) {
      // a feature of a newer release: remembered so this node can say it needs updating
      if (u.foreign[b] === undefined) u.foreign[b] = h;
    } else if (u.active[name] === undefined && u.pending[name] === undefined) u.pending[name] = h + P.upgradeDelay;
  }
  u.counts = {};
}

/** Whether a feature's rules apply to a block at `height` (also right for the mempool's view of the next block). */
function isOn(u, name, height) {
  return u.active[name] !== undefined || (u.pending[name] !== undefined && u.pending[name] <= height);
}

/** The state tree leaf: active features and the height each switched on at; undefined while there are none. */
const leafOf = (u) => (Object.keys(u.active).length ? { ...u.active } : undefined);

const agreed = (u, name) => u.active[name] !== undefined || u.pending[name] !== undefined;
/**
 * The features this node votes for in the blocks it proposes: known ones not yet locked in,
 * minus those the operator left out. Experimental features are left out unless the operator
 * names them (`also`: a set of names). One that comes after another (`after`) is not voted
 * for until that other one has locked in; naming it is a vote for the other one until then.
 */
function votesFor(u, skip, also) {
  const asked = new Set(also || []);
  for (const name of asked) {
    // (a Set visits what is added to it on the way, so a chain of such features works too)
    const first = FEATURES[name].after;
    if (first && !agreed(u, name)) asked.add(first);
  }
  const out = new Set();
  for (const [name, f] of Object.entries(FEATURES)) {
    if (agreed(u, name) || (skip && skip.has(name))) continue;
    if (f.experimental && !f.voted && !asked.has(name)) continue;
    if (f.after && !agreed(u, f.after)) continue;
    out.add(name);
  }
  return out;
}
/** The same as the bits of a block's `signal`. */
function signalFor(u, skip, also) {
  let sig = 0;
  for (const name of votesFor(u, skip, also)) sig |= 1 << FEATURES[name].bit;
  return sig;
}

/** Features a new network starts with by default: everything that isn't experimental. */
const standardFeatures = () => Object.keys(FEATURES).filter((n) => !FEATURES[n].experimental);

/** Resolve operator input (names of experimental features to signal for) into a set. */
function alsoSet(names) {
  const list = (Array.isArray(names) ? names : String(names || '').split(','))
    .map((s) => String(s).trim())
    .filter(Boolean);
  for (const n of list)
    if (!Object.prototype.hasOwnProperty.call(FEATURES, n))
      throw new Error(`unknown feature "${n}" (known: ${Object.keys(FEATURES).join(', ')})`);
  return new Set(list);
}

/** Resolve operator input ("all", "none", or names) into the set of features NOT to signal. */
function skipSet(noSignal) {
  if (!noSignal) return new Set();
  const list = Array.isArray(noSignal) ? noSignal : String(noSignal).split(',');
  const names = list.map((s) => String(s).trim()).filter(Boolean);
  if (names.includes('all')) return new Set(Object.keys(FEATURES));
  for (const n of names)
    if (!Object.prototype.hasOwnProperty.call(FEATURES, n))
      throw new Error(`unknown feature "${n}" (known: ${Object.keys(FEATURES).join(', ')})`);
  return new Set(names);
}

/** Status of every feature, for the app, the API and the CLI. */
function status(u, height, P, skip, also) {
  const W = P.upgradeWindow;
  const windowStart = Math.floor(height / W) * W + 1;
  const seen = height - windowStart + 1; // blocks of the current window so far
  const need = Math.ceil((W * P.upgradeThreshold) / 100);
  const votes = votesFor(u, skip, also);
  const features = Object.entries(FEATURES).map(([name, f]) => {
    const o = { name, bit: f.bit, title: f.title, about: f.about, experimental: !!f.experimental };
    if (u.active[name] !== undefined) return { ...o, state: 'active', since: u.active[name] };
    if (u.pending[name] !== undefined)
      return { ...o, state: 'locked-in', activatesAt: u.pending[name], blocksLeft: u.pending[name] - height };
    return {
      ...o,
      state: 'signaling',
      window: { from: windowStart, to: windowStart + W - 1, seen, signaled: u.counts[f.bit] || 0, needed: need },
      thisNodeSignals: votes.has(name),
      // voted for (by default or asked to), and waiting for the one that has to come first
      ...(f.after &&
      !agreed(u, f.after) &&
      (!f.experimental || f.voted || (also && also.has(name))) &&
      !(skip && skip.has(name))
        ? { waitsFor: f.after }
        : {}),
    };
  });
  const foreign = Object.entries(u.foreign || {}).map(([bit, at]) => ({
    bit: Number(bit),
    lockedInAt: at,
    activatesAround: at + P.upgradeDelay,
  }));
  return { window: W, thresholdPercent: P.upgradeThreshold, delay: P.upgradeDelay, features, unknownLockedIn: foreign };
}

/**
 * Rebuild the bookkeeping from block headers, for a state saved by a release that had none
 * (0.5.0 and older). Such a release stops at the first activation, so nothing it saved can
 * be past one: only lock-ins from windows that ended less than upgradeDelay blocks ago, and
 * the current window's count, can be missing. headerAt(h) returns the stored header.
 */
function rebuild(P, height, headerAt) {
  const u = initial(P);
  const W = P.upgradeWindow;
  const firstEnd = Math.max(W, (Math.floor((height - P.upgradeDelay) / W) + 1) * W); // earliest window end that matters
  const from = Math.max(1, Math.min(firstEnd - W + 1, Math.floor(height / W) * W + 1));
  for (let h = from; h <= height; h++) {
    const b = headerAt(h);
    if (!b) throw new Error(`block ${h} missing while rebuilding upgrade signals`);
    activateDue(u, h);
    countBlock(u, { height: h, signal: b.signal }, P);
  }
  return u;
}

module.exports = {
  FEATURES,
  DEFAULTS,
  checkParams,
  initial,
  copy,
  signalOf,
  activateDue,
  countBlock,
  isOn,
  leafOf,
  signalFor,
  standardFeatures,
  alsoSet,
  skipSet,
  status,
  rebuild,
};
