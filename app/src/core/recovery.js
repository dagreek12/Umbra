'use strict';
/**
 * Network recovery points: a fixed block of a fixed chain after which the network could
 * not go on by its own rules, and what happens there instead.
 *
 * umbra-5 stopped when downtime jailing took 4 of its 7 bootstrap validators out of the
 * validator set at once (they had been signing, but their precommits came after the commit
 * was cut: see consensus/tendermint.js, _latePrecommit), and the validators left could not
 * make 2/3 between them. No block could be made, so no unjail transaction could be
 * included either.
 *
 * At a recovery point (its height and that block's hash, nothing else matches):
 *   - the validators that sign the next block are worked out with nobody jailed, and the
 *     proposer turns run over all of them (core/state.js validators(), core/chain.js
 *     selectProposer);
 *   - the next block clears every jail and this window's missed-block counts, and starts
 *     the proposer turns over the whole set (core/chain.js _beginBlock);
 *   - from then on, one window's downtime jailing never takes a third of the signing stake
 *     out at once (core/chain.js, the liveness check).
 * Nobody's coins move: penalties already taken stay taken, and no history changes.
 *
 * Every node must run this release before the next block can be made; a light wallet
 * follows the next block only if it has it too (light/client.js).
 */
const POINTS = [
  // umbra-5 stopped after block 59587 (2026-12-21). Pinned by height (hash: null): only that
  // chain, only that block.
  { chainId: 'umbra-5', height: 59587, hash: null },
];

/** The recovery point for the state after this block of this chain, or null. */
function pointAt(chainId, height, hash) {
  for (const p of POINTS)
    if (p.chainId === chainId && p.height === height && (p.hash === null || p.hash === hash)) return p;
  return null;
}
/** Whether a recovery has happened on this chain before this height (the jailing limit applies). */
function recoveredBefore(chainId, height) {
  return POINTS.some((p) => p.chainId === chainId && height > p.height + 1);
}
/** Whether this block is the one right after a recovery point (it clears the jails). */
function isRecoveryBlock(chainId, height, prevHash) {
  return !!pointAt(chainId, height - 1, prevHash);
}

module.exports = { POINTS, pointAt, recoveredBefore, isRecoveryBlock };
