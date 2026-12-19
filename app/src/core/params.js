// @ts-check
'use strict';
/**
 * Fixed protocol numbers and the defaults a genesis may override. Changing any of these
 * for a running network changes its rules.
 */
const DECIMALS = 1_000_000; // 1 UMB = 1,000,000 micro-UMB (integers stay < 2^53)
const UMB = (n) => Math.round(n * DECIMALS);

const PARAMS = Object.freeze({
  TOTAL_SUPPLY: UMB(1_000_000_000),
  FOUNDER_ALLOCATION: UMB(100_000_000),
  BOOTSTRAP_TOTAL: UMB(40_000_000),
  BLOCK_REWARD: UMB(2),
  MIN_FEE: UMB(0.001),
  MIN_VALIDATOR_STAKE: UMB(100_000),
  MIN_WEBHOST_STAKE: UMB(100_000),
  MIN_WEBHOST_STAKE_LOW: UMB(10_000), // once "webhost-stake-10k" is on (core/upgrades.js)
  MIN_WEBHOST_STAKE_2K: UMB(2_000), // once "webhost-stake-2k" is on
  UNBONDING_BLOCKS: 30, // before the "unstake-wait" rule: see unbondingBlocks below
  MAX_UNSTAKES_WAITING: 8, // unstakes of one address that can wait at the same time (unstake-wait)
  MAX_HOSTS_PER_CUSTOMER: 64, // webhosts one customer can count for in one pay period (pay-leaves)
  PAY_CLEAR_PER_BLOCK: 512, // customers of a paid-out period whose entries a block clears (pay-leaves)
  MAX_TXS_PER_BLOCK: 25_000, // block weight: a batch payment counts once per recipient
  MAX_BATCH_OUTPUTS: 500, // recipients in one batch payment (multi_transfer)
  BATCH_OUTPUTS_PER_FEE: 4, // a batch pays at least MIN_FEE per 4 recipients
  FEE_BYTES: 8192, // with "fee-by-size": MIN_FEE for every started 8 KB of block room (txBytes)
  MAX_SITES: 5000,
  MAX_TX_DATA_BYTES: 1024,
  MAX_MEMPOOL: 50_000,
  MAX_PENDING_PER_SENDER: 256, // waiting transactions per sender (a busy account can still reach ~64 tx/s)
  SLASH_PERCENT: 5,
  EVIDENCE_MAX_AGE: 10_000, // before the "unstake-wait" rule: see unbondingBlocks below
  MAX_CLOCK_DRIFT_MS: 15_000,
});

/** Network rules a genesis may override in genesis.params. */
const DEFAULT_LIVENESS = Object.freeze({
  livenessWindow: 100, // blocks per review window
  minSignedPercent: 50, // must sign at least this share of blocks in a window
  downtimeSlashBps: 10, // 0.10% of stake when jailed for downtime
  jailBlocks: 600, // blocks before an unjail tx is accepted
  // block reward split: the rest of each reward goes to the webhost pool for that epoch
  stakingRewardPercent: 60,
  serviceEpoch: 900, // blocks per webhost payout period (1 hour at 4 s blocks)
  serviceGrace: 90, // blocks after an epoch ends during which its receipts are still accepted
  receiptMinBalanceUmb: 100, // a customer wallet must hold this much (liquid + staked) for its receipts to count
  maxReceiptsPerClaim: 20,
  // With the "unstake-wait" rule: blocks that coins taken out of a stake wait before they
  // are released. Proof that a validator signed twice is accepted for one block less, so
  // that a penalty always finds the coins that stood behind the signature. 21 days at one
  // block every 4 seconds (light wallets then trust what they know for 14 days); a network
  // with another block time sets its own number.
  unbondingBlocks: 453_600,
});
const DEFAULT_PARAMS = DEFAULT_LIVENESS;
// Measured in binary transaction size: about 9,900 transfers, ~2,475/s at one block every
// 4 s, ~8 MB/s per validator. (Consensus rule: every validator must run the same limit.)
const MAX_BLOCK_TX_BYTES = 80 * 1024 * 1024;

module.exports = { DECIMALS, UMB, PARAMS, DEFAULT_LIVENESS, DEFAULT_PARAMS, MAX_BLOCK_TX_BYTES };
