#!/usr/bin/env node
'use strict';
/*
 * Check a genesis.json before starting a node on it. Every operator runs this.
 *
 *   node scripts/verify-genesis.js genesis.json [--expect <hash>] [--mainnet]
 *
 * It rebuilds the genesis state from scratch and checks the hash, the supply and
 * the allocation, then prints a summary to compare with the published one.
 * --mainnet adds launch checks: enough independent validators, nobody holding
 * a third of the stake, a start time in the future, no test chain id.
 */
const fs = require('fs');
const C = require('../src/core/crypto');
const { Chain, DECIMALS, PARAMS, DEFAULT_LIVENESS, RESERVE_ADDRESS } = require('../src/core/chain');
const { hoursOf, aboutHours } = require('../src/core/amount');
const { args, die } = require('./lib/cli');

(async () => {
  const a = args();
  const file = a._[0];
  if (!file) die('usage: node scripts/verify-genesis.js genesis.json [--expect <hash>] [--mainnet]');
  await C.init();
  if (!C.provider().quantumSafe && process.env.UMBRA_TEST_CRYPTO !== '1')
    die('post-quantum crypto not loaded; run npm install');
  const g = JSON.parse(fs.readFileSync(file, 'utf8'));
  const problems = [];
  const warn = [];
  let chain;
  try {
    chain = new Chain(g);
  } catch (e) {
    die(`INVALID genesis: ${e.message}`);
  }
  const s = chain.state;
  const umb = (x) => (x / DECIMALS).toLocaleString('en-US');
  if (a.expect && a.expect !== g.hash) problems.push(`hash ${g.hash} does not match the expected ${a.expect}`);
  if (s.totalSupply() !== PARAMS.TOTAL_SUPPLY) problems.push('total supply is not 1,000,000,000 UMB');
  if (s.bal(g.founder) !== PARAMS.FOUNDER_ALLOCATION) problems.push('founder allocation is not 100,000,000 UMB');
  const P0 = { ...DEFAULT_LIVENESS, ...(g.params || {}) };
  const vals = s.validators();
  const total = vals.reduce((t, [, x]) => t + x, 0);
  const biggest = Math.max(...vals.map(([, x]) => x));
  if (!(P0.stakingRewardPercent >= 0 && P0.stakingRewardPercent <= 100))
    problems.push('stakingRewardPercent must be 0-100');
  if (a.mainnet) {
    if (/test|dev|preview/i.test(g.chainId)) problems.push(`chain id "${g.chainId}" looks like a test network`);
    if (vals.length < 4) problems.push(`only ${vals.length} validators; mainnet needs at least 4 (7+ recommended)`);
    else if (vals.length < 7) warn.push(`${vals.length} validators; 7 or more independent operators is safer`);
    if (biggest * 3 >= total)
      problems.push('one validator holds a third or more of the stake and could halt the chain alone');
    if (g.timestamp <= Date.now())
      warn.push('start time is in the past; operators should start nodes as soon as possible');
    if (!g.founderLock)
      warn.push('no founder vesting lock; consider locking part of the founder allocation (see MAINNET.md)');
    if (!g.founderPubKey) problems.push('founderPubKey missing');
  }
  // rules that are on from the first block. One of them matters for every network: without
  // "proposer-rotation" the proposer is drawn from the previous block's hash, which that
  // block's proposer can steer (LAUNCH.md, "Network rules that changed")
  const on = (g.params && g.params.features) || [];
  if (!on.includes('proposer-rotation')) {
    const why =
      'proposer-rotation is not switched on: a validator could make itself the proposer of every block. Make the genesis again with this release (make-genesis.js switches it on)';
    if (a.mainnet) problems.push(why);
    else warn.push(why);
  }
  if (!on.includes('strict-blocks'))
    warn.push(
      'strict-blocks is not switched on: a proposer could add data to its blocks that no rule reads and every node stores. Make the genesis again with this release',
    );
  if (!on.includes('key-leaves'))
    warn.push(
      "key-leaves is not switched on: every account's leaf in the state tree carries its 4 KB public key, which costs validators most of a full block's state root and light wallets three quarters of every balance check. Make the genesis again with this release",
    );
  if (!on.includes('pay-leaves'))
    warn.push(
      'pay-leaves is not switched on: the webhost pay ledger is one leaf of the state tree that every node reads and hashes again for every block (a second of work per block with 10,000 customers connected for an hour), and a webhost can have one customer counted block after block for a fee that does not grow. Make the genesis again with this release',
    );
  if (!on.includes('fee-by-size'))
    warn.push(
      'fee-by-size is not switched on: a transaction pays the least fee whatever its size, so a claim of 200 KB costs what a payment of 3 KB costs. Make the genesis again with this release (make-genesis.js switches it on)',
    );
  const treeBits = (g.params && g.params.stateTreeBits) || 16;
  if ((g.params || {}).stateTree === 2 && treeBits < 20)
    warn.push(
      `the state tree has ${(2 ** treeBits).toLocaleString('en-US')} buckets (stateTreeBits ${treeBits}): enough for a few million accounts, after which every new account and every proof that an address is unused costs more and more. A genesis made with this release has 1,048,576 (stateTreeBits 20); the number cannot be changed on a running network`,
    );
  if (on.includes('shielded'))
    warn.push(
      'private payments (shielded) are on from the first block: they are experimental and have not been audited',
    );
  if (on.includes('shielded') && !on.includes('faster-proofs'))
    warn.push(
      'private payments are on without faster-proofs: their proofs take 1.3 to 2 times as long to check, so a block holds fewer. Make the genesis again with this release',
    );
  const minStake = (g.params || {}).minValidatorStake ?? PARAMS.MIN_VALIDATOR_STAKE;
  const maxVals = (g.params || {}).maxValidators || 0;
  if (!maxVals && minStake < PARAMS.MIN_VALIDATOR_STAKE)
    (a.mainnet ? problems : warn).push(
      `the validator stake is ${umb(minStake)} UMB with no limit on how many validators sign: one holder could split coins into hundreds of validators, each voting every round and signing every block. Set maxValidators (make-genesis.js writes 100)`,
    );
  if (g.bootstrap.some((b) => b.address === g.founder))
    (a.mainnet ? problems : warn).push(
      "the founder is also a validator: a validator's key must be on a running server, and the founder key should stay offline. List other keys as validators",
    );
  const P = { ...DEFAULT_LIVENESS, ...(g.params || {}) };
  // the penalty for signing two blocks only bites if the coins are still there when proof of
  // it reaches a block: without "unstake-wait" they are back after 30 blocks (two minutes)
  if (!on.includes('unstake-wait')) {
    const why =
      'unstake-wait is not switched on: a validator could sign two blocks, unstake, and have its coins back two minutes later, before the penalty can reach them. Make the genesis again with this release (make-genesis.js switches it on)';
    if (a.mainnet) problems.push(why);
    else warn.push(why);
  } else if (a.mainnet && P.unbondingBlocks < DEFAULT_LIVENESS.unbondingBlocks)
    warn.push(
      `unstaked coins wait ${P.unbondingBlocks.toLocaleString('en-US')} blocks: ${aboutHours(hoursOf(P.unbondingBlocks, 4000))} at one block every 4 seconds, less than the 21 days (${DEFAULT_LIVENESS.unbondingBlocks.toLocaleString('en-US')} blocks) a network gets by default`,
    );
  console.log(`chain id      ${g.chainId}`);
  console.log(`genesis hash  ${g.hash}`);
  console.log(`start time    ${new Date(g.timestamp).toISOString()}`);
  console.log(
    `founder       ${g.founder}  ${umb(s.bal(g.founder))} UMB${g.founderLock ? `  (${umb(g.founderLock.amount)} vesting over ${g.founderLock.endHeight.toLocaleString('en-US')} blocks)` : ''}`,
  );
  console.log(`reserve       ${umb(s.bal(RESERVE_ADDRESS))} UMB`);
  console.log(
    `validators    ${vals.length}, ${umb(total)} UMB staked; ${umb(minStake)} UMB makes a validator, ${maxVals ? `the ${maxVals} largest stakes sign blocks` : 'no limit on how many'}`,
  );
  for (const [addr, st] of vals)
    console.log(
      `  ${addr}  ${umb(st).padStart(12)} UMB  ${((100 * st) / total).toFixed(1).padStart(5)}%${s.webhosts.has(addr) ? '  webhost ' + s.webhosts.get(addr).endpoint : ''}`,
    );
  console.log(
    `rewards       ${PARAMS.BLOCK_REWARD / DECIMALS} UMB per block: ${P.stakingRewardPercent}% to the validator, ${100 - P.stakingRewardPercent}% to the webhost pool, paid every ${P.serviceEpoch} blocks by customer receipts (wallets with ${P.receiptMinBalanceUmb}+ UMB)`,
  );
  console.log(
    `downtime      sign ${P.minSignedPercent}% of each ${P.livenessWindow} blocks, else -${(P.downtimeSlashBps / 100).toFixed(2)}% and ${P.jailBlocks} blocks jailed`,
  );
  console.log(
    on.includes('unstake-wait')
      ? `unstaking     coins wait ${P.unbondingBlocks.toLocaleString('en-US')} blocks (${aboutHours(hoursOf(P.unbondingBlocks, 4000))} at one block every 4 seconds); signing two blocks costs ${PARAMS.SLASH_PERCENT}% of the stake behind it, coins that are waiting included`
      : `unstaking     coins wait ${PARAMS.UNBONDING_BLOCKS} blocks; ${P.unbondingBlocks.toLocaleString('en-US')} once the validators switch "unstake-wait" on`,
  );
  console.log(
    `block limits  ${chain.maxTxsPerBlock.toLocaleString('en-US')} payments, ${(chain.maxBlockTxBytes / 1048576).toLocaleString('en-US')} MB of transactions, ${chain.maxShieldedPerBlock} private payments (if they are switched on)`,
  );
  console.log(
    `state tree    ${(g.params || {}).stateTree === 2 ? `${(2 ** treeBits).toLocaleString('en-US')} buckets` : 'the first kind (every account hashed again for every block)'}`,
  );
  console.log(`rules on      ${on.length ? on.join(', ') : 'none beyond the first release'}`);
  console.log(`sites         ${g.sites.length} decoy sites`);
  for (const w of warn) console.log(`WARNING  ${w}`);
  if (problems.length) {
    for (const p of problems) console.log(`PROBLEM  ${p}`);
    process.exit(2);
  }
  console.log('\nOK: genesis is valid' + (a.mainnet ? ' and passes the mainnet launch checks' : ''));
})().catch((e) => die(e.message));
