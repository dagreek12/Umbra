#!/usr/bin/env node
'use strict';
/*
 * Genesis ceremony: build genesis.json from the operators' public key files.
 *
 *   node scripts/make-genesis.js --config ceremony.json --out genesis.json
 *
 * ceremony.json (see deploy/mainnet/ceremony.mainnet.json and deploy/testnet/ceremony.testnet.json):
 * {
 *   "chainId": "umbra-testnet-1",
 *   "startTime": "2027-01-15T17:00:00Z",          // optional; defaults to now
 *   "founder": "keys/founder/public.json",
 *   "validators": [
 *     { "public": "keys/validator-1/public.json", "webhost": "seed1.example.org:7447" },
 *     { "public": "keys/alice/public.json",   "stakeUmb": 10000000 },
 *     ...
 *   ],
 *   "sites": ["https://www.wikipedia.org", ...],  // optional; defaults to the built-in list
 *   "founderLock": { "amountUmb": 60000000, "vestingBlocks": 7884000 },  // optional linear vesting
 *   "params": { "livenessWindow": 100, "minSignedPercent": 50, "downtimeSlashBps": 10, "jailBlocks": 600 }  // optional
 *   "params.features": network upgrades on from block 0. A new network gets every upgrade this
 *                      release knows that is not experimental (see core/upgrades.js) unless
 *                      the ceremony lists its own (an empty list: all of them by signalling
 *                      later). Experimental upgrades (shielded: private payments) are never
 *                      on by default: a ceremony that wants one lists it here by name
 *   "params.unbondingBlocks": blocks that coins taken out of a stake wait before they are
 *                      released (and, less one, for how long proof of a double signature is
 *                      taken). 453,600 unless set: 21 days at one block every 4 seconds. A
 *                      network with another block time sets the number that makes 21 days
 *   "params.minValidatorStakeUmb": the stake that makes a validator, 2,000 UMB unless set
 *   "params.maxValidators": how many validators sign blocks at most, those with the largest
 *                      stakes: 100 unless set (4 to 1,000)
 * }
 * Validator stakes must add up to 40,000,000 UMB; leave stakeUmb out to split equally.
 * Everyone then runs from the identical genesis.json - compare the printed hash.
 */
const fs = require('fs');
const path = require('path');
const C = require('../src/core/crypto');
const { Chain, DECIMALS, PARAMS, MAX_BLOCK_TX_BYTES, DEFAULT_PARAMS } = require('../src/core/chain');
const { hoursOf, aboutHours } = require('../src/core/amount');
const { PER_BLOCK } = require('../src/core/shielded');
const { DEFAULT_SITES } = require('../src/core/engine');
const { args, die } = require('./lib/cli');

const UMB_ = (n) => Math.round(n * DECIMALS);
/** The ceremony's params, with minValidatorStakeUmb (in UMB, easier to write) turned into minValidatorStake. */
const paramsOf = (p) => {
  const out = { ...p };
  if (out.minValidatorStakeUmb !== undefined) {
    if (!(Number(out.minValidatorStakeUmb) >= 1)) die('minValidatorStakeUmb must be at least 1 UMB');
    out.minValidatorStake = UMB_(Number(out.minValidatorStakeUmb));
    delete out.minValidatorStakeUmb;
  }
  return out;
};

(async () => {
  const a = args();
  if (!a.config || !a.out) die('usage: node scripts/make-genesis.js --config ceremony.json --out genesis.json');
  await C.init();
  const cfgDir = path.dirname(path.resolve(a.config));
  if (!fs.existsSync(path.resolve(a.config)))
    die(`${a.config} does not exist (copy deploy/mainnet/ceremony.mainnet.json to start one)`);
  let cfg;
  try {
    cfg = JSON.parse(fs.readFileSync(a.config, 'utf8'));
  } catch (e) {
    die(`${a.config} is not valid JSON: ${e.message}`);
  }
  // a public key file: its absence is the usual first error, so say what to do about it
  const load = (p, who) => {
    if (typeof p !== 'string' || !p) die(`${who} needs the path of a public.json`);
    const f = path.resolve(cfgDir, p);
    if (!fs.existsSync(f))
      die(
        `${who}: ${p} does not exist. Make it with "node scripts/keygen.js --out ${path.dirname(p)}" on the machine that will keep the key (the offline one for the founder, each validator's own server for a validator), and copy only public.json here`,
      );
    let pub;
    try {
      pub = JSON.parse(fs.readFileSync(f, 'utf8'));
    } catch (e) {
      die(`${p} is not valid JSON: ${e.message}`);
    }
    if (!pub || typeof pub.pubKey !== 'string' || typeof pub.address !== 'string')
      die(`${p} is not a public.json from scripts/keygen.js (it needs an address and a pubKey)`);
    if (C.addressFromPub(C.fromHex(pub.pubKey)) !== pub.address) die(`${p}: address does not match its public key`);
    if (pub.encrypted || pub.kdf || pub.ciphertext)
      die(`${p} looks like a keystore, not a public.json: never copy a keystore off its machine`);
    return pub;
  };
  if (!/^[a-z0-9-]{3,40}$/.test(cfg.chainId || '')) die('chainId must be 3-40 lowercase letters, digits or dashes');
  const founder = load(cfg.founder, 'founder');
  if (!Array.isArray(cfg.validators) || !cfg.validators.length) die('list at least one validator');
  const seen = new Set();
  const bootstrap = cfg.validators.map((v, i) => {
    const pub = load(v && v.public, `validator ${i + 1}`);
    if (seen.has(pub.address)) die(`validator ${pub.address} listed twice`);
    seen.add(pub.address);
    return {
      address: pub.address,
      pubKey: pub.pubKey,
      stake: v.stakeUmb ? Math.round(v.stakeUmb * DECIMALS) : undefined,
      webhost: v.webhost ? { endpoint: String(v.webhost), kemPub: pub.kemPub } : undefined,
    };
  });
  if (bootstrap.some((b) => b.address === founder.address))
    console.log(
      "warning: the founder is also a validator. A validator's key must be on a running server, and the founder key should stay offline: on mainnet, list other keys as validators.",
    );
  const given = bootstrap.filter((b) => b.stake);
  if (given.length && given.length !== bootstrap.length) die('give stakeUmb for every validator or for none');
  if (given.length && given.reduce((t, b) => t + b.stake, 0) !== PARAMS.BOOTSTRAP_TOTAL)
    die('validator stakes must total exactly 40,000,000 UMB');
  const genesis = Chain.buildGenesis({
    chainId: cfg.chainId,
    timestamp: cfg.startTime ? Date.parse(cfg.startTime) : Date.now(),
    founder: founder.address,
    founderPubKey: founder.pubKey,
    bootstrap,
    sites: cfg.sites || DEFAULT_SITES,
    // block capacity is written into genesis, so the network keeps it whatever a later
    // version's defaults are (the ceremony's params can still set it)
    params: {
      maxBlockTxBytes: MAX_BLOCK_TX_BYTES,
      maxTxsPerBlock: PARAMS.MAX_TXS_PER_BLOCK,
      maxShieldedPerBlock: PER_BLOCK, // room for private payments, should the network switch them on
      // a new network starts with every upgrade on, except experimental ones
      features: require('../src/core/upgrades').standardFeatures(),
      // how long unstaked coins wait is written in too (21 days at one block every 4 seconds)
      unbondingBlocks: DEFAULT_PARAMS.unbondingBlocks,
      // the state tree has a million buckets (2^20): 65,536, what a genesis that names no
      // number gets, hold 300 leaves each with ten million accounts, and every new account
      // and every proof that an address is unused then costs a bucket of that size
      stateTree: 2,
      stateTreeBits: 20,
      // the stake that makes a validator, and how many sign blocks at most (the largest
      // stakes): 2,000 UMB and 100 from 1.2.0. The limit keeps a low stake from letting one
      // holder run hundreds of validators.
      minValidatorStake: UMB_(2000),
      maxValidators: 100,
      ...paramsOf(cfg.params || {}),
    },
    founderLock: cfg.founderLock
      ? {
          amount: Math.round(cfg.founderLock.amountUmb * DECIMALS),
          endHeight: Math.round(cfg.founderLock.vestingBlocks),
        }
      : undefined,
  });
  new Chain(genesis); // full validation
  const small = genesis.bootstrap.filter(
    (b) => b.stake < (genesis.params.minValidatorStake ?? PARAMS.MIN_VALIDATOR_STAKE),
  );
  if (small.length)
    die(`${small.length} validator(s) would start with less than the validator stake, so they would not sign blocks`);
  fs.writeFileSync(a.out, JSON.stringify(genesis, null, 2));
  console.log(`Wrote ${a.out}`);
  console.log(`chainId:      ${genesis.chainId}`);
  console.log(`founder:      ${genesis.founder}  (100,000,000 UMB)`);
  console.log(
    `validators:   ${genesis.bootstrap.length}  (${genesis.bootstrap.map((b) => (b.stake / DECIMALS).toLocaleString('en-US')).join(', ')} UMB)`,
  );
  if (genesis.founderLock)
    console.log(
      `founder lock: ${(genesis.founderLock.amount / DECIMALS).toLocaleString('en-US')} UMB vesting linearly over ${genesis.founderLock.endHeight.toLocaleString('en-US')} blocks`,
    );
  console.log(
    `upgrades on from block 0: ${(genesis.params.features || []).join(', ') || 'none (they switch on by validator signalling)'}`,
  );
  console.log(
    `block limits: ${genesis.params.maxTxsPerBlock.toLocaleString('en-US')} payments, ${(genesis.params.maxBlockTxBytes / 1048576).toLocaleString('en-US')} MB of transactions, ${genesis.params.maxShieldedPerBlock} private payments (if they are switched on)`,
  );
  console.log(
    `validators:   ${(genesis.params.minValidatorStake / DECIMALS).toLocaleString('en-US')} UMB staked makes a validator; ${genesis.params.maxValidators ? `the ${genesis.params.maxValidators} largest stakes sign blocks` : 'no limit on how many'}`,
  );
  console.log(
    `unstaking:    coins wait ${genesis.params.unbondingBlocks.toLocaleString('en-US')} blocks (${aboutHours(hoursOf(genesis.params.unbondingBlocks, 4000))} at one block every 4 seconds)${(genesis.params.features || []).includes('unstake-wait') ? '' : ' once the validators switch "unstake-wait" on; 30 blocks until then'}`,
  );
  console.log(
    `state tree:   ${(2 ** (genesis.params.stateTreeBits || 16)).toLocaleString('en-US')} buckets (stateTreeBits ${genesis.params.stateTreeBits || 16})`,
  );
  console.log(`genesis hash: ${genesis.hash}`);
  console.log('\nEvery operator must see this same hash before starting their node.');
})().catch((e) => die(e.message));
