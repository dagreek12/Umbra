#!/usr/bin/env node
'use strict';
/*
 * Genesis ceremony: build genesis.json from the operators' public key files.
 *
 *   node scripts/make-genesis.js --config ceremony.json --out genesis.json
 *
 * ceremony.json (see deploy/ceremony.example.json):
 * {
 *   "chainId": "umbra-testnet-1",
 *   "startTime": "2027-01-15T17:00:00Z",          // optional; defaults to now
 *   "founder": "keys/founder/public.json",
 *   "validators": [
 *     { "public": "keys/founder/public.json", "webhost": "seed1.example.org:7447" },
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
 * }
 * Validator stakes must add up to 40,000,000 UMB; leave stakeUmb out to split equally.
 * Everyone then runs from the identical genesis.json - compare the printed hash.
 */
const fs = require('fs');
const path = require('path');
const C = require('../src/core/crypto');
const { Chain, DECIMALS, PARAMS, MAX_BLOCK_TX_BYTES, DEFAULT_PARAMS } = require('../src/core/chain');
const { hoursOf } = require('../src/core/amount');
const { PER_BLOCK } = require('../src/core/shielded');
const { DEFAULT_SITES } = require('../src/core/engine');
const { args, die } = require('./lib/cli');

(async () => {
  const a = args();
  if (!a.config || !a.out) die('usage: node scripts/make-genesis.js --config ceremony.json --out genesis.json');
  await C.init();
  const cfgDir = path.dirname(path.resolve(a.config));
  const cfg = JSON.parse(fs.readFileSync(a.config, 'utf8'));
  const load = (p) => {
    const pub = JSON.parse(fs.readFileSync(path.resolve(cfgDir, p), 'utf8'));
    if (C.addressFromPub(C.fromHex(pub.pubKey)) !== pub.address) die(`${p}: address does not match its public key`);
    return pub;
  };
  if (!/^[a-z0-9-]{3,40}$/.test(cfg.chainId || '')) die('chainId must be 3-40 lowercase letters, digits or dashes');
  const founder = load(cfg.founder);
  if (!Array.isArray(cfg.validators) || !cfg.validators.length) die('list at least one validator');
  const seen = new Set();
  const bootstrap = cfg.validators.map((v) => {
    const pub = load(v.public);
    if (seen.has(pub.address)) die(`validator ${pub.address} listed twice`);
    seen.add(pub.address);
    return {
      address: pub.address,
      pubKey: pub.pubKey,
      stake: v.stakeUmb ? Math.round(v.stakeUmb * DECIMALS) : undefined,
      webhost: v.webhost ? { endpoint: String(v.webhost), kemPub: pub.kemPub } : undefined,
    };
  });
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
      ...(cfg.params || {}),
    },
    founderLock: cfg.founderLock
      ? {
          amount: Math.round(cfg.founderLock.amountUmb * DECIMALS),
          endHeight: Math.round(cfg.founderLock.vestingBlocks),
        }
      : undefined,
  });
  new Chain(genesis); // full validation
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
    `unstaking:    coins wait ${genesis.params.unbondingBlocks.toLocaleString('en-US')} blocks (${hoursOf(genesis.params.unbondingBlocks, 4000)} hours at one block every 4 seconds)${(genesis.params.features || []).includes('unstake-wait') ? '' : ' once the validators switch "unstake-wait" on; 30 blocks until then'}`,
  );
  console.log(
    `state tree:   ${(2 ** (genesis.params.stateTreeBits || 16)).toLocaleString('en-US')} buckets (stateTreeBits ${genesis.params.stateTreeBits || 16})`,
  );
  console.log(`genesis hash: ${genesis.hash}`);
  console.log('\nEvery operator must see this same hash before starting their node.');
})().catch((e) => die(e.message));
