#!/usr/bin/env node
'use strict';
/*
 * Create a wallet / validator key - ideally on an offline computer.
 *
 *   node scripts/keygen.js --out ./founder-key
 *
 * Writes:
 *   <out>/founder.keystore.json  the ML-DSA + ML-KEM secret keys, encrypted with your
 *                                passphrase (scrypt + AES-256-GCM). Copy this into a
 *                                node's data folder to run with this wallet.
 *   <out>/public.json            address and public keys only. Send THIS file to
 *                                whoever builds the genesis. It contains no secrets.
 */
const fs = require('fs');
const path = require('path');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const { args, passphrase, die } = require('./lib/cli');

(async () => {
  const a = args();
  if (!a.out) die('usage: node scripts/keygen.js --out <folder>');
  await C.init();
  const out = path.resolve(a.out);
  const ks = new Keystore(out);
  if (ks.exists()) die(`${ks.file} already exists - refusing to overwrite a key`);
  const pass = await passphrase(a, 'Choose a passphrase (10+ characters): ', true);
  const kp = ks.create(pass);
  const rec = JSON.parse(fs.readFileSync(ks.file, 'utf8'));
  const pub = {
    address: kp.address,
    pubKey: rec.publicKey,
    kemPub: rec.kemPublicKey,
    alg: rec.alg,
    kemAlg: rec.kemAlg,
    created: rec.created,
  };
  fs.writeFileSync(path.join(out, 'public.json'), JSON.stringify(pub, null, 2));
  console.log(`\nAddress:   ${kp.address}`);
  console.log(`Keystore:  ${ks.file}   (secret - back it up, never share it)`);
  console.log(`Public:    ${path.join(out, 'public.json')}   (safe to share for the genesis)`);
})().catch((e) => die(e.message));
