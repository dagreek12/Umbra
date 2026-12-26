#!/usr/bin/env node
'use strict';
/*
 * A second wallet behind another passphrase (src/app/hidden-wallet.js).
 *
 *   node scripts/hiddentest.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const { Chain } = require('../src/core/chain');
const { LightEngine } = require('../src/light/engine');
const { writeBackup, readBackup } = require('../src/core/backup');
const { Vault, ensureSpare, hideWallet, FILE, SIZE } = require('../src/app/hidden-wallet');

const REAL = 'the-real-passphrase';
const SHOW = 'one-for-showing';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-hidden-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
/** Every byte on the disk below this folder. */
const all = (dir) => {
  const out = [];
  for (const f of fs.readdirSync(dir, { recursive: true, withFileTypes: true }))
    if (f.isFile()) out.push(fs.readFileSync(path.join(f.parentPath, f.name)));
  return Buffer.concat(out);
};

(async () => {
  await C.init();
  const op = new Keystore(path.join(root, 'op'));
  const kp = op.create(REAL);
  const rec = JSON.parse(fs.readFileSync(op.file, 'utf8'));
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-hidden-test',
    timestamp: Date.now(),
    founder: kp.address,
    founderPubKey: rec.publicKey,
    bootstrap: [
      { address: kp.address, pubKey: rec.publicKey, webhost: { endpoint: '127.0.0.1:9', kemPub: rec.kemPublicKey } },
    ],
    sites: ['https://www.wikipedia.org'],
  });
  const dir = path.join(root, 'wallet');
  const mk = (d) =>
    new LightEngine(d, { network: { genesis, seeds: ['127.0.0.1:9'], cover: 'off' }, autostart: false });
  const real = { ...fs };

  // an ordinary wallet, with a contact
  let e = mk(dir);
  await e.init();
  await e.setup(REAL);
  const mine = e.wallet.address;
  e.saveContact({ name: 'Zebediah Quill', address: 'umb1' + 'ab'.repeat(20) });
  const words = e.recoveryPhrase({ password: REAL });
  e.stop();
  const spare = ensureSpare(dir);
  assert.equal(fs.statSync(spare).size, SIZE);
  const random = fs.readFileSync(spare);
  assert.equal(Vault.open(spare, REAL), null, 'everyone has the file');
  ensureSpare(dir);
  assert.ok(fs.readFileSync(spare).equals(random), 'and it stays as it is');

  // refused before anything changes
  for (const o of [
    { passphrase: 'wrong-passphrase', show: SHOW },
    { passphrase: REAL, show: REAL },
    { passphrase: REAL, show: 'short' },
  ]) {
    assert.throws(() => hideWallet({ dir, ...o, Keystore }));
    assert.equal(new Keystore(dir).publicInfo().address, mine);
  }
  const { address: shown } = hideWallet({ dir, passphrase: REAL, show: SHOW, Keystore });
  assert.ok(shown !== mine && new Keystore(dir).publicInfo().address === shown);
  assert.deepEqual(fs.readdirSync(dir).sort(), ['founder.keystore.json', FILE]);
  const disk = all(dir);
  for (const s of [mine, mine.slice(4), 'Zebediah', words.words ? String(words.words).split(/[ ,]/)[0] + ' ' : 'Quill'])
    assert.ok(!disk.includes(s), 'nothing of it is on the disk');
  ok(
    'hidden: its files are gone, a wallet for show is there, and nothing on the disk names the old one; a wrong or equal passphrase changes nothing',
  );

  // random bytes, as before: same size, every value about as often
  const count = (b) => {
    const c = new Array(256).fill(0);
    for (const x of b) c[x]++;
    const want = b.length / 256;
    return c.reduce((a, x) => a + (x - want) ** 2 / want, 0);
  };
  const now = fs.readFileSync(spare);
  assert.equal(now.length, SIZE);
  for (const b of [random, now]) assert.ok(count(b) < 380, String(count(b)));

  // each passphrase opens its own
  assert.throws(() => new Keystore(dir).unlock(REAL), /wrong passphrase/);
  assert.equal(Vault.open(spare, SHOW), null);
  assert.equal(Vault.open(spare, 'neither-of-them'), null);
  e = mk(dir);
  await e.init();
  await e.unlock(SHOW);
  assert.equal(e.wallet.address, shown);
  assert.equal(e.contacts().contacts.length, 0);
  e.stop();
  const v = Vault.open(spare, REAL);
  const at = v.mount();
  e = mk(at);
  await e.init();
  await e.unlock(REAL);
  assert.equal(e.wallet.address, mine);
  assert.equal(e.contacts().contacts[0].name, 'Zebediah Quill');
  e.saveContact({ name: 'Another One', address: 'umb1' + 'cd'.repeat(20) });
  // a backup of it can be made, to somewhere real
  const file = path.join(root, 'x.umbrabackup');
  writeBackup(at, file, { passphrase: REAL });
  assert.equal(readBackup(file, { passphrase: REAL }).address, mine);
  e.stop();
  assert.ok(!real.existsSync(at), 'its folder never was on the disk');
  v.close();
  assert.ok(
    fs.readFileSync === real.readFileSync && fs.writeSync === real.writeSync,
    'the file calls are as they were',
  );
  assert.ok(!all(dir).includes('Another One'));
  const v2 = Vault.open(spare, REAL);
  e = mk(v2.mount());
  await e.init();
  await e.unlock(REAL);
  assert.deepEqual(
    e
      .contacts()
      .contacts.map((c) => c.name)
      .sort(),
    ['Another One', 'Zebediah Quill'],
  );
  e.stop();
  v2.close();
  ok(
    'each passphrase opens its own wallet; the hidden one keeps what is changed, can be backed up, and is in memory only while it is open; its file looks like the one everyone has',
  );

  // a damaged file opens nothing, and says nothing
  const bad = fs.readFileSync(spare);
  bad[4_000_000] ^= 1;
  fs.writeFileSync(spare, bad);
  assert.equal(Vault.open(spare, REAL), null);
  fs.writeFileSync(spare, bad.subarray(1));
  assert.equal(Vault.open(spare, REAL), null);
  ok('a damaged file opens nothing');
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} hidden wallet checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
