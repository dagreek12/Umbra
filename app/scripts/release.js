#!/usr/bin/env node
'use strict';
/*
 * Release signing (maintainers).
 *
 *   node scripts/release.js key --out <folder>
 *       make the ML-DSA-65 release key (encrypted with a passphrase). Keep the folder offline
 *       and backed up; put the printed public key in src/core/release-keys.js.
 *   node scripts/release.js sign --key <folder> --version 0.6.0 [--notes "..."] (--sums SHA256SUMS | <files...>)
 *       write release-manifest.json: every installer's name, size and SHA-256, signed. The
 *       release workflow attaches SHA256SUMS (lines of "sha256  name  size") to each GitHub
 *       release, so the installers never have to be downloaded to sign them.
 *   node scripts/release.js verify <release-manifest.json> [files...]
 *       check the signature against the keys in src/core/release-keys.js, and the files.
 *
 * Options: --passphrase-file <f> or UMBRA_PASSPHRASE, --out <file> for sign.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const R = require('../src/core/release');
const { args, passphrase, die } = require('./lib/cli');

(async () => {
  const a = args();
  const cmd = a._[0];
  await C.init();
  if (!C.provider().quantumSafe) die('post-quantum crypto not loaded; run npm install');
  if (cmd === 'key') {
    if (!a.out) die('usage: release.js key --out <folder>');
    const ks = new Keystore(path.resolve(String(a.out)));
    const kp = ks.create(await passphrase(a, 'Release key passphrase (10+ characters): ', true));
    console.log(
      `Release key made in ${ks.file}. Keep it offline and backed up.\nAdd this line to src/core/release-keys.js:\n\n  '${C.toHex(kp.publicKey)}',\n`,
    );
    return;
  }
  if (cmd === 'sign') {
    if (!a.key || !/^\d+\.\d+\.\d+$/.test(String(a.version || '')))
      die('usage: release.js sign --key <folder> --version X.Y.Z (--sums SHA256SUMS | files...)');
    let files;
    if (a.sums) {
      files = fs
        .readFileSync(String(a.sums), 'utf8')
        .split(/\r?\n/)
        .filter(Boolean)
        .map((l) => {
          const m = /^([0-9a-f]{64})\s+\*?(.+?)\s+(\d+)$/.exec(l.trim());
          if (!m) die(`bad line in ${a.sums}: "${l}" (expected: sha256  name  size)`);
          return { name: path.basename(m[2]), sha256: m[1], size: +m[3] };
        });
    } else {
      files = a._.slice(1).map((f) => ({
        name: path.basename(f),
        size: fs.statSync(f).size,
        sha256: crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex'),
      }));
    }
    const kp = new Keystore(path.resolve(String(a.key))).unlock(await passphrase(a, 'Release key passphrase: '));
    const doc = R.signManifest(
      {
        app: 'umbra',
        version: String(a.version),
        date: new Date().toISOString().slice(0, 10),
        notes: a.notes ? String(a.notes) : '',
        files,
      },
      kp,
    );
    const out = path.resolve(String(a.out || 'release-manifest.json'));
    fs.writeFileSync(out, JSON.stringify(doc, null, 2) + '\n');
    console.log(
      `Signed ${files.length} file(s) for ${a.version}: ${out}\nAttach it to the GitHub release as release-manifest.json.`,
    );
    return;
  }
  if (cmd === 'verify') {
    if (!a._[1]) die('usage: release.js verify <release-manifest.json> [files...]');
    const m = R.verifyManifest(JSON.parse(fs.readFileSync(a._[1], 'utf8')));
    console.log(`Valid signature: Umbra ${m.version} (${m.date}), ${m.files.length} file(s)`);
    let bad = 0;
    for (const f of a._.slice(2)) {
      const r = R.checkFile(m, f, path.basename(f));
      console.log(`  ${path.basename(f)}: ${r.ok ? 'matches' : 'DOES NOT MATCH: ' + r.why}`);
      if (!r.ok) bad++;
    }
    process.exit(bad ? 1 : 0);
  }
  die('commands: key, sign, verify (see the top of scripts/release.js)');
})().catch((e) => die(e.message));
