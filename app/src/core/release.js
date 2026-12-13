// @ts-check
'use strict';
/**
 * Signed releases: a manifest lists each installer's name, size and SHA-256, and the
 * maintainer signs it with an ML-DSA-65 release key kept offline (scripts/release.js).
 * The app checks the signature against the public keys built into it (core/release-keys.js)
 * before it says an update exists, and checks a downloaded installer against the manifest
 * before it says the file is genuine. A compromised download site can then only withhold
 * updates, not swap in its own.
 *
 *   release-manifest.json = { manifest: {app, version, date, notes, files: [{name, size, sha256}]},
 *                             pubKey: hex, sig: hex }   (sig over "umbra-release-v1" + canonical JSON)
 */
const fs = require('fs');
const crypto = require('crypto');
const C = require('./crypto');
const { canonical } = require('./chain');
const KEYS = require('./release-keys');

const DOMAIN = 'umbra-release-v1\n';
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const bytesOf = (m) => C.utf8(DOMAIN + canonical(m));

function checkManifest(m) {
  if (!m || m.app !== 'umbra' || !VERSION_RE.test(m.version || '')) throw new Error('not an Umbra release manifest');
  if (!Array.isArray(m.files) || !m.files.length || m.files.length > 64) throw new Error('manifest lists no files');
  for (const f of m.files)
    if (
      !f ||
      typeof f.name !== 'string' ||
      !/^[A-Za-z0-9._-]{1,120}$/.test(f.name) ||
      !/^[0-9a-f]{64}$/.test(f.sha256) ||
      !Number.isSafeInteger(f.size)
    )
      throw new Error('bad file entry in the manifest');
}

function signManifest(manifest, keypair) {
  checkManifest(manifest);
  return {
    manifest,
    pubKey: C.toHex(keypair.publicKey),
    sig: C.toHex(C.provider().dsa.sign(keypair.secretKey, bytesOf(manifest))),
  };
}

/** The manifest if it is signed by one of `trusted` (hex public keys); throws otherwise. */
function verifyManifest(doc, trusted = KEYS) {
  if (!trusted.length) throw new Error('this build has no release key, so it cannot check updates');
  if (!doc || typeof doc.pubKey !== 'string' || typeof doc.sig !== 'string') throw new Error('not a signed manifest');
  if (!trusted.includes(doc.pubKey)) throw new Error('signed with a key this app does not trust');
  checkManifest(doc.manifest);
  if (!C.provider().dsa.verify(C.fromHex(doc.pubKey), bytesOf(doc.manifest), C.fromHex(doc.sig)))
    throw new Error('the release signature is not valid');
  return doc.manifest;
}

/** -1, 0 or 1. */
function compareVersions(a, b) {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

/** Whether a file on disk is the one the (verified) manifest lists under its name. */
function checkFile(manifest, file, name) {
  const entry = manifest.files.find((f) => f.name === name);
  if (!entry) return { ok: false, why: `${name} is not part of release ${manifest.version}` };
  const st = fs.statSync(file);
  if (st.size !== entry.size) return { ok: false, why: 'the file has the wrong size' };
  const h = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  return h === entry.sha256 ? { ok: true } : { ok: false, why: "the file's SHA-256 doesn't match the signed manifest" };
}

module.exports = { signManifest, verifyManifest, compareVersions, checkFile, checkManifest };
