'use strict';
/**
 * "Is there a newer Umbra?" Asked only when the person presses the button: a request to
 * github.com tells whoever watches the connection that this computer runs Umbra, so the
 * app never checks by itself. The answer counts only if its signature verifies against a
 * release key built into this app (core/release.js); installers are then checked against
 * the signed SHA-256 before the app calls them genuine.
 */
const { verifyManifest, compareVersions, checkFile } = require('./release');
const CURRENT = require('../../package.json').version;
const DEFAULT_URL = 'https://github.com/dagreek12/Umbra/releases/latest/download/release-manifest.json';
const RELEASES_PAGE = 'https://github.com/dagreek12/Umbra/releases/latest';

let lastManifest = null;

async function checkForUpdate({ url = DEFAULT_URL, fetchImpl = globalThis.fetch } = {}) {
  const res = await fetchImpl(url, { redirect: 'follow' });
  if (!res.ok) throw new Error(`could not reach the release page (HTTP ${res.status})`);
  const text = await res.text();
  if (text.length > 256 * 1024) throw new Error('the release manifest is too large');
  const m = verifyManifest(JSON.parse(text)); // throws unless signed by a trusted key
  lastManifest = m;
  return {
    current: CURRENT,
    latest: m.version,
    newer: compareVersions(m.version, CURRENT) > 0,
    date: m.date,
    notes: m.notes,
    files: m.files.map((f) => ({ name: f.name, size: f.size, sha256: f.sha256 })),
    page: RELEASES_PAGE,
    verified: true,
  };
}

/** Check a downloaded installer against the last verified manifest. */
function verifyDownload(file, name) {
  if (!lastManifest) throw new Error('check for updates first, so there is a signed list to compare with');
  return { ...checkFile(lastManifest, file, name), version: lastManifest.version };
}

module.exports = { checkForUpdate, verifyDownload, CURRENT };
