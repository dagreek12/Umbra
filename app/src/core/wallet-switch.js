'use strict';
/**
 * Switching the app to another wallet file (Security > Wallet file, and the first screen).
 *
 * A wallet is more than its keystore: its folder also holds its receive addresses and
 * contacts (wallet-meta.json), its private notes (notes.json) and, for a webhost, the
 * customer receipts it hasn't claimed yet. Those belong to that wallet only. So the wallet
 * being replaced is moved, all of it, into wallets/<its address>/, and if the chosen wallet
 * was used here before, its own files come back from there. Nothing is deleted.
 *
 * The chosen file is read and checked before anything moves: a keystore of the right
 * shape, whose address is the one its public key gives. It is never written over a
 * wallet: the app is restarted afterwards and asks for the chosen wallet's passphrase.
 */
const fs = require('fs');
const path = require('path');
const C = require('./crypto');

const KEYSTORE = 'founder.keystore.json';
// everything in a wallet folder that belongs to the wallet rather than to the network
const WALLET_FILES = [KEYSTORE, 'wallet-meta.json', 'notes.json', 'service-receipts.log', 'service-receipts.json'];
const MAX_BYTES = 1 << 20;

/** Reads a keystore file and checks it; returns its record, or throws saying what is wrong. */
function readKeystore(file) {
  return checkKeystore(readSmall(file));
}
function readSmall(file) {
  const st = fs.statSync(file);
  if (!st.isFile()) throw new Error('that is not a file');
  if (st.size > MAX_BYTES) throw new Error('that file is too large to be an Umbra wallet');
  return fs.readFileSync(file);
}
/** Checks a keystore's bytes; returns its record, or throws saying what is wrong. */
function checkKeystore(bytes) {
  let j;
  try {
    j = JSON.parse(bytes.toString('utf8'));
  } catch (_) {
    throw new Error('that file is not an Umbra wallet (it is not JSON)');
  }
  const hex = (s) => typeof s === 'string' && /^[0-9a-f]+$/i.test(s) && s.length % 2 === 0;
  const sealed = (o) => o && typeof o === 'object' && !Array.isArray(o);
  if (
    !j ||
    typeof j !== 'object' ||
    j.version !== 1 ||
    typeof j.address !== 'string' ||
    !/^umb1[0-9a-f]{40}$/.test(j.address) ||
    !hex(j.publicKey) ||
    !hex(j.kemPublicKey) ||
    !sealed(j.crypto) ||
    !sealed(j.kemCrypto)
  )
    throw new Error('that file is not an Umbra wallet keystore (choose a founder.keystore.json, not public.json)');
  if (C.addressFromPub(C.fromHex(j.publicKey)) !== j.address)
    throw new Error("that wallet file is damaged: its address doesn't match its key");
  return j;
}

/** The address of the wallet in dir, or null when there is none. */
function currentAddress(dir) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, KEYSTORE), 'utf8')).address || null;
  } catch (_) {
    return null;
  }
}

/** Moves this wallet's own files from one folder to another (the folder is made if needed). */
function moveWalletFiles(from, to) {
  fs.mkdirSync(to, { recursive: true, mode: 0o700 });
  for (const f of WALLET_FILES) {
    const a = path.join(from, f);
    if (fs.existsSync(a)) fs.renameSync(a, path.join(to, f));
  }
}

/**
 * Makes `file` the wallet in `dir`. Returns { address, previous, restoredFiles }.
 * The engine must be stopped first (it writes to these files), and started again after.
 */
function switchWallet(dir, file) {
  // read once, here: the bytes checked are the bytes used (and the file may be on the shelf,
  // which moves below)
  const bytes = readSmall(file);
  const chosen = checkKeystore(bytes);
  const previous = currentAddress(dir);
  if (previous === chosen.address) throw new Error('Umbra is already using that wallet');
  const shelf = path.join(dir, 'wallets');
  // the wallet in use goes on the shelf, whole (an older copy of it there is kept, renamed)
  if (previous) {
    const to = path.join(shelf, previous);
    if (fs.existsSync(to)) fs.renameSync(to, `${to}-${Date.now()}`);
    moveWalletFiles(dir, to);
  } else {
    // no keystore, but maybe its files: they belong to no wallet now, so they are kept aside
    const loose = WALLET_FILES.filter((f) => fs.existsSync(path.join(dir, f)));
    if (loose.length) moveWalletFiles(dir, path.join(shelf, `unknown-${Date.now()}`));
  }
  // the chosen wallet's own files, if it was used here before (its addresses, contacts and
  // notes; the keystore is the chosen file, so a shelved one stays on the shelf, renamed)
  const back = path.join(shelf, chosen.address);
  let restoredFiles = false;
  if (fs.existsSync(back)) {
    for (const f of WALLET_FILES) {
      if (f === KEYSTORE) continue;
      const a = path.join(back, f);
      if (fs.existsSync(a)) {
        fs.renameSync(a, path.join(dir, f));
        restoredFiles = true;
      }
    }
    if (fs.readdirSync(back).length) fs.renameSync(back, `${back}-${Date.now()}`);
    else fs.rmdirSync(back);
  }
  // the chosen file itself (a copy: the original stays where it was); written in full or
  // not at all, and readable by this user only
  const target = path.join(dir, KEYSTORE);
  const tmp = target + '.tmp';
  fs.writeFileSync(tmp, bytes, { mode: 0o600 });
  fs.renameSync(tmp, target);
  try {
    fs.chmodSync(target, 0o600);
  } catch (_) {
    /* (not on every file system) */
  }
  return { address: chosen.address, previous, restoredFiles };
}

/** Wallets on the shelf in dir, newest first: [{ address, file }] (one per address). */
function shelved(dir) {
  const shelf = path.join(dir, 'wallets');
  if (!fs.existsSync(shelf)) return [];
  const seen = new Map();
  for (const n of fs.readdirSync(shelf)) {
    const file = path.join(shelf, n, KEYSTORE);
    let j;
    try {
      j = readKeystore(file);
    } catch (_) {
      continue;
    }
    const at = fs.statSync(file).mtimeMs;
    const had = seen.get(j.address);
    if (!had || had.at < at) seen.set(j.address, { address: j.address, file, at });
  }
  return [...seen.values()].sort((a, b) => b.at - a.at).map(({ address, file }) => ({ address, file }));
}

module.exports = {
  switchWallet,
  readKeystore,
  checkKeystore,
  currentAddress,
  moveWalletFiles,
  shelved,
  KEYSTORE,
  WALLET_FILES,
};
