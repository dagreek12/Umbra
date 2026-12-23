// @ts-check
'use strict';
/**
 * A wallet backup: one file that holds everything of a wallet that cannot be had again.
 *
 * What is in it, copied as it is on disk:
 *
 *   founder.keystore.json    the keys, sealed with the wallet's passphrase (scrypt, AES-256-GCM)
 *   wallet-meta.json         receive addresses, labels, contacts, private-payment keys' state,
 *                            sealed with a key that comes from the wallet's own key
 *   notes.json               which private notes this wallet has looked through
 *   service-receipts.*       a webhost's customer receipts it has not claimed yet
 *   walletd/requests.jsonl   the wallet RPC's "this request was already paid" list, so that a
 *                            restored exchange wallet does not pay a retried request twice
 *
 * Nothing is unsealed to make a backup and nothing new is sealed: the file is as private as
 * the wallet's folder, no more and no less, and it opens with the same passphrase. Without
 * that passphrase (or the 24 words) it is worth nothing, to a thief and to its owner alike,
 * so making one can be asked to try the passphrase on the copy first.
 *
 * What is not in it, because any node gives it back: blocks, balances, the history the wallet
 * RPC keeps (it reads the chain again).
 *
 * The file is JSON: each part as base64 with its SHA-256, and one SHA-256 over all of them.
 * Those catch damage (a bad disk, a cut-off copy). They are no signature: what proves a
 * backup is the right wallet is its address, which is shown before anything is restored,
 * and the passphrase opening it.
 *
 * Restoring never deletes: the wallet in use is moved, whole, to wallets/<its address>/
 * first (as when switching wallet files, core/wallet-switch.js), and the keystore is written
 * last, so a restore that is cut short never looks like a finished one.
 */
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const C = require('./crypto');
const { writeDurably } = require('./wallet');
const walletSwitch = require('./wallet-switch');

const FORMAT = 'umbra-wallet-backup';
const VERSION = 1;
const EXT = '.umbrabackup';
const KEYSTORE = walletSwitch.KEYSTORE;
const MB = 1 << 20;
/** What a backup may hold: the name inside the wallet's folder, and the largest size taken. */
const PARTS = [
  { name: KEYSTORE, max: MB },
  { name: 'wallet-meta.json', max: 32 * MB },
  { name: 'notes.json', max: MB },
  { name: 'service-receipts.log', max: 32 * MB },
  { name: 'service-receipts.json', max: 32 * MB },
  { name: 'walletd/requests.jsonl', max: 64 * MB },
];
const MAX_FILE = 256 * MB; // a backup file larger than this is not read at all

const sha256 = (buf) => nodeCrypto.createHash('sha256').update(buf).digest('hex');
/** One digest over every part: what it is, whose it is, and each part's own digest. */
const overall = (address, created, parts) =>
  sha256([FORMAT, VERSION, address, created, ...parts.map((p) => `${p.name}:${p.bytes}:${p.sha256}`)].join('\n'));

/** "umbra-backup-umb1abcd1234-20261223-101112.umbrabackup": whose it is and when, in the name. */
function backupName(address, now = new Date(), label = '') {
  const p = (n) => String(n).padStart(2, '0');
  const stamp = `${now.getUTCFullYear()}${p(now.getUTCMonth() + 1)}${p(now.getUTCDate())}-${p(now.getUTCHours())}${p(now.getUTCMinutes())}${p(now.getUTCSeconds())}`;
  const tag = String(label || '')
    .replace(/[^A-Za-z0-9._-]/g, '')
    .slice(0, 40)
    .replace(/^[.-]+|[.-]+$/g, '');
  return `umbra-backup-${String(address).slice(0, 12)}-${stamp}${tag ? '-' + tag : ''}${EXT}`;
}

/** Whether the passphrase opens this keystore record (the sealed keys are tried, nothing is kept). */
function opens(keystore, passphrase) {
  try {
    C.decryptWithPassword(passphrase, keystore.crypto);
    C.decryptWithPassword(passphrase, keystore.kemCrypto);
    return true;
  } catch (_) {
    return false;
  }
}

/**
 * The backup of the wallet in dir, as text. Nothing is written.
 * @param {string} dir the wallet's data folder
 * @param {{passphrase?: string, chainId?: string|null, app?: string|null, now?: Date}} [o]
 *   passphrase: when given, it must open the keystore that goes into the backup
 */
function makeBackup(dir, { passphrase, chainId = null, app = null, now = new Date() } = {}) {
  const ksFile = path.join(dir, KEYSTORE);
  if (!fs.existsSync(ksFile)) throw new Error('there is no wallet here to back up');
  const parts = [];
  const skipped = [];
  let keystore = null;
  for (const { name, max } of PARTS) {
    const file = path.join(dir, name);
    let st;
    try {
      st = fs.statSync(file);
    } catch (_) {
      continue;
    }
    if (!st.isFile()) continue;
    if (st.size > max) {
      if (name === KEYSTORE) throw new Error('the keystore file is too large to be an Umbra wallet');
      skipped.push({ name, bytes: st.size });
      continue;
    }
    const data = fs.readFileSync(file);
    if (name === KEYSTORE) keystore = walletSwitch.checkKeystore(data);
    parts.push({ name, bytes: data.length, sha256: sha256(data), data: data.toString('base64') });
  }
  if (!keystore) throw new Error('there is no wallet here to back up');
  if (passphrase !== undefined && !opens(keystore, passphrase)) throw new Error('wrong passphrase');
  const created = now.toISOString();
  const doc = {
    format: FORMAT,
    version: VERSION,
    created,
    app,
    chainId,
    address: keystore.address,
    note: 'An Umbra wallet backup. It opens with the wallet passphrase. Keep it as private as the wallet itself.',
    sha256: overall(keystore.address, created, parts),
    files: Object.fromEntries(parts.map((p) => [p.name, { bytes: p.bytes, sha256: p.sha256, data: p.data }])),
  };
  return {
    text: JSON.stringify(doc, null, 1) + '\n',
    address: keystore.address,
    created,
    sha256: doc.sha256,
    files: parts.map((p) => ({ name: p.name, bytes: p.bytes })),
    skipped,
  };
}

/**
 * Read a backup (a file's path, or its bytes) and check all of it. Returns what it holds;
 * throws, saying what is wrong, for anything that is not a whole Umbra wallet backup.
 * passphrase: when given, whether it opens the wallet inside (opens: true or false).
 * @param {string|Uint8Array} source
 * @param {{passphrase?: string}} [o]
 */
function readBackup(source, { passphrase } = {}) {
  let bytes = source;
  if (typeof source === 'string') {
    const st = fs.statSync(source);
    if (!st.isFile()) throw new Error('that is not a file');
    if (st.size > MAX_FILE) throw new Error('that file is too large to be an Umbra wallet backup');
    bytes = fs.readFileSync(source);
  }
  let j;
  try {
    j = JSON.parse(Buffer.from(bytes).toString('utf8'));
  } catch (_) {
    throw new Error('that file is not an Umbra wallet backup (it is damaged, or something else)');
  }
  if (!j || typeof j !== 'object' || j.format !== FORMAT)
    throw new Error(
      j && j.version === 1 && j.crypto
        ? 'that is a wallet keystore, not a backup: use "Choose a wallet file" for it'
        : 'that file is not an Umbra wallet backup',
    );
  if (j.version !== VERSION) throw new Error('that backup was made by a newer Umbra: update Umbra to restore it');
  if (!j.files || typeof j.files !== 'object' || Array.isArray(j.files)) throw new Error('that backup is damaged');
  const allowed = new Map(PARTS.map((p) => [p.name, p.max]));
  const parts = [];
  // (in the order they are restored in; a name that is not one of the wallet's files is refused,
  // so a backup can never write anywhere else)
  for (const name of Object.keys(j.files)) {
    if (!allowed.has(name))
      throw new Error(`that backup is damaged: it holds a file Umbra does not know (${String(name).slice(0, 40)})`);
  }
  for (const { name, max } of PARTS) {
    const f = j.files[name];
    if (f === undefined) continue;
    if (!f || typeof f.data !== 'string' || typeof f.sha256 !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(f.data))
      throw new Error(`that backup is damaged (${name})`);
    const data = Buffer.from(f.data, 'base64');
    if (data.length > max || data.length !== f.bytes || sha256(data) !== f.sha256)
      throw new Error(`that backup is damaged: ${name} is not what it was when the backup was made`);
    parts.push({ name, bytes: data.length, sha256: f.sha256, data });
  }
  const ks = parts.find((p) => p.name === KEYSTORE);
  if (!ks) throw new Error('that backup is damaged: it holds no wallet');
  const keystore = walletSwitch.checkKeystore(ks.data);
  if (keystore.address !== j.address || overall(j.address, j.created, parts) !== j.sha256)
    throw new Error('that backup is damaged: it is not what it was when it was made');
  return {
    address: keystore.address,
    created: typeof j.created === 'string' ? j.created : null,
    app: typeof j.app === 'string' ? j.app.slice(0, 40) : null,
    chainId: typeof j.chainId === 'string' ? j.chainId.slice(0, 80) : null,
    sha256: j.sha256,
    files: parts.map((p) => ({ name: p.name, bytes: p.bytes })),
    opens: passphrase === undefined ? null : opens(keystore, passphrase),
    parts,
  };
}

/**
 * Make a backup of the wallet in dir and save it as `file`. The file is written in full or
 * not at all, readable by this user only, then read back and checked like any backup, so
 * "saved" means a backup that restores. An existing file is left alone unless overwrite is
 * true (a save dialog has asked already).
 * @param {string} dir
 * @param {string} file
 * @param {{passphrase?: string, chainId?: string|null, app?: string|null, overwrite?: boolean, now?: Date}} [o]
 */
function writeBackup(dir, file, { passphrase, chainId, app, overwrite = false, now } = {}) {
  const b = makeBackup(dir, { passphrase, chainId, app, now });
  const target = path.resolve(file);
  if (path.resolve(dir) === path.dirname(target) && PARTS.some((p) => p.name === path.basename(target)))
    throw new Error("that name belongs to one of the wallet's own files: choose another");
  fs.mkdirSync(path.dirname(target), { recursive: true });
  writeDurably(target, b.text, { mode: 0o600, excl: !overwrite });
  try {
    fs.chmodSync(target, 0o600);
  } catch (_) {
    /* (not on every file system) */
  }
  const back = readBackup(target, passphrase === undefined ? {} : { passphrase });
  if (back.address !== b.address || back.sha256 !== b.sha256 || back.opens === false)
    throw new Error('the backup was written, but reading it back gave something else: do not rely on it');
  return {
    file: target,
    address: b.address,
    created: b.created,
    sha256: b.sha256,
    bytes: Buffer.byteLength(b.text),
    files: b.files,
    skipped: b.skipped,
    verified: true,
  };
}

/**
 * Make the wallet in a backup the wallet in dir. The engine must be stopped first (it writes
 * these files) and started again after. The wallet in use, if any, is moved to
 * wallets/<its address>/ with all its files; nothing is deleted.
 * passphrase: when given, it must open the backup's wallet, or nothing is touched.
 * Returns { address, previous, files }.
 * @param {string} dir
 * @param {string|Uint8Array} source
 * @param {{passphrase?: string}} [o]
 */
function restoreBackup(dir, source, { passphrase } = {}) {
  const b = readBackup(source, passphrase === undefined ? {} : { passphrase });
  if (b.opens === false) throw new Error('wrong passphrase');
  const previous = walletSwitch.currentAddress(dir);
  const shelf = path.join(dir, 'wallets');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  // what is here now goes on the shelf, whole (also when it is the same wallet: the backup
  // may be older or newer than what is in use, and neither is thrown away)
  const mine = PARTS.map((p) => p.name).filter((n) => fs.existsSync(path.join(dir, n)));
  if (mine.length) {
    let to = path.join(shelf, previous || `unknown-${Date.now()}`);
    if (fs.existsSync(to)) fs.renameSync(to, `${to}-${Date.now()}`);
    walletSwitch.moveWalletFiles(dir, to);
    // (the wallet RPC's list is not one of the files a wallet switch moves)
    for (const n of mine.filter((x) => x.includes('/')))
      if (fs.existsSync(path.join(dir, n))) {
        fs.mkdirSync(path.dirname(path.join(to, n)), { recursive: true, mode: 0o700 });
        fs.renameSync(path.join(dir, n), path.join(to, n));
      }
  }
  // the keystore last: until it is there, this folder holds no wallet
  const order = [...b.parts.filter((p) => p.name !== KEYSTORE), ...b.parts.filter((p) => p.name === KEYSTORE)];
  for (const p of order) {
    const target = path.join(dir, p.name);
    fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    writeDurably(target, p.data, { mode: 0o600 });
  }
  return { address: b.address, previous, files: b.files };
}

module.exports = { makeBackup, writeBackup, readBackup, restoreBackup, backupName, EXT, FORMAT, PARTS };
