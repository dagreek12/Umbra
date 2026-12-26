'use strict';
/**
 * A second wallet behind another passphrase (Security > Hidden wallet), for someone who may be
 * made to open Umbra. The passphrase for show opens an ordinary wallet with a little in it; the
 * other one, typed in the same place, opens the wallet that is hidden.
 *
 * Every Umbra, with a hidden wallet or without, keeps one file of 8 MB of random bytes beside
 * the wallet ("spare.bin"). A hidden wallet is in it: all its files, sealed with a key from its
 * passphrase (scrypt, AES-256-GCM), padded to the size of the file. Without the passphrase it
 * is random bytes like everyone's, and Umbra itself cannot tell. So it cannot warn either: hiding
 * another wallet writes over one that is there.
 *
 * While the hidden wallet is open its files are in memory only (Vault.mount: what the wallet's
 * modules ask of `fs` below a path that does not exist on the disk is answered here), and they
 * are sealed into the file again when they change.
 *
 * What it does not hide: someone who has two copies of spare.bin from different days sees whether
 * it changed. What was on the disk before the wallet was hidden may be found with recovery tools,
 * on an SSD above all, and in backups. The chain shows payments between the two wallets.
 */
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');

const FILE = 'spare.bin';
const SIZE = 8 << 20;
const SALT = 16;
const NONCE = 12;
const TAG = 16;
const ROOM = SIZE - SALT - NONCE - TAG;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };
const SOON_MS = 5_000;
const LATER_MS = 10 * 60_000;
// what the network can give again: it alone is no reason to write the file at once
const AGAIN = new Set(['light-headers.json', 'lookups.json', 'bandwidth.json', 'dns-blocklist.txt']);
const NAMES = /^([A-Za-z0-9][A-Za-z0-9_-]{0,40}\/){0,2}[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/;
const again = (name) => AGAIN.has(name) || name.includes('/'); // (folders hold copies of the chain's lists only)

const fail = (code, p) => Object.assign(new Error(`${code}: ${path.basename(String(p))}`), { code });
/** Written whole or not at all, and on the disk when this returns. */
function writeWhole(file, buf) {
  const tmp = file + '.new';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    for (let at = 0; at < buf.length; ) at += fs.writeSync(fd, buf, at);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}
/** The file that everyone has. Its time is that of the last start or stop, whichever wallet was open. */
function ensureSpare(dir) {
  const file = path.join(dir, FILE);
  try {
    if (fs.statSync(file).size !== SIZE) throw new Error('not ours');
    const now = new Date();
    fs.utimesSync(file, now, now);
  } catch (_) {
    fs.mkdirSync(dir, { recursive: true });
    writeWhole(file, nodeCrypto.randomBytes(SIZE));
  }
  return file;
}

/**
 * Umbra ends: the files of the folder have the time they would have if the wallet for show had been
 * open, whichever was. (What is in its list of headers still ends where that wallet was last open.)
 */
function sameTimes(dir) {
  const now = new Date();
  for (const f of [FILE, ...AGAIN])
    try {
      fs.utimesSync(path.join(dir, f), now, now);
    } catch (_) {
      /* not there */
    }
}

/** The calls of `fs` that a wallet makes of its folder, answered from memory below one path. */
class MemoryFolder {
  constructor(root, files, onChange) {
    Object.assign(this, { root, files, onChange });
    this.fds = new Map();
    this.last = 1 << 30; // (numbers that no real file has)
    this.real = null;
  }
  _name(p) {
    if (typeof p !== 'string') return null;
    const r = path.resolve(p);
    if (r === this.root) return '';
    return r.startsWith(this.root + path.sep)
      ? r
          .slice(this.root.length + 1)
          .split(path.sep)
          .join('/')
      : null;
  }
  _isDir(name) {
    return name === '' || [...this.files.keys()].some((k) => k.startsWith(name + '/'));
  }
  _get(name, p) {
    const f = this.files.get(name);
    if (!f) throw fail('ENOENT', p);
    return f;
  }
  mount() {
    const me = this;
    const own = (fn, real) =>
      function (p, ...a) {
        const name = me._name(p);
        return name === null ? real.call(fs, p, ...a) : fn(name, p, ...a);
      };
    const byFd = (fn, real) =>
      function (fd, ...a) {
        return me.fds.has(fd) ? fn(me.fds.get(fd), ...a) : real.call(fs, fd, ...a);
      };
    const put = (name, data, enc) => {
      if (!NAMES.test(name)) throw fail('EACCES', name);
      this.files.set(name, Buffer.isBuffer(data) ? Buffer.from(data) : Buffer.from(String(data), enc));
      this.onChange(name);
    };
    const encOf = (o) => (typeof o === 'string' ? o : o && o.encoding) || null;
    const mine = {
      existsSync: own((name) => this._isDir(name) || this.files.has(name), fs.existsSync),
      mkdirSync: own(() => undefined, fs.mkdirSync),
      readFileSync: own((name, p, o) => {
        const b = Buffer.from(this._get(name, p));
        return encOf(o) ? b.toString(encOf(o)) : b;
      }, fs.readFileSync),
      writeFileSync: own((name, _p, data, o) => {
        if (o && o.flag === 'wx' && this.files.has(name)) throw fail('EEXIST', name);
        put(name, data, encOf(o) || 'utf8');
      }, fs.writeFileSync),
      rmSync: own((name, p, o) => {
        if (!this.files.delete(name) && !(o && o.force)) throw fail('ENOENT', p);
        this.onChange(name);
      }, fs.rmSync),
      readdirSync: own((name) => {
        if (!this._isDir(name)) throw fail('ENOENT', name);
        const at = name ? name.length + 1 : 0;
        const below = [...this.files.keys()].filter((k) => !name || k.startsWith(name + '/'));
        return [...new Set(below.map((k) => k.slice(at).split('/')[0]))];
      }, fs.readdirSync),
      chmodSync: own(() => undefined, fs.chmodSync),
      statSync: own((name, p) => {
        const folder = this._isDir(name);
        const size = folder ? 0 : this._get(name, p).length;
        return { size, isFile: () => !folder, isDirectory: () => folder, mtimeMs: Date.now() };
      }, fs.statSync),
      openSync: own((name, p, flags) => {
        const make = typeof flags === 'number' ? flags & fs.constants.O_CREAT : /[wa]/.test(String(flags));
        const excl = typeof flags === 'number' ? flags & fs.constants.O_EXCL : /x/.test(String(flags));
        if (this.files.has(name) && excl) throw fail('EEXIST', p);
        if (!this.files.has(name)) {
          if (!make) throw fail('ENOENT', p);
          put(name, Buffer.alloc(0));
        } else if (typeof flags === 'string' && flags.startsWith('w')) put(name, Buffer.alloc(0));
        const fd = ++this.last;
        this.fds.set(fd, { name, at: String(flags).startsWith('a') ? this.files.get(name).length : 0 });
        return fd;
      }, fs.openSync),
      closeSync: byFd(() => undefined, fs.closeSync),
      fsyncSync: byFd(() => undefined, fs.fsyncSync),
      ftruncateSync: byFd((f, len = 0) => {
        const b = Buffer.alloc(len);
        this.files.get(f.name).copy(b);
        put(f.name, b);
      }, fs.ftruncateSync),
      // (writeSync(fd, buffer, offset, length, position) and writeSync(fd, string, position, encoding))
      writeSync: byFd((f, data, a, b, c) => {
        const text = typeof data === 'string';
        const from = text ? 0 : a || 0;
        const buf = text ? Buffer.from(data, b || 'utf8') : data.subarray(from, from + (b ?? data.length - from));
        const pos = text ? a : c;
        const at = typeof pos === 'number' ? pos : f.at;
        const was = this.files.get(f.name);
        const out = Buffer.alloc(Math.max(was.length, at + buf.length));
        was.copy(out);
        buf.copy(out, at);
        if (typeof pos !== 'number') f.at = at + buf.length;
        put(f.name, out);
        return buf.length;
      }, fs.writeSync),
      renameSync: (a, b) => {
        const [x, y] = [this._name(a), this._name(b)];
        if (x === null && y === null) return this.real.renameSync.call(fs, a, b);
        if (x === null || y === null) throw fail('EXDEV', a);
        const f = this._get(x, a);
        this.files.delete(x);
        this.files.set(y, f);
        return this.onChange(y);
      },
    };
    this.real = {};
    for (const k of Object.keys(mine)) {
      this.real[k] = fs[k];
      fs[k] = mine[k];
    }
  }
  unmount() {
    if (this.real) Object.assign(fs, this.real);
    this.real = null;
  }
}

class Vault {
  constructor(file, key, salt, files) {
    Object.assign(this, { file, key, salt, files });
    this.folder = null;
    this.timer = null;
    this.due = 0;
    this.dir = null;
  }
  static _key(passphrase, salt) {
    return nodeCrypto.scryptSync(passphrase, salt, 32, SCRYPT);
  }
  /** The hidden wallet that this passphrase opens, or null. Takes as long either way. */
  static open(file, passphrase) {
    let b;
    try {
      b = fs.readFileSync(file);
    } catch (_) {
      return null;
    }
    if (b.length !== SIZE) return null;
    const salt = Buffer.from(b.subarray(0, SALT));
    const key = Vault._key(passphrase, salt);
    try {
      const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, b.subarray(SALT, SALT + NONCE), {
        authTagLength: TAG,
      });
      d.setAuthTag(b.subarray(SIZE - TAG));
      const text = Buffer.concat([d.update(b.subarray(SALT + NONCE, SIZE - TAG)), d.final()]);
      const j = JSON.parse(text.toString('utf8', 4, 4 + text.readUInt32BE(0)));
      const files = new Map();
      for (const [name, data] of Object.entries(j.files))
        if (NAMES.test(name)) files.set(name, Buffer.from(String(data), 'base64'));
      return new Vault(file, key, salt, files);
    } catch (_) {
      return null;
    }
  }
  /** Put these files (name -> bytes) in, over whatever was there. */
  static create(file, passphrase, files) {
    const salt = nodeCrypto.randomBytes(SALT);
    const v = new Vault(file, Vault._key(passphrase, salt), salt, new Map(files));
    v.save();
    return v;
  }
  save() {
    clearTimeout(this.timer);
    this.timer = null;
    const text = (small) =>
      Buffer.from(
        JSON.stringify({
          files: Object.fromEntries(
            [...this.files]
              .filter(([k]) => !k.endsWith('.tmp') && !(small && again(k)))
              .map(([k, v]) => [k, v.toString('base64')]),
          ),
        }),
      );
    let t = text(false);
    if (t.length > ROOM - 4) t = text(true);
    if (t.length > ROOM - 4) throw new Error('the hidden wallet has grown too large for its file');
    const plain = Buffer.alloc(ROOM);
    plain.writeUInt32BE(t.length);
    t.copy(plain, 4);
    const nonce = nodeCrypto.randomBytes(NONCE);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.key, nonce);
    const out = Buffer.concat([this.salt, nonce, c.update(plain), c.final(), c.getAuthTag()]);
    writeWhole(this.file, out);
  }
  /** Answer for the folder from here on; returns its path, which is not on the disk. */
  mount() {
    this.dir = path.join(path.dirname(this.file), '.' + nodeCrypto.randomBytes(12).toString('hex'));
    this.folder = new MemoryFolder(path.resolve(this.dir), this.files, (name) => {
      if (/\.(tmp|new)$/.test(name)) return;
      const at = Date.now() + (again(name) ? LATER_MS : SOON_MS);
      if (this.timer && this.due <= at) return;
      clearTimeout(this.timer);
      this.due = at;
      this.timer = setTimeout(() => {
        try {
          this.save();
        } catch (e) {
          console.error('hidden wallet:', e.message);
        }
      }, at - Date.now());
      this.timer.unref?.();
    });
    this.folder.mount();
    return this.dir;
  }
  close() {
    this.save();
    if (this.folder) this.folder.unmount();
    this.key.fill(0);
    for (const b of this.files.values()) b.fill(0);
    this.files.clear();
  }
}

/** Overwritten once, then deleted: of little use on an SSD, and said so. */
function wipe(file) {
  try {
    const n = fs.statSync(file).size;
    const fd = fs.openSync(file, 'r+');
    fs.writeSync(fd, nodeCrypto.randomBytes(n));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
  } catch (_) {
    /* deleted all the same */
  }
  fs.rmSync(file, { force: true });
}

/**
 * Hide the wallet in this folder, which must be closed: it opens with its own passphrase from now
 * on, and a new, empty wallet for show takes its place. Keystore: core/wallet.js's. Returns the
 * new wallet's address. The old files go only when the hidden copy has been read back from the
 * disk and opened.
 */
function hideWallet({ dir, passphrase, show, Keystore }) {
  if (typeof show !== 'string' || show.length < 10)
    throw new Error('the passphrase for show needs at least 10 characters');
  if (show === passphrase) throw new Error('the two passphrases must be different');
  const file = ensureSpare(dir);
  const names = fs
    .readdirSync(dir)
    .filter((f) => NAMES.test(f) && f !== FILE && f !== FILE + '.new' && fs.statSync(path.join(dir, f)).isFile());
  const files = new Map(names.map((f) => [f, fs.readFileSync(path.join(dir, f))]));
  new Keystore(dir).unlock(passphrase); // (throws: that is not its passphrase)
  Vault.create(file, passphrase, files);
  const back = Vault.open(file, passphrase);
  if (!back) throw new Error('the hidden wallet could not be read back: nothing was changed');
  for (const [f, b] of files)
    if (!again(f) && !(back.files.get(f) && back.files.get(f).equals(b)))
      throw new Error('the hidden wallet was not written whole: nothing was changed');
  const at = back.mount();
  try {
    new Keystore(at).unlock(passphrase);
  } finally {
    back.folder.unmount();
  }
  // the wallet for show is made first, beside: at no moment is there none
  const beside = path.join(dir, 'show');
  fs.rmSync(beside, { recursive: true, force: true });
  const made = new Keystore(beside).create(show);
  for (const f of names) wipe(path.join(dir, f));
  fs.rmSync(path.join(dir, 'light-notes'), { recursive: true, force: true }); // (the chain's list, read again)
  for (const f of fs.readdirSync(beside)) fs.renameSync(path.join(beside, f), path.join(dir, f));
  fs.rmSync(beside, { recursive: true, force: true });
  return { address: made.address };
}

module.exports = { Vault, ensureSpare, sameTimes, hideWallet, FILE, SIZE };
