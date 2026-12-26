// @ts-check
'use strict';
/**
 * What the desktop app does against someone at the same computer.
 *
 *   - The screen locks after a time without use, when the computer's own screen locks or it
 *     goes to sleep, and at a click. While it is locked the window shows nothing of the wallet
 *     and the main process answers none of its calls until the passphrase is typed. The node
 *     goes on: tunnels, the VPN, validating and payments on their way are not interrupted.
 *     So the keys stay in this program's memory: the lock is against eyes and hands, not
 *     against another program running as the same user. Closing Umbra is.
 *   - An address or payment request copied in the app is taken off the clipboard again after
 *     two minutes, if it is still what the clipboard holds.
 *   - The window can be left out of screenshots and shared screens (Windows and macOS; Linux
 *     has no such thing). While the recovery phrase is on the screen it always is.
 *
 * Nothing here needs Electron: main.js passes in what it has, and the tests pass in stand-ins.
 */
const fs = require('fs');

const DEFAULTS = Object.freeze({ lockMinutes: 15, clearClipboard: true, hideWindow: false });
const MINUTES = Object.freeze([0, 1, 5, 15, 30, 60]); // 0: never by itself
const CLIP_MS = 120_000;
const CLIP_MAX = 20_000; // characters: a payment request with a note key has about 2,000
const FREE_TRIES = 5; // wrong passphrases before a wait, which then doubles, up to a minute

class PrivacyLock {
  /**
   * file: where the choices are kept. check(passphrase): throws when it is wrong.
   * clipboard: { readText, writeText, clear }. protect(on): leave the window out of captures.
   * onChange(locked): told when the screen locks or opens.
   * @param {{ file: string, check: (passphrase: string) => void, clipboard: any,
   *   protect?: (on: boolean) => void, onChange?: (locked: boolean) => void, now?: () => number }} o
   */
  constructor({ file, check, clipboard, protect = () => {}, onChange = () => {}, now = Date.now }) {
    this.file = file;
    this.check = check;
    this.clipboard = clipboard;
    this.protect = protect;
    this.onChange = onChange;
    this.now = now;
    this.locked = false;
    this.secret = false; // the recovery phrase is on the screen
    this.usedAt = now();
    this.wrong = 0;
    this.waitUntil = 0;
    this.copied = null;
    this.clipTimer = null;
    this.set = { ...DEFAULTS };
    try {
      this.set = { ...this.set, ...PrivacyLock.clean(JSON.parse(fs.readFileSync(file, 'utf8'))) };
    } catch (_) {
      /* no file yet, or not one of ours: the defaults */
    }
  }

  /** Of an object, the choices this knows with values it takes. */
  static clean(x) {
    const out = {};
    if (!x || typeof x !== 'object') return out;
    if (MINUTES.includes(x.lockMinutes)) out.lockMinutes = x.lockMinutes;
    for (const k of ['clearClipboard', 'hideWindow']) if (typeof x[k] === 'boolean') out[k] = x[k];
    return out;
  }
  view() {
    return { ...this.set, locked: this.locked };
  }
  change(x) {
    const next = { ...this.set, ...PrivacyLock.clean(x) };
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(next), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    this.set = next;
    this.used();
    this.shield();
    return this.view();
  }
  shield() {
    this.protect(this.set.hideWindow || this.secret);
  }
  /** The recovery phrase is on the screen (or is not any more). */
  showing(secret) {
    this.secret = !!secret;
    this.shield();
  }

  /** Someone is using the app right now. */
  used() {
    this.usedAt = this.now();
  }
  /** Called every few seconds: active says whether the window is in front and the computer in use. */
  tick(active) {
    if (this.locked) return;
    if (active) return void this.used();
    if (this.set.lockMinutes > 0 && this.now() - this.usedAt >= this.set.lockMinutes * 60_000) this.lock();
  }
  lock() {
    if (this.locked) return;
    this.locked = true;
    this.showing(false);
    this.wipe();
    this.onChange(true);
  }
  /** Opens the screen, or throws. After a few wrong passphrases the next has to wait. */
  unlock(passphrase) {
    if (!this.locked) return this.view();
    const left = this.waitUntil - this.now();
    if (left > 0) throw new Error(`too many wrong passphrases: try again in ${Math.ceil(left / 1000)} seconds`);
    try {
      this.check(String(passphrase || ''));
    } catch (e) {
      this.wrong++;
      if (this.wrong >= FREE_TRIES)
        this.waitUntil = this.now() + Math.min(60_000, 5000 * 2 ** (this.wrong - FREE_TRIES));
      throw e;
    }
    this.wrong = 0;
    this.waitUntil = 0;
    this.locked = false;
    this.used();
    this.onChange(false);
    return this.view();
  }

  /** Copy something for the person, and take it off the clipboard again later. */
  copy(text) {
    if (typeof text !== 'string' || !text || text.length > CLIP_MAX) throw new Error('nothing to copy');
    this.clipboard.writeText(text);
    clearTimeout(this.clipTimer);
    this.clipTimer = null;
    this.copied = null;
    if (this.set.clearClipboard) {
      this.copied = text;
      this.clipTimer = setTimeout(() => this.wipe(), CLIP_MS);
      if (this.clipTimer.unref) this.clipTimer.unref();
    }
    return { copied: true, clearsAfter: this.set.clearClipboard ? CLIP_MS / 1000 : 0 };
  }
  /** Take what was copied here off the clipboard, unless something else has been copied since. */
  wipe() {
    clearTimeout(this.clipTimer);
    this.clipTimer = null;
    const text = this.copied;
    this.copied = null;
    if (text === null) return;
    try {
      if (this.clipboard.readText() === text) this.clipboard.clear();
    } catch (_) {
      /* no clipboard right now */
    }
  }
}

module.exports = { PrivacyLock, DEFAULTS, MINUTES, CLIP_MS, FREE_TRIES };
