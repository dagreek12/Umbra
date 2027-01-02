'use strict';
/**
 * Umbra from the start of the session on (VPN page, "When this computer starts").
 *
 *   login   open Umbra when the user signs in to the computer
 *   hold    always on: from the moment Umbra opens nothing leaves this computer, as with the
 *           kill switch, until the wallet is unlocked and the first tunnel is up. The VPN then
 *           turns on by itself, with the choices it had last
 *
 * What it does not cover: the seconds between signing in and Umbra opening, and the time after
 * Umbra was closed. The first screen has a button that lets the computer online without it.
 *
 * With everything held there is no DNS either, so the addresses of the nodes this wallet starts
 * from are kept here from the last time. The helper's firewall does the holding
 * (scripts/vpn-helper.js, "guard"); with an older helper, or none, there is no holding, and
 * view() says so.
 */
const fs = require('fs');
const path = require('path');
const { known, remember, resolve4 } = require('../p2p/dns-cache');

const HOSTS_MAX = 64;
const NAME = /^[A-Za-z0-9.-]{1,253}$/;
const IP4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/** "Open at login", in this system's way. app: Electron's. */
function loginItem({ app, platform = process.platform, env = process.env, home }) {
  if (platform !== 'linux')
    return {
      get: () => !!app.getLoginItemSettings().openAtLogin,
      set: (on) => app.setLoginItemSettings({ openAtLogin: on }),
    };
  const dir = path.join(env.XDG_CONFIG_HOME || path.join(home, '.config'), 'autostart');
  const file = path.join(dir, 'umbra.desktop');
  // (an AppImage runs from a folder that is gone next time: its own file is what to start)
  const program = env.APPIMAGE || process.execPath;
  const quote = (s) => '"' + s.replace(/(["`$\\])/g, '\\$1').replace(/%/g, '%%') + '"';
  return {
    get: () => fs.existsSync(file),
    set: (on) => {
      if (!on) return void fs.rmSync(file, { force: true });
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(
        file,
        `[Desktop Entry]\nType=Application\nName=Umbra\nExec=${quote(program)}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n`,
      );
    },
  };
}

class AlwaysOn {
  /**
   * helper: handle(cmd), as the VPN's; owner: the name the VPN gives it; login: { get, set }.
   * hosts(): the names this wallet links to.
   * @param {{ file: string, helper: { handle: (cmd: any) => Promise<any> }, owner: string,
   *   login: { get: () => boolean, set: (on: boolean) => void }, hosts: () => string[], waitMs?: number }} o
   */
  constructor({ file, helper, owner, login, hosts, waitMs = 4000 }) {
    Object.assign(this, { file, helper, owner, login, hosts, waitMs });
    this.set = { hold: false, twoHop: true, threeHop: false, pad: true, addresses: {} };
    this.holding = false; // everything is held now, and the wallet is not unlocked yet
    this.why = null; // why nothing could be held
    try {
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const k of ['hold', 'threeHop']) this.set[k] = j[k] === true;
      // (strong padding is on unless chosen off; a "pad" saved before 1.17.1 was only the old default)
      this.set.pad = j.strongPad !== false;
      // ("twoHop": false was there for everybody who never chose, before two became the usual)
      this.set.twoHop = j.oneHop !== true;
      for (const [h, ip] of Object.entries(j.addresses || {}).slice(0, HOSTS_MAX))
        if (NAME.test(h) && typeof ip === 'string' && IP4.test(ip)) this.set.addresses[h] = ip;
    } catch (_) {
      /* never used */
    }
  }
  _save() {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(this.file, JSON.stringify({ ...this.set, oneHop: !this.set.twoHop, strongPad: this.set.pad }), { mode: 0o600 });
  }
  view() {
    let login = false;
    try {
      login = this.login.get();
    } catch (_) {
      /* this system does not say */
    }
    return { login, hold: this.set.hold, holding: this.holding, why: this.why };
  }
  /** Umbra opens. */
  async start() {
    if (!this.set.hold) return false;
    for (const [h, ip] of Object.entries(this.set.addresses)) remember(h, ip);
    // (the first time there is nothing to remember: the names are looked up before anything is held)
    if (!Object.keys(this.set.addresses).length) await this._ask();
    try {
      const r = await this.helper.handle({ op: 'guard', on: true, owner: this.owner });
      if (!r.guard || !r.guard.on) throw new Error('its firewall did not load');
      this.holding = true;
      this.why = null;
      // a tunnel that an earlier run left: nobody is behind it. (The hold stays.)
      await this.helper.handle({ op: 'down' }).catch(() => {});
    } catch (e) {
      this.why = /ENOENT|ECONNREFUSED|helper-missing/.test(String(e.code || e.message))
        ? 'the VPN helper is not installed'
        : e.message;
    }
    return this.holding;
  }
  async _ask() {
    let timer;
    await Promise.race([
      Promise.allSettled(this.hosts().slice(0, HOSTS_MAX).map(resolve4)),
      new Promise((r) => {
        timer = setTimeout(r, this.waitMs);
      }),
    ]);
    clearTimeout(timer);
    this.learn();
  }
  /** Keep the addresses that are known now, for next time. */
  learn() {
    if (!this.set.hold) return;
    const found = {};
    for (const h of this.hosts()) {
      const ip = known(h);
      if (ip && h !== ip && NAME.test(h) && Object.keys(found).length < HOSTS_MAX) found[h] = ip;
    }
    if (!Object.keys(found).length || JSON.stringify(found) === JSON.stringify(this.set.addresses)) return;
    this.set.addresses = found;
    this._save();
  }
  /** The wallet is unlocked: the VPN takes over what is held. The options it is to turn on with, or null. */
  handOver() {
    if (!this.set.hold) return null;
    this.holding = false;
    return { killSwitch: true, twoHop: this.set.twoHop, threeHop: this.set.threeHop, pad: this.set.pad };
  }
  /** Let the computer online without the VPN, this once. */
  async release() {
    if (this.holding) await this.helper.handle({ op: 'guard', on: false });
    this.holding = false;
    return this.view();
  }
  /** What the VPN was turned on with, for next time. */
  used({ twoHop, threeHop, pad } = {}) {
    if (!!twoHop === this.set.twoHop && !!pad === this.set.pad && !!threeHop === this.set.threeHop) return;
    Object.assign(this.set, { twoHop: !!twoHop, threeHop: !!twoHop && !!threeHop, pad: !!pad });
    if (this.set.hold) this._save();
  }
  change({ login, hold } = {}) {
    if (login !== undefined) this.login.set(!!login);
    if (hold !== undefined) {
      this.set.hold = !!hold;
      if (this.set.hold) this.learn();
      this._save();
    }
    return this.view();
  }
}

module.exports = { AlwaysOn, loginItem };
