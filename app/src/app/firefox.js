'use strict';
/**
 * Firefox profiles opened from Umbra (the Browser page).
 *
 * The browser is the Firefox that is installed on this computer, so it is Mozilla's and gets
 * Mozilla's security updates. What Umbra adds is profiles of its own beside the user's: each
 * keeps its own cookies, sign-ins and open tabs, so that websites cannot join what is done in
 * one with what is done in another, and starts with settings that say less about the computer.
 *
 *   keep      true: sign-ins, history and tabs are there next time. false: a private window, and
 *             the whole folder is deleted when it closes
 *   way       vpn: pages load through the VPN or not at all (src/app/vpn-gate.js). own: through two
 *             webhosts of its own, with the VPN on or off, each website through one of up to six such
 *             routes unless it stays at one end (src/app/own-route.js, 1.16.0). direct: as any browser
 *   stay      (own) end at the same webhost each time, so that websites see one address and do not
 *             sign the user out. That webhost then learns more of what this profile opens
 *   strict    websites are shown the same screen, clock and language for everyone (Firefox's
 *             "resist fingerprinting"), and there are no video calls. Some sites break
 *   sandbox   (on) the whole Firefox is kept in a box of its own (src/app/sandbox.js) where the system
 *             has one; downloads go to a folder of this profile's, and that is all it sees
 *
 * The settings are written to the profile's user.js each time it opens. Whatever else the user
 * changes in Firefox stays. The profile's files are Firefox's own and are not encrypted: who
 * can read this user's files can read them, as with any browser.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const { spawn } = require('child_process');
const { VpnGate } = require('./vpn-gate');
const sandbox = require('./sandbox');

const COLORS = Object.freeze({
  gold: '#e3a13a',
  red: '#e0525c',
  green: '#4fb57c',
  blue: '#4f8fe0',
  violet: '#9a78e6',
  grey: '#8b8b98',
});
const WAYS = Object.freeze(['vpn', 'own', 'direct']);
const MAX = 50;
const CLOSING_MS = 6000;
const ID = /^[0-9a-f]{16}$/;

/*
 * The clock that websites see (1.16.0). With a country chosen for the VPN (VPN page, "Country"), a
 * profile that goes through the VPN or its own route shows that country's time, so that the time
 * zone does not point somewhere else than the address. Firefox takes it from TZ on Linux and macOS;
 * on Windows, and for a country not listed, it keeps the computer's ("strict" shows UTC anyway).
 */
const ZONES = Object.freeze({
  AR: 'America/Argentina/Buenos_Aires',
  AT: 'Europe/Vienna',
  AU: 'Australia/Sydney',
  BE: 'Europe/Brussels',
  BG: 'Europe/Sofia',
  BR: 'America/Sao_Paulo',
  CA: 'America/Toronto',
  CH: 'Europe/Zurich',
  CL: 'America/Santiago',
  CZ: 'Europe/Prague',
  DE: 'Europe/Berlin',
  DK: 'Europe/Copenhagen',
  EE: 'Europe/Tallinn',
  ES: 'Europe/Madrid',
  FI: 'Europe/Helsinki',
  FR: 'Europe/Paris',
  GB: 'Europe/London',
  GR: 'Europe/Athens',
  HK: 'Asia/Hong_Kong',
  HR: 'Europe/Zagreb',
  HU: 'Europe/Budapest',
  IE: 'Europe/Dublin',
  IL: 'Asia/Jerusalem',
  IN: 'Asia/Kolkata',
  IS: 'Atlantic/Reykjavik',
  IT: 'Europe/Rome',
  JP: 'Asia/Tokyo',
  KR: 'Asia/Seoul',
  LT: 'Europe/Vilnius',
  LU: 'Europe/Luxembourg',
  LV: 'Europe/Riga',
  MD: 'Europe/Chisinau',
  MX: 'America/Mexico_City',
  MY: 'Asia/Kuala_Lumpur',
  NL: 'Europe/Amsterdam',
  NO: 'Europe/Oslo',
  NZ: 'Pacific/Auckland',
  PL: 'Europe/Warsaw',
  PT: 'Europe/Lisbon',
  RO: 'Europe/Bucharest',
  RS: 'Europe/Belgrade',
  SE: 'Europe/Stockholm',
  SG: 'Asia/Singapore',
  SI: 'Europe/Ljubljana',
  SK: 'Europe/Bratislava',
  TH: 'Asia/Bangkok',
  TR: 'Europe/Istanbul',
  TW: 'Asia/Taipei',
  UA: 'Europe/Kyiv',
  US: 'America/New_York',
  ZA: 'Africa/Johannesburg',
});
const zoneFor = (cc) => (typeof cc === 'string' && Object.prototype.hasOwnProperty.call(ZONES, cc) ? ZONES[cc] : null);

const clean = (name) =>
  String(name || '')
    .replace(/[\u0000-\u001f\u007f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '')
    .trim()
    .slice(0, 40);

/**
 * The settings of a profile, as Firefox reads them at its start. port: of its gate, or the socket
 * file; downloads: its own folder for them.
 */
function prefsOf(p, port, downloads = null) {
  const gated = p.way !== 'direct';
  const prefs = {
    // nothing about this computer is sent to Mozilla, and no page is there to sell something
    'datareporting.policy.dataSubmissionEnabled': false,
    'datareporting.healthreport.uploadEnabled': false,
    'datareporting.usage.uploadEnabled': false,
    'toolkit.telemetry.enabled': false,
    'toolkit.telemetry.unified': false,
    'toolkit.telemetry.server': '',
    'app.normandy.enabled': false,
    'app.shield.optoutstudies.enabled': false,
    'browser.discovery.enabled': false,
    'browser.newtabpage.activity-stream.showSponsored': false,
    'browser.newtabpage.activity-stream.showSponsoredTopSites': false,
    'browser.newtabpage.activity-stream.feeds.telemetry': false,
    'browser.newtabpage.activity-stream.feeds.section.topstories': false,
    'browser.aboutwelcome.enabled': false,
    'browser.shell.checkDefaultBrowser': false,
    'browser.startup.homepage_override.mstone': 'ignore',
    'termsofuse.bypassNotification': true,
    'datareporting.policy.dataSubmissionPolicyBypassNotification': true,
    // Firefox's own protection against tracking, at its strict setting
    'browser.contentblocking.category': 'strict',
    'privacy.trackingprotection.enabled': true,
    'privacy.trackingprotection.socialtracking.enabled': true,
    'network.cookie.cookieBehavior': 5,
    'privacy.query_stripping.enabled': true,
    'privacy.fingerprintingProtection': true,
    'privacy.globalprivacycontrol.enabled': true,
    'network.http.referer.XOriginTrimmingPolicy': 2,
    // encrypted pages only (it asks before it opens another), and names asked of the system: with
    // the VPN on that is this app, which asks through two webhosts and blocks ads
    'dom.security.https_only_mode': true,
    'network.trr.mode': 5,
    // no connections but the ones that were asked for
    'network.dns.disablePrefetch': true,
    'network.prefetch-next': false,
    'network.predictor.enabled': false,
    'network.http.speculative-parallel-limit': 0,
    'browser.places.speculativeConnect.enabled': false,
    'browser.urlbar.speculativeConnect.enabled': false,
    'network.captive-portal-service.enabled': false,
    'network.connectivity-service.enabled': false,
    'browser.region.network.url': '',
    'browser.region.update.enabled': false,
    'dom.push.connection.enabled': !p.strict, // (a lasting line to Mozilla, for websites' notifications)
    'browser.search.suggest.enabled': false,
    'browser.urlbar.suggest.quicksuggest.sponsored': false,
    'browser.safebrowsing.downloads.remote.enabled': false,
    // a call shows the other side no address but the one that the page is reached from
    'media.peerconnection.enabled': !p.strict,
    'media.peerconnection.ice.default_address_only': true,
    'media.peerconnection.ice.no_host': true,
    'privacy.resistFingerprinting': !!p.strict,
    'privacy.resistFingerprinting.letterboxing': !!p.strict,
    // nothing that says where the computer is or what it is, and no pings after a click (1.16.0)
    'geo.enabled': false,
    'geo.provider.network.url': '',
    'browser.send_pings': false,
    'beacon.enabled': false,
    'dom.battery.enabled': false,
    'dom.gamepad.enabled': false,
    'dom.vr.enabled': false,
    'media.navigator.enabled': !p.strict, // (which cameras and microphones there are)
    'webgl.disabled': !!p.strict, // (the graphics card, by what it draws)
    'network.http.referer.XOriginPolicy': p.strict ? 2 : 0,
    // sessions
    'browser.privatebrowsing.autostart': !p.keep,
    'browser.startup.page': p.keep ? 3 : 0,
    'browser.sessionstore.resume_from_crash': !!p.keep,
    'privacy.sanitize.sanitizeOnShutdown': false,
    'privacy.clearOnShutdown.cookies': false,
    'signon.rememberSignons': !!p.keep,
    // the line above the tabs, in the profile's colour
    'toolkit.legacyUserProfileCustomizations.stylesheets': true,
    // a page starts no other program, a document runs no code, and no add-on comes from elsewhere
    'network.protocol-handler.external-default': false,
    'network.protocol-handler.external.mailto': false,
    'pdfjs.enableScripting': false,
    'extensions.autoDisableScopes': 15,
    'extensions.enabledScopes': 5,
    'devtools.debugger.remote-enabled': false,
    // (the parts of the engine that make machine code are where most ways out of a page were found)
    'javascript.options.ion': !p.strict,
    'javascript.options.baselinejit': !p.strict,
    'javascript.options.wasm': !p.strict,
    // the way out
    'network.proxy.type': gated ? 1 : 0,
    'network.proxy.failover_direct': false,
    'network.proxy.allow_bypass': false, // (Firefox's own requests would go around a proxy that refuses them)
  };
  if (downloads) Object.assign(prefs, { 'browser.download.folderList': 2, 'browser.download.dir': downloads });
  if (gated)
    Object.assign(prefs, {
      'network.proxy.socks': typeof port === 'string' ? 'file://' + port : '127.0.0.1',
      'network.proxy.socks_port': typeof port === 'string' ? 0 : port,
      'network.proxy.socks_version': 5,
      'network.proxy.socks_remote_dns': true,
      'network.proxy.socks5_remote_dns': true,
      'network.proxy.no_proxies_on': '',
      'network.proxy.allow_hijacking_localhost': true,
      'network.proxy.http': '',
      'network.proxy.ssl': '',
      'network.http.http3.enable': false,
      'network.dns.disableIPv6': true,
      'network.file.disable_unc_paths': true,
      'network.gio.supported-protocols': '',
      // (calls would go out as UDP, which the gate does not carry)
      'media.peerconnection.ice.proxy_only': true,
    });
  return prefs;
}
const userJs = (p, port, downloads) =>
  '// Written by Umbra each time this profile opens. Change your own settings in Firefox, not here.\n' +
  Object.entries(prefsOf(p, port, downloads))
    .map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`)
    .join('');
const chromeCss = (p) =>
  `/* Written by Umbra: which profile this window belongs to */\n#navigator-toolbox { border-top: 4px solid ${COLORS[p.color]} !important; }\n`;

/** Where Firefox is installed as a rule. */
function places(platform, env) {
  if (platform === 'win32') {
    const roots = [env.ProgramFiles, env['ProgramFiles(x86)'], env.ProgramW6432].filter(Boolean);
    return [
      ...roots.flatMap((r) => [
        path.win32.join(r, 'Mozilla Firefox', 'firefox.exe'),
        path.win32.join(r, 'Firefox Developer Edition', 'firefox.exe'),
      ]),
      ...(env.LOCALAPPDATA
        ? [
            path.win32.join(env.LOCALAPPDATA, 'Mozilla Firefox', 'firefox.exe'),
            path.win32.join(env.LOCALAPPDATA, 'Microsoft', 'WindowsApps', 'firefox.exe'),
          ]
        : []),
    ];
  }
  if (platform === 'darwin')
    return ['/Applications', path.posix.join(env.HOME || '/', 'Applications')].flatMap((r) =>
      ['Firefox.app', 'Firefox Developer Edition.app'].map((a) => path.posix.join(r, a, 'Contents/MacOS/firefox')),
    );
  const dirs = String(env.PATH || '')
    .split(':')
    .filter((d) => d.startsWith('/'));
  return [...new Set([...dirs, '/usr/bin', '/usr/local/bin', '/opt/firefox', '/snap/bin'])].flatMap((d) =>
    ['firefox', 'firefox-esr'].map((n) => path.posix.join(d, n)),
  );
}

/**
 * Write a file into a profile's folder. What is there may be a link that a page which got out of
 * Firefox has left, to have this app write somewhere else: it is taken away and never followed.
 */
function put(file, text) {
  fs.rmSync(file, { recursive: true, force: true });
  fs.writeFileSync(file, text, { mode: 0o600, flag: 'wx' });
}
function realFolder(dir) {
  const st = fs.lstatSync(dir, { throwIfNoEntry: false });
  if (st && !st.isDirectory()) fs.rmSync(dir, { force: true });
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

class FirefoxProfiles {
  /**
   * dir: where the list and the profiles are kept. vpn(): { enabled, state }; inside(ip): whether
   * that address is reached through the tunnel now.
   * @param {{ dir: string, vpn: () => { enabled: boolean, state: string }, inside: (ip: string) => boolean,
   *   onChange?: () => void, platform?: string, env?: any, home?: string, start?: Function, lookup?: any, route?: any,
   *   downloads?: string, tool?: string | null }} o  tool: bubblewrap, looked for if not given
   */
  constructor({
    dir,
    vpn,
    inside,
    onChange = () => {},
    platform = process.platform,
    env = process.env,
    home = os.homedir(),
    start = spawn,
    lookup = undefined,
    route = undefined,
    downloads = path.join(home, 'Downloads'),
    tool = undefined,
    country = () => null,
  }) {
    Object.assign(this, { dir, vpn, inside, onChange, platform, env, home, start, lookup, route, downloads, tool });
    this.country = country; // the country chosen for the VPN, or null
    this.file = path.join(dir, 'profiles.json');
    this.open = new Map(); // id -> { child, gate, at }
    this.program = null; // chosen by the user
    this.list = [];
    try {
      const j = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (typeof j.program === 'string') this.program = j.program;
      for (const p of Array.isArray(j.profiles) ? j.profiles.slice(0, MAX) : [])
        if (p && ID.test(p.id) && clean(p.name))
          this.list.push({
            id: p.id,
            name: clean(p.name),
            color: Object.hasOwn(COLORS, p.color) ? p.color : 'gold',
            keep: p.keep !== false,
            way: WAYS.includes(p.way) ? p.way : 'vpn',
            strict: p.strict === true,
            stay: p.stay !== false,
            sandbox: p.sandbox !== false,
            end: typeof p.end === 'string' ? p.end : null,
            port: Number.isInteger(p.port) && p.port > 1023 && p.port < 65536 ? p.port : 0,
            root: typeof p.root === 'string' ? p.root : null,
            used: Number.isFinite(p.used) ? p.used : null,
          });
    } catch (_) {
      /* none yet */
    }
    // (left behind when Umbra or the computer stopped while such a profile was open)
    for (const p of this.list) if (!p.keep) this._forget(p);
  }
  _save() {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(this.file + '.new', JSON.stringify({ program: this.program, profiles: this.list }), {
      mode: 0o600,
    });
    fs.renameSync(this.file + '.new', this.file);
    this.onChange();
  }

  /* ---------- the program ---------- */
  /** { file, snap } or null. */
  find() {
    for (const f of [this.program, ...places(this.platform, this.env)].filter(Boolean)) {
      try {
        // (a link of the Microsoft Store cannot be followed: that it is there is all that can be asked)
        if (!fs.lstatSync(f)) continue;
      } catch (_) {
        continue;
      }
      if (this.platform !== 'linux') return { file: f, snap: false };
      let snap = f.startsWith('/snap/');
      try {
        const real = fs.realpathSync(f);
        if (real.startsWith('/snap/') || real.endsWith('/snap')) snap = true;
        // (Ubuntu's /usr/bin/firefox is a small script that starts the snap)
        else if (fs.statSync(real).size < 4096 && fs.readFileSync(real, 'utf8').includes('/snap/bin/firefox'))
          snap = true;
      } catch (_) {
        continue; // (a link to nowhere)
      }
      return { file: f, snap };
    }
    return null;
  }
  choose(file) {
    const name = path.basename(file).toLowerCase();
    let f = file;
    if (this.platform === 'darwin' && name.endsWith('.app')) f = path.join(file, 'Contents/MacOS/firefox');
    if (!/^firefox([-_.a-z0-9]*)$/.test(path.basename(f).toLowerCase()) || !fs.statSync(f).isFile())
      throw new Error('that is not Firefox: choose the program called "firefox"');
    this.program = f;
    this._save();
    return this.view();
  }

  /* ---------- profiles ---------- */
  _get(id) {
    const p = this.list.find((x) => x.id === id);
    if (!p) throw new Error('there is no such profile');
    return p;
  }
  /** What a sandbox is made of here: "full" (bubblewrap), "missing" (not installed), "snap", or "own" (Firefox's alone). */
  _box(f) {
    if (this.platform !== 'linux') return 'own';
    if (f && f.snap) return 'snap';
    return this._tool() ? 'full' : 'missing';
  }
  _tool() {
    return this.tool === undefined ? sandbox.findTool() : this.tool;
  }
  /** Each profile's own folder for downloads. */
  _downloads(p) {
    const name = p.name.replace(/[\\/:*?"<>|]/g, '_').replace(/^\.+|[. ]+$/g, '_');
    return path.join(this.downloads, 'Umbra', name || p.id);
  }
  view() {
    const f = this.find();
    return {
      box: this._box(f),
      found: !!f,
      program: f ? f.file : null,
      colors: COLORS,
      profiles: this.list.map((p) => ({
        id: p.id,
        name: p.name,
        color: p.color,
        keep: p.keep,
        way: p.way,
        strict: p.strict,
        stay: p.stay,
        sandbox: p.sandbox,
        used: p.used,
        downloads: this._downloads(p),
        open: this.open.has(p.id),
        // (the country its websites see, as its second webhost states it)
        region: this.open.get(p.id)?.gate?.route?.region || null,
      })),
    };
  }
  _options(p, o) {
    if (o.name !== undefined) {
      const name = clean(o.name);
      if (!name) throw new Error('Give the profile a name');
      if (this.list.some((x) => x !== p && x.name.toLowerCase() === name.toLowerCase()))
        throw new Error('There is a profile with that name already');
      p.name = name;
    }
    if (o.color !== undefined) {
      if (!Object.hasOwn(COLORS, o.color)) throw new Error('that is none of the colors');
      p.color = o.color;
    }
    if (o.way !== undefined) {
      if (!WAYS.includes(o.way)) throw new Error('that is no way online');
      p.way = o.way;
    }
    for (const k of ['keep', 'strict', 'stay', 'sandbox']) if (o[k] !== undefined) p[k] = !!o[k];
    return p;
  }
  create(o = {}) {
    if (this.list.length >= MAX) throw new Error(`there can be ${MAX} profiles`);
    const p = this._options(
      {
        id: nodeCrypto.randomBytes(8).toString('hex'),
        name: '',
        color: Object.keys(COLORS)[this.list.length % 6],
        keep: true,
        way: 'vpn',
        strict: false,
        stay: true,
        sandbox: true,
        end: null,
        port: 0,
        root: null,
        used: null,
      },
      { ...o, name: o.name === undefined ? '' : o.name },
    );
    this.list.push(p);
    this._save();
    return this.view();
  }
  change(o = {}) {
    const p = this._get(o.id);
    if (this.open.has(p.id)) throw new Error('Close this profile’s window first');
    // (what it has saved so far would stay on disk, unseen)
    const wasKept = p.keep;
    this._options(p, o);
    if (wasKept && !p.keep) this._forget(p);
    this._save();
    return this.view();
  }
  remove({ id } = {}) {
    const p = this._get(id);
    if (this.open.has(p.id)) throw new Error('Close this profile’s window first');
    if (!this._forget(p)) throw new Error('Its files are still in use: close its Firefox window first');
    this.list = this.list.filter((x) => x !== p);
    this._save();
    return this.view();
  }
  /** The profile's own folder. A snap of Firefox can only see folders of its own. */
  _folder(p) {
    return path.join(p.root || path.join(this.dir, 'firefox'), 'umbra-' + p.id);
  }
  /** Delete what a profile has saved. False when that did not work (still open, on Windows). */
  _forget(p) {
    const dir = this._folder(p);
    if (!ID.test(p.id) || path.basename(dir) !== 'umbra-' + p.id) return false;
    try {
      if (this._inUse(dir)) return false;
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      return !fs.existsSync(dir);
    } catch (_) {
      return false;
    }
  }
  /** (On Windows a file can stay locked for a moment after the program that had it has ended.) */
  _forgetSoon(p, tries = 20) {
    if (this.open.has(p.id) || p.keep || this._forget(p) || tries <= 0) return;
    setTimeout(() => this._forgetSoon(p, tries - 1), 1500).unref?.();
  }
  /** Whether a Firefox that this run of Umbra did not start has the folder open (Linux and macOS: "lock" names it). */
  _inUse(dir) {
    try {
      const m = /\+(\d+)$/.exec(fs.readlinkSync(path.join(dir, 'lock')));
      if (!m) return false;
      if (this.platform === 'linux') return this._runs(dir);
      process.kill(+m[1], 0);
      return true;
    } catch (_) {
      return false;
    }
  }
  /** (In a sandbox programs have other numbers than outside: they are found by what they were started with.) */
  _runs(dir) {
    for (const p of fs.readdirSync('/proc'))
      if (/^\d+$/.test(p))
        try {
          if (fs.readFileSync(`/proc/${p}/cmdline`, 'latin1').split('\0').includes(dir)) return true;
        } catch (_) {
          /* another user's, or gone */
        }
    return false;
  }
  /** The webhost that this profile's websites see, kept with it. (One that forgets starts afresh each time.) */
  _stay(p) {
    if (!p.stay) return null;
    if (!p.keep) p.end = null;
    return {
      get: () => p.end,
      set: (a) => {
        if (p.end === a) return;
        p.end = a;
        this._save();
      },
    };
  }
  /** Open the profile's window. */
  async launch({ id } = {}) {
    const p = this._get(id);
    if (this.open.has(p.id)) throw new Error('This profile is open already: look for its window');
    const f = this.find();
    if (!f) throw new Error('Firefox was not found on this computer');
    const v = this.vpn();
    if (p.way === 'vpn' && !(v.enabled && v.state === 'connected'))
      throw new Error('Turn the VPN on first: this profile opens pages through it only');
    const root = f.snap ? path.join(this.home, 'snap', 'firefox', 'common', 'umbra') : null;
    if (p.root !== root) {
      if (fs.existsSync(this._folder(p)))
        throw new Error('this profile belongs to another Firefox installation: make a new one for this one');
      p.root = root;
    }
    const dir = this._folder(p);
    const box = p.sandbox ? this._box(f) : 'own';
    const tool = box === 'full' ? this._tool() : null;
    const entry = { child: null, gate: null, folder: null, at: Date.now() };
    this.open.set(p.id, entry);
    try {
      // (a window that was closed just now takes a moment to end)
      for (const end = Date.now() + CLOSING_MS; this._inUse(dir) || (!p.keep && !this._forget(p)); ) {
        if (Date.now() >= end)
          throw Object.assign(new Error('This profile is open already: look for its window'), { plain: true });
        await new Promise((r) => {
          setTimeout(r, 200);
        });
      }
      if (box === 'full' || box === 'missing') {
        // (closed rather than open without what was chosen)
        const no = await sandbox.tryTool(tool);
        if (no) throw Object.assign(new Error(no), { plain: true });
      }
      if (p.way !== 'direct') {
        entry.gate = new VpnGate({
          inside: this.inside,
          state: this.vpn,
          route: p.way === 'own' ? this.route(this._stay(p)) : null,
          ...(this.lookup ? { lookup: this.lookup } : {}),
        });
        if (tool) {
          entry.folder = sandbox.gateFolder();
          await entry.gate.startAt(path.join(entry.folder, 'gate'));
        } else p.port = await entry.gate.start(p.port);
      }
      realFolder(dir);
      realFolder(path.join(dir, 'chrome'));
      const downloads = p.sandbox && !f.snap ? this._downloads(p) : null;
      if (downloads) fs.mkdirSync(downloads, { recursive: true });
      put(path.join(dir, 'user.js'), userJs(p, tool ? sandbox.GATE : p.port, downloads));
      put(path.join(dir, 'chrome', 'userChrome.css'), chromeCss(p));
      const args = ['--new-instance', '--no-remote', '--profile', dir];
      // (on Windows the program that is started hands over to another one: this makes it wait)
      if (this.platform === 'win32') args.unshift('--wait-for-browser');
      const env = { ...this.env };
      for (const k of Object.keys(env))
        if (/^(MOZ_|ELECTRON_|XRE_|SSLKEYLOGFILE$|(HTTP|HTTPS|ALL|NO)_PROXY$)/i.test(k)) delete env[k];
      const zone = p.way !== 'direct' && !p.strict && this.platform !== 'win32' ? zoneFor(this.country()) : null;
      if (zone) env.TZ = zone;
      const run = tool
        ? sandbox.wrap({
            tool,
            file: f.file,
            args,
            env,
            home: this.home,
            dir,
            downloads: downloads || dir,
            gate: entry.folder,
            id: nodeCrypto
              .createHash('sha256')
              .update('umbra/machine-id/' + p.id)
              .digest('hex')
              .slice(0, 32),
          })
        : { file: f.file, args, env };
      const child = (entry.child = this.start(run.file, run.args, { env: run.env, stdio: 'ignore', detached: true }));
      await new Promise((resolve, reject) => {
        child.once('spawn', resolve);
        child.once('error', reject);
      });
      child.unref();
      child.once('exit', () => this._closed(p, entry));
      if (child.exitCode !== null && child.exitCode !== undefined) this._closed(p, entry);
    } catch (e) {
      this._closed(p, entry);
      if (e.plain) throw e;
      throw new Error(`Firefox did not start: ${e.message}`);
    }
    p.used = Date.now();
    this._save();
    return this.view();
  }
  _closed(p, entry) {
    if (this.open.get(p.id) !== entry) return;
    this.open.delete(p.id);
    if (entry.gate) entry.gate.stop();
    if (entry.folder) fs.rmSync(entry.folder, { recursive: true, force: true });
    if (!p.keep) this._forgetSoon(p);
    this.onChange();
  }
  /** The VPN's state changed. */
  vpnChanged() {
    for (const e of this.open.values()) if (e.gate) e.gate.changed();
  }
  /** Umbra ends. Windows stay open; those that may only use the VPN load nothing more. */
  stop() {
    for (const e of this.open.values()) {
      if (e.gate) e.gate.stop();
      if (e.folder) fs.rmSync(e.folder, { recursive: true, force: true });
    }
  }
}

module.exports = {
  zoneFor,
  FirefoxProfiles,
  prefsOf,
  places,
  COLORS,
};
