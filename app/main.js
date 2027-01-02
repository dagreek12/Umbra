'use strict';
// a full node checks signatures on libuv's thread pool, one thread per core but one (takes effect
// if nothing has used the pool yet; otherwise it keeps libuv's default of 4)
if (!process.env.UV_THREADPOOL_SIZE)
  process.env.UV_THREADPOOL_SIZE = String(
    Math.max(2, Math.min(64, (require('os').availableParallelism?.() ?? require('os').cpus().length) - 1)),
  );
const { app, BrowserWindow, ipcMain, shell, dialog, clipboard, powerMonitor, session } = require('electron');
const os = require('os');
const { execFile } = require('child_process');
const path = require('path');
const fs = require('fs');
const { UmbraEngine } = require('./src/core/engine');
const { LightEngine } = require('./src/light/engine');
const walletSwitch = require('./src/core/wallet-switch');
const { BrowserLinks, MODES: LINK_MODES } = require('./src/p2p/browser-link');
const { setBrowserLinks } = require('./src/p2p/ws');
const { setBrowserFetch } = require('./src/network/cover-traffic');
const linkWindow = require('./src/app/link-window');
const { PrivacyLock } = require('./src/app/privacy-lock');
const { FirefoxProfiles } = require('./src/app/firefox');
const { OwnRoute, SpreadRoute } = require('./src/app/own-route');
const { ProgramProxy } = require('./src/app/program-proxy');
const { Keystore } = require('./src/core/wallet');
const { Vault, ensureSpare, sameTimes, hideWallet, FILE: SPARE } = require('./src/app/hidden-wallet');
const doctor = require('./src/app/doctor');
const { AlwaysOn, loginItem } = require('./src/app/always-on');
const { SocketHelper, ownerOf } = require('./src/vpn/controller');
const { hostOf } = require('./src/p2p/dns-cache');

// edition.json decides which app this is: "founder" (owner wallet with the 100M
// allocation) or "customer" (personal wallet on a preview network).
let EDITION = 'founder';
try {
  EDITION =
    JSON.parse(fs.readFileSync(path.join(__dirname, 'edition.json'), 'utf8')).edition === 'customer'
      ? 'customer'
      : 'founder';
} catch (_) {
  /* founder */
}

// network.json switches the app from the local devnet/preview to a real network.
// Looked for first in the user's data folder (so a released app can be pointed at a
// network without rebuilding), then next to the app. See deploy/network.example.json.
function loadNetworkConfig() {
  for (const dir of [app.getPath('userData'), __dirname]) {
    const f = path.join(dir, 'network.json');
    if (!fs.existsSync(f)) continue;
    const cfg = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (cfg.mode !== 'network') continue;
    const genesisFile = path.resolve(dir, cfg.genesis || 'genesis.json');
    return { ...cfg, genesis: JSON.parse(fs.readFileSync(genesisFile, 'utf8')), file: f };
  }
  return null;
}

let win = null;
let engine = null;
let initError = null;
let guard = null; // the screen lock (src/app/privacy-lock.js)
let shownDir = null; // the folder of the wallet that is not hidden
let vault = null; // the hidden wallet, while it is open (src/app/hidden-wallet.js)
let always = null; // the start of the session (src/app/always-on.js)
let openHidden = null; // (folder) => an engine for it
let proxy = null; // for single programs (src/app/program-proxy.js)
let browsers = null; // Firefox profiles (src/app/firefox.js)
let linkPage = null; // the hidden page that opens disguised links (src/app/link-window.js)
// UMBRA_SMOKE=1 is for the build machines: the app starts as it always does, in a new, empty
// data folder of its own, makes and opens a wallet there with no network, says so, and ends.
const SMOKE = process.env.UMBRA_SMOKE === '1';
if (SMOKE) {
  app.setPath('userData', fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-smoke-')));
  process.on('uncaughtException', (e) => {
    console.error('SMOKE: failed:', e && e.stack ? e.stack : e);
    app.exit(1);
  });
}
// Whether this is the only Umbra running on this user's data folder. Opened a second time (its
// icon pressed again, or "Open Umbra when you sign in" while it is open), the one that runs comes
// to the front and the second ends: two of them on one wallet would each run a node, a VPN and a
// window of their own on the same files. (VPN_TIDY: the one that runs clears away leftovers of
// the VPN at start, src/vpn/controller.js, tidy().)
const FIRST_INSTANCE = app.requestSingleInstanceLock();
const VPN_TIDY = FIRST_INSTANCE ? { vpnTidy: 'desktop' } : {};
const SECOND = !FIRST_INSTANCE && !SMOKE;
if (SECOND) app.quit();
else
  app.on('second-instance', () => {
    if (!win || win.isDestroyed()) return void (app.isReady() && createWindow());
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
  });

/**
 * Before the app ends with the VPN on: the helper is asked to take the tunnel and its
 * firewall down (engine.stop() asks, or this does), and this resolves when it has answered,
 * four seconds at most. Without the wait the process would be gone before the request, and
 * the tunnel would stay up with nothing behind it. null: there is nothing to wait for.
 */
function vpnOff() {
  let pending = engine && engine.vpnStopping;
  if (!pending && engine && engine.vpn && engine.vpn.enabled) pending = engine.vpn.disable();
  // (closed before the wallet was unlocked: the computer is not left offline)
  if (!pending && always && always.holding) pending = always.release();
  if (!pending) return null;
  return Promise.race([
    Promise.resolve(pending).catch(() => {}),
    new Promise((resolve) => {
      setTimeout(resolve, 4000);
    }),
  ]);
}

/**
 * Disguised links and decoy visits through Chromium's own network code, so that what an
 * internet provider sees of them is what it sees of Chrome. network.json can say
 * "browserTls": "prefer" (the default: Node's TLS if the page can't be had), "require"
 * (no disguised link without it) or "off". Only on a real network: the local preview has
 * no links to disguise.
 */
async function startBrowserTls(net) {
  const mode = net && LINK_MODES.includes(net.browserTls) ? net.browserTls : 'prefer';
  if (!net || mode === 'off') return;
  const note = (text) => {
    console.log(text);
    if (engine && typeof engine._log === 'function') engine._log('net', text);
  };
  const links = new BrowserLinks({ mode, log: note });
  setBrowserLinks(links);
  try {
    linkPage = await linkWindow.startBrowserLinks({
      electron: require('electron'),
      links,
      appDir: __dirname,
      log: note,
    });
    setBrowserFetch(linkWindow.browserFetch({ electron: require('electron') }));
  } catch (e) {
    links.fail(e.message);
  }
}

// Only these engine methods are reachable from the UI.
const METHODS = [
  'status',
  'setup',
  'unlock',
  'overview',
  'blocks',
  'block',
  'meshSnapshot',
  'recentEvents',
  'send',
  'stake',
  'unstake',
  'unjail',
  'registerWebhost',
  'addSite',
  'setLiveCover',
  'requestFaucet',
  'vpnStatus',
  'vpnEnable',
  'setVpnDns',
  'setVpnPay',
  'setDataLimit',
  'setVpnSteady',
  'setVpnCountry',
  'setVpnStay',
  'vpnDisable',
  'vpnInstallHelper',
  'vpnRepair',
  'vpnProblems',
  'vpnFix',
  'vpnCheck',
  'vpnStats',
  'ispView',
  // 0.6.0: receiving privately, contacts, shared accounts, recovery phrase, upgrades, updates
  'restore',
  'restoreChoices',
  'receiveAddresses',
  'newReceiveAddress',
  'paymentRequest',
  'readRequest',
  'payRequest',
  'sendFrom',
  'sweep',
  'notes',
  'findUsedAddresses',
  'contacts',
  'saveContact',
  'removeContact',
  'sharedAccounts',
  'sharedCreate',
  'sharedPropose',
  'sharedProposeMembers',
  'sharedApprove',
  'sharedCancel',
  'sharedFollow',
  'sharedUnfollow',
  'recoveryPhrase',
  'upgrades',
  'checkForUpdate',
  'verifyDownload',
  // another wallet file (Security > Wallet file, and the first screen)
  'walletShelf',
  'chooseWalletFile',
  'switchWallet',
  // a backup of the wallet as one file (Security > Backup, and the first screen)
  'backupWallet',
  'checkBackup',
  'restoreBackup',
  // private payments (experimental; core/shielded-wallet.js)
  'shieldedOverview',
  'newPrivateAddress',
  // view keys (core/shielded-view.js), and how balances are asked for (network/ask.js)
  'viewKey',
  'watchWallet',
  'unwatchWallet',
  'setPrivateLookups',
  'shield',
  'sendShielded',
  'unshield',
  'combineShielded',
  'rescanShielded',
  // moving coins in and out in standard parts at random times (core/shielded-parts.js)
  'partsPlan',
  'startParts',
  'stopParts',
  // the screen lock, the clipboard and screenshots (src/app/privacy-lock.js; answered here)
  'privacy',
  'setPrivacy',
  'lockScreen',
  'unlockScreen',
  'copyText',
  'phraseHidden',
  // a second wallet behind another passphrase (src/app/hidden-wallet.js; answered here)
  'hidden',
  'hideWallet',
  // how payments between notes leave (network/route.js), and taking back one that has not left
  'setPrivateRoute',
  // ...and how payments that show this wallet's address leave (core/public-route.js)
  'setPublicRoute',
  'cancelShielded',
  // the start of the session (src/app/always-on.js; answered here)
  'startup',
  'setStartup',
  'letOnline',
  // Firefox profiles (src/app/firefox.js; answered here)
  'browsers',
  'browserCreate',
  'browserChange',
  'browserOpen',
  'browserDelete',
  'browserChoose',
  // a proxy for single programs (src/app/program-proxy.js; answered here)
  'programProxy',
  'setProgramProxy',
  // a light wallet that was away too long starts again from a checkpoint (src/light/client.js)
  'useCheckpoint',
];

// Files for the VPN helper live outside the app archive so a root installer can read them.
function vpnFiles() {
  const base = app.isPackaged ? path.join(process.resourcesPath, 'vpn') : path.join(__dirname, 'deploy', 'vpn');
  const helper = app.isPackaged
    ? path.join(process.resourcesPath, 'vpn', 'vpn-helper.js')
    : path.join(__dirname, 'scripts', 'vpn-helper.js');
  return { base, helper };
}

/** The user who is signed in here: whoever the administrator is, the helper takes orders from this one. */
function windowsUser() {
  return new Promise((resolve, reject) => {
    execFile(
      path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'whoami.exe'),
      ['/user', '/fo', 'csv', '/nh'],
      { timeout: 10_000 },
      (err, said) => {
        const sid = /"(S-1-5-21(?:-\d{1,10}){4})"/.exec(String(said));
        if (err || !sid) reject(new Error('could not tell which Windows user this is'));
        else resolve(sid[1]);
      },
    );
  });
}

/** One of the scripts in deploy/vpn/windows, after Windows has asked for an administrator. Gives its last line. */
function runElevated(name, args = []) {
  const sys = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
  const script = path.join(vpnFiles().base, 'windows', name);
  const log = path.join(app.getPath('temp'), `umbra-vpn-${process.pid}-${Date.now()}.txt`);
  const q = (x) => "'" + String(x).replace(/'/g, "''") + "'";
  // (what the elevated window says goes to a file: it cannot be read from here directly)
  const inner = `& { try { & ${q(script)} ${args.join(' ')} *>&1 | Out-File -Encoding utf8 ${q(log)}; exit $LASTEXITCODE } catch { $_.Exception.Message | Out-File -Append -Encoding utf8 ${q(log)}; exit 1 } }`;
  const outer = `$p = Start-Process -FilePath ${q(path.join(sys, 'WindowsPowerShell\\v1.0\\powershell.exe'))} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','${Buffer.from(inner, 'utf16le').toString('base64')}'; exit $p.ExitCode`;
  return new Promise((resolve, reject) => {
    execFile(
      path.join(sys, 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      ['-NoProfile', '-Command', outer],
      // (without the module folders of another PowerShell version, should Umbra have been started from one)
      {
        timeout: 600_000,
        windowsHide: true,
        env: Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath')),
      },
      (e) => {
        let text = '';
        try {
          text = fs.readFileSync(log, 'utf8').replace(/^\ufeff/, '');
          fs.rmSync(log, { force: true });
        } catch (_) {
          /* the question for an administrator was answered with no */
        }
        const last = text.trim().split(/\r?\n/).pop();
        if (e) reject(new Error(last || 'Nothing was changed: Windows needs an administrator to say yes'));
        else resolve(last);
      },
    );
  });
}

/** The VPN page's repairs. Only with the VPN off: a kill switch would be gone in the middle of it. */
let repairing = false;
async function repairVpn(what) {
  if (!['helper', 'wireguard'].includes(what)) throw new Error('unknown repair');
  if (what === 'wireguard' && process.platform !== 'win32') throw new Error('this is for Windows');
  if (repairing) throw new Error('a repair is running already');
  if (engine && engine.vpn && engine.vpn.enabled) throw new Error('Turn the VPN off first');
  repairing = true;
  try {
    if (what === 'wireguard') return { said: await runElevated('reinstall-wireguard-windows.ps1') };
    await installVpnHelper(true);
    return { said: 'The VPN helper was reinstalled.' };
  } finally {
    repairing = false;
  }
}

/** "Find the problem": what keeps the VPN from working here (src/app/doctor.js). */
async function vpnProblems() {
  if (!engine.vpn || !engine.webhosts) throw new Error('this needs the main network');
  return doctor.examine(await doctor.look({ engine, always }));
}
const fixVpn = (id) =>
  doctor.fix(id, { engine, always, repair: repairVpn, setClock: () => runElevated('set-clock-windows.ps1') });

/** Runs the helper installer with the OS's own administrator prompt. fresh: without what an earlier one left (Windows). */
function installVpnHelper(fresh = false) {
  const { base, helper } = vpnFiles();
  const user = os.userInfo().username;
  return new Promise((resolve, reject) => {
    const done = (err, stdout, stderr) =>
      err
        ? reject(
            new Error(
              String(stderr || stdout || err.message)
                .trim()
                .split('\n')
                .pop(),
            ),
          )
        : resolve({ installed: true });
    if (process.platform === 'linux') {
      execFile(
        'pkexec',
        ['bash', path.join(base, 'install-helper-linux.sh'), process.execPath, helper, user],
        { timeout: 180_000 },
        done,
      );
    } else if (process.platform === 'darwin') {
      const q = (x) => "'" + String(x).replace(/'/g, "'\\''") + "'";
      const cmd = ['bash', q(path.join(base, 'install-helper-macos.sh')), q(process.execPath), q(helper), q(user)].join(
        ' ',
      );
      execFile(
        'osascript',
        ['-e', `do shell script ${JSON.stringify(cmd)} with administrator privileges`],
        { timeout: 180_000 },
        done,
      );
    } else if (process.platform === 'win32') {
      windowsUser()
        .then((sid) => runElevated('install-helper-windows.ps1', [sid, ...(fresh ? ['-Fresh'] : [])]))
        .then(() => resolve({ installed: true }), reject);
    } else {
      reject(new Error('The system-wide VPN works on Windows, macOS and Linux'));
    }
  });
}

function send(channel, payload) {
  if (!win || win.isDestroyed()) return;
  if (guard && guard.locked && channel !== 'umbra:lock') return; // a locked screen is told nothing
  // the mesh picture's ticks (several a second on a test network) are of no use to a window
  // nobody can see: the next one after it is shown again brings the picture up to date
  if (channel === 'umbra:mesh' && (win.isMinimized() || !win.isVisible())) return;
  win.webContents.send(channel, payload);
}

function createWindow() {
  win = new BrowserWindow({
    width: 1380,
    height: 880,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#1b1830',
    title: 'Umbra',
    icon: path.join(__dirname, 'assets', 'icon.png'),
    titleBarStyle: process.platform === 'darwin' ? 'hiddenInset' : 'default',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  if (guard) guard.shield();
  win.webContents.on('input-event', () => guard && !guard.locked && guard.used());
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  if (SMOKE) {
    win.webContents.once('did-fail-load', (_e, code, text) => {
      console.error(`SMOKE: failed: the window did not load (${code} ${text})`);
      app.exit(1);
    });
    win.webContents.once('did-finish-load', () =>
      setTimeout(async () => {
        // a wallet made and opened by the app as it is shipped (from 1.10.0 to 1.13.0 that failed,
        // in Electron only, and nothing here noticed)
        try {
          if (initError || !engine) throw new Error(initError || 'no engine');
          await engine.setup('smoke-test-passphrase');
          if (!engine.running) throw new Error('the wallet is not running');
          console.log('SMOKE: a wallet was made and opened');
        } catch (e) {
          console.error(`SMOKE: failed: no wallet: ${e && e.stack ? e.stack : e}`);
          return void app.exit(1);
        }
        console.log(
          `SMOKE: app started (${EDITION}, ${engine ? engine.constructor.name : 'no engine'}, ${initError ? 'init error: ' + initError : 'init ok'})`,
        );
        app.quit();
      }, 2000),
    );
  }
  // (the hidden link page goes with the window: a window nobody sees must not keep the app open)
  win.on('closed', () => {
    if (linkPage) linkPage.pause();
  });
  if (linkPage) linkPage.reopen();
  // never navigate the app window away; open external links in the OS browser
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
}

// No window of the app gets a webview, or permissions such as the camera, the microphone, the
// location or notifications: none of them needs any, so nothing that got into one could ask.
// (The clipboard is written by the main process, src/app ... copyText, and needs no permission.)
app.on('web-contents-created', (_e, wc) => {
  wc.on('will-attach-webview', (ev) => ev.preventDefault());
  wc.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
});
app.whenReady().then(async () => {
  if (SECOND) return; // (it is ending: the Umbra that runs came to the front)
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  try {
    const net = loadNetworkConfig();
    if (SMOKE && net) Object.assign(net, { seeds: [], listen: false }); // (the test's wallet stays off the real network)
    await startBrowserTls(net);
    const dataDir = net
      ? path.join(app.getPath('userData'), 'network-' + net.genesis.chainId)
      : path.join(app.getPath('userData'), EDITION === 'customer' ? 'umbra-wallet' : 'umbra-data');
    // (a hidden wallet is opened in an engine of its own, with the same choices)
    const makeLight = (dir) =>
      new LightEngine(dir, {
        edition: EDITION,
        network: net,
        parts: true,
        ...VPN_TIDY,
        ownerDir: dataDir,
        idle: () => !win || win.isDestroyed() || win.isMinimized() || !win.isVisible() || !win.isFocused(),
        vpnHeld: () => !!always && always.holding,
      });
    openHidden = (dir) => makeLight(dir);
    engine =
      net && net.light
        ? makeLight(dataDir)
        : new UmbraEngine(
            dataDir,
            net
              ? { edition: EDITION, mode: 'network', network: net, parts: true, standIn: true, ...VPN_TIDY }
              : { edition: EDITION, parts: true },
          );
  } catch (err) {
    initError = 'Could not read network settings: ' + err.message;
    engine = new UmbraEngine(path.join(app.getPath('userData'), 'umbra-data'), { edition: EDITION });
  }
  if (engine instanceof LightEngine && FIRST_INSTANCE && !SMOKE) {
    always = new AlwaysOn({
      file: path.join(app.getPath('userData'), 'always-on.json'),
      helper: new SocketHelper(),
      owner: ownerOf(engine.dir + ':desktop'),
      login: loginItem({ app, home: os.homedir() }),
      hosts: () => {
        const far = [
          ...(engine.net.seeds || []),
          ...(engine.webhosts ? [...engine.webhosts.values()].map((w) => w && w.endpoint) : []),
        ];
        return [...new Set(far.map(hostOf).filter(Boolean))];
      },
    });
    const held = always.start().catch(() => false);
    held.then((on) => on && send('umbra:startup', always.view()));
    setInterval(() => engine.running && always.learn(), 60_000).unref();
  }
  guard = new PrivacyLock({
    file: path.join(app.getPath('userData'), 'privacy.json'),
    check: (pass) => void engine.keystore.unlock(pass),
    clipboard,
    protect: (on) => {
      if (win && !win.isDestroyed()) win.setContentProtection(on);
    },
    onChange: (locked) => send('umbra:lock', { locked }),
  });
  setInterval(() => {
    if (engine && engine.running) guard.tick(false); // (in use: a key, a click or the mouse in the window, createWindow)
  }, 5000).unref();
  for (const ev of ['lock-screen', 'suspend'])
    powerMonitor.on(ev, () => {
      if (engine && engine.running && guard.set.lockMinutes > 0) guard.lock();
    });
  const routeEnds = new Set(); // (each route ends at another webhost, as far as there are enough)
  const ownRoute = (stay = null, used = routeEnds) =>
    new OwnRoute({
      stay,
      mesh: () => (engine.running ? engine.mesh : null),
      used,
      blocked: (name) => !!(engine.vpn && engine.vpn.names && engine.vpn.names.block && engine.vpn.names.blocked(name)),
    });
  // (a profile's own route that need not end at one webhost: a different exit for each website)
  const profileRoute = (stay = null) => (stay ? ownRoute(stay) : new SpreadRoute({ make: (used) => ownRoute(null, used) }));
  browsers = new FirefoxProfiles({
    dir: path.join(app.getPath('userData'), 'browser'),
    vpn: () =>
      engine.vpn && engine.vpn.status
        ? { enabled: engine.vpn.enabled, state: engine.vpn.status.state }
        : { enabled: false, state: 'off' },
    inside: (ip) => !!engine.vpn && engine.vpn.inside(ip),
    onChange: () => send('umbra:browsers', {}),
    downloads: app.getPath('downloads'),
    route: profileRoute,
    country: () => (engine && typeof engine.vpnCountry === 'function' ? engine.vpnCountry() : null),
  });
  proxy = new ProgramProxy({ file: path.join(app.getPath('userData'), 'program-proxy.json'), route: () => ownRoute() });
  const attach = () => {
    engine.on('block', (b) => send('umbra:block', b));
    engine.on('vpn', (v) => {
      browsers.vpnChanged();
      send('umbra:vpn', v);
    });
    engine.on('event', (e) => send('umbra:event', e));
    let last = 0;
    engine.on('mesh', (t) => {
      const now = Date.now();
      if (now - last > 250) {
        last = now;
        send('umbra:mesh', t);
      }
    });
  };
  attach();
  if (engine instanceof LightEngine && !SMOKE) {
    shownDir = engine.dir;
    ensureSpare(shownDir);
  }

  ipcMain.handle('umbra:invoke', async (e, method, args) => {
    // (only the app's own window: the hidden link page, or any other, has no say over the wallet)
    if (!win || win.isDestroyed() || e.sender !== win.webContents) return { ok: false, error: 'not this window' };
    if (!METHODS.includes(method)) return { ok: false, error: 'unknown method' };
    if (initError) return { ok: false, error: initError };
    try {
      // (these are the calls of the first screen: there is no unlocked wallet yet)
      if (
        ![
          'status',
          'setup',
          'restore',
          'restoreChoices',
          'unlock',
          'walletShelf',
          'chooseWalletFile',
          'switchWallet',
          'checkBackup',
          'restoreBackup',
          'startup',
          'letOnline',
        ].includes(method) &&
        !engine.running
      )
        throw new Error('wallet locked');
      if (method === 'startup') return { ok: true, data: always ? always.view() : null };
      if (method === 'letOnline') return { ok: true, data: always && !engine.running ? await always.release() : null };
      if (method === 'privacy') return { ok: true, data: guard.view() };
      if (method === 'unlockScreen') return { ok: true, data: guard.unlock((args || {}).password) };
      if (guard.locked && method === 'status') return { ok: true, data: { phase: 'running', locked: true } };
      if (guard.locked) throw new Error('screen locked');
      if (method === 'setPrivacy') return { ok: true, data: guard.change(args) };
      if (method === 'lockScreen') return { ok: true, data: (guard.lock(), guard.view()) };
      if (method === 'copyText') return { ok: true, data: guard.copy((args || {}).text) };
      if (method === 'phraseHidden') return { ok: true, data: (guard.showing(false), guard.view()) };
      if (method === 'recoveryPhrase') {
        const words = await engine.recoveryPhrase(args || {});
        guard.showing(true); // (left out of screenshots before the page has the words)
        return { ok: true, data: words };
      }
      if (method === 'setStartup') {
        if (!always) throw new Error('this needs the main network');
        return { ok: true, data: always.change(args || {}) };
      }
      if (method === 'programProxy') return { ok: true, data: proxy.view() };
      if (method === 'setProgramProxy') return { ok: true, data: await proxy.change(args || {}) };
      if (method === 'browsers') return { ok: true, data: browsers.view() };
      if (method === 'browserCreate') return { ok: true, data: browsers.create(args || {}) };
      if (method === 'browserChange') return { ok: true, data: browsers.change(args || {}) };
      if (method === 'browserOpen') return { ok: true, data: await browsers.launch(args || {}) };
      if (method === 'browserDelete') return { ok: true, data: browsers.remove(args || {}) };
      if (method === 'browserChoose') {
        // the person picks the program here; the page never supplies a path
        const pick = await dialog.showOpenDialog(win, {
          title: 'Choose the Firefox program',
          properties: ['openFile'],
        });
        if (pick.canceled || !pick.filePaths.length) return { ok: true, data: browsers.view() };
        return { ok: true, data: browsers.choose(pick.filePaths[0]) };
      }
      if (method === 'vpnEnable' && repairing) throw new Error('Wait until the repair is done');
      if (method === 'vpnProblems') return { ok: true, data: await vpnProblems() };
      if (method === 'vpnFix') return { ok: true, data: await fixVpn(args && args.id) };
      if (method === 'vpnRepair') return { ok: true, data: await repairVpn(args && args.what) };
      if (method === 'vpnInstallHelper') return { ok: true, data: await installVpnHelper() };
      if (method === 'walletShelf') {
        // the wallet in use and the others used here before (by address only: no paths go to the page)
        const dir = engine.keystore.dir;
        const cur = engine.keystore.exists() ? engine.keystore.publicInfo().address : null;
        const others = walletSwitch.shelved(dir).filter((w) => w.address !== cur);
        return { ok: true, data: { current: cur, folder: dir, wallets: others.map((w) => w.address) } };
      }
      // (these move the wallet's folder about, and the hidden one has none)
      if (vault && ['chooseWalletFile', 'switchWallet', 'restoreBackup'].includes(method))
        throw new Error('close Umbra and open your other wallet first');
      if (method === 'chooseWalletFile' || method === 'switchWallet') {
        const dir = engine.keystore.dir;
        let file;
        if (method === 'chooseWalletFile') {
          // the person picks the file here; the page never supplies a path
          const pick = await dialog.showOpenDialog(win, {
            title: 'Choose a wallet file (founder.keystore.json)',
            // (Electron 43 took "showHiddenFiles" away on Linux, where the dialog has its own switch for it)
            properties: process.platform === 'linux' ? ['openFile'] : ['openFile', 'showHiddenFiles'],
            filters: [
              { name: 'Umbra wallet', extensions: ['json'] },
              { name: 'All files', extensions: ['*'] },
            ],
          });
          if (pick.canceled || !pick.filePaths.length) return { ok: true, data: { cancelled: true } };
          file = pick.filePaths[0];
        } else {
          const want = String((args || {}).address || '');
          const w = walletSwitch.shelved(dir).find((x) => x.address === want);
          if (!w) throw new Error('that wallet is not kept on this computer');
          file = w.file;
        }
        // checked before anything stops or moves: a file that isn't a wallet changes nothing
        const chosen = walletSwitch.readKeystore(file);
        if (engine.keystore.exists() && engine.keystore.publicInfo().address === chosen.address)
          throw new Error('Umbra is already using that wallet');
        engine.stop();
        let result;
        try {
          result = walletSwitch.switchWallet(dir, file);
        } finally {
          // start again either way: with the chosen wallet, or (if a move failed) as it was
          // (once the VPN, if it was on, is down)
          Promise.resolve(vpnOff()).then(() =>
            setTimeout(() => {
              app.relaunch();
              app.exit(0);
            }, 400),
          );
        }
        return { ok: true, data: { ...result, restarting: true } };
      }
      if (method === 'backupWallet' || method === 'checkBackup' || method === 'restoreBackup') {
        const backup = require('./src/core/backup');
        const dir = engine.keystore.dir;
        const typed = (args || {}).password;
        const pass = typeof typed === 'string' && typed ? typed : undefined;
        if (method === 'backupWallet') {
          if (!engine.keystore.exists()) throw new Error('there is no wallet here to back up');
          // a backup only helps someone who can open it: the passphrase is tried on the copy,
          // and before the dialog, so that a wrong one does not cost a trip through it
          if (pass === undefined) throw new Error('type your passphrase first');
          backup.makeBackup(dir, { passphrase: pass });
          // the person chooses where; the page never supplies a path
          const pick = await dialog.showSaveDialog(win, {
            title: 'Save a backup of this wallet',
            defaultPath: path.join(app.getPath('documents'), backup.backupName(engine.keystore.publicInfo().address)),
            filters: [{ name: 'Umbra wallet backup', extensions: ['umbrabackup'] }],
            properties: ['createDirectory', 'showOverwriteConfirmation'],
          });
          if (pick.canceled || !pick.filePath) return { ok: true, data: { cancelled: true } };
          const r = backup.writeBackup(dir, pick.filePath, {
            passphrase: pass,
            chainId: engine.chainId || null,
            app: app.getVersion(),
            overwrite: true, // (the dialog has asked)
          });
          return { ok: true, data: { ...r, name: path.basename(r.file), folder: path.dirname(r.file) } };
        }
        const pick = await dialog.showOpenDialog(win, {
          title: method === 'checkBackup' ? 'Choose a wallet backup to check' : 'Choose the wallet backup to restore',
          properties: ['openFile'],
          filters: [
            { name: 'Umbra wallet backup', extensions: ['umbrabackup'] },
            { name: 'All files', extensions: ['*'] },
          ],
        });
        if (pick.canceled || !pick.filePaths.length) return { ok: true, data: { cancelled: true } };
        const file = pick.filePaths[0];
        // read and checked whole before anything else happens: a file that is not a backup changes nothing
        const b = backup.readBackup(file, pass === undefined ? {} : { passphrase: pass });
        const about = {
          name: path.basename(file),
          address: b.address,
          created: b.created,
          app: b.app,
          chainId: b.chainId,
          files: b.files,
          opens: b.opens,
        };
        if (method === 'checkBackup') return { ok: true, data: about };
        if (b.opens !== true)
          throw new Error(
            b.opens === false
              ? 'that passphrase does not open the wallet in this backup'
              : 'type the passphrase of the wallet in the backup first',
          );
        const current = engine.keystore.exists() ? engine.keystore.publicInfo().address : null;
        const sure = await dialog.showMessageBox(win, {
          type: 'question',
          buttons: ['Restore and restart', 'Cancel'],
          defaultId: 1,
          cancelId: 1,
          message: `Restore wallet ${b.address}?`,
          detail: `From a backup made ${b.created ? new Date(b.created).toLocaleString() : 'at an unknown time'}. ${
            current
              ? current === b.address
                ? 'It is the wallet in use now: its files as they are today are kept aside, and the ones from the backup take their place.'
                : 'The wallet in use now is kept on this computer with its addresses and contacts; you can switch back under Security.'
              : ''
          } Umbra restarts and asks for the passphrase.`,
        });
        if (sure.response !== 0) return { ok: true, data: { cancelled: true } };
        engine.stop();
        let result;
        try {
          result = backup.restoreBackup(dir, file, { passphrase: pass });
        } finally {
          // start again either way: with the restored wallet, or (if it failed) as it was
          Promise.resolve(vpnOff()).then(() =>
            setTimeout(() => {
              app.relaunch();
              app.exit(0);
            }, 400),
          );
        }
        return { ok: true, data: { ...about, ...result, restarting: true } };
      }
      if (method === 'verifyDownload') {
        // the person picks the file here; the page never supplies a path
        const pick = await dialog.showOpenDialog(win, {
          title: 'Choose the Umbra installer you downloaded',
          properties: ['openFile'],
        });
        if (pick.canceled || !pick.filePaths.length) return { ok: true, data: { cancelled: true } };
        const file = pick.filePaths[0];
        const r = require('./src/core/updates').verifyDownload(file, path.basename(file));
        return { ok: true, data: { ...r, name: path.basename(file) } };
      }
      if (method === 'hidden') return { ok: true, data: { here: engine instanceof LightEngine, open: !!vault } };
      if (method === 'hideWallet') {
        const { password, show } = args || {};
        if (!(engine instanceof LightEngine)) throw new Error('this needs a wallet on the main network');
        if (vault) throw new Error('this wallet is hidden already');
        if (engine.pendingTx.size) throw new Error('a payment is still on its way: try again when it has arrived');
        const dir = engine.dir;
        engine.keystore.unlock(String(password || '')); // (throws before anything stops)
        engine.stop();
        try {
          hideWallet({ dir, passphrase: password, show, Keystore });
        } finally {
          Promise.resolve(vpnOff()).then(() =>
            setTimeout(() => {
              app.relaunch();
              app.exit(0);
            }, 400),
          );
        }
        return { ok: true, data: { restarting: true } };
      }
      let data;
      try {
        data = await engine[method](args || {});
      } catch (e) {
        // (the wallet here does not open with it: perhaps a hidden one does)
        const typed = String(typeof args === 'string' ? args : (args || {}).password || '');
        const found =
          method === 'unlock' && /wrong passphrase/.test(e.message) && openHidden && engine instanceof LightEngine
            ? Vault.open(path.join(engine.dir, SPARE), typed)
            : null;
        if (!found) throw e;
        const shown = engine;
        try {
          engine = openHidden(found.mount());
          await engine.init();
          data = await engine.unlock(typed);
          vault = found;
          shown.removeAllListeners();
          attach();
        } catch (x) {
          if (found.folder) found.folder.unmount();
          engine = shown;
          throw x;
        }
      }
      if (always && method === 'vpnEnable') always.used(args || {});
      if (['unlock', 'setup', 'restore'].includes(method) && engine.running)
        proxy.start().catch((e) => engine._log('error', `The proxy for single programs did not start: ${e.message}`));
      if (always && ['unlock', 'setup', 'restore'].includes(method) && engine.running) {
        const on = always.handOver();
        // (the page is not kept waiting: the VPN page shows how it goes)
        if (on)
          Promise.resolve(engine.vpnEnable(on)).catch((e) => {
            engine._log('error', `Always on: the VPN did not start: ${e.message}`);
            always.why = e.message;
          });
      }
      return { ok: true, data };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  });

  try {
    await engine.init();
  } catch (err) {
    initError = initError || err.message;
    console.error(err);
  }
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

// The window closed: Umbra ends, on macOS too. (Kept running there, as Mac apps often are, it
// stopped its node and VPN all the same, and a window opened again from the Dock showed a wallet
// that no longer ran.)
app.on('window-all-closed', () => {
  if (engine) engine.stop();
  app.quit();
});

// Quitting with the VPN on waits for the helper to take it down (see vpnOff).
let leaving = false;
app.on('will-quit', () => {
  // (after the engine has stopped, and written what it had to write)
  if (vault)
    try {
      vault.close();
    } catch (e) {
      console.error('hidden wallet:', e.message);
    }
  vault = null;
  if (shownDir) sameTimes(shownDir);
});
app.on('before-quit', (e) => {
  if (engine) engine.stop();
  if (browsers) browsers.stop();
  if (proxy) proxy.stop();
  if (guard) guard.wipe(); // what was copied here does not outlive the app
  if (leaving) return;
  const off = vpnOff();
  if (!off) return;
  e.preventDefault();
  leaving = true;
  off.then(() => app.quit());
});
