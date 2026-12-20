'use strict';
// a full node checks signatures on libuv's thread pool, one thread per core but one (takes effect
// if nothing has used the pool yet; otherwise it keeps libuv's default of 4)
if (!process.env.UV_THREADPOOL_SIZE)
  process.env.UV_THREADPOOL_SIZE = String(
    Math.max(2, Math.min(64, (require('os').availableParallelism?.() ?? require('os').cpus().length) - 1)),
  );
const { app, BrowserWindow, ipcMain, shell, dialog } = require('electron');
const os = require('os');
const { execFile } = require('child_process');
const path = require('path');
const fs = require('fs');
const { UmbraEngine } = require('./src/core/engine');
const { LightEngine } = require('./src/light/engine');
const walletSwitch = require('./src/core/wallet-switch');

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
  'vpnDisable',
  'vpnInstallHelper',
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
  // private payments (experimental; core/shielded-wallet.js)
  'shieldedOverview',
  'shield',
  'sendShielded',
  'unshield',
  'combineShielded',
  'rescanShielded',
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

/** Runs the helper installer with the OS's own administrator prompt. */
function installVpnHelper() {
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
    } else {
      reject(new Error('The system-wide VPN works on Linux and macOS in this version'));
    }
  });
}

function send(channel, payload) {
  if (!win || win.isDestroyed()) return;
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
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  // never navigate the app window away; open external links in the OS browser
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
}

app.whenReady().then(async () => {
  try {
    const net = loadNetworkConfig();
    const dataDir = net
      ? path.join(app.getPath('userData'), 'network-' + net.genesis.chainId)
      : path.join(app.getPath('userData'), EDITION === 'customer' ? 'umbra-wallet' : 'umbra-data');
    engine =
      net && net.light
        ? new LightEngine(dataDir, { edition: EDITION, network: net })
        : new UmbraEngine(dataDir, net ? { edition: EDITION, mode: 'network', network: net } : { edition: EDITION });
  } catch (err) {
    initError = 'Could not read network settings: ' + err.message;
    engine = new UmbraEngine(path.join(app.getPath('userData'), 'umbra-data'), { edition: EDITION });
  }
  engine.on('block', (b) => send('umbra:block', b));
  engine.on('vpn', (v) => send('umbra:vpn', v));
  engine.on('event', (e) => send('umbra:event', e));
  let last = 0;
  engine.on('mesh', (t) => {
    const now = Date.now();
    if (now - last > 250) {
      last = now;
      send('umbra:mesh', t);
    }
  });

  ipcMain.handle('umbra:invoke', async (_e, method, args) => {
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
        ].includes(method) &&
        !engine.running
      )
        throw new Error('wallet locked');
      if (method === 'vpnInstallHelper') return { ok: true, data: await installVpnHelper() };
      if (method === 'walletShelf') {
        // the wallet in use and the others used here before (by address only: no paths go to the page)
        const dir = engine.keystore.dir;
        const cur = engine.keystore.exists() ? engine.keystore.publicInfo().address : null;
        const others = walletSwitch.shelved(dir).filter((w) => w.address !== cur);
        return { ok: true, data: { current: cur, folder: dir, wallets: others.map((w) => w.address) } };
      }
      if (method === 'chooseWalletFile' || method === 'switchWallet') {
        const dir = engine.keystore.dir;
        let file;
        if (method === 'chooseWalletFile') {
          // the person picks the file here; the page never supplies a path
          const pick = await dialog.showOpenDialog(win, {
            title: 'Choose a wallet file (founder.keystore.json)',
            properties: ['openFile', 'showHiddenFiles'],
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
          setTimeout(() => {
            app.relaunch();
            app.exit(0);
          }, 400);
        }
        return { ok: true, data: { ...result, restarting: true } };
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
      return { ok: true, data: await engine[method](args || {}) };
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

app.on('window-all-closed', () => {
  if (engine) engine.stop();
  if (process.platform !== 'darwin') app.quit();
});
