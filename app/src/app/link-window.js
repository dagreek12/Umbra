'use strict';
/**
 * Desktop app only (this file needs Electron, handed in by main.js).
 *
 * Gives src/p2p/browser-link.js its browser: a hidden, sandboxed page of the app whose
 * session sends everything through that module's local proxy, so that Umbra's disguised
 * links are opened by Chromium's own network code and their TLS hello is Chrome's. The
 * page (renderer/link.html) loads no content, runs only its own script, and has one
 * channel of bytes to this process (renderer/link-preload.js).
 *
 * Decoy visits (network/cover-traffic.js) are made with the same network code, through a
 * second session, for the same reason.
 */
const path = require('path');

/** The user agent Chrome of this Chromium version sends, with no app name in it. */
function chromeUserAgent(chromeVersion, platform = process.platform) {
  const major = String(chromeVersion || '').split('.')[0] || '0';
  const os =
    platform === 'darwin'
      ? 'Macintosh; Intel Mac OS X 10_15_7'
      : platform === 'win32'
        ? 'Windows NT 10.0; Win64; x64'
        : 'X11; Linux x86_64';
  return `Mozilla/5.0 (${os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`;
}

const MAX_RESTARTS = 3; // of the page, within a minute; then links use Node's TLS (or none, with 'require')

/**
 * Start the proxy, the session and the page. links: a BrowserLinks. Returns { stop(), reopen() }.
 * appDir: the app's folder (where renderer/ is).
 */
async function startBrowserLinks({ electron, links, appDir, log = () => {} }) {
  const { BrowserWindow, session, ipcMain } = electron;
  const port = await links.start();
  // a session of its own, kept in memory only: what it learns of webhosts' sites ends with the app
  const ses = session.fromPartition('umbra-links');
  await ses.setProxy({ proxyRules: `http://127.0.0.1:${port}`, proxyBypassRules: '<-loopback>' });
  ses.setUserAgent(chromeUserAgent(process.versions.chrome));
  ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  // (tests put a self-signed certificate on their stand-in fronts, as UMBRA_INSECURE_TLS allows Node's TLS)
  if (process.env.UMBRA_INSECURE_TLS === '1') ses.setCertificateVerifyProc((_request, callback) => callback(0));
  try {
    // the WebSocket request names the site itself as its origin, as a page of that site would
    ses.webRequest.onBeforeSendHeaders({ urls: ['wss://*/*'] }, (details, callback) => {
      const requestHeaders = { ...details.requestHeaders };
      try {
        requestHeaders.Origin = 'https://' + new URL(details.url).host;
      } catch (_) {
        /* left as it is */
      }
      callback({ requestHeaders });
    });
  } catch (e) {
    log(`link page: the origin header stays as it is (${e.message})`);
  }

  let win = null;
  let stopped = false;
  const restarts = [];
  const onUp = (event, bytes) => {
    if (win && !win.isDestroyed() && event.sender === win.webContents) links.receive(bytes);
  };
  ipcMain.on('umbra-link:up', onUp);

  const close = () => {
    const w = win;
    win = null;
    if (w && !w.isDestroyed()) w.destroy();
  };
  const open = () => {
    if (stopped || (win && !win.isDestroyed())) return;
    const w = new BrowserWindow({
      show: false,
      width: 320,
      height: 200,
      skipTaskbar: true,
      title: 'Umbra links',
      webPreferences: {
        preload: path.join(appDir, 'renderer', 'link-preload.js'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
        session: ses,
        backgroundThrottling: false, // it is never shown, and must not be slowed for that
        spellcheck: false,
      },
    });
    win = w;
    const wc = w.webContents;
    wc.on('will-navigate', (e) => e.preventDefault());
    wc.setWindowOpenHandler(() => ({ action: 'deny' }));
    links.attach((bytes) => {
      if (!wc.isDestroyed()) wc.send('umbra-link:down', bytes);
    });
    const lost = (why) => {
      if (win !== w) return;
      links.detach(`the link page stopped (${why})`);
      close();
      const now = Date.now();
      while (restarts.length && now - restarts[0] > 60_000) restarts.shift();
      restarts.push(now);
      if (stopped) return;
      if (restarts.length > MAX_RESTARTS) links.fail(`the link page stopped ${restarts.length} times in a minute`);
      else setTimeout(open, 1000);
    };
    wc.on('render-process-gone', (_e, details) => lost(details && details.reason));
    wc.on('did-fail-load', (_e, code, description) => lost(`could not load: ${description || code}`));
    w.on('closed', () => {
      if (win === w) {
        win = null;
        if (!stopped) links.detach('the link page was closed');
      }
    });
    w.loadFile(path.join(appDir, 'renderer', 'link.html')).catch(() => {
      /* did-fail-load says why */
    });
  };
  open();

  return {
    session: ses,
    /** Close the page (the app's window is closing: a hidden window must not keep the app alive). */
    stop() {
      stopped = true;
      ipcMain.removeListener('umbra-link:up', onUp);
      links.detach('shutting down');
      close();
    },
    /** Close the page for now (the app's window was closed) and open it again later. */
    pause() {
      links.detach('the window was closed');
      close();
    },
    reopen: open,
  };
}

/**
 * A fetch for decoy visits that uses Chromium's network code (a session of its own, in
 * memory only), so their TLS hello and HTTP/2 are a browser's too.
 */
function browserFetch({ electron }) {
  const ses = electron.session.fromPartition('umbra-decoys');
  ses.setUserAgent(chromeUserAgent(process.versions.chrome));
  ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
  if (process.env.UMBRA_INSECURE_TLS === '1') ses.setCertificateVerifyProc((_request, callback) => callback(0));
  return (url, init) => ses.fetch(url, init);
}

module.exports = { startBrowserLinks, browserFetch, chromeUserAgent };
