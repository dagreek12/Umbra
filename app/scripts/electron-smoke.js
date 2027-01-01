'use strict';
/*
 * The desktop app's own parts, tried in Electron itself:
 *
 *   npx electron scripts/electron-smoke.js
 *   (Linux without a display: xvfb-run -a npx electron scripts/electron-smoke.js)
 *
 * The other tests run in Node and cannot see these: the app's window with its sandbox and
 * bridge, the hidden page that opens disguised links with Chromium's network code
 * (src/app/link-window.js, src/p2p/browser-link.js), and decoy visits made with it. Each is
 * run for real against servers on this machine, and the TLS hello that leaves is read back:
 * it must be Chrome's.
 *
 * Prints one line per check and ends with "SMOKE RESULT: ok" (exit 0) or
 * "SMOKE RESULT: failed" (exit 1).
 */
let electron = null;
try {
  electron = require('electron');
} catch (_) {
  /* not installed: said below */
}
if (!electron || typeof electron === 'string' || !electron.app) {
  console.error('This test runs in Electron: npx electron scripts/electron-smoke.js');
  process.exit(2);
}
const { app, BrowserWindow, ipcMain } = electron;
const fs = require('fs');
const os = require('os');
const net = require('net');
const tls = require('tls');
const path = require('path');
const https = require('https');
const assert = require('assert');

process.env.UMBRA_INSECURE_TLS = '1'; // the stand-in fronts' certificate is self-signed
const ROOT = path.resolve(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-smoke-'));
app.setPath('userData', tmp); // nothing of a real wallet is touched
const cert = require('./test-cert');
const H = require('../src/p2p/tls-hello');
const C = require('../src/core/crypto');
const ws = require('../src/p2p/ws');
const { P2PNode } = require('../src/p2p/node');
const { newKeypair } = require('../src/core/wallet');
const { BrowserLinks, BrowserSocket } = require('../src/p2p/browser-link');
const { CoverTraffic, setBrowserFetch } = require('../src/network/cover-traffic');
const linkWindow = require('../src/app/link-window');

let n = 0;
const ok = (m) => console.log(`  ok ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return;
    await sleep(50);
  }
  throw new Error('timed out waiting for ' + what);
}
const BASE = 32300 + Math.floor(Math.random() * 300);
const major = String(process.versions.chrome).split('.')[0];

async function run() {
  console.log(
    `Electron ${process.versions.electron}, Chromium ${process.versions.chrome}, Node ${process.versions.node}, ${process.platform}`,
  );
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);

  // 1. the app's window: loads, sandboxed, and the page has the bridge and nothing of Node
  {
    ipcMain.handle('umbra:invoke', async () => ({ ok: false, error: 'smoke test' }));
    const win = new BrowserWindow({
      show: false,
      webPreferences: {
        preload: path.join(ROOT, 'preload.js'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
      },
    });
    await win.loadFile(path.join(ROOT, 'renderer', 'index.html'));
    const got = await win.webContents.executeJavaScript(
      '({ bridge: typeof window.umbra === "object" && typeof window.umbra.invoke === "function", req: typeof require, proc: typeof process, title: document.title })',
    );
    assert.deepStrictEqual(got, { bridge: true, req: 'undefined', proc: 'undefined', title: 'Umbra' });
    win.destroy();
    ok("the app's window loads in the sandbox, with its bridge and without Node");
  }

  // 1b. the VPN page in that window: its three typefaces come from the app's own folder (the
  // page's content policy allows nothing else), and it draws what the meter gives it
  {
    const { EventEmitter } = require('events');
    const { TunnelMeter } = require('../src/vpn/meter');
    let clock = Date.now() - 60_000;
    const c = {
      rxBytes: 0,
      txBytes: 0,
      rxPackets: 0,
      txPackets: 0,
      rxDropped: 0,
      txDropped: 0,
      rxErrors: 0,
      txErrors: 0,
    };
    const vpn = Object.assign(new EventEmitter(), {
      routing: false,
      helper: {
        handle: async () => ({
          version: 4,
          up: true,
          ifname: 'umbra0',
          handshake: Math.floor(clock / 1000) - 9,
          counts: null,
        }),
      },
      st: {
        enabled: false,
        killSwitch: false,
        supported: true,
        firewall: { available: true, on: false },
        state: 'off',
      },
      info() {
        return this.st;
      },
      set(x) {
        this.st = { ...this.st, ...x };
        this.emit('status', this.st);
      },
    });
    const meter = new TunnelMeter({
      vpn,
      now: () => clock,
      platform: 'linux',
      read: async (name) => (name === 'umbra0' ? { name, mtu: 1420, ...c } : null), // (umbra1: only while two tunnels take turns)
    });
    vpn.set({
      enabled: true,
      killSwitch: true,
      firewall: { available: true, on: true, armed: true },
      dnsBy: 'firewall',
      state: 'waiting',
    });
    clock += 4000;
    vpn.routing = true;
    vpn.set({
      state: 'connected',
      via: 'peer-52ffe0',
      since: clock,
      country: 'DE',
      webhostIp: '203.0.113.24',
      webhostHost: 'host1.example.org',
      webhostAddr: 'umb1' + '5e'.repeat(20),
      expires: clock + 240_000,
      outside: 4,
    });
    for (let i = 0; i < 6; i++) {
      clock += 1000;
      c.rxBytes += 125_000; // a megabit a second down, a tenth of it up
      c.txBytes += 12_500;
      c.rxPackets += 100;
      c.txPackets += 50;
      await meter.tick();
    }
    ipcMain.removeHandler('umbra:invoke');
    ipcMain.handle('umbra:invoke', async (_e, method) =>
      method === 'vpnStats'
        ? { ok: true, data: meter.snapshot() }
        : method === 'vpnStatus'
          ? {
              ok: true,
              data: {
                available: true,
                ...vpn.info(),
                countries: { want: 'DE', seen: 'DE', list: [{ cc: 'DE', n: 2 }] },
                probe: { helper: true, version: 4 },
              },
            }
          : { ok: false, error: 'smoke test' },
    );
    const win = new BrowserWindow({
      show: false,
      webPreferences: {
        preload: path.join(ROOT, 'preload.js'),
        contextIsolation: true,
        nodeIntegration: false,
        sandbox: true,
      },
    });
    await win.loadFile(path.join(ROOT, 'renderer', 'index.html'));
    const got = await win.webContents.executeJavaScript(`(async () => {
      const refused = [];
      document.addEventListener('securitypolicyviolation', (e) => refused.push(e.violatedDirective + ' ' + e.blockedURI));
      const faces = await Promise.all(
        ['600 20px "Chakra Petch"', '500 16px "Chakra Petch"', '400 15px "Instrument Sans"', '700 15px "Instrument Sans"', '400 14px "JetBrains Mono"'].map((f) =>
          document.fonts.load(f).then((l) => l.length, () => -1),
        ),
      );
      window.renderVpn(await window.umbra.invoke('vpnStatus').then((r) => r.data));
      window.vpnPage.show();
      await new Promise((r) => setTimeout(r, 500));
      window.vpnPage.hide();
      window.umbraConsole.add({ kind: 'vpn', text: 'a line for the console' });
      for (let i = 0; i < 100 && !document.querySelector('#dock-log li:last-child span'); i++) await new Promise((r) => setTimeout(r, 50));
      const text = (s) => document.querySelector(s).textContent;
      return {
        refused,
        faces,
        nav: !!document.querySelector('.nav[data-view="vpn"]'),
        state: text('#vpn-state').slice(0, 70),
        place: text('#vp-place'),
        trail: [...document.querySelectorAll('#vp-trail .vp-seg')].map((x) => x.className.replace('vp-seg', '').trim() || 'tunnel'),
        down: text('#vp-down'),
        up: text('#vp-up'),
        left: /^[0-3]:[0-5][0-9]$/.test(text('#vp-left')),
        graph: document.querySelector('#vp-g-down').getAttribute('points').split(' ').length,
        around: document.querySelectorAll('#vp-around li').length,
        on: document.querySelector('#vpn-on').checked,
        dial: document.querySelector('.vp-power').dataset.look + ' ' + /^next in [0-3]:[0-5][0-9]$/.test(text('#vp-dial-sub')),
        ring: parseFloat(document.querySelector('#vp-dial-left').style.strokeDashoffset) > 0,
        console: document.querySelector('#dock-log li:last-child span').textContent,
      };
    })()`);
    meter.stop();
    win.destroy();
    assert.deepStrictEqual(got, {
      refused: [],
      faces: [1, 1, 1, 1, 1],
      nav: true,
      state: 'Everything this computer sends leaves through a webhost in Germany. Um',
      place: 'Germany',
      trail: ['off tight', 'nowhere', 'now'],
      down: '1.00',
      up: '0.10',
      left: true,
      graph: 6,
      around: 4,
      on: true,
      dial: 'on true',
      ring: true,
      console: 'a line for the console',
    });
    ok('the VPN page draws where the tunnel comes out and its counters, with typefaces loaded from the app itself');
  }

  // a node with a disguised entrance behind a TLS front that notes each WebSocket request
  const WS = BASE + 1;
  const TLS = BASE + 2;
  const SECRET = '/assets/' + require('crypto').randomBytes(8).toString('hex');
  const requests = [];
  const front = tls
    .createServer(cert, (s) => {
      const up = net.connect(WS, '127.0.0.1');
      s.once('data', (d) => requests.push(d.toString('latin1').split('\r\n\r\n')[0]));
      s.pipe(up).pipe(s);
      s.on('error', () => up.destroy());
      up.on('error', () => s.destroy());
    })
    .listen(TLS, '127.0.0.1');
  const node = (o) =>
    new P2PNode({ chainId: 'smoke-test', genesisHash: 'ef'.repeat(32), identity: newKeypair(), ...o });
  const server = node({ port: BASE, host: '127.0.0.1', ws: { port: WS, host: '127.0.0.1', path: SECRET } });
  server.on('direct', (t, d, p) => t === 'echo' && p.send('echo-back', d));
  await server.start();

  // 2. disguised links through the hidden page
  const links = new BrowserLinks({ mode: 'require', log: (t) => console.log('  [links] ' + t) });
  ws.setBrowserLinks(links);
  const page = await linkWindow.startBrowserLinks({
    electron,
    links,
    appDir: ROOT,
    log: (t) => console.log('  [page] ' + t),
  });
  {
    await waitFor(() => links.ready, 30000, 'the link page');
    assert.strictEqual(links.browser, `Chrome ${major}`, 'the page says which Chromium it is');
    const c = node({ listen: false, wallet: newKeypair() });
    const echoes = [];
    c.on('direct', (t, d) => t === 'echo-back' && echoes.push(d));
    await c.start();
    c.dial(`wss://localhost:${TLS}${SECRET}`);
    const linked = () => [...c.peers.values()].filter((p) => p.ready);
    await waitFor(() => linked().length === 1, 30000, 'a link through the page');
    const p = linked()[0];
    assert.ok(p.socket instanceof BrowserSocket);
    assert.strictEqual(p.remoteHost, '127.0.0.1');
    for (const size of [200, 400_000, 3000]) {
      const blob = require('crypto').randomBytes(size).toString('base64');
      echoes.length = 0;
      p.send('echo', { blob });
      await waitFor(() => echoes.length === 1, 20000, `the echo of ${size} bytes`);
      assert.strictEqual(echoes[0].blob, blob);
    }
    const h = links.hello;
    assert.ok(h, 'the hello was read as it left');
    console.log(`  hello of a disguised link: ${h.ja4}, "${h.looksLike}", alpn ${h.alpn}, key shares ${h.keyShares}`);
    assert.strictEqual(h.chromium, true, "it is Chrome's");
    assert.deepStrictEqual(h.alpn, ['http/1.1']);
    // what the site's server saw of the request
    const req = requests[requests.length - 1] || '';
    assert.match(req, new RegExp(`^GET ${SECRET} HTTP/1\\.1`));
    assert.match(req, new RegExp(`\\r\\nOrigin: https://localhost:${TLS}\\r\\n`), 'the site itself as origin');
    const ua = (/\r\nUser-Agent: ([^\r]+)/.exec(req) || [])[1] || '';
    assert.ok(ua.includes(`Chrome/${major}.`) && !/Electron|Umbra/i.test(ua), `a plain Chrome user agent (${ua})`);
    // a name only the gate can place: the name goes in the hello, the connection to the address
    p.close('test');
    await waitFor(() => c.peers.size === 0 && server.peers.size === 0, 10000, 'the link to close');
    c.gate = async () => '127.0.0.1';
    c.dial(`wss://entrance.invalid:${TLS}${SECRET}`);
    await waitFor(() => linked().length === 1, 30000, 'a link to the address the gate chose');
    assert.strictEqual(linked()[0].remoteHost, '127.0.0.1');
    assert.strictEqual(links.hello.sni, 'entrance.invalid');
    assert.strictEqual(ws.linkLook().viaNodeTls, 0, "no hello of Node's own went out");
    c.stop();
    ok(
      `disguised links run through the hidden page: a whole Umbra link, and the hello that leaves is Chrome ${major}'s (${h.ja4})`,
    );
  }

  // 3. decoy visits with the same network code
  {
    const PORT = BASE + 5;
    const PEEK = BASE + 6;
    const seen = { ua: [], paths: [] };
    const site = https
      .createServer(cert, (req, res) => {
        seen.ua.push(req.headers['user-agent'] || '');
        seen.paths.push(req.url);
        if (req.url === '/') {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end('<!doctype html><title>t</title><img src="/a.png"><script src="/b.js"></script>');
        } else {
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          res.end(Buffer.alloc(2000, 7));
        }
      })
      .listen(PORT, '127.0.0.1');
    // in front of it, something that reads each connection's hello as it passes
    const hellos = [];
    const peek = net
      .createServer((s) => {
        const up = net.connect(PORT, '127.0.0.1');
        const col = H.helloCollector();
        const watch = (d) => {
          if (col.feed(d)) {
            s.off('data', watch);
            hellos.push(col.result());
          }
        };
        s.on('data', watch);
        s.pipe(up).pipe(s);
        s.on('error', () => up.destroy());
        up.on('error', () => s.destroy());
      })
      .listen(PEEK, '127.0.0.1');
    setBrowserFetch(linkWindow.browserFetch({ electron }));
    const cover = new CoverTraffic(() => [`https://localhost:${PEEK}/`]);
    const said = [];
    cover.on('event', (e) => said.push(e.text));
    await cover._visit();
    assert.strictEqual(cover.stats.loads, 1, `one decoy visit (${said.join(' | ')})`);
    assert.ok(cover.stats.viaBrowser >= 3, 'the page and what it shows, all with the browser');
    assert.ok(seen.paths.includes('/') && seen.paths.includes('/a.png') && seen.paths.includes('/b.js'));
    assert.ok(
      seen.ua.every((u) => u.includes(`Chrome/${major}.`) && !/Electron|Umbra/i.test(u)),
      `plain Chrome user agents (${seen.ua[0]})`,
    );
    const d = H.describe(hellos.find(Boolean));
    console.log(`  hello of a decoy visit: ${d.ja4}, "${d.looksLike}", alpn ${d.alpn}`);
    assert.strictEqual(d.chromium, true);
    assert.ok(d.alpn.includes('h2'), 'offered as a browser offers a page load');
    assert.ok(!said.some((t) => /Node's network code/.test(t)));
    setBrowserFetch(null);
    site.close();
    peek.close();
    ok(`decoy visits are made with Chromium's network code too (${d.ja4})`);
  }

  // 4. the page stops: its links stop with it, and it is opened again
  {
    page.pause();
    assert.strictEqual(links.ready, false);
    page.reopen();
    await waitFor(() => links.ready, 30000, 'the link page again');
    page.stop();
    ok('the hidden page closes with the window and comes back with it');
  }
  links.stop();
  ws.setBrowserLinks(null);
  server.stop();
  front.close();
}

const guard = setTimeout(() => {
  console.error('SMOKE RESULT: failed (still running after 4 minutes)');
  app.exit(1);
}, 240_000);
app.on('window-all-closed', () => {}); // (windows come and go in this test)
app.whenReady().then(async () => {
  let code = 0;
  try {
    await run();
    console.log(`SMOKE RESULT: ok (${n} checks)`);
  } catch (e) {
    code = 1;
    console.error(e.stack || e.message);
    console.error('SMOKE RESULT: failed');
  }
  clearTimeout(guard);
  try {
    fs.rmSync(tmp, { recursive: true, force: true });
  } catch (_) {
    // Windows keeps the app's own folder locked until the app has ended. Left to the system's
    // temp folder: an error here used to keep the test from ending at all.
  }
  app.exit(code);
});
