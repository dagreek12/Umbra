'use strict';
/**
 * Everything at once, as a customer has it (Linux, needs root): the desktop app in Electron with
 * its own window, a real press of the VPN's switch, the real helper with its firewall, real
 * WireGuard, and webhosts that are whole nodes. Six computers as network namespaces:
 *
 *   umw-pc 192.0.2.2 --- 192.0.2.1 umw-net 198.51.100.1 --- .11 .12 .13 webhosts   .14 a node
 *                                                       --- .80 a web server that writes down who asked
 *
 * A program on the PC asks for a page ten times a second from beginning to end. Where each question
 * came from is what the web server says, not what the app says of itself: 192.0.2.2 is the PC's own
 * address, and once the kill switch is up it must not be seen there again until the VPN is off.
 * The tunnel's times are the real ones, so the change to the next webhost takes some minutes.
 *
 *   sudo env "PATH=$PATH" UMBRA_WHOLE_REQUIRED=1 node scripts/wholetest.js
 */
const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const readline = require('readline');
const { spawn, spawnSync, execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const PASS = 'a-passphrase-123';
const PC = '192.0.2.2';
const HOSTS = ['198.51.100.11', '198.51.100.12', '198.51.100.13', '198.51.100.14'];
const WEB = '198.51.100.80';
const PORT = 7447;
const NS = ['umw-pc', 'umw-net', 'umw-h0', 'umw-h1', 'umw-h2', 'umw-h3', 'umw-web'];
const SOCK = '/run/umbra-wholetest.sock';
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });

/* ---------- the roles ---------- */
const say = (o) => process.stdout.write('@' + JSON.stringify(o) + '\n');
const serve = (handle) =>
  readline.createInterface({ input: process.stdin }).on('line', async (l) => {
    try {
      say({ ok: true, r: await handle(JSON.parse(l)) });
    } catch (e) {
      say({ ok: false, error: e.stack });
    }
  });
const roles = {
  web: () => {
    const hits = [];
    http
      .createServer((q, r) => {
        const from = q.socket.remoteAddress.replace('::ffff:', '');
        hits.push([Date.now(), from]);
        r.setHeader('connection', 'close');
        r.end(from);
      })
      .listen(80, WEB, () => say({ up: true }));
    // who asked since then: { address: [how often, first, last] }
    serve(({ since }) => {
      const by = {};
      for (const [t, a] of hits) {
        if (t < since) continue;
        by[a] = by[a] || [0, t, t];
        by[a][0]++;
        by[a][2] = t;
      }
      return by;
    });
  },
  asker: () => {
    let answers = 0;
    setInterval(() => {
      const q = http.get(`http://${WEB}/`, { timeout: 3000, agent: false }, (r) => {
        r.resume();
        answers++;
      });
      q.on('timeout', () => q.destroy());
      q.on('error', () => {});
    }, 100);
    say({ up: true });
    serve(() => answers);
  },
  node: async (dir, i) => {
    const { UmbraEngine } = require('../src/core/engine');
    const genesis = JSON.parse(fs.readFileSync(path.join(dir, '..', 'genesis.json'), 'utf8'));
    const e = new UmbraEngine(dir, {
      mode: 'network',
      network: {
        genesis,
        port: PORT,
        host: HOSTS[i],
        seeds: HOSTS.filter((_, k) => k !== +i).map((h) => `${h}:${PORT}`),
        blockMs: 4000,
        cover: 'off',
        routeSameHost: true,
        vpnAuto: true, // (as scripts/node.js: registered as a webhost with a VPN, so it serves one)
        vpnInstall: false,
      },
    });
    await e.init();
    e.unlock(PASS);
    say({ up: true });
    serve(() => ({
      height: e.chain.height,
      peers: e.p2p.peers.size,
      vpn: !!(e.vpnServer && e.vpnServer.up),
      why: e.vpnKeeper && e.vpnKeeper.why,
      clients: e.vpnServer ? e.vpnServer.peers.size : 0,
    }));
  },
};

/* ---------- the app itself: main.js as it is, driven from beside it ---------- */
async function insideTheApp(dir) {
  const { app, BrowserWindow } = require('electron');
  app.setPath('userData', dir);
  const errors = [];
  app.on('web-contents-created', (_, wc) => {
    wc.on('console-message', (e) => {
      if (e.level === 'error') errors.push(e.message);
    });
    wc.on('render-process-gone', (_e, d) => errors.push('the window is gone: ' + d.reason));
  });
  require('../main.js');
  const window = () => BrowserWindow.getAllWindows().find((w) => /renderer\/index\.html/.test(w.webContents.getURL()));
  while (!window() || window().webContents.isLoading()) await sleep(200);
  const wc = window().webContents;
  const js = (code) => wc.executeJavaScript(code);
  say({ up: true });
  serve(async (c) => {
    if (c.op === 'js') return js(c.code);
    if (c.op === 'errors') return errors;
    if (c.op === 'press') {
      const at = await js(
        `(() => { const b = document.querySelector(${JSON.stringify(c.on)}).getBoundingClientRect(); return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) }; })()`,
      );
      for (const type of ['mouseDown', 'mouseUp']) wc.sendInputEvent({ type, ...at, button: 'left', clickCount: 1 });
      return at;
    }
    if (c.op === 'picture') return (await wc.capturePage()).resize({ width: 800 }).toJPEG(60).toString('base64');
    if (c.op === 'quit') return void setTimeout(() => app.quit(), 100);
    throw new Error('?');
  });
}

/* ---------- the test ---------- */
const kids = [];
let tell = async () => {};
function clean() {
  for (const k of kids) k.kill('SIGKILL');
  for (const n of NS) {
    const pids = spawnSync('ip', ['netns', 'pids', n], { encoding: 'utf8' }).stdout || '';
    for (const p of pids.split(/\s+/).filter(Boolean)) spawnSync('kill', ['-9', p]);
    spawnSync('ip', ['netns', 'del', n]);
  }
}
const ip = (...a) => execFileSync('ip', a, { stdio: ['ignore', 'ignore', 'pipe'] });

async function start(ns, name, cmd, { user = null, env = {} } = {}) {
  const vars = Object.entries({ PATH: process.env.PATH, ...env }).map(([k, v]) => `${k}=${v}`);
  const p = spawn('ip', ['netns', 'exec', ns, ...(user ? ['sudo', '-u', user] : []), 'env', ...vars, ...cmd], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  kids.push(p);
  const waiting = [];
  const lines = [];
  const noise = [];
  const keep = (l) => {
    noise.push(l);
    if (noise.length > 60) noise.shift();
  };
  readline.createInterface({ input: p.stderr }).on('line', keep);
  readline.createInterface({ input: p.stdout }).on('line', (l) => {
    if (!l.startsWith('@{')) return keep(l);
    const o = JSON.parse(l.slice(1));
    if (waiting.length) waiting.shift()(o);
    else lines.push(o);
  });
  const next = (what) =>
    new Promise((resolve, reject) => {
      if (lines.length) {
        resolve(lines.shift());
        return;
      }
      const t = setTimeout(() => reject(new Error(`${name}: no answer to ${what}\n${noise.join('\n')}`)), 90_000);
      waiting.push((x) => {
        clearTimeout(t);
        resolve(x);
      });
    });
  await next('start');
  return {
    noise,
    kill: () => p.kill('SIGKILL'),
    ask: async (c = {}) => {
      p.stdin.write(JSON.stringify(c) + '\n');
      const a = await next(c.op || 'a question');
      if (!a.ok) throw new Error(`${name} ${c.op || ''}: ${a.error}`);
      return a.r;
    },
  };
}

async function main() {
  const must = !!process.env.UMBRA_WHOLE_REQUIRED;
  const user = process.env.SUDO_USER;
  const has = (c) => spawnSync('sh', ['-c', `command -v ${c}`]).status === 0;
  const lacks = ['ip', 'wg', 'wg-quick', 'nft', 'iptables', 'xvfb-run'].filter((c) => !has(c));
  if (process.platform !== 'linux' || process.getuid() !== 0 || !user || user === 'root' || lacks.length) {
    const why = `needs Linux and sudo from an ordinary user${lacks.length ? `, and ${lacks.join(', ')}` : ''}`;
    if (must) throw new Error(why);
    return console.log('skipped: ' + why);
  }
  if (fs.existsSync('/etc/wireguard/umbra0.conf')) throw new Error('this computer uses the Umbra VPN itself: not here');
  let n = 0;
  const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
  const { Chain } = require('../src/core/chain');
  const { Keystore } = require('../src/core/wallet');
  const C = require('../src/core/crypto');
  const wg = require('../src/vpn/wireguard');
  await C.init();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-whole-'));
  fs.chmodSync(tmp, 0o755);

  /* the computers and the wires between them */
  clean();
  for (const x of NS) ip('netns', 'add', x);
  for (const x of NS) ip('-n', x, 'link', 'set', 'lo', 'up');
  ip('-n', 'umw-net', 'link', 'add', 'br0', 'type', 'bridge');
  ip('-n', 'umw-net', 'addr', 'add', '198.51.100.1/24', 'dev', 'br0');
  ip('-n', 'umw-net', 'link', 'set', 'br0', 'up');
  const wire = (ns, i, addr, gateway) => {
    ip('link', 'add', 'eth0', 'netns', ns, 'type', 'veth', 'peer', 'name', `w${i}`, 'netns', 'umw-net');
    ip('-n', ns, 'addr', 'add', `${addr}/24`, 'dev', 'eth0');
    ip('-n', ns, 'link', 'set', 'eth0', 'up');
    if (ns !== 'umw-pc') ip('-n', 'umw-net', 'link', 'set', `w${i}`, 'master', 'br0');
    else ip('-n', 'umw-net', 'addr', 'add', `${gateway}/24`, 'dev', `w${i}`);
    ip('-n', 'umw-net', 'link', 'set', `w${i}`, 'up');
    ip('-n', ns, 'route', 'add', 'default', 'via', gateway);
  };
  wire('umw-pc', 0, PC, '192.0.2.1');
  HOSTS.forEach((h, i) => wire(`umw-h${i}`, i + 1, h, '198.51.100.1'));
  wire('umw-web', 9, WEB, '198.51.100.1');
  execFileSync('ip', ['netns', 'exec', 'umw-net', 'sysctl', '-qw', 'net.ipv4.ip_forward=1']);

  /* a network of four nodes, three of them webhosts with a VPN */
  const ops = HOSTS.map((_, i) => {
    const dir = path.join(tmp, 'n' + i);
    const kp = new Keystore(dir).create(PASS);
    const rec = JSON.parse(fs.readFileSync(new Keystore(dir).file, 'utf8'));
    return { dir, address: kp.address, pubKey: rec.publicKey, kemPub: rec.kemPublicKey };
  });
  const genesis = Chain.buildGenesis({
    chainId: 'umbra-whole',
    timestamp: Date.now(),
    founder: ops[0].address,
    founderPubKey: ops[0].pubKey,
    bootstrap: ops.map((o, i) => ({
      address: o.address,
      pubKey: o.pubKey,
      ...(i < 3
        ? {
            webhost: {
              endpoint: `${HOSTS[i]}:${PORT}`,
              kemPub: o.kemPub,
              wg: { pub: wg.genKeypair().publicKey, port: 51820 },
            },
          }
        : {}),
    })),
    sites: [`http://${WEB}/`],
    params: { stateTreeBits: 20, stateTree: 2 },
  });
  fs.writeFileSync(path.join(tmp, 'genesis.json'), JSON.stringify(genesis));
  const me = [process.execPath, __filename, 'role'];
  const web = await start('umw-web', 'the web server', [...me, 'web']);
  const nodes = await Promise.all(
    ops.map((o, i) => start(`umw-h${i}`, `node ${i}`, [...me, 'node', o.dir, String(i)])),
  );
  const waitFor = async (f, ms, what) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(250)) {
      const x = await f();
      if (x) return x;
    }
    throw new Error('timed out waiting for ' + (typeof what === 'function' ? await what() : what));
  };
  const states = () => Promise.all(nodes.map((x) => x.ask()));
  await waitFor(
    async () => (await states()).every((s, i) => s.height >= 2 && s.peers >= 3 && (i > 2 || s.vpn)),
    120_000,
    async () => 'the network: ' + JSON.stringify(await states()),
  );
  ok('four nodes make blocks; three are webhosts and set up WireGuard by themselves');

  /* the PC: the helper as root, the app and another program as an ordinary user */
  const asker = await start('umw-pc', 'the asking program', [...me, 'asker'], { user });
  const from = (since) => web.ask({ since });
  await waitFor(async () => (await from(0))[PC], 20_000, 'a page without the VPN');
  const group = execFileSync('id', ['-gn', user], { encoding: 'utf8' }).trim();
  const helper = spawn(
    'ip',
    ['netns', 'exec', 'umw-pc', process.execPath, path.join(ROOT, 'scripts', 'vpn-helper.js'), SOCK, group],
    {
      stdio: ['ignore', 'inherit', 'inherit'],
    },
  );
  kids.push(helper);
  await waitFor(() => fs.existsSync(SOCK), 10_000, 'the helper');
  const data = path.join(tmp, 'app');
  fs.mkdirSync(data);
  fs.copyFileSync(path.join(tmp, 'genesis.json'), path.join(data, 'genesis.json'));
  fs.writeFileSync(
    path.join(data, 'network.json'),
    JSON.stringify({ mode: 'network', light: true, seeds: HOSTS.map((h) => `${h}:${PORT}`), routeSameHost: true }),
  );
  execFileSync('chown', ['-R', user, data]);
  const electron = process.env.UMBRA_ELECTRON || require('electron');
  const app = await start(
    'umw-pc',
    'the app',
    ['xvfb-run', '-a', '-s', '-screen 0 1280x1000x24', String(electron), __filename],
    {
      user,
      env: { UMBRA_WHOLE_DIR: data, UMBRA_VPN_SOCK: SOCK, HOME: data, XDG_CONFIG_HOME: data },
    },
  );
  const js = (code) => app.ask({ op: 'js', code });
  const text = (q) => js(`document.querySelector(${JSON.stringify(q)}).textContent`);
  const lines = () => js(`window.umbraConsole.lines.map((l) => [l.t, l.tag, l.text])`);
  // (to look at afterwards; nothing is judged by them, and a virtual screen cannot always be captured)
  const picture = async (name) =>
    console.log(
      await app.ask({ op: 'picture' }).then(
        (x) => `PICTURE ${name} ${x}`,
        (e) => `no picture of "${name}": ${e.message.split('\n')[0]}`,
      ),
    );
  // Every page, as a person goes through them: what went wrong in the window (errors, promises
  // nobody caught), words that should never show ("undefined", "NaN", "[object"), and anything
  // that sticks out sideways. A picture of each to look at afterwards.
  const PAGES = ['overview', 'wallet', 'vpn', 'browser', 'mesh', 'ledger', 'security'];
  const SCAN = `((v) => {
    const bad = [];
    const root = document.querySelector('#view-' + v);
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      const el = n.parentElement;
      if (!el || el.offsetParent === null) continue;
      if (/\\b(undefined|NaN|null)\\b|\\[object|Infinity/.test(n.textContent)) bad.push('says "' + n.textContent.trim().slice(0, 80) + '"');
    }
    for (const i of root.querySelectorAll('input, textarea')) if (/undefined|NaN/.test(i.value)) bad.push('input ' + i.id + ' = ' + i.value);
    const vw = document.documentElement.clientWidth;
    for (const e of root.querySelectorAll('*')) {
      if (e.offsetParent === null) continue;
      const b = e.getBoundingClientRect();
      if (b.width && b.right > vw + 1) bad.push('sticks out: ' + e.tagName + (e.id ? '#' + e.id : '') + ' to ' + Math.round(b.right) + ' of ' + vw);
    }
    if (document.documentElement.scrollWidth > vw + 1) bad.push('the page scrolls sideways');
    return bad;
  })`;
  const sweep = async (when, back = 'vpn') => {
    const found = [];
    for (const v of PAGES) {
      await app.ask({ op: 'press', on: `.nav[data-view=${v}]` });
      await sleep(1500);
      for (const x of await js(`${SCAN}(${JSON.stringify(v)})`)) found.push(`${when}, ${v}: ${x}`);
      await picture(`${when}-${v}`);
    }
    await app.ask({ op: 'press', on: `.nav[data-view=${back}]` });
    await sleep(1000);
    for (const x of await js('window.caught.splice(0)')) found.push(`${when}: ${x}`);
    return found;
  };
  const began = Date.now();
  tell = async () => {
    console.error(
      'page:',
      await text('#vpn-title'),
      '|',
      await text('#vpn-state'),
      '|',
      await text('#vp-next'),
      '|',
      await text('#vpn-msg'),
    );
    for (const [t, tag, x] of (await lines()).filter(([, tag]) => tag !== 'Block').slice(-80))
      console.error(`  ${((t - began) / 1000).toFixed(1)}s ${tag}: ${x}`);
    // (where this computer's packets go: rules, routes, and what each tunnel carried; no keys are printed)
    for (const args of [
      ['ip', '-4', 'rule', 'show'],
      ['ip', '-4', 'route', 'show', 'table', 'all'],
      ['wg', 'show', 'all', 'transfer'],
      ['wg', 'show', 'all', 'latest-handshakes'],
    ])
      console.error(
        `$ ${args.join(' ')}\n` +
          String(spawnSync('ip', ['netns', 'exec', 'umw-pc', ...args], { encoding: 'utf8' }).stdout || '')
            .split('\n')
            .filter((l) => !/^\s*$/.test(l))
            .map((l) => l.replace(/[A-Za-z0-9+/]{43}=/g, '<key>'))
            .slice(0, 40)
            .join('\n'),
      );
    console.error('asked from:', JSON.stringify(await from(began)), 'nodes:', JSON.stringify(await states()));
    console.error('errors:', JSON.stringify(await app.ask({ op: 'errors' })), app.noise.slice(-12).join('\n'));
  };

  await js(
    `(() => { for (const q of ['#pass', '#pass2']) { const e = document.querySelector(q); e.value = 'a-long-passphrase-1'; e.dispatchEvent(new Event('input', { bubbles: true })); } })()`,
  );
  await app.ask({ op: 'press', on: '#gate-btn' });
  await waitFor(
    () =>
      js(
        `!!document.querySelector('#gate').hidden || getComputedStyle(document.querySelector('#gate')).display === 'none'`,
      ),
    60_000,
    'the wallet to open',
  );
  await js(`(() => {
    window.caught = [];
    addEventListener('error', (e) => window.caught.push('error: ' + e.message));
    addEventListener('unhandledrejection', (e) => window.caught.push('not caught: ' + ((e.reason && e.reason.message) || e.reason)));
  })()`);
  const gui = await sweep('vpn-off-at-start');
  await app.ask({ op: 'press', on: '.nav[data-view=vpn]' });
  await waitFor(async () => (await text('#vpn-title')) === 'VPN is off', 20_000, 'the VPN page');
  await sleep(4000);
  ok('the app opened, made a wallet and shows its VPN page');

  /* what moves on the page from here on */
  await js(`(() => {
    const all = ['.vp-power', '.vp-actions', '.vp-grid', '.vp-more', '#vp-path', '#vp-facts', '.vp-kinds', '#vp-if', '#vp-around', '.vp-trail', '#dock'].map((q) => document.querySelector(q));
    const at = () => JSON.stringify(all.map((e) => { const b = e.getBoundingClientRect(); return [Math.round(b.left), Math.round(b.top), Math.round(b.width)]; }));
    window.moved = []; let last = at();
    const look = () => { const x = at(); if (x !== last) { window.moved.push([last, x]); last = x; } requestAnimationFrame(look); };
    look();
  })()`);
  const pressed = Date.now();
  await app.ask({ op: 'press', on: '.vp-power' });
  await waitFor(async () => (await text('#vpn-title')) !== 'VPN is off', 1500, 'the page to say that it was pressed');
  const first = await text('#vpn-title');
  await picture('connecting');
  if (first === 'Connecting' && /VPN is off/.test(await text('#vp-place')))
    gui.push(`connecting: the page says "${await text('#vp-place')}"`);
  await waitFor(async () => (await text('#vpn-title')) === 'VPN is on', 120_000, 'a tunnel');
  const took = Date.now() - pressed;
  assert.ok(first === 'Connecting' || took < 1500, first);
  const up = (await lines()).find(([, , x]) => /^Kill switch is up/.test(x));
  assert.ok(up, 'the console says when the kill switch was up');
  // (a question sent the moment before may still be on its way)
  const wall = up[0] + 300;
  assert.ok(up[0] - pressed < 1500, `the kill switch was up ${up[0] - pressed} ms after the press`);
  const VPNS = HOSTS.slice(0, 3);
  await waitFor(
    async () => Object.keys(await from(wall)).some((a) => VPNS.includes(a)),
    20_000,
    'a page through the tunnel',
  );
  assert.equal((await from(wall))[PC], undefined, 'nothing from the own address since the kill switch');
  ok(
    `pressed: kill switch up after ${up[0] - pressed} ms, a tunnel after ${(took / 1000).toFixed(1)} s, and pages come from the webhost's address`,
  );

  await waitFor(async () => /^next in [0-6]:[0-5][0-9]$/.test(await text('#vp-dial-sub')), 10_000, 'the countdown');
  await waitFor(
    async () => (await lines()).some(([, , x]) => /^(Decoy tunnel|Second fake session) open/.test(x)),
    60_000,
    'the decoy',
  );
  await sleep(3000);
  await picture('connected');
  assert.deepEqual(await js('window.moved'), []);
  ok(`the ring counts down ("${await text('#vp-dial-sub')}"), a decoy runs beside it, and nothing on the page moved`);

  /* the change to the next webhost, at its own time */
  const now = Object.entries(await from(Date.now() - 1500)).map(([a]) => a);
  const changed = await waitFor(
    async () => {
      const seen = Object.keys(await from(Date.now() - 1500)).filter((a) => VPNS.includes(a));
      return seen.length && !seen.some((a) => now.includes(a)) && seen;
    },
    9 * 60_000,
    'the change to another webhost',
  );
  const after = Date.now();
  await sleep(3000);
  assert.equal((await from(wall))[PC], undefined, 'nothing from the own address during the change');
  assert.deepEqual(await js('window.moved'), []);
  ok(
    `it changed by itself from ${now} to ${changed} after ${((after - pressed) / 60_000).toFixed(1)} minutes, and nothing left from the PC's own address`,
  );
  // every page with the VPN on (the page moves while it is away: only what happens on it counts)
  gui.push(...(await sweep('vpn-on')));
  assert.equal(await text('#vpn-title'), 'VPN is on');
  await js('window.moved = []');
  ok('every page with the VPN on was gone through');

  /* the webhost in use dies */
  const dead = VPNS.indexOf(changed[0]);
  const died = Date.now();
  nodes[dead].kill();
  spawnSync('sh', ['-c', `ip netns pids umw-h${dead} | xargs -r kill -9`]);
  ip('-n', `umw-h${dead}`, 'link', 'set', 'eth0', 'down');
  await waitFor(
    async () => Object.keys(await from(died + 500)).some((a) => VPNS.includes(a) && a !== changed[0]),
    120_000,
    'another webhost after the one in use died',
  );
  assert.equal((await from(wall))[PC], undefined, 'nothing from the own address while there was no tunnel');
  ok(
    `the webhost in use was switched off: another took over after ${((Date.now() - died) / 1000).toFixed(0)} s, and until then nothing got out`,
  );

  /* off, and the console */
  const off = Date.now();
  await app.ask({ op: 'press', on: '.vp-power' });
  // while it turns off: what the page says, as often as it can be read, and a second press, which
  // must do nothing then
  const seen = [];
  for (const end = Date.now() + 30_000; Date.now() < end; await sleep(150)) {
    const t = await text('#vpn-title');
    const state = [t, await text('#vpn-state'), await text('#vp-dial-sub'), await text('#vp-next')].join(' | ');
    if (t === 'Turning off' && /takes over/.test(state))
      gui.push(`turning off, vpn: still says "${await text('#vp-next')}"`);
    if (seen[seen.length - 1] !== state) seen.push(state);
    if (t === 'Turning off' && !seen.pressed) {
      seen.pressed = true;
      await app.ask({ op: 'press', on: '.vp-power' });
      for (const x of await js(`${SCAN}('vpn')`)) gui.push(`turning off, vpn: ${x}`);
      await picture('vpn-turning-off');
    }
    if (t === 'VPN is off') break;
  }
  console.log('      while turning off, the page said:\n' + seen.map((x) => '        ' + x).join('\n'));
  assert.ok(
    seen.every((x) => /^(VPN is on|Changing webhost|Turning off|VPN is off|Connecting) \|/.test(x)),
    'no other state on the way off',
  );
  await waitFor(async () => (await text('#vpn-title')) === 'VPN is off', 30_000, 'the VPN to be off');
  await sleep(1500);
  assert.equal(
    await js(`document.querySelector('#vpn-on').checked`),
    false,
    'the second press did not turn it on again',
  );
  await waitFor(async () => (await from(off))[PC], 15_000, 'pages from the own address again');
  await picture('off');
  gui.push(...(await sweep('vpn-off-after')));
  const errs = await app.ask({ op: 'errors' });
  assert.deepEqual(errs, [], 'no error in the window');
  assert.deepEqual(gui, [], 'every page, VPN off, on, turning off and off again');
  ok('every page with the VPN off, on, turning off and off again: no error, nothing undefined, nothing sticks out');
  const log = await lines();
  console.log(
    log
      .filter(([t]) => t >= pressed - 500)
      .map(([t, tag, x]) => `      ${((t - pressed) / 1000).toFixed(1).padStart(6)}s ${tag.padEnd(8)} ${x}`)
      .join('\n'),
  );
  assert.ok(await asker.ask());
  ok('off: the direct way is open again; the console has told all of it');
  await app.ask({ op: 'quit' });
  await sleep(1500);
  clean();
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\nAll ${n} checks of the whole thing passed.`);
  process.exit(0);
}

if (process.versions.electron && !process.env.ELECTRON_RUN_AS_NODE) insideTheApp(process.env.UMBRA_WHOLE_DIR);
else if (process.argv[2] === 'role') roles[process.argv[3]](...process.argv.slice(4));
else
  main().catch(async (e) => {
    console.error('FAILED:', e.stack);
    await tell().catch(() => {});
    clean();
    process.exit(1);
  });
