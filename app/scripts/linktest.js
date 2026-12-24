#!/usr/bin/env node
'use strict';
/**
 * Disguised links through a browser's network code (src/p2p/browser-link.js), and the
 * reading of TLS hellos (src/p2p/tls-hello.js).
 *
 *   node scripts/linktest.js          (UMBRA_TEST_CRYPTO=1 for small test signatures)
 *
 * Part 1 needs nothing but Node: hellos are read as sent by Node itself; the local proxy
 * and the link sockets are driven by a stand-in page written here.
 * Part 2 starts a real Chrome or Chromium, if this machine has one (UMBRA_CHROME names it
 * otherwise), loads the app's own page script (renderer/link.js) in it, and runs a whole
 * Umbra link through it to a node behind a TLS front: what leaves is then Chrome's hello,
 * read back here. Without a browser that part is skipped, and says so.
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const tls = require('tls');
const path = require('path');
const https = require('https');
const assert = require('assert');
const { spawn } = require('child_process');

process.env.UMBRA_INSECURE_TLS = '1'; // self-signed certificate on the stand-in front
const C = require('../src/core/crypto');
const H = require('../src/p2p/tls-hello');
const ws = require('../src/p2p/ws');
const dnsCache = require('../src/p2p/dns-cache');
const { P2PNode } = require('../src/p2p/node');
const { newKeypair } = require('../src/core/wallet');
const { BrowserLinks, BrowserSocket, OP, frame, READY_MS } = require('../src/p2p/browser-link');

const BASE = 31200 + Math.floor(Math.random() * 400);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-link-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const skip = (m) => console.log(`  - skipped: ${m}`);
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

/** A TCP server that takes the first TLS record of each connection and hangs up. */
function recorder() {
  return new Promise((resolve) => {
    const got = [];
    const srv = net.createServer((s) => {
      const col = H.helloCollector();
      s.on('error', () => {});
      s.on('data', (d) => {
        if (col.feed(d)) {
          got.push(col.result());
          s.destroy();
        }
      });
    });
    srv.listen(0, '127.0.0.1', () => resolve({ srv, got, port: srv.address().port }));
  });
}

/** One request to the proxy, as text; resolves with the status line it answers. */
function ask(port, text) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(text));
    let buf = '';
    s.on('data', (d) => {
      buf += d;
    });
    s.on('close', () => resolve(buf.split('\r\n')[0]));
    s.on('error', () => resolve('error'));
    setTimeout(() => s.destroy(), 3000);
  });
}

/**
 * A stand-in for the app's hidden page: speaks renderer/link.js's side of the protocol with
 * Node's own TLS, through the proxy as a browser would (CONNECT, then TLS inside it).
 */
function standInPage(links) {
  const socks = new Map();
  const toMain = (op, id, payload) => setImmediate(() => links.receive(frame(op, id, payload || null)));
  const open = (id, url) => {
    const u = new URL(url);
    const raw = net.connect(links.port, '127.0.0.1', () =>
      raw.write(`CONNECT ${u.hostname}:${u.port || 443} HTTP/1.1\r\nHost: ${u.hostname}:${u.port || 443}\r\n\r\n`),
    );
    const fail = () => {
      if (socks.get(id) === st || !st.sock) {
        socks.delete(id);
        toMain(OP.CLOSED, id);
      }
    };
    const st = { sock: null, sent: 0, raw };
    socks.set(id, st);
    raw.on('error', fail);
    raw.once('data', (d) => {
      if (!/^HTTP\/1\.1 200/.test(d.toString())) {
        raw.destroy();
        return fail();
      }
      const t = tls.connect({
        socket: raw,
        servername: u.hostname,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      });
      t.on('error', fail);
      t.once('secureConnect', () => {
        const key = require('crypto').randomBytes(16).toString('base64');
        t.write(
          `GET ${u.pathname} HTTP/1.1\r\nHost: ${u.host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${key}\r\n\r\n`,
        );
        let head = Buffer.alloc(0);
        const onHead = (x) => {
          head = Buffer.concat([head, x]);
          const i = head.indexOf('\r\n\r\n');
          if (i < 0) return;
          t.off('data', onHead);
          if (!/^HTTP\/1\.1 101/.test(head.toString())) {
            t.destroy();
            return fail();
          }
          const sock = new ws.WsSocket({ client: true, remoteAddress: u.hostname });
          st.sock = sock;
          sock.on('data', (m) => toMain(OP.MESSAGE, id, m));
          sock.on('error', () => {});
          sock.on('close', () => {
            if (socks.get(id) === st) {
              socks.delete(id);
              toMain(OP.CLOSED, id);
            }
          });
          // (open is said before anything that arrived with it, as a browser's WebSocket does)
          toMain(OP.OPENED, id);
          sock._attach(t, head.subarray(i + 4));
          sock.setPing(0);
        };
        t.on('data', onHead);
      });
    });
  };
  return {
    socks,
    /** What the main process sends to the page. */
    send(b) {
      const op = b[0];
      const id = b.readUInt32BE(1);
      const payload = b.subarray(5);
      if (op === OP.OPEN) return open(id, payload.toString('utf8'));
      const st = socks.get(id);
      if (!st) return undefined;
      if (op === OP.SEND && st.sock) {
        st.sock.write(Buffer.from(payload));
        st.sent += payload.length;
        const p = Buffer.alloc(8);
        p.writeDoubleBE(st.sent);
        toMain(OP.FLUSHED, id, p);
      } else if (op === OP.CLOSE) {
        socks.delete(id);
        // (a WebSocket close, then the connection itself, as a browser does)
        if (st.sock) st.sock._send(0x8, Buffer.alloc(0));
        setTimeout(() => st.raw.destroy(), 100);
      }
      return undefined;
    },
    hello: () => toMain(OP.HELLO, 0, Buffer.from(JSON.stringify({ v: 1, ua: 'stand-in Chrome/0.0' }))),
    /** The page is gone, and its connections with it. */
    die() {
      for (const st of socks.values()) st.raw.destroy();
      socks.clear();
    },
  };
}

function findChrome() {
  if (process.env.UMBRA_CHROME) return fs.existsSync(process.env.UMBRA_CHROME) ? process.env.UMBRA_CHROME : null;
  const names = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'chrome'];
  for (const dir of (process.env.PATH || '').split(path.delimiter))
    for (const name of names) {
      const f = path.join(dir, name);
      if (dir && fs.existsSync(f)) return f;
    }
  for (const f of [
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  ])
    if (fs.existsSync(f)) return f;
  return null;
}

(async () => {
  await C.init();
  console.log(`crypto provider: ${C.provider().name}`);
  console.log('Part 1: hellos, the local proxy and link sockets (Node only)');

  // --- reading hellos ---
  {
    const rec = await recorder();
    https
      .get({ host: '127.0.0.1', port: rec.port, servername: 'plain.example', rejectUnauthorized: false })
      .on('error', () => {});
    const w = ws.connectWsNode(`wss://localhost:${rec.port}/x`);
    w.on('error', () => {});
    await waitFor(() => rec.got.length === 2, 5000, 'two hellos');
    const stock = rec.got.find((h) => h && h.sni === 'plain.example');
    const umbra = rec.got.find((h) => h && h.sni === 'localhost');
    assert.ok(stock && umbra, 'both were read');
    const ds = H.describe(stock);
    const du = H.describe(umbra);
    for (const d of [ds, du]) {
      assert.match(d.ja4, /^t1[23][di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/);
      assert.equal(d.chromium, false, "Node's hello is not taken for Chrome's");
      assert.equal(d.grease, false);
    }
    assert.deepEqual(du.alpn, ['http/1.1']);
    assert.notEqual(ds.ja4, du.ja4);
    // the published definitions, on a hello put together by hand
    const fixed = {
      legacyVersion: 0x0303,
      ciphers: [0x0a0a, 0x1301, 0x1302, 0xc02b],
      extensions: [0x1a1a, 0, 23, 13, 16, 43, 10, 11, 0x2a2a],
      sni: 'x.test',
      alpn: ['h2', 'http/1.1'],
      groups: [0x3a3a, 0x001d, 0x0017],
      pointFormats: [0],
      sigAlgs: [0x0403, 0x0804],
      versions: [0x4a4a, 0x0304, 0x0303],
      keyShares: [0x001d],
      bytes: 0,
    };
    assert.equal(H.ja3(fixed).text, '771,4865-4866-49195,0-23-13-16-43-10-11,29-23,0');
    const sha12 = (t) => require('crypto').createHash('sha256').update(t).digest('hex').slice(0, 12);
    assert.equal(
      H.ja4(fixed),
      `t13d0307h2_${sha12('1301,1302,c02b')}_${sha12('000a,000b,000d,0017,002b_0403,0804')}`,
      'JA4: counts without GREASE, sorted ciphers, sorted extensions without SNI and ALPN, then the signature algorithms as sent',
    );
    // bytes from the network that are not a hello, or not all of one
    assert.equal(H.parseClientHello(Buffer.from('GET / HTTP/1.1\r\n\r\n')), null);
    assert.equal(H.parseClientHello(Buffer.alloc(0)), null);
    assert.equal(H.parseClientHello(Buffer.from([0x16, 0x03, 0x01, 0x40, 0x00, 0x01])), null);
    for (let i = 0; i < 300; i++) {
      const junk = require('crypto').randomBytes(5 + (i % 200));
      junk[0] = 0x16;
      junk[1] = 0x03;
      junk.writeUInt16BE(junk.length - 5, 3);
      junk[5] = 0x01;
      H.parseClientHello(junk); // must not throw
    }
    const col = H.helloCollector();
    assert.equal(col.feed(Buffer.from('not tls at all')), true);
    assert.equal(col.result(), null);
    rec.srv.close();
    ok(
      `a TLS hello is read as sent (Node's: ${ds.ja4}; this node's disguised links without a browser: ${du.ja4}, "${du.looksLike}"), JA3 and JA4 as published, and bytes that are no hello are no trouble`,
    );
  }

  // --- a node with a disguised entrance behind a TLS front ---
  const cert = require('./test-cert');
  const WS = BASE + 1;
  const TLS = BASE + 2;
  const SECRET = '/assets/' + require('crypto').randomBytes(8).toString('hex');
  const front = tls
    .createServer(cert, (s) => {
      const up = net.connect(WS, '127.0.0.1');
      s.pipe(up).pipe(s);
      s.on('error', () => up.destroy());
      up.on('error', () => s.destroy());
    })
    .listen(TLS, '127.0.0.1');
  const node = (o) => new P2PNode({ chainId: 'link-test', genesisHash: 'cd'.repeat(32), identity: newKeypair(), ...o });
  const server = node({ port: BASE, host: '127.0.0.1', ws: { port: WS, host: '127.0.0.1', path: SECRET } });
  server.on('direct', (t, d, p) => t === 'echo' && p.send('echo-back', d));
  await server.start();
  const URL1 = `wss://localhost:${TLS}${SECRET}`;
  const newClient = () => {
    const c = node({ listen: false, wallet: newKeypair() });
    c.echoes = [];
    c.on('direct', (t, d) => t === 'echo-back' && c.echoes.push(d));
    return c;
  };
  const linked = (c) => [...c.peers.values()].filter((p) => p.ready);
  const echo = async (c, size) => {
    const blob = require('crypto').randomBytes(size).toString('base64');
    c.echoes.length = 0;
    linked(c)[0].send('echo', { blob });
    await waitFor(() => c.echoes.length === 1, 15000, `the echo of ${size} bytes`);
    assert.equal(c.echoes[0].blob, blob);
  };

  // --- the proxy: nobody's way to anywhere but a link being opened ---
  let now = Date.now();
  const logged = [];
  const links = new BrowserLinks({ mode: 'prefer', log: (t) => logged.push(t), now: () => now });
  await links.start();
  {
    assert.match(
      await ask(links.port, `CONNECT localhost:${TLS} HTTP/1.1\r\n\r\n`),
      /403/,
      'no link is being opened to it',
    );
    assert.match(await ask(links.port, `GET http://localhost:${TLS}/ HTTP/1.1\r\nHost: x\r\n\r\n`), /405/);
    assert.match(await ask(links.port, `CONNECT [::1]:${TLS} HTTP/1.1\r\n\r\n`), /405/, 'IPv4 names only');
    assert.match(await ask(links.port, 'CONNECT x:1 HTTP/1.1\r\n' + 'X: ' + 'a'.repeat(9000)), /431/);
    const release = links.proxy.expect('wanted.invalid', TLS, dnsCache.fixed('127.0.0.1'), () => {});
    assert.match(await ask(links.port, `CONNECT other.invalid:${TLS} HTTP/1.1\r\n\r\n`), /403/, 'another host');
    assert.match(await ask(links.port, `CONNECT wanted.invalid:${TLS + 7} HTTP/1.1\r\n\r\n`), /403/, 'another port');
    // the one that is wanted: connected to the address its lookup names, whatever the name
    const s = net.connect(links.port, '127.0.0.1', () => s.write(`CONNECT wanted.invalid:${TLS} HTTP/1.1\r\n\r\n`));
    const first = await new Promise((r) => {
      s.once('data', (d) => r(d.toString()));
    });
    assert.match(first, /^HTTP\/1\.1 200/);
    s.destroy();
    release();
    assert.match(await ask(links.port, `CONNECT wanted.invalid:${TLS} HTTP/1.1\r\n\r\n`), /403/, 'withdrawn again');
    const gone = links.proxy.expect('gone.invalid', 9, dnsCache.fixed('127.0.0.1'), () => {});
    assert.match(await ask(links.port, 'CONNECT gone.invalid:9 HTTP/1.1\r\n\r\n'), /502/, 'nothing listens there');
    gone();
    ok(
      'the local proxy tunnels only to a host and port a link is being opened to, at the address that link chose; everything else is refused',
    );
  }

  // --- links through the stand-in page ---
  {
    ws.setBrowserLinks(links);
    const page = standInPage(links);
    const c = newClient();
    await c.start();
    // asked for before the page is there: the link waits for it rather than use Node's TLS
    c.dial(URL1);
    await sleep(300);
    assert.equal(links.status().using, 'starting');
    assert.equal(c.peers.size, 0);
    assert.equal(ws.linkLook().viaNodeTls, 1, "(only the hello read above was Node's)");
    links.attach((b) => page.send(b));
    page.hello();
    await waitFor(() => linked(c).length === 1, 15000, 'the link through the page');
    const p = linked(c)[0];
    assert.ok(p.socket instanceof BrowserSocket);
    assert.equal(p.remoteHost, '127.0.0.1', 'the address the link is really connected to');
    assert.equal(links.status().using, 'browser');
    assert.equal(ws.linkLook().viaNodeTls, 1, "not one more hello of Node's own making went out");
    await echo(c, 200);
    await echo(c, 1_500_000);
    await waitFor(() => p.socket.writableLength === 0, 5000, 'everything written to have left');
    // the hello that went out was read as it passed (the stand-in's is Node's, and is seen to be)
    assert.equal(links.hello.host, 'localhost');
    assert.equal(links.hello.sni, 'localhost');
    assert.equal(links.hello.chromium, false);
    assert.ok(logged.some((t) => /did not look like Chrome/.test(t)));
    // a name the gate gave an address for: the connection goes to that address
    p.close('test');
    await waitFor(() => c.peers.size === 0 && server.peers.size === 0, 5000, 'the link to close');
    c.gate = async () => '127.0.0.1';
    c.dial(`wss://entrance.invalid:${TLS}${SECRET}`);
    await waitFor(() => linked(c).length === 1, 15000, 'a link by a name only the gate can place');
    assert.equal(linked(c)[0].remoteHost, '127.0.0.1');
    assert.equal(links.hello.sni, 'entrance.invalid', 'the name still travels in the hello, as a browser sends it');
    c.gate = null;
    // an entrance that isn't one: the link fails, nothing hangs
    const bad = links.dial(`wss://localhost:${BASE + 9}/nothing`);
    let err = null;
    bad.on('error', (e) => {
      err = e;
    });
    await waitFor(() => bad.closed, 15000, 'a link to nothing to fail');
    assert.ok(err);
    // the page goes away: its links go with it
    links.detach('test');
    page.die();
    await waitFor(() => c.peers.size === 0 && server.peers.size === 0, 5000, 'links to close with the page');
    assert.equal(links.socks.size, 0);
    // ... and while it may come back, new links wait; once it clearly won't, Node's TLS is used
    const waiting = links.dial(URL1);
    assert.ok(waiting instanceof BrowserSocket);
    waiting.on('error', () => {});
    waiting.destroy();
    now += READY_MS + 1;
    assert.equal(links.dial(URL1), null, "prefer: Node's TLS");
    assert.ok(logged.some((t) => /Node's TLS/.test(t)));
    c.dial(URL1);
    await waitFor(() => linked(c).length === 1, 15000, "the link with Node's TLS");
    assert.ok(linked(c)[0].socket instanceof ws.WsSocket);
    assert.equal(ws.linkLook().viaNodeTls, 2);
    linked(c)[0].close('test');
    await waitFor(() => server.peers.size === 0, 5000, 'the link to close');
    // 'require': no link rather than one that shows what it is
    const strict = new BrowserLinks({ mode: 'require', now: () => now });
    await strict.start();
    strict.fail('no page in this test');
    const dead = strict.dial(URL1);
    let why = null;
    dead.on('error', (e) => {
      why = e.message;
    });
    await waitFor(() => dead.closed, 2000, 'the refusal');
    assert.match(why, /no browser link/);
    assert.equal(new BrowserLinks({ mode: 'off' }).dial(URL1), null);
    assert.equal(links.dial('ws://localhost:1/plain'), null, 'only wss links are disguised links');
    strict.stop();
    c.stop();
    ok(
      "a whole Umbra link runs through the page and the proxy (handshake, 1.5 MB echo, the address the gate chose, back-pressure); without the page, links wait, then use Node's TLS, or with 'require' are not opened",
    );
  }

  // --- the real thing ---
  console.log('Part 2: a real browser');
  const chrome = findChrome();
  // (UMBRA_BROWSER_REQUIRED=1, as the build machines set it: no browser is then a failure, not a skip)
  if (!chrome && process.env.UMBRA_BROWSER_REQUIRED === '1')
    throw new Error('no Chrome or Chromium on this machine, and UMBRA_BROWSER_REQUIRED is set');
  if (!chrome) skip('no Chrome or Chromium on this machine (set UMBRA_CHROME to one)');
  else {
    const CTL = BASE + 3;
    const real = new BrowserLinks({ mode: 'require' });
    await real.start();
    ws.setBrowserLinks(real);
    let ctlSock = null;
    const ctl = ws.createWsServer({
      host: '127.0.0.1',
      port: CTL,
      path: '/ctl',
      onSocket: (s) => {
        ctlSock = s;
        s.on('error', () => {});
        s.on('data', (d) => real.receive(d));
        s.on('close', () => real.detach('the browser went away'));
        real.attach((b) => s.write(b));
      },
    });
    // (with every loopback address sent through the proxy, the page's channel to this test goes that way too)
    real.proxy.expect('127.0.0.1', CTL, dnsCache.fixed('127.0.0.1'), () => {});
    fs.copyFileSync(path.join(__dirname, '..', 'renderer', 'link.js'), path.join(tmp, 'link.js'));
    fs.writeFileSync(
      path.join(tmp, 'harness.html'),
      `<!DOCTYPE html><meta charset="utf-8"><body><script>
        const ctl = new WebSocket('ws://127.0.0.1:${CTL}/ctl');
        ctl.binaryType = 'arraybuffer';
        let fn = null;
        window.umbraLinkChannel = { send: (b) => ctl.send(b), onMessage: (f) => { fn = f; } };
        ctl.onmessage = (e) => fn && fn(new Uint8Array(e.data));
        ctl.onopen = () => { const s = document.createElement('script'); s.src = 'link.js'; document.body.appendChild(s); };
      </script></body>`,
    );
    const args = [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      `--user-data-dir=${path.join(tmp, 'profile')}`,
      `--proxy-server=http://127.0.0.1:${real.port}`,
      '--proxy-bypass-list=<-loopback>',
      '--ignore-certificate-errors', // the stand-in front's certificate is self-signed
      'file://' + path.join(tmp, 'harness.html').replace(/\\/g, '/'),
    ];
    // (Chrome will not start as root with its sandbox; this is a test's own browser, not the app)
    if (process.getuid && process.getuid() === 0) args.unshift('--no-sandbox');
    const proc = spawn(chrome, args, { stdio: 'ignore' });
    let exited = false;
    proc.on('exit', () => {
      exited = true;
    });
    try {
      await waitFor(() => real.ready || exited, 45000, 'the page in the browser');
      assert.ok(real.ready, 'the browser started and loaded the page');
      const c = newClient();
      await c.start();
      c.dial(URL1);
      await waitFor(() => linked(c).length === 1, 20000, 'a link through the browser');
      const p = linked(c)[0];
      assert.ok(p.socket instanceof BrowserSocket);
      assert.equal(p.remoteHost, '127.0.0.1');
      await echo(c, 300);
      await echo(c, 1_500_000);
      for (let i = 0; i < 20; i++) await echo(c, 5000);
      await waitFor(() => p.socket.writableLength === 0, 5000, 'everything written to have left');
      const h = real.hello;
      assert.ok(h && h.host === 'localhost');
      assert.equal(h.chromium, true, `the hello that left is Chrome's (${h.ja4}, ${h.looksLike})`);
      assert.equal(h.grease, true);
      assert.deepEqual(h.alpn, ['http/1.1'], 'as Chrome offers for a WebSocket');
      assert.equal(h.tls13, true);
      assert.match(real.browser, /^Chrome \d+$/);
      const st = real.status();
      assert.ok(st.using === 'browser' && st.hello.chromium && st.opened >= 1);
      // a second link, by a name only the gate can place: the browser sends the name, the
      // connection goes to the address
      const c2 = newClient();
      await c2.start();
      c2.gate = async () => '127.0.0.1';
      c2.dial(`wss://entrance.invalid:${TLS}${SECRET}`);
      await waitFor(() => linked(c2).length === 1, 20000, 'the second link');
      assert.equal(linked(c2)[0].remoteHost, '127.0.0.1');
      assert.equal(real.hello.sni, 'entrance.invalid');
      assert.equal(real.hello.chromium, true);
      await echo(c2, 1000);
      // both at once, then an entrance that isn't there
      await Promise.all([echo(c, 200_000), echo(c2, 200_000)]);
      const bad = real.dial(`wss://localhost:${BASE + 9}/nothing`);
      bad.on('error', () => {});
      await waitFor(() => bad.closed, 20000, 'a link to nothing to fail');
      assert.equal(ws.linkLook().viaNodeTls, 2, "no hello of Node's own went out in this part");
      // the browser goes away: links close, and with 'require' no new one is opened another way
      proc.kill();
      await waitFor(
        () => !real.ready && c.peers.size === 0 && c2.peers.size === 0,
        10000,
        'links to close with the browser',
      );
      c.stop();
      c2.stop();
      ok(
        `through ${real.browser}: the hello that leaves is Chrome's (${h.ja4}${h.postQuantum ? ', post-quantum key exchange' : ''}), offered as for a WebSocket; a whole Umbra link, 1.5 MB messages and two links at once run through it, to the address the gate chose`,
      );
    } finally {
      if (!exited) proc.kill('SIGKILL');
      if (ctlSock) ctlSock.destroy();
      ctl.close();
      real.stop();
    }
  }

  ws.setBrowserLinks(null);
  links.stop();
  server.stop();
  front.close();
  await sleep(200);
  fs.rmSync(tmp, { recursive: true, force: true });
  console.log(`\nAll ${n} link checks passed.`);
  setTimeout(() => process.exit(0), 200);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
