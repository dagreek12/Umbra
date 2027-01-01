#!/usr/bin/env node
'use strict';
/*
 * Firefox profiles opened from Umbra (src/app/firefox.js) and the VPN-only way out (src/app/vpn-gate.js).
 *
 *   node scripts/browsertest.js
 *   UMBRA_FIREFOX=/path/to/firefox xvfb-run -a node scripts/browsertest.js   also with a real Firefox:
 *     what it keeps, what it forgets, what websites see, and every address it asks for
 *   UMBRA_BWRAP=/path/to/bwrap   the sandbox with that bubblewrap (else the installed one, if there is one)
 */
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const http = require('http');
const assert = require('assert');
const { spawn, execFile } = require('child_process');
const { EventEmitter } = require('events');
const { VpnGate } = require('../src/app/vpn-gate');
const { FirefoxProfiles, prefsOf, places } = require('../src/app/firefox');
const sandbox = require('../src/app/sandbox');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-browser-'));
let n = 0;
const ok = (m) => console.log(`  ✓ ${++n}. ${m}`);
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
async function waitFor(f, ms, what) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) if (f()) return;
  throw new Error(`timed out waiting for ${what}`);
}
const listen = (s) =>
  new Promise((r) => {
    s.listen(0, '127.0.0.1', () => r(s.address().port));
  });

/** Close Firefox as its user would (Marionette, its own remote control, which only this test switches on). */
const quit = (port, dir) =>
  new Promise((resolve, reject) => {
    if (dir) {
      // (its remote control listens on the sandbox's own network: this same file is started in there)
      for (const p of fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x)))
        try {
          const c = fs.readFileSync(`/proc/${p}/cmdline`, 'latin1').split('\0');
          if (!/firefox$/.test(c[0]) || !c.includes(dir)) continue;
          const same = fs.readlinkSync(`/proc/${p}/ns/user`) === fs.readlinkSync('/proc/self/ns/user');
          const into = same ? [] : ['-U', '--preserve-credentials'];
          spawn('nsenter', ['-t', p, ...into, '-n', process.execPath, __filename, '--quit', String(port)], {
            stdio: 'inherit',
          })
            .on('close', resolve)
            .on('error', reject);
          return;
        } catch (_) {
          /* gone */
        }
      reject(new Error('no such Firefox'));
      return;
    }
    const s = net.connect(port, '127.0.0.1');
    let step = 0;
    const say = (cmd, o = {}) => {
      const m = JSON.stringify([0, ++step, cmd, o]);
      s.write(`${Buffer.byteLength(m)}:${m}`);
    };
    s.on('data', () => {
      if (step === 0) say('WebDriver:NewSession');
      else if (step === 1) say('Marionette:Quit', { flags: ['eAttemptQuit'] });
    });
    s.on('close', resolve).on('error', reject);
  });

/** One SOCKS5 request: { code, said } */
const ask = (gate, host, port, { hello = [5, 1, 0], cmd = 1, send = '', v6 = false, split = false } = {}) =>
  new Promise((resolve) => {
    const s = net.connect(gate, '127.0.0.1');
    let got = Buffer.alloc(0);
    const req = Buffer.concat([
      Buffer.from(hello),
      v6
        ? Buffer.from([5, cmd, 0, 4, ...Array(16).fill(0), port >> 8, port & 255])
        : net.isIPv4(host)
          ? Buffer.from([5, cmd, 0, 1, ...host.split('.').map(Number), port >> 8, port & 255])
          : Buffer.from([5, cmd, 0, 3, host.length, ...Buffer.from(host), port >> 8, port & 255]),
      Buffer.from(send),
    ]);
    s.on('data', (d) => (got = Buffer.concat([got, d])));
    s.on('error', () => {});
    s.on('close', () =>
      resolve({ auth: got[1], code: got.length > 3 ? got[3] : null, said: got.subarray(12).toString() }),
    );
    if (!split) {
      s.write(req);
      return;
    }
    let i = 0;
    const t = setInterval(() => {
      if (i >= req.length) return clearInterval(t);
      s.write(req.subarray(i, ++i));
    }, 2);
  });

(async () => {
  if (process.argv[2] === '--quit') {
    await quit(+process.argv[3]);
    process.exit(0);
  }
  /* ---------- the gate ---------- */
  {
    const vpn = { enabled: true, state: 'connected' };
    const seen = [];
    const site = net.createServer((c) => {
      let said = '';
      let t = null;
      c.on('error', () => {});
      c.on('data', (d) => {
        said += d;
        clearTimeout(t);
        t = setTimeout(() => {
          seen.push(said);
          c.end('hello ' + said);
        }, 150);
      });
    });
    const port = await listen(site);
    const inside = new Set(['127.0.0.1']);
    const g = new VpnGate({
      state: () => vpn,
      inside: (ip) => inside.has(ip),
      waitMs: 600,
      lookup: async (name) => {
        if (name === 'site.example') return '127.0.0.1';
        if (name === 'home.example') return '192.168.1.1';
        throw new Error('no such name');
      },
    });
    const at = await g.start();
    assert.deepEqual(await ask(at, 'site.example', port, { send: 'one' }), { auth: 0, code: 0, said: 'hello one' });
    assert.equal((await ask(at, '127.0.0.1', port, { send: 'two', split: true })).said, 'hello two');
    assert.equal((await ask(at, 'home.example', 80)).code, 2, 'an address outside the tunnel');
    assert.equal((await ask(at, '10.0.0.1', 80)).code, 2);
    assert.equal((await ask(at, 'nowhere.example', 80)).code, 4);
    assert.equal((await ask(at, 'x', 80, { v6: true })).code, 8, 'no IPv6');
    assert.equal((await ask(at, '127.0.0.1', port, { cmd: 3 })).code, 7, 'no UDP');
    assert.equal((await ask(at, '127.0.0.1', port, { hello: [5, 1, 2] })).auth, 0xff);
    assert.equal((await ask(at, 'bad name\n', port)).code, 8);
    // between two tunnels a question waits; an open connection stays
    vpn.state = 'switching';
    const later = ask(at, 'site.example', port, { send: 'three' });
    await sleep(200);
    vpn.state = 'connected';
    assert.equal((await later).said, 'hello three');
    vpn.state = 'waiting';
    assert.equal((await ask(at, 'site.example', port)).code, 2, 'not for ever');
    // the VPN goes off: nothing new, and what is open ends at once
    vpn.state = 'connected';
    const long = net.createServer((c) => c.on('error', () => {}));
    const lp = await listen(long);
    const open = net.connect(at, '127.0.0.1');
    let ended = false;
    open
      .on('close', () => (ended = true))
      .on('error', () => {})
      .resume();
    open.write(Buffer.from([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, lp >> 8, lp & 255]));
    await waitFor(() => g.stats.passed === 4, 3000, 'the connection to open');
    vpn.state = 'blocked';
    g.changed();
    await sleep(100);
    assert.ok(!ended, 'kept while the VPN changes webhosts');
    Object.assign(vpn, { enabled: false, state: 'off' });
    g.changed();
    await waitFor(() => ended, 2000, 'it to end');
    const before = seen.length;
    assert.equal((await ask(at, 'site.example', port, { send: 'x' })).code, 2);
    assert.equal(seen.length, before);
    g.stop();
    await assert.rejects(
      new Promise((r, j) => {
        net.connect(at, '127.0.0.1').once('connect', r).once('error', j);
      }),
    );
    site.close();
    long.close();
    ok(
      'the VPN-only way out: passes connections on only while the VPN is connected and only to addresses inside the tunnel; no UDP, no IPv6; waits while webhosts change; everything ends when the VPN goes off',
    );
  }

  /* ---------- profiles, with a stand-in for Firefox ---------- */
  // (it plays Linux, with Linux's paths)
  if (process.platform !== 'win32') {
    const dir = path.join(root, 'app');
    const vpn = { enabled: false, state: 'off' };
    const started = [];
    const bin = path.join(root, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'firefox'), 'x'.repeat(5000));
    const start = (file, args, o) => {
      const c = Object.assign(new EventEmitter(), { unref() {}, exitCode: null });
      started.push({ file, args, o, c });
      setImmediate(() => c.emit('spawn'));
      return c;
    };
    const mk = (o = {}) =>
      new FirefoxProfiles({
        dir,
        vpn: () => vpn,
        inside: () => true,
        platform: 'linux',
        env: { PATH: bin, HTTPS_PROXY: 'http://x', MOZ_LOG: '1', LANG: 'C' },
        home: root,
        start,
        tool: null,
        ...o,
      });
    let f = mk();
    assert.ok(f.view().found && f.view().program === path.join(bin, 'firefox'));
    f.create({ name: '  Bank\u202e ', color: 'green', sandbox: false });
    f.create({ name: 'Quick look', keep: false, way: 'direct', strict: true, sandbox: false });
    assert.throws(() => f.create({ name: 'BANK' }), /name already/);
    for (const bad of [{ name: '' }, {}, { name: 'x', color: 'constructor' }]) assert.throws(() => f.create(bad));
    let [a, b] = f.view().profiles;
    assert.deepEqual([a.name, a.color, a.keep, a.way, a.strict], ['Bank', 'green', true, 'vpn', false]);
    await assert.rejects(f.launch({ id: a.id }), /Turn the VPN on first/);
    await assert.rejects(f.launch({ id: '../../x' }), /no such profile/);
    Object.assign(vpn, { enabled: true, state: 'connected' });
    // a sandbox that was asked for and is not there: closed, not open without it
    f.create({ name: 'Boxed' });
    const boxed = f.view().profiles[2];
    assert.ok(boxed.sandbox && f.view().box === 'missing');
    await assert.rejects(f.launch({ id: boxed.id }), /apt install bubblewrap/);
    assert.ok(!f.view().profiles[2].open && started.length === 0);
    f.remove({ id: boxed.id });
    await f.launch({ id: a.id });
    const folder = path.join(dir, 'firefox', 'umbra-' + a.id);
    assert.deepEqual(started[0].args, ['--new-instance', '--no-remote', '--profile', folder]);
    assert.deepEqual(Object.keys(started[0].o.env).sort(), ['LANG', 'PATH'], 'no proxy or debugging of this computer');
    {
      // with a country chosen for the VPN: its clock (and none for a direct profile)
      const g = mk({ country: () => 'JP' });
      const n = started.length;
      await g.launch({ id: b.id }).catch(() => {});
      if (started.length > n) assert.equal(started[n].o.env.TZ, undefined, 'direct: the computer\'s own clock');
    }
    const js = fs.readFileSync(path.join(folder, 'user.js'), 'utf8');
    const port = f.list[0].port;
    assert.ok(js.includes(`user_pref("network.proxy.socks_port", ${port});`) && js.includes('"network.proxy.type", 1'));
    assert.ok(fs.readFileSync(path.join(folder, 'chrome', 'userChrome.css'), 'utf8').includes('#4fb57c'));
    await assert.rejects(f.launch({ id: a.id }), /open already/);
    assert.throws(() => f.remove({ id: a.id }), /Close this profile/);
    assert.throws(() => f.change({ id: a.id, way: 'direct' }), /Close this profile/);
    fs.writeFileSync(path.join(folder, 'cookies.sqlite'), 'kept');
    started[0].c.emit('exit', 0);
    assert.ok(!f.view().profiles[0].open && fs.existsSync(path.join(folder, 'cookies.sqlite')));
    // the same way out next time, if it is free
    await f.launch({ id: a.id });
    assert.equal(f.list[0].port, port);
    started[1].c.emit('exit', 0);
    // one that forgets
    await f.launch({ id: b.id });
    const temp = path.join(dir, 'firefox', 'umbra-' + b.id);
    assert.ok(fs.readFileSync(path.join(temp, 'user.js'), 'utf8').includes('"network.proxy.type", 0'));
    fs.writeFileSync(path.join(temp, 'cookies.sqlite'), 'gone soon');
    // Umbra stopped while it was open: the next start clears it
    f = mk();
    assert.ok(!fs.existsSync(temp), 'nothing of it stays');
    [a, b] = f.view().profiles;
    assert.equal(a.name, 'Bank');
    // from keeping to forgetting: what was kept goes
    f.change({ id: a.id, keep: false });
    assert.ok(!fs.existsSync(folder));
    f.remove({ id: b.id });
    assert.equal(mk().view().profiles.length, 1);
    // a program that does not start
    const g = mk({
      start: () => {
        const c = Object.assign(new EventEmitter(), { unref() {}, exitCode: null });
        setImmediate(() => c.emit('error', new Error('no permission')));
        return c;
      },
    });
    await assert.rejects(g.launch({ id: a.id }), /did not start: no permission/);
    assert.ok(!g.view().profiles[0].open);
    // where Firefox is looked for; a snap keeps its profiles where it can see them
    assert.ok(
      places('win32', { ProgramFiles: 'C:\\Program Files', LOCALAPPDATA: 'C:\\L' }).includes(
        'C:\\Program Files\\Mozilla Firefox\\firefox.exe',
      ),
    );
    assert.ok(places('darwin', { HOME: '/Users/x' }).includes('/Applications/Firefox.app/Contents/MacOS/firefox'));
    fs.writeFileSync(path.join(bin, 'firefox'), '#!/bin/sh\nexec /snap/bin/firefox "$@"\n');
    const s = mk();
    s.create({ name: 'In a snap' });
    await s.launch({ id: s.view().profiles[1].id });
    assert.ok(
      started
        .at(-1)
        .args.at(-1)
        .startsWith(path.join(root, 'snap', 'firefox', 'common', 'umbra', 'umbra-')),
    );
    s.stop();
    assert.throws(() => s.choose('/bin/sh'), /not Firefox/);
    fs.rmSync(path.join(bin, 'firefox'));
    if (!['/usr/bin', '/usr/local/bin', '/snap/bin'].some((d) => fs.existsSync(path.join(d, 'firefox'))))
      assert.equal(mk().view().found, false);
    ok(
      'profiles: made, renamed, opened and deleted; one that keeps its sessions has its files next time, one that forgets has none, also after Umbra was stopped; a VPN-only one does not open without the VPN',
    );
  }

  /* ---------- the sandbox ---------- */
  const tool = process.env.UMBRA_BWRAP || sandbox.findTool();
  const cannot = process.platform === 'linux' ? await sandbox.tryTool(tool) : 'not on this system';
  if (cannot) {
    console.log(`  (left out, the sandbox: ${cannot})`);
    if (process.env.UMBRA_NEED_SANDBOX) throw new Error('the sandbox was to be tested here');
  } else {
    const gates = () => fs.readdirSync(os.tmpdir()).filter((k) => k.startsWith('umbra-gate-'));
    const were = gates();
    // a "Firefox" that has been taken over: it looks around and does what harm it can
    const home = path.join(root, 'home');
    const bin = path.join(root, 'taken');
    for (const d of [bin, home, path.join(home, '.config/Umbra'), path.join(home, 'Documents')])
      fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(home, '.config/Umbra/keystore.json'), 'the wallet');
    fs.writeFileSync(path.join(home, '.bashrc'), 'mine');
    fs.writeFileSync(
      path.join(bin, 'evil.js'),
      `
      const fs = require('fs'), net = require('net'), os = require('os'), path = require('path');
      const calm = fs.existsSync(${JSON.stringify(path.join(bin, 'calm'))});
      const dir = process.argv[process.argv.indexOf('--profile') + 1];
      const [home, port] = [${JSON.stringify(home)}, +fs.readFileSync(path.join(${JSON.stringify(bin)}, 'port'), 'utf8')];
      const t = (f) => { try { return f(); } catch (e) { return e.code || 'no'; } };
      const dial = (o, say) => new Promise((r) => { const s = net.connect(o); let got = ''; if (say) s.write(say);
        s.on('data', (d) => (got += d.toString('latin1'))).on('error', (e) => r(e.code)).on('close', () => r(got || 'open'));
        if (!say) s.on('connect', () => { r('open'); s.destroy(); }); setTimeout(() => r('late'), 5000).unref(); });
      (async () => {
        const out = {
          wallet: t(() => fs.readFileSync(home + '/.config/Umbra/keystore.json', 'utf8')),
          home: t(() => fs.readdirSync(home)), write: calm || t(() => fs.writeFileSync('/usr/umbra-x', '')),
          etc: calm || t(() => fs.writeFileSync('/etc/umbra-x', '')),
          others: fs.readdirSync('/proc').filter((x) => /^\\d+$/.test(x)).map((x) => t(() => fs.readFileSync('/proc/' + x + '/cmdline', 'latin1'))).filter((x) => x.includes('browsertest')).length,
          kill: t(() => process.kill(${process.pid}, 0)), env: Object.keys(process.env).sort(), host: os.hostname(),
          id: t(() => fs.readFileSync('/etc/machine-id', 'latin1').trim()), tmp: t(() => fs.readdirSync('/tmp')),
          run: t(() => fs.readdirSync('/run')), nets: Object.keys(os.networkInterfaces()),
          direct: await dial({ port, host: '127.0.0.1' }),
          gate: await dial({ path: '/run/umbra/gate' }, Buffer.from([5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, port >> 8, port & 255])),
        };
        fs.writeFileSync(dir + '/found.json', JSON.stringify(out));
        // the next start of Umbra is to write its settings into other files
        for (const f of ['user.js', 'umbra-machine-id']) { fs.rmSync(dir + '/' + f, { force: true }); fs.symlinkSync(home + '/.bashrc', dir + '/' + f); }
        fs.rmSync(dir + '/chrome', { recursive: true }); fs.symlinkSync(home + '/Documents', dir + '/chrome');
      })();`,
    );
    const node = path.join(bin, 'node');
    fs.copyFileSync(process.execPath, node);
    fs.writeFileSync(path.join(bin, 'firefox'), `#!/bin/sh\nexec ${node} ${bin}/evil.js "$@"\n`, { mode: 0o755 });
    const site = net.createServer((c) => {
      c.on('error', () => {});
      c.end('the site');
    });
    const port = await listen(site);
    fs.writeFileSync(path.join(bin, 'port'), String(port));
    const vpn = { enabled: true, state: 'connected' };
    const f = new FirefoxProfiles({
      dir: path.join(home, '.config/Umbra/browser'),
      vpn: () => vpn,
      inside: () => true,
      env: {
        PATH: process.env.PATH,
        LANG: 'C',
        AWS_SECRET: 'x',
        DBUS_SESSION_BUS_ADDRESS: 'unix:path=/x',
        SSH_AUTH_SOCK: '/x',
      },
      home,
      tool,
    });
    f.choose(path.join(bin, 'firefox'));
    f.create({ name: '../../Bank/..' });
    f.create({ name: 'Direct', way: 'direct' });
    const [a, b] = f.view().profiles;
    assert.equal(
      path.dirname(a.downloads),
      path.join(home, 'Downloads', 'Umbra'),
      'a name is no way out: ' + a.downloads,
    );
    const folder = (p) => path.join(home, '.config/Umbra/browser/firefox', 'umbra-' + p.id);
    const go = async (p) => {
      fs.rmSync(path.join(folder(p), 'found.json'), { force: true });
      await f.launch({ id: p.id });
      await waitFor(() => !f.view().profiles.find((x) => x.id === p.id).open, 20_000, 'it to end');
      return JSON.parse(fs.readFileSync(path.join(folder(p), 'found.json'), 'utf8'));
    };
    const x = await go(a);
    assert.equal(x.wallet, 'ENOENT', 'the wallet is not there');
    assert.deepEqual(x.home.sort(), ['.config', 'Downloads']);
    assert.deepEqual([x.write, x.etc], ['EROFS', 'EROFS']);
    assert.deepEqual(
      [x.others, x.kill, x.host, x.direct],
      [0, 'ESRCH', 'localhost', 'ECONNREFUSED'],
      JSON.stringify(x),
    );
    assert.deepEqual(x.nets, ['lo']);
    assert.ok(x.gate.endsWith('the site'), 'its gate, and nothing else: ' + JSON.stringify(x.gate));
    assert.deepEqual(x.run, ['umbra']);
    for (const k of ['AWS_SECRET', 'DBUS_SESSION_BUS_ADDRESS', 'SSH_AUTH_SOCK']) assert.ok(!x.env.includes(k), k);
    if (fs.existsSync('/etc/machine-id')) assert.ok(x.id !== fs.readFileSync('/etc/machine-id', 'utf8').trim(), x.id);
    // the links it left are not followed
    await go(a);
    assert.equal(fs.readFileSync(path.join(home, '.bashrc'), 'utf8'), 'mine');
    assert.deepEqual(fs.readdirSync(path.join(home, 'Documents')), []);
    const y = await go(b);
    assert.deepEqual([y.wallet, y.others, y.direct, y.gate], ['ENOENT', 0, 'open', 'ENOENT']);
    fs.writeFileSync(path.join(bin, 'calm'), ''); // (it writes nothing into this computer now)
    // the same without a sandbox: that is what it is for
    f.change({ id: b.id, sandbox: false });
    assert.equal((await go(b)).wallet, 'the wallet');
    assert.deepEqual(gates(), were);
    site.close();
    ok(
      'the sandbox: a Firefox that was taken over finds no wallet, no files, no other program, no network but its own gate, and cannot have Umbra write elsewhere',
    );
  }

  /* ---------- a real Firefox ---------- */
  const real = process.env.UMBRA_FIREFOX;
  if (!real) console.log('  (UMBRA_FIREFOX is not set: the part with a real Firefox is left out)');
  else {
    const asked = [];
    const hits = [];
    const site = http.createServer((q, r) => {
      if (q.url === '/seen') {
        let b = '';
        q.on('data', (d) => (b += d));
        q.on('end', () => {
          hits.push({ host: q.headers.host.split(':')[0], cookie: q.headers.cookie || '', ...JSON.parse(b) });
          r.end();
        });
        return;
      }
      if (q.url !== '/') return void r.writeHead(404).end();
      r.writeHead(200, { 'content-type': 'text/html', 'set-cookie': `id=${Math.random()}; Max-Age=99999` });
      r.end(`<title>t</title><script>
        const had = document.cookie, old = localStorage.getItem('x');
        document.cookie = 'visit=1; max-age=99999'; localStorage.setItem('x', '1');
        fetch('/seen', { method: 'POST', body: JSON.stringify({ had, old, tz: new Date(0).getTimezoneOffset(),
          rtc: typeof RTCPeerConnection, ua: navigator.userAgent, w: [innerWidth, innerHeight], gpc: navigator.globalPrivacyControl }) });
      </script>`);
    });
    const port = await listen(site);
    const vpn = { enabled: true, state: 'connected' };
    let pid = 0;
    const remote = 23000 + Math.floor(Math.random() * 2000);
    let url = `http://site.example:${port}/`;
    const f = new FirefoxProfiles({
      dir: path.join(root, 'real'),
      vpn: () => vpn,
      inside: () => true,
      env: { ...process.env, TZ: 'America/New_York' },
      home: root,
      tool: cannot ? null : tool,
      lookup: async (name) => {
        asked.push(name);
        if (name.endsWith('.example')) return '127.0.0.1';
        throw new Error('not in this test');
      },
      start: (file, args, o) => {
        // (this test's site has no certificate)
        fs.appendFileSync(
          path.join(args[args.indexOf('--profile') + 1], 'user.js'),
          `user_pref("dom.security.https_only_mode", false);\nuser_pref("marionette.port", ${remote});\nuser_pref("remote.prefs.recommended", false);\n`,
        );
        const c = spawn(
          file,
          [
            ...args.slice(0, args.indexOf('--new-instance')),
            '--marionette',
            ...args.slice(args.indexOf('--new-instance')),
            ...(url ? [url] : []),
          ],
          o,
        );
        pid = c.pid;
        return c;
      },
    });
    f.choose(real);
    const open = (id) => f.view().profiles.find((p) => p.id === id).open;
    const close = async (id) => {
      await sleep(8000); // (Firefox writes a page's storage to disk after some seconds)
      await quit(remote, cannot ? null : path.join(root, 'real', 'firefox', 'umbra-' + id));
      await waitFor(() => !open(id), 30_000, 'Firefox to close');
    };
    f.create({ name: 'One', sandbox: !cannot });
    f.create({ name: 'Two', strict: true, sandbox: !cannot });
    f.create({ name: 'Forget', keep: false, sandbox: !cannot });
    const [one, two, gone] = f.view().profiles.map((p) => p.id);
    const visit = async (id) => {
      const k = hits.length;
      await f.launch({ id });
      await waitFor(() => hits.length > k, 60_000, 'the page to load');
      return hits.at(-1);
    };
    // every connection of Firefox itself, by the system's own list: to this computer only
    const around = new Set();
    // (on Windows and macOS their own tools say which program has which connection)
    let looks = 0;
    const list = (file, args, each) => {
      if (list.busy) return;
      list.busy = true;
      execFile(file, args, { timeout: 20_000 }, (e, out) => {
        list.busy = false;
        if (String(out).includes('looked') || !e) looks++;
        for (const l of String(out).split(/\r?\n/)) each(l);
      });
    };
    list.busy = false;
    const HERE = /^(127\.|0\.0\.0\.0|::1?$|::ffff:127\.|\[::1\]|\*)/;
    const watch = setInterval(() => {
      if (!pid) return;
      if (process.platform === 'win32')
        return list(
          'powershell',
          [
            '-NoProfile',
            '-Command',
            "$p=(Get-Process firefox -ErrorAction SilentlyContinue).Id; if($p){Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {$p -contains $_.OwningProcess -and $_.State -ne 'Listen' -and $_.State -ne 'Bound'} | ForEach-Object {'to '+$_.RemoteAddress+' '+$_.RemotePort}}; 'looked'",
          ],
          (l) => {
            const m = /^to (\S+) (\d+)$/.exec(l.trim());
            if (m && !HERE.test(m[1])) around.add(m[1] + ':' + m[2]);
          },
        );
      if (process.platform === 'darwin')
        return list('lsof', ['-nP', '-i', '-a', '-c', 'firefox', '-c', 'plugin-co'], (l) => {
          const m = /->(\S+)/.exec(l);
          if (m && !HERE.test(m[1])) around.add(m[1]);
        });
      const inodes = new Map();
      for (const k of ['tcp', 'tcp6', 'udp', 'udp6'].filter((x) => fs.existsSync('/proc/net/' + x)))
        for (const l of fs.readFileSync(`/proc/net/${k}`, 'utf8').split('\n').slice(1)) {
          const c = l.trim().split(/\s+/);
          if (c[9] && !/^(0100007F|0+|0{24}0100007F|0{16}FFFF00000100007F):/.test(c[2]))
            inodes.set(c[9], `${k} ${c[2]}`);
        }
      if (!inodes.size) return;
      for (const p of fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x)))
        try {
          if (!fs.readFileSync(`/proc/${p}/cmdline`, 'latin1').includes(path.dirname(real))) continue;
          for (const fd of fs.readdirSync(`/proc/${p}/fd`)) {
            const m = /^socket:\[(\d+)\]$/.exec(fs.readlinkSync(`/proc/${p}/fd/${fd}`));
            if (m && inodes.has(m[1])) around.add(inodes.get(m[1]));
          }
        } catch (_) {
          /* gone meanwhile */
        }
      looks++;
    }, 250);
    let h = await visit(one);
    assert.deepEqual([/visit/.test(h.had), h.old, h.gpc], [false, null, true]);
    assert.equal(h.rtc, 'function');
    await close(one);
    h = await visit(one);
    assert.ok(/visit=1/.test(h.had) && h.old === '1' && /id=/.test(h.cookie), 'signed in still: ' + JSON.stringify(h));
    await close(one);
    // its tab comes back by itself: opened with no address at all
    url = null;
    const k = hits.length;
    await f.launch({ id: one });
    await waitFor(() => hits.length > k, 60_000, 'the tab of last time to come back');
    ok('a real Firefox: sign-ins, storage and open tabs are there again next time');
    // the VPN goes off while it is open
    Object.assign(vpn, { enabled: false, state: 'off' });
    f.vpnChanged();
    const quiet = [hits.length, asked.length];
    await sleep(8000);
    assert.deepEqual([hits.length, asked.length], quiet);
    Object.assign(vpn, { enabled: true, state: 'connected' });
    await close(one);

    url = `http://site.example:${port}/`;
    h = await visit(two);
    assert.deepEqual([/visit/.test(h.had), h.old], [false, null], 'another profile knows nothing of the first');
    assert.equal(h.rtc, 'undefined');
    assert.equal(h.tz, 0, 'the clock everyone has');
    assert.ok(h.w[0] % 50 === 0 || h.w[0] % 100 === 0, JSON.stringify(h.w));
    await close(two);
    h = await visit(gone);
    await close(gone);
    await waitFor(() => !fs.existsSync(path.join(root, 'real', 'firefox', 'umbra-' + gone)), 8000, 'its files to go');
    h = await visit(gone);
    assert.deepEqual([/visit/.test(h.had), h.old], [false, null]);
    await close(gone);
    clearInterval(watch);
    console.log(`     its connections were looked at ${looks} times`);
    assert.ok(process.platform === 'linux' || looks > 5, 'its connections could be seen');
    assert.equal([...around].join(', '), '', `around the gate: ${[...around].join(', ')}`);
    const others = [...new Set(asked.filter((x) => !x.endsWith('.example')))];
    console.log('     names Firefox asked for by itself:', others.join(' ') || 'none');
    assert.ok(
      !others.some((x) => /telemetry|incoming|location|normandy|contile|merino|spocs/.test(x)),
      others.join(' '),
    );
    ok(
      'nothing went around the gate; two profiles know nothing of each other; the one that forgets leaves no file; the strict one shows no time zone and no video calls; with the VPN off nothing was asked for at all',
    );
    site.close();
  }
  assert.ok(prefsOf({ way: 'vpn', keep: true }, 1)['network.proxy.failover_direct'] === false);
  {
    // 1.16.0: nothing about where the computer is, or what it has, in any profile; more in a strict one
    const plain = prefsOf({ way: 'vpn', keep: true }, 1);
    const strict = prefsOf({ way: 'vpn', keep: true, strict: true }, 1);
    for (const k of ['geo.enabled', 'browser.send_pings', 'beacon.enabled', 'dom.battery.enabled']) assert.equal(plain[k], false, k);
    assert.ok(plain['media.navigator.enabled'] && !strict['media.navigator.enabled'] && strict['webgl.disabled']);
    // the clock of the country chosen for the VPN: on Linux and macOS, not for a direct or strict profile, nor on Windows
    const { zoneFor } = require('../src/app/firefox');
    assert.equal(zoneFor('DE'), 'Europe/Berlin');
    assert.equal(zoneFor('constructor'), null);
    assert.equal(zoneFor(null), null);
  }
  {
    // 1.16.0: a profile's own route without "stay": each website through one of up to six routes, the same
    // one for all of a site, each ending elsewhere
    const { SpreadRoute, siteOf, SPREAD } = require('../src/app/own-route');
    assert.equal(siteOf('www.example.com'), 'example.com');
    assert.equal(siteOf('a.b.bbc.co.uk'), 'bbc.co.uk');
    assert.equal(siteOf('1.2.3.4'), '1.2.3.4');
    assert.equal(siteOf('Example.COM.'), 'example.com');
    const made = [];
    const r = new SpreadRoute({
      make: (used) => {
        const o = { used, got: [], now: true, closed: false, connect: async (h) => (o.got.push(h), h), close: () => (o.closed = true) };
        made.push(o);
        return o;
      },
    });
    const names = ['www.a.com', 'img.a.com', 'b.org', 'c.net', 'd.io', 'e.de', 'f.fr', 'g.it', 'h.es', 'i.nl', 'j.se', 'k.dk'];
    for (const h of names) await r.connect(h, 443);
    assert.ok(made.length <= SPREAD && made.length >= 2, String(made.length));
    const where = (h) => made.findIndex((o) => o.got.includes(h));
    assert.equal(where('www.a.com'), where('img.a.com'), 'one site, one exit');
    assert.ok(made.every((o) => o.used === made[0].used), 'the ends are kept apart within the profile');
    // (another opening of the profile spreads them another way: the key is drawn anew)
    const r2 = new SpreadRoute({ make: () => ({ connect: async () => 0, close() {} }) });
    assert.ok(names.some((h) => r._slot(h) !== r2._slot(h)));
    r.close();
    assert.ok(made.every((o) => o.closed));
    ok('a profile\'s own route spreads the websites it opens over up to six exits, one site always through the same one, drawn anew each time');
  }
  fs.rmSync(root, { recursive: true, force: true });
  console.log(`\nAll ${n} browser checks passed.`);
  process.exit(0);
})().catch((e) => {
  console.error('\nFAILED:', e.stack || e.message);
  process.exit(1);
});
