#!/usr/bin/env node
'use strict';
/*
 * Umbra command-line wallet: everything the app's wallet does, without a display.
 * It is a light wallet (verified headers + Merkle proofs), uses the same
 * network.json / genesis.json and, by default, the same wallet folder as the app.
 *
 *   node scripts/wallet.js <command> [options]
 *
 * Commands
 *   create [--sig ml-dsa-44]       make a new wallet (asks for a passphrase). Signatures are ML-DSA-65
 *                                  by default; ML-DSA-44 makes every transaction 27% smaller and
 *                                  faster for the network to check (NIST security category 2 instead of 3)
 *   address                        show this wallet's address
 *   balance                        balance, stake, validator/webhost status (alias: status)
 *   send <address> <amount>        send UMB
 *   send-many <file>               pay 2-500 recipients in one transaction (one signature):
 *                                  a file of "address,amount" lines (or "address amount")
 *   stake <amount>                 stake UMB (100,000+ makes you a validator)
 *   unstake <amount>               start unstaking (returns after 30 blocks)
 *   unjail                         rejoin as a validator after a downtime jail
 *   register-webhost <address> [--vpn-port <n>]
 *                                  offer tunnels as a webhost (needs 100,000 staked). <address> is
 *                                  host:port, or the wss://domain/secret entrance printed by
 *                                  setup-apache-webhost.sh for a webhost behind Apache2.
 *                                  --vpn-port: the node's --vpn-server port, to offer VPN tunnels
 *   add-site <url>                 add a decoy site (webhosts only)
 *   faucet                         ask the test network faucet for test UMB
 *   peers                          list connected nodes
 *   vpn on [--kill-switch] [--via <entrance>]
 *                                  route all traffic through webhost tunnels until Ctrl+C. Works
 *                                  through Apache2 webhosts: the tunnel then looks like an HTTPS
 *                                  visit to their website. --via wss://domain/secret uses only
 *                                  that webhost; without it, any VPN webhost can be met by chance
 *   webhosts                       list webhosts, which offer a VPN and which hide behind HTTPS
 *   watch                          stay connected and print activity until Ctrl+C
 *
 * Options
 *   --network <file>     network settings (default: ./network.json, then next to the wallet, then the app's)
 *   --seed <a,b,…>       extra entrances to connect to (host:port or wss://domain/secret), comma-separated
 *   --data <dir>         wallet folder (default: the app's folder for this network)
 *   --passphrase-file <f> or UMBRA_PASSPHRASE   avoid the prompt (for scripts)
 *   --json               machine-readable output
 *   --no-wait            submit a transaction without waiting for it to be included
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const { ADDR_RE } = require('../src/core/chain');
const { args, passphrase, die } = require('./lib/cli');

const a = args();
const cmd = a._[0];
const json = !!a.json;
const out = (human, obj) => {
  if (json) console.log(JSON.stringify(obj));
  else console.log(human);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nf = (n) => Number(n).toLocaleString('en-US', { maximumFractionDigits: 6 });

function appDir() {
  if (process.platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'Umbra');
  if (process.platform === 'win32')
    return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Umbra');
  return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'Umbra');
}

function loadNetwork() {
  // current folder, then the wallet's own folder (standalone install), then the app's settings folder
  const candidates = a.network
    ? [path.resolve(a.network)]
    : [
        ...new Set([
          path.resolve('network.json'),
          path.resolve(__dirname, '..', 'network.json'),
          path.join(appDir(), 'network.json'),
        ]),
      ];
  for (const f of candidates) {
    if (!fs.existsSync(f)) continue;
    const cfg = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (cfg.mode !== 'network') continue;
    const gfile = path.resolve(path.dirname(f), cfg.genesis || 'genesis.json');
    if (!fs.existsSync(gfile)) die(`${f} points to ${gfile}, which does not exist`);
    return { ...cfg, genesis: JSON.parse(fs.readFileSync(gfile, 'utf8')), file: f };
  }
  die(`no network.json found (looked in ${candidates.join(', ')}). Pass --network <file>.`);
}

async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return true;
    await sleep(300);
  }
  throw new Error(`timed out ${what}`);
}

(async () => {
  if (!cmd || cmd === 'help' || a.help) {
    const doc = /\/\*([\s\S]*?)\*\//.exec(fs.readFileSync(__filename, 'utf8'))[1];
    console.log(
      doc
        .split('\n')
        .map((l) => l.replace(/^ \* ?/, ''))
        .join('\n')
        .trim(),
    );
    return;
  }
  await C.init();
  if (!C.provider().quantumSafe && process.env.UMBRA_TEST_CRYPTO !== '1')
    die('post-quantum crypto not loaded; run npm install');
  const net = loadNetwork();
  const dataDir = path.resolve(a.data || path.join(appDir(), 'network-' + net.genesis.chainId));
  const ks = new Keystore(dataDir);

  if (cmd === 'create') {
    if (ks.exists()) die(`a wallet already exists in ${dataDir}; move it aside first or use --data <new folder>`);
    const sig = a.sig === undefined || a.sig === true ? 'ml-dsa-65' : String(a.sig).toLowerCase();
    if (!['ml-dsa-65', 'ml-dsa-44'].includes(sig)) die('--sig takes ml-dsa-65 (default) or ml-dsa-44');
    const kp = ks.create(await passphrase(a, 'Choose a passphrase (10+ characters): ', true), { sig });
    return out(
      `Created wallet ${kp.address} (${sig.toUpperCase()} signatures)\nStored (encrypted) in ${ks.file}\nBack up that file and your passphrase.`,
      { address: kp.address, keystore: ks.file, sig },
    );
  }
  if (cmd === 'address') {
    if (!ks.exists()) die(`no wallet in ${dataDir}. Run: node scripts/wallet.js create`);
    const info = ks.publicInfo();
    return out(info.address, { address: info.address });
  }
  if (!ks.exists())
    die(`no wallet in ${dataDir}. Run "node scripts/wallet.js create", or copy a founder.keystore.json there.`);

  const { LightEngine } = require('../src/light/engine');
  // check arguments before connecting
  const { isWsUrl } = require('../src/p2p/ws');
  const isEntrance = (x) => typeof x === 'string' && (isWsUrl(x) || /^[A-Za-z0-9.-]+:\d{1,5}$/.test(x));
  const extraSeeds =
    a.seed && a.seed !== true
      ? String(a.seed)
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean)
      : [];
  const badSeed = extraSeeds.find((x) => !isEntrance(x));
  if (badSeed) die(`--seed ${badSeed}: use host:port or wss://domain/path`);
  if (a.via !== undefined && !isEntrance(a.via))
    die('--via needs a webhost entrance: wss://domain/secret (Apache2) or host:port');
  const vpnPortOk =
    a['vpn-port'] === undefined || (Number.isInteger(+a['vpn-port']) && +a['vpn-port'] > 0 && +a['vpn-port'] < 65536);
  const need = {
    send: () => ADDR_RE.test(a._[1] || '') && +a._[2] > 0,
    stake: () => +a._[1] > 0,
    unstake: () => +a._[1] > 0,
    'register-webhost': () => isEntrance(a._[1]) && a._[1].length <= 100 && vpnPortOk,
    'add-site': () => /^https?:\/\//.test(a._[1] || ''),
    vpn: () => a._[1] === 'on',
  };
  const usage = {
    send: 'send <umb1… address> <amount>',
    'send-many': 'send-many <file of "address,amount" lines>',
    stake: 'stake <amount>',
    unstake: 'unstake <amount>',
    'register-webhost':
      'register-webhost <host:port | wss://domain/secret> [--vpn-port <1-65535>]   (at most 100 characters)',
    'add-site': 'add-site <https://…>',
    vpn: 'vpn on [--kill-switch] [--via wss://domain/secret]',
  };
  const known = [
    'balance',
    'status',
    'send',
    'stake',
    'unstake',
    'unjail',
    'register-webhost',
    'add-site',
    'faucet',
    'peers',
    'vpn',
    'watch',
    'webhosts',
  ];
  if (!known.includes(cmd)) die(`unknown command "${cmd}". Run: node scripts/wallet.js help`);
  if (need[cmd] && !need[cmd]()) die('usage: node scripts/wallet.js ' + usage[cmd]);
  const engine = new LightEngine(dataDir, {
    network: { ...net, lightPollMs: 700 },
    ephemeralNodeKey: true,
    extraSeeds,
    via: cmd === 'vpn' ? a.via : undefined,
  });
  await engine.init();
  const verbose = cmd === 'watch' || cmd === 'vpn';
  engine.on('event', (e) => {
    if (verbose && e.kind !== 'cover') console.log(`${new Date(e.t).toTimeString().slice(0, 8)}  ${e.text}`);
  });
  try {
    engine.unlock(await passphrase(a, 'Wallet passphrase: '));
  } catch (e) {
    die(e.message === 'wrong passphrase' ? 'that passphrase does not unlock this wallet' : e.message);
  }
  const finish = (code = 0) => {
    engine.stop();
    setTimeout(() => process.exit(code), 200);
  };
  process.on('SIGINT', () => {
    if (!json) console.log('\nstopping');
    finish(0);
  });

  try {
    if (!json && !verbose) process.stderr.write(`Connecting to ${net.genesis.chainId}…`);
    await waitFor(
      () => engine.p2p.peers.size > 0,
      30_000,
      `connecting to any node; check the seeds in ${net.file}${a.via ? ` and that ${a.via} is reachable` : ''}`,
    );
    await waitFor(
      () => {
        const best = Math.max(0, ...[...engine.p2p.peers.values()].map((p) => p.height || 0));
        return best > 0 && engine.lc.height >= best && engine.accountHeight === engine.lc.height;
      },
      90_000,
      'verifying the chain',
    );
    if (!json && !verbose) process.stderr.write(` verified up to block ${engine.lc.height}\n`);

    const o = () => engine.overview();
    const show = () => {
      const x = o(),
        f = x.founder;
      const roles = [
        f.isFounder && 'founder',
        f.isValidator && 'validator',
        f.isWebhost && 'webhost',
        f.jailedUntil != null && `JAILED until block ${f.jailedUntil}`,
      ].filter(Boolean);
      out(
        [
          `Wallet     ${f.address}${roles.length ? '  (' + roles.join(', ') + ')' : ''}`,
          `Balance    ${nf(f.balance)} UMB`,
          `Staked     ${nf(f.staked)} UMB${f.unbonding ? `   unbonding ${nf(f.unbonding)} UMB` : ''}`,
          `Network    ${x.chainId}, block ${x.height}, ${x.network.peers.length} peer(s), verified by light client`,
        ].join('\n'),
        {
          address: f.address,
          balance: f.balance,
          staked: f.staked,
          unbonding: f.unbonding,
          roles,
          chainId: x.chainId,
          height: x.height,
          peers: x.network.peers.length,
        },
      );
    };

    /** Submit, then wait until the network includes it (the nonce moves past it). */
    const tx = async (fn, done) => {
      const before = engine.account.n;
      const r = fn();
      if (a['no-wait']) return out(`Submitted ${r.id}`, { id: r.id, status: 'submitted' });
      if (!json) process.stderr.write(`Submitted ${r.id.slice(0, 16)}… waiting for a block`);
      await waitFor(
        () => {
          engine._needProofs = true;
          return engine.account.n > before;
        },
        120_000,
        'for the transaction to be included',
      );
      if (!json) process.stderr.write('\n');
      out(done(), { id: r.id, status: 'included', balance: o().founder.balance, staked: o().founder.staked });
    };

    switch (cmd) {
      case 'balance':
      case 'status':
        show();
        break;
      case 'send': {
        const [to, amt] = [a._[1], a._[2]];
        if (!ADDR_RE.test(to || '') || !(+amt > 0)) die('usage: wallet.js send <umb1… address> <amount>');
        await tx(
          () => engine.send({ to, amount: amt }),
          () => `Sent ${nf(amt)} UMB to ${to}. Balance now ${nf(o().founder.balance)} UMB.`,
        );
        break;
      }
      case 'send-many': {
        const file = a._[1];
        if (!file || !fs.existsSync(file)) die('usage: wallet.js send-many <file of "address,amount" lines>');
        const outputs = fs
          .readFileSync(file, 'utf8')
          .split(/\r?\n/)
          .map((l) => l.replace(/#.*/, '').trim())
          .filter(Boolean)
          .map((l) => {
            const [to, amount] = l.split(/[\s,;]+/);
            if (!ADDR_RE.test(to || '') || !(+amount > 0))
              die(`bad line in ${file}: "${l}" (expected: address,amount)`);
            return { to, amount };
          });
        const total = outputs.reduce((t, x) => t + +x.amount, 0);
        await tx(
          () => engine.sendMany({ outputs }),
          () =>
            `Paid ${outputs.length} recipients ${nf(total)} UMB in one transaction. Balance now ${nf(o().founder.balance)} UMB.`,
        );
        break;
      }
      case 'stake':
      case 'unstake': {
        const amt = a._[1];
        if (!(+amt > 0)) die(`usage: wallet.js ${cmd} <amount>`);
        await tx(
          () => engine[cmd]({ amount: amt }),
          () =>
            cmd === 'stake'
              ? `Staked ${nf(amt)} UMB. Total staked ${nf(o().founder.staked)} UMB.`
              : `Unstaking ${nf(amt)} UMB; it returns to your balance after 30 blocks.`,
        );
        break;
      }
      case 'unjail':
        await tx(
          () => engine.unjail(),
          () => 'Unjailed. Your validator is back in the set.',
        );
        break;
      case 'register-webhost': {
        const ep = a._[1];
        const wgPort = a['vpn-port'] !== undefined ? +a['vpn-port'] : undefined;
        await tx(
          () => engine.registerWebhost({ endpoint: ep, wgPort }),
          () =>
            `Registered as a webhost at ${ep}${isWsUrl(ep) ? ' (behind HTTPS)' : ''}${wgPort ? `, offering VPN tunnels (the node must run with --vpn-server ${wgPort})` : ''}.`,
        );
        break;
      }
      case 'webhosts': {
        const hosts = engine.overview().webhosts;
        const live = new Set([...engine.p2p.peers.values()].map((p) => p.wallet));
        const rows = hosts.map((w) => ({
          ...w,
          disguised: isWsUrl(w.endpoint) && w.endpoint.startsWith('wss://'),
          connected: live.has(w.address),
        }));
        out(
          rows
            .map(
              (w) =>
                `${w.address.slice(0, 16)}…  ${w.vpn ? 'VPN ' : 'tunnels'}  ${w.disguised ? 'HTTPS (Apache2)' : 'direct         '}  ${w.connected ? 'connected' : '         '}  ${w.endpoint}${w.you ? '  (you)' : ''}`,
            )
            .join('\n') || 'no webhosts registered yet',
          rows,
        );
        break;
      }
      case 'add-site': {
        if (!a._[1]) die('usage: wallet.js add-site <https://…>');
        await tx(
          () => engine.addSite({ url: a._[1] }),
          () => `Added ${a._[1]} to the decoy list.`,
        );
        break;
      }
      case 'faucet': {
        const start = engine.account.b;
        engine.requestFaucet();
        if (!json) process.stderr.write('Asked the faucet; waiting for test UMB');
        await waitFor(
          () => {
            engine._needProofs = true;
            return engine.account.b > start;
          },
          120_000,
          'for the faucet (is a faucet node running, and has this wallet asked before?)',
        );
        if (!json) process.stderr.write('\n');
        out(`Received ${nf((engine.account.b - start) / 1e6)} test UMB. Balance ${nf(o().founder.balance)} UMB.`, {
          received: (engine.account.b - start) / 1e6,
          balance: o().founder.balance,
        });
        break;
      }
      case 'peers': {
        const ps = engine.p2p.peerList();
        out(
          ps
            .map(
              (p) =>
                `${p.id.slice(0, 18)}…  ${p.url || `${p.host}:${p.port || '-'}`}${p.disguised ? '  (via HTTPS)' : ''}  height ${p.height}${p.wallet ? '  wallet ' + p.wallet.slice(0, 14) + '…' : ''}`,
            )
            .join('\n') || 'no peers',
          ps,
        );
        break;
      }
      case 'vpn': {
        if (a._[1] !== 'on')
          die('usage: wallet.js vpn on [--kill-switch] [--via wss://domain/secret]   (stops when you press Ctrl+C)');
        const root = path.resolve(__dirname, '..');
        try {
          await engine.vpnEnable({ killSwitch: !!a['kill-switch'] });
        } catch (e) {
          die(
            e.message === 'helper-missing'
              ? `the VPN helper is not installed. Install it once with:\n  sudo bash "${root}/deploy/vpn/install-helper-${process.platform === 'darwin' ? 'macos' : 'linux'}.sh" "$(command -v node)" "${root}/scripts/vpn-helper.js" "$USER"`
              : e.message,
          );
        }
        const vpnHosts = engine.overview().webhosts.filter((w) => w.vpn && !w.you);
        const https = vpnHosts.filter((w) => String(w.endpoint).startsWith('wss://')).length;
        console.log(
          `System VPN on${a['kill-switch'] ? ' with kill switch' : ''}. ${a.via ? `Using only the webhost at ${a.via}.` : `${vpnHosts.length} webhost(s) offer a VPN, ${https} of them behind HTTPS (Apache2).`} Ctrl+C turns it off.`,
        );
        if (!a.via && !vpnHosts.length)
          console.log(
            'No webhost offers a VPN yet, so no tunnel can open. A webhost needs: node --vpn-server, then register-webhost … --vpn-port.',
          );
        const t = () => new Date().toTimeString().slice(0, 8);
        engine.on('vpn', (v) => {
          if (v.state === 'connected')
            console.log(
              `${t()}  VPN: connected via ${v.via}${v.disguised ? `, inside HTTPS to ${v.webhostIp} (looks like a website visit)` : `, WireGuard UDP to ${v.webhostIp}`}${v.outside > 1 ? `; links to ${v.outside - 1} other Umbra node(s) stay outside the tunnel` : ''}`,
            );
          else if (v.state === 'blocked')
            console.log(`${t()}  VPN: tunnel ended; kill switch is blocking traffic until the next one`);
          else console.log(`${t()}  VPN: ${v.state}${v.error ? ' - ' + v.error : ''}`);
        });
        return; // keep running
      }
      case 'watch':
        show();
        console.log('Watching; Ctrl+C to stop.');
        engine.on('block', (b) =>
          console.log(
            `${new Date().toTimeString().slice(0, 8)}  block ${b.height}  ${b.txCount} tx  ${b.commitSigs} signatures`,
          ),
        );
        return; // keep running
      default:
        die(`unknown command "${cmd}". Run: node scripts/wallet.js help`);
    }
    finish(0);
  } catch (e) {
    if (!json) process.stderr.write('\n');
    console.error('error: ' + e.message);
    finish(1);
  }
})().catch((e) => die(e.message));
