#!/usr/bin/env node
'use strict';
/*
 * Headless Umbra node for servers (seed nodes, validators, webhosts, the faucet).
 *
 *   node scripts/node.js --data /var/lib/umbra --genesis genesis.json \
 *        --port 7447 --seeds seed1.example.org:7447,seed2.example.org:7447
 *
 * Options
 *   --data <dir>            data folder; put the wallet's founder.keystore.json here
 *   --genesis <file>        the network's genesis.json
 *   --port <n>              TCP port to listen on (default 7447)
 *   --seeds a:p,b:p         peers to dial at start
 *   --no-listen             outbound connections only
 *   --faucet <UMB>          give this many test UMB once per new wallet (testnets only)
 *   --api-port <n>          serve the read-only public API (for the website explorer). Such a node also
 *                           lets in every node that connects to it, not just the usual 24 peers
 *   --no-open-peers         with --api-port: keep to the usual 24 peers anyway (for an API kept for
 *                           the server's own tools)
 *   --api-unlimited         with --api-port: no limit of 240 requests a minute per visitor. Only for
 *                           an API that your own tools or website reach (--api-host 127.0.0.1, or
 *                           behind a proxy that limits by itself): open to everyone, anyone could
 *                           keep the node busy
 *   --verify-threads <n>    signature checks that run at once (default: CPU cores - 1, at least 2; 0 = none)
 *   --host <ip>             address to listen on for peers (default 0.0.0.0)
 *   --block-ms <n>          time between blocks (default 4000); every validator must use the same
 *   --cover <level>         cover traffic from this node: off (default), low, medium, high, or spam (for
 *                           webhosts: ~1,800 decoy site visits an hour, 4x the random contacts and chaff)
 *   --keep-signatures <n>   keep transaction signatures, and the proofs of private payments, in the newest n
 *                           blocks (default and minimum 1,000, about 1.1 hours; they go a segment of 1,000 blocks
 *                           at a time, so up to 2,000 blocks have them)
 *   --archive               never remove signatures, or the proofs of private payments, from old blocks
 *                           (for explorers and audits)
 *   --prune-bodies <n>      keep only the headers of blocks older than n blocks (at least 10,000). Saves most of
 *                           the disk; such a node can't serve old blocks to nodes catching up from genesis
 *   --state-sync <h:hash>   first start only: begin from the checkpoint at height h (block hash `hash`) instead
 *                           of replaying from genesis. Get it from a node you trust: GET /api/checkpoint
 *                           (or that node's log). See "State sync" in LAUNCH.md
 *   --state-sync-max-gb <n> with --state-sync: the largest state this node fetches, in GB (default 64)
 *   --trust <height:hash>  a block this node must find at that height (from a source you trust,
 *                          such as another operator's "light wallets can start here" line): a node
 *                          catching up from the genesis then cannot be led onto a chain signed with
 *                          the keys of validators who left long ago. (--state-sync does the same.)
 *   --checkpoint-file <f>  write a recent block's checkpoint here every minute, as JSON
 *                          ({chainId, height, hash, checkpoint, time}): for a website that light
 *                          wallets get one from (they need one after more than two thirds of the
 *                          unstaking wait away; src/light/client.js)
 *   --owner <name>          for whoever runs several webhosts: the same name on each, so that no VPN tunnel
 *                           begins and ends at his. Only a hash of it is sent
 *   --region <CC>           this server's country (ISO code, e.g. DE) for the website's traffic map; optional
 *   --daily-limit <GB>      a webhost's bandwidth per UTC day: from 85% its cover traffic stops, at
 *                           100% it takes no new customer tunnels; blocks and votes always go on
 *   --rate-limit <Mbit/s>   how fast this node sends and receives, each way, on average: customers' VPN
 *                           traffic and cover traffic get what blocks and votes leave of it, and with
 *                           nothing left for ten seconds new tunnels are refused; blocks and votes
 *                           always go on (2 or more; see "--rate-limit and --daily-limit with 1.9.0"
 *                           in LAUNCH.md)
 *   --max-peers <n>         how many nodes this one keeps links to (default 24, at least 4)
 *   --flood-gossip          send every vote and block whole on every link, as releases before 1.8.0
 *                           did, instead of telling peers who has them (for finding a fault)
 *   --plain-gossip          tell peers who has them as 1.8.0 did: nothing packed, every telling at
 *                           once (for the same)
 *   --geoip <file>          an IP-to-country database (DB-IP's free country CSV, .csv or .csv.gz): places
 *                           nodes and peers that set no --region on the map, by their address; offline
 *   --api-host <ip>         address for the API (default 0.0.0.0; use 127.0.0.1 behind Caddy)
 *   --vpn-server <udpPort>  webhosts: offer the system-wide VPN (needs root + wireguard-tools)
 *                           A node whose wallet is registered as a webhost with a VPN serves it without this
 *                           flag too, and installs WireGuard where it is missing (as root, or with a sudo
 *                           that asks for no password)
 *   --no-vpn-server         never serve the VPN from this node
 *   --no-vpn-install        never install anything; say in the log what is missing
 *   --ws-listen <ip:port>   also accept disguised links over WebSocket (put Apache2 in front; default 127.0.0.1:7443)
 *   --ws-path </secret>     the secret URL path Apache forwards to this node
 *   --public-url <wss://…>  the disguised entrance other nodes and wallets should use
 *   --no-signal <list|all>  validators: network upgrades NOT to vote for, by name (pay-holders, shared-accounts,
 *                           memos) or "all". By default a validator signals every upgrade this release knows
 *                           (see "Network upgrades" in LAUNCH.md)
 *   --signal <list>         validators: experimental upgrades to vote FOR, by name (hash-locks: payments that
 *                           wait for a secret, for trading with other chains). Experimental upgrades are not
 *                           signalled unless named here, except private payments: from 1.15.1 a validator
 *                           votes by default for "private-limit" (the ceiling on coins held privately), then
 *                           "private-expiry", "shielded" and "private-room", each once the one before has
 *                           locked in. --no-signal private-limit,private-expiry,shielded,private-room leaves them out
 *   --pause-private         validators: stop private payments at once (a fault was found): none in this
 *                           validator's blocks, and no vote for a new block that has any. With a third of
 *                           the stake doing so none gets into a block. Leave it out again to go on
 *   --zk-threads <n>        worker threads for the proofs of private payments (default: half the cores,
 *                           1 to 8). They start with the first private payment this node is sent
 *   --metrics-port <n>      serve Prometheus-style metrics at http://127.0.0.1:<n>/metrics (local only)
 *   --plain                 blocks and transactions only, for exchanges and payment services: no cover
 *                           traffic, chance tunnels to webhosts, chaff or VPN, and peers aren't told which
 *                           wallet runs the node. Not for validators or webhosts
 *   --wallet-rpc <port>     serve the wallet RPC (Bitcoin-style JSON-RPC: deposit addresses, balances,
 *                           transactions with confirmations, sending) on 127.0.0.1:<port>. See WALLET-RPC.md
 *   --rpc-password-file <f> the RPC's password (16+ characters; or set UMBRA_RPC_PASSWORD). Required
 *   --rpc-user <name>       the RPC's user name (default umbra)
 *   --rpc-host <ip>         address for the RPC (default 127.0.0.1). Anything else needs --rpc-allow-remote,
 *                           and should sit behind TLS or a VPN: the RPC itself speaks plain HTTP
 *   --watch-only <file>     wallet RPC without keys: follow the addresses listed in <file> (one per line);
 *                           no sending, no new addresses. For a deposit server kept apart from the keys
 *   --sweep-min <UMB>       move deposits of at least this much to the main account (default 0.01)
 *   --no-sweep              leave deposits on their addresses (withdrawals are paid from the main account)
 *   --rpc-backup-dir <dir>  where the RPC's "backupwallet" writes its files (default <data>/backups)
 *   --create-wallet         create a new wallet in --data if none exists
 *   --passphrase-file <f>   read the passphrase from a file (or set UMBRA_PASSPHRASE)
 */
// Signature checks run on libuv's thread pool (OpenSSL verifies there; file I/O shares it).
// Its size is fixed at first use, so set it now: one thread per check that runs at once,
// by default every core but one (at least two), as core/verify-pool.js does.
if (!process.env.UV_THREADPOOL_SIZE) {
  const i = process.argv.indexOf('--verify-threads');
  const os = require('os');
  const cores = os.availableParallelism ? os.availableParallelism() : os.cpus().length;
  const want = i > 0 && Number.isFinite(+process.argv[i + 1]) ? +process.argv[i + 1] : Math.max(2, cores - 1);
  process.env.UV_THREADPOOL_SIZE = String(Math.max(1, Math.min(64, want | 0)));
}
const fs = require('fs');
const path = require('path');
const { UmbraEngine } = require('../src/core/engine');
const { args, passphrase, die } = require('./lib/cli');
const COVER = ['off', 'low', 'medium', 'high', 'spam'];
const coverLevel = (v) => (COVER.includes(String(v)) ? String(v) : die(`--cover takes one of: ${COVER.join(', ')}`));

(async () => {
  const a = args();
  if (!a.data || !a.genesis)
    die('usage: node scripts/node.js --data <dir> --genesis <genesis.json> [--port 7447] [--seeds host:port,...]');
  // a path that starts with "/" means the top of the disk: say so when the same path from
  // here exists (the usual slip), instead of a bare "no such file"
  const where = (p, what) => {
    const abs = path.resolve(String(p));
    if (fs.existsSync(abs)) return abs;
    const near = String(p).startsWith('/') ? path.resolve('.' + String(p)) : null;
    if (near && fs.existsSync(near))
      die(
        `${what} ${p} does not exist. A path that starts with "/" means the top of the disk; did you mean ${path.relative('.', near)} (without the "/")?`,
      );
    return abs;
  };
  const genesisFile = where(a.genesis, 'genesis file');
  if (!fs.existsSync(genesisFile)) die(`genesis file ${genesisFile} does not exist`);
  where(a.data, 'data folder');
  if (a['vpn-server'] && a['no-vpn-server']) die('--vpn-server and --no-vpn-server say opposite things: keep one');
  if (a['daily-limit'] !== undefined && !(+a['daily-limit'] > 0))
    die('--daily-limit needs a number of gigabytes per day, like 50');
  if (a['rate-limit'] !== undefined && !(+a['rate-limit'] > 0 && Number.isFinite(+a['rate-limit'])))
    die('--rate-limit needs a number of megabits per second, like 20');
  if (
    a['max-peers'] !== undefined &&
    !(Number.isInteger(+a['max-peers']) && +a['max-peers'] >= 4 && +a['max-peers'] <= 1000)
  )
    die('--max-peers needs a whole number from 4 to 1000, like 12');
  if (a.owner !== undefined && (a.owner === true || !String(a.owner).trim()))
    die('--owner needs a name, the same on each of your webhosts');
  if (a.region !== undefined && !/^[A-Za-z]{2}$/.test(String(a.region)))
    die('--region needs a two-letter country code, like DE or US');
  const seedList = a.seeds
    ? String(a.seeds)
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
    : [];
  if (a.plain && (a['ws-path'] || a['vpn-server'] || (a.cover !== undefined && String(a.cover) !== 'off')))
    die(
      '--plain leaves out disguised links, the VPN server and cover traffic: drop --ws-path, --vpn-server and --cover',
    );
  // the wallet RPC: everything checked before the node starts
  let rpcOpts = null;
  if (a['wallet-rpc'] !== undefined) {
    const { isLoopback } = require('../src/rpc/wallet-rpc');
    const { ADDR_RE } = require('../src/core/chain');
    const port = Number(a['wallet-rpc']);
    if (!Number.isInteger(port) || port < 1 || port > 65535) die('--wallet-rpc needs a port number (1-65535)');
    const host = a['rpc-host'] ? String(a['rpc-host']) : '127.0.0.1';
    if (!isLoopback(host) && !a['rpc-allow-remote'])
      die(
        `--rpc-host ${host} would let other machines reach the wallet RPC, which speaks plain HTTP. Keep 127.0.0.1 and reach it through SSH or a VPN, or add --rpc-allow-remote and put TLS in front`,
      );
    const password = a['rpc-password-file']
      ? fs.readFileSync(where(a['rpc-password-file'], '--rpc-password-file'), 'utf8').replace(/\r?\n$/, '')
      : process.env.UMBRA_RPC_PASSWORD;
    if (!password || password.length < 16)
      die('the wallet RPC needs a password of 16+ characters: --rpc-password-file <file> or UMBRA_RPC_PASSWORD');
    let watch = null;
    if (a['watch-only']) {
      const f = where(a['watch-only'], '--watch-only');
      watch = [
        ...new Set(
          fs
            .readFileSync(f, 'utf8')
            .split(/\r?\n/)
            .map((l) => l.replace(/#.*/, '').trim())
            .filter(Boolean),
        ),
      ];
      const bad = watch.find((x) => !ADDR_RE.test(x));
      if (bad) die(`--watch-only: "${bad.slice(0, 60)}" in ${f} is not an Umbra address`);
      if (!watch.length) die(`--watch-only: ${f} lists no addresses`);
    }
    if (a['sweep-min'] !== undefined && !(+a['sweep-min'] > 0)) die('--sweep-min needs an amount above 0');
    rpcOpts = {
      port,
      host,
      user: a['rpc-user'] ? String(a['rpc-user']) : 'umbra',
      password,
      watch,
      sweep: !a['no-sweep'],
      sweepMin: a['sweep-min'] !== undefined ? String(a['sweep-min']) : undefined,
      backupDir: typeof a['rpc-backup-dir'] === 'string' ? path.resolve(a['rpc-backup-dir']) : undefined,
    };
    if (a['prune-bodies'] !== undefined)
      console.log(
        'note: with --prune-bodies the wallet RPC lists payments in the blocks this node keeps; rescans reach no further back',
      );
  }
  if (a['prune-bodies'] !== undefined && !(+a['prune-bodies'] >= 10_000))
    die('--prune-bodies needs at least 10000 blocks (so nodes catching up and the explorer still find recent blocks)');
  if (a['state-sync']) {
    const genesis = JSON.parse(fs.readFileSync(genesisFile, 'utf8'));
    const { stateSync } = require('./lib/state-sync');
    const db = path.join(path.resolve(a.data), 'db', 'blocks');
    if (fs.existsSync(db) && fs.readdirSync(db).some((f) => f.endsWith('.log')))
      console.log('state sync: this node already has blocks, so --state-sync is ignored');
    else {
      if (!seedList.length) die('--state-sync needs --seeds to fetch the state from');
      try {
        await stateSync({
          dataDir: path.resolve(a.data),
          genesis,
          seeds: seedList,
          checkpoint: String(a['state-sync']),
          ...(Number(a['state-sync-max-gb']) > 0 ? { maxBytes: Number(a['state-sync-max-gb']) * 1024 ** 3 } : {}),
          log: (t) => console.log('state sync: ' + t),
        });
      } catch (e) {
        die(`state sync failed: ${e.message}`);
      }
    }
  }
  const engine = new UmbraEngine(path.resolve(a.data), {
    mode: 'network',
    network: {
      genesis: genesisFile,
      port: a.port ? +a.port : 7447,
      host: a.host ? String(a.host) : undefined,
      blockMs: a['block-ms'] ? Math.max(250, +a['block-ms']) : undefined,
      listen: !a['no-listen'],
      seeds: a.seeds
        ? String(a.seeds)
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [],
      faucet: a.faucet ? { amountUmb: +a.faucet } : undefined,
      trust: typeof a.trust === 'string' ? a.trust : undefined,
      api: a['api-port']
        ? { port: +a['api-port'], host: a['api-host'] || '0.0.0.0', unlimited: !!a['api-unlimited'] }
        : undefined,
      openPeers: a['no-open-peers'] ? false : undefined,
      vpnServer: a['vpn-server'] ? { enabled: true, port: +a['vpn-server'] } : undefined,
      vpnAuto: !a['no-vpn-server'],
      vpnInstall: a['no-vpn-install'] ? false : undefined,
      ws: a['ws-path']
        ? {
            host: String(a['ws-listen'] || '127.0.0.1:7443').split(':')[0],
            port: +String(a['ws-listen'] || '127.0.0.1:7443').split(':')[1],
            path: String(a['ws-path']),
          }
        : undefined,
      publicUrl: a['public-url'] || undefined,
      verifyThreads:
        a['verify-threads'] !== undefined ? Math.max(0, Math.min(64, +a['verify-threads'] | 0)) : undefined,
      region: a.region ? String(a.region).toUpperCase() : undefined,
      owner: a.owner !== undefined ? String(a.owner) : undefined,
      geoip: a.geoip ? String(a.geoip) : undefined,
      dailyLimitGb: a['daily-limit'] !== undefined ? +a['daily-limit'] : undefined,
      rateLimitMbit: a['rate-limit'] !== undefined ? +a['rate-limit'] : undefined,
      maxPeers: a['max-peers'] !== undefined ? +a['max-peers'] : undefined,
      floodGossip: a['flood-gossip'] ? true : undefined,
      plainGossip: a['plain-gossip'] ? true : undefined,
      keepSignatures: a['keep-signatures'] !== undefined ? Math.max(1000, +a['keep-signatures'] | 0) : undefined,
      cover: a.cover !== undefined ? coverLevel(a.cover) : undefined,
      archive: !!a.archive,
      pruneBodies: a['prune-bodies'] !== undefined ? +a['prune-bodies'] : undefined,
      noSignal: a['no-signal'] !== undefined ? String(a['no-signal']) : undefined,
      signal: a.signal !== undefined ? String(a.signal) : undefined,
      pausePrivate: a['pause-private'] ? true : undefined,
      zkThreads: a['zk-threads'] !== undefined ? Math.max(1, Math.min(8, +a['zk-threads'] | 0)) : undefined,
      metrics: a['metrics-port'] ? { port: +a['metrics-port'] } : undefined,
      plain: !!a.plain,
    },
  });
  const st = await engine.init();
  console.log(`Umbra node | chain ${st.chainId} | ${st.crypto.sig} + ${st.crypto.kem}`);
  if (!st.crypto.quantumSafe && process.env.UMBRA_TEST_CRYPTO !== '1')
    die('post-quantum crypto not loaded; run npm install');

  if (st.phase === 'setup') {
    if (!a['create-wallet'])
      die(
        `no wallet in ${a.data}. Copy a founder.keystore.json there (from scripts/keygen.js) or pass --create-wallet`,
      );
    engine.setup(await passphrase(a, 'New wallet passphrase: ', true));
  } else {
    engine.unlock(await passphrase(a, 'Wallet passphrase: '));
  }
  const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
  engine.on('event', (e) => {
    if (e.kind !== 'cover') console.log(`${ts()}  ${e.kind.padEnd(12)} ${e.text}`);
  });
  const o = engine.overview();
  console.log(
    `wallet ${o.founder.address} | balance ${o.founder.balance} UMB | staked ${o.founder.staked} UMB${o.founder.isValidator ? ' | VALIDATOR' : ''}${o.founder.isWebhost ? ' | WEBHOST' : ''}`,
  );
  console.log(`genesis ${engine.genesis.hash}`);
  // a node never looks for others by itself: it dials its seeds, and others dial it
  if (!seedList.length)
    console.log(
      a['no-listen']
        ? 'no --seeds and --no-listen: this node can reach no one. Give it --seeds host:port of another node'
        : `no --seeds: this node only waits for others to connect to it on port ${a.port ? +a.port : 7447}. Give the other nodes --seeds <this server>:${a.port ? +a.port : 7447}, or give this one --seeds of a node already running`,
    );
  // network upgrades: what this release knows, and where each one stands
  let lastUpgrades = '';
  let lastCheckpoint = null;
  const showUpgrades = (always) => {
    const u = engine.upgrades();
    const line = u.features
      .map((f) =>
        f.state === 'active'
          ? `${f.name} active since #${f.since}`
          : f.state === 'locked-in'
            ? `${f.name} activates at #${f.activatesAt}`
            : `${f.name} ${f.window.signaled}/${f.window.seen} blocks this window (needs ${f.window.needed}/${u.window})${f.thisNodeSignals ? '' : f.waitsFor ? `, signalled here once ${f.waitsFor} is agreed` : ', not signalled here'}`,
      )
      .join(' | ');
    if (always || line !== lastUpgrades) console.log(`${ts()}  upgrades     ${line}`);
    lastUpgrades = line;
    for (const x of u.unknownLockedIn)
      console.log(
        `${ts()}  UPDATE NEEDED a network upgrade this release doesn't know locked in at #${x.lockedInAt}; it activates around #${x.activatesAround}, and this node stops following the chain there. Install the latest Umbra.`,
      );
  };
  showUpgrades(true);

  let walletRpc = null;
  if (a.plain && o.founder.isValidator)
    console.log(
      `${ts()}  warning      --plain on a validator: peers aren't told which wallet runs this node. Validators run without --plain`,
    );
  if (rpcOpts) {
    const { WalletRpc } = require('../src/rpc/wallet-rpc');
    walletRpc = new WalletRpc(engine, {
      ...rpcOpts,
      dir: path.join(path.resolve(a.data), 'walletd'),
      log: (t) => console.log(`${ts()}  wallet-rpc   ${t.replace(/^wallet RPC: /, '')}`),
    });
    try {
      const r = await walletRpc.start();
      console.log(
        `${ts()}  wallet-rpc   listening on http://${r.host}:${r.port}/ (user ${rpcOpts.user})${rpcOpts.watch ? `, watch-only: ${rpcOpts.watch.length} address(es)` : `, main account ${o.founder.address}`}${rpcOpts.watch || !rpcOpts.sweep ? '' : ', deposits swept to the main account'}`,
      );
      if (!a.plain)
        console.log(
          `${ts()}  wallet-rpc   tip: add --plain so this node opens no chance tunnels and keeps its wallet address to itself`,
        );
    } catch (e) {
      die(`wallet RPC: ${e.message}`);
    }
  }

  let lastLight = null;
  // what this node sent and received on its links since the last status line, as a rate
  let netAt = Date.now();
  let netWas = engine.p2p ? engine.p2p.byteTotals() : null;
  const netNow = () => {
    if (!engine.p2p || !netWas) return '';
    const b = engine.p2p.byteTotals();
    const s = Math.max(1, (Date.now() - netAt) / 1000);
    const mbit = (n) => ((n * 8) / s / 1e6).toFixed(2);
    const text = ` | net ${mbit(b.bytesOut - netWas.bytesOut)} out ${mbit(b.bytesIn - netWas.bytesIn)} in Mbit/s`;
    netAt = Date.now();
    netWas = b;
    return text;
  };
  setInterval(() => {
    const x = engine.overview();
    console.log(
      `${ts()}  status       height #${x.height} | peers ${x.network.peers.length} | round ${x.network.consensus.round} ${x.network.consensus.step} | mempool ${x.mempool} | db ${(x.storage.bytes / 1048576).toFixed(1)} MB${x.founder.jailedUntil ? ' | JAILED until #' + x.founder.jailedUntil : ''}${x.network.vpnServer ? (x.network.vpnServer.up ? ' | vpn clients ' + x.network.vpnServer.clients : ' | VPN NOT RUNNING') : ''}${netNow()}${x.network.rate ? ` (limit ${x.network.rate.limitMbit}, ${x.network.rate.starved ? 'no room' : x.network.rate.leftMbit + ' for tunnels and cover'})` : ''}${x.network.bandwidth ? ` | bandwidth ${x.network.bandwidth.usedGB}/${x.network.bandwidth.limitGB} GB today` : ''}`,
    );
    if (x.network.consensus.notVoting)
      console.log(`${ts()}  validator    NOT VOTING: ${x.network.consensus.notVoting}`);
    if (!x.network.peers.length)
      console.log(
        `${ts()}  network      no peers yet: ${seedList.length ? `check that ${seedList.join(', ')} ${seedList.length > 1 ? 'are' : 'is'} running and reachable (firewall: TCP ${a.port ? +a.port : 7447})` : 'this node has no --seeds and no one has connected to it'}`,
      );
    showUpgrades(false);
    const cp = engine.checkpoint();
    if (cp.checkpoint && cp.checkpoint !== lastCheckpoint)
      console.log(`${ts()}  checkpoint   new nodes can start here with --state-sync ${cp.checkpoint}`);
    lastCheckpoint = cp.checkpoint;
    // for light wallets: a block a few behind the tip (final, and on every node by now)
    const lh = engine.chain.height - 5;
    const lb = lh > 0 && engine.chain.getHeader(lh);
    if (lb) {
      const light = `${lh}:${lb.hash}`;
      if (x.height % 900 < 15 || !lastLight)
        console.log(`${ts()}  checkpoint   light wallets can start here with --checkpoint ${light}`);
      lastLight = light;
      if (typeof a['checkpoint-file'] === 'string') {
        const f = path.resolve(a['checkpoint-file']);
        const body = JSON.stringify({
          chainId: engine.chainId,
          height: lh,
          hash: lb.hash,
          checkpoint: light,
          time: lb.timestamp,
        });
        try {
          fs.writeFileSync(f + '.tmp', body + '\n');
          fs.renameSync(f + '.tmp', f);
        } catch (e) {
          console.log(`${ts()}  error        could not write ${f}: ${e.message}`);
        }
      }
    }
  }, 60_000).unref();

  const shutdown = () => {
    console.log('shutting down');
    if (walletRpc) walletRpc.stop();
    engine.stop();
    setTimeout(() => process.exit(0), 300);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
})().catch((e) => die(e.message));
