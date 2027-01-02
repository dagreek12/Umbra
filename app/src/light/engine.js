'use strict';
/**
 * LightEngine: the wallet for customers. Same methods as UmbraEngine, but it keeps
 * no chain and no state - only verified headers (src/light/client.js) - and reads
 * its balance, stake, nonce and the webhosts it meets through Merkle proofs from
 * full nodes. Storage stays at a few hundred KB however long the chain grows.
 */
const { random } = require('../core/rand');
const fs = require('fs');
const path = require('path');
const { sigBytes, sigAlgOf } = require('../core/engine');
const { EventEmitter } = require('events');
const nodeCrypto = require('crypto');
const C = require('../core/crypto');
const { PARAMS, DECIMALS, RESERVE_ADDRESS, DEFAULT_PARAMS, signTxWithFee, epochOf, txBytes } = require('../core/chain');
const { Keystore, newKeypair } = require('../core/wallet');
const { Lookups } = require('./lookups');
const { LightClient, parseCheckpoint, span } = require('./client');
const { P2PNode } = require('../p2p/node');
const { encodeTx, encodeBatch } = require('../core/txcodec');
const { NetMesh } = require('../network/net-mesh');
const { PrivateRoute, routeOptions, ttlFor } = require('../network/route');
const { Asker, MODES: ASK_MODES } = require('../network/ask');
const { DailyBudget } = require('../network/bandwidth');
const { addExitCountry } = require('../vpn/exit-country');
const { addEntries } = require('../network/entries');
const { FreshKeys } = require('../network/fresh-keys');
const { hostOf } = require('../p2p/dns-cache');
const { isWsUrl, linkLook } = require('../p2p/ws');
const { Browsing } = require('../network/browsing');
const { CoverTraffic, getBrowserFetch } = require('../network/cover-traffic');
const { ispView } = require('../network/isp-view');
const { addPayAccount } = require('../core/pay-account');
const { addOwnDns } = require('../vpn/own-dns');
const { VpnController, ownerOf } = require('../vpn/controller');
const { keepLinksOutside, showsSender } = require('../vpn/outside');
const { leakCheck } = require('../vpn/leakcheck');
const { TunnelMeter } = require('../vpn/meter');
const { toMicro, fmt } = require('../core/engine');
const { hoursOf, waitingView } = require('../core/amount');
const { sample } = require('../core/sample');
const { addWalletTools } = require('../core/wallet-tools');
const { addPublicRoute } = require('../core/public-route');
const { addShieldedWallet } = require('../core/shielded-wallet');
const { addLightShielded } = require('./shielded');
const SH = require('../core/shielded');
const HL = require('../core/htlc');
const { ZkPool } = require('../zk/pool');
const { fromPhrase, chooseAlg } = require('../core/phrase');
const U = require('../core/upgrades');

// More headers behind than this, and the wallet asks for the newest block instead of the
// next 200 headers (see _askHeaders). A header with its two commits is about 13 KB per
// validator, so a short gap is cheaper to read than the 28 KB per validator of one step.
const SKIP_FROM = 20;
// Following the chain (1.14.0). While the wallet is used, one node sends it every block, not all of
// them. While nobody uses it, no node does: about once a minute it takes the newest block in one
// step (LightClient.skipTo) and asks for its balance.
const IDLE_MS = [45_000, 75_000];
const IDLE_OPEN_MS = 25_000; // for that, at most
const SAVE_EVERY_MS = 30_000; // the verified headers reach the disk at most this often (and when the wallet stops)

class LightEngine extends EventEmitter {
  constructor(dataDir, opts = {}) {
    super();
    this.dir = dataDir;
    this.opts = { edition: 'customer', ...opts };
    this.edition = this.opts.edition === 'founder' ? 'founder' : 'customer';
    const n = this.opts.network || {};
    this.net = n;
    this.genesis = typeof n.genesis === 'object' ? n.genesis : JSON.parse(fs.readFileSync(n.genesis, 'utf8'));
    this.chainId = this.genesis.chainId;
    this.keystore = new Keystore(dataDir);
    this.lightFile = path.join(dataDir, 'light-headers.json');
    this.events = [];
    this.running = false;
    this.account = { b: 0, s: 0, n: 0 };
    this.accountHeight = -1;
    this.unbonding = []; // this wallet's coins waiting after an unstake (before the unstake-wait rule: from the leaf all share)
    this.unbonds = []; // the same with the unstake-wait rule: [[amount, release, since, cut]], the wallet's own leaf
    this.reserve = null;
    this.webhosts = new Map(); // verified by proof
    this.sites = [];
    this.pendingTx = new Map(); // id -> {nonce, t, from}
    this.waiters = new Map();
    this.others = new Map(); // receive addresses and shared accounts: address -> {b, s, n, k}, verified by proof
    this.sharedRecs = new Map(); // shared account -> its record (null: none), verified by proof
    this.upgradesLeaf = undefined; // active network features, verified by proof (x:upgrades)
    this._otherAt = 0; // rotation through the extra addresses, a few per proof request
    this.whKnown = new Set(); // "w:<validator>" keys a proof has answered (a webhost or not)
    this.whHints = []; // webhost addresses a node named (checked by proof like the rest)
    this._whAt = 0; // rotation through the validators' webhost records once all are known
    this.savedBytes = 0; // size of the headers file as last written
    this._treeV2 = ((this.genesis.params || {}).stateTree ?? 1) === 2; // absence can be proven on this tree
  }

  get light() {
    return true;
  }
  get founder() {
    return this.wallet;
  }

  async init() {
    await C.init();
    fs.mkdirSync(this.dir, { recursive: true });
    return this.status();
  }

  status() {
    const P = C.provider();
    return {
      phase: !this.keystore.exists() ? 'setup' : this.running ? 'running' : 'locked',
      edition: this.edition,
      mode: 'network',
      light: true,
      chainId: this.chainId,
      dataDir: this.dir,
      founder: this.keystore.publicInfo(),
      crypto: {
        provider: P.name,
        quantumSafe: P.quantumSafe,
        sig: P.sigAlg,
        kem: P.kemAlg,
        hash: 'SHA3-256 (FIPS 202)',
        aead: 'AES-256-GCM',
        kdf: 'HKDF-SHA256 / scrypt',
      },
    };
  }

  /** opts.sig: the wallet's signature parameter set ('ml-dsa-65' by default, or 'ml-dsa-44'). */
  setup(password, { sig } = {}) {
    // the app passes { password, sig } as one argument
    if (password && typeof password === 'object') ({ password, sig } = password);
    if (this.keystore.exists()) throw new Error('already set up');
    this.keystore.create(password, { sig });
    return this.unlock(password);
  }

  /** Re-make a wallet from its 24-word recovery phrase: { password, words, sig } (see core/phrase.js). */
  restore({ password, words, sig } = {}) {
    if (this.keystore.exists()) throw new Error('already set up');
    const { seed, algs } = fromPhrase(words);
    this.keystore.restore(password, seed, chooseAlg(algs, sig));
    this._fromPhrase = true; // (core/shielded-wallet.js looks for private addresses that were given out)
    return this.unlock(password);
  }

  unlock(password) {
    if (this.running) return this.status();
    this.wallet = this.keystore.unlock(password);
    this._wtInit(); // receive addresses, contacts, shared accounts (core/wallet-tools.js)
    this._shInit(); // keys for private payments (core/shielded-wallet.js)
    this.lookups = new Lookups({ file: path.join(this.dir, 'lookups.json'), secret: this.wallet.secretKey });
    this._lsInit(); // and how a light wallet follows them (light/shielded.js)
    // a private payment's proof is made on a worker thread (started with the first one)
    this.zkPool = new ZkPool({
      seg: SH.SEG,
      ringBits: SH.RING_BITS,
      threads: this.net.zkThreads ?? this.opts.zkThreads ?? 1,
    });
    let saved = null;
    try {
      const text = fs.readFileSync(this.lightFile, 'utf8');
      this.savedBytes = Buffer.byteLength(text);
      saved = JSON.parse(text);
    } catch (_) {
      /* first run */
    }
    this.lc = new LightClient(this.genesis, saved, {
      blockMs: this.net.blockMs || 4000,
      windowMs: this.opts.trustWindowMs, // (tests only: see LightClient)
    });
    this._log('chain', `Light wallet: trusting header #${this.lc.height}; storing headers only`);
    // A checkpoint that came with the app or its network settings ("height:hash"): used when
    // it is ahead of what this wallet trusts (a new wallet on an old network, or one that
    // was away too long). One the user gives (useCheckpoint) is used whatever it is.
    this._cp = null;
    if (this.net.checkpoint) {
      try {
        const cp = parseCheckpoint(this.net.checkpoint);
        if (cp.height > this.lc.height) this._cp = { ...cp, from: 'settings' };
      } catch (e) {
        this._log('error', `The checkpoint in the network settings is not one: ${e.message}`);
      }
    }
    this._firstAsk = 0;
    this._cpWarned = false;
    if (this.lc.trust().expired && !this._cp) this._needCheckpoint();
    // a throwaway node identity, so a CLI run never collides with an app or node that is
    // using the same data folder at the same time
    // (and, since 1.10.0, the app too: a node ID that stays the same would let the nodes it
    // meets recognise this wallet again from one day, and one network, to the next)
    const nodeKey = newKeypair();
    const via = this.opts.via || null; // a chosen webhost entrance (wss://… or host:port) for the VPN
    const seeds = [...new Set([...(this.net.seeds || []), ...(this.opts.extraSeeds || []), ...(via ? [via] : [])])];
    this.p2p = new P2PNode({
      chainId: this.chainId,
      genesisHash: this.genesis.hash,
      identity: nodeKey,
      wallet: null, // peers are not told whose wallet this is
      listen: false,
      seeds,
      maxPeers: this.net.maxPeers || 8,
      getHeight: () => 0,
      ws: null,
      caps: ['light', 'shape1', 'lightcp1', 'rekey1', 'wallet1', 'quiet1'],
      relay: false,
    }); // a leaf: passes nothing on
    if (this.net.rekeyMs > 0) this.p2p.rekeyMs = +this.net.rekeyMs; // (tests)
    this.cover = new CoverTraffic(() => this.sites, new Browsing(this.wallet.secretKey));
    this.cover.on('event', (e) => this._log(e.kind, e.text));
    this.vpn =
      this.opts.vpnController ||
      new VpnController({
        helper: this.opts.vpnHelper,
        // (vpnTidy names the kind of app, "desktop" or "cli": only one of a kind runs on a data
        // folder at a time, so what carries its name with no VPN turned on is a leftover)
        owner: ownerOf((this.opts.ownerDir || this.dir) + (this.opts.vpnTidy ? ':' + this.opts.vpnTidy : '')),
        names: this._localNames(this.net),
        firewall: this.net.vpnFirewall !== false, // (network.json "vpnFirewall": false leaves the helper's firewall out)
        // (network.json "vpnCircuits": how many tunnels at once, 3 on the main network; 1.17.0)
        circuits: Number.isInteger(this.net.vpnCircuits) ? this.net.vpnCircuits : 1,
      });
    this.vpn.on('step', (text, bad) => this._log(bad ? 'error' : 'vpn', text, { fine: true }));
    this.vpn.on('status', (s) => {
      this.emit('vpn', s);
      if (s.state === 'error') this._log('error', `VPN: ${s.error}`);
    });
    // (an earlier run that ended with the VPN on: its tunnel or firewall would still be there)
    // (always on: what is held now is ours, and the VPN goes on with it: src/app/always-on.js)
    if (this.opts.vpnHeld && this.opts.vpnHeld()) this.vpn.takeOver();
    else if (this.opts.vpnTidy)
      this.vpn
        .tidy()
        .then((did) => did && this._log('net', 'Cleared the VPN tunnel and firewall an earlier run left behind'))
        .catch(() => {});
    // what the VPN page shows of the tunnel: counts of this computer's own traffic through it
    this.meter = new TunnelMeter({ vpn: this.vpn, read: this.opts.vpnMeterRead });
    this.meter.start();
    // this wallet's links, and the payments that show its address, stay outside the VPN
    this.outsideVpn = keepLinksOutside({ vpn: this.vpn, p2p: this.p2p, log: (k, t) => this._log(k, t) });
    const params = { ...DEFAULT_PARAMS, ...(this.genesis.params || {}) };
    this.params = params;
    const matchesVia = (p) => {
      if (!via) return true;
      if (p.dialAddr === via || p.url === via) return true;
      const w = p.wallet && this.webhosts.get(p.wallet);
      return !!(w && w.endpoint === via);
    };
    this.mesh = new NetMesh({
      p2p: this.p2p,
      getWebhosts: () => this.webhosts,
      // (where each webhost says it is: the hops of a tunnel in different countries where there are enough)
      countryOf: (a) => (typeof this._ccOf === 'function' ? this._ccOf(a) : null),
      wallet: this.wallet,
      coverStats: () => this.cover.stats,
      vpn: this.vpn,
      tickMs: this.net.meshTickMs || 2500,
      sameHost: !!this.net.routeSameHost,
      lifeMs: this.net.meshLifeMs,
      standIn: this.opts.standIn !== false, // (every wallet; there is no setting: network/standin.js says why)
      receiptInfo: () => ({
        chainId: this.chainId,
        epoch: epochOf(this.lc.height + 1, params),
        ...this._paySigner(this.account.b + this.account.s >= Math.round(params.receiptMinBalanceUmb * DECIMALS)),
      }),
      // (after the peers themselves: the seeds, then the webhosts it may turn to next)
      keepHosts: () =>
        [...seeds, ...[...this.webhosts.values()].map((w) => w && w.endpoint)].map(hostOf).filter(Boolean),
      prefer: via ? matchesVia : null,
    });
    this.mesh.on('event', (e) => this._log(e.kind, e.text, e));
    this.mesh.on('tick', (t) => this.emit('mesh', t));
    // Payments between private notes leave through a chance tunnel and are passed on by
    // webhosts, so the nodes this wallet is linked to do not see it hand one over
    // (network/route.js). A light wallet passes nothing on itself.
    this.route = new PrivateRoute({
      p2p: this.p2p,
      mesh: this.mesh,
      wallet: this.wallet,
      chainId: this.chainId,
      getWebhosts: () => this.webhosts,
      getHeight: () => this.lc.height,
      // (a payment with a number: once its number is used it is in a block, as this wallet signs one with each)
      isDone: (id, tx) =>
        tx && showsSender(tx) ? ((this._wtAccount(tx.from) || {}).n || 0) >= tx.nonce : this._shLanded(id),
      log: (k, t) => this._log(k, t),
      ttlBlocks: ttlFor(this.net.blockMs),
      // (how payments leave: the command line's --route for this run, else what was chosen in
      // the app, else network.json)
      asking: true,
      ...routeOptions(this._prNet(this._routeNet(this.net))),
    });
    this.fresh = new FreshKeys({
      p2p: this.p2p,
      wallet: this.wallet,
      chainId: this.chainId,
      getWebhosts: () => this.webhosts,
      log: (k, t) => this._log(k, t),
    });
    this.route.fresh = this.mesh.fresh = this.fresh;
    this.mesh.standInHosts = (a) => this.route.plays(a);
    this.mesh.streamHosts = (a) => this.route.streams(a);
    this.mesh.stay = this._staying();
    this.mesh.ownerOf = (a) => this.route.ownerOf(a);
    this._entriesStart();
    this._ccStart();
    this._startDataLimit();
    this._payStart(this.net.vpnPay);
    this.fresh.start();
    // what this wallet asks about its own addresses goes through one webhost to another (network/ask.js)
    if (this.net.privateLookups !== undefined && !ASK_MODES.includes(this.net.privateLookups))
      throw new Error('"privateLookups" in network.json is "prefer", "require" or "off"');
    this.asker = new Asker({
      p2p: this.p2p,
      wallet: this.wallet,
      chainId: this.chainId,
      route: this.route,
      getWebhosts: () => this.webhosts,
      fresh: this.fresh,
      mode: this.opts.privateLookups || (this.meta && this.meta.privateLookups) || this.net.privateLookups || 'prefer',
      sameHost: !!this.net.routeSameHost,
    });
    this.p2p.on('peer', (p) => {
      this._log('net', `Connected to full node ${p.id.slice(0, 14)}... at ${p.remoteHost} (post-quantum handshake ok)`);
      p.send('getstatus', {});
      this._needProofs = true;
    });
    this.p2p.on('peer-gone', (p, why) => this._log('net', `Peer ${p.id.slice(0, 14)}... disconnected (${why})`));
    this.p2p.on('direct', (t, d, p) => this._direct(t, d, p));
    this.p2p.on('gossip', (kind, body, p) => {
      if (kind === 'block' && body && Number.isInteger(body.height) && p) {
        p.height = Math.max(p.height || 0, body.height);
        if (p === this._leader) p.pushed = Math.max(p.pushed || 0, body.height); // (what it sends counts, not what it says)
      }
      if (kind === 'block' && body && body.height === this.lc.height + 1)
        this._applyHeaders(
          [
            {
              header: require('../core/chain').headerOf(body),
              hash: body.hash,
              sig: body.sig,
              commit: body.commit,
              vals: body.vals,
            },
          ],
          null,
        );
    });
    this.running = true;
    if (this.opts.autostart !== false) this.start();
    return this.status();
  }

  /**
   * With the VPN on, connect to webhosts that offer a VPN at the address they
   * registered on-chain (often a wss:// entrance on an Apache2 site), so tunnels
   * don't depend only on the seeds.
   */
  _dialWebhosts() {
    if (!this.vpn || !this.vpn.enabled || !this.p2p) return;
    const have = new Set([...this.p2p.peers.values()].flatMap((p) => [p.dialAddr, p.url, p.wallet]));
    let want = [...this.webhosts.entries()].filter(
      ([a, w]) =>
        w.wg &&
        w.endpoint &&
        !have.has(a) &&
        // (with one webhost only: the one this wallet links to is the one that websites see)
        (!this.mesh.wants || this.vpn.twoHop || this.mesh.wants(a)) &&
        !have.has(w.endpoint) &&
        (isWsUrl(w.endpoint) || /^[A-Za-z0-9.-]+:\d{1,5}$/.test(w.endpoint)),
    );
    // (those that just gave no tunnel: when there is nobody else)
    const fresh = want.filter(([a]) => !this.mesh.resting(a));
    if (fresh.length) want = fresh;
    // (first the one that websites are to go on seeing, where this wallet links to it itself)
    const kept = this.mesh.stay && !this.vpn.twoHop && this.mesh.stay.get();
    const w0 = kept && want.find(([a]) => a === kept);
    if (w0) {
      this.p2p.book.add(w0[1].endpoint);
      this.p2p.dial(w0[1].endpoint);
    }
    // All links can be taken by nodes that offer no VPN. Then one or two of them make room: without
    // a webhost to ask, the VPN would wait for ever. (Two that work, also while a tunnel is up: the next is due in minutes)
    let room = Math.max(0, (this.net.maxPeers || 8) - this.p2p.peers.size);
    if (want.length) {
      const useful = (p) => {
        const w = p.wallet && this.webhosts.get(p.wallet);
        return !!w && !!w.wg && !this.mesh.resting(p.wallet) && (!this.mesh.wants || this.mesh.wants(p.wallet));
      };
      const peers = [...this.p2p.peers.values()];
      const need = Math.min(want.length, 2 - peers.filter(useful).length) - room;
      if (need > 0) {
        const spare = peers.filter((p) => !useful(p) && !p.following && !this.mesh.using(p.id));
        for (const p of sample(spare, need)) {
          p.close('making room for a webhost');
          room++;
        }
      }
    }
    for (const [, w] of sample(want, room)) {
      this.p2p.book.add(w.endpoint);
      this.p2p.dial(w.endpoint);
    }
  }

  start() {
    this.webhostTimer = setInterval(() => this._dialWebhosts(), 10_000);
    this.mesh.start();
    this.route.start();
    this.p2p
      .start()
      .then(() => this._log('net', 'Light wallet connecting to full nodes'))
      .catch((e) => this._log('error', e.message));
    this.timer = setInterval(() => this._loop(), this.net.lightPollMs || 2000);
  }

  stop() {
    clearInterval(this.timer);
    clearInterval(this.webhostTimer);
    clearInterval(this._entriesTimer);
    clearTimeout(this.saveTimer);
    this.saveTimer = null;
    if (this.mesh) this.mesh.stop();
    if (this.asker) this.asker.stop();
    if (this.route) this.route.stop();
    if (this.fresh) this.fresh.stop();
    this._payStop();
    this._ccStop();
    clearInterval(this.bwTimer);
    if (this.budget) this.budget.save();
    if (this.cover) this.cover.setEnabled(false);
    if (this.p2p) this.p2p.stop();
    // (kept for whoever is about to end the process: the helper's answer is worth waiting for)
    if (this.vpn && this.vpn.enabled) this.vpnStopping = this.vpn.disable().catch(() => {});
    if (this.meter) this.meter.stop();
    if (this.zkPool) {
      this.zkPool.close();
      this.zkPool = null;
    }
    if (this._shDirty) this._shSave();
    this._save();
    this.running = false;
  }

  _save() {
    try {
      const text = JSON.stringify(this.lc.save());
      const tmp = this.lightFile + '.tmp';
      fs.writeFileSync(tmp, text);
      fs.renameSync(tmp, this.lightFile); // (never a half-written file where the good one was)
      this.savedBytes = Buffer.byteLength(text);
    } catch (_) {
      /* best effort */
    }
  }
  /**
   * Save the headers within the next half minute, and when the wallet stops. They used to be
   * written after every block: a quarter of a megabyte and more every four seconds, some
   * 6 GB a day onto the wallet's disk. What a crash loses now is half a minute of headers,
   * which the wallet reads again from the network when it next starts.
   */
  _saveSoon() {
    if (this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      if (this.running) this._save();
    }, SAVE_EVERY_MS);
    this.saveTimer.unref?.();
  }

  _best() {
    return [...this.p2p.peers.values()].sort((a, b) => (b.height || 0) - (a.height || 0))[0];
  }

  /** Whether nobody uses this wallet now and nothing is under way that waits for blocks. */
  _resting() {
    return !!(
      this.opts.idle &&
      this.opts.idle() &&
      this.lc.height > 0 &&
      this.accountHeight > 0 &&
      !this.pendingTx.size
    );
  }
  /** One node sends this wallet each new block; another takes over when that one is gone or falls behind. */
  _follow(best, on) {
    const able = [...this.p2p.peers.values()].filter((p) => p.ready && p.caps && p.caps.has('quiet1'));
    let to = on ? this._leader : null;
    if (on && (!to || to.closed || !able.includes(to) || (best.height || 0) > (to.pushed || 0) + 2)) {
      const fit = able.filter((p) => p !== to && (p.height || 0) + 1 >= (best.height || 0));
      [to] = sample(fit.length ? fit : able, 1);
      if (to) to.pushed = best.height || 0; // (from here on)
    }
    this._leader = to || null;
    for (const p of able)
      if (!!p.following !== (p === to)) {
        p.following = p === to;
        p.send('follow', { on: p.following });
      }
  }
  /**
   * An answer about the state is for the newest block of the node that gives it. A wallet that no
   * node sends its blocks to learns of one some seconds late: it asks at once when it has caught
   * up, before the next block makes the answers useless.
   */
  _proofsNow() {
    if (this._leader) return; // (a new block comes by itself, and the next look asks)
    const peers = this._proofPeers(this.lc.height);
    if (peers.length) this._askProofs(peers);
  }
  /** While resting: true when there is nothing to do until the next look. */
  _rest(now) {
    if (this._awakeUntil && (now > this._awakeUntil || this.accountHeight >= this._awakeFrom)) {
      this._awakeUntil = 0;
      this._nextLook = now + IDLE_MS[0] + random() * (IDLE_MS[1] - IDLE_MS[0]);
    }
    if (this._awakeUntil) return false;
    if (now < (this._nextLook || 0)) return true;
    this._awakeUntil = now + IDLE_OPEN_MS;
    this._awakeFrom = this.lc.height + 1;
    return false;
  }

  _loop() {
    const best = this._best();
    if (!best) return;
    const resting = this._resting();
    if (!resting) this._awakeUntil = this._nextLook = 0;
    this._follow(best, !resting);
    if (resting && this._rest(Date.now())) return void this._lsTick();
    for (const p of this.p2p.peers.values()) p.send('getstatus', {});
    if ((best.height || 0) > this.lc.height) this._askHeaders(best);
    else if (this._needProofs || Date.now() - (this.lastProof || 0) > 6000) {
      // proofs from nodes that can also prove what doesn't exist, when one is up to date
      const peers = this._proofPeers(best.height || 0);
      if (peers.length) this._askProofs(peers);
    }
    if (!this.sites.length || Date.now() - (this.lastSites || 0) > 300_000) {
      this.lastSites = Date.now();
      best.send('getsites', {});
    }
    const now = Date.now();
    for (const [id, x] of this.pendingTx)
      if (now - x.t > 120_000 && !this.route.tracking(id)) this.pendingTx.delete(id);
    this._lsTick(); // records of private payments this wallet hasn't looked at yet
  }

  /**
   * Ask for what this wallet shows, with proof. What is the same for every wallet is asked of a
   * node at random; what is about this wallet's own addresses is spread over the nodes and
   * mixed with others' (lookups.js). peers: nodes to ask, at least one.
   */
  _askProofs(peers) {
    this._needProofs = false;
    const now = Date.now();
    this.lastProof = now;
    const me = this.wallet.address;
    // the private pool's size: when it grows, the wallet reads the new payments (light/shielded.js).
    // Asked from the first proof on, so that a new wallet learns where the pool stands as soon as it connects.
    const keys = [];
    if (this._sh) keys.push('x:shielded');
    // The unbonding list and the webhost pay ledger are network-wide leaves that grow with
    // the network (every unstake, every tunnel receipt of the hour). Fetching them on every
    // poll from every wallet would load full nodes; once a minute is plenty for what the
    // wallet shows, and every poll while its own stake or unstake is waiting to settle.
    // (and until the first answer has arrived: an answer for a block that has just been passed is dropped)
    const big =
      now - (this.lastBig || 0) > 60_000 ||
      // (not on account of a payment that went by the private route: a node could tell by it who waits for one)
      [...this.pendingTx.keys()].some((id) => !this.route.tracking(id)) ||
      this.unbonding.length ||
      this.upgradesLeaf === undefined;
    if (big) {
      this.lastBig = now;
      keys.push('x:unbonding', 'x:upgrades', 'a:' + RESERVE_ADDRESS);
      // The pay ledger lists every customer of the hour: megabytes on a busy network. Only a
      // wallet that is a webhost reads it (for its own customers); the others work the
      // pool's size out from the block height (overview) and do without the head count.
      // With the "pay-leaves" rule the head counts are two small leaves of their own.
      if (this.webhosts.has(me)) {
        if (this._wtFeature('pay-leaves')) {
          const ep = epochOf(this.lc.height, this.params);
          keys.push('q:' + ep, `q:${ep}:#${me}`);
        } else keys.push('x:service');
      }
    }
    for (const p of this.p2p.peers.values())
      if (p.wallet && !keys.includes('w:' + p.wallet)) keys.push('w:' + p.wallet);
    // Every webhost keeps 10,000 or 100,000 UMB staked, so it is in the validator set unless the genesis
    // limits how many validators sign; nodes also name the registered webhosts (whHints).
    // Check them all, so the wallet knows every webhost (and its HTTPS entrance), not just
    // connected ones. A name a node made up costs one key of a proof: the proof says no.
    // Those it has no answer for yet as fast as a request allows; after that four per request,
    // in turn: a webhost's record seldom changes, and each answer is a few KB (they used to be
    // asked for 60 at a time every six seconds, a gigabyte a day on a network of a hundred).
    const all = [...new Set([...this.lc.trusted.valList.map(([a]) => 'w:' + a), ...this.whHints.map((a) => 'w:' + a)])];
    const fresh = all.filter((k) => !this.whKnown.has(k));
    let more;
    if (fresh.length) more = sample(fresh, 64);
    else {
      more = [];
      for (let i = 0; i < Math.min(4, all.length); i++) more.push(all[(this._whAt + i) % all.length]);
      this._whAt = all.length ? (this._whAt + 4) % all.length : 0;
    }
    for (const k of more) {
      if (keys.length >= 64) break;
      if (!keys.includes(k)) keys.push(k);
    }
    if (this.whKnown.size > 2 * all.length + 64) this.whKnown = new Set(all.filter((k) => this.whKnown.has(k)));

    // this wallet's own addresses: each at its node, with its decoys
    // (by way of a webhost where there is one to ask through: _askOwn)
    const ask = new Map(); // node -> keys
    const put = (address, ks) => {
      if (this._askOwn(address, ks)) return;
      const p = this.lookups.nodeFor(address, peers);
      ask.set(p, [...(ask.get(p) || []), ...ks]);
    };
    const mine = this._wtAddresses();
    const own = new Set([me, ...mine, RESERVE_ADDRESS]);
    const spare = this.lc.trusted.valList.map(([a]) => a);
    // (its own waiting coins are a small leaf of their own with the unstake-wait rule: asked every time)
    const form = (a) => (big ? ['a:' + a, 'u:' + a, 'w:' + a] : ['a:' + a, 'u:' + a]);
    put(me, [me, ...this.lookups.decoysFor(me, { used: true, own, spare })].flatMap(form));
    // addresses being looked for (after a restore) first
    if (this._probe) for (const a of this._probe) put(a, ['a:' + a]);
    // receive addresses and followed shared accounts in turn, up to 24 keys a time (or one address)
    let n = 0;
    // (not all of them at the first node to answer: they wait a few seconds for two more to connect)
    this._firstAsk = this._firstAsk || now;
    const few = peers.length < Math.min(3, this.p2p.book.size) && now - this._firstAsk < 8000;
    const turns = few ? 0 : mine.length;
    for (let i = 0; i < turns && n < 24; i++) {
      const a = mine[this._otherAt % mine.length];
      this._otherAt = (this._otherAt + 1) % mine.length;
      let ks;
      if (this.meta.shared.includes(a)) ks = ['a:' + a, 'm:' + a];
      else {
        const x = this.others.get(a);
        const used = !!x && !!(x.b || x.s || x.n || x.k);
        ks = [a, ...this.lookups.decoysFor(a, { used, own, spare })].map((y) => 'a:' + y);
      }
      put(a, ks);
      n += ks.length;
    }
    this._getProof(peers[Math.floor(random() * peers.length)], keys);
    for (const [p, ks] of ask) this._getProof(p, ks);
    this._learnAccounts();
  }

  /**
   * Ask about one of this wallet's own addresses through a webhost, at another that does not see
   * where the question comes from (network/ask.js). False: it is to be asked straight at a node.
   */
  _askOwn(address, keys) {
    const ask = this.asker;
    if (ask.mode === 'off') return false;
    const pairs = ask.pairs();
    const strict = ask.mode === 'require';
    if (!pairs.length) {
      const known =
        this.whKnown.size > 0 &&
        this.whHints.every((a) => this.whKnown.has('w:' + a)) &&
        this.lc.trusted.valList.every(([a]) => this.whKnown.has('w:' + a));
      const wait = ask.settling(known);
      if (wait) this._needProofs = true; // (just opened: a few seconds to find out)
      return strict || wait;
    }
    // three questions about this address in a row came to nothing: straight for two minutes
    const miss = this._askMiss || (this._askMiss = new Map());
    const m = miss.get(address);
    if (m && m.n >= 3 && !strict) {
      if (Date.now() - m.at < 120_000) return false;
      miss.delete(address);
    }
    if (!this._asking) this._asking = new Set();
    if (this._asking.has(address)) return true; // still on its way
    this._asking.add(address);
    // each address at a webhost of its own for as long as that one is there, and each of those
    // through the same entry; questions apart in time, so that two about one wallet's addresses
    // do not arrive together
    const to = this.lookups.nodeFor(address, pairs).id;
    const go = async () => {
      await new Promise((r) => {
        setTimeout(r, address === this.wallet.address ? 0 : Math.floor(random() * 1500));
      });
      if (!this.running) return;
      const a = await ask.ask(to, keys, (l) => this.lookups.entryFor(to, l));
      if (!this.running) return;
      if (!a || typeof a !== 'object' || !this._onProof(a, new Set(keys), true)) {
        ask.rest(to);
        throw new Error('an answer that proves nothing');
      }
      miss.delete(address);
    };
    go()
      .catch(() => {
        const x = miss.get(address) || { n: 0 };
        miss.set(address, { n: x.n + 1, at: Date.now() });
        this._needProofs = true;
      })
      .finally(() => this._asking.delete(address));
    return true;
  }
  /** How this wallet asks about its addresses from now on (kept with the wallet): "prefer", "require" or "off". */
  setPrivateLookups({ mode } = {}) {
    if (!this.running) throw new Error('wallet locked');
    this.asker.setMode(mode);
    this.meta.privateLookups = mode;
    this._askMiss = new Map();
    this._wtSaveMeta();
    this._needProofs = true;
    return this.asker.status();
  }

  /** One request per 64 keys, in no order that says anything. Only what was asked for is taken from the answer. */
  _getProof(p, keys) {
    const list = sample([...new Set(keys)], keys.length);
    for (let i = 0; i < list.length; i += 64) {
      const id = nodeCrypto.randomBytes(8).toString('hex');
      if (!p.asked) p.asked = new Map();
      if (p.asked.size >= 32) p.asked.delete(p.asked.keys().next().value);
      const part = list.slice(i, i + 64);
      p.asked.set(id, new Set(part));
      p.send('getproof', { id, keys: part });
    }
  }

  /** Nodes to ask for proofs: up to date, and able to prove what does not exist if any here is. */
  _proofPeers(top) {
    const now = Date.now();
    const ready = [...this.p2p.peers.values()].filter((p) => p.ready);
    const able = ready.filter((p) => p.caps && p.caps.has('absent1'));
    const list = able.length ? able : ready;
    for (const p of list)
      if ((p.height || 0) >= top) p.fellBehind = 0;
      else p.fellBehind = p.fellBehind || now;
    // (a node a block behind for a moment keeps its addresses: they would go to another node for nothing)
    const good = list.filter((p) => !p.fellBehind || now - p.fellBehind < 20_000);
    return good.length ? good : list;
  }

  /** Until enough accounts to choose decoys from are known: read a recent block now and then. */
  _learnAccounts() {
    const now = Date.now();
    if (!this.lookups.wants || now - (this._learnAt || 0) < (this.net.learnMs || 20_000)) return;
    if (!this._learned) this._learned = new Set();
    const [h] = sample(
      this.lc.headers.filter((x) => x.txCount && !this._learned.has(x.height)),
      1,
    );
    if (!h) return;
    this._learnAt = now;
    if (this._learned.size > 2000) this._learned.clear();
    this._learned.add(h.height);
    this.block({ height: h.height })
      .then((b) => this.lookups.learn(b.txs.flatMap((t) => [t.from, t.to]).filter((a) => typeof a === 'string')))
      .catch(() => {});
  }

  /**
   * Ask a node for what comes after the header this wallet trusts. Far behind (the wallet
   * was closed for a while), it asks for the newest block and checks that in one step
   * (LightClient.skipTo); close to the top, or when that isn't possible, header by header.
   */
  _askHeaders(p) {
    if (this._cp) {
      // (a node too old to answer is still read from when this wallet's trust holds)
      if (this._askCheckpoint(p) || this._cpPeer || this.lc.trust().expired) return;
    } else if (this.lc.trust().expired) return this._needCheckpoint();
    const behind = (p.height || 0) - this.lc.height;
    if (behind <= 0) return;
    if (
      behind > (this._awakeUntil ? 1 : SKIP_FROM) &&
      p.caps &&
      p.caps.has('tip1') &&
      Date.now() >= (this._noSkipUntil || 0)
    ) {
      this._tipAsked = p; // only an answer to this is looked at (_onTip)
      return void p.send('gettip', {});
    }
    p.send('getheaders', { from: this.lc.height + 1, to: Math.min(p.height, this.lc.height + 200) });
  }
  /** Say once that this wallet needs a checkpoint, and why (the user is asked in the app). */
  _needCheckpoint() {
    if (this._cpWarned) return;
    this._cpWarned = true;
    const t = this.lc.trust();
    this._log(
      'error',
      `This wallet needs a checkpoint before it can follow the chain again: it last checked block ${t.height} on ${new Date(t.until - t.windowMs).toISOString().slice(0, 10)}, longer ago than validators can be held to what they sign (${span(t.windowMs)}). Ask someone you trust who runs a node, or the project's website, for a recent "height:hash", and enter it.`,
    );
    this.emit('trust', this.trustStatus());
  }

  /** What the app shows about how long this wallet's trust lasts. */
  trustStatus() {
    const t = this.lc.trust();
    return {
      ...t,
      needsCheckpoint: t.expired && !this._cp,
      pending: this._cp ? `${this._cp.height}:${this._cp.hash}` : null,
      problem: this._cpProblem || null, // why the last checkpoint was not used
    };
  }

  /**
   * Start from a checkpoint the user got from a source they trust: "height:hash". The
   * block itself is fetched from any node and checked against the hash.
   */
  useCheckpoint(text) {
    if (text && typeof text === 'object') text = text.checkpoint;
    this._cp = { ...parseCheckpoint(text), from: 'user' };
    this._cpAsked = new Set();
    this._cpProblem = null;
    this._log('chain', `Fetching checkpoint block #${this._cp.height} to start from`);
    if (this.p2p) for (const p of this.p2p.peers.values()) if (this._askCheckpoint(p)) break;
    return this.trustStatus();
  }

  /** Ask a node for the checkpoint's block (each node once): true if asked. */
  _askCheckpoint(p) {
    if (!p.caps || !p.caps.has('lightcp1')) return false;
    if (!this._cpAsked) this._cpAsked = new Set();
    if (this._cpAsked.has(p.id) || this._cpPeer) return false;
    this._cpAsked.add(p.id);
    this._cpPeer = p;
    p.send('getlightcp', { height: this._cp.height });
    setTimeout(() => {
      if (this._cpPeer !== p || !this._cp) return;
      this._cpPeer = null; // no answer: another node is asked
      this._cpNext(p, `No node has answered for block #${this._cp.height} yet; asking again as nodes connect`);
    }, 15_000).unref?.();
    return true;
  }

  /** Ask the next node for the checkpoint; with none left, tell the user why it waits. */
  _cpNext(p, why) {
    for (const q of this.p2p.peers.values()) if (q !== p && this._askCheckpoint(q)) return;
    if (this._cpProblem === why) return;
    this._cpProblem = why;
    this._log('chain', why);
    this.emit('trust', this.trustStatus());
  }

  _onCheckpoint(d, p) {
    if (this._cpPeer !== p || !this._cp) return; // only answers to what was asked
    this._cpPeer = null;
    const cp = this._cp;
    if (d && d.busy) {
      // (that node answered another request a moment ago: ask it again shortly)
      this._cpAsked.delete(p.id);
      setTimeout(() => this._cp && !this._cpPeer && this._askCheckpoint(p), 2500).unref?.();
      return;
    }
    if (!d || d.none)
      return this._cpNext(p, `No node connected has block #${cp.height} yet; asking again as nodes connect`);
    try {
      this.lc.useCheckpoint(cp, d);
    } catch (e) {
      if (e && e.code === 'OLD') {
        this._cp = null;
        this._cpProblem = `Checkpoint #${cp.height} not used: ${e.message}`;
        this._log('error', this._cpProblem);
        if (this.lc.trust().expired) {
          this._cpWarned = false;
          this._needCheckpoint();
        }
        return;
      }
      if (e && e.code === 'OTHER_BLOCK') {
        // the node's block at that height is another one: either the checkpoint is wrong or
        // the node is on another chain. Other nodes are asked; if none has it, the user is told.
        this._cpOther = (this._cpOther || 0) + 1;
        for (const q of this.p2p.peers.values()) if (q !== p && this._askCheckpoint(q)) return;
        this._cp = null;
        this._cpProblem = `No node connected has a block #${cp.height} with that hash (${this._cpOther} ha${this._cpOther === 1 ? 's' : 've'} another one): check the checkpoint`;
        this._cpOther = 0;
        this._log('error', this._cpProblem);
        if (this.lc.trust().expired) {
          this._cpWarned = false;
          this._needCheckpoint();
        }
        return;
      }
      this._log('error', `Node ${p.id.slice(0, 12)} sent a block that is not checkpoint #${cp.height}: ${e.message}`);
      return void p.close('sent a block that is not the checkpoint');
    }
    this._cpOther = 0;
    this._cp = null;
    this._cpAsked = null;
    this._cpWarned = false;
    this._cpProblem = null;
    this._log(
      'chain',
      `Started from checkpoint #${cp.height} (${cp.from === 'user' ? 'entered by you' : 'from the network settings'})`,
    );
    this.emit('block', this._summary(this.lc.headers[this.lc.headers.length - 1]));
    this.emit('trust', this.trustStatus());
    this._needProofs = true;
    this._save();
    for (const q of this.p2p.peers.values()) this._askHeaders(q);
  }

  _onTip(d, p) {
    const byOne = (ms) => {
      this._noSkipUntil = Date.now() + ms;
      this._askHeaders(p);
    };
    // checking one costs signature checks: only the answer to a question this wallet asked
    if (this._tipAsked !== p) return;
    this._tipAsked = null;
    if (!d || d.none || !d.header) return byOne(60_000); // that node has nothing to offer right now
    if (!Number.isInteger(d.header.height) || d.header.height < this.lc.height + 2) return; // already there
    const from = this.lc.height;
    try {
      this.lc.skipTo(d);
    } catch (e) {
      // the validators changed too much while this wallet was away: read the headers, as before
      if (e && e.code === 'EXPIRED') return this._needCheckpoint();
      if (e && e.code === 'OVERLAP') {
        this._log('chain', `Catching up header by header from #${from}: ${e.message}`);
        return byOne(10 * 60_000);
      }
      this._log('error', `Rejected the newest block from ${p.id.slice(0, 12)}: ${e.message}`);
      return p.close('sent an invalid header');
    }
    this._log(
      'chain',
      `Caught up from #${from} to #${this.lc.height} in one step (checked against the validators this wallet already trusted)`,
    );
    this.emit('block', this._summary(this.lc.headers[this.lc.headers.length - 1]));
    this._needProofs = true;
    this._save(); // (a long way caught up in one step: worth keeping at once)
    if (this._awakeUntil) this._proofsNow();
    else this._askHeaders(p); // the few blocks made meanwhile
    this._lsTick();
  }

  _applyHeaders(list, from) {
    let n = 0;
    for (const item of list) {
      if (!item || !item.header || item.header.height !== this.lc.height + 1) continue;
      try {
        this.lc.apply(item);
        n++;
        this.emit('block', this._summary(this.lc.headers[this.lc.headers.length - 1]));
      } catch (e) {
        if (e && e.code === 'EXPIRED') {
          this._needCheckpoint();
          break;
        }
        this._log(
          'error',
          `Rejected header #${item.header.height}${from ? ' from ' + from.id.slice(0, 12) : ''}: ${e.message}`,
        );
        if (from) from.close('sent an invalid header');
        break;
      }
    }
    if (n) {
      this._saveSoon();
      this._needProofs = true;
      if (from) this._proofsNow(); // (asked for, not sent by itself)
      this._lsTick(); // records that were waiting for this header
    }
    return n;
  }

  _direct(t, d, p) {
    d = d || {};
    if (t === 'status') {
      if (Number.isInteger(d.height)) p.height = d.height;
    } else if (t === 'headers') {
      if (!Array.isArray(d)) return;
      const n = this._applyHeaders(d, p);
      if (n && (p.height || 0) > this.lc.height) this._askHeaders(p);
    } else if (t === 'tip') {
      this._onTip(d, p);
    } else if (t === 'lightcp') {
      this._onCheckpoint(d, p);
    } else if (t === 'proof') {
      // (only what this wallet asked that node for)
      const asked = p.asked && p.asked.get(d.id);
      if (!asked) return;
      if (d.height === this.lc.height) p.asked.delete(d.id);
      if (!this._onProof(d, asked, !!(p.caps && p.caps.has('absent1')))) p.close('sent an invalid proof');
    } else if (t === 'notes') {
      this._lsOnNotes(d, p);
    } else if (t === 'noteenc') {
      this._lsOnEnc(d, p);
    } else if (t === 'sites') {
      if (Array.isArray(d.sites))
        this.sites = d.sites.filter((u) => typeof u === 'string' && /^https?:\/\//.test(u)).slice(0, 5000);
      if (Array.isArray(d.hosts))
        this.whHints = d.hosts.filter((a) => typeof a === 'string' && /^umb1[0-9a-f]{40}$/.test(a)).slice(0, 2000);
    } else if (t === 'block') {
      const w = this.waiters.get(d.id);
      if (w) {
        this.waiters.delete(d.id);
        w(d.block);
      }
    }
  }

  /**
   * An answer about the state, from a node (or a webhost it was asked at privately). asked: the
   * keys the question was about. absent: it must also prove what does not exist, so that nobody
   * can hide an account by denying it. False when a proof in it is wrong.
   */
  _onProof(d, asked, absent) {
    if (d.height !== this.lc.height) {
      this._needProofs = true;
      return true;
    } // headers will catch up first
    let m;
    const askedMe = asked.has('a:' + this.wallet.address);
    try {
      const bundle = {
        height: d.height,
        items: (Array.isArray(d.items) ? d.items : []).filter((it) => it && asked.has(it.key)),
      };
      m = this.lc.verifyProofs(bundle, { strict: absent && this._treeV2 });
    } catch (e) {
      this._log('error', `Invalid proof from a node: ${e.message}`);
      return false;
    }
    if (m.has('a:' + this.wallet.address)) {
      const a = m.get('a:' + this.wallet.address) || {};
      this.account = { b: a.b || 0, s: a.s || 0, n: a.n || 0, p: a.p || 0, j: a.j, m: a.m || 0, k: !!a.k };
      this.accountHeight = d.height;
    } else if (askedMe) this._needProofs = true; // not proven either way: ask again
    const r = m.get('a:' + RESERVE_ADDRESS);
    if (r) this.reserve = r.b || 0;
    // the network-wide leaves come every minute or so (see _askProofs): keep the last ones
    if (m.has('x:service')) {
      this.serviceLeaf = m.get('x:service') || {};
      this._svcCount = null; // (counted again when next asked for)
    }
    const ep = epochOf(d.height, this.params);
    if (m.has('q:' + ep))
      this.payCounts = { ep, all: m.get('q:' + ep) || 0, own: m.get(`q:${ep}:#${this.wallet.address}`) || 0 };
    if (m.has('x:unbonding')) {
      const ub = m.get('x:unbonding');
      this.unbonding = Array.isArray(ub) ? ub.filter((u) => u.address === this.wallet.address) : [];
    }
    if (m.has('u:' + this.wallet.address)) {
      const ub = m.get('u:' + this.wallet.address);
      const whole = (x) => Number.isSafeInteger(x) && x >= 0;
      this.unbonds = Array.isArray(ub) ? ub.filter((e) => Array.isArray(e) && e.length === 4 && e.every(whole)) : [];
    }
    if (m.has('x:upgrades')) this.upgradesLeaf = m.get('x:upgrades') || {};
    if (m.has('x:shielded')) this._lsSeen(d.height, m.get('x:shielded'));
    const mine = new Set([...this._wtAddresses(), ...(this._probe || [])]); // (the rest were decoys)
    for (const [k, v] of m)
      if (k.startsWith('w:')) {
        this.whKnown.add(k); // (answered, whether it is a webhost or not)
        if (v) this.webhosts.set(k.slice(2), v);
        else this.webhosts.delete(k.slice(2));
      } else if (k.startsWith('a:') && mine.has(k.slice(2))) {
        const x = v || {};
        this.others.set(k.slice(2), { b: x.b || 0, s: x.s || 0, n: x.n || 0, k: !!x.k });
      } else if (k.startsWith('m:')) this.sharedRecs.set(k.slice(2), v || null);
    for (const [id, x] of this.pendingTx) {
      const acct = !x.from || x.from === this.wallet.address ? this.account : this.others.get(x.from);
      if (acct && x.nonce <= acct.n) this.pendingTx.delete(id);
    }
    return true;
  }

  /* ---------- wallet actions ---------- */
  _submit(fields) {
    return this._wtSubmitAs(this.wallet, fields);
  }

  /* ---------- hooks for core/wallet-tools.js ---------- */
  /** Sign fields with a key pair (the wallet or one of its receive addresses) and send them. */
  _wtSubmitAs(signer, fields) {
    if (!this.running) throw new Error('wallet locked');
    if (!this.p2p.peers.size) throw new Error('not connected to the network yet');
    if (this.accountHeight < 0) throw new Error('still checking your balance with the network, try again in a moment');
    const acct = this._wtAccount(signer.address);
    if (!acct) throw new Error('still checking that address with the network, try again in a moment');
    const mine = [...this.pendingTx.values()].filter((x) => (x.from || this.wallet.address) === signer.address);
    const nonce = Math.max(acct.n, ...mine.map((x) => x.nonce)) + 1;
    // (the least fee for its size, or the fee asked for if that is more: core/chain.js)
    const tx = signTxWithFee({ ...fields, nonce }, signer, this.chainId, {
      withPubKey: !acct.k,
    });
    const pend = () => this.pendingTx.set(tx.id, { nonce, t: Date.now(), from: signer.address });
    const routed = this._prSend(tx, () => {
      this._sendTx(tx);
      pend();
    });
    if (!routed) this._sendTx(tx);
    pend();
    if (routed) return { id: tx.id, nonce, routed: true };
    this._log(
      'tx',
      `Submitted ${tx.type} ${tx.id.slice(0, 10)}... to the network (${sigBytes(tx)}-byte ${sigAlgOf(sigBytes(tx)) || 'ML-DSA'} signature, ${txBytes(tx)} bytes in all)`,
    );
    return { id: tx.id, nonce };
  }
  /**
   * Hand a signed transaction to the nodes this wallet is linked to. One that shows the
   * wallet's address (anything but a payment between private notes) goes only on links
   * outside the VPN (vpn/outside.js); with none of those it is not sent at all.
   */
  _sendTx(tx) {
    const ready = [...this.p2p.peers.values()].filter((p) => p.ready);
    const to = showsSender(tx) ? this.outsideVpn.outside(ready) : ready;
    if (!to.length)
      throw new Error(
        ready.length
          ? 'every link this wallet has right now runs through the VPN, and a payment that shows your address is never sent that way. Try again in a moment'
          : 'not connected to the network yet',
      );
    // binary to nodes that take it (txin2: about 30% smaller and cheaper for them to read),
    // the JSON gossip message to older ones
    const bin = encodeTx(tx);
    const takesBin = (p) => !!(bin && p.caps && p.caps.has('txin2'));
    for (const p of to) if (takesBin(p)) p.sendTxBatch(encodeBatch([bin]));
    if (to.some((p) => !takesBin(p))) this.p2p.gossip('tx', tx, (p) => to.includes(p) && !takesBin(p));
  }
  _wtAccount(addr) {
    if (addr === this.wallet.address) return this.accountHeight < 0 ? null : this.account;
    return this.others.get(addr) || null;
  }
  /** undefined: no such account; null: not checked yet. */
  _wtShared(addr) {
    return this.sharedRecs.has(addr) ? this.sharedRecs.get(addr) || undefined : null;
  }
  _wtFeature(name) {
    // a light wallet sees which features are active (by proof); one that is only locked in
    // counts once it activates. A feature its genesis switches on is on from block 0: that needs
    // no proof (the genesis is trusted), and is known before the first answer from the network.
    if (this.upgradesLeaf && this.upgradesLeaf[name] !== undefined) return true;
    const g = this.genesis && this.genesis.params && this.genesis.params.features;
    return Array.isArray(g) && g.includes(name);
  }
  _wtHeight() {
    return this.lc ? this.lc.height : 0;
  }
  _wtIncoming() {
    return null;
  }
  _wtWatch() {
    this._needProofs = true;
    this.lastBig = 0;
  }
  /** Ask the network for these addresses now and wait (up to 30 s) for the verified answer. */
  async _wtCheck(addrs) {
    this._probe = addrs.slice(0, 32);
    this._needProofs = true;
    const end = Date.now() + 30_000;
    while (Date.now() < end) {
      if (this._probe.every((a) => this.others.has(a))) break;
      await new Promise((r) => {
        setTimeout(r, 200);
      });
    }
    const out = new Map(this._probe.map((a) => [a, this.others.get(a)]));
    this._probe = null;
    if ([...out.values()].some((x) => !x)) throw new Error('no verified answer from the network for those addresses');
    return out;
  }

  /** Network upgrades: the features this wallet has proof are active. */
  upgrades() {
    const active = this.upgradesLeaf || {};
    return {
      height: this._wtHeight(),
      light: true,
      features: Object.entries(U.FEATURES).map(([name, f]) => ({
        name,
        title: f.title,
        about: f.about,
        experimental: !!f.experimental,
        state: active[name] !== undefined ? 'active' : 'not active',
        since: active[name],
      })),
    };
  }

  send({ to, amount }) {
    const a = toMicro(amount);
    if (a + PARAMS.MIN_FEE > this.account.b) throw new Error('insufficient balance');
    return this._submit({ type: 'transfer', to: String(to).trim(), amount: a });
  }
  /** Pay 2-500 recipients with one transaction (one signature): outputs [{ to, amount }]. */
  sendMany({ outputs }) {
    const b = require('../core/engine').batchPayment(outputs);
    if (b.total + b.fee > this.account.b) throw new Error('insufficient balance');
    return this._submit({ type: 'multi_transfer', data: b.data, fee: b.fee });
  }
  stake({ amount }) {
    const a = toMicro(amount);
    if (a + PARAMS.MIN_FEE > this.account.b) throw new Error('insufficient balance');
    return this._submit({ type: 'stake', amount: a });
  }
  unstake({ amount }) {
    return this._submit({ type: 'unstake', amount: toMicro(amount) });
  }
  unjail() {
    return this._submit({ type: 'unjail' });
  }
  /** endpoint: "host:port" or a disguised "wss://domain/secret"; wgPort: the node's --vpn-server port, to offer VPN tunnels. */
  registerWebhost({ endpoint, wgPort }) {
    const data = { endpoint: String(endpoint || 'node.umbra:7447'), kemPub: C.toHex(this.wallet.kemPublicKey) };
    if (wgPort !== undefined) data.wg = { port: +wgPort };
    return this._submit({ type: 'register_webhost', data });
  }
  vpnEnable({ killSwitch, twoHop, threeHop, pad } = {}) {
    this._hopsChosen(twoHop);
    // (hosts: with the kill switch their names are looked up before the firewall closes)
    const r = this.vpn.enable({
      killSwitch,
      twoHop,
      threeHop,
      pad,
      hosts: this.mesh && this.mesh.keepHosts ? this.mesh.keepHosts() : [],
    });
    setTimeout(() => this._dialWebhosts(), 500);
    return r;
  }
  addSite({ url }) {
    return this._submit({ type: 'register_site', data: { url: String(url).trim() } });
  }
  setLiveCover({ enabled, intensity }) {
    this.cover.setEnabled(enabled, intensity);
    return { enabled: this.cover.enabled, intensity: this.cover.intensity };
  }

  /** The ISP-side model, fed with this device's measured decoy rate and VPN time. */
  ispView({ realPerHour = 30, target = 0.9 } = {}) {
    const r = this.cover.rate();
    const vpnShare = this.mesh && this.mesh.vpnShare ? this.mesh.vpnShare() : 0;
    const decoys = this.cover.enabled || r.visitsPerHour ? (r.visitsPerHour ?? r.target) : 0;
    return {
      ...ispView({ realPerHour: +realPerHour, decoysPerHour: decoys, vpnShare, target: +target }),
      measured: {
        decoysPerHour: r.visitsPerHour,
        coverOn: this.cover.enabled,
        intensity: this.cover.intensity,
        hoursOn: r.hours,
        bytesPerHour: r.bytesPerHour,
        vpnShare,
      },
    };
  }
  requestFaucet() {
    if (!this.p2p.peers.size) throw new Error('not connected to any peers yet');
    this.p2p.gossip('faucet', { address: this.wallet.address, t: Date.now() });
    this._log('tx', 'Asked the network faucet for test UMB; it arrives in the next block or two if a faucet is online');
    return { asked: true };
  }
  async vpnStatus() {
    return {
      available: true,
      ...this.vpn.info(),
      pay: this.vpnPayView(),
      data: this.dataView(),
      countries: this.countryView(), // ("country" is where the tunnel comes out)
      stay: !!(this.meta && this.meta.vpnStay),
      oneHop: this._oneHop(),
      steady: this._steady(),
      decoy: !!(this.mesh && this.mesh.decoy),
      probe: await this.vpn.probe(),
    };
  }
  /**
   * A limit for the day's data, for a line that is paid for by the gigabyte (the VPN page, or
   * "dailyLimitGb" in network.json): from 85% of it on, this wallet's stand-in sessions stop
   * until midnight UTC (network/bandwidth.js). The chain's own traffic is never held back.
   */
  _startDataLimit() {
    clearInterval(this.bwTimer);
    if (this.budget) this.budget.save();
    this.budget = null;
    this.mesh.standInOk = () => !this.budget || this.budget.level === 'ok';
    const gb = this.dataLimit();
    if (!gb) return;
    this.budget = new DailyBudget(gb * 1e9, path.join(this.dir, 'bandwidth.json'));
    const total = () => this.p2p.netIn + this.p2p.netOut + this.cover.stats.bytes;
    let last = total();
    this.bwTimer = setInterval(() => {
      const now = total();
      this.budget.add(now - last);
      last = now;
      this.budget.save();
    }, 10_000);
    this.bwTimer.unref?.();
  }
  /** Keep the webhost that websites see (VPN page, "Stay signed in"). */
  _staying() {
    if (!this.meta || !this.meta.vpnStay) return null;
    return {
      get: () => (typeof this.meta.vpnStayAt === 'string' ? this.meta.vpnStayAt : null),
      set: (a) => {
        if (this.meta.vpnStayAt === a) return;
        this.meta.vpnStayAt = a;
        this._wtSaveMeta();
      },
    };
  }
  setVpnStay({ on } = {}) {
    if (!this.running) throw new Error('wallet locked');
    this.meta.vpnStay = !!on;
    // (from the one in use now on)
    this.meta.vpnStayAt = on ? this._ccExit() : null;
    this._wtSaveMeta();
    this.mesh.stay = this._staying();
    return { on: !!on };
  }
  /** GB a day, or 0 for none. */
  dataLimit() {
    const own = this.meta && this.meta.dataLimitGb;
    const gb = +(own === undefined ? this.net.dailyLimitGb : own);
    return gb > 0 ? gb : 0;
  }
  setDataLimit({ gb } = {}) {
    if (!this.running) throw new Error('wallet locked');
    if (typeof gb !== 'number' || !(gb >= 0 && gb <= 10_000))
      throw new Error('the limit is a number of GB a day; 0 for none');
    this.meta.dataLimitGb = gb;
    this._wtSaveMeta();
    this._startDataLimit();
    return this.dataView();
  }
  dataView() {
    return {
      limitGb: this.dataLimit(),
      usedGb: this.budget ? this.budget.used / 1e9 : null,
      held: !!this.budget && this.budget.level !== 'ok',
    };
  }

  vpnDisable() {
    return this.vpn.disable();
  }
  /** The VPN page's figures: counts of this computer's own tunnel, never what is in it (vpn/meter.js). */
  vpnStats() {
    return this.meter.snapshot();
  }
  /** Other nodes, webhosts first ("Try other webhosts" on the VPN page). */
  findOthers() {
    if (!this.running) throw new Error('wallet locked');
    if (this.vpn.enabled && this.vpn.status.state === 'connected') return { searching: false }; // (not under a working tunnel)
    for (const p of [...this.p2p.peers.values()]) p.close('looking for others');
    this.mesh.forgetRefusals();
    setTimeout(() => this._dialWebhosts(), 300);
    return { searching: true };
  }
  /** "Is anything getting out around the VPN?": what this computer can see and try for itself (vpn/leakcheck.js). */
  async vpnCheck() {
    const n = this.net || {};
    this._leakMemory = this._leakMemory || {};
    return leakCheck({
      vpn: this.vpn,
      look: linkLook(),
      peers: this.p2p ? this.p2p.peerList() : [],
      fetchImpl: getBrowserFetch() || globalThis.fetch,
      traceUrl: n.leakCheckUrl === false ? false : n.leakCheckUrl || undefined,
      ipv6: n.leakCheckIpv6 !== false,
      memory: this._leakMemory,
      io: this.opts.leakIo,
    });
  }

  /* ---------- read models ---------- */
  overview() {
    const vals = this.lc.trusted.valList;
    const total = vals.reduce((t, [, s]) => t + s, 0);
    const f = this.wallet.address;
    const hs = this.lc.headers.slice(-60);
    const best = this._best();
    return {
      chainId: this.chainId,
      edition: this.edition,
      mode: 'network',
      light: true,
      height: this.lc.height,
      trust: this.trustStatus(),
      blockMs: this.net.blockMs || 4000,
      supply: PARAMS.TOTAL_SUPPLY / DECIMALS,
      reserve: this.reserve === null ? null : fmt(this.reserve),
      totalStaked: fmt(total),
      founder: {
        address: f,
        balance: fmt(this.account.b),
        staked: fmt(this.account.s),
        ...waitingView(this.unbonding, this.unbonds, this.lc.height, this.net.blockMs || 4000),
        isValidator: vals.some(([a]) => a === f),
        isWebhost: this.webhosts.has(f),
        blocksProposed: this.account.p || 0,
        isFounder: this.genesis.founder === f,
        jailedUntil: this.account.j ?? null,
        missed: this.account.m || 0,
        nonce: this.account.n,
        pending: this.pendingTx.size,
        verifiedAt: this.accountHeight,
      },
      allocation: [
        { label: 'Founder wallet', value: 100_000_000 },
        { label: 'Protocol reserve', value: 860_000_000 },
        { label: 'Bootstrap validators', value: 40_000_000 },
      ],
      validators: vals.map(([a, s]) => ({
        address: a,
        stake: fmt(s),
        share: s / total,
        you: a === f,
        webhost: this.webhosts.has(a),
        proposed: 0,
        missed: 0,
      })),
      jailed: [],
      service: {
        stakingPercent: this.params.stakingRewardPercent,
        webhostPercent: 100 - this.params.stakingRewardPercent,
        epoch: epochOf(this.lc.height, this.params),
        epochBlocks: this.params.serviceEpoch,
        blocksLeft: this.params.serviceEpoch - (this.lc.height % this.params.serviceEpoch),
        ...this._poolView(),
        pendingReceipts: 0,
        earnings: { total: 0, last: null },
        minBalance: this.params.receiptMinBalanceUmb,
        receiptsSigned: this.mesh.stats.receiptsSigned,
      },
      webhosts: [...this.webhosts.entries()].map(([a, w]) => ({
        address: a,
        endpoint: w.endpoint,
        since: w.since,
        you: a === f,
        vpn: !!w.wg,
      })),
      sites: this.sites.map((url) => ({ url, addedBy: 'network', height: 0 })),
      mempool: this.pendingTx.size,
      publicRoute: this._prView(), // how payments that show this wallet's address leave
      lookups: this.asker.status(), // how this wallet asks about its addresses (network/ask.js)
      shielded: (() => {
        const v = this.shieldedOverview();
        return { on: v.on, available: v.available, balance: v.balance || 0, pending: v.pending || 0, pool: v.pool };
      })(),
      storage: { bytes: this.savedBytes },
      // (only where the header before is known: a wallet that caught up in one step has a gap)
      blockTimes: hs
        .slice(1)
        .map((h, i) =>
          h.height === hs[i].height + 1 ? { h: h.height, ms: h.timestamp - hs[i].timestamp, txs: h.txCount } : null,
        )
        .filter(Boolean),
      liveCover: this.cover.enabled,
      coverStats: this.cover.stats,
      network: {
        nodeId: this.p2p.id,
        port: 0,
        listening: false,
        peers: this.p2p.peerList(),
        bestPeerHeight: Math.max(this.lc.height, best ? best.height || 0 : 0),
        consensus: { height: this.lc.height + 1, round: 0, step: 'light', validator: false },
        genesisHash: this.genesis.hash,
        vpn: this.vpn.info(),
        vpnServer: null,
      },
      params: {
        minValidatorStake: fmt((this.genesis.params || {}).minValidatorStake ?? PARAMS.MIN_VALIDATOR_STAKE),
        maxValidators: (this.genesis.params || {}).maxValidators || null,
        minWebhostStake: fmt(
          this._wtFeature('webhost-stake-2k')
            ? PARAMS.MIN_WEBHOST_STAKE_2K
            : this._wtFeature('webhost-stake-10k')
              ? PARAMS.MIN_WEBHOST_STAKE_LOW
              : PARAMS.MIN_WEBHOST_STAKE,
        ),
        blockReward: fmt(PARAMS.BLOCK_REWARD),
        minFee: fmt(PARAMS.MIN_FEE),
        unbonding: this._unstakeWait(),
        unbondingHours: hoursOf(this._unstakeWait(), this.net.blockMs || 4000),
      },
    };
  }
  /**
   * The webhost pool of this hour as a light wallet knows it. Its size follows from the
   * block height (every block of the period adds its share of the block reward), so nothing
   * is fetched for it. The customers are counted from the pay ledger, which only a wallet
   * that is a webhost reads (see _askProofs); for the others there is no head count (null).
   */
  _poolView() {
    const P = this.params;
    const h = this.lc.height;
    const ep = epochOf(h, P);
    const L = (this.serviceLeaf || {})[ep];
    const mine = this.webhosts.has(this.wallet.address);
    if (L && mine) {
      let n = this._svcCount;
      if (!n || n.leaf !== L) {
        let all = 0;
        let own = 0;
        for (const c in L.clients || {}) {
          all++;
          if (L.clients[c].includes(this.wallet.address)) own++;
        }
        n = this._svcCount = { leaf: L, all, own };
      }
      return { pool: fmt(L.pool || 0), customers: n.all, myCustomers: n.own };
    }
    // blocks of this period so far (block 0, the genesis, pays nothing), each adding the pool's share
    const blocks = h - ep * P.serviceEpoch + 1 - (ep === 0 ? 1 : 0);
    const perBlock = PARAMS.BLOCK_REWARD - Math.floor((PARAMS.BLOCK_REWARD * P.stakingRewardPercent) / 100);
    const paid = this.reserve === null || this.reserve >= PARAMS.BLOCK_REWARD; // (the reserve still pays the full reward)
    // (with "pay-leaves" a webhost's wallet has the two head counts by proof: see _askProofs)
    const n = mine && this.payCounts && this.payCounts.ep === ep ? this.payCounts : null;
    return {
      pool: paid ? fmt(Math.max(0, blocks) * perBlock) : null,
      customers: n ? n.all : null,
      myCustomers: n ? n.own : 0,
    };
  }

  /** Blocks unstaked coins wait, by the rules this wallet has seen proof of. */
  _unstakeWait() {
    const P = { ...DEFAULT_PARAMS, ...(this.genesis.params || {}) };
    return this._wtFeature('unstake-wait') ? P.unbondingBlocks : PARAMS.UNBONDING_BLOCKS;
  }

  _summary(h) {
    return {
      height: h.height,
      hash: h.hash,
      prevHash: h.prevHash,
      proposer: h.proposer,
      timestamp: h.timestamp,
      txCount: h.txCount || 0,
      stateRoot: h.stateRoot,
      sigBytes: 0,
      commitSigs: h.commitSigs || 0,
      round: h.round || 0,
    };
  }
  blocks({ limit = 40 } = {}) {
    return this.lc.headers
      .slice(-limit)
      .reverse()
      .map((h) => this._summary(h));
  }

  /** Block details are fetched on demand and checked against the verified header. */
  async block({ height }) {
    const h = this.lc.headers.find((x) => x.height === height);
    if (!h) throw new Error('that block is older than this light wallet keeps');
    const base = this._summary(h);
    if (!h.txCount) return { ...base, txs: [] };
    const peer = this._best();
    if (!peer) return { ...base, txs: [], note: 'not connected' };
    const id = nodeCrypto.randomBytes(8).toString('hex');
    const b = await new Promise((resolve) => {
      this.waiters.set(id, resolve);
      peer.send('getblock', { id, height });
      setTimeout(() => {
        this.waiters.delete(id);
        resolve(null);
      }, 8000);
    });
    const { blockHash, txRootOf } = require('../core/chain');
    if (!b || blockHash(b) !== h.hash || txRootOf(b.txs) !== b.txRoot)
      return { ...base, txs: [], note: 'could not fetch a verified copy' };
    return {
      ...base,
      txs: b.txs.map((t) =>
        t.type === 'shielded'
          ? SH.viewOf(t, fmt) // a private payment: only what it shows in public
          : HL.HTLC_TYPES.has(t.type)
            ? // a hash lock, its claim or its refund. A light wallet keeps no index of old blocks, so a claim
              // or refund shows whom it pays only when its lock was made in this same block.
              HL.viewOf(t, fmt, (id) => {
                const made = b.txs.find((x) => x.type === 'htlc_lock' && HL.lockId(x.from, x.nonce) === id);
                return made
                  ? { from: made.from, to: made.to, amount: made.amount, hash: made.data.hash, until: made.data.until }
                  : null;
              })
            : {
                id: t.id,
                type: t.type,
                from: t.from,
                to: t.to,
                amount: t.amount ? fmt(t.amount) : 0,
                fee: fmt(t.fee),
                nonce: t.nonce,
                data: t.data && { url: t.data.url, endpoint: t.data.endpoint },
              },
      ),
    };
  }

  meshSnapshot() {
    return this.mesh.snapshot();
  }
  recentEvents() {
    return this.events.slice(-400);
  }
  _log(kind, text, extra = {}) {
    // (fine: every step on the way, for the console at the foot of the window and not for the short list of events)
    const e = { t: Date.now(), kind, text, local: !!extra.local, ...(extra.fine ? { fine: true } : {}) };
    this.events.push(e);
    if (this.events.length > 500) this.events.splice(0, this.events.length - 500);
    this.emit('event', e);
  }
}

addWalletTools(LightEngine);
addPublicRoute(LightEngine);
addShieldedWallet(LightEngine); // private payments: the wallet (core/shielded-wallet.js)...
addOwnDns(LightEngine);
addExitCountry(LightEngine);
addEntries(LightEngine);
addPayAccount(LightEngine);
addLightShielded(LightEngine); // ...and following them without the chain (light/shielded.js)
// "check for updates" (only when asked; see core/updates.js)
LightEngine.prototype.checkForUpdate = function checkForUpdate() {
  return require('../core/updates').checkForUpdate({ url: this.opts.updateUrl }); // the address is fixed, never taken from the page
};

module.exports = { LightEngine };
