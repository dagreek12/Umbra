'use strict';
/**
 * UmbraEngine: a full node. Owns the chain (backed by the block database), the
 * wallet, consensus, networking, the privacy mesh, the system-wide VPN, live
 * cover traffic and the optional public API. Light wallets use LightEngine
 * (src/light/engine.js) instead, which exposes the same methods.
 *
 * Modes:
 *  - devnet  : everything on one machine; local validators sign every block. For
 *              demos and the customer "preview".
 *  - network : a real peer-to-peer network started from a shared genesis.json.
 */
const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');
const C = require('./crypto');
const {
  Chain,
  PARAMS,
  DECIMALS,
  RESERVE_ADDRESS,
  ADDR_RE,
  signTx,
  signTxWithFee,
  headerOf,
  epochOf,
  verifyReceipt,
  txId,
  txBytes,
  shieldedUnits,
  blockHash,
  txRootOf,
  markTxVerified,
  checkTxSig,
  txFieldsOk,
  txSigJob,
  TX_VERSION,
  verifySig,
  valHashOf,
  webhostStakeAt,
} = require('./chain');
const { createVerifier } = require('./verify-pool');
const { TxRelay } = require('../network/txrelay');
const { Reporter, checkReport, bodyOf: reportBodyOf, TrafficBook, REPORT_EVERY_MS } = require('../network/traffic');
const M = require('./merkle');
const { GeoIP } = require('../network/geoip');
const { DailyBudget, RateBudget } = require('../network/bandwidth');
const { hostOf, known } = require('../p2p/dns-cache');
const { Keystore, newKeypair, serializePlain, deserializePlain, loadNodeKey, writeDurably } = require('./wallet');
const { BlockStore } = require('../storage/blockstore');
const { decodeBlock } = require('../storage/blockcodec');
const { Mesh } = require('../network/mesh');
const { NetMesh, CAP_HOP, CAP_HOP3 } = require('../network/net-mesh');
const { PrivateRoute, routeOptions, ttlFor, CAP: ROUTE_CAP, CAP_PUBLIC } = require('../network/route');
const { Asker, CAP: ASK_CAP, CAP_DNS } = require('../network/ask');
const { CAP: CAP_FRONT } = require('../network/front');
const { CAP: CAP_STEADY } = require('../network/steady');
const { CAP: CAP_LIKE } = require('../network/standin');
const { CAP: CAP_STREAM, Exit } = require('../network/streams');
const { FreshKeys } = require('../network/fresh-keys');
const { Browsing } = require('../network/browsing');
const { CoverTraffic, getBrowserFetch } = require('../network/cover-traffic');
const { linkLook } = require('../p2p/ws');
const { ispView } = require('../network/isp-view');
const { Tendermint, proposalBytes } = require('../consensus/tendermint');
const { P2PNode, DEFAULT_CAPS } = require('../p2p/node');
const { consId, blockId, blockHeightOf } = require('../network/gossip-ids');
const { decodeTx } = require('./txcodec');
const { Upstream } = require('../vpn/dns');
const { addPayAccount } = require('./pay-account');
const { addEntries } = require('../network/entries');
const { addOwnDns } = require('../vpn/own-dns');
const { VpnController, ownerOf } = require('../vpn/controller');
const { keepLinksOutside, showsSender } = require('../vpn/outside');
const { leakCheck } = require('../vpn/leakcheck');
const { TunnelMeter } = require('../vpn/meter');
const { ServerKeeper } = require('../vpn/server-keeper');
const { VpnServer } = require('../vpn/server');
const { startApi } = require('../api/server');
const { startMetrics } = require('../api/metrics');

const BLOCK_MS = 4000;
const { TXPOS, BLOCK_TX_VIEW, sigBytes, sigAlgOf } = require('./explorer');
const SNAPSHOT_EVERY = 200;
// a devnet made by an older version is replaced (4: private payments on from block 0; 5: their
// rules changed: payments of three sizes, and the records light wallets read; 6: a private
// payment's ID covers its proof by hash, and proposers take turns by stake; 7: unstaked coins
// wait (now 21 days), and an account's public key is a leaf of its own; 8: the webhost pay ledger
// in leaves of its own, and a state tree of a million buckets, as a new network has; 9: proofs
// of private payments in the second form, "faster-proofs")
const DEVNET_VERSION = 9;
// --cover levels: decoy visits (core/cover-traffic), contacts per mesh tick, chaff gap on disguised links
const COVER_LEVELS = {
  off: { boost: 1, chaffMs: 400 },
  low: { boost: 1, chaffMs: 400 },
  medium: { boost: 1, chaffMs: 400 },
  high: { boost: 2, chaffMs: 200 },
  spam: { boost: 4, chaffMs: 100 },
};
// catch-up blocks travel as parts of at most this size (frames are capped at 32 MB)
const SYNC_PART = 8 * 1024 * 1024;
/** What a service receipt is good for: one customer in one pay period (the webhost is the node itself). */
const pairOf = (r) => r.epoch + ':' + r.client;
// requests whose answers cost this node work or bandwidth (see _direct)
const HEAVY = new Set([
  'getblocks',
  'getheaders',
  'gettip',
  'getproof',
  'getsites',
  'getblock',
  'getlightcp',
  'getnotes',
  'getnoteenc',
]);
const SNAP_PART = 3 * 1024 * 1024; // of a snapshot's files, sent to a node starting from a checkpoint
// A node of a release before 1.0.0 asks for the state as one JSON text, holds all of it and
// reads it in one piece: such a text is sent only up to this length, in parts of 4 MB as
// those releases sent theirs. And only on a network whose rules they know: none whose bit
// is 8 or higher in force (the rules that came with 1.0.0 and later), and the state tree
// of 65,536 buckets that they build.
const OLDER_TEXT_MAX = 256 * 1024 * 1024;
const OLDER_TEXT_PART = 4 * 1024 * 1024;
const OLDER_RULE_BITS = 8;
const SYNC_REPLY_BYTES = 32 * 1024 * 1024; // per getblocks reply (at least one block)
const SYNC_MAX_PARTS = 64;
const MAX_REPLY_JSON = 24 * 1024 * 1024; // JSON replies older peers and light wallets can take
const HEX64 = /^[0-9a-f]{64}$/;
const PROPOSAL_KEYS = ['kind', 'height', 'round', 'validRound', 'block', 'proposer', 'sig']; // (a proposal's, in the order consensus writes them)
const HEX_TEXT = /^[0-9a-f]+$/;
const headerView = (b) => {
  if (!b || typeof b !== 'object') return b;
  const { txs: _txs, txIds: _txIds, ...h } = b;
  return h;
}; // what light wallets get
const CHAIN_IDS = { founder: 'umbra-devnet-1', customer: 'umbra-preview-1' };
const CHAIN_ID = CHAIN_IDS.founder;
const FAUCET_UMB = 150_000;
const DEFAULT_SITES = [
  'https://www.wikipedia.org',
  'https://www.gnu.org',
  'https://www.mozilla.org',
  'https://www.python.org',
  'https://www.kernel.org',
  'https://www.debian.org',
  'https://archive.org',
  'https://www.openstreetmap.org',
  'https://www.gutenberg.org',
  'https://www.nasa.gov',
  'https://www.bbc.com',
  'https://www.reuters.com',
  'https://news.ycombinator.com',
  'https://www.weather.gov',
  'https://www.nationalgeographic.com',
  'https://developer.mozilla.org',
  'https://www.w3.org',
  'https://www.eff.org',
  'https://www.torproject.org',
  'https://www.apache.org',
];

const { fmt, toMicro, batchPayment, hoursOf, waitingView } = require('./amount');
const { addWalletTools } = require('./wallet-tools');
const { addShieldedWallet } = require('./shielded-wallet');
const { addPublicRoute } = require('./public-route');
const { addShieldedNode } = require('./shielded-node');
const SH = require('./shielded');
const HL = require('./htlc');
const { ZkPool } = require('../zk/pool');
const U = require('./upgrades');
const { fromPhrase, chooseAlg } = require('./phrase');
/** Whether a transaction's own public key hashes to its sender's address (first-use transactions). */
function keyIsSenders(tx) {
  try {
    const enc = tx.v === TX_VERSION ? 'base64' : 'hex';
    const pub = Buffer.from(tx.pubKey, enc);
    if (pub.toString(enc) !== tx.pubKey) return false; // the canonical text only, as the checker requires
    return C.addressFromPub(new Uint8Array(pub.buffer, pub.byteOffset, pub.length)) === tx.from;
  } catch (_) {
    return false;
  }
}

class UmbraEngine extends EventEmitter {
  constructor(dataDir, opts = {}) {
    super();
    this.dir = dataDir;
    this.opts = { blockMs: BLOCK_MS, meshTickMs: 600, edition: 'founder', mode: 'devnet', network: null, ...opts };
    this.edition = this.opts.edition === 'customer' ? 'customer' : 'founder';
    this.mode = this.opts.mode === 'network' ? 'network' : 'devnet';
    this.keystore = new Keystore(dataDir);
    this.dbDir = path.join(dataDir, 'db');
    this.devnetFile = path.join(dataDir, 'devnet-validators.json');
    this.nodeKeyFile = path.join(dataDir, 'node-key.json');
    this.faucetFile = path.join(dataDir, 'faucet-log.json');
    // Customer receipts waiting to be claimed (webhosts). On disk as a journal: each receipt is
    // added as one line when it arrives, and the file is written out again only once more
    // lines than receipts have gone stale. (It used to be one JSON file written whole for
    // every receipt: 11 KB a receipt, so megabytes per tunnel on a busy webhost.)
    this.receiptsFile = path.join(dataDir, 'service-receipts.log');
    this.receiptsOldFile = path.join(dataDir, 'service-receipts.json'); // as 0.6.2 and older kept them
    // a block this node must find at its height when it catches up ("height:hash", from
    // a source its operator trusts): network.trust, or --trust for scripts/node.js
    this._trustCp = null;
    if ((opts.network || {}).trust) this._trustCp = require('../light/client').parseCheckpoint(opts.network.trust);
    this.receipts = new Map(); // sid -> receipt
    this.receiptFor = new Map(); // "<period>:<customer>" -> the sid of the receipt held for it (one each)
    this.receiptsWait = new Map(); // sid -> the height before which a receipt is not tried again
    this.receiptsChecked = new WeakSet(); // receipts whose signature has been checked in this run
    this.receiptsStale = 0; // lines in the journal for receipts no longer held
    this.earnings = { lastPayout: null, total: 0 };
    this.wallet = null;
    this.faucet = null;
    this.validators = [];
    this.events = [];
    this.ownPublic = new Set(); // this wallet's own recent transactions that show its address (see _ownTx)
    this.ownSent = new Map(); // this wallet's own transactions still waiting for a block: id -> { at, n } (see _offerAgain)
    this.running = false;
    this.lastSyncAsk = 0;
    if (this.mode === 'network') {
      const n = this.opts.network || {};
      this.genesis = typeof n.genesis === 'object' ? n.genesis : JSON.parse(fs.readFileSync(n.genesis, 'utf8'));
      this.chainId = this.genesis.chainId;
    } else {
      this.chainId = CHAIN_IDS[this.edition];
    }
  }

  get founder() {
    return this.wallet;
  }
  get light() {
    return false;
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
      mode: this.mode,
      light: false,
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

  /* ---------- first run ---------- */
  /** opts.sig: the wallet's signature parameter set ('ml-dsa-65' by default, or 'ml-dsa-44'). */
  setup(password, { sig } = {}) {
    // the app passes { password, sig } as one argument
    if (password && typeof password === 'object') ({ password, sig } = password);
    if (this.keystore.exists()) throw new Error('already set up');
    const owner = this.keystore.create(password, { sig });
    if (this.mode === 'devnet') this._makeDevnet(owner);
    const st = this.unlock(password);
    if (this.mode === 'devnet') this._previewFaucet();
    return st;
  }

  /**
   * Re-make a wallet from its 24-word recovery phrase: { password, words, sig }. sig is only
   * needed for the rare phrase that fits both parameter sets (see core/phrase.js).
   */
  restore({ password, words, sig } = {}) {
    if (this.keystore.exists()) throw new Error('already set up');
    const { seed, algs } = fromPhrase(words);
    const owner = this.keystore.restore(password, seed, chooseAlg(algs, sig));
    if (this.mode === 'devnet') this._makeDevnet(owner);
    this._fromPhrase = true; // (core/shielded-wallet.js looks for private addresses that were given out)
    const st = this.unlock(password);
    if (this.mode === 'devnet') this._previewFaucet();
    return st;
  }

  /** Devnet: fresh genesis around the wallet (founder) or a throwaway faucet key (customer preview). */
  _makeDevnet(owner) {
    const P = C.provider();
    const faucet = this.edition === 'customer' ? newKeypair() : null;
    const founder = faucet || owner;
    const bootstrap = [];
    const devnet = [];
    for (let i = 0; i < 4; i++) {
      const kp = newKeypair();
      const kem = P.kem.keygen();
      bootstrap.push({
        address: kp.address,
        pubKey: C.toHex(kp.publicKey),
        webhost: { endpoint: `bootstrap-${i + 1}.umbra.devnet:7447`, kemPub: C.toHex(kem.publicKey) },
      });
      devnet.push({ ...serializePlain(kp), kemSecretKey: C.toHex(kem.secretKey) });
    }
    const genesis = Chain.buildGenesis({
      chainId: this.chainId,
      timestamp: Date.now(),
      founder: founder.address,
      founderPubKey: C.toHex(founder.publicKey),
      bootstrap,
      sites: DEFAULT_SITES,
      // a new test network starts with every feature on, and with the rules of a real one,
      // its state tree of a million buckets included (make-genesis.js writes the same)
      // (devnetParams: for tests that cannot wait, such as 21 days for unstaked coins)
      params: { features: Object.keys(U.FEATURES), stateTreeBits: 20, ...(this.opts.devnetParams || {}) },
    });
    const record = {
      note: 'DEVNET ONLY - unencrypted local validator keys',
      version: DEVNET_VERSION,
      genesis,
      validators: devnet,
    };
    if (faucet) record.faucet = serializePlain(faucet);
    fs.rmSync(this.dbDir, { recursive: true, force: true });
    writeDurably(this.devnetFile, JSON.stringify(record, null, 2));
    this.needsPreviewFaucet = !!faucet;
  }

  _previewFaucet() {
    if (!this.faucet || !this.needsPreviewFaucet) return;
    this.needsPreviewFaucet = false;
    const tx = signTx(
      {
        type: 'transfer',
        to: this.wallet.address,
        amount: FAUCET_UMB * DECIMALS,
        nonce: this.chain.nextNonce(this.faucet.address),
        fee: PARAMS.MIN_FEE,
      },
      this.faucet,
      this.chainId,
      { withPubKey: !this.chain.knowsKey(this.faucet.address) },
    );
    this.chain.submitTx(tx);
    this._log('tx', `Preview faucet is sending you ${FAUCET_UMB.toLocaleString('en-US')} test UMB in the next block`);
  }

  _openChain(genesis) {
    const n = this.opts.network || {};
    const store = new BlockStore(this.dbDir, {
      keepSignatures: n.keepSignatures ?? this.opts.keepSignatures ?? 1_000, // 1,000-2,000 blocks keep them (segments of 1,000)
      keepBodies: n.pruneBodies ?? this.opts.pruneBodies ?? 0, // 0: keep every block (see storage/blockstore.js)
      ...(this.opts.segmentSize ? { segmentSize: this.opts.segmentSize } : {}), // tests only: every node uses 1,000
      archive: !!(n.archive || this.opts.archive),
      syncWrites: this.mode === 'devnet',
    });
    // (the keys stay in the key log: only where each lies is read)
    const snap = store.count() ? store.latestSnapshot(store.count() - 1, { keyBytes: 'places' }) : null;
    try {
      const chain = new Chain(genesis, { store, snapshot: snap });
      chain.replayStored();
      return chain;
    } catch (e) {
      if (!snap || store.firstFullBlock() > 0) {
        store.close();
        if (snap)
          e.message +=
            ' (this node has no blocks from genesis to re-check from: start it again from a checkpoint, see "State sync" in LAUNCH.md)';
        throw e;
      }
      this._log('chain', `Snapshot unusable (${e.message}); re-verifying from genesis`);
      store.forgetKeys(); // (the key log was read for that snapshot: the next one writes it out again)
      const chain = new Chain(genesis, { store });
      chain.replayStored();
      return chain;
    }
  }

  _loadChain() {
    // the previous file format (chain.jsonl) can't be read by this version
    const legacy = path.join(this.dir, 'chain.jsonl');
    if (fs.existsSync(legacy)) fs.renameSync(legacy, legacy + '.old-format');
    if (this.mode === 'devnet') {
      let dv = null;
      try {
        dv = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
      } catch (_) {
        /* missing */
      }
      if (!dv || dv.version !== DEVNET_VERSION || !dv.genesis) {
        const was = dv && dv.version;
        this._makeDevnet(this.wallet);
        dv = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
        this._log(
          'chain',
          was === 8
            ? 'Devnet reset: in this version private payments carry a proof that checks in about 60% of the time ("faster-proofs"), so a block holds more of them. A test network has it from its first block, so a fresh devnet was created around your wallet'
            : was === 3
              ? 'Devnet reset: this version adds private payments, which a test network has from its first block, so a fresh devnet was created around your wallet'
              : was === 4
                ? 'Devnet reset: the rules for private payments changed in this version (a payment can spend up to eight notes, and light wallets can use them), so a fresh devnet was created around your wallet'
                : was === 7
                  ? 'Devnet reset: in this version the webhost pay ledger is kept in leaves of its own (a customer counts once for a webhost in a pay period), and a new network has a state tree of a million buckets. A test network has both from its first block, so a fresh devnet was created around your wallet'
                  : was === 6
                    ? "Devnet reset: in this version unstaked coins wait 21 days (and the penalty for signing two blocks reaches them), the state tree keeps an account's public key in a leaf of its own, the webhost pay ledger is kept in leaves of its own, and a large payment pays the minimum fee once for every 8 KB it takes up. A test network has all of these from its first block, so a fresh devnet was created around your wallet"
                    : was === 5
                      ? 'Devnet reset: in this version validators take turns proposing blocks by stake, and old proofs of private payments can be removed from storage. A test network has both from its first block, so a fresh devnet was created around your wallet'
                      : 'Devnet reset: this version uses a new block format, so a fresh devnet was created around your wallet',
        );
      }
      this.devnetRecord = dv;
      this.genesis = dv.genesis;
      try {
        this.chain = this._openChain(dv.genesis);
      } catch (e) {
        this._makeDevnet(this.wallet);
        this.devnetRecord = JSON.parse(fs.readFileSync(this.devnetFile, 'utf8'));
        this.genesis = this.devnetRecord.genesis;
        this.chain = this._openChain(this.genesis);
        this._log('chain', `Devnet data was unreadable (${e.message}); started a fresh devnet`);
      }
    } else {
      this.chain = this._openChain(this.genesis);
      // a chain this node already holds past the block it was told to expect: it must be that block
      const cp = this._trustCp;
      const hd = cp && cp.height <= this.chain.height ? this.chain.getHeader(cp.height) : null;
      if (hd && hd.hash !== cp.hash)
        throw new Error(
          `the chain stored in ${this.dir} has another block at #${cp.height} than the one this node was told to expect (${cp.hash.slice(0, 16)}…): it is not the network's chain. Move that folder away and start again.`,
        );
    }
    this._log(
      'chain',
      `Chain verified: tip #${this.chain.height}, ${(this.chain.store.sizeBytes() / 1024).toFixed(0)} KB on disk`,
    );
  }

  /* ---------- unlock + start ---------- */
  unlock(password) {
    if (this.running) return this.status();
    this.wallet = this.keystore.unlock(password);
    this._wtInit(); // receive addresses, contacts, shared accounts (core/wallet-tools.js)
    this._shInit(); // keys for private payments (core/shielded-wallet.js)
    this._loadChain();
    this._shLogOpen(); // the records of private payments, for this wallet and for light wallets (core/shielded-node.js)
    const n = this.opts.network || {};
    // proofs of private payments are made and checked on worker threads (started on first use)
    this.zkPool = new ZkPool({
      seg: SH.SEG,
      ringBits: SH.RING_BITS,
      threads: n.zkThreads ?? this.opts.zkThreads,
      // arriving proofs that may wait for a worker: as much work as the private payments this
      // node is willing to hold (three blocks' room, by the room each takes), and at most as
      // many as that many of the smallest
      waiting: Math.max(64, this.chain.maxShieldedPending),
      waitingUnits: this.chain.maxShieldedPendingUnits,
    });
    {
      const NZ = require('../zk/native');
      this._log(
        'node',
        NZ.native()
          ? 'Proofs of private payments are checked with the native code (src/zk/native)'
          : `Proofs of private payments are checked without the native code (${NZ.why()})`,
      );
    }
    const noSignal = n.noSignal ?? this.opts.noSignal;
    const signal = n.signal ?? this.opts.signal; // experimental upgrades this validator does vote for
    if (noSignal || signal) this.chain.setSignal(noSignal || 'none', signal || ''); // see core/upgrades.js
    this.chain.pausePrivate = !!(n.pausePrivate ?? this.opts.pausePrivate); // see core/chain.js
    if (this.chain.pausePrivate)
      this._log(
        'node',
        'Private payments are paused here: this validator puts none in its blocks and does not vote for a block that has any (--pause-private)',
      );
    const getSites = () => this._siteList();
    this.cover = new CoverTraffic(getSites, new Browsing(this.wallet.secretKey));
    this.cover.on('event', (e) => this._log(e.kind, e.text));

    if (this.mode === 'devnet') {
      const dv = this.devnetRecord;
      this.validators = dv.validators.map((v) => ({ ...deserializePlain(v), kemSecretKey: C.fromHex(v.kemSecretKey) }));
      this.faucet = dv.faucet ? deserializePlain(dv.faucet) : null;
      if (this.faucet && this.chain.height === 0) this.needsPreviewFaucet = true;
      this.mesh = new Mesh({
        getSites,
        getWebhosts: () => this.chain.state.webhosts,
        getKemSecret: (addr) =>
          addr === this.wallet.address
            ? this.wallet.kemSecretKey
            : (this.validators.find((v) => v.address === addr) || {}).kemSecretKey,
        tickMs: this.opts.meshTickMs,
      });
    } else {
      this._setupNetwork();
    }
    this.mesh.on('event', (e) => this._log(e.kind, e.text, e));
    this.mesh.on('tick', (t) => this.emit('mesh', t));
    this.running = true;
    // --cover / network.cover: this node's cover level (decoys, contacts, chaff); off unless asked
    const level = (this.opts.network || {}).cover ?? this.opts.cover;
    if (level && level !== 'off' && COVER_LEVELS[level]) this.cover.setEnabled(true, level);
    this._applyCoverLevel(level || 'off');
    if (this.mode === 'devnet') this._previewFaucet();
    this._shSync(); // private payments made to this wallet while it was closed
    if (this.opts.autostart !== false) this.start();
    return this.status();
  }

  /**
   * A list made from one of the state's maps, made again only when that map has changed
   * (the committed state keeps its map objects from block to block, and each counts its writes).
   */
  _derived(name, map, make) {
    const all = this._derivedLists || (this._derivedLists = {});
    const c = all[name];
    if (c && c.map === map && c.version === map.version) return c.list;
    const list = make();
    all[name] = { map, version: map.version, list };
    return list;
  }
  /** The registered decoy sites. */
  _siteList() {
    const sites = this.chain.state.sites;
    return this._derived('sites', sites, () => [...sites.keys()]);
  }

  _nodeKey() {
    return loadNodeKey(this.nodeKeyFile, (t) => this._log('error', t));
  }

  _setupNetwork() {
    const n = this.opts.network || {};
    // signature checks: on OpenSSL's thread pool with native crypto, else on worker threads
    this.verifyPool = createVerifier(n.verifyThreads);
    // --plain (exchanges, payment services): blocks and transactions only. No cover traffic,
    // chance tunnels, chaff or VPN, and peers aren't told which wallet runs the node (the
    // proof of it would tie this server's address to that wallet's address)
    this.plain = !!n.plain;
    if (this.plain && (n.ws || n.vpnServer || (n.cover && n.cover !== 'off')))
      throw new Error(
        '--plain leaves out disguised links, the VPN server and cover traffic: drop --ws-path, --vpn-server and --cover',
      );
    // private payments are passed on by webhosts (network/route.js): a full node says it takes
    // part unless it is plain or was told not to ("routeRelay": false)
    // (how payments leave: the command line's --route, else what was chosen in the app, else network.json)
    const routeSet = routeOptions(this._prNet(this._routeNet(n)));
    if (routeSet.ttlBlocks === undefined) routeSet.ttlBlocks = ttlFor(n.blockMs ?? this.opts.blockMs);
    const passesOn = !this.plain && n.routeRelay !== false;
    // ("floodGossip": true, --flood-gossip: this node sends and is sent every vote and block
    // whole on every link, as every release before 1.8.0 did; for finding a fault)
    // ("plainGossip": true, --plain-gossip: votes and blocks are told of as in 1.8.0, with nothing
    // packed and every telling at once; for the same)
    const caps = n.floodGossip
      ? DEFAULT_CAPS.filter((c) => c !== 'lazy1')
      : n.plainGossip
        ? DEFAULT_CAPS.filter((c) => c !== 'pack1')
        : DEFAULT_CAPS;
    this.p2p = new P2PNode({
      chainId: this.chainId,
      genesisHash: this.genesis.hash,
      identity: this._nodeKey(),
      caps: [
        ...caps,
        ...(passesOn ? [ROUTE_CAP, CAP_PUBLIC, ASK_CAP] : []),
        ...(passesOn && n.dnsForOthers !== false ? [CAP_DNS] : []),
        ...(!this.plain && n.twoHop !== false ? [CAP_HOP, CAP_HOP3] : []),
        ...(!this.plain && n.vpnPadding !== false ? [CAP_FRONT] : []),
        ...(!this.plain && n.vpnSteady !== false ? [CAP_STEADY] : []),
        ...(!this.plain ? [CAP_LIKE] : []),
        ...(this._opensForOthers(n) ? [CAP_STREAM] : []),
      ],
      wallet: this.plain ? null : this.wallet,
      port: n.port ?? 7447,
      host: n.host || '0.0.0.0',
      listen: n.listen !== false,
      seeds: n.seeds || [],
      maxPeers: n.maxPeers || 24,
      // a node that serves the API lets in every node that connects (p2p/node.js), unless told not to
      openInbound: !!n.api && n.openPeers !== false,
      ws: n.ws || null,
      publicUrl: n.publicUrl || null,
      region: n.region || null,
      owner: n.owner || null,
      getHeight: () => this.chain.height,
    });
    // This node's wallet is shown to its peers only while it is a validator or a webhost, whose
    // addresses are public anyway and who are looked for by them. (The first message of a link
    // is not encrypted: anyone else's address in it told the whole path who runs this node.)
    this.p2p.showWallet = () => {
      const s = this.chain.state;
      const a = this.wallet.address;
      return s.stake(a) >= s.minStake || s.webhosts.has(a);
    };
    if (n.rekeyMs > 0) this.p2p.rekeyMs = +n.rekeyMs; // (tests)
    if (this.plain) this.p2p.quiet = true;
    if (n.plainGossip) this.p2p.lazyHoldMs = 0;
    this.traffic = new TrafficBook();
    // countries for the map from addresses, offline (network/geoip.js): only when a database is given
    this.geoip = null;
    if (n.geoip) {
      try {
        this.geoip = GeoIP.load(n.geoip);
        this._log('network', `Country database loaded: ${this.geoip.size.toLocaleString('en-US')} address ranges`);
      } catch (e) {
        this._log('network', `Could not read the country database ${n.geoip}: ${e.message}`);
      }
    }
    // transactions spread by announce-then-fetch, not floods (older peers still get floods)
    this.p2p.noFlood.add('tx');
    // Votes, proposals, decided blocks and traffic reports are passed on by telling peers who
    // has them (lazy1, p2p/node.js): a node gets each once instead of once from every peer.
    // Its own votes and proposals a validator still sends whole to all its peers, at once.
    // A decided block it only tells of: its peers were deciding it themselves, and those that
    // did not ask. (Peers without lazy1 are sent everything whole, as before.)
    // (pack1: a precommit's signature is text that later messages repeat, a proposal in the
    // previous block's commit and a decided block in that and in its own. A peer that was
    // sent the precommits gets those messages with "copy it from there" in their place.)
    const sigsOf = (c) => (c && Array.isArray(c.sigs) ? c.sigs.map((e) => e && e.s) : []);
    this.p2p.lazy.set('cons', {
      push: true,
      id: consId,
      part: (b) => (b && b.kind === 'vote' && b.type === 'precommit' ? b.sig : null),
      // (not of a proposal that is sent again: it has a number in it that no signature is over, see sound)
      parts: (b) =>
        b && b.kind === 'proposal' && b.block && b.resend === undefined ? sigsOf(b.block.lastCommit) : null,
      sound: (b, pt) => this._soundProposal(b, pt),
    });
    this.p2p.lazy.set('block', {
      push: false,
      id: blockId,
      has: (id) => this.chain.height >= blockHeightOf(id),
      parts: (b) => (b ? [...sigsOf(b.lastCommit), ...sigsOf(b.commit)] : null),
    });
    // (a traffic report repeats the node's key and its wallet's signature every minute: two
    // thirds of it. A node that has the report of the minute before is sent those as copies)
    const constOf = (b) => (b ? [b.dsaPub, b.walletSig] : null);
    this.p2p.lazy.set('netstat', {
      push: true,
      part: constOf,
      parts: constOf,
      renew: true,
      sound: (b, pt) => this._soundReport(b, pt),
    });
    this._copied = { h: -1, rounds: new Map() }; // proposals taken as copies for the height being decided: round -> the frame's hash
    this._reportCopied = new Map(); // node -> when a report of it was last taken as copies
    this._reportOk = new WeakSet(); // reports whose signatures were checked when they came as copies
    // (asked first for a message several peers have: validators' nodes, which have staked for
    // their place; a node that tells and does not send then delays nobody who has such a peer)
    this.p2p.lazyPrefer = (p) =>
      !!(p.wallet && this.consensus && this.consensus.vals && this.consensus.vals.has(p.wallet));
    // light wallets follow headers only: no consensus votes, traffic reports or faucet
    // requests, and blocks without their transaction lists (600 KB per block at full load)
    for (const k of ['cons', 'netstat', 'faucet']) this.p2p.lightViews.set(k, null);
    this.p2p.lightViews.set('block', headerView);
    // a block with transactions but no list of them is a light wallet's copy: useless to
    // full nodes, so it isn't passed on (older light wallets still relay what they get)
    this.p2p.relayFilter = (kind, body) => {
      if (kind !== 'block' || !body || typeof body !== 'object') return true;
      if (body.txCount > 0 && !Array.isArray(body.txIds) && !Array.isArray(body.txs)) return false;
      // A committed block this node has already: it passed its own copy on when it took the
      // block (or the first copy that reached it), so the later copies stop here. Every
      // validator announces each block with its own set of precommits, so the copies don't
      // match byte for byte and used to cross the network over and over (an ID per
      // transaction each time: a fifth of a validator's traffic at full load).
      if (Number.isInteger(body.height) && body.height <= this.chain.height) return false;
      return this._notSigners(body);
    };
    this.p2p.on('blockpart', (peer, buf) => this._onBlockPart(peer, buf));
    this.relay = new TxRelay({
      p2p: this.p2p,
      chainId: this.chainId,
      txId,
      find: (id) => this._findTx(id) || null,
      have: (id) => !!this._findTx(id),
      receive: (tx, peer) => this._intake(tx, peer),
      batchDone: () => this._fillWaiting(),
      again: (id, peer) => this._lookAgain(id, peer),
    });
    this.p2p.on('txbatch', (peer, buf) => this.relay.onBatch(peer, buf));
    // (a payment of this node's own that shows its address is not announced on a link that
    // runs through the VPN: see vpn/outside.js)
    this.chain.onAccept = (tx) => {
      // (a payment this node took off the private route is offered again like one of its own:
      // nobody else would, _offerAgain)
      if (this.routeOut && this.routeOut.delete(tx.id)) this.ownSent.set(tx.id, { at: this.chain.height, n: 0 });
      this.relay.announce(tx.id, null, this.ownPublic.has(tx.id) ? (p) => this.outsideVpn.viaVpn(p) : null);
    };
    this.consensus = new Tendermint({
      chain: this.chain,
      signer: this.wallet,
      send: (msg) => this.p2p.gossip('cons', this._compact(msg)),
      timeouts: n.timeouts,
      commitDelayMs: n.blockMs ?? this.opts.blockMs,
      // what this validator signs is on disk before it is signed, and it goes on from there
      // after a restart (consensus/journal.js); next to the wallet, outside the chain data
      journalDir: path.join(this.dir, 'consensus'),
      // (While blocks it fetched are being checked and applied, a validator votes on nothing.
      // For a minute at most: a check that never came back must not silence it for good.)
      catchingUp: () => !!this.syncBusy && Date.now() - (this.syncBusyAt || 0) < 60_000,
    });
    this.consensus.on('commit', (block, res) => this._onCommitted(block, 'consensus', res));
    this.consensus.on('log', (t) => this._log('chain', t));
    this.consensus.on('behind', () => this._askSync(false, true));
    this.consensus.on('evidence', (ev) => this._reportEvidence(ev));
    this.vpn =
      this.opts.vpnController ||
      new VpnController({
        helper: this.opts.vpnHelper,
        // (vpnTidy names the kind of app, "desktop" or "cli": only one of a kind runs on a data
        // folder at a time, so what carries its name with no VPN turned on is a leftover)
        owner: ownerOf(this.dir + (this.opts.vpnTidy ? ':' + this.opts.vpnTidy : '')),
        names: this._localNames(n),
        firewall: n.vpnFirewall !== false, // (network.json "vpnFirewall": false leaves the helper's firewall out)
      });
    this.vpn.on('step', (text, bad) => this._log(bad ? 'error' : 'vpn', text, { fine: true }));
    this.vpn.on('status', (s) => {
      this.emit('vpn', s);
      if (s.state === 'error') this._log('error', `VPN: ${s.error}`);
    });
    // (an earlier run that ended with the VPN on: its tunnel or firewall would still be there)
    if (this.opts.vpnTidy)
      this.vpn
        .tidy()
        .then((did) => did && this._log('net', 'Cleared the VPN tunnel and firewall an earlier run left behind'))
        .catch(() => {});
    // what the VPN page shows of the tunnel: counts of this computer's own traffic through it
    this.meter = new TunnelMeter({ vpn: this.vpn, read: this.opts.vpnMeterRead });
    this.meter.start();
    // this node's links, and the payments that show its wallet's address, stay outside the VPN
    this.outsideVpn = keepLinksOutside({ vpn: this.vpn, p2p: this.p2p, log: (k, t) => this._log(k, t) });
    if (n.vpnServer && n.vpnServer.enabled) {
      this.vpnServer = new VpnServer({
        dataDir: this.dir,
        port: n.vpnServer.port || 51820,
        dns: n.vpnServer.dns || '1.1.1.1',
        egress: n.vpnServer.egress,
        exec: this.opts.vpnServerExec,
      });
    }
    this.mesh = new NetMesh({
      p2p: this.p2p,
      getWebhosts: () => this.chain.state.webhosts,
      wallet: this.wallet,
      coverStats: () => this.cover.stats,
      vpn: this.vpn,
      vpnServer: this.vpnServer,
      tickMs: n.meshTickMs || 2500,
      // ("twoHop": false in network.json: this webhost passes no VPN tunnel on and takes none from another)
      hops: n.twoHop !== false,
      sameHost: !!n.routeSameHost,
      region: n.region || null,
      lifeMs: n.meshLifeMs,
      standIn: !!this.opts.standIn, // (a person's wallet, not a server: main.js says)
      receiptInfo: () => {
        const s = this.chain.state;
        const a = this.wallet.address;
        return {
          chainId: this.chainId,
          epoch: epochOf(this.chain.height + 1, this.chain.params),
          ...this._paySigner(s.bal(a) + s.stake(a) >= Math.round(this.chain.params.receiptMinBalanceUmb * DECIMALS)),
        };
      },
      plain: !!n.plain,
      // (after the peers themselves: the seeds, then the webhosts it may turn to next)
      keepHosts: () =>
        [...(n.seeds || []), ...[...this.chain.state.webhosts.values()].map((w) => w && w.endpoint)]
          .map(hostOf)
          .filter(Boolean),
    });
    this.mesh.pads = n.vpnPadding !== false;
    this.mesh.steadies = n.vpnSteady !== false;
    this._loadReceipts();
    this.mesh.on('receipt', (r) => this._onReceipt(r));
    // Private payments leave through a chance tunnel and are passed on by webhosts; when
    // this node is a registered webhost it passes other wallets' on (network/route.js).
    this.routeOut = new Set(); // payments this node took off the route, until its mempool has them
    this.route = new PrivateRoute({
      p2p: this.p2p,
      mesh: this.mesh,
      wallet: this.wallet,
      chainId: this.chainId,
      getWebhosts: () => this.chain.state.webhosts,
      getHeight: () => this.chain.height,
      // (back from the network: in this node's mempool because a peer sent it, or in a block)
      // (a payment with a number: once its number is used it is in a block, as this wallet signs one with each)
      isDone: (id, tx) =>
        this.chain.mempool.has(id) ||
        (tx && showsSender(tx) ? this.chain.state.nonce(tx.from) >= tx.nonce : this._shLanded(id)),
      deliver: (buf) => this._routeDeliver(buf),
      relay: passesOn,
      // (near the day's bandwidth limit, or no room under --rate-limit: no cover cells)
      sparing: () => !!this.p2p.quiet || !!(this.rate && !this.rate.room('out')),
      log: (k, t) => this._log(k, t),
      ...routeSet,
      ...(this.plain ? { mode: 'off', pubMode: 'off' } : {}),
    });
    this.p2p.extra = (p) => this.route.wantsLink(p);
    // short-lived keys for what webhosts open for others (network/fresh-keys.js)
    this.fresh = new FreshKeys({
      p2p: this.p2p,
      wallet: this.wallet,
      chainId: this.chainId,
      getWebhosts: () => this.chain.state.webhosts,
      serving: () => this.route.relaying(),
      dir: this.dir,
      log: (k, t) => this._log(k, t),
    });
    this.route.fresh = this.mesh.fresh = this.fresh;
    this.mesh.standInHosts = (a) => this.route.plays(a);
    this.mesh.standInOk = () => !this.p2p.quiet;
    this.mesh.ownerOf = (a) => this.route.ownerOf(a);
    if (this.opts.standIn) this._entriesStart();
    this._payStart(n.vpnPay);
    this.fresh.start();
    this.names = passesOn && n.dnsForOthers !== false ? new Upstream({ server: n.dnsServer || undefined }) : null;
    // light wallets' questions, passed on to another webhost or answered (network/ask.js)
    this.asker = new Asker({
      p2p: this.p2p,
      wallet: this.wallet,
      chainId: this.chainId,
      route: this.route,
      getWebhosts: () => this.chain.state.webhosts,
      answer: (keys) => this._proofReply(keys),
      lookup: this.names ? (q) => this.names.lookup(q) : null,
      fresh: this.fresh,
      mode: 'off', // (a full node has the chain: it asks nobody)
    });

    // a validator's node is back: this node's last proposal and votes go to it now, not
    // after the half minute the waits may have grown to while the chain stood still
    const validatorBack = (p) => {
      if (p.wallet && this.consensus.vals && this.consensus.vals.has(p.wallet))
        this.consensus.again((msg) => this.p2p.gossip('cons', this._compact(msg), (q) => q === p));
    };
    this.p2p.on('peer', (p) => {
      // (the address only of a node that others can dial anyway: one that listens, or that this node
      // dialled. A wallet's, which may be a webhost's customer, is never written down: 1.16.0)
      const open = !!p.initiator || !!p.listenPort;
      this._log(
        'net',
        `Connected to ${open ? 'peer' : 'a wallet,'} ${p.id.slice(0, 14)}...${open ? ` at ${p.remoteHost}` : ''} (post-quantum handshake ok)`,
      );
      p.send('status', { height: this.chain.height });
      validatorBack(p);
    });
    this.p2p.on('peer-wallet', validatorBack);
    this.p2p.on('peer-gone', (p, why) => this._log('net', `Peer ${p.id.slice(0, 14)}... disconnected (${why})`));
    this.p2p.on('gossip', (kind, body, from) => {
      if (kind === 'cons') {
        if (body && body.kind === 'proposal' && body.block && body.block.txIds) {
          // rebuilding a compact proposal costs a lookup per transaction (25,000 of them in a
          // full block) and may fetch what's missing: first check it is the expected proposer's
          if (this._worthExpanding(body))
            this._expand(body.block, from, (block) => this._handleProposal({ ...body, block }));
        } else if (
          body &&
          body.kind === 'proposal' &&
          body.block &&
          Array.isArray(body.block.txs) &&
          body.block.txs.some((t) => t && t.type === 'shielded')
        ) {
          // a proposal sent whole, with private payments: the same check of who sent it
          // before a worker spends time on its proofs
          if (this._worthExpanding(body)) this._handleProposal(body);
        } else this.consensus.handle(body);
      } else if (kind === 'tx') this._admit(body, from);
      else if (kind === 'block') {
        if (body && body.txIds) {
          // the same for a compact committed block: its commit is checked before it is rebuilt
          if (body.height === this.chain.height + 1) {
            try {
              this.chain.verifyCommit(body);
            } catch (_) {
              return;
            }
            this._expand(body, from, (b) => this._onNetworkBlock(b, from, true));
          } else if (Number.isInteger(body.height) && body.height > this.chain.height + 1) {
            if (from) from.height = Math.max(from.height || 0, body.height);
            this._askSync();
          }
        } else if (body && Array.isArray(body.txs)) this._onNetworkBlock(body, from);
        else if (body && Number.isInteger(body.height) && body.height > this.chain.height + 1) {
          if (from) from.height = Math.max(from.height || 0, body.height);
          this._askSync();
        }
      } else if (kind === 'faucet') this._serveFaucet(body);
      else if (kind === 'netstat') {
        // (one that came as copies was checked before it was taken: _soundReport)
        if (this._reportOk.has(body) || checkReport(body, { chainId: this.chainId, state: this.chain.state }))
          this.traffic.add(body);
      }
    });
    this.p2p.on('direct', (t, d, p) => this._direct(t, d, p));
  }

  start() {
    // remove transaction signatures and proofs from old blocks, a little at a time (see storage/blockstore)
    this.pruneTimer = setInterval(() => {
      try {
        if (this.chain.store.pruneStep && this.chain.store.pruneStep(this.chain.height)) this._prunedNote = true;
        else if (this._prunedNote) {
          this._prunedNote = false;
          this._log(
            'chain',
            `Removed signatures and the proofs of private payments from blocks below #${this.chain.store.prunedBelow()} (${(this.chain.store.stats.bytesFreed / 1e6).toFixed(1)} MB freed so far)`,
          );
        }
      } catch (e) {
        this._log('error', `Pruning old signatures: ${e.message}`);
      }
    }, 2000);
    this.pruneTimer.unref?.();
    this.mesh.start();
    if (this.route) this.route.start();
    if (this.mode === 'devnet') {
      this.blockTimer = setInterval(() => this.tryProduce(), this.opts.blockMs);
      return;
    }
    const n = this.opts.network || {};
    this.p2p
      .start()
      .then(async () => {
        this._log(
          'net',
          this.p2p.listenEnabled
            ? `Listening on port ${this.p2p.port}; node ${this.p2p.id.slice(0, 14)}...`
            : `Connecting out only; node ${this.p2p.id.slice(0, 14)}...`,
        );
        if (this.p2p.ws)
          this._log(
            'net',
            `Disguised entrance: WebSocket on ${this.p2p.ws.host || '127.0.0.1'}:${this.p2p.ws.port}${this.p2p.ws.path}${this.p2p.publicUrl ? ' (public: ' + this.p2p.publicUrl + ')' : ''}`,
          );
        this.consensus.start();
        this.statusTimer = setInterval(() => {
          for (const p of this.p2p.peers.values()) p.send('status', { height: this.chain.height });
        }, 8000);
        this._startTrafficReports(n);
        this._startBandwidthLimit(n);
        this._startRateLimit(n);
        if (this._opensForOthers(n)) this._openForOthers();
        this._keepVpnServer(n);
        if (n.metrics && n.metrics.port) {
          this.metricsServer = startMetrics(this, n.metrics);
          this.metricsServer.on('listening', () =>
            this._log('net', `Metrics on http://127.0.0.1:${this.metricsServer.address().port}/metrics`),
          );
          this.metricsServer.on('error', (e) => this._log('error', `Metrics: ${e.message}`));
        }
        if (n.api && n.api.port) {
          this.api = startApi(this, n.api);
          this.api.on('listening', () => this._log('net', `Public API on port ${this.api.address().port}`));
          this.api.on('error', (e) => this._log('error', `Public API: ${e.message}`));
        }
      })
      .catch((e) => this._log('error', `Could not start networking: ${e.message}`));
  }

  /**
   * Once a minute: report this node's traffic (validators and webhosts only; see
   * network/traffic.js) and add a point to the network's throughput history.
   */
  _startTrafficReports(n) {
    const every = n.trafficEveryMs || REPORT_EVERY_MS;
    const reporter = this.wallet
      ? new Reporter({
          chainId: this.chainId,
          p2p: this.p2p,
          wallet: this.wallet,
          region: n.region,
          tunnelsOpen: () => (this.mesh ? this.mesh.hosting.size : 0),
          coverBytes: () => (this.cover ? this.cover.stats.bytes : 0),
          isOperator: (w) => {
            const s = this.chain.state;
            return s.stake(w) >= s.minStake || s.webhosts.has(w);
          },
        })
      : null;
    this.trafficTimer = setInterval(() => {
      const s = this.chain.state;
      const staked = this.wallet && (s.stake(this.wallet.address) >= s.minStake || s.webhosts.has(this.wallet.address));
      if (reporter && staked) {
        if (this.geoip)
          for (const p of this.p2p.peers.values())
            if (p.country === undefined) p.country = this.geoip.lookup(p.remoteHost);
        const r = reporter.report();
        this.traffic.add(r);
        this.p2p.gossip('netstat', r);
      }
      this.traffic.tick();
    }, every);
  }

  /**
   * --daily-limit <GB> (network/bandwidth.js): what this node sends and receives each UTC
   * day, held to the limit by switching off its optional traffic (decoys, chaff) from 85%,
   * and refusing new customer tunnels at 100%. Blocks and votes are never held back.
   */
  _startBandwidthLimit(n) {
    const gb = +n.dailyLimitGb;
    if (!(gb > 0)) return;
    this.budget = new DailyBudget(gb * 1e9, path.join(this.dir, 'bandwidth.json'));
    const total = () => this.p2p.netIn + this.p2p.netOut + (this.cover ? this.cover.stats.bytes : 0);
    let last = total();
    let saved = Date.now();
    this.bwCoverWas = null; // the cover level to go back to tomorrow
    const apply = (level) => {
      const quiet = level !== 'ok';
      if (quiet && this.cover && this.cover.enabled && !this.bwCoverWas) {
        this.bwCoverWas = this.coverLevel;
        this.cover.setEnabled(false);
        this._applyCoverLevel('off');
      } else if (!quiet && this.bwCoverWas) {
        const was = this.bwCoverWas;
        this.bwCoverWas = null;
        this.cover.setEnabled(true, was);
        this._applyCoverLevel(was);
      }
      this.p2p.quiet = quiet || this.plain;
      if (this.mesh) this.mesh.refuseTunnels = level === 'over' || this.plain || !!this.rateStarved;
    };
    const st0 = this.budget.status();
    this._log('network', `Daily bandwidth limit ${st0.limitGB} GB (UTC day ${st0.day}: ${st0.usedGB} GB used so far)`);
    apply(this.budget.level);
    this.bwTimer = setInterval(() => {
      const now = total();
      const { level, changed } = this.budget.add(now - last);
      last = now;
      if (changed) {
        apply(level);
        const s = this.budget.status();
        this._log(
          'network',
          level === 'over'
            ? `Daily bandwidth limit reached (${s.usedGB} of ${s.limitGB} GB): no new customer tunnels until midnight UTC; blocks and votes go on`
            : level === 'soft'
              ? `Daily bandwidth at ${s.usedGB} of ${s.limitGB} GB: cover traffic off until midnight UTC`
              : `New UTC day: bandwidth limit reset (${s.limitGB} GB); cover traffic and tunnels back on`,
        );
      }
      if (Date.now() - saved >= 60_000) {
        this.budget.save();
        saved = Date.now();
      }
    }, 10_000);
    this.bwTimer.unref?.();
  }

  /**
   * --rate-limit <Mbit/s> (network/bandwidth.js): how fast this node sends and receives, held
   * to the limit by its optional traffic: customers' VPN packets are dropped while there is
   * no room, chaff, decoy visits and filler frames wait, and new tunnels are refused when
   * there has been none for ten seconds. Blocks and votes are never held back.
   */
  _startRateLimit(n) {
    const mbit = +n.rateLimitMbit;
    if (!(mbit > 0)) return;
    const rate = (this.rate = new RateBudget(mbit));
    this.rateStarved = false;
    this.p2p.spare = () => rate.room('out');
    if (this.cover) this.cover.gate = () => rate.room('in');
    if (this.mesh) this.mesh.rate = rate;
    const read = () => ({
      in: this.p2p.netIn,
      out: this.p2p.netOut,
      chaff: this.p2p.chaffOut,
      decoy: this.cover ? this.cover.stats.bytes : 0,
    });
    let last = read();
    this._log(
      'network',
      `Bandwidth limit ${mbit} Mbit/s each way: tunnels and cover traffic keep under it; blocks and votes are never held back`,
    );
    this.rateTimer = setInterval(() => {
      const now = read();
      // optional traffic: chaff on the links, decoy visits (mostly what comes back), and
      // what the tunnels counted themselves as it left (takeOnLink). The rest had to go.
      const chaff = now.chaff - last.chaff;
      rate.used('out', chaff);
      rate.used('in', now.decoy - last.decoy);
      rate.spent('out', Math.max(0, now.out - last.out - chaff - rate.takeOnLink()));
      rate.spent('in', now.in - last.in);
      last = now;
      const starved = rate.starved();
      if (starved === this.rateStarved) return;
      this.rateStarved = starved;
      if (this.mesh) this.mesh.refuseTunnels = starved || this.plain || !!(this.budget && this.budget.level === 'over');
      const s = rate.status();
      this._log(
        'network',
        starved
          ? `No room under the bandwidth limit for 10 s (${s.outMbit} Mbit/s out, ${s.inMbit} in, limit ${mbit}, ${s.leftMbit} of it left by blocks and votes): no new customer tunnels for now; blocks and votes go on`
          : `Room under the bandwidth limit again (${s.outMbit} Mbit/s out, ${s.inMbit} in, limit ${mbit}): new customer tunnels are taken`,
      );
    }, 100);
    this.rateTimer.unref?.();
  }

  publicTraffic() {
    if (!this.traffic) return null;
    if (!this.geoip) return this.traffic.snapshot();
    // nodes that set no --region: placed by the address of this node's link to them
    for (const p of this.p2p.peers.values()) if (p.country === undefined) p.country = this.geoip.lookup(p.remoteHost);
    return this.traffic.snapshot(Date.now(), (node) => {
      const p = this.p2p.peers.get(node);
      return p ? p.country || null : null;
    });
  }

  stop() {
    clearTimeout(this._exTimer);
    clearInterval(this.pruneTimer);
    clearInterval(this.trafficTimer);
    clearInterval(this._entriesTimer);
    clearInterval(this.bwTimer);
    clearInterval(this.rateTimer);
    if (this.budget) this.budget.save();
    if (this.relay) this.relay.stop();
    if (this.verifyPool) {
      this.verifyPool.close();
      this.verifyPool = null;
    }
    if (this.zkPool) {
      this.zkPool.close();
      this.zkPool = null;
    }
    if (this._shDirty) this._shSave();
    if (this.noteLog) {
      this.noteLog.close();
      this.noteLog = null;
    }
    clearInterval(this.blockTimer);
    clearInterval(this.statusTimer);
    if (this.mesh) this.mesh.stop();
    if (this.asker) this.asker.stop();
    if (this.route) this.route.stop();
    if (this.fresh) this.fresh.stop();
    this._payStop();
    if (this.names) this.names.close();
    if (this.cover) this.cover.setEnabled(false);
    if (this.consensus) this.consensus.stop();
    if (this.p2p) this.p2p.stop();
    if (this.api) this.api.close();
    if (this.metricsServer) this.metricsServer.close();
    // (kept for whoever is about to end the process: the helper's answer is worth waiting for)
    if (this.vpn && this.vpn.enabled) this.vpnStopping = this.vpn.disable().catch(() => {});
    if (this.meter) this.meter.stop();
    if (this.vpnKeeper) this.vpnKeeper.stop();
    if (this.chain) this.chain.store.close && this.chain.store.close();
    this.running = false;
  }

  _openForOthers() {
    this.mesh.exitFor = new Exit({
      // (nor its own public address, should that not be on one of its network cards)
      never: () => {
        const w = this.chain.state.webhosts.get(this.wallet.address);
        const ip = w && known(hostOf(w.endpoint || '') || '');
        return ip ? [ip] : [];
      },
    });
  }
  /**
   * The webhost's VPN, kept running (vpn/server-keeper.js): for a node told to serve it, and for a
   * server program ("vpnAuto", scripts/node.js) whose wallet is registered as a webhost with a VPN.
   */
  _keepVpnServer(n) {
    const auto = !!n.vpnAuto && !this.plain;
    if (!this.vpnServer && !auto) return;
    const fake = this.opts.vpnServerExec; // (tests: nothing real is installed or started)
    this.vpnKeeper = new ServerKeeper({
      dataDir: this.dir,
      server: this.vpnServer || null,
      install: n.vpnInstall !== false,
      wanted: () => (this.vpnServer ? this.vpnServer.port : this._vpnPort()),
      use: (s) => {
        this.vpnServer = this.mesh.vpnServer = s;
        if (!this.mesh.exitFor && this._opensForOthers(n)) this._openForOthers();
      },
      log: (kind, text) => this._log(kind, text),
      ...(fake ? { exec: fake, has: () => true, rightsOf: async () => ({ how: 'root' }) } : {}),
    });
    this.vpnKeeper.start();
  }

  /**
   * Whether this webhost opens connections for wallets' own routes (network/streams.js): where it
   * offers the VPN, which gives its customers the same, unless network.json has "ownRoutes": false.
   */
  _opensForOthers(n) {
    return !this.plain && n.twoHop !== false && n.ownRoutes !== false && this._servesVpn(n);
  }
  /** Told to serve the VPN, or registered on the chain as a webhost that does. (asked before the node links to anyone too) */
  _servesVpn(n) {
    return !!(this.vpnServer || (n.vpnServer && n.vpnServer.enabled) || (n.vpnAuto && this._vpnPort()));
  }
  /** The VPN port this node's wallet is registered with as a webhost, or null. */
  _vpnPort() {
    const w = this.wallet && this.chain.state.webhosts.get(this.wallet.address);
    return (w && w.wg && w.wg.port) || null;
  }

  signers() {
    return [this.wallet, ...this.validators];
  }

  tryProduce() {
    const who = this.chain.expectedProposer();
    const signer = this.signers().find((s) => s && s.address === who);
    if (!signer) {
      this._log('chain', `Slot #${this.chain.height + 1}: proposer ${who.slice(0, 14)}... offline, waiting`);
      return null;
    }
    const { block, res } = this.chain.produceBlock(signer, this.signers());
    this._onCommitted(block, 'local', res);
    return block;
  }

  /** Read the receipts journal (and the file an older version kept, once). */
  _loadReceipts() {
    let lines = 0;
    try {
      for (const line of fs.readFileSync(this.receiptsFile, 'utf8').split('\n')) {
        if (!line) continue;
        lines++;
        try {
          const r = JSON.parse(line);
          if (r && typeof r.sid === 'string') this.receipts.set(r.sid, r);
        } catch (_) {
          /* a line cut short by a crash */
        }
      }
    } catch (_) {
      /* none yet */
    }
    let old = false;
    try {
      for (const r of JSON.parse(fs.readFileSync(this.receiptsOldFile, 'utf8')))
        if (r && typeof r.sid === 'string' && !this.receipts.has(r.sid)) this.receipts.set(r.sid, r);
      old = true;
    } catch (_) {
      /* no file from an older version */
    }
    // one per customer and period (an older version kept, and claimed, every one)
    for (const [sid, r] of [...this.receipts]) {
      if (this.receiptFor.has(pairOf(r))) this.receipts.delete(sid);
      else this.receiptFor.set(pairOf(r), sid);
    }
    this.receiptsStale = lines - this.receipts.size;
    if (old) {
      this._rewriteReceipts();
      fs.rmSync(this.receiptsOldFile, { force: true });
    }
  }
  /**
   * A customer's receipt for a tunnel this webhost served (the mesh has checked its
   * signature: net-mesh.js, 'tun-receipt'). One receipt per customer and period is all a
   * webhost can be paid for, and a customer signs one for every tunnel (every 45 seconds
   * while it is connected): the others are not kept, not written to disk and not claimed.
   * Returns whether this one was kept.
   */
  _onReceipt(r) {
    if (this.receipts.has(r.sid) || this.receiptFor.has(pairOf(r)) || this._counted(this.chain.state, r)) return false;
    this.receiptsChecked.add(r);
    this.receipts.set(r.sid, r);
    this.receiptFor.set(pairOf(r), r.sid);
    try {
      fs.appendFileSync(this.receiptsFile, JSON.stringify(r) + '\n');
    } catch (_) {
      /* best effort: the receipt is still held in memory */
    }
    return true;
  }
  /** A held receipt is gone (counted, closed, or no good): its line in the journal is stale. */
  _dropReceipt(sid) {
    const r = this.receipts.get(sid);
    if (!r) return;
    this.receipts.delete(sid);
    this.receiptsWait.delete(sid);
    if (this.receiptFor.get(pairOf(r)) === sid) this.receiptFor.delete(pairOf(r));
    this.receiptsStale++;
  }
  /** Whether the chain already counts this receipt's customer for this webhost in the receipt's period. */
  _counted(st, r) {
    const me = this.wallet ? this.wallet.address : null;
    if (U.isOn(st.upgrades, 'pay-leaves', st.height)) return st.payHosts(r.epoch, r.client).includes(me);
    const L = st.service[r.epoch];
    return !!L && (!!L.sids[r.sid] || (L.clients[r.client] || []).includes(me));
  }
  /** Write the journal out again with only the receipts still held, when most of it is stale. */
  _tidyReceipts() {
    if (this.receiptsStale > 64 && this.receiptsStale > this.receipts.size) this._rewriteReceipts();
  }
  _rewriteReceipts() {
    try {
      const tmp = this.receiptsFile + '.tmp';
      fs.writeFileSync(tmp, [...this.receipts.values()].map((r) => JSON.stringify(r) + '\n').join(''));
      fs.renameSync(tmp, this.receiptsFile);
      this.receiptsStale = 0;
    } catch (_) {
      /* best effort: the next tidy tries again */
    }
  }

  /**
   * Webhosts: submit collected customer receipts so this webhost is paid from the pool.
   * A receipt is held until the chain counts its customer (or its period closes): a claim
   * that never makes it into a block loses nothing, where receipts used to be let go the
   * moment a claim was sent. A claim that is refused is tried again in halves, so the one
   * receipt that is wrong is found and the others are claimed.
   */
  _maybeClaim() {
    if (!this.receipts.size || !this.chain.state.webhosts.has(this.wallet.address)) return;
    const P = this.chain.params;
    const h = this.chain.height + 1;
    const cur = epochOf(h, P);
    const inGrace = h % P.serviceEpoch < P.serviceGrace;
    const minBal = Math.round(P.receiptMinBalanceUmb * DECIMALS);
    const st = this.chain.state;
    const leaves = U.isOn(st.upgrades, 'pay-leaves', h); // the rules of the block a claim would be in
    const usable = [];
    for (const [sid, r] of this.receipts) {
      const open = r.epoch === cur || (r.epoch === cur - 1 && inGrace);
      // (a signature is checked once: when the receipt arrives, or here for one read from disk)
      const good =
        open &&
        !this._counted(st, r) &&
        !(leaves && st.payHosts(r.epoch, r.client).length >= PARAMS.MAX_HOSTS_PER_CUSTOMER) &&
        (this.receiptsChecked.has(r) || verifyReceipt(r, this.chainId));
      if (!good) {
        this._dropReceipt(sid);
        continue;
      }
      this.receiptsChecked.add(r);
      if (st.bal(r.client) + st.stake(r.client) < minBal) continue; // may become eligible later in the epoch
      if ((this.receiptsWait.get(sid) || 0) > h) continue;
      usable.push(r);
    }
    const pendingClaim = !!(this._claimId && this.chain.mempool.has(this._claimId)); // our last claim still waiting
    const most = Math.min(P.maxReceiptsPerClaim, this._claimMost || P.maxReceiptsPerClaim);
    const closing = P.serviceEpoch - (h % P.serviceEpoch) <= 10 || (inGrace && usable.some((r) => r.epoch === cur - 1));
    if (pendingClaim || !usable.length || !(usable.length >= most || closing || h % 25 === 0))
      return void this._tidyReceipts();
    const batch = usable.slice(0, most);
    // (with "pay-leaves" a receipt goes without the customer's key when the chain has it: 4 KB of its 10)
    const receipts = batch.map((r) => {
      if (!leaves || !st.pubkeys.has(r.client)) return r;
      const { clientPub, ...rest } = r;
      void clientPub;
      return rest;
    });
    try {
      this._claimId = this._submit({ type: 'service_claim', data: { receipts } }).id;
      this._claimMost = Math.min(P.maxReceiptsPerClaim, most * 2);
      this._log('tx', `Claimed ${batch.length} tunnel receipt(s) for the webhost pool`);
    } catch (e) {
      if (batch.length > 1) this._claimMost = Math.ceil(batch.length / 2);
      else if (/holds less than/.test(e.message))
        this.receiptsWait.set(batch[0].sid, h + 10); // (coins on their way out)
      else this._dropReceipt(batch[0].sid);
      this._log(batch.length > 1 ? 'info' : 'error', `Service claim failed: ${e.message}`);
    }
    this._tidyReceipts();
  }

  _onCommitted(block, via, res) {
    // the proof workers may hold as much as the node does: more once "private-room" is on
    if (this.zkPool) {
      this.zkPool.maxWaiting = Math.max(64, this.chain.maxShieldedPending);
      this.zkPool.maxUnits = this.chain.maxShieldedPendingUnits;
    }
    const mc = (this.metricsCounters = this.metricsCounters || { blocks: 0, txs: 0, payments: 0 });
    mc.blocks++;
    mc.txs += block.txs.length;
    for (const t of block.txs) mc.payments += t.type === 'multi_transfer' && t.data ? t.data.outputs.length : 1;
    if (mc.lastTs) mc.lastInterval = block.timestamp - mc.lastTs;
    mc.lastTs = block.timestamp;
    if (block.height % (this.opts.snapshotEvery || SNAPSHOT_EVERY) === 0) {
      // Copying the state out stops the node for as long as it takes (about half a
      // millisecond per 1,000 accounts). With a very large state snapshots are taken less
      // often, so that they stay under a hundredth of the node's time; the one at a segment
      // boundary is always taken, because new nodes start from those.
      const t0 = Date.now();
      const last = this._snapCost;
      const boundary = block.height % (this.chain.store.segmentSize || 1000) === 0;
      if (!last || boundary || t0 - last.at >= 100 * last.ms) {
        try {
          if (this.chain.store.saveSnapshot(this.chain.snapshot({ rawKeys: true })) !== false)
            this._snapCost = { at: t0, ms: Date.now() - t0 };
        } catch (e) {
          this._log('error', `Snapshot failed: ${e.message}`);
        }
      }
    }
    this.mesh.syncWebhosts();
    if (this.mode === 'network' && via === 'consensus')
      this.p2p.gossip('block', this._compactBlock(block), this._notSigners(block));
    // (a block taken from a peer's copy: now that this chain has it, the peers that are told
    // of blocks hear of it, and get this node's own copy if they ask. p2p/node.js, lazy1)
    else if (this.mode === 'network' && via === 'gossip')
      this.p2p.offer('block', this._compactBlock(block), this._notSigners(block));
    this._offerAgain(block.height);
    if (this.p2p) this.p2p.tellWallet(); // (peers whose link is older than this node's stake)
    const mine = block.proposer === this.wallet.address;
    if (block.txs.length || mine)
      this._log(
        'block',
        `Block #${block.height} by ${mine ? 'YOUR validator' : block.proposer.slice(0, 14) + '...'} - ${block.txs.length} tx, ${block.commit.sigs.length} signatures`,
      );
    if (res && res.payouts)
      for (const p of res.payouts) {
        if (p.host === this.wallet.address) {
          this.earnings.total += p.amount;
          this.earnings.lastPayout = { epoch: p.epoch, amount: p.amount, customers: p.customers, height: block.height };
          this._log(
            'block',
            `Webhost payout: you earned ${fmt(p.amount)} UMB for serving ${p.customers} customer(s) in period ${p.epoch}`,
          );
        }
      }
    if (this.mode === 'network') this._maybeClaim();
    if (res && res.jailedNow)
      for (const j of res.jailedNow)
        this._log(
          'error',
          `Validator ${j.address === this.wallet.address ? 'YOU' : j.address.slice(0, 14) + '...'} jailed for downtime (missed ${j.missed} blocks), lost ${fmt(j.penalty)} UMB`,
        );
    if (this._ex) this._indexBlock(block);
    this._shOnBlock(block); // its private payments: into the record store, then to this wallet
    this.emit('block', this.blockSummary(block));
  }

  /**
   * Gossiped tx: check its signature on a worker thread, then hand it to the chain. A
   * private payment's proof is checked on a worker too, after its signature (_admitShielded).
   */
  _admit(tx, peer) {
    const add = () => {
      try {
        this.chain.submitTx(tx);
      } catch (_) {
        /* invalid, known or early */
      }
    };
    if (!tx || typeof tx.id !== 'string' || !txFieldsOk(tx) || this.chain.mempool.has(tx.id)) return;
    const submit = tx.type === 'shielded' ? () => this._admitShielded(tx, peer, add) : add;
    if (!this.verifyPool) return submit();
    if (!this.checking) this.checking = new Map();
    if (this.checking.has(tx.id)) return;
    if (!this.checkingKeys) this.checkingKeys = new Map();
    // everything but the ID check happens on a worker: decoding, the key-to-address check
    // and the ML-DSA verification
    const job = txSigJob(
      tx,
      (a) => this.chain.pubKeyOf(a),
      (a) => this.checkingKeys.get(a),
    );
    if (!job) return submit(); // malformed or key unknown: the chain gives the exact reason
    const id = tx.id;
    this.checking.set(id, tx); // still counts as "have it" for compact blocks
    // a new sender's key, so its next transactions can be checked before this one is in a
    // block; only a key that is really the sender's (it hashes to the address), or anyone
    // could plant a wrong one first and get the sender's follow-ups dropped
    if (tx.pubKey !== undefined && !this.checkingKeys.has(tx.from) && keyIsSenders(tx)) {
      this.checkingKeys.set(tx.from, { key: tx.pubKey, v2: tx.v === TX_VERSION });
      if (this.checkingKeys.size > 50_000) this.checkingKeys.delete(this.checkingKeys.keys().next().value);
    }
    this.verifyPool.check(job).then((r) => {
      if (this.checking.get(id) === tx) this.checking.delete(id); // (another copy may have taken its place)
      if (r && r.busy) {
        this.admitDropped = (this.admitDropped || 0) + 1;
        return;
      } // overloaded: the wallet resends
      // bad signature or key: drop without spending main-thread time, and forget this copy,
      // so that the real transaction (same ID) can still come in
      if (r && r.ok === false) return void this._forget(tx);
      if (r && r.ok)
        markTxVerified(tx, id, job.own ? r.pubHex : job.key, tx.pubKey !== undefined ? tx.pubKey : undefined);
      submit(); // no answer (pool busy or gone): the chain checks it inline
    });
  }

  /**
   * A gossiped private payment whose signature is good. Checking its proof takes a worker
   * about a tenth of a second, so: first every cheap rule, against the mempool's view (a
   * payment that can't go in anyway is dropped without looking at the proof); then the
   * proof on a worker thread; and a peer that sends a bad proof is cut off, because an
   * honest node never passes one on.
   */
  _admitShielded(tx, peer, add) {
    const ch = this.chain;
    const host = peer && peer.remoteHost;
    if (!this.running || !ch.featureOn('shielded')) return;
    if (host && this.zkBanned && this.zkBanned.get(host) > Date.now()) return;
    // Into the mempool; then it is the turn of the same sender's next payment, if one is waiting here.
    const admit = () => {
      add();
      const go = this.zkTurns && this.zkTurns.get(tx.from) && this.zkTurns.get(tx.from).get(tx.nonce + 1);
      if (go) setImmediate(go);
    };
    if (SH.proofKnown(ch.state, tx.id) !== null) return admit(); // checked before: the chain knows the answer
    // Look at it again shortly, a few times at most (peers that already have it won't send it
    // again). turn: it waits for an earlier payment of its sender, and is looked at as soon as
    // that one has gone in.
    const later = (ms, most, room = 256, turn = false) => {
      if (!this.zkLater) this.zkLater = new Map();
      const tries = (this.zkLater.get(tx.id) || 0) + 1;
      if (tries > most || this.zkLater.size > room) return void this.zkLater.delete(tx.id);
      this.zkLater.set(tx.id, tries);
      let done = false;
      let timer = null;
      const again = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        if (turn) this._zkTurn(tx, again, false);
        if (this.running) this._admitShielded(tx, peer, add);
      };
      timer = setTimeout(again, ms * tries);
      timer.unref?.();
      if (turn) this._zkTurn(tx, again, true);
    };
    const p = ch._pending();
    try {
      const next = p.state.nonce(tx.from) + 1;
      if (tx.nonce !== next) {
        // An earlier one from the same account may be with a worker right now, or waiting
        // for its own turn: a wallet that moves coins in several times in a row sends the
        // next payment before the last one's proof is checked here. This one's turn comes
        // when the one before it has gone in. (Counting only the ones with a worker lost
        // payments: the third arrived while the second was waiting for the first.)
        // Few are held for this, fewer of the large ones: 40 to 450 KB each. Its turn is
        // announced (admit above), so the timer is only for a turn that never comes: one that
        // has waited 10 s, and then 20 s more, is dropped.
        const busy = (this.zkSenders && this.zkSenders.get(tx.from) > 0) || (this.zkTurns && this.zkTurns.has(tx.from));
        if (tx.nonce > next && busy)
          later(10_000, 2, Math.min(256, Math.floor((64 * SH.unitsOf(8)) / shieldedUnits(tx))), true);
        return;
      }
      if (p.units + shieldedUnits(tx) > ch.maxShieldedPendingUnits) return;
      try {
        SH.checkShape(tx, tx.id); // wrong whatever the chain holds: this copy is no use to anyone
      } catch (_) {
        return void this._forget(tx);
      }
      SH.precheck(p.state, tx, tx.id, (a) => p.state.bal(a) - p.state.locked(a, p.height), p.height);
    } catch (_) {
      return;
    }
    if (!this.zkPool || !this.zkPool.usable) return admit(); // no worker threads here: the chain checks it inline
    const check = this._proofCheck(tx, false);
    if (!check) return admit(); // can't be checked against this chain as it is: the chain gives the exact reason
    if (!this.zkSenders) this.zkSenders = new Map(); // account -> its payments whose proofs are being checked
    const from = tx.from;
    this.zkSenders.set(from, (this.zkSenders.get(from) || 0) + 1);
    check.then((ok) => {
      const left = (this.zkSenders.get(from) || 1) - 1;
      if (left > 0) this.zkSenders.set(from, left);
      else this.zkSenders.delete(from);
      if (!this.running) return;
      if (ok === null) return later(2500, 3); // the workers are busy
      if (this.zkLater) this.zkLater.delete(tx.id);
      if (ok) return admit();
      this._forget(tx);
      if (!this.zkBanned) this.zkBanned = new Map();
      if (host) {
        this.zkBanned.set(host, Date.now() + 10 * 60_000);
        if (this.zkBanned.size > 10_000) this.zkBanned.delete(this.zkBanned.keys().next().value);
      }
      this._log(
        'net',
        `Dropped a private payment with an invalid proof${host ? ` from ${host}; ignoring its private payments for 10 minutes` : ''}`,
      );
      if (peer && typeof peer.close === 'function') peer.close('sent a private payment with an invalid proof');
    });
  }

  /**
   * Private payments that wait for an earlier one of their sender: sender -> (transaction
   * number -> the call that looks at it now). on: add it; otherwise take it out again.
   */
  _zkTurn(tx, again, on) {
    if (!this.zkTurns) this.zkTurns = new Map();
    let m = this.zkTurns.get(tx.from);
    if (on) {
      if (!m) this.zkTurns.set(tx.from, (m = new Map()));
      m.set(tx.nonce, again);
    } else if (m && m.get(tx.nonce) === again) {
      m.delete(tx.nonce);
      if (!m.size) this.zkTurns.delete(tx.from);
    }
  }

  /**
   * Have a worker check a private payment's proof against this chain, once: a second
   * request for the same payment waits for the first. Resolves true or false after the
   * answer is recorded with the chain (so the chain's own check is free), or null when no
   * worker took it. Returns null straight away when there is nothing a worker can do: no
   * workers, or a payment that can't be valid on this chain right now. urgent: the payment
   * is in a block that is waiting, so it goes ahead of payments that have just arrived.
   */
  _proofCheck(tx, urgent) {
    const pool = this.zkPool;
    if (!pool || !pool.usable) return null;
    const record = (ok) => {
      if (ok !== null && this.running) SH.markProof(this.chain.state, tx.id, ok);
      return ok;
    };
    if (pool.has(tx.id)) return pool.verify(null, { key: tx.id, urgent }).then(record);
    const job = SH.proofJob(this.chain.state, tx, tx.id, this.chainId);
    return job ? pool.verify(job, { key: tx.id, urgent, units: shieldedUnits(tx) }).then(record) : null;
  }

  /**
   * The private payments of a block whose proofs are worth a worker's time, or null: it must
   * be the next block, hold no more of them than a block may (the chain refuses that
   * without looking at a proof), and be the block its hash names. The hash is what a
   * proposer or a commit signed, and the callers have checked that signature: without this,
   * anyone could hang a body full of proofs on someone else's signature and keep the
   * workers busy.
   */
  _proofsToCheck(block) {
    const ch = this.chain;
    if (!this.zkPool || !this.zkPool.usable || !block || !Array.isArray(block.txs)) return null;
    if (block.height !== ch.height + 1 || block.txs.length > ch.maxBlockTxs || !ch.featureOn('shielded')) return null;
    let units = 0;
    const todo = [];
    for (const t of block.txs) {
      if (!t || t.type !== 'shielded' || typeof t.id !== 'string') continue;
      units += shieldedUnits(t);
      // (a block that is final may come without its proofs: nothing to check then)
      if (!SH.proofRemoved(t) && SH.proofKnown(ch.state, t.id) === null) todo.push(t);
    }
    if (!todo.length || units > ch.shieldedRoom) return null;
    try {
      if (blockHash(block) !== block.hash || block.txCount !== block.txs.length || txRootOf(block.txs) !== block.txRoot)
        return null;
    } catch (_) {
      return null;
    }
    return todo;
  }
  /**
   * Before the chain looks at the next block: its private payments' proofs, on all workers
   * at once. A full block's proofs take one core about 2.7 s; the thread that runs consensus
   * must not stop for that, and several workers finish in a fraction of it. Resolves when
   * every answer is recorded with the chain, whose own check of the block is then quick (a
   * bad proof is refused there, with the reason; what no worker took, it checks itself).
   * Returns null when there is nothing to wait for. Only for a block whose signature (the
   * proposer's, or its commit) the caller has checked.
   */
  _blockProofs(block) {
    const todo = this._proofsToCheck(block);
    if (!todo) return null;
    const checks = [];
    for (const t of todo) {
      const c = this._proofCheck(t, true);
      if (c) checks.push(c.catch(() => null));
    }
    return checks.length ? Promise.all(checks) : null;
  }
  /** Run `then` once a block's proofs have been checked (straight away when there are none to check). */
  _afterProofs(block, then) {
    const wait = this._blockProofs(block);
    if (!wait) return then();
    wait.then(() => this.running && then());
  }

  /* ---------- compact blocks ----------
   * Proposals and committed blocks travel as a list of tx IDs: peers already have
   * nearly all of those txs in their mempool from tx gossip. A peer missing some asks
   * the sender for just those ('gettxs'). The full block is rebuilt and checked exactly
   * as before (tx root, signatures, state root), so nothing is trusted on the way. */
  _remember(txs) {
    if (!this.knownTx) this.knownTx = new Map();
    const k = this.knownTx;
    for (const t of txs)
      if (t && typeof t.id === 'string' && !k.has(t.id)) {
        k.set(t.id, t); // oldest first out, no reshuffling
        this.knownBytes = (this.knownBytes || 0) + txBytes(t);
      }
    // room for two full blocks, so peers can still fetch any transaction of the last block
    // from us: by count, and by size (transactions can be a few hundred KB each, and what a
    // peer sends is remembered before it is checked)
    const max = Math.max(30_000, 2 * this.chain.maxTxsPerBlock);
    const maxBytes = Math.max(256 * 1024 * 1024, 2 * this.chain.maxBlockTxBytes);
    while (k.size > max || this.knownBytes > maxBytes) {
      const [id, t] = k.entries().next().value;
      k.delete(id);
      this.knownBytes -= txBytes(t);
    }
  }
  _findTx(id) {
    const e = this.chain.early && this.chain.early.get(id);
    return (
      this.chain.mempool.get(id) ||
      (this.checking && this.checking.get(id)) ||
      (e && e.tx) ||
      (this.knownTx && this.knownTx.get(id))
    );
  }
  /** A transaction a peer sent, on its own (not as part of a block): remembered, then checked. */
  _intake(tx, peer) {
    // a private payment without its proof belongs in a block that is final, nowhere else; and
    // fields no transaction has are covered by neither its ID nor its signature (chain.js, TX_FIELDS)
    if (!tx || typeof tx !== 'object' || !txFieldsOk(tx) || SH.proofRemoved(tx)) return;
    this._remember([tx]);
    this._admit(tx, peer);
  }
  /**
   * A payment that leaves the private route at this node (network/route.js): from here on it
   * is a transaction like any that a peer sends, checked and announced the same way. (Until
   * 1.10.0 only payments that show no address travelled that way: see core/public-route.js.)
   */
  _routeDeliver(buf) {
    let tx;
    try {
      tx = decodeTx(buf, this.chainId, { remember: true });
      tx.id = txId(tx);
    } catch (_) {
      return false;
    }
    if (!tx || !txFieldsOk(tx) || SH.proofRemoved(tx)) return false;
    if (showsSender(tx) && checkTxSig(tx, (a) => this.chain.pubKeyOf(a)) === false) return false;
    if (!this._findTx(tx.id)) {
      this.routeOut.add(tx.id);
      if (this.routeOut.size > 1024) this.routeOut.delete(this.routeOut.values().next().value);
    }
    this._intake(tx, null);
    return true;
  }
  /** Drop this copy of a transaction from what is remembered (it turned out to be no good). */
  _forget(tx) {
    const k = this.knownTx;
    if (!k || !tx || k.get(tx.id) !== tx) return;
    k.delete(tx.id);
    this.knownBytes -= txBytes(tx);
  }
  /**
   * Whether a transaction this node holds may go into a block it is rebuilding. What is in
   * the mempool was checked on its way in. Anything else is a copy some peer sent, kept
   * before it was checked, and a transaction's ID covers neither its signature nor a private
   * payment's proof bytes: a peer could send a pending payment with a broken signature
   * ahead of the real one, and this node would then find "it" under that ID, never fetch
   * the real one, and refuse every proposal that includes the payment. So such a copy is
   * checked here as far as it can be without the block (its signature, when the sender's
   * key is known; that a private payment has its proof; no fields of its own), and a bad one is forgotten: the
   * real one is then fetched from whoever sent the block. The check is the chain's own,
   * remembered with the transaction, so the block costs no more for it.
   */
  _usable(t) {
    if (this.chain.mempool.get(t.id) === t) return true;
    if (!txFieldsOk(t) || SH.proofRemoved(t) || checkTxSig(t, (a) => this.chain.pubKeyOf(a)) === false) {
      this._forget(t);
      if (this.checking && this.checking.get(t.id) === t) this.checking.delete(t.id);
      return false;
    }
    return true;
  }
  /**
   * Who still needs a committed block: not the validators that signed its commit (their
   * nodes prove their address when they connect, and a validator precommits only a block it
   * holds). Light wallets get their header copy whatever address they have.
   */
  _notSigners(block) {
    const sigs = block && block.commit && Array.isArray(block.commit.sigs) ? block.commit.sigs : null;
    if (!sigs || !sigs.length) return null;
    const signed = new Set();
    for (const e of sigs) if (e && typeof e.v === 'string') signed.add(e.v);
    return (p) => !p.wallet || !signed.has(p.wallet) || !!(p.caps && p.caps.has('light'));
  }
  _compactBlock(block) {
    if (!block.txs || !block.txs.length) return block;
    this._remember(block.txs);
    const { txs, ...rest } = block;
    return { ...rest, txIds: txs.map((t) => t.id) };
  }
  _compact(msg) {
    if (msg && msg.kind === 'proposal' && msg.block && msg.block.txs)
      return { ...msg, block: this._compactBlock(msg.block) };
    return msg;
  }
  /**
   * Whether a compact proposal is worth rebuilding: for the height being decided it must
   * carry the expected proposer's valid signature (the same check consensus makes next, so
   * it is cached); one or two heights ahead it can't be checked yet, and the cap on waiting
   * rebuilds bounds what those can cost.
   */
  _worthExpanding(m) {
    const h = this.chain.height + 1;
    if (!m || !Number.isInteger(m.height) || m.height < h || m.height > h + 2) return false;
    if (m.height > h) return true;
    if (!Number.isInteger(m.round) || m.round < 0 || m.round > 10_000) return false;
    if (m.proposer !== this.chain.expectedProposer(m.round)) return false;
    const pub = this.chain.validatorPub(m.proposer);
    if (!pub || typeof m.sig !== 'string' || typeof m.block.hash !== 'string') return false;
    try {
      return verifySig(
        C.fromHex(pub),
        proposalBytes(this.chainId, m.height, m.round, m.validRound, m.block.hash),
        C.fromHex(m.sig),
      );
    } catch (_) {
      return false;
    }
  }

  /**
   * Whether a proposal that came as copies of what this node has (pack1, p2p/node.js) is taken
   * that way. A node passes a proposal on before consensus has looked at it, and one that came
   * as copies cost its sender a twentieth of its size: were any such frame taken, flooding the
   * network with rubbish would cost a twentieth too. So it is taken only when nobody but the
   * validator whose turn it is could have made it, and that validator only once a round:
   *   - it is for the block being decided, from the proposer of its round, with that
   *     validator's signature on the block's hash (_worthExpanding);
   *   - the block's hash is the hash of the block in it, which covers everything in the block
   *     (the signatures of the block before among it) but its own signature, checked here, and
   *     its transactions, which are named by ID and must come to its transaction root;
   *   - the message holds nothing else, and the frame is, byte for byte, what a node writes
   *     for it: no key twice, no space, no field of someone's invention, the two signatures
   *     in small letters;
   *   - and no other frame has been taken this way for the round.
   * Anything else is asked for whole and then taken as proposals always were; but for one
   * that is for a block this chain already has (null): that one is dropped.
   */
  _soundProposal(m, pt) {
    if (!m || m.kind !== 'proposal' || !m.block || typeof m.block !== 'object' || Array.isArray(m.block)) return false;
    const keys = Object.keys(m);
    if (keys.length !== PROPOSAL_KEYS.length || keys.some((k, i) => k !== PROPOSAL_KEYS[i])) return false;
    const b = m.block;
    // (for a block this chain has: nobody needs it from this node, whole or not. Nodes that
    // took it in time have it for those that are behind, and this node has the block for them.)
    if (Number.isInteger(m.height) && m.height <= this.chain.height) return null;
    if (m.height !== this.chain.height + 1 || b.height !== m.height || b.proposer !== m.proposer) return false;
    // (what the block's hash does not cover, chain.js headerOf)
    if (b.commit !== undefined || b.vals !== undefined || b.id !== undefined || b._txn !== undefined) return false;
    // (its transactions named by ID, or, of a block without any, the empty list: as _compactBlock writes them)
    if (
      b.txIds !== undefined
        ? b.txs !== undefined || !Array.isArray(b.txIds) || !b.txIds.length
        : !Array.isArray(b.txs) || b.txs.length
    )
      return false;
    const ids = b.txIds || [];
    if (ids.length !== b.txCount || ids.length > this.chain.maxBlockTxs) return false;
    if (typeof b.hash !== 'string' || typeof b.proposerPub !== 'string') return false;
    // (a signature is read from hex text, in small letters or capitals alike: here only the one way of writing it)
    if (typeof b.sig !== 'string' || typeof m.sig !== 'string' || !HEX_TEXT.test(b.sig) || !HEX_TEXT.test(m.sig))
      return false;
    if (!this._worthExpanding(m)) return false;
    try {
      if (blockHash(b) !== b.hash) return false;
      if (!ids.every((x) => typeof x === 'string' && HEX64.test(x))) return false;
      if (M.root(ids.map((x) => M.leafHash(x))) !== b.txRoot) return false;
      const pub = C.fromHex(b.proposerPub);
      if (C.addressFromPub(pub) !== b.proposer || !verifySig(pub, C.fromHex(b.hash), C.fromHex(b.sig))) return false;
    } catch (_) {
      return false;
    }
    if (!Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'cons', body: m } })).equals(pt)) return false;
    // (one frame a round, whatever else may be found that can be written in two ways)
    if (this._copied.h !== m.height) this._copied = { h: m.height, rounds: new Map() };
    const frame = C.hashHex(pt);
    const had = this._copied.rounds.get(m.round);
    if (had === undefined ? this._copied.rounds.size >= 64 : had !== frame) return false;
    this._copied.rounds.set(m.round, frame);
    return true;
  }

  /**
   * The same for a traffic report that came as copies of the node's report before: both its
   * signatures and its wallet's stake (checkReport), nothing in it but what they are over,
   * written as a node writes it, and no more than one a node every twenty seconds (a staked
   * operator can sign as many reports as it likes).
   */
  _soundReport(r, pt) {
    if (!checkReport(r, { chainId: this.chainId, state: this.chain.state })) return false;
    // (its key and signatures are read from base64 text, which can be written in many ways: here only the one)
    for (const x of [r.dsaPub, r.walletSig, r.sig]) if (Buffer.from(x, 'base64').toString('base64') !== x) return false;
    const body = { ...reportBodyOf(r), dsaPub: r.dsaPub, walletSig: r.walletSig, sig: r.sig };
    if (!Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: 'netstat', body } })).equals(pt)) return false;
    const now = Date.now();
    if (now - (this._reportCopied.get(r.node) || 0) < 20_000) return false;
    this._reportCopied.delete(r.node);
    this._reportCopied.set(r.node, now);
    if (this._reportCopied.size > 4000) this._reportCopied.delete(this._reportCopied.keys().next().value);
    this._reportOk.add(r);
    return true;
  }

  /**
   * A proposal that passed _worthExpanding, with its block whole: to consensus, after its
   * private payments' proofs were checked on the workers if it is for the height being
   * decided (then _worthExpanding has checked the proposer's signature on the block's hash;
   * one for a later height is kept by consensus as it is).
   */
  _handleProposal(m) {
    if (m.height !== this.chain.height + 1 || m.block.height !== m.height) return this.consensus.handle(m);
    this._afterProofs(m.block, () => this.consensus.handle(m));
  }

  _expand(cblock, from, done) {
    const ids = cblock.txIds;
    if (
      !Array.isArray(ids) ||
      ids.length > this.chain.maxBlockTxs ||
      !ids.every((x) => typeof x === 'string' && x.length === 64 && HEX64.test(x))
    )
      return;
    const build = () => {
      const txs = [];
      for (const id of ids) {
        const t = this._findTx(id);
        if (!t || !this._usable(t)) return null;
        txs.push(t);
      }
      const { txIds: _txIds, ...rest } = cblock;
      return { ...rest, txs };
    };
    const full = build();
    if (full) return done(full);
    if (!this.waitingTx) this.waitingTx = new Map();
    const key = cblock.hash + ':' + (from ? from.id : '');
    if (this.waitingTx.has(key) || this.waitingTx.size >= 32) return; // bounded: each holds its ID list
    const lacking = (list) =>
      list.filter((id) => {
        const t = this._findTx(id);
        return !t || !this._usable(t);
      });
    const missing = lacking(ids);
    // (missing: what is still looked for as batches arrive; the block is put together once they are all here)
    this.waitingTx.set(key, { build, done, ids, missing, lacking, until: Date.now() + 8000 });
    if (!(this.relay && this.relay.request(missing, from)))
      for (let i = 0; i < missing.length; i += 1000) if (from) from.send('gettxs', { ids: missing.slice(i, i + 1000) });
    setTimeout(() => this.waitingTx.delete(key), 8000).unref?.();
  }
  _gotTxs(list) {
    if (!Array.isArray(list)) return;
    const ok = list
      .slice(0, this.chain.maxBlockTxs)
      .filter((t) => t && typeof t === 'object' && typeof t.id === 'string' && txId(t) === t.id);
    for (const t of ok) this._intake(t);
    this._fillWaiting();
  }

  /** Retry blocks that were waiting for transactions. */
  _fillWaiting() {
    if (!this.waitingTx) return;
    for (const [key, w] of this.waitingTx) {
      // Only what was missing is looked for (a batch brings a few hundred of a block's 25,000),
      // and the block is put together once, when nothing is missing any more.
      w.missing = w.lacking(w.missing);
      if (w.missing.length) continue;
      const full = w.build();
      if (full) {
        this.waitingTx.delete(key);
        w.done(full);
      } else w.missing = w.lacking(w.ids); // one that was held is gone again (a copy that turned out bad)
    }
  }

  /* ---------- network sync + serving light wallets ---------- */
  _onNetworkBlock(block, from, commitChecked = false) {
    if (!block || typeof block.height !== 'number') return;
    if (block.height === this.chain.height + 1) {
      // proofs to check: only for a block that 2/3 of the stake signed
      if (!commitChecked && this._proofsToCheck(block)) {
        try {
          this.chain.verifyCommit(block);
        } catch (e) {
          return void this._log('chain', `Ignored block #${block.height} from network: ${e.message}`);
        }
      }
      this._afterProofs(block, () => {
        if (block.height !== this.chain.height + 1) return; // consensus or sync got there first
        try {
          const res = this.chain.addBlock(block);
          this._onCommitted(block, 'gossip', res);
          this.consensus.onExternalCommit();
        } catch (e) {
          this._log('chain', `Ignored block #${block.height} from network: ${e.message}`);
        }
      });
    } else if (block.height > this.chain.height + 1) {
      if (from) from.height = Math.max(from.height || 0, block.height);
      this._askSync();
    }
  }

  _askSync(force, probe) {
    const now = Date.now();
    if (!force && now - this.lastSyncAsk < 1500) return;
    if (this.syncBusy) return; // still applying the last reply
    const best = [...this.p2p.peers.values()]
      .filter((p) => (p.height || 0) > this.chain.height)
      .sort((a, b) => b.height - a.height)[0];
    if (!best) {
      if (probe && now - (this.lastProbe || 0) > 2000) {
        this.lastProbe = now;
        for (const p of this.p2p.peers.values()) p.send('getstatus', {});
      }
      return;
    }
    this.lastSyncAsk = now;
    const from = this.chain.height + 1;
    const to = Math.min(best.height, this.chain.height + 40);
    this.syncReq = { peer: best, from, to }; // binary block parts are only taken for this
    this.syncAsm = null;
    best.send('getblocks', { from, to });
  }

  /**
   * Catch-up blocks from peers. Each is taken only if it is the next block, its commit is
   * checked first (a block more than 2/3 of stake didn't sign costs a few signature checks
   * and nothing more), its transactions' signatures are checked on all cores at once, and
   * then the chain runs every rule on it as usual. One reply at a time, in order.
   */
  _syncBlocks(blocks, peer, last) {
    this.syncQueue = (this.syncQueue || Promise.resolve())
      .then(async () => {
        let added = 0;
        this.syncBusy = true;
        this.syncBusyAt = Date.now();
        try {
          for (const b of blocks) {
            if (!b || b.height !== this.chain.height + 1) continue;
            // a block its operator was told to expect at this height (network.trust): a node
            // catching up from the genesis cannot otherwise tell the real chain from one signed
            // with the keys of validators who left long ago (see src/light/client.js)
            const want = this._trustCp && this._trustCp.height === b.height ? this._trustCp.hash : null;
            if (want && b.hash !== want) {
              this._log(
                'error',
                `Sync stopped at #${b.height}: ${peer ? 'node ' + peer.id.slice(0, 12) : 'a node'} sent a block with another hash than the one this node was told to expect there; that node is on another chain`,
              );
              if (peer) peer.close('sent a block that is not the trusted one');
              return;
            }
            try {
              this.chain.verifyCommit(b);
            } catch (e) {
              this._log('chain', `Sync stopped at #${b.height}: ${e.message}`);
              return;
            }
            await this._preverify(b);
            if (b.height !== this.chain.height + 1) continue; // consensus got there first
            // and its private payments' proofs, on every worker (a bad one: the chain says so below)
            const proofs = this._blockProofs(b);
            if (proofs) await proofs;
            if (b.height !== this.chain.height + 1) continue;
            try {
              const res = this.chain.addBlock(b);
              this._onCommitted(b, 'sync', res);
              added++;
            } catch (e) {
              this._log('chain', `Sync stopped at #${b.height}: ${e.message}`);
              return;
            }
          }
        } finally {
          this.syncBusy = false;
        }
        if (added) {
          this._log('chain', `Synced ${added} block(s), now at #${this.chain.height}`);
          // (still behind: this validator does not vote at heights the network has left - consensus/tendermint.js)
          const more = !last || (!!peer && (peer.height || 0) > this.chain.height);
          this.consensus.onExternalCommit(more);
        }
        if (last && added && peer && (peer.height || 0) > this.chain.height) this._askSync(true);
      })
      .catch((e) => this._log('error', `Sync: ${e.message}`));
  }

  /** Check a block's transaction signatures on the worker threads (results feed the chain's own check). */
  async _preverify(b) {
    if (!this.verifyPool || !this.verifyPool.usable || !Array.isArray(b.txs) || b.txs.length < 8) return;
    const keys = new Map(); // keys introduced earlier in this same block
    for (const t of b.txs)
      if (t && typeof t.pubKey === 'string' && !keys.has(t.from))
        keys.set(t.from, { key: t.pubKey, v2: t.v === TX_VERSION });
    const known = (a) => this.chain.state.pubkeys.bytes(a);
    const jobs = [];
    for (const t of b.txs) {
      if (!t || typeof t.sig !== 'string') continue; // signature removed: the commit covers it
      const job = txSigJob(t, known, (a) => keys.get(a));
      if (job)
        jobs.push(
          this.verifyPool.check(job).then((r) => {
            if (r && r.ok)
              markTxVerified(t, t.id, job.own ? r.pubHex : job.key, t.pubKey !== undefined ? t.pubKey : undefined);
          }),
        );
    }
    await Promise.all(jobs);
  }

  /** Send blocks [from, to] to a peer as binary parts (stored records, sent as they are). */
  _serveBlocks(p, from, to) {
    let total = 0;
    for (let h = from; h <= to; h++) {
      let raw = this.chain.getRaw(h);
      if (!raw) {
        const b = this.chain.getBlock(h);
        if (!b) break;
        raw = Buffer.from(JSON.stringify(b));
      }
      const parts = Math.max(1, Math.ceil(raw.length / SYNC_PART));
      if (parts > SYNC_MAX_PARTS) break;
      const last = h === to || total + raw.length >= SYNC_REPLY_BYTES;
      for (let i = 0; i < parts; i++) {
        const head = Buffer.allocUnsafe(9);
        head.writeUInt32BE(h, 0);
        head.writeUInt16BE(i, 4);
        head.writeUInt16BE(parts, 6);
        head[8] = last ? 1 : 0;
        p.sendBlockPart(head, raw.subarray(i * SYNC_PART, Math.min(raw.length, (i + 1) * SYNC_PART)));
      }
      total += raw.length;
      if (last) break;
    }
  }

  /**
   * State sync: a peer that starts from a checkpoint asks for the snapshot saved at that
   * height. It is told first how large the snapshot's two files are, with the block at that
   * height and the header before it, so that it can check everything against the block hash
   * its operator trusts (scripts/lib/state-sync.js); then it asks for the files a part at a
   * time (3 MB), each when it has the one before. Nothing is read into memory beyond the
   * part being sent, and a peer that stops reading gets no more.
   * (Until 1.0.0 the whole snapshot was one text, read in at once and sent in one go: past
   * 512 MB, about 138,000 accounts with keys, there was nothing to send.)
   */
  _serveSnapshot(p, d) {
    const h = Number(d && d.height);
    const store = this.chain.store;
    const now = Date.now();
    if (!Number.isInteger(h) || !store.snapshotInfo) return;
    if (d.file !== undefined) {
      // a part: only of the snapshot this peer was just told about, and no faster than a link carries them
      const s = p._snap;
      if (!s || s.h !== h || (d.file !== 'lines' && d.file !== 'keys')) return;
      if (now - s.t0 > 1000) Object.assign(s, { t0: now, n: 0 });
      if (++s.n > 8) return; // (the peer asks again when nothing comes)
      const data = store.snapshotPart(h, d.file, d.offset, SNAP_PART, s[d.file]);
      if (!data) return;
      return p.send('snapshot', { id: d.id, height: h, file: d.file, offset: d.offset, data: data.toString('base64') });
    }
    if (p._snapAt && now - p._snapAt < 30_000) return;
    if (d.v !== 2) {
      p._snapAt = now;
      this._serveOlderSnapshot(p, d, h).catch(() => {});
      return;
    }
    const info = store.snapshotInfo(h);
    const block = info && this.chain.getBlock(h);
    const prev = block && this.chain.getHeader(h - 1);
    if (!block || !prev)
      return p.send('snapshot', { id: d.id, height: h, missing: true, have: store.checkpointHeights() });
    p._snapAt = now;
    p._snap = { h, lines: info.lines, keys: info.keys, t0: now, n: 0 };
    const { _txn, ...prevHeader } = prev;
    p.send('snapshot', {
      id: d.id,
      height: h,
      v: 2,
      lines: info.lines,
      keys: info.keys,
      keyCount: info.keyCount,
      part: SNAP_PART,
      block,
      prev: prevHeader,
    });
  }

  /**
   * The same for a node of a release before 1.0.0, which asks for the state as one JSON
   * text (see OLDER_TEXT_MAX for when there is one). The text is made from the two files
   * once and kept for five minutes, for the next node that asks for the same height; one is
   * made at a time. Its parts go out no faster than the link takes them.
   */
  async _serveOlderSnapshot(p, d, h) {
    const store = this.chain.store;
    const tell = (why) => p.send('snapshot', { id: d.id, height: h, missing: true, have: [], why });
    if (this.chain.treeBits !== 16)
      return tell('this network keeps its state in a tree that releases before 1.0.0 cannot build');
    const block = this.chain.getBlock(h);
    const prev = block && this.chain.getHeader(h - 1);
    if (!block || !prev)
      return p.send('snapshot', { id: d.id, height: h, missing: true, have: store.checkpointHeights() });
    let got = this._older && this._older.h === h ? this._older : null;
    if (!got) {
      if (this._olderMaking) return tell('busy making a snapshot for another node; ask again in a minute');
      const check = (state) => {
        const up = state.upgrades;
        const on = Object.keys(U.FEATURES).filter(
          (name) => U.FEATURES[name].bit >= OLDER_RULE_BITS && up && U.isOn(up, name, h + 1),
        );
        if (on.length) throw new Error(`rules that releases before 1.0.0 do not know are in force: ${on.join(', ')}`);
      };
      this._olderMaking = true;
      try {
        const t = await store.olderSnapshotText(h, {
          maxChars: OLDER_TEXT_MAX,
          part: OLDER_TEXT_PART,
          pause: () =>
            new Promise((r) => {
              setImmediate(r);
            }),
          check,
        });
        if (!t) return p.send('snapshot', { id: d.id, height: h, missing: true, have: store.checkpointHeights() });
        got = this._older = { h, parts: t.parts };
      } catch (e) {
        return tell(e.message);
      } finally {
        this._olderMaking = false;
      }
    }
    clearTimeout(this._olderTimer);
    this._olderTimer = setTimeout(() => {
      this._older = null;
    }, 5 * 60_000);
    if (this._olderTimer.unref) this._olderTimer.unref();
    const { _txn, ...prevHeader } = prev;
    const parts = got.parts;
    for (let i = 0; i < parts.length; i++) {
      // (no more than 16 MB waiting to go out to this peer)
      while (!p.closed && p.socket && p.socket.writableLength > 16 * 1024 * 1024)
        await new Promise((r) => {
          setTimeout(r, 50);
        });
      if (p.closed) return;
      p.send('snapshot', {
        id: d.id,
        height: h,
        part: i,
        parts: parts.length,
        data: parts[i],
        ...(i === 0 ? { block, prev: prevHeader } : {}),
      });
    }
  }

  /** Checkpoints this node can serve: the newest snapshot at a segment boundary, with its block hash. */
  checkpoint() {
    const hs = this.chain.store.checkpointHeights ? this.chain.store.checkpointHeights() : [];
    const h = hs[hs.length - 1];
    const hd = h ? this.chain.getHeader(h) : null;
    return hd ? { height: h, hash: hd.hash, checkpoint: `${h}:${hd.hash}`, available: hs } : { available: [] };
  }

  /** A part of a catch-up block: only for blocks we asked this peer for, in order, size-capped. */
  _onBlockPart(peer, buf) {
    const req = this.syncReq;
    if (!req || req.peer !== peer || buf.length < 9) return;
    const h = buf.readUInt32BE(0);
    const i = buf.readUInt16BE(4);
    const n = buf.readUInt16BE(6);
    const flags = buf[8];
    if (h < req.from || h > req.to || n === 0 || n > SYNC_MAX_PARTS || i >= n) return;
    let a = this.syncAsm;
    if (!a || a.h !== h) {
      if (i !== 0) return;
      a = this.syncAsm = { h, n, parts: [], bytes: 0 };
    }
    if (i !== a.parts.length || n !== a.n) {
      this.syncAsm = null;
      return;
    } // out of order: drop, ask again later
    a.bytes += buf.length - 9;
    if (a.bytes > this.chain.maxBlockTxBytes * 1.5 + 16 * 1024 * 1024) {
      this.syncAsm = null;
      return;
    }
    a.parts.push(buf.subarray(9));
    if (a.parts.length < n) return;
    this.syncAsm = null;
    let block;
    try {
      block = decodeBlock(a.parts.length === 1 ? a.parts[0] : Buffer.concat(a.parts, a.bytes), {
        txId,
        maxTxs: this.chain.maxBlockTxs,
      });
    } catch (e) {
      this._log('chain', `Bad catch-up block #${h} from peer: ${e.message}`);
      return;
    }
    if (!block || block.height !== h) return;
    if (flags & 1) this.syncReq = null;
    this._syncBlocks([block], peer, !!(flags & 1));
  }

  _direct(t, d, p) {
    if (this.relay && this.relay.onDirect(t, d, p)) return;
    d = d || {};
    // what costs work or bandwidth to answer is answered only so often (p2p/node.js, heavyOk);
    // a request over that is dropped, and the peer asks again or asks another node
    if (HEAVY.has(t) && !p.heavyOk()) {
      if (t === 'getproof' || t === 'getsites' || t === 'getblock' || t === 'getlightcp')
        p.send(t === 'getproof' ? 'proof' : t === 'getsites' ? 'sites' : t === 'getblock' ? 'block' : 'lightcp', {
          id: d && d.id,
          busy: true,
        });
      return;
    }
    if (this._shServe(t, d, p)) return; // records of private payments, for light wallets
    if (t === 'getstatus') p.send('status', { height: this.chain.height });
    else if (t === 'follow')
      p.follow = !!d && d.on === true; // (a light wallet: whether it is sent new blocks)
    else if (t === 'gettxs') {
      const ids = Array.isArray(d.ids) ? d.ids.slice(0, 1000) : [];
      const out = [];
      for (const id of ids) {
        const tx = typeof id === 'string' && this._findTx(id);
        if (tx) out.push(tx);
      }
      if (out.length) p.send('txs', out);
    } else if (t === 'txs') this._gotTxs(d);
    else if (t === 'status') {
      if (Number.isInteger(d.height)) p.height = d.height;
      if (p.height > this.chain.height) this._askSync();
    } else if (t === 'getblocks') {
      const from = Math.max(1, d.from | 0),
        to = Math.min(this.chain.height, d.to | 0, from + 39);
      if (from > to) return;
      if (p.caps && p.caps.has('blocks2')) return this._serveBlocks(p, from, to);
      // older peers: JSON, as much as fits (a block too big for one message can't go to them)
      const out = [];
      let size = 0;
      for (let h = from; h <= to; h++) {
        // the stored record is never bigger than the block's JSON: skip the JSON work (seconds
        // for a full block) for a block that can't be sent anyway
        const raw = this.chain.getRaw(h);
        if (raw && (raw.length > MAX_REPLY_JSON || (size + raw.length > 8 * 1024 * 1024 && out.length))) break;
        const b = this.chain.getBlock(h);
        if (!b) break; // only its header is kept here (body pruning) or below this node's checkpoint
        const n = JSON.stringify(b).length;
        if (n > MAX_REPLY_JSON || (size + n > 8 * 1024 * 1024 && out.length)) break;
        size += n;
        out.push(b);
      }
      if (out.length) p.send('blocks', out);
    } else if (t === 'blocks') {
      if (!Array.isArray(d)) return;
      this._syncBlocks(d.slice(0, 40), p, true);
    } else if (t === 'getheaders') {
      const from = Math.max(1, d.from | 0),
        to = Math.min(this.chain.height, d.to | 0, from + 199);
      const out = [];
      let size = 0;
      for (let h = from; h <= to; h++) {
        const b = this.chain.getHeader(h);
        if (!b) break; // below this node's checkpoint: the wallet asks another node
        const item = { header: headerOf(b), hash: b.hash, sig: b.sig, commit: b.commit, vals: b.vals };
        size +=
          1024 +
          (b.commit && Array.isArray(b.commit.sigs) ? b.commit.sigs.length * 6700 : 0) +
          (b.vals ? JSON.stringify(b.vals).length : 0);
        if (size > 8 * 1024 * 1024 && out.length) break; // headers carry commits: ~6.7 KB per validator
        out.push(item);
      }
      p.send('headers', out);
    } else if (t === 'gettip') {
      p.send('tip', this._tipItem());
    } else if (t === 'getlightcp') {
      // a block a light wallet starts from (a checkpoint): its header and the validators after it
      const now = Date.now();
      if (p._cpAt && now - p._cpAt < 2_000) return p.send('lightcp', { busy: true });
      p._cpAt = now;
      p.send('lightcp', this._checkpointItem(d.height));
    } else if (t === 'getproof') {
      // each key once (asking for one large leaf 64 times must not get it 64 times)
      const keys = Array.isArray(d.keys)
        ? [...new Set(d.keys.filter((k) => typeof k === 'string' && k.length < 300))].slice(0, 64)
        : [];
      p.send('proof', { id: d.id, ...this._proofReply(keys) });
    } else if (t === 'getsnapshot') {
      this._serveSnapshot(p, d);
    } else if (t === 'getsites') {
      // (and the addresses of the registered webhosts: a light wallet finds them among the
      // validators, but where the genesis limits how many validators sign, a webhost may not
      // be one. The wallet checks each address it is given against the state root.)
      p.send('sites', {
        id: d.id,
        sites: this._siteList().slice(0, 5000),
        hosts: [...this.chain.state.webhosts.keys()].slice(0, 2000),
      });
    } else if (t === 'getblock') {
      // block details for a wallet: transactions without their signatures, and private
      // payments with the hash of their proof in its place (the wallet checks them against the
      // header's tx root, which covers neither a signature nor a proof's bytes), size-capped
      const b = this.chain.getBlock(d.height | 0);
      let out = null;
      if (b && b.height > 0) {
        out = {
          ...b,
          txs: b.txs.map((x) => {
            if (!x || typeof x !== 'object') return x;
            const { sig: _sig, ...rest } = x;
            return SH.withoutProof(rest);
          }),
        };
        if (JSON.stringify(out).length > MAX_REPLY_JSON) out = null;
      }
      p.send('block', { id: d.id, block: out });
    }
  }

  /** The answer to "getproof": a key with no leaf comes with proof of that (its bucket), within a budget per reply. */
  _proofReply(keys) {
    const st = this.chain.state;
    return { height: st.height, absentProofs: !!st.treeV2, items: this._proofItems(keys) };
  }

  /**
   * The newest block with what a light wallet needs to check it without the headers before
   * it (light/client.js, skipTo): the header before it, the validators whose turn it was to
   * sign it, and the validators after it when the block changed them.
   */
  _tipItem() {
    const ch = this.chain;
    const pv = ch.prevVals;
    const b = ch.height > 1 ? ch.getHeader(ch.height) : null;
    const prev = b ? ch.getHeader(ch.height - 1) : null;
    if (!b || !prev || !pv || !b.commit) return { none: true };
    const item = {
      header: headerOf(b),
      hash: b.hash,
      sig: b.sig,
      commit: b.commit,
      prev: headerOf(prev),
      signers: [...pv.stakes].map(([a, st]) => [a, st, pv.pubkeys.get(a)]),
    };
    if (b.valHash !== prev.valHash) {
      const st = ch.state;
      const keys = st.valSet().pubkeys;
      item.vals = st.validators().map(([a, x]) => [a, x, keys.get(a)]);
    }
    return item;
  }

  /**
   * The block at height h with the validator list that follows it (the one its valHash
   * names), for a light wallet starting from a checkpoint: { header, hash, vals }, or
   * { none } if this node does not have it. Headers carry the list only when it changes, so
   * it is the newest list at or below h (the genesis's if none), looked for back to 20,000
   * blocks; the current one is tried first.
   */
  _checkpointItem(h) {
    const ch = this.chain;
    if (!Number.isSafeInteger(h) || h < 1 || h > ch.height) return { none: true };
    const b = ch.getHeader(h);
    if (!b) return { none: true };
    const item = (vals) => (vals && valHashOf(vals) === b.valHash ? { header: headerOf(b), hash: b.hash, vals } : null);
    if (!this._curVals || this._curVals.height !== ch.height) {
      const st = ch.state;
      const keys = st.valSet().pubkeys;
      this._curVals = { height: ch.height, list: st.validators().map(([a, x]) => [a, x, keys.get(a)]) };
    }
    const now = item(this._curVals.list);
    if (now) return now;
    for (let x = h; x >= Math.max(0, h - 20_000); x--) {
      if (x === 0) {
        if (!this._genesisVals) {
          const g = new Chain(this.chain.genesis);
          const keys = g.state.valSet().pubkeys;
          this._genesisVals = g.state.validators().map(([a, s]) => [a, s, keys.get(a)]);
        }
        return item(this._genesisVals) || { none: true };
      }
      const hd = ch.getHeader(x);
      if (!hd) break;
      if (hd.vals) return item(hd.vals) || { none: true };
    }
    return { none: true };
  }

  _reportEvidence(ev) {
    this._log(
      'error',
      `Validator ${ev.a.validator.slice(0, 14)}... signed two different ${ev.a.type}s at #${ev.a.height} - submitting evidence for slashing`,
    );
    try {
      this._submit({ type: 'evidence', data: ev });
    } catch (e) {
      // (a prevote and a precommit usually come as a pair, and every validator reports them:
      // the first proof in a block settles it)
      if (/nothing at stake|already slashed/.test(e.message))
        this._log('info', 'The penalty for it is already on its way: nothing more to report.');
      else this._log('error', `Could not submit evidence: ${e.message}`);
    }
  }

  _serveFaucet(d) {
    const cfg = (this.opts.network || {}).faucet;
    if (!cfg || !d || !ADDR_RE.test(d.address)) return;
    // Who was paid, and when: read from disk once and kept in memory. (Every request, a
    // repeated one included, used to read and parse the whole file, and anybody can send requests.)
    if (!this._faucet) {
      let log = {};
      try {
        log = JSON.parse(fs.readFileSync(this.faucetFile, 'utf8'));
      } catch (_) {
        /* first use */
      }
      this._faucet = { log, day: '', count: 0 };
    }
    const f = this._faucet;
    if (f.log[d.address]) return;
    const today = new Date().toISOString().slice(0, 10);
    if (f.day !== today) {
      f.day = today;
      f.count = 0;
      for (const at of Object.values(f.log)) if (typeof at === 'string' && at.startsWith(today)) f.count++;
    }
    if (f.count >= (cfg.perDay || 500)) return;
    try {
      this._submit({ type: 'transfer', to: d.address, amount: toMicro(cfg.amountUmb || 1000) });
      f.log[d.address] = new Date().toISOString();
      f.count++;
      this._saveFaucet();
      this._log('tx', `Faucet sent ${cfg.amountUmb || 1000} test UMB to ${d.address.slice(0, 14)}...`);
    } catch (e) {
      this._log('error', `Faucet failed: ${e.message}`);
    }
  }

  /** Write the faucet's log (whole, in the background; one write at a time, the newest state last). */
  _saveFaucet() {
    const f = this._faucet;
    if (f.writing) return void (f.again = true);
    f.writing = true;
    fs.writeFile(this.faucetFile, JSON.stringify(f.log), () => {
      f.writing = false;
      if (f.again) {
        f.again = false;
        this._saveFaucet();
      }
    });
  }

  requestFaucet() {
    if (this.mode !== 'network') throw new Error('the faucet is only for the public test network');
    if (!this.p2p.peers.size) throw new Error('not connected to any peers yet');
    this.p2p.gossip('faucet', { address: this.wallet.address, t: Date.now() });
    this._log('tx', 'Asked the network faucet for test UMB; it arrives in the next block or two if a faucet is online');
    return { asked: true };
  }

  /* ---------- wallet actions ---------- */
  _submit(fields) {
    return this._wtSubmitAs(this.wallet, fields);
  }

  /* ---------- hooks for core/wallet-tools.js ---------- */
  /** Sign fields with a key pair (the wallet or one of its receive addresses) and send them. */
  _wtSubmitAs(signer, fields) {
    const tx = this.signAs(signer, fields);
    if (this._prAfford(tx) && this._prSend(tx, () => this._prUsual(tx)))
      return { id: tx.id, nonce: tx.nonce, routed: true };
    this.sendSigned(tx);
    return { id: tx.id, nonce: tx.nonce };
  }
  /**
   * Sign fields with a key pair, with the next nonce for its address (counting the ones
   * waiting in the mempool), without sending. The wallet RPC (rpc/wallet-rpc.js) keeps a
   * signed transaction on disk before it goes out, so a crash or a retried request sends that
   * same transaction again and never a second one.
   */
  signAs(signer, fields) {
    if (!this.running) throw new Error('wallet locked');
    const nonce = this._nextNonce(signer.address);
    // (the least fee for its size, or the fee asked for if that is more: core/chain.js)
    return signTxWithFee({ ...fields, nonce }, signer, this.chainId, {
      withPubKey: !this.chain.knowsKey(signer.address),
    });
  }
  /** The number of an address's next payment, counting those in the mempool and those with the private route. */
  _nextNonce(address) {
    return Math.max(this.chain.nextNonce(address), this._prNonce(address) + 1);
  }
  /** The usual way after all. One whose predecessor is still with the route waits for it here (chain.js, early). */
  _prUsual(tx) {
    try {
      this.sendSigned(tx);
    } catch (e) {
      if (!this.chain.early || !this.chain.early.has(tx.id)) throw e;
    }
  }
  /** Whether a payment could be paid for (one that goes by the route is not tried on the mempool first, which would say). */
  _prAfford(tx) {
    const s = this.chain.state;
    const out = tx.type === 'multi_transfer' ? tx.data.outputs.reduce((n, o) => n + (+o[1] || 0), 0) : +tx.amount || 0;
    const need = (tx.type === 'unstake' ? 0 : out) + (tx.fee || 0);
    return need <= s.bal(tx.from) - s.locked(tx.from, this.chain.height + 1);
  }
  /** Hand a transaction this wallet signed to the mempool and the network (throws if refused). */
  sendSigned(tx) {
    if (!this.running) throw new Error('wallet locked');
    this._ownTx(tx);
    this.chain.submitTx(tx);
    if (this.mode === 'network')
      this.p2p.gossip('tx', tx, showsSender(tx) ? (p) => !this.outsideVpn.viaVpn(p) : undefined);
    // (its size as it travels and as blocks count it: worked out once per transaction and kept)
    this._log(
      'tx',
      `Submitted ${tx.type} ${tx.id.slice(0, 10)}... (${sigBytes(tx)}-byte ${sigAlgOf(sigBytes(tx)) || 'ML-DSA'} signature, ${txBytes(tx)} bytes in all)`,
    );
    return { id: tx.id, nonce: tx.nonce };
  }
  /**
   * Note a transaction of this node's own before it goes out: it is offered to peers again
   * should it still be waiting two blocks later (_offerAgain), and one that shows this
   * wallet's address stays off links inside the VPN.
   */
  _ownTx(tx) {
    this.ownSent.set(tx.id, { at: this.chain.height, n: 0 });
    if (this.ownSent.size > 1024) this.ownSent.delete(this.ownSent.keys().next().value);
    if (!showsSender(tx)) return;
    this.ownPublic.add(tx.id);
    if (this.ownPublic.size > 4096) this.ownPublic.delete(this.ownPublic.values().next().value);
  }
  /**
   * After a block: this wallet's own transactions that are still waiting here are offered to
   * peers once more, every second block, up to five times. A transaction is announced once;
   * a peer that got it at a bad moment (it was busy, or the sender's earlier one had not
   * reached it yet) holds it without it being in line for a block, and nobody would tell it
   * again.
   */
  _offerAgain(height) {
    if (!this.relay || !this.ownSent.size) return;
    for (const [id, s] of this.ownSent) {
      if (!this.chain.mempool.has(id) || s.n >= 5) this.ownSent.delete(id);
      else if (height - s.at >= 2) {
        s.at = height;
        s.n++;
        this.relay.offerAgain(id, this.ownPublic.has(id) ? (p) => this.outsideVpn.viaVpn(p) : null);
      }
    }
  }
  /**
   * A peer announced a transaction this node holds but has not taken in (see _offerAgain):
   * look at it once more, at most every few seconds for the same one.
   */
  _lookAgain(id, peer) {
    const tx = this.knownTx && this.knownTx.get(id);
    if (!tx || this.chain.mempool.has(id)) return;
    const busy =
      (this.checking && this.checking.has(id)) ||
      (this.zkPool && this.zkPool.has(id)) ||
      (this.zkLater && this.zkLater.has(id));
    if (busy) return;
    if (!this.lookedAgain) this.lookedAgain = new Map();
    const now = Date.now();
    if (now - (this.lookedAgain.get(id) || 0) < 3000) return;
    this.lookedAgain.delete(id);
    this.lookedAgain.set(id, now);
    if (this.lookedAgain.size > 4096) this.lookedAgain.delete(this.lookedAgain.keys().next().value);
    this._admit(tx, peer);
  }
  _wtAccount(addr) {
    const s = this.chain.state;
    return { b: s.bal(addr), s: s.stake(addr), n: s.nonce(addr), k: s.pubkeys.has(addr) };
  }
  _wtShared(addr) {
    return this.chain.state.shared.get(addr);
  }
  _wtFeature(name) {
    return this.chain.featureOn(name);
  }
  _wtHeight() {
    return this.chain.height;
  }
  /** Recent transactions involving an address, from the explorer index (newest 200). */
  _wtIncoming(addr) {
    const ex = this._explorer();
    const out = [];
    for (const r of (ex.addr.get(addr) || []).slice(-200)) {
      const h = Math.floor(r / TXPOS);
      const t = this.chain.getTx(h, r % TXPOS);
      if (t) out.push({ id: t.id, from: t.from, to: t.to, amount: t.amount, data: t.data, height: h });
    }
    return out;
  }
  _wtWatch() {}
  async _wtCheck(addrs) {
    return new Map(addrs.map((a) => [a, this._wtAccount(a)]));
  }

  /** Network upgrades: what each feature's status is (core/upgrades.js). */
  upgrades() {
    return { height: this.chain.height, ...this.chain.upgradeStatus() };
  }

  send({ to, amount }) {
    return this._submit({ type: 'transfer', to: String(to).trim(), amount: toMicro(amount) });
  }
  /** Pay 2-500 recipients with one transaction (one signature): outputs [{ to, amount }]. */
  sendMany({ outputs }) {
    const b = batchPayment(outputs);
    if (b.total + b.fee > this.chain.state.bal(this.wallet.address)) throw new Error('insufficient balance');
    return this._submit({ type: 'multi_transfer', data: b.data, fee: b.fee });
  }
  stake({ amount }) {
    return this._submit({ type: 'stake', amount: toMicro(amount) });
  }
  unstake({ amount }) {
    return this._submit({ type: 'unstake', amount: toMicro(amount) });
  }
  unjail() {
    return this._submit({ type: 'unjail' });
  }
  registerWebhost({ endpoint }) {
    const data = { endpoint: String(endpoint || 'node.umbra:7447'), kemPub: C.toHex(this.wallet.kemPublicKey) };
    if (this.vpnServer) data.wg = { port: this.vpnServer.port };
    return this._submit({ type: 'register_webhost', data });
  }
  addSite({ url }) {
    return this._submit({ type: 'register_site', data: { url: String(url).trim() } });
  }
  setLiveCover({ enabled, intensity }) {
    if (this.plain && enabled) throw new Error('this node runs with --plain: no cover traffic');
    this.cover.setEnabled(enabled, intensity);
    this._applyCoverLevel(enabled ? this.cover.intensity : 'off');
    return { enabled: this.cover.enabled, intensity: this.cover.intensity };
  }

  /**
   * One setting for all cover on this node: decoy site visits, random contacts with peers
   * (and the cover tunnels they open) and chaff on disguised links. "spam" is meant for
   * webhosts that want to add a lot of cover to the network.
   */
  _applyCoverLevel(level) {
    const L = COVER_LEVELS[level] || COVER_LEVELS.off;
    if (this.p2p) this.p2p.chaffMs = L.chaffMs;
    if (this.mesh) this.mesh.coverBoost = L.boost;
    this.coverLevel = level in COVER_LEVELS ? level : 'off';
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

  /* ---------- system-wide VPN ---------- */
  async vpnStatus() {
    if (!this.vpn)
      return {
        available: false,
        reason:
          'The system VPN routes your traffic through real webhost servers, so it works once the app is connected to a network.',
      };
    return {
      available: true,
      ...this.vpn.info(),
      oneHop: this._oneHop(),
      steady: this._steady(),
      pay: this.vpnPayView(),
      probe: await this.vpn.probe(),
    };
  }
  async vpnEnable({ killSwitch, twoHop, pad } = {}) {
    if (!this.vpn) throw new Error('the system VPN needs network mode');
    this._hopsChosen(twoHop);
    // (hosts: with the kill switch their names are looked up before the firewall closes)
    return this.vpn.enable({
      killSwitch,
      twoHop,
      pad,
      hosts: this.mesh && this.mesh.keepHosts ? this.mesh.keepHosts() : [],
    });
  }
  async vpnDisable() {
    if (!this.vpn) return { enabled: false };
    return this.vpn.disable();
  }
  /** The VPN page's figures: counts of this computer's own tunnel, never what is in it (vpn/meter.js). */
  vpnStats() {
    if (!this.meter) throw new Error('the system VPN needs network mode');
    return this.meter.snapshot();
  }
  /** "Is anything getting out around the VPN?": what this computer can see and try for itself (vpn/leakcheck.js). */
  async vpnCheck() {
    if (!this.vpn) throw new Error('the system VPN needs network mode');
    const n = this.opts.network || {};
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
    const s = this.chain.state;
    const f = this.wallet.address;
    const vals = s.validators();
    const totalStake = vals.reduce((t, [, v]) => t + v, 0);
    const recent = this.chain.recentHeaders(60).reverse();
    const g = this.chain.genesis;
    return {
      chainId: this.chainId,
      edition: this.edition,
      mode: this.mode,
      light: false,
      height: this.chain.height,
      blockMs: this.mode === 'network' ? ((this.opts.network || {}).blockMs ?? this.opts.blockMs) : this.opts.blockMs,
      supply: fmt(s.totalSupply()),
      reserve: fmt(s.bal(RESERVE_ADDRESS)),
      totalStaked: fmt(totalStake),
      founder: {
        address: f,
        balance: fmt(s.bal(f)),
        staked: fmt(s.stake(f)),
        // coins waiting after an unstake, and when the first of them are released
        ...waitingView(
          s.unbonding.filter((u) => u.address === f),
          s.unbondsOf(f),
          this.chain.height,
          this.mode === 'network' ? ((this.opts.network || {}).blockMs ?? this.opts.blockMs) : this.opts.blockMs,
        ),
        isValidator: vals.some(([a]) => a === f),
        isWebhost: s.webhosts.has(f),
        blocksProposed: s.proposed.get(f) || 0,
        isFounder: g.founder === f,
        jailedUntil: s.jailed.has(f) ? s.jailed.get(f) : null,
        missed: s.missed.get(f) || 0,
        nonce: s.nonce(f),
        pending: this.chain.pendingCount(f),
      },
      allocation: [
        {
          label: this.mode === 'devnet' && this.edition === 'customer' ? 'Founder allocation' : 'Founder wallet',
          value: 100_000_000,
        },
        { label: 'Protocol reserve', value: 860_000_000 },
        { label: 'Bootstrap validators', value: 40_000_000 },
      ],
      validators: vals.map(([a, v]) => ({
        address: a,
        stake: fmt(v),
        share: v / totalStake,
        you: a === f,
        webhost: s.webhosts.has(a),
        proposed: s.proposed.get(a) || 0,
        missed: s.missed.get(a) || 0,
      })),
      jailed: [...s.jailed.entries()].map(([a, until]) => ({ address: a, until })),
      liveness: this.chain.params,
      service: this._serviceView(),
      // (the two registries change rarely, and the app asks every few seconds)
      webhosts: this._derived('webhostView', s.webhosts, () =>
        [...s.webhosts.entries()].map(([a, w]) => ({
          address: a,
          endpoint: w.endpoint,
          since: w.since,
          you: a === f,
          vpn: !!w.wg,
        })),
      ),
      sites: this._derived('siteView', s.sites, () =>
        [...s.sites.entries()].map(([url, m]) => ({ url, addedBy: m.addedBy, height: m.height })),
      ),
      mempool: this.chain.mempool.size,
      publicRoute: this._prView(), // how payments that show this wallet's address leave
      // private payments: whether they are on, what the pool holds, and this wallet's share
      shielded: (() => {
        const v = this.shieldedOverview();
        return { on: v.on, available: v.available, balance: v.balance || 0, pending: v.pending || 0, pool: v.pool };
      })(),
      storage: {
        bytes: this.chain.store.sizeBytes ? this.chain.store.sizeBytes() : 0,
        signaturesRemovedBelow: this.chain.store.prunedBelow ? this.chain.store.prunedBelow() : 0,
        archive: !!this.chain.store.archive,
      },
      blockTimes: recent
        .slice(1)
        .map((b, i) => ({ h: b.height, ms: b.timestamp - recent[i].timestamp, txs: this.blockSummary(b).txCount })),
      liveCover: this.cover.enabled,
      coverStats: this.cover.stats,
      network:
        this.mode === 'network'
          ? {
              nodeId: this.p2p.id,
              port: this.p2p.port,
              listening: this.p2p.listenEnabled,
              peers: this.p2p.peerList(),
              bestPeerHeight: Math.max(this.chain.height, ...[...this.p2p.peers.values()].map((p) => p.height || 0)),
              consensus: this.consensus.info(),
              genesisHash: this.genesis.hash,
              vpn: this.vpn ? this.vpn.info() : null,
              vpnServer: this.vpnKeeper && this.vpnKeeper.wanted() ? this.vpnKeeper.info() : null,
              bandwidth: this.budget ? this.budget.status() : null,
              rate: this.rate ? this.rate.status() : null,
            }
          : null,
      params: {
        minValidatorStake: fmt(this.chain.minValidatorStake),
        maxValidators: this.chain.maxValidators || null,
        minWebhostStake: fmt(webhostStakeAt(this.chain.state, this.chain.height + 1)),
        blockReward: fmt(PARAMS.BLOCK_REWARD),
        minFee: fmt(PARAMS.MIN_FEE),
        // blocks unstaked coins wait, and about how many hours that is here
        unbonding: this.chain.unstakeWait(),
        unbondingHours: hoursOf(
          this.chain.unstakeWait(),
          this.mode === 'network' ? ((this.opts.network || {}).blockMs ?? this.opts.blockMs) : this.opts.blockMs,
        ),
      },
    };
  }

  _serviceView() {
    const P = this.chain.params;
    const st = this.chain.state;
    const h = this.chain.height;
    const cur = epochOf(h, P);
    const me = this.wallet ? this.wallet.address : null;
    let n;
    let pool;
    if (U.isOn(st.upgrades, 'pay-leaves', st.height)) {
      // the head counts are kept by the chain: nothing to count here
      n = { all: st.payCount(cur), mine: me ? st.payCountOf(cur, me) : 0 };
      pool = st.pools.get(String(cur)) || 0;
    } else {
      const L = st.service[cur] || { pool: 0, clients: {} };
      pool = L.pool;
      // (the customers are counted once per block: the app and the public API ask far more often)
      n = this._svcCount;
      if (!n || n.state !== st || n.me !== me) {
        let mine = 0;
        let all = 0;
        for (const c in L.clients) {
          all++;
          if (L.clients[c].includes(me)) mine++;
        }
        n = this._svcCount = { state: st, me, all, mine };
      }
    }
    return {
      stakingPercent: P.stakingRewardPercent,
      webhostPercent: 100 - P.stakingRewardPercent,
      epoch: cur,
      epochBlocks: P.serviceEpoch,
      blocksLeft: P.serviceEpoch - (h % P.serviceEpoch),
      pool: fmt(pool),
      customers: n.all,
      myCustomers: n.mine,
      pendingReceipts: this.receipts.size,
      earnings: {
        total: fmt(this.earnings.total),
        last: this.earnings.lastPayout && { ...this.earnings.lastPayout, amount: fmt(this.earnings.lastPayout.amount) },
      },
      minBalance: P.receiptMinBalanceUmb,
    };
  }

  /** Summary of a block or of its header (headers carry _txn, the number of transactions). */
  blockSummary(b) {
    const txCount = Array.isArray(b.txs) ? b.txs.length : (b._txn ?? b.txCount ?? 0);
    return {
      height: b.height,
      hash: b.hash,
      prevHash: b.prevHash,
      proposer: b.proposer || 'genesis',
      timestamp: b.timestamp,
      txCount,
      stateRoot: b.stateRoot || '',
      sigBytes: b.sig ? b.sig.length / 2 : 0,
      commitSigs: b.commit ? b.commit.sigs.length : 0,
      round: b.round || 0,
    };
  }
  blocks({ limit = 40 } = {}) {
    return this.chain.recentHeaders(Math.min(500, limit)).map((b) => this.blockSummary(b));
  }
  block({ height }) {
    const b = this.chain.getBlock(height);
    if (!b) throw new Error('no such block');
    return {
      ...this.blockSummary(b),
      txs: b.txs.slice(0, BLOCK_TX_VIEW).map((t) => this._txView(t)),
      txsShown: Math.min(BLOCK_TX_VIEW, b.txs.length),
    };
  }
  _txView(t, viewer) {
    if (t.type === 'multi_transfer') {
      const outs = t.data && Array.isArray(t.data.outputs) ? t.data.outputs : [];
      const mine = viewer && viewer !== t.from ? outs.find((o) => o[0] === viewer) : null; // what this address received
      const total = mine ? mine[1] : outs.reduce((x, o) => x + (+o[1] || 0), 0);
      return {
        id: t.id,
        type: t.type,
        from: t.from,
        to: mine ? viewer : null,
        amount: fmt(total),
        fee: fmt(t.fee),
        nonce: t.nonce,
        data: { recipients: outs.length },
      };
    }
    // what the chain shows of a private payment: coins entering or leaving publicly, the fee, the size
    if (t.type === 'shielded') return SH.viewOf(t, fmt);
    // a hash lock, its claim or its refund: the lock's terms, and whom a claim or refund pays
    if (HL.HTLC_TYPES.has(t.type)) return HL.viewOf(t, fmt, (id) => this._lockOf(id));
    return {
      id: t.id,
      type: t.type,
      from: t.from,
      to: t.to,
      amount: t.amount ? fmt(t.amount) : 0,
      fee: fmt(t.fee),
      nonce: t.nonce,
      data:
        t.type === 'evidence'
          ? { offender: t.data.a.validator }
          : t.type === 'service_claim'
            ? { receipts: t.data.receipts.length }
            : t.data && { url: t.data.url, endpoint: t.data.endpoint },
    };
  }

  meshSnapshot() {
    return this.mesh.snapshot();
  }
  recentEvents() {
    return this.events.slice(-120);
  }

  _log(kind, text, extra = {}) {
    // (fine: every step on the way, for the console at the foot of the window and not for the short list of events)
    const e = { t: Date.now(), kind, text, local: !!extra.local, ...(extra.fine ? { fine: true } : {}) };
    this.events.push(e);
    if (this.events.length > 500) this.events.splice(0, this.events.length - 500);
    this.emit('event', e);
  }
}

addWalletTools(UmbraEngine);
addShieldedWallet(UmbraEngine);
addShieldedNode(UmbraEngine);
addOwnDns(UmbraEngine);
addPayAccount(UmbraEngine);
addEntries(UmbraEngine);
addPublicRoute(UmbraEngine);
require('./explorer').addExplorer(UmbraEngine); // public API views and the explorer index
// "check for updates" (only when asked; see core/updates.js)
UmbraEngine.prototype.checkForUpdate = function checkForUpdate() {
  return require('./updates').checkForUpdate({ url: this.opts.updateUrl }); // the address is fixed, never taken from the page
};

module.exports = {
  batchPayment,
  sigBytes,
  sigAlgOf,
  UmbraEngine,
  CHAIN_ID,
  CHAIN_IDS,
  FAUCET_UMB,
  DEFAULT_SITES,
  toMicro,
  fmt,
};
