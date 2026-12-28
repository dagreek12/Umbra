'use strict';
/**
 * The private route: a private payment leaves this wallet through a chance tunnel and is
 * passed on by webhosts, each of which opens one layer of it (network/onion.js), until the
 * last one hands it to the network like a payment of its own. PRIVACY-DESIGN.md section 9
 * has the reasons and the limits; in short:
 *
 *   wallet --chance tunnel--> webhost A ----> webhost B ----> webhost C ----> everyone
 *            sees the wallet,          sees A and C,     sees B and the
 *            not the payment           nothing else      payment, not the wallet
 *
 * Without it a wallet hands a private payment to the nodes it is linked to, and a link
 * names the wallet at its other end: those nodes learn which wallet made a private payment
 * and when (not what it pays or to whom).
 *
 * As a sender (every wallet):
 *   - a payment that shows no address waits for a chance tunnel with a webhost that passes
 *     cells on (ability "mix1"), picks one or two more such webhosts at random from the
 *     registered ones, and goes into that tunnel as one cell (three cells a minute through
 *     one tunnel at most, each a few seconds after the last). The odds of a tunnel are not
 *     changed for it: tunnels open as they always do.
 *   - it is watched until it is in a block. If it is not after a minute and a half it goes
 *     again, by other webhosts, three times in all.
 *   - mode "prefer" (the default): when no route can be had, or no tunnel opens in time, the
 *     payment is sent the old way, and the log says so. Mode "require": it is never sent
 *     the old way. Mode "off": always the old way.
 *   - once a payment has gone into the route it is never sent the old way, in any mode. A
 *     webhost on its way that wanted to see who sends it would otherwise only have to drop
 *     it. A payment that does not arrive is reported as not sent, and its notes are free
 *     again once its last cell has expired and can no longer arrive.
 *   - cover cells: now and then (every 20 minutes on average) the wallet sends a cell that
 *     holds nothing, by the same way, so that sending a cell does not mean having paid.
 *   - mode "quiet": a payment leaves only in the place of a cover cell, at the moment and in
 *     the size that cell would have had, and every cell of the wallet asks for a longer hold
 *     on its way (two minutes on average instead of 15 seconds). The cells this wallet sends
 *     are then the same whether it pays or not (Loopix sends this way), and many more cells
 *     of other wallets lie between a payment and the cell it left in. The price is the
 *     wait for the next cover cell. Never the old way, like "require".
 *
 * Payments that show their sender go the same way where the wallet's owner chose so (pubMode;
 * core/public-route.js has the reasons). They travel in the same cells, so no webhost but the
 * last can tell them from the others. Releases before 1.11.0 drop them at the last webhost,
 * so theirs has to be one that says it takes them (ability "mix2").
 *
 * As a webhost (full nodes that are registered webhosts):
 *   - a cell is taken from a customer through its open tunnel, or from another webhost; one
 *     layer comes off; it is held for the time its sender asked for (a second or two at the
 *     first and the last webhost, 15 seconds on average at the one between, two minutes for
 *     a quiet wallet's cells: cells leave in another order than they came in, and a
 *     payment's block says little about when its cell was sent) and passed to the next
 *     webhost, over the link to it
 *     or over a new link to its registered address; the last webhost hands the payment to
 *     its own node, which checks and announces it like any other.
 *   - each cell is passed on once (the number its layer gives it is remembered until the
 *     block height it expires at), and each peer may send only so many. A cell whose
 *     expiry passes while it is held here is dropped, not passed on late.
 *
 * Which webhosts pass cells on is asked of the peers ("getrelays"); only webhosts on this
 * node's verified list are ever used, so an answer can add no one who has not staked. The
 * choice among them is uniform on purpose: it does not learn from routes that failed,
 * because a webhost that drops cells on purpose could otherwise teach wallets to avoid the
 * honest ones.
 */
const { EventEmitter } = require('events');
const nodeCrypto = require('crypto');
const { random } = require('../core/rand');
const { sample } = require('../core/sample');
const { hostOf } = require('../p2p/dns-cache');
const { encodeTx } = require('../core/txcodec');
const C = require('../core/crypto');
const O = require('./onion');

const CAP = 'mix1';
const CAP_LIKE = 'like1'; // plays the far end of a stand-in VPN session (1.13.0, network/standin.js)
const CAP_STREAM = 'stream1'; // opens connections for a wallet's own route (1.14.0, network/streams.js)
const CAP_DNS = 'dns1'; // looks names up for them too (1.13.0)
const CAP_ASK = 'ask1'; // passes light wallets' questions on and answers them (1.12.0, network/ask.js)
const CAP_PUBLIC = 'mix2'; // hands payments that show their sender to the network too (1.11.0)
// A cell travels in a frame of its own kind (p2p/node.js, sendCell), with one byte in front:
const CELL_IN = 1; // [1][16-byte tunnel session][4-byte tag][cell]: a customer's cell, through its tunnel
const CELL_HOP = 2; // [2][cell]: from one webhost to the next
const MODES = Object.freeze(['off', 'prefer', 'require', 'quiet']);
const MODES_PUBLIC = Object.freeze(['off', 'prefer', 'require']);
const OWNER_RE = /^[0-9a-f]{16}$/;
const ADDR_RE = /^umb1[0-9a-f]{40}$/;

const MIN_HOPS = 2; // fewer webhosts than this is no route
const PER_MINUTE = 3; // cells one tunnel carries in a minute, at most (each a few seconds after the last)
const TUNNEL_LEFT_MS = 2500; // a tunnel about to close is left alone
const RELAY_FRESH_MS = 5 * 60_000; // how long a peer's word that a webhost passes cells on is used
const ASK_MS = 60_000;
const HOLD_BLOCKS = 8; // after its last cell's expiry, before a payment that did not arrive is given up for good
const LEARN_MS = 3000; // how long a peer's answer to "who passes cells on?" is waited for
const MAX_DELAY_MS = 8 * 60_000; // the longest a webhost holds a cell that another webhost passed to it, whatever the cell asks
const MAX_IN_DELAY_MS = 10_000; // and a customer's cell: a wallet asks its first webhost for a second or so, never more
const MAX_AHEAD = 1024; // blocks a cell's expiry may lie ahead
/*
 * Every webhost on a cell's way reads the cell's expiry. Were it "this block plus sixty", it
 * would be a number the first and the last webhost could compare to find each other's
 * cells. So it is rounded up to the next multiple of this: all cells made within the same
 * few minutes carry the same one.
 */
const EXPIRY_STEP = 64;
// A cover cell's class: nearly always the common one, now and then a larger one, so that a
// large cell need not be a payment either.
const COVER_CLASSES = Object.freeze([
  [0.95, 0],
  [0.99, 1],
  [1, 2],
]);
const MAX_HELD = 64 * 1024 * 1024; // bytes of cells waiting out their delay or their link, all together
const HOP_SHARE = 4; // of that room, the cells one webhost passed here take a quarter at most
const DIAL_MS = 10_000;
const EXIT_PER_MIN = 60; // payments this node takes off the route a minute
const BUCKETS = Object.freeze({
  in: { size: 4, perSec: 0.1 }, // from a customer: four at once, then one every ten seconds
  hop: { size: 40, perSec: 1 }, // from a webhost
});
const SEEN_MAX = 200_000;
const RELAYS_MAX = 4000;

const validEndpoint = (e) =>
  typeof e === 'string' && (/^wss?:\/\/[^\s]+$/.test(e) || /^[A-Za-z0-9.-]+:\d{1,5}$/.test(e)) && e.length <= 100;

class PrivateRoute extends EventEmitter {
  /**
   * p2p, mesh, wallet, chainId
   * getWebhosts(): Map(address -> { kemPub, endpoint }) of verified webhosts
   * getHeight():   the chain height this node is sure of
   * isDone(id, tx): this payment is with the network (in a block, or in this node's mempool from a peer)
   * deliver(buf):  a payment that leaves the route here -> true if it was one (webhosts)
   * relay:         pass cells on (full nodes; it takes a registered webhost to be asked to)
   * sparing():     near the day's bandwidth limit: no cover cells
   * @param {any} o
   */
  constructor({
    p2p,
    mesh,
    wallet,
    chainId,
    getWebhosts,
    getHeight,
    isDone = () => false,
    deliver = null,
    relay = false,
    mode = 'prefer',
    pubMode = 'off',
    hops = 3,
    sameHost = false,
    coverMs = 20 * 60_000,
    delayMs = 1200,
    holdMs = 15_000,
    quietHoldMs = 120_000,
    ttlBlocks = 150,
    fresh = null,
    handoverMs = 75_000,
    settleMs = 8_000,
    retryMs = 30_000,
    tries = 3,
    tunnelGapMs = [4000, 9000],
    tickMs = 1000,
    asking = false, // (a light wallet: it wants to know who answers questions, whatever its modes)
    sparing = () => false,
    log = () => {},
  }) {
    super();
    Object.assign(this, { p2p, mesh, wallet, chainId, getWebhosts, getHeight, isDone, deliver, sparing, log });
    this.asking = !!asking;
    this.fresh = fresh; // webhosts' short-lived keys (network/fresh-keys.js)
    this.mode = MODES.includes(mode) ? mode : 'prefer';
    this.pubMode = MODES_PUBLIC.includes(pubMode) ? pubMode : 'off'; // payments that show their sender
    this.hops = Math.min(O.MAX_HOPS, Math.max(MIN_HOPS, hops | 0 || 3));
    this.sameHost = !!sameHost; // webhosts registered at one host may share a route (test networks on one machine)
    this.relayOn = !!relay;
    this.coverMs = coverMs > 0 ? coverMs : 0;
    if (this.mode === 'quiet' && !this.coverMs)
      throw new Error(
        '"privateRoute": "quiet" sends payments in the place of cover cells: it cannot go with "routeCover": false',
      );
    Object.assign(this, { delayMs, holdMs, quietHoldMs, ttlBlocks, handoverMs, settleMs, retryMs, tries });
    Object.assign(this, { tunnelGapMs, tickMs });
    // (quiet sending: how long a payment waits for a cover cell to take the place of, before it is given up)
    this.quietMaxMs = Math.max(12 * this.coverMs, 10 * 60_000);
    this.jobs = new Map(); // payment id -> job (and 'cover:n' for a cover cell)
    this.relays = new Map(); // webhost address -> when a peer last said it passes cells on
    this.takesPublic = new Map(); // webhost address -> when a peer last said it takes payments that show their sender off the route
    this.takesStream = new Map(); // ...and that it opens connections for others
    this.owners = new Map(); // address -> { tag, at }: whose a webhost says it is (1.15.0)
    this.places = new Map(); // address -> { cc, at }: the country a webhost says it is in
    this.takesLike = new Map(); // ...and that it plays the far end of a stand-in VPN session
    this.takesDns = new Map(); // ...and that it looks names up for them
    this.takesAsk = new Map(); // webhost address -> when a peer last said it answers light wallets' questions
    this.asked = new WeakMap(); // peer -> when it was last asked
    this.answered = new WeakSet(); // peers that have said who passes cells on
    this.open = new WeakSet(); // peers that were asked and have not answered yet
    this.used = null; // { sid, times, next }: when the current tunnel carried cells, and when it may carry the next
    this.tags = new Map(); // tag -> job, until the first webhost has answered
    this.seen = new Map(); // cell number -> the height it expires at
    this.held = []; // cells waiting out their delay, soonest first
    this.heldBytes = 0;
    // webhost address -> bytes of the cells it passed here that still wait (by address, not by
    // link: a webhost that closes its link and opens another has not emptied its share)
    this.heldBy = new Map();
    this.waiting = []; // cells waiting for a link to their next webhost
    this.buckets = new WeakMap();
    this.exits = [];
    this.startedAt = Date.now();
    this.nextCover = 0;
    this.coverN = 0;
    this.stats = {
      sent: 0, // payments handed to a first webhost
      resent: 0,
      delivered: 0, // seen with the network afterwards
      direct: 0, // sent the old way instead (no route to be had)
      lost: 0, // went into the route and did not arrive
      coverSent: 0,
      taken: 0, // cells taken as a webhost
      forwarded: 0,
      exited: 0,
      coverSeen: 0,
      dropped: { bad: 0, replay: 0, expired: 0, rate: 0, next: 0, busy: 0, unreachable: 0, off: 0 },
    };
    this._onCell = (peer, buf) => this._cell(peer, buf);
    this._onDirect = (t, d, peer) => this._direct(t, d, peer);
    this._onPeer = (p) => {
      this._flush(p);
      this._ask(p);
    };
    p2p.on('cell', this._onCell);
    p2p.on('direct', this._onDirect);
    p2p.on('peer', this._onPeer);
    p2p.on('peer-wallet', this._onPeer);
  }

  start() {
    if (this.timer) return;
    this.startedAt = Date.now();
    this.timer = setInterval(() => this.tick(), this.tickMs);
    this.timer.unref?.();
  }

  stop() {
    clearInterval(this.timer);
    this.timer = null;
    clearTimeout(this.holdTimer);
    this.holdTimer = null;
    this.p2p.off('cell', this._onCell);
    this.p2p.off('direct', this._onDirect);
    this.p2p.off('peer', this._onPeer);
    this.p2p.off('peer-wallet', this._onPeer);
    for (const j of this.jobs.values()) if (j.settle) j.settle.reject(new Error('wallet locked'));
    this.jobs.clear();
    this.tags.clear();
    this.held = [];
    this.waiting = [];
    this.heldBytes = 0;
    this.heldBy = new Map();
  }

  /* ------------------------------------------------------------------ sending */

  /** Does this node pass cells on right now? */
  relaying() {
    const me = this.wallet;
    if (!this.relayOn || !me || !me.kemSecretKey || !this.mesh || this.mesh.plain || this.mesh.refuseTunnels)
      return false;
    const w = this.getWebhosts().get(me.address);
    // (cells are made for the key on the chain: a node that holds another one can open none)
    return !!w && w.kemPub === C.toHex(me.kemPublicKey);
  }

  /** Is the route in use at all, for payments of either kind? */
  _on() {
    return this.mode !== 'off' || this.pubMode !== 'off';
  }
  _modeOf(job) {
    return job && job.open ? this.pubMode : this.mode;
  }
  _name(job) {
    return `${job.open ? 'Payment' : 'Private payment'} ${String(job.id).slice(0, 10)}...`;
  }
  /** How often a payment is sent. One that shows its sender has a number that counts once: again does no harm. */
  _triesOf(job) {
    return job.open ? 2 * this.tries : this.tries;
  }

  _canEnter(p, wh) {
    return !!(p.ready && p.caps && p.caps.has(CAP) && p.wallet && p.wallet !== this.wallet.address && wh.has(p.wallet));
  }

  /** The peers' word on who passes cells on, and what this node sees itself. */
  _ask(p) {
    if (!(this._on() || this.asking) || !p || !p.ready || !p.caps || !p.caps.has(CAP)) return;
    const now = Date.now();
    if (now - (this.asked.get(p) || 0) < ASK_MS / 2) return;
    this.asked.set(p, now);
    this.open.add(p);
    p.send('getrelays', {});
  }
  _learn(addr, now = Date.now(), map = this.relays) {
    if (!ADDR_RE.test(addr)) return;
    map.delete(addr);
    map.set(addr, now);
    if (map.size > RELAYS_MAX) map.delete(map.keys().next().value);
  }

  /** Webhosts that answer light wallets' questions, as far as this node knows now (network/ask.js). */
  answering() {
    const fresh = Date.now() - RELAY_FRESH_MS;
    return [...this.takesAsk].filter(([, at]) => at >= fresh).map(([a]) => a);
  }

  /** Webhosts that look names up for them. */
  resolving() {
    const fresh = Date.now() - RELAY_FRESH_MS;
    return [...this.takesDns].filter(([, at]) => at >= fresh).map(([a]) => a);
  }

  /** Whether this webhost is said to open connections for a route of a wallet's own. */
  streams(a) {
    return (this.takesStream.get(a) || 0) >= Date.now() - RELAY_FRESH_MS;
  }
  /** The country that webhost is said to be in (its own word, passed on by a peer), or null. */
  placeOf(a) {
    const x = this.places.get(a);
    return x && x.at >= Date.now() - RELAY_FRESH_MS ? x.cc : null;
  }
  /** Whose webhost it is, as its operator says ("--owner"): the same word for two of them is all it means. */
  ownerOf(a) {
    if (a === this.wallet.address) return this.p2p.owner || null;
    for (const p of this.p2p.peers.values()) if (p.wallet === a) return p.owner || null;
    const x = this.owners.get(a);
    return x && x.at >= Date.now() - RELAY_FRESH_MS ? x.tag : null;
  }
  /** Whether this webhost is said to play the far end of a stand-in VPN session. */
  plays(a) {
    return (this.takesLike.get(a) || 0) >= Date.now() - RELAY_FRESH_MS;
  }

  /** Whether peers that take part have still to say who else does. */
  learning() {
    return !this.p2p.peers.size || this._learning();
  }

  /** Still waiting to hear who passes cells on (a peer was asked a moment ago and has not answered)? */
  _learning() {
    const now = Date.now();
    for (const p of this.p2p.peers.values())
      if (p.ready && p.caps && p.caps.has(CAP) && !this.answered.has(p) && now - (this.asked.get(p) || 0) < LEARN_MS)
        return true;
    return false;
  }

  /**
   * A route that starts at this webhost: [its address, one or two more], or null. open: for a
   * payment that shows its sender, so it has to end at a webhost that takes those.
   */
  _pick(entry, wh, avoid = null, open = false) {
    const first = wh.get(entry);
    if (!first) return null;
    const fresh = Date.now() - RELAY_FRESH_MS;
    const taken = new Set([hostOf(first.endpoint)]);
    const out = [entry];
    const all = [...this.relays].filter(
      ([a, at]) => at >= fresh && a !== entry && a !== this.wallet.address && wh.has(a) && !(avoid && avoid.has(a)),
    );
    const order = sample(all).map(([a]) => a);
    // one webhost per host: two that were registered at the same place are one operator's
    const free = (a) => {
      const host = hostOf(wh.get(a).endpoint);
      if (!this.sameHost && host && taken.has(host)) return false;
      taken.add(host);
      return true;
    };
    let last = null;
    if (open) {
      // (the last one first, at random among those that will do; the others as always)
      last = order.find((a) => (this.takesPublic.get(a) || 0) >= fresh && free(a)) || null;
      if (!last) return null;
    }
    for (const a of order) {
      if (out.length + (last ? 1 : 0) >= this.hops) break;
      if (a !== last && free(a)) out.push(a);
    }
    if (last) out.push(last);
    return out.length >= MIN_HOPS ? out : null;
  }

  /** Whether a payment could go by the route about now: { ok, why, learning }. open: one that shows its sender. */
  possible(open = false) {
    if (open ? !this._on() : this.mode === 'off') return { ok: false, why: 'the private route is switched off' };
    if (!this.mesh || this.mesh.plain) return { ok: false, why: 'this node opens no tunnels' };
    const wh = this.getWebhosts();
    const learning = this._learning();
    const entries = [...this.p2p.peers.values()].filter((p) => this._canEnter(p, wh));
    if (!entries.length)
      return {
        ok: false,
        learning,
        why: 'none of the nodes this wallet is linked to is a webhost that passes private payments on',
      };
    if (!entries.some((p) => this._pick(p.wallet, wh, null, open)))
      return {
        ok: false,
        learning,
        why:
          open && entries.some((p) => this._pick(p.wallet, wh))
            ? 'no webhost is known that takes payments of this kind off the route (they need version 1.11.0)'
            : 'fewer than two webhosts at different hosts that pass private payments on are known',
      };
    return { ok: true };
  }

  /**
   * Is this payment still with the route? Waiting for a tunnel, sent, about to be sent again,
   * or given up with its last cell not yet expired (it could still arrive).
   */
  tracking(id) {
    return this.jobs.has(id);
  }
  /** Where a payment is on the route: 'waiting', 'sent', 'lost' (given up; its notes are held until it cannot arrive any more) or null. */
  stateOf(id) {
    const j = this.jobs.get(id);
    return !j ? null : j.state === 'queued' ? 'waiting' : j.state;
  }

  /**
   * Send a payment by the route. Resolves once it is with a first webhost, { via: 'route',
   * hops, entry }, or, in mode "prefer", when no route can be had: { via: 'direct', why }
   * (the caller then sends it the old way). Mode "require" rejects instead.
   * open: a payment that shows its sender (it goes by pubMode, never quietly).
   */
  send(tx, { open = false } = {}) {
    const mode = open ? this.pubMode : this.mode;
    if (mode === 'off') return Promise.resolve({ via: 'direct', why: 'the private route is switched off' });
    const have = this.jobs.get(tx.id);
    if (have)
      return Promise.resolve({
        via: 'route',
        hops: have.route ? have.route.length : this.hops,
        ...(this.takeable(tx.id) ? { quiet: true, coverMs: this.coverMs } : {}),
      });
    let bytes;
    try {
      bytes = encodeTx(tx);
    } catch (_) {
      bytes = null;
    }
    const cls = bytes ? O.classFor(bytes.length) : -1;
    if (cls < 0) return this._cannot(null, 'this payment does not fit a cell', mode);
    if (mode === 'quiet') {
      // It leaves in the place of one of this wallet's cover cells (_pump), whenever that is:
      // the caller is told at once that it is on its way, and its notes are held meanwhile.
      const p = this.possible();
      if (!p.ok && !p.learning) return this._cannot(null, p.why);
      if (this.sparing())
        return this._cannot(
          null,
          "this node is near its day's bandwidth limit and sends no cover cells until tomorrow",
        );
      const job = {
        id: tx.id,
        tx,
        bytes: Buffer.from(bytes),
        cls,
        real: true,
        quiet: true,
        state: 'queued',
        tries: 0,
        queuedAt: Date.now(),
        settle: null,
        avoid: new Set(),
      };
      this.jobs.set(job.id, job);
      const minutes = Math.max(1, Math.round(this.coverMs / 60_000));
      this.log(
        'tx',
        `Private payment ${tx.id.slice(0, 10)}... leaves at one of this wallet's cover times, in the place of a cell that would have held nothing: in about ${minutes} minute${minutes === 1 ? '' : 's'} on average`,
      );
      return Promise.resolve({ via: 'route', hops: this.hops, quiet: true, coverMs: this.coverMs });
    }
    return new Promise((resolve, reject) => {
      const job = {
        id: tx.id,
        tx,
        bytes: Buffer.from(bytes),
        cls,
        real: true,
        open,
        state: 'queued',
        tries: 0,
        queuedAt: Date.now(),
        settle: { resolve, reject },
        avoid: new Set(),
      };
      this.jobs.set(job.id, job);
      this.tick();
    });
  }

  /** Can this payment still be taken back? It waits for a cover cell and has never left this wallet. */
  takeable(id) {
    const j = this.jobs.get(id);
    return !!(j && j.real && j.quiet && !j.tries && j.state === 'queued');
  }

  /**
   * Take back a payment that waits for a cover cell to leave in (quiet sending). True when it
   * was taken back: nothing of it has left this wallet, so nothing can arrive. A payment that
   * has gone into a tunnel, even once, cannot be taken back.
   */
  cancel(id) {
    if (!this.takeable(id)) return false;
    this.jobs.delete(id);
    this.log(
      'tx',
      `Private payment ${String(id).slice(0, 10)}... was taken back before it left this wallet: nothing was spent`,
    );
    return true;
  }

  /**
   * Send another way from now on (the app's setting). Not while a payment is still with the
   * route: what becomes of that one was decided when it was made.
   */
  setMode(mode) {
    if (!MODES.includes(mode)) throw new Error('the private route is "prefer", "require", "quiet" or "off"');
    if (mode === this.mode) return this.mode;
    for (const j of this.jobs.values())
      if (j.real && !j.open)
        throw new Error(
          'a private payment is still on its way or waiting to leave: change this once it has arrived or been taken back',
        );
    if (mode === 'quiet' && !this.coverMs)
      throw new Error('quiet sending puts payments in the place of cover cells: it cannot go with "routeCover": false');
    const was = this.mode;
    this.mode = mode;
    this._switched(was !== 'off' || this.pubMode !== 'off');
    return this.mode;
  }
  /** The same for payments that show their sender. */
  setPublicMode(mode) {
    if (!MODES_PUBLIC.includes(mode)) throw new Error('payments go by the route "prefer", "require" or "off"');
    if (mode === this.pubMode) return mode;
    for (const j of this.jobs.values())
      if (j.open && !this.isDone(j.id, j.tx))
        throw new Error('a payment is still on its way by the private route: change this once it has arrived');
    const was = this._on();
    this.pubMode = mode;
    this._switched(was);
    return mode;
  }
  _switched(wasOn) {
    if (!this._on()) {
      for (const [id, j] of this.jobs) if (!j.real) this.jobs.delete(id); // (cover cells that waited for a tunnel)
    } else if (!wasOn) for (const p of this.p2p.peers.values()) this._ask(p);
  }

  /** No route for this payment: the old way (prefer) or an error (require, quiet). */
  _cannot(job, why, mode = this._modeOf(job)) {
    if (job) this.jobs.delete(job.id);
    const settle = job && job.settle;
    if (mode === 'require' || mode === 'quiet') {
      const e = new Error(
        job && job.open
          ? `this payment was not sent: ${why}, and this wallet sends payments by the private route only (publicRoute "require"). Nothing was spent`
          : `this payment was not sent: ${why}, and this wallet sends private payments by the private route only (privateRoute "${mode}"). Nothing was spent`,
      );
      if (settle) return void settle.reject(e);
      return Promise.reject(e);
    }
    this.stats.direct++;
    const r = { via: 'direct', why };
    if (settle) return void settle.resolve(r);
    return Promise.resolve(r);
  }

  _arrived(job) {
    this.jobs.delete(job.id);
    this.stats.delivered++;
    this.log(
      'tx',
      `${this._name(job)} reached the network by the private route${job.tries > 1 ? ` on try ${job.tries}` : ''}`,
    );
  }

  /**
   * A payment that went into the route and did not arrive. It is not sent the old way: a
   * webhost that wanted to see who sends a payment would then only have to drop it. Its
   * notes stay held until its last cell has expired, so that it cannot still arrive after
   * the wallet has spent them on something else.
   */
  _giveUp(job, why) {
    job.state = 'lost';
    job.until = (job.expiry || this.getHeight()) + HOLD_BLOCKS;
    this.stats.lost++;
    this.log(
      'error',
      `${this._name(job)} has not arrived by the private route (${why}). It is not sent another way. ${job.open ? 'No other payment takes its number' : 'Its notes stay held'} until block ${job.until.toLocaleString('en-US')}, in case it still arrives`,
    );
  }

  /**
   * How long webhost number i on a route (0: the first) is asked to hold a cell: random, a
   * second or so on average; at the webhost after the first, 15 seconds on average, and two
   * minutes for the cells of a wallet that sends quietly. That one hold is what spreads a
   * payment's arrival over the blocks of the next minute (or of the next minutes), so that
   * the block it lands in says little about when its cell was handed over; and it sits
   * between the first webhost and the last, so that the two cannot match a cell by its
   * timing either. Cover cells are held the same way as payments.
   */
  _delay(i = 0) {
    const hold = this._hold();
    const mean = i === 1 && hold > 0 ? hold : this.delayMs;
    return Math.min(4 * mean, -Math.log(1 - random()) * mean);
  }
  /** The average of the long hold this wallet's cells ask for now. */
  _hold() {
    return Math.max(0, this.mode === 'quiet' ? this.quietHoldMs : this.holdMs);
  }
  /**
   * How long a payment that went into a tunnel is given to show up in a block before it goes
   * again: the longest it can be held on its way, and half a minute.
   */
  _patience() {
    return this.retryMs + 4 * this._hold();
  }

  /** Put the next waiting cell into the open tunnel, if there is one that can carry it. */
  _pump() {
    const t = this.mesh && this.mesh.tunnel;
    if (!t || !t.ok || !this._on()) return;
    const now = Date.now();
    const peer = this.p2p.peers.get(t.peerId);
    const wh = this.getWebhosts();
    if (!peer || !this._canEnter(peer, wh) || peer.wallet !== t.hostAddr || t.expires - now < TUNNEL_LEFT_MS) return;
    if (!this.used || this.used.sid !== t.sid) this.used = { sid: t.sid, times: [], next: 0 };
    const u = this.used;
    u.times = u.times.filter((x) => now - x < 60_000);
    if (u.times.length >= PER_MINUTE || now < u.next) return;
    // A payment that goes again takes another tunnel than the one it went into before, so
    // that it starts at another webhost; unless this tunnel will be open for longer than the
    // payment may wait (a VPN tunnel lasts minutes), and there is no other to be had in time.
    const stays = t.expires - now > this.handoverMs;
    const fits = (j) => j.state === 'queued' && (j.sid !== t.sid || stays);
    let job = null;
    for (const j of this.jobs.values()) if (fits(j) && !j.quiet && (!job || (j.real && !job.real))) job = j;
    if (!job) return;
    // Quiet sending: a payment that waits takes this cover cell's place. The cell leaves when
    // the cover cell would have, as large as the cover cell would have been (or as large as
    // the payment needs, if that is larger), and no cover cell is sent beside it.
    let ride = null;
    if (!job.real) for (const j of this.jobs.values()) if (!ride && j.quiet && fits(j)) ride = j;
    let route = ride ? this._pick(t.hostAddr, wh, ride.avoid) : null;
    if (!route) {
      ride = null;
      route = this._pick(t.hostAddr, wh, job.avoid, job.open);
    }
    if (!route) return;
    const cover = ride ? job : null;
    const cls = ride ? Math.max(ride.cls, job.cls) : job.cls;
    if (ride) job = ride;
    const expiry = Math.ceil((this.getHeight() + this.ttlBlocks) / EXPIRY_STEP) * EXPIRY_STEP;
    let cell;
    try {
      cell = O.build({
        hops: route.map((a) => ({
          address: a,
          kemPub: this.fresh ? this.fresh.pubFor(a, wh.get(a).kemPub) : C.fromHex(wh.get(a).kemPub),
        })),
        chainId: this.chainId,
        payload: job.real ? job.bytes : null,
        cls,
        expiry,
        delays: route.map((_, i) => this._delay(i)),
      });
    } catch (e) {
      // (a webhost whose registered key is no key: leave it out from now on)
      for (const a of route.slice(1)) this.relays.delete(a);
      return;
    }
    const tag = nodeCrypto.randomBytes(4);
    peer.sendCell(Buffer.concat([Buffer.from([CELL_IN]), Buffer.from(t.sid, 'hex'), tag, cell]));
    u.times.push(now);
    u.next = now + this.tunnelGapMs[0] + random() * (this.tunnelGapMs[1] - this.tunnelGapMs[0]);
    if (cover) this.jobs.delete(cover.id);
    if (!job.real) {
      this.jobs.delete(job.id);
      this.stats.coverSent++;
      return;
    }
    job.state = 'sent';
    job.tries++;
    job.expiry = expiry;
    job.handAt = now;
    job.sid = t.sid;
    job.peerId = peer.id;
    job.route = route;
    job.tag = tag.toString('hex');
    this.tags.set(job.tag, job);
    if (this.tags.size > 64) this.tags.delete(this.tags.keys().next().value);
    if (!job.counted) this.stats.sent++;
    else this.stats.resent++;
    job.counted = true;
    const label = 'peer-' + peer.id.slice(4, 10);
    this.log(
      'tx',
      `${this._name(job)} went into the chance tunnel with webhost ${label}: ${route.length} webhosts pass it on, none of them sees both ${job.open ? 'where this wallet is' : 'this wallet'} and the payment${job.tries > 1 ? ` (try ${job.tries})` : ''}`,
    );
    if (job.settle) {
      job.settle.resolve({ via: 'route', hops: route.length, entry: label });
      job.settle = null;
    }
  }

  /**
   * The first webhost's answer to a cell: taken, or not (and why). "Not taken" is a try like
   * one that got lost, only known sooner: were it not counted, a first webhost could refuse
   * until the wallet happened to pick the next webhost it wanted.
   */
  _ack(d, peer) {
    const job = d && typeof d.tag === 'string' ? this.tags.get(d.tag) : null;
    if (!job || job.peerId !== peer.id || job.state !== 'sent') return;
    this.tags.delete(d.tag);
    if (d.ok) return;
    const why =
      d.why === 'busy' ? 'it is busy' : d.why === 'off' ? 'it passes nothing on right now' : 'it could not pass it on';
    if (d.why === 'next' && job.route && job.route[1]) job.avoid.add(job.route[1]);
    if (job.tries >= this._triesOf(job)) return void this._giveUp(job, `the webhosts it met did not take it: ${why}`);
    job.state = 'queued';
    job.queuedAt = Date.now();
    this.log(
      'tx',
      `${this._name(job)} was not taken by that webhost (${why}): it goes again ${job.quiet ? "in the place of this wallet's next cover cell" : 'through the next chance tunnel'}`,
    );
  }

  tick() {
    const now = Date.now();
    // what this node sees itself: linked webhosts that pass cells on
    if (this._on()) {
      const wh = this.getWebhosts();
      for (const p of this.p2p.peers.values()) {
        if (this._canEnter(p, wh)) {
          this._learn(p.wallet, now);
          if (p.caps.has(CAP_PUBLIC)) this._learn(p.wallet, now, this.takesPublic);
        }
        if (now - (this.asked.get(p) || 0) >= ASK_MS) this._ask(p);
      }
    }
    for (const job of [...this.jobs.values()]) {
      const name = this._name(job);
      if (!job.real) {
        if (now - job.queuedAt > this.handoverMs) this.jobs.delete(job.id);
        continue;
      }
      if (job.state === 'lost') {
        // given up, its notes still held: until it arrives after all, or no cell of it can any more
        if (this.isDone(job.id, job.tx)) {
          this.jobs.delete(job.id);
          this.stats.delivered++;
          this.stats.lost--;
          this.log('tx', `${name} reached the network by the private route after all`);
        } else if (this.getHeight() > job.until) {
          this.jobs.delete(job.id);
          this.log(
            'error',
            `${name} did not arrive and was not sent: nothing was spent${job.open ? '. Send it again if you still want to' : ''}`,
          );
        }
        continue;
      }
      if (job.state === 'sent') {
        if (this.isDone(job.id, job.tx)) {
          this._arrived(job);
        } else if (now - job.handAt > this._patience()) {
          if (job.tries >= this._triesOf(job)) this._giveUp(job, `not in a block after ${job.tries} tries`);
          else {
            job.state = 'queued';
            job.queuedAt = now;
            this.log(
              'tx',
              job.quiet
                ? `${name} is not in a block yet: it goes again by other webhosts, in the place of this wallet's next cover cell`
                : `${name} is not in a block yet: sending it again by other webhosts`,
            );
          }
        }
        continue;
      }
      // waiting for a tunnel
      if (!job.settle && this.isDone(job.id, job.tx)) {
        this._arrived(job); // (while it waited to be sent again)
        continue;
      }
      const p = this.possible(job.open);
      const waited = now - job.queuedAt;
      const noTunnel = `no chance tunnel with a webhost that passes ${job.open ? '' : 'private '}payments on opened in time`;
      if (job.settle) {
        // not handed over yet: said at once when no route can be had, else it waits for a tunnel
        if (!p.ok && waited >= (p.learning ? this.settleMs : 0)) this._cannot(job, p.why);
        else if (waited > this.handoverMs) this._cannot(job, noTunnel);
        else if (p.ok && waited > 2000 && !job.said) {
          job.said = true;
          this.log(
            'tx',
            `${name} waits for a chance tunnel with a webhost (they open by chance: usually within seconds, ${Math.round(this.handoverMs / 1000)} s at most)`,
          );
        }
      } else if (job.quiet) {
        // waits for a cover cell to take the place of; none in all that time: given up
        if (waited > this.quietMaxMs) {
          if (job.tries) this._giveUp(job, 'no cover cell left for it to go again in');
          else {
            this.jobs.delete(job.id);
            this.log(
              'error',
              `${name} found no cover cell to leave in (${p.ok ? 'no chance tunnel carried one' : p.why}) and was not sent: nothing was spent`,
            );
          }
        }
      } else if (waited > this.handoverMs) {
        // on its way again after a try that came to nothing: a tunnel that never comes is a try too
        if (++job.tries >= this._triesOf(job)) this._giveUp(job, p.ok ? noTunnel : p.why);
        else job.queuedAt = now;
      }
    }
    // cover cells, at random moments (the gaps are exponential: no rhythm)
    if (this.coverMs && this._on() && !this.sparing()) {
      if (!this.nextCover) this.nextCover = now - Math.log(1 - random()) * this.coverMs;
      if (now >= this.nextCover) {
        this.nextCover = now - Math.log(1 - random()) * this.coverMs;
        const waitingCover = [...this.jobs.values()].some((j) => !j.real);
        if (!waitingCover && this.possible(this.mode === 'off').ok) {
          const id = 'cover:' + ++this.coverN;
          const u = random();
          const cls = COVER_CLASSES.find(([p]) => u < p)[1];
          this.jobs.set(id, { id, real: false, cls, state: 'queued', queuedAt: now });
        }
      }
    }
    this._pump();
    // as a webhost: cells whose link never came up, and numbers of cells that have expired
    if (this.waiting.length) {
      const keep = [];
      for (const w of this.waiting) {
        if (now < w.until) keep.push(w);
        else {
          this.heldBytes -= w.cell.length;
          this.stats.dropped.unreachable++;
        }
      }
      this.waiting = keep;
    }
    if (this.seen.size) {
      const h = this.getHeight();
      if (h !== this.purgedAt) {
        this.purgedAt = h;
        for (const [id, exp] of this.seen) if (exp < h) this.seen.delete(id);
      }
    }
  }

  /* ------------------------------------------------------------------ passing on */

  _take(peer, kind) {
    const lim = BUCKETS[kind];
    const now = Date.now();
    let m = this.buckets.get(peer);
    if (!m) this.buckets.set(peer, (m = {}));
    const b = m[kind] || (m[kind] = { n: lim.size, t: now });
    b.n = Math.min(lim.size, b.n + ((now - b.t) / 1000) * lim.perSec);
    b.t = now;
    if (b.n < 1) return false;
    b.n -= 1;
    return true;
  }

  _cell(peer, buf) {
    if (!buf.length || (buf[0] !== CELL_IN && buf[0] !== CELL_HOP)) return;
    const no = (why) => {
      this.stats.dropped[why] = (this.stats.dropped[why] || 0) + 1;
      return { ok: false, why };
    };
    if (buf[0] === CELL_IN) {
      // a customer's cell: only through a tunnel it has open with this webhost
      if (buf.length < 21) return;
      const sid = buf.subarray(1, 17).toString('hex');
      const s = this.mesh && this.mesh.hosting && this.mesh.hosting.get(sid);
      if (!s || s.peerId !== peer.id) return;
      const tag = buf.subarray(17, 21).toString('hex');
      const r = !this.relaying()
        ? no('off')
        : !this._take(peer, 'in')
          ? no('rate')
          : this._accept(buf.subarray(21), no, peer, 'in');
      peer.send('mix-ack', r.ok ? { tag, ok: true } : { tag, ok: false, why: r.why === 'rate' ? 'busy' : r.why });
      return;
    }
    // from another webhost (and from no one else: a node that has staked nothing gets a cell in
    // through a tunnel like every customer)
    if (!peer.wallet || !this.getWebhosts().has(peer.wallet)) return;
    if (!this.relaying()) return void no('off');
    if (!this._take(peer, 'hop')) return void no('rate');
    this._accept(buf.subarray(1), no, peer, 'hop');
  }

  /** Open a cell that arrived (kind 'in': from a customer; 'hop': from the webhost `peer`) and line it up for what it asks. */
  _accept(cell, no, peer = null, kind = 'hop') {
    let o;
    try {
      const own = (k) => O.open(cell, { ...k, chainId: this.chainId });
      o = this.fresh
        ? this.fresh.openWith(own)
        : own({ kemSecret: this.wallet.kemSecretKey, kemPub: this.wallet.kemPublicKey });
    } catch (_) {
      return no('bad');
    }
    const h = this.getHeight();
    if (o.expiry < h || o.expiry > h + MAX_AHEAD) return no('expired');
    if (this.seen.has(o.id)) return no('replay');
    if (this.seen.size >= SEEN_MAX) return no('busy');
    this.seen.set(o.id, o.expiry);
    this.stats.taken++;
    if (o.kind === O.KIND.DROP) {
      this.stats.coverSeen++;
      return { ok: true };
    }
    if (o.kind === O.KIND.FORWARD) {
      if (o.next === this.wallet.address || !this.getWebhosts().has(o.next)) return no('next');
    } else if (!this.deliver) return no('next');
    // (no one webhost's cells fill the room: it could otherwise ask for long holds and leave
    // none for the cells that others pass here)
    const from = kind === 'hop' && peer && peer.wallet ? peer.wallet : null;
    if (from && (this.heldBy.get(from) || 0) + o.body.length > MAX_HELD / HOP_SHARE) return no('busy');
    if (this.heldBytes + o.body.length > MAX_HELD) return no('busy');
    if (from) this.heldBy.set(from, (this.heldBy.get(from) || 0) + o.body.length);
    const item = {
      from,
      at: Date.now() + Math.min(o.delayMs, kind === 'in' ? MAX_IN_DELAY_MS : MAX_DELAY_MS),
      kind: o.kind,
      next: o.next,
      cls: o.cls,
      body: o.body,
      expiry: o.expiry,
    };
    let i = this.held.length;
    while (i > 0 && this.held[i - 1].at > item.at) i--;
    this.held.splice(i, 0, item);
    this.heldBytes += item.body.length;
    this._arm();
    return { ok: true };
  }

  _arm() {
    clearTimeout(this.holdTimer);
    this.holdTimer = null;
    if (!this.held.length) return;
    this.holdTimer = setTimeout(() => this._release(), Math.max(0, this.held[0].at - Date.now()));
    this.holdTimer.unref?.();
  }

  _release() {
    const now = Date.now();
    while (this.held.length && this.held[0].at <= now) {
      const item = this.held.shift();
      this.heldBytes -= item.body.length;
      if (item.from) {
        const left = (this.heldBy.get(item.from) || 0) - item.body.length;
        if (left > 0) this.heldBy.set(item.from, left);
        else this.heldBy.delete(item.from);
      }
      // A cell is good until its expiry and no longer, held or not: its sender frees the notes
      // of a payment that did not arrive a few blocks after that, and counts on no webhost
      // handing the payment over later.
      if (item.expiry < this.getHeight()) {
        this.stats.dropped.expired++;
        continue;
      }
      try {
        if (item.kind === O.KIND.FORWARD) this._forward(item.next, O.pad(item.body, item.cls));
        else this._exit(item.body);
      } catch (e) {
        this.stats.dropped.bad++;
      }
    }
    this._arm();
  }

  _peerOf(addr) {
    for (const p of this.p2p.peers.values()) if (p.wallet === addr && p.ready) return p;
    return null;
  }

  _forward(next, cell) {
    const p = this._peerOf(next);
    if (p) {
      if (!p.caps || !p.caps.has(CAP)) return void this.stats.dropped.next++; // (an older version: it would not know what to do with it)
      p.sendCell(Buffer.concat([Buffer.from([CELL_HOP]), cell]));
      this.stats.forwarded++;
      return;
    }
    // not linked to it: open a link to the address it registered and hand the cell over then
    const w = this.getWebhosts().get(next);
    if (!w || !validEndpoint(w.endpoint) || this.heldBytes + cell.length > MAX_HELD)
      return void this.stats.dropped.unreachable++;
    this.waiting.push({ next, cell, until: Date.now() + DIAL_MS });
    this.heldBytes += cell.length;
    this.p2p.book.add(w.endpoint);
    this.p2p.dial(w.endpoint);
  }

  /** A link came up: cells that waited for this webhost go out. */
  _flush(p) {
    if (!this.waiting.length || !p.wallet) return;
    const keep = [];
    for (const w of this.waiting) {
      if (w.next !== p.wallet) {
        keep.push(w);
        continue;
      }
      this.heldBytes -= w.cell.length;
      if (p.caps && p.caps.has(CAP)) {
        p.sendCell(Buffer.concat([Buffer.from([CELL_HOP]), w.cell]));
        this.stats.forwarded++;
      } else this.stats.dropped.next++;
    }
    this.waiting = keep;
  }

  /** A link to a webhost this node passes cells to or takes them from may go over the usual number of peers. */
  wantsLink(p) {
    return !!(this.relaying() && p && p.wallet && p.caps && p.caps.has(CAP) && this.getWebhosts().has(p.wallet));
  }

  _exit(bytes) {
    const now = Date.now();
    while (this.exits.length && now - this.exits[0] > 60_000) this.exits.shift();
    if (this.exits.length >= EXIT_PER_MIN) return void this.stats.dropped.busy++;
    this.exits.push(now);
    if (this.deliver(bytes)) this.stats.exited++;
    else this.stats.dropped.bad++;
  }

  _direct(t, d, peer) {
    if (t === 'mix-ack') return this._ack(d, peer);
    if (t === 'getrelays') {
      // (only a node that said it takes part answers: a wallet's answer would tell the asker
      // which other webhosts that wallet is linked to)
      if (!this.relayOn || !peer.heavyOk || !peer.heavyOk()) return;
      const wh = this.getWebhosts();
      const list = [];
      const ask = new Set(); // ...which of them answer light wallets' questions
      const like = new Set(); // ...which play the far end of a stand-in VPN session
      const st = new Set(); // ...which open connections for others
      const cc = new Map(); // ...and the country each says it is in (1.14.0)
      const own = new Map(); // ...and whose it says it is (1.15.0)
      const dns = new Set(); // ...which look names up for them
      const pub = new Set(); // ...and which of them take payments that show their sender off it
      for (const p of this.p2p.peers.values())
        if (p !== peer && p.ready && p.caps && p.caps.has(CAP) && p.wallet && wh.has(p.wallet)) {
          list.push(p.wallet);
          if (p.caps.has(CAP_PUBLIC)) pub.add(p.wallet);
          if (p.caps.has(CAP_ASK)) ask.add(p.wallet);
          if (p.caps.has(CAP_DNS)) dns.add(p.wallet);
          if (p.region) cc.set(p.wallet, p.region);
          if (p.owner) own.set(p.wallet, p.owner);
          if (p.caps.has(CAP_STREAM) && p.caps.has('hop2')) st.add(p.wallet);
          if (p.caps.has(CAP_LIKE) && p.caps.has('hop2')) like.add(p.wallet);
        }
      if (this.relaying()) {
        list.push(this.wallet.address);
        pub.add(this.wallet.address);
        ask.add(this.wallet.address);
        const caps = this.p2p.caps || [];
        if (this.p2p.owner) own.set(this.wallet.address, this.p2p.owner);
        if (this.p2p.region) cc.set(this.wallet.address, this.p2p.region);
        if (caps.includes(CAP_STREAM) && caps.includes('hop2')) st.add(this.wallet.address);
        if (caps.includes(CAP_DNS)) dns.add(this.wallet.address);
        if (caps.includes(CAP_LIKE) && caps.includes('hop2')) like.add(this.wallet.address);
      }
      const told = sample(list, 500);
      peer.send('relays', {
        v: 1,
        list: told,
        pub: told.filter((a) => pub.has(a)),
        ask: told.filter((a) => ask.has(a)),
        dns: told.filter((a) => dns.has(a)),
        like: told.filter((a) => like.has(a)),
        st: told.filter((a) => st.has(a)),
        cc: told.filter((a) => cc.has(a)).map((a) => [a, cc.get(a)]),
        own: told.filter((a) => own.has(a)).map((a) => [a, own.get(a)]),
      });
    } else if (t === 'relays') {
      // (an answer to this node's own question only: a list nobody asked for is not taken)
      if (!(this._on() || this.asking) || !this.open.has(peer) || !d || !Array.isArray(d.list)) return;
      this.open.delete(peer);
      this.answered.add(peer);
      const now = Date.now();
      // (who is a webhost is not taken from this: only addresses on the verified list are ever used)
      for (const a of d.list.slice(0, 500)) if (typeof a === 'string') this._learn(a, now);
      if (Array.isArray(d.pub))
        for (const a of d.pub.slice(0, 500)) if (typeof a === 'string') this._learn(a, now, this.takesPublic);
      if (Array.isArray(d.ask))
        for (const a of d.ask.slice(0, 500)) if (typeof a === 'string') this._learn(a, now, this.takesAsk);
      if (Array.isArray(d.dns))
        for (const a of d.dns.slice(0, 500)) if (typeof a === 'string') this._learn(a, now, this.takesDns);
      if (Array.isArray(d.like))
        for (const a of d.like.slice(0, 500)) if (typeof a === 'string') this._learn(a, now, this.takesLike);
      if (Array.isArray(d.st))
        for (const a of d.st.slice(0, 500)) if (typeof a === 'string') this._learn(a, now, this.takesStream);
      if (Array.isArray(d.cc))
        for (const x of d.cc.slice(0, 500))
          if (Array.isArray(x) && ADDR_RE.test(x[0]) && /^[A-Z]{2}$/.test(x[1])) {
            this.places.delete(x[0]);
            this.places.set(x[0], { cc: x[1], at: now });
            if (this.places.size > RELAYS_MAX) this.places.delete(this.places.keys().next().value);
          }
      // (a peer that lies here can only make fewer pairs of webhosts fit, never more)
      if (Array.isArray(d.own))
        for (const x of d.own.slice(0, 500))
          if (Array.isArray(x) && ADDR_RE.test(x[0]) && OWNER_RE.test(x[1])) {
            this.owners.delete(x[0]);
            this.owners.set(x[0], { tag: x[1], at: now });
            if (this.owners.size > RELAYS_MAX) this.owners.delete(this.owners.keys().next().value);
          }
    }
  }

  /** Payments that show their sender: how many wait for a tunnel, are on their way, or did not arrive. */
  publicCounts() {
    const c = { waiting: 0, onTheWay: 0, late: 0 };
    for (const j of this.jobs.values())
      if (j.open) c[j.state === 'queued' && !j.tries ? 'waiting' : j.state === 'lost' ? 'late' : 'onTheWay']++;
    return c;
  }

  /** For the app and the command line. */
  status() {
    const p = this.possible();
    const fresh = Date.now() - RELAY_FRESH_MS;
    const wh = this.getWebhosts();
    let relays = 0;
    for (const [a, at] of this.relays) if (at >= fresh && wh.has(a)) relays++;
    let waiting = 0; // for a chance tunnel
    let waitingForCover = 0; // quiet sending: for a cover cell to take the place of
    let onTheWay = 0;
    for (const j of this.jobs.values()) {
      if (!j.real || j.open) continue;
      if (j.state === 'sent') onTheWay++;
      else if (j.state === 'queued') {
        if (j.quiet) waitingForCover++;
        else waiting++;
      }
    }
    const d = this.stats.dropped;
    return {
      mode: this.mode,
      hops: this.hops,
      coverMinutes: this.coverMs / 60_000,
      holdSeconds: this._hold() / 1000, // (the second webhost's, on average)
      ready: p.ok,
      why: p.ok ? '' : p.why,
      relays,
      relaying: this.relaying(),
      waiting,
      waitingForCover,
      onTheWay,
      sent: this.stats.sent,
      delivered: this.stats.delivered,
      direct: this.stats.direct,
      lost: this.stats.lost,
      coverSent: this.stats.coverSent,
      passedOn: this.stats.forwarded,
      exited: this.stats.exited,
      coverSeen: this.stats.coverSeen,
      refused: Object.values(d).reduce((a, b) => a + b, 0),
    };
  }
}

/**
 * The route's settings as network.json names them:
 *   "privateRoute": "prefer" (default) | "require" | "quiet" | "off"
 *   "publicRoute": "off" (default) | "prefer" | "require": payments that show their sender
 *   "routeHops": 2 to 4 webhosts (default 3)
 *   "routeHoldSeconds": how long, on average, the webhost after the first holds a cell
 *       (default 15; it holds up to four times that); "routeQuietHoldSeconds": the same for a
 *       wallet that sends quietly (default 120). Both 0 to 120.
 *   "routeCover": false for no cover cells; "routeCoverMinutes": their average gap (default 20)
 *   "routeSameHost": true lets webhosts registered at one host share a route (test networks)
 * and, for tests on fast chains: routeDelayMs, routeRetryMs, routeHandoverMs, routeSettleMs,
 * routeTickMs, routeTtlBlocks, routeTunnelGapMs.
 */
function routeOptions(n = {}) {
  const o = {};
  if (n.privateRoute !== undefined) {
    if (!MODES.includes(n.privateRoute))
      throw new Error('"privateRoute" in network.json is "prefer", "require", "quiet" or "off"');
    o.mode = n.privateRoute;
  }
  if (n.publicRoute !== undefined) {
    if (!MODES_PUBLIC.includes(n.publicRoute))
      throw new Error('"publicRoute" in network.json is "off", "prefer" or "require"');
    o.pubMode = n.publicRoute;
  }
  if (n.routeHops !== undefined) {
    if (!Number.isInteger(n.routeHops) || n.routeHops < MIN_HOPS || n.routeHops > O.MAX_HOPS)
      throw new Error(`"routeHops" in network.json is a whole number from ${MIN_HOPS} to ${O.MAX_HOPS}`);
    o.hops = n.routeHops;
  }
  if (n.routeCover === false) o.coverMs = 0;
  else if (n.routeCoverMinutes > 0) o.coverMs = n.routeCoverMinutes * 60_000;
  for (const [key, name] of [
    ['routeHoldSeconds', 'holdMs'],
    ['routeQuietHoldSeconds', 'quietHoldMs'],
  ]) {
    if (n[key] === undefined) continue;
    // (a webhost holds a cell for eight minutes at most, and a wallet asks for up to four times the average)
    if (!(n[key] >= 0 && n[key] <= MAX_DELAY_MS / 4000))
      throw new Error(`"${key}" in network.json is a number from 0 to ${MAX_DELAY_MS / 4000}`);
    o[name] = n[key] * 1000;
  }
  if (n.routeSameHost) o.sameHost = true;
  const more = {
    routeDelayMs: 'delayMs',
    routeRetryMs: 'retryMs',
    routeHandoverMs: 'handoverMs',
    routeSettleMs: 'settleMs',
    routeTickMs: 'tickMs',
    routeTtlBlocks: 'ttlBlocks',
    routeTunnelGapMs: 'tunnelGapMs',
  };
  for (const [k, name] of Object.entries(more)) if (n[k] !== undefined) o[name] = n[k];
  return o;
}

/**
 * How many blocks ahead a cell's expiry is set on a chain with this block time: ten minutes'
 * worth (a cell is held for up to eight on its way, and waits for a link after that), and
 * sixty at least. Never so many that a webhost would refuse the cell as too far ahead. It
 * is the same for every cell, so that an expiry says nothing about how a wallet sends.
 */
const ttlFor = (blockMs) =>
  Math.min(MAX_AHEAD - 2 * EXPIRY_STEP, Math.max(60, Math.ceil(600_000 / Math.max(1, +blockMs || 4000))));

module.exports = { PrivateRoute, routeOptions, ttlFor, CAP, CAP_PUBLIC, CELL_IN, CELL_HOP, MODES, MODES_PUBLIC };
