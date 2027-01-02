'use strict';
/**
 * The privacy mesh on a real network (network mode).
 *
 * Contacts happen between real peers at random intervals. When this node's random
 * contact lands on a peer whose node is bound to a registered webhost (checked
 * on-chain, or by Merkle proof for light wallets), a tunnel may open:
 *   client -> host : tun-open  {sid, salt, ct, life, wgPub?}  ct = ML-KEM-768 encapsulation
 *                                                               to the webhost's ON-CHAIN key
 *   host   -> client: tun-ok   {sid, wg?}                     wg = {pub, port, ip, dns}
 *   host   -> client: tun-busy {sid}                          at its daily bandwidth limit (1.4.6)
 *   both ways      : tun-frame / tun-back                      AES-256-GCM 1,024-byte frames
 *
 * Two hops (1.11.0, ability "hop2"; the customer chooses it, vpn/controller.js twoHop)
 *
 *   customer ----> entry webhost ----> exit webhost ----> internet
 *                  sees the customer,   sees the traffic and the entry,
 *                  not the traffic      not the customer
 *
 *   client -> entry: tun-open  {..., via: {to, sid, salt, ct, box}}   ct and box: for the exit's
 *                                 ON-CHAIN ML-KEM-768 key; box holds the WireGuard key and lifetime
 *   entry  -> exit : hop-open  {sid, salt, ct, box}                   nothing about the customer
 *   exit   -> entry: hop-ok    {sid, box}                             sealed for the customer: {wg, region}
 *   entry  -> client: tun-ok   {sid, hop: box}
 *   and hop-no / hop-close / tun-gone when it cannot, or the tunnel is over.
 * WireGuard runs from the customer to the exit; the entry passes its packets on and holds no
 * key to them. The entry cannot put itself in the exit's place: only the holder of the exit's
 * on-chain key can open the box and answer it. Each tunnel has a WireGuard key of its own, so
 * an exit cannot tell two tunnels of one customer apart from two customers'. While the
 * customer asks for two hops no tunnel with one is opened for the VPN.
 * What it does not do: two webhosts of one operator, or someone who watches both, can match
 * the packets by time and size. And the exit is not paid for the customer: a receipt would name
 * its wallet. The entry gets the receipt, as for any tunnel.
 *
 * With the system-wide VPN on, the client also sends a WireGuard public key; the
 * webhost adds it as a peer whose pre-shared key both sides derive from the ML-KEM
 * secret, and the client's helper routes the computer's traffic through that webhost
 * until the tunnel's random lifetime ends (2-6 minutes in VPN mode, 15-45 s otherwise).
 * All of it except Umbra's own links, which stay outside the tunnel: a node's links name
 * its wallet, and so do the public payments it sends.
 */
const { random } = require('../core/rand');
const { EventEmitter } = require('events');
const nodeCrypto = require('crypto');
const dgram = require('dgram');
const C = require('../core/crypto');
const wg = require('../vpn/wireguard');
const { signReceipt, verifyReceipt } = require('../core/chain');
const { related } = require('./entries');

const FRAME_SIZE = 1024;
const { sample } = require('../core/sample');
const { hostOf } = require('../p2p/dns-cache');

const { Steady, unpack, isCell, CAP: CAP_STEADY, RATES, MAX_QUEUED: LINE_FULL } = require('./steady');
const { Front, isDummy, CAP: CAP_FRONT, BUDGET, LIGHT, MAX_QUEUED } = require('./front');
const { Visitor, Site, CAP: CAP_LIKE } = require('./standin');
const { Pipe, Mux, CAP: CAP_STREAM } = require('./streams');
const CAP_HOP = 'hop2';
/*
 * Three hops (1.16.0, "vpn on --three-hop"): entry -> middle -> exit. WireGuard runs to the exit as
 * with two. The customer seals the exit's request as before, and seals for the middle only which
 * exit to pass it to; the entry passes both on unread ("via2"). So the entry knows the customer and
 * the middle, the middle knows the entry and the exit, and the exit knows the middle and the traffic:
 * no webhost knows both the customer and the exit. The middle hands back the exit's answer as it
 * is, so to the entry it looks like any exit's. Two-hop requests to an entry that passes via2 on
 * carry a random one of the same size, so that the entry cannot tell two hops from three. The
 * entry and the middle need this release (hop3); the exit does not.
 */
const CAP_HOP3 = 'hop3';
const MAX_LANES = 5; // circuits at most
const BOX_LEN = 192; // what is sealed for an exit or a middle, padded to this
const VPN_LIFE_MS = [120e3, 360e3]; // how long a tunnel with the VPN lasts, and one that stands in for it
// Routes of their own (network/streams.js). New connections go to a new tunnel after a while; the one
// before stays for those it has, as long as a webhost keeps a tunnel
const ROUTE_NEW_MS = [8 * 60_000, 15 * 60_000];
const ROUTE_LIFE_MS = 60 * 60_000;
const EXITS_LEAST = 3; // second webhosts to choose among, before a rule that is only a preference counts
const LINES_MAX = 20; // steady lines a webhost keeps up at once
const ROUTES_MAX = 24;
const ROUTE_OPEN_MS = 12_000;
const STREAMS_MAX = 256; // routes that end at one webhost at a time
const ROUTE_IDLE_MS = 6 * 60_000; // a route with no connection in it is closed after this long
const PER_PEER = 8; // tunnels one customer may have here at once (2 before 1.14.0)
const MUX_QUEUE = 1 << 20; // bytes that wait to go into a route
const HOP_WAIT_MS = 10_000; // for the exit's answer, a link to it included
const HOSTED_MAX = 1024; // customers' tunnels here at once (256 before 1.13.0, when most wallets had none most of the time)
const HOPS_PER_ENTRY = 256; // tunnels one webhost may pass on to this one at a time
/*
 * Moving the VPN from one webhost to the next (1.12.0). The next tunnel is opened while the one in
 * use still stands, and traffic moves over in one step (vpn/controller.js: a packet either goes
 * into the old tunnel, into the new one, or nowhere, never around them). The old tunnel is kept
 * until something has come back through the new one, and taken up again if nothing does. A
 * tunnel that has gone dead is given up at once, and traffic waits for the next.
 */
/*
 * Two tunnels taking turns (1.16.0). Where the VPN helper keeps two tunnels side by side
 * (vpn/controller.js turns()), the one before is not closed once the new one has proved itself:
 * connections that were open in it finish there, and it is closed when nothing but keepalives has
 * gone through it for a while, or when the webhost's time for it is nearly up. Webhosts keep a
 * tunnel for as long as it is asked for, up to ten minutes (every release): a tunnel asks for
 * DRAIN_MS more than it is used for. Sessions that stand in for the VPN linger the same way.
 */
const DRAIN_MS = 240_000;
const DRAIN_IDLE_MS = 20_000;
const DRAIN_JITTER_MS = 40_000; // ...and then a random while more, drawn for each tunnel, so that the close does not say when it went quiet
const DRAIN_SPARE_MS = 5000; // closed this long before the webhost's time for it is up
const ASK_MAX_MS = 600_000;
const SWITCH_BEFORE_MS = [25_000, 40_000]; // before its end: the next one is looked for
const PROVE_MS = 8000; // how long a new tunnel has for its first packet back
const SILENT_MS = 15_000; // packets go in and nothing comes out: dead
const VPN_OPEN_MS = 6000; // how long a webhost has to answer (with two hops the second may have to be dialled)
const STAY_WAIT_MS = 15_000; // for the webhost that was used last, when the VPN is turned on
const SAY_WHY_MS = 12_000; // the VPN is on and has no tunnel: the page says why after this long
const HOST_REST_MS = 2 * 60_000; // a webhost whose tunnel was dead is not the first choice for this long
const HOST_REST_MAX = 16 * 60_000; // twice as long each time it happens again, up to this
const SEARCH_MS = 12_000; // so long another webhost is looked for; then the one in use is asked once more
const LAST_CALL_MS = 18_000; // before a tunnel's end
const KEEPALIVE = 32; // a WireGuard packet with nothing in it: no answer is due
const EXIT_SHORT_MS = 60_000; // ...and for this long where there is no other
const DOUBT_MS = 3000; // a tunnel is silent for this long: are its webhosts still there?
const GONE_MS = 4000; // no answer to a ping: gone
const EXIT_REST_MS = 10 * 60_000; // an exit that could not be reached is left alone for this long
const WG_RELAY = 0x10; // binary channel: [0x10][16-byte session id][WireGuard UDP packet]
const rand = (a, b) => a + random() * (b - a);

class NetMesh extends EventEmitter {
  /**
   * getWebhosts: () => Map(address -> {kemPub, endpoint, ...}) of VERIFIED webhosts
   * vpn        : VpnController (client side), optional
   * vpnServer  : VpnServer (when this node is a webhost offering the system VPN), optional
   */
  /**
   * receiptInfo: () => ({chainId, epoch, counts}) so customers can sign service receipts.
   * counts false: the chain would not count this wallet as a customer (it holds too little),
   * so a receipt would show the webhost its address for nothing.
   */
  /**
   * keepHosts(): hosts of other Umbra nodes whose links should stay outside the VPN.
   * prefer(peer): if set, VPN tunnels only open with peers it accepts (wallet --via).
   */
  constructor({
    p2p,
    getWebhosts,
    wallet,
    coverStats = null,
    vpn = null,
    vpnServer = null,
    tickMs = 2500,
    receiptInfo = null,
    keepHosts = null,
    prefer = null,
    plain = false,
    lifeMs = null,
    hops = false,
    sameHost = false,
    region = null,
    standIn = false,
    countryOf = null,
  }) {
    super();
    Object.assign(this, {
      p2p,
      getWebhosts,
      wallet,
      coverStats,
      vpn,
      vpnServer,
      tickMs,
      receiptInfo,
      keepHosts,
      prefer,
      // --plain: no chance contacts or tunnels (so no filler frames and no receipts signed
      // with this wallet's key), and no tunnels hosted
      plain: !!plain,
    });
    // where a webhost says it is ("DE"), or null: the hops of a tunnel in different countries, where
    // there are enough to choose from (1.16.0), so that no one country's law reaches both ends
    this.countryOf = typeof countryOf === 'function' ? countryOf : () => null;
    // how long a tunnel without the VPN lasts: 15 to 45 seconds (tests on fast chains give their own)
    this.lifeMs =
      Array.isArray(lifeMs) && lifeMs.length === 2 && lifeMs[0] > 0 && lifeMs[1] >= lifeMs[0] ? lifeMs : [15e3, 45e3];
    // Stand-in sessions (network/standin.js): every wallet has them whenever its VPN is off
    this.standIn = !!standIn && !this.plain;
    this.standInOk = () => true; // (within the data limit its user set, if any: the engine says)
    this.routes = new Map(); // sid -> a tunnel that is a route of its own
    this.streamHosts = null; // (address) -> whether that webhost opens connections for others (the engine says)
    this.exitFor = null; // (webhosts) what opens them: set where this node offers the VPN
    // "Stay signed in": { get(), set(address) } of the webhost that websites see. Kept from tunnel to
    // tunnel while it can be had, so that a website does not see another address every few minutes
    this.stay = null;
    this.stayFrom = 0; // since when the VPN looks for it
    // The webhosts that tunnels through two begin at (network/entries.js); null: any, as before 1.15.0
    this.entries = null;
    this.oneHop = () => false; // whether the user's VPN has one hop: then nothing begins at the same ones
    this.ownerOf = () => null; // (address) -> whose webhost it is, as its operator says (the engine knows)
    this.wants = null; // (address) -> whether that webhost is in the country the user chose (vpn/exit-country.js)
    this.standInHosts = null; // address -> whether that webhost is known to play the far end (the engine says)
    this.likeLife = Array.isArray(lifeMs) ? this.lifeMs : VPN_LIFE_MS;
    this.pastLike = new Map(); // stand-in sessions just over -> whether this node was their customer: their last packets are still on the way
    /*
     * Circuits (1.17.0): the VPN runs several tunnels at once, each with its own webhosts, and the
     * internet's addresses are split between them (vpn/controller.js). Each is a "lane" with its own
     * tunnel in use, next one, one before and one kept for its connections; this.tunnel and the others
     * are those of the lane being looked after (this.lane). Sessions that stand in for the VPN while it
     * is off run as many, each with its own visitor, so that the count says nothing.
     */
    this.lanes = [this._newLane(0)];
    this.lane = this.lanes[0];
    // A second session, to another webhost, that looks like the VPN and carries nothing (network/standin.js):
    // beside the VPN while it is on, beside the session in its place while it is off. Whoever watches this
    // computer's line sees two either way, and which one has traffic, if any, is not written on them.
    this.decoy = null; // the one in use
    this.exitsGone = new Map(); // first webhost -> how often in a row it said that the second was gone
    this.turned = false; // the VPN was turned on or off, and the tunnel that belongs to that is not asked for yet
    this.decoys = new Map(); // sid -> it, the next one, and the one before
    this.decoyVisitor = new Visitor({ send: (pkt, asks) => this._likeSend(this.decoy, pkt, asks) });
    this.hops = !!hops && !this.plain; // passes tunnels on, as entry or exit (a webhost's choice: "twoHop" in network.json)
    this.sameHost = !!sameHost; // entry and exit may be at one host (test networks on one machine)
    this.region = region;
    this.hopBack = new Map(); // exit's session id -> the customer's session here (as an entry)
    this.badHosts = new Map(); // webhost -> when its tunnel went dead
    this.strikes = new Map(); // webhost -> how many times in a row
    this.refused = new Map(); // webhost -> [when, why] it gave this wallet no tunnel for the VPN
    this.switchBefore = SWITCH_BEFORE_MS; // (tests are quicker)
    this.drainMs = DRAIN_MS;
    this.drainIdleMs = DRAIN_IDLE_MS;
    this.drainJitterMs = DRAIN_JITTER_MS;
    this.proveMs = PROVE_MS;
    this.silentMs = SILENT_MS;
    p2p.on('peer-gone', (p) => this._linkGone(p));
    this.badExits = new Map(); // address -> when it could not be reached
    p2p.on('peer', (p) => this._hopLinked(p));
    p2p.on('peer-wallet', (p) => this._hopLinked(p));
    if (this.plain) this.refuseTunnels = true;
    this.fresh = null; // webhosts' short-lived keys (network/fresh-keys.js), set by the engine
    this.steady = () => 0; // Mbit/s of a steady line for the VPN (network/steady.js); the engine says
    this.steadies = true; // as a webhost: for customers that ask for one ("vpnSteady": false in network.json: no)
    this.pads = true; // as a webhost: pad for customers that ask for it ("vpnPadding": false in network.json: no)
    this.receipted = new Map(); // webhost -> the pay period this wallet last signed it a receipt for
    this.closedSids = new Map(); // sid -> {peerId, at}: receipts may arrive just after close
    this.startedAt = Date.now();
    this.vpnMs = 0; // time all traffic was inside a tunnel
    this.coverBoost = 1; // random contacts per tick and cover frames per tunnel tick (the node's --cover level)
    this.rate = null; // the node's --rate-limit (network/bandwidth.js), set by the engine
    this.hosting = new Map();
    this.sessions = 0;
    this.stats = {
      coverLoads: 0,
      coverBytes: 0,
      dials: 0,
      encounters: 0,
      tunnelsOpened: 0,
      tunnelBytes: 0,
      framesVerified: 0,
      frameFailures: 0,
      hosted: 0,
      hostedBytes: 0, // through the tunnels this node hosts as a webhost, both ways (1.4.8)
      vpnSessions: 0,
      receiptsSigned: 0,
      receiptsReceived: 0,
    };
    p2p.on('binary', (peer, buf) => this._binary(peer, buf));
    p2p.on('direct', (t, d, peer) => {
      Promise.resolve(this._direct(t, d, peer)).catch((e) =>
        this.emit('event', {
          kind: 'error',
          text: `Tunnel message from ${peer.id.slice(0, 12)} rejected: ${e.message}`,
        }),
      );
    });
  }

  start() {
    if (!this.timer) this.timer = setInterval(() => this.tick(), this.tickMs);
  }
  stop() {
    clearInterval(this.timer);
    this.timer = null;
    for (const L of this.lanes) L.visitor.stop();
    this.decoyVisitor.stop();
    for (const t of [...this.routes.values()]) this._routeOver(t, 'Umbra stopped');
    for (const s of this.hosting.values()) if (s.site) s.site.stop();
    clearTimeout(this.kick);
    this.kick = null;
  }
  syncWebhosts() {}

  /* ---------- circuits ("lanes") ---------- */
  _newLane(i) {
    const L = { i, tunnel: null, next: null, prev: null, drain: null };
    L.visitor = new Visitor({ send: (pkt, asks) => this._likeSend(L.tunnel, pkt, asks) });
    return L;
  }
  get tunnel() {
    return this.lane.tunnel;
  }
  set tunnel(t) {
    this.lane.tunnel = t;
  }
  get next() {
    return this.lane.next;
  }
  set next(t) {
    this.lane.next = t;
  }
  get prev() {
    return this.lane.prev;
  }
  set prev(t) {
    this.lane.prev = t;
  }
  get drain() {
    return this.lane.drain;
  }
  set drain(t) {
    this.lane.drain = t;
  }
  get visitor() {
    return this.lane.visitor;
  }
  /** How many circuits: as the VPN is set, also while it is off (what stands in for it runs as many). */
  _circuits() {
    const n = this.vpn && Number.isInteger(this.vpn.circuits) ? this.vpn.circuits : 1;
    return Math.max(1, Math.min(n, MAX_LANES));
  }
  /** The lane this tunnel belongs to looked after from here on (those of no lane: as they were). */
  _at(t) {
    if (t && t.lane) this.lane = t.lane;
    return t;
  }
  /**
   * The webhosts of the other circuits: where they begin (entries: another circuit may begin there
   * too, as the first webhosts are kept for weeks), and where they go on or end (exits and middles:
   * never another circuit's, nor where one begins, so that no webhost sees both who this is and
   * traffic). all: both.
   */
  _laneHosts() {
    const entries = new Set();
    const beyond = new Set();
    for (const L of this.lanes) {
      if (L === this.lane) continue;
      for (const t of [L.tunnel, L.next, L.drain]) {
        if (!t) continue;
        entries.add(t.hostAddr);
        if (t.exit) beyond.add(t.exit.address);
        if (t.middle) beyond.add(t.middle.address);
      }
    }
    return { entries, beyond, all: new Set([...entries, ...beyond]) };
  }
  /** Every tunnel of every lane that is this wallet's VPN or stands in for it. */
  _laneTunnels() {
    return this.lanes.flatMap((L) => [L.tunnel, L.next, L.prev, L.drain]).filter(Boolean);
  }

  _isWebhost(addr) {
    return !!addr && this.getWebhosts().has(addr);
  }

  tick() {
    const now = Date.now();
    const peers = [...this.p2p.peers.values()];
    const contacts = [];
    if (this.coverStats) {
      const cs = this.coverStats();
      this.stats.coverLoads = cs.loads;
      this.stats.coverBytes = cs.bytes;
    }
    // each circuit in turn (one where there is one), and those no longer wanted closed
    const want = this._circuits();
    while (this.lanes.length < want) this.lanes.push(this._newLane(this.lanes.length));
    let vpnOn = false;
    for (const L of this.lanes) {
      this.lane = L;
      if (L.i >= want) {
        for (const t of [L.next, L.prev, L.drain, L.tunnel]) if (t) this._end(t, 'fewer circuits');
        L.visitor.stop();
        continue;
      }
      vpnOn = this._tendLane(now, peers, contacts);
      this._tendDrain(now);
    }
    this.lanes = this.lanes.filter((L) => L.i < want || L.tunnel || L.next || L.prev || L.drain);
    this.lane = this.lanes[0];
    this._tendDecoy(now, vpnOn, peers);
    for (const [sid, s] of this.hosting) {
      if (s.mux && s.mux.conns.size) s.used = now;
      if (now > s.expires + 10_000 || (s.mux && now - s.used > ROUTE_IDLE_MS)) this._closeHosted(sid, s);
      // (its customer is gone, and gives a tunnel up with the link: the second webhost need not keep it)
      else if (s.hop && !this.p2p.peers.has(s.peerId)) this._closeHosted(sid, s);
      else if (s.hop && ((s.hop.peerId && !this.p2p.peers.has(s.hop.peerId)) || (!s.hop.ok && now > s.hop.until)))
        this._hopFailed(sid, s); // (also where the link seems to be there, and its other end does not answer)
      else if (s.exit && !this.p2p.peers.has(s.peerId)) this._closeHosted(sid, s);
    }
    for (const [sid, c] of this.closedSids) if (now - c.at > 600_000) this.closedSids.delete(sid);
    for (const w of [...this.refused.keys()]) if (!this.resting(w, now)) this.refused.delete(w);
    this.emit('tick', { contacts, snapshot: this.snapshot() });
  }

  /** One circuit's tunnels: the one in use looked after, the next looked for. */
  _tendLane(now, peers, contacts) {
    this._watchTunnel(now);
    // VPN mode: look harder for the next tunnel, also shortly before the one in use ends
    const cur = this.tunnel;
    const vpnOn = !!(this.vpn && this.vpn.enabled);
    // (the VPN off: a tunnel that looks like the VPN's, with a webhost that plays along)
    const likeHosts =
      !vpnOn && this.standIn && this.standInOk()
        ? peers.filter((x) => this._isWebhost(x.wallet) && x.caps && x.caps.has(CAP_LIKE))
        : [];
    const like = likeHosts.length > 0;
    const changing = !!(
      (vpnOn || like) &&
      cur &&
      cur.ok &&
      (vpnOn ? cur.vpn : cur.like) &&
      !this.next &&
      !this.prev &&
      now > cur.switchAt
    );
    const eager = (vpnOn || like) && (!cur || changing);
    // VPN mode looks among webhosts that offer a VPN (and, with --via, only the chosen one)
    let vpnHosts = !eager
      ? []
      : like
        ? likeHosts
        : peers.filter((x) => {
            if (this.steady() && !(x.caps && x.caps.has(CAP_STEADY))) return false;
            const w = this._isWebhost(x.wallet) && this.getWebhosts().get(x.wallet);
            if (this.vpn.twoHop)
              return (
                w &&
                (!this.prefer || this.prefer(x)) &&
                (!this.vpn.threeHop || (x.caps && x.caps.has(CAP_HOP3))) &&
                !!this._pickExit(x)
              );
            return w && w.wg && (!this.prefer || this.prefer(x)) && (!this.wants || this.wants(x.wallet));
          });
    // Not where another circuit goes on or ends; with one hop, not where another one is at all.
    if (eager && this.lanes.length > 1) {
      const lh = this._laneHosts();
      const apart = vpnHosts.filter((x) => !lh.beyond.has(x.wallet) && (this.vpn.twoHop || like || !lh.entries.has(x.wallet)));
      vpnHosts = apart;
    }
    // Another webhost than the one in use, that has not just failed; else the one in use once more
    // (a new tunnel with new keys); and one that has just failed only when there is no other.
    const all = vpnHosts;
    const fine = vpnHosts.filter((x) => !this.resting(x.wallet, now) && this._there(x, now) !== false);
    const others = fine.filter((x) => !cur || x.id !== cur.peerId);
    if (others.length) vpnHosts = others;
    else if (fine.length) vpnHosts = fine;
    // The one that websites are to go on seeing. With two hops it is the second, so never the first.
    const kept = vpnOn && eager && this.stay ? this.stay.get() : null;
    // Two hops, or what stands in for them: the same few first webhosts for weeks. (Not where the user named one.)
    let held = false;
    if (eager && all.length && !this.prefer && (like || this.vpn.twoHop)) {
      const mine = this._entriesAmong((fine.length ? fine : all).filter((x) => !(vpnOn && x.wallet === kept)));
      if (mine) {
        const away = mine.filter((x) => !cur || x.id !== cur.peerId);
        vpnHosts = away.length ? away : mine;
        held = !mine.length;
      }
    }
    if (!vpnOn) this.stayFrom = 0;
    else if (!this.stayFrom) this.stayFrom = now;
    if (kept && this.vpn.twoHop) {
      // (it is the second one, so not the first)
      const first = vpnHosts.filter((x) => x.wallet !== kept);
      if (first.length) vpnHosts = first;
    } else if (kept) {
      const same = fine.filter((x) => x.wallet === kept);
      if (same.length) vpnHosts = same;
      // (not linked to it yet: it gets a moment, and then another one will do)
      else if (!cur && now - this.stayFrom < STAY_WAIT_MS && this.getWebhosts().has(kept)) vpnHosts = [];
    }
    // The VPN was just turned on or off: not at the webhost that the second session is at, so that there is one at each
    // of two before and after.
    if (eager && !cur && this.turned && this.decoy && !(kept && !this.vpn.twoHop)) {
      const free = vpnHosts.filter((x) => x.id !== this.decoy.peerId);
      if (free.length) vpnHosts = free;
    }
    // Nobody else in time: the webhost in use, which is known to work, with a new tunnel and new keys. Without
    // that the tunnel would just end, and with the kill switch on so would the internet.
    const late =
      vpnOn &&
      changing &&
      cur.heard &&
      cur.expires - now < LAST_CALL_MS &&
      now > Math.max(cur.switchAt, cur.vpnSince || 0) + SEARCH_MS;
    this.again = late && cur.exit ? cur.exit.address : null;
    if (late) {
      const same = all.filter((x) => x.id === cur.peerId);
      if (same.length) vpnHosts = same;
    }
    if (vpnOn && eager && !cur && this.vpn.waitingFor)
      this.vpn.waitingFor(
        vpnHosts.length || held || !(this.vpn.twoHop || this.wants || this.steady())
          ? null
          : this.steady() && !peers.some((x) => this._isWebhost(x.wallet) && x.caps && x.caps.has(CAP_STEADY))
            ? 'a steady line needs a webhost that runs version 1.15.0 or later, and none is linked yet. You can switch the steady line off under VPN settings'
            : this.wants
              ? 'no webhost in the country you chose can be reached right now'
              : this.vpn.threeHop
                ? 'three hops need a linked webhost and two others, each at a different place; the first two must run version 1.16.0 or later. To use two hops for now, turn the VPN off, switch "Three hops" off and turn the VPN on again'
                : 'two hops need a linked webhost and another one, at a different place, that both run version 1.11.0 or later. To use one hop for now, turn the VPN off, switch "Two hops" off (vpn on --one-hop) and turn the VPN on again',
      );
    // (one hop, wherever: said after a moment, as finding the first one takes a few seconds)
    if (
      vpnOn &&
      eager &&
      !cur &&
      !this.vpn.twoHop &&
      !this.wants &&
      now - this.stayFrom > SAY_WHY_MS &&
      (vpnHosts.length || !this.steady())
    )
      this.vpn.waitingFor(this._whyNone(now, vpnHosts.length));
    const pool =
      eager && (held || vpnHosts.length || (vpnOn && (this.prefer || this.wants || this.stay || this.steady())))
        ? vpnHosts
        : peers;
    // (the contacts of cover traffic once per tick, in the first circuit; another looks only while it needs a tunnel)
    for (let k = 0; !this.plain && (this.lane.i === 0 || eager) && k < Math.max(1, Math.round(this.coverBoost)); k++) {
      if (!pool.length || random() >= (eager ? 1 : 0.6)) continue;
      const p = pool[(random() * pool.length) | 0];
      this.stats.dials++;
      contacts.push(['you', 'peer-' + p.id.slice(4, 10)]);
      p.send('ping', { t: now });
      if (
        this._isWebhost(p.wallet) &&
        p.wallet !== this.wallet.address &&
        !this.next && // (one that is being set up takes over, also when the one before has closed)
        (!this.tunnel || changing) &&
        random() < (vpnHosts.length ? 0.8 : 0.5)
      ) {
        this.stats.encounters++;
        this._open(p, changing, like);
      }
    }
    const t = this.tunnel;
    if (t) {
      // VPN switched on during a chance tunnel opened without it: end that tunnel now,
      // so the next one carries the VPN instead of leaving it waiting for up to 45 s
      const withoutVpn = vpnOn && t.ok && !t.vpn;
      // The VPN switched off: what is left of its tunnel, or one that was being opened for it,
      // would lie there silent for minutes. A stand-in session takes its place at once.
      const silent = like && t.ok && !t.like && !t.plain && !t.moving;
      if (
        now > t.expires ||
        withoutVpn ||
        silent ||
        !this.p2p.peers.has(t.peerId) ||
        (!t.ok &&
          (now - t.opened > this._patience(t) || (t.keys && this._there(this.p2p.peers.get(t.peerId), now) === false)))
      ) {
        if (!t.ok && vpnOn && this.p2p.peers.has(t.peerId)) this._refusal(t, 'did not answer');
        if (withoutVpn || silent) this.turned = true;
        this._end(t);
      } else if (t.ok && (!this.rate || this.rate.room('out'))) {
        // (filler frames, unless --rate-limit leaves no room for them at this moment)
        const n = (1 + ((random() * 3) | 0)) * Math.max(1, Math.round(this.coverBoost));
        const before = this.p2p.netOut;
        for (let i = 0; i < n; i++)
          this.p2p.sendTo(t.peerId, 'tun-frame', { sid: t.sid, box: this._seal(t.c2s, t.sid) });
        if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
        t.bytes += n * FRAME_SIZE;
        this.stats.tunnelBytes += n * FRAME_SIZE;
      }
    }
    return vpnOn;
  }

  /** A webhost gave no tunnel for the VPN: others first for a while, and the page can say why there is none. */
  _second() {
    return this.vpn && this.vpn.enabled ? 'Decoy tunnel' : 'Second fake session';
  }
  /** One step on the way, for the app's console. */
  _say(text) {
    this.emit('event', { kind: 'vpn', local: true, fine: true, text });
  }
  _refusal(t, why) {
    const one = {
      'did not answer': 'it did not answer',
      'are full, or at their limit for today': 'it is full, or at its limit for today',
    };
    this._say(
      `No tunnel from ${t.exit ? `webhost ${t.exit.address.slice(0, 12)}… through ` : ''}webhost ${t.label}: ${one[why] || 'its VPN is not running'}`,
    );
    if (t.exit) {
      // (two hops: the second webhost is the one that has the VPN or not, unless the first one is not even there)
      if (this._there(this.p2p.peers.get(t.peerId)) === false) return void this._strike(t.hostAddr);
      if (this.badExits.size > 1000) this.badExits.clear();
      this.badExits.set(t.exit.address, Date.now());
      return;
    }
    if (this.refused.size > 1000) this.refused.clear();
    this.refused.set(t.hostAddr, [Date.now(), why]);
    this._strike(t.hostAddr);
  }
  _strike(host) {
    if (this.badHosts.size > 1000) {
      this.badHosts.clear();
      this.strikes.clear();
    }
    this.badHosts.set(host, Date.now());
    this.strikes.set(host, (this.strikes.get(host) || 0) + 1);
  }
  /** A webhost that gave no tunnel, or a dead one, a short while ago: only when there is no other. */
  resting(host, now = Date.now()) {
    const at = this.badHosts.get(host);
    return !!at && now - at < Math.min(HOST_REST_MAX, HOST_REST_MS * 2 ** ((this.strikes.get(host) || 1) - 1));
  }
  /** Ask everybody again ("Try other webhosts" on the VPN page). */
  forgetRefusals() {
    for (const m of [this.refused, this.badHosts, this.strikes, this.badExits]) m.clear();
  }
  /** Whether one of this wallet's tunnels goes over the link to this node. */
  using(peerId) {
    return [...this._laneTunnels(), ...this.decoys.values(), ...this.routes.values()].some(
      (t) => t && t.peerId === peerId,
    );
  }

  /**
   * The second session: beside the VPN, and beside the session that stands in for it while it is off
   * (1.15.0; in 1.14.4 to 1.14.6 only beside the VPN, and two instead of one said that it was on). It is
   * kept up, moved on and ended as the VPN's own tunnel is, and goes on when the VPN is turned on or off.
   */
  _tendDecoy(now, vpnOn, peers) {
    const d = this.decoy;
    for (const t of [...this.decoys.values()])
      if (
        now > t.expires ||
        !this.p2p.peers.has(t.peerId) ||
        (!t.ok && now - t.opened > this._patience(t)) ||
        this._there(this.p2p.peers.get(t.peerId), now) === false ||
        (t.ok && t.since && now - t.since > this.silentMs) ||
        (t.ok && t !== d && d && d.heard && this._decoyDone(t, now))
      )
        this._end(t);
    const v = this.tunnel;
    // (the first one first)
    if (this.plain || !this.standIn || !this.standInOk() || !v || !v.ok || v.moving) return;
    if (vpnOn ? !v.vpn : !v.like) return;
    if ([...this.decoys.values()].some((t) => !t.ok) || (this.decoy && now < this.decoy.switchAt)) return;
    // (not the tunnel before, which lingers for its connections: with two first webhosts there would be none left)
    const taken = new Set([v, this.next, this.prev].flatMap((t) => (t ? [t.hostAddr, t.exit && t.exit.address] : [])));
    const can = peers.filter(
      (x) =>
        this._isWebhost(x.wallet) &&
        x.caps &&
        x.caps.has(CAP_LIKE) &&
        !taken.has(x.wallet) &&
        this._there(x, now) !== false &&
        x.wallet !== this.wallet.address,
    );
    // (it begins where the VPN does when that has two hops, at the one that the VPN is not using now)
    const mine = !vpnOn || (this.vpn.twoHop && !this.prefer) ? this._entriesAmong(can, peers) : null;
    // (with few webhosts the VPN may end at the other one of the two: then any that is free, rather than no second
    // session. While the VPN is moving on, both are taken for a moment only)
    const from = mine && (mine.length || this.next || this.prev) ? mine : can;
    const others = from.filter((x) => !this.decoy || x.id !== this.decoy.peerId);
    const [p] = sample(others.length ? others : from, 1);
    if (p) this._open(p, false, true, true);
  }
  /** A second session that the next one has taken over from: over now, or where the VPN's lingers, after a while like it. */
  _decoyDone(t, now) {
    if (!this._lingers() || now > t.hardEnd - DRAIN_SPARE_MS - this.drainIdleMs) return true;
    if (!t.drainUntil) t.drainUntil = now + this._lingerFor(now, t);
    return now > t.drainUntil;
  }
  /**
   * Those of these peers that this wallet's tunnels begin at, or null where any will do. all: every
   * peer, where some of them cannot be had just because they are in use at this moment.
   */
  _entriesAmong(can, all = null) {
    if (!this.entries || this.oneHop()) return null;
    if (all) return can.filter((x) => this.entries.has(x.wallet));
    const got = this.entries.pick(
      can.map((x) => x.wallet),
      (a) => this._isWebhost(a),
    );
    return got && can.filter((x) => got.includes(x.wallet));
  }
  /** What is known of where a webhost is and whose, to keep both ends of a tunnel apart (network/entries.js). */
  _known(address, w, peer = null) {
    return { hosts: [hostOf((w && w.endpoint) || ''), peer && peer.remoteHost], owner: this.ownerOf(address) };
  }

  /** Why the VPN has no tunnel yet, in words for the page (one hop). */
  _whyNone(now, linked) {
    const last = [...this.refused].filter(([w]) => this.resting(w, now)).map(([, [, why]]) => why);
    if (last.length) {
      const by = new Map();
      for (const w of last) by.set(w, (by.get(w) || 0) + 1);
      return [...by].map(([w, k]) => `${k} webhost${k > 1 ? 's' : ''} asked: ${w}`).join('; ') + '. Trying others';
    }
    if (linked) return null;
    const offer = [...this.getWebhosts().values()].filter((w) => w && w.wg).length;
    return offer
      ? `this wallet knows ${offer} webhost${offer > 1 ? 's' : ''} with a VPN and could not reach one yet`
      : 'this wallet has not found a webhost with a VPN yet';
  }

  /** How long a webhost has to answer a request for a tunnel. */
  _patience(t) {
    return t.keys ? (t.exit ? 2 : 1) * VPN_OPEN_MS : 15_000;
  }

  /**
   * End one of this wallet's tunnels: a receipt for the webhost, word to it, and the VPN is told
   * when it was the tunnel in use and no other has taken over.
   */
  _end(t, why = '') {
    this._at(t);
    t.over = true;
    const now = Date.now();
    // pay the webhost: sign a service receipt for a tunnel that actually carried traffic
    if (t.ok && this.receiptInfo && t.hostAddr && (t.bytes > 0 || now - t.opened > 10_000)) {
      try {
        // A receipt is what shows a webhost, and later the chain, which wallet used it. A
        // customer counts once per webhost and pay period, so it is signed once for that.
        const info = this.receiptInfo();
        const done = this.receipted.get(t.hostAddr) === info.epoch;
        const r =
          !done &&
          info.counts !== false &&
          signReceipt(info.signer || this.wallet, {
            chainId: info.chainId,
            host: t.hostAddr,
            sid: t.sid,
            epoch: info.epoch,
            bytes: t.bytes,
          });
        if (r && this.p2p.sendTo(t.peerId, 'tun-receipt', { receipt: r })) {
          this.stats.receiptsSigned++;
          if (this.receipted.size > 2000) this.receipted.clear();
          this.receipted.set(t.hostAddr, info.epoch);
        }
      } catch (_) {
        /* best effort */
      }
    }
    this.p2p.sendTo(t.peerId, 'tun-close', { sid: t.sid });
    if (t.ok && !t.decoy)
      this.emit('event', {
        kind: 'tunnel-close',
        local: true,
        text: `Your tunnel via ${t.label} closed after ${((now - t.opened) / 1000).toFixed(0)} s (${(t.bytes / 1024).toFixed(0)} KB)${why ? `: ${why}` : ''}`,
      });
    if (t.like) this._likeOver(t.sid, true);
    if (t.like && t === this.tunnel && !this.next) this.visitor.stop();
    if (t.decoy) {
      if (t.ok) this._say(`${this._second()} through webhost ${t.label} closed`);
      this.decoys.delete(t.sid);
      if (this.decoy === t) {
        this.decoy = null;
        this.decoyVisitor.stop();
      }
    }
    if (t.ok && t.vpn && this.vpn) {
      if (t === this.tunnel) this.vpn.onTunnelClosed(this.lane.i);
      this.vpnMs += (t.vpnUntil || now) - (t.vpnSince || now);
    }
    if (t.relay) {
      try {
        t.relay.close();
      } catch (_) {
        /* closed */
      }
    }
    const used = this.tunnel === t;
    // (the VPN helper may still keep it beside the one in use: only this one goes)
    if (t.vpn && t.use && !used && this.vpn && typeof this.vpn.dropOld === 'function') this.vpn.dropOld(t.use, this.lane.i);
    for (const k of ['tunnel', 'next', 'prev', 'drain']) if (this[k] === t) this[k] = null;
    // (the one before was kept only in case this one proved no good: with this one gone nobody
    // would close it, and its webhosts would keep it for minutes)
    if (used && this.prev) this._end(this.prev);
  }

  /**
   * The first webhost says that the second is gone: that one rests, and the first is asked again at once,
   * for another (with it resting too there may be nobody left to begin at for twenty seconds, and no internet).
   * One that says so again and again with nothing ever coming through is no good itself.
   */
  _exitGone(t) {
    if (this.badExits.size > 1000) this.badExits.clear();
    this.badExits.set(t.exit.address, Date.now());
    const times = t.heard ? 1 : (this.exitsGone.get(t.hostAddr) || 0) + 1;
    if (this.exitsGone.size > 1000) this.exitsGone.clear();
    this.exitsGone.set(t.hostAddr, times);
    this._dead(t, 'its second webhost is gone', times <= 2);
  }
  /** A tunnel that leads nowhere any more: given up at once, and the next one looked for now, not at the next tick. */
  _dead(t, why, spare = false) {
    this._at(t);
    this._say(`Tunnel through webhost ${t.label} is dead: ${why}`);
    if (!spare) this._strike(t.hostAddr);
    const inUse = t === this.tunnel;
    this._end(t, why);
    if (inUse && this.prev) this._end(this.prev);
    if (!inUse || !(t.like || (this.vpn && this.vpn.enabled))) return;
    if (!this.kick && this.timer) {
      this.kick = setTimeout(() => {
        this.kick = null;
        if (this.timer && !this.tunnel) this.tick();
      }, 50);
      this.kick.unref?.();
    }
  }
  _linkGone(p) {
    // as a webhost: what came over that link is over, now. (At the next tick the same node may be linked again,
    // and nobody would ever close it: the customer gave it up with the link)
    for (const [sid, s] of [...this.hosting]) {
      if (s.peerId === p.id && (s.hop || s.exit)) this._closeHosted(sid, s);
      else if (s.hop && s.hop.peerId === p.id) this._hopFailed(sid, s);
    }
    for (const t of [...this.routes.values()])
      if (t.peerId === p.id) this._routeOver(t, 'the link to its webhost broke');
    for (const t of [...this.decoys.values()]) if (t.peerId === p.id) this._end(t);
    if (this.next && this.next.peerId === p.id) this._end(this.next);
    if (this.prev && this.prev.peerId === p.id) this._end(this.prev);
    const t = this.tunnel;
    if (t && t.peerId === p.id && (t.vpn || t.like)) this._dead(t, 'the link to that webhost broke');
  }
  /**
   * Whether the node at the other end of a link is there: true, false, or null where that cannot be told
   * (older than 1.15.0, or not asked long enough). A computer that lost its power leaves its links open.
   */
  _there(p, now = Date.now()) {
    if (!p) return false;
    if (p.heardAt >= (p.pingedAt || now - 5000)) return true;
    return p.pingedAt && p.caps && p.caps.has('pong1') && now - p.pingedAt > GONE_MS ? false : null;
  }
  /** Something of this wallet's does not answer: which of its webhosts are still there? */
  _whoIsThere(now) {
    const waits = (t) => t && (t.ok ? now - (t.heard ? t.since || now : t.vpnSince || now) : now - t.opened) > DOUBT_MS;
    const doubt = [...this.lanes.flatMap((L) => [L.tunnel, L.next]), ...this.decoys.values()].some(
      (t) => t && (t.vpn || t.like || t.keys) && waits(t),
    );
    for (const p of [...this.p2p.peers.values()]) {
      if (!this._isWebhost(p.wallet) || !p.caps || !p.caps.has('pong1')) continue;
      const answered = p.pingedAt && p.heardAt >= p.pingedAt;
      if (!doubt && (answered || !p.pingedAt)) {
        p.pingedAt = 0;
        continue;
      }
      if (p.pingedAt && !answered && now - p.pingedAt > 3 * GONE_MS) {
        p.close('it does not answer'); // (so that it is dialled anew)
        continue;
      }
      if (doubt && (!p.pingedAt || (answered && now - p.pingedAt > GONE_MS))) {
        p.pingedAt = now;
        p.send('ping', { t: now });
      }
    }
  }
  _endGone(t, now) {
    const p = t.exit && [...this.p2p.peers.values()].find((x) => x.wallet === t.exit.address);
    return !!p && this._there(p, now) === false;
  }
  /** A tunnel through two webhosts that leads nowhere: whose fault? The first one's, the second one's, or not known. */
  _blame(t, now = Date.now()) {
    const first = this._there(this.p2p.peers.get(t.peerId), now);
    // (the second is known to be gone: then it is not the first one, unless that is gone too)
    const there = first === null && this._endGone(t, now) ? true : first;
    if (t.exit && there !== false) {
      if (this.badExits.size > 1000) this.badExits.clear();
      this.badExits.set(t.exit.address, now);
    }
    return there;
  }
  /** VPN tunnels: is the one in use alive, and has the new one proved itself? */
  _watchTunnel(now) {
    this._whoIsThere(now);
    // (the second webhost too, where this wallet happens to have a link of its own to it)
    const gone = (t) => this._there(this.p2p.peers.get(t.peerId), now) === false || this._endGone(t, now);
    const n = this.next;
    if (n && !n.ok && (now - n.opened > this._patience(n) || gone(n))) {
      if (!n.like) this._refusal(n, 'did not answer');
      this._end(n);
    }
    const t = this.tunnel;
    const old = this.prev;
    if (!t || !t.ok || !(t.vpn || t.like) || t.moving) return;
    if (t.heard) {
      this.strikes.delete(t.hostAddr);
      if (t.vpn && !t.said) {
        t.said = true;
        this._say(`Webhost ${t.label} answers through the tunnel: your traffic goes through it`);
      }
      if (old) this._drainOrEnd(old, now);
      if (t.since && (now - t.since > this.silentMs || gone(t))) this._silent(t, now);
      return;
    }
    if (now - t.vpnSince <= this.proveMs && !gone(t)) return;
    if (old && t.vpn) this._say(`Nothing came back through webhost ${t.label}: back to the one before`);
    if (old && now < old.expires && this.p2p.peers.has(old.peerId)) {
      // the new one is no good: back to the one that was, and another webhost next time
      this._strike(t.hostAddr);
      this._take(old, t).catch(() => {});
    } else this._silent(t, now);
  }
  /** Padding against traffic patterns: 'light' unless the VPN was turned on with stronger ('full') or none ('off'). */
  _padKind() {
    const p = this.vpn ? this.vpn.pad : false;
    return p === 'off' ? 'off' : p ? 'full' : 'light';
  }
  /** Whether the tunnel in use is kept for its connections once the next one has proved itself. */
  _lingers() {
    // With the VPN on: as the VPN's own tunnel does on this computer, so that the decoy beside it looks
    // the same. With it off, the sessions that stand in for it look like the VPN of this release, whose
    // helper keeps the tunnel before for its connections.
    if (!(this.vpn && this.vpn.enabled)) return true;
    return !!(typeof this.vpn.turns === 'function' && this.vpn.helperTurns);
  }
  /**
   * The tunnel before, once the new one has proved itself: kept for the connections it has where the
   * VPN helper keeps two tunnels side by side, and closed otherwise. A session that stands in for the
   * VPN (or the second session beside it) lingers where the VPN would, for a time drawn to look like it.
   */
  _drainOrEnd(old, now) {
    this.prev = null;
    const can = this._lingers() && (old.like || (old.vpn && this.vpn.turns()));
    if (!can || now > old.hardEnd - DRAIN_SPARE_MS - this.drainIdleMs) return this._end(old);
    if (this.drain) this._end(this.drain, 'the next tunnel needs its place');
    old.drainFrom = now;
    old.lastData = Math.max(old.lastData || 0, now);
    old.jitter = rand(0, this.drainJitterMs);
    if (old.like) old.drainUntil = now + this._lingerFor(now, old);
    this.drain = old;
  }
  /** How long a session that is not the VPN lingers: mostly about as long as browsing takes to go quiet, sometimes long. */
  _lingerFor(now, t) {
    const room = Math.max(0, t.hardEnd - DRAIN_SPARE_MS - now);
    const quiet = this.drainIdleMs;
    const v = random() < 0.75 ? rand(quiet, quiet * 1.75) : rand(quiet * 1.75, Math.max(quiet * 1.75, room));
    return Math.min(room, v + rand(0, this.drainJitterMs));
  }
  _tendDrain(now) {
    const d = this.drain;
    if (!d) return;
    const why =
      now > d.hardEnd - DRAIN_SPARE_MS
        ? "the webhost's time for it is up"
        : !this.p2p.peers.has(d.peerId)
          ? 'the link to its webhost is gone'
          : d.like
            ? now > d.drainUntil && 'its connections are done'
            : !(this.vpn && this.vpn.enabled)
              ? 'the VPN is off'
              : now - d.lastData > this.drainIdleMs + (d.jitter || 0) && 'its connections are done';
    if (why) this._end(d, why);
  }
  _silent(t, now) {
    const there = this._blame(t, now);
    this._dead(
      t,
      there === false ? 'its webhost does not answer any more' : 'nothing came back through it',
      !!t.exit && there === true,
    );
  }
  /** Move the VPN to tunnel t. from: the one in use until now, if any. False when it could not be done. */
  async _take(t, from) {
    const L = this._at(t) ? t.lane || this.lane : this.lane;
    // (two tunnels side by side at most: the one before the one in use goes first)
    if (this.drain && this.drain !== t && this.drain !== from) this._end(this.drain, 'the next tunnel needs its place');
    if (!t.like) {
      t.moving = true;
      try {
        await this.vpn.onTunnel(t.use, L.i);
      } finally {
        t.moving = false;
        this.lane = L;
      }
    }
    const up =
      t.like ||
      !this.vpn.status ||
      (typeof this.vpn.laneUp === 'function' ? this.vpn.laneUp(L.i) : this.vpn.status.state === 'connected');
    const now = Date.now();
    t.vpnSince = now;
    t.vpnUntil = null;
    if (from) from.vpnUntil = now;
    if (this.next === t) this.next = null;
    if (this.prev === t) {
      // (taken up again: the one that failed goes)
      this.prev = null;
      this.tunnel = t;
      t.heard = true;
      t.since = 0;
      t.switchAt = now;
      if (from) this._end(from, 'nothing came back through it');
    } else {
      this.tunnel = t;
      this.prev = from && !from.over ? from : null; // (it may have closed while this one was set up)
    }
    if (t.like) this.visitor.opened();
    else if (this.stay && up) this.stay.set(t.exit ? t.exit.address : t.hostAddr);
    if (up) this.stats.switches = (this.stats.switches || 0) + (from ? 1 : 0);
    else this._dead(t, 'the VPN could not move to it');
    return up;
  }
  /** This wallet's tunnel with this session number: the one in use, the next, or the one before. */
  _mine(sid, peer) {
    for (const t of this._laneTunnels()) if (t.sid === sid && t.peerId === peer.id) return this._at(t);
    const t = this.routes.get(sid) || this.decoys.get(sid);
    return t && t.peerId === peer.id ? t : null;
  }

  /* ---------- routes of their own (network/streams.js) ---------- */
  _toLink(peerId, sid) {
    const head = Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(sid, 'hex')]);
    const link = () => this.p2p.peers.get(peerId);
    return {
      room: () => {
        const p = link();
        return !!p && p.queued < 4 * MAX_QUEUED && (!this.rate || this.rate.mayForward());
      },
      send: (pkt) => {
        const p = link();
        if (!p) return;
        const before = this.p2p.netOut;
        p.sendBinary(Buffer.concat([head, pkt]));
        if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
      },
    };
  }
  /**
   * The keys inside a route. once: 32 random bytes that the second webhost draws for each session.
   * Without them a first webhost that sends the same opening again, with the packets it saw, would
   * have the second one use the same keys with the same numbers a second time.
   */
  _insideKeys(send, recv, once) {
    const P = C.provider();
    const key = (k, way) => Buffer.from(P.hkdf(k, once, 'umbra/tunnel/stream-once/' + way, 32));
    return { out: key(send, 'out'), back: key(recv, 'back') };
  }
  /** As the second webhost: connections for whoever is at the other end. */
  _streamFor(sid, s, peer, k, once) {
    const keys = this._insideKeys(k.sOut, k.sBack, once);
    s.used = Date.now();
    s.mux = new Mux({
      write: (b) => s.pipe.write(b),
      room: () => s.pipe.queued < MUX_QUEUE,
      onOpen: (c, host, port) => void this.exitFor.open(c, host, port).catch(() => c.destroy()),
    });
    s.pipe = new Pipe({
      sendKey: keys.back,
      recvKey: keys.out,
      ...this._toLink(peer.id, sid),
      onData: (b) => s.mux.got(b),
      onDrain: () => s.mux.drained(),
      onDead: () => this._closeHosted(sid, s),
    });
    this.stats.streamsHosted = (this.stats.streamsHosted || 0) + 1;
  }
  /**
   * A tunnel for a route of its own, open and ready. fits(address): whether its second webhost
   * will do; stay: the one to end at if it can be had; not: webhosts that other routes end at, taken only when there is no other.
   */
  openRoute({ fits = () => true, not = new Set(), stay = null } = {}) {
    if (this.plain) return Promise.reject(new Error('this node opens no tunnels'));
    if (this.routes.size >= ROUTES_MAX) return Promise.reject(new Error('there are too many routes open'));
    const busy = new Set(this.lanes.flatMap((L) => [L.tunnel, L.next]).filter(Boolean).map((t) => t.peerId));
    const able = [...this.p2p.peers.values()].filter(
      (p) => this._isWebhost(p.wallet) && p.caps && p.caps.has(CAP_HOP) && p.caps.has(CAP_STREAM),
    );
    // (rather through a first webhost that carries nothing else of this wallet's, else little)
    const load = new Map(able.map((p) => [p.id, busy.has(p.id) ? 1 : 0]));
    for (const t of this.routes.values()) if (load.has(t.peerId)) load.set(t.peerId, load.get(t.peerId) + 1);
    // (first of all through the ones that every tunnel of this wallet's begins at)
    const mine = this._entriesAmong(able);
    const rank = (p) => (mine && mine.includes(p) ? 0 : 100) + load.get(p.id);
    const order = sample(able, able.length).sort((a, b) => rank(a) - rank(b));
    const ends = (a) => !!(this.streamHosts && this.streamHosts(a)) && fits(a);
    // (those that are being opened at this moment too)
    const taken = new Set([...not, ...[...this.routes.values()].map((t) => t.exit.address)]);
    for (const apart of [(a) => a === stay && ends(a), (a) => ends(a) && !taken.has(a), ends])
      for (const p of order) {
        const exit = this._pickExit(p, false, apart);
        if (exit) return this._openRoute(p, exit);
      }
    return Promise.reject(
      new Error('a route of its own needs two webhosts, at different places, that run 1.14.0 or later'),
    );
  }
  _openRoute(peer, exit) {
    const { cipherText } = C.provider().kem.encapsulate(C.fromHex(this.getWebhosts().get(peer.wallet).kemPub));
    const sid = nodeCrypto.randomBytes(16).toString('hex');
    const tun = {
      sid,
      stream: true,
      peerId: peer.id,
      hostAddr: peer.wallet,
      keys: wg.genKeypair(),
      opened: Date.now(),
      renew: Date.now() + rand(ROUTE_NEW_MS[0], ROUTE_NEW_MS[1]),
      ends: Date.now() + ROUTE_LIFE_MS - 30_000,
      onOver: null,
    };
    return new Promise((resolve, reject) => {
      tun.done = (e) => {
        clearTimeout(tun.timer);
        tun.done = null;
        if (e) reject(e);
        else resolve(tun);
      };
      tun.timer = setTimeout(() => {
        this.badExits.set(exit.address, Date.now());
        this._routeOver(tun, 'no answer from the webhosts');
      }, ROUTE_OPEN_MS);
      this.routes.set(sid, tun);
      peer.send('tun-open', {
        sid,
        salt: nodeCrypto.randomBytes(32).toString('hex'),
        ct: C.toHex(cipherText),
        life: ROUTE_LIFE_MS,
        via: this._sealForExit(tun, exit, ROUTE_LIFE_MS),
      });
    });
  }
  _routeReady(tun, once) {
    const keys = this._insideKeys(tun.inside.send, tun.inside.recv, once);
    tun.ok = true;
    tun.mux = new Mux({ write: (b) => tun.pipe.write(b), room: () => tun.pipe.queued < MUX_QUEUE });
    tun.pipe = new Pipe({
      sendKey: keys.out,
      recvKey: keys.back,
      ...this._toLink(tun.peerId, tun.sid),
      onData: (b) => tun.mux.got(b),
      onDrain: () => tun.mux.drained(),
      onDead: () => this._routeOver(tun, 'nothing came back through it'),
    });
    tun.inside = null;
    tun.pipe.hello(148, 1);
    tun.done?.();
    tun.timer = setTimeout(() => this._routeOver(tun, 'its time is up'), tun.ends - Date.now());
    tun.timer.unref?.();
    this.stats.routesOpened = (this.stats.routesOpened || 0) + 1;
  }
  closeRoute(tun) {
    this._routeOver(tun, 'closed');
  }
  _routeOver(tun, why) {
    if (!this.routes.delete(tun.sid)) return;
    clearTimeout(tun.timer);
    this.p2p.sendTo(tun.peerId, 'tun-close', { sid: tun.sid });
    if (tun.pipe) {
      tun.pipe.close();
      tun.mux.close();
    }
    tun.done?.(new Error(why));
    tun.onOver?.(why);
  }

  /** Move the VPN to another webhost now; the tunnel in use carries on until that one is open. */
  leave() {
    const t = this.tunnel;
    if (t && t.ok && t.vpn) t.switchAt = 0;
  }
  /** Another country was chosen: a tunnel that is still being opened elsewhere is not to come into use. */
  dropUnwanted() {
    if (!this.wants) return;
    for (const t of this.lanes.flatMap((L) => [L.next, L.tunnel]))
      if (t && !(t.ok && t.vpn) && !t.like && !this.wants(t.exit ? t.exit.address : t.hostAddr)) this._end(t);
    this.lane = this.lanes[0];
  }
  _likeOver(sid, mine) {
    if (this.pastLike.size >= 4096) this.pastLike.delete(this.pastLike.keys().next().value);
    this.pastLike.set(sid, mine);
  }
  /** A packet of the stand-in session into the tunnel that is open now. */
  _likeSend(t, pkt, asks) {
    const p = t && t.ok && t.like && this.p2p.peers.get(t.peerId);
    if (!p || p.queued > MAX_QUEUED) return;
    if (asks && !t.since) t.since = Date.now();
    if (t.front) t.front.saw(pkt.length);
    const before = this.p2p.netOut;
    p.sendBinary(Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(t.sid, 'hex'), pkt]), true);
    if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
    this.stats.likeOut = (this.stats.likeOut || 0) + pkt.length;
  }
  /** As the webhost at the end of a stand-in session: what a page's parts would weigh, back into it. */
  _siteFor(sid, s, peer) {
    const head = Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(sid, 'hex')]);
    s.site = new Site({
      room: () =>
        !peer.closed &&
        this.hosting.get(sid) === s &&
        peer.queued < 4 * MAX_QUEUED &&
        !this.p2p.quiet &&
        (!this.rate || this.rate.mayForward()),
      send: (pkt) => {
        const before = this.p2p.netOut;
        peer.sendBinary(Buffer.concat([head, pkt]), true);
        if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
        this.stats.likeHosted = (this.stats.likeHosted || 0) + pkt.length;
      },
    });
  }

  /** Ask a webhost for a tunnel. next: to take over from the one in use; like: a stand-in session. */
  _open(peer, next = false, like = false, decoy = false) {
    const w = this.getWebhosts().get(peer.wallet);
    const { cipherText, sharedSecret } = C.provider().kem.encapsulate(C.fromHex(w.kemPub));
    const salt = nodeCrypto.randomBytes(32);
    const sid = nodeCrypto.randomBytes(16).toString('hex');
    const P = C.provider();
    const vpnOn = !decoy && !!(this.vpn && this.vpn.enabled);
    like = like && !vpnOn;
    // (a stand-in has one hop or two, evenly, where two can be had)
    const wantsTwo = vpnOn ? this.vpn.twoHop : like && random() < 0.5;
    // (three where the VPN is asked for three; a stand-in goes as the VPN of this computer would)
    const wantsThree = wantsTwo && !!(this.vpn && this.vpn.twoHop && this.vpn.threeHop);
    const exit = wantsTwo ? this._pickExit(peer, like) : null;
    if (vpnOn && wantsTwo && !exit) return; // (never one hop where two were asked for)
    const middle =
      wantsThree && exit && peer.caps && peer.caps.has(CAP_HOP3) ? this._pickMiddle(peer, exit.address) : null;
    if (vpnOn && wantsThree && !middle) return; // (nor two where three were asked for)
    if (vpnOn && this.steady() && !(peer.caps && peer.caps.has(CAP_STEADY))) return; // (nor a line that is not steady)
    const two = !!exit;
    const life = vpnOn
      ? rand(VPN_LIFE_MS[0], VPN_LIFE_MS[1])
      : like
        ? rand(this.likeLife[0], this.likeLife[1])
        : rand(this.lifeMs[0], this.lifeMs[1]);
    // (what the webhost is asked for: time to finish the connections that are open at the end as well)
    const ask = vpnOn || like ? Math.min(ASK_MAX_MS, life + this.drainMs) : life;
    const tun = {
      sid,
      lane: decoy ? null : this.lane, // the circuit it is for (a decoy is of none)
      peerId: peer.id,
      host: peer.remoteHost,
      hostAddr: peer.wallet,
      label: 'peer-' + peer.id.slice(4, 10),
      ok: false,
      opened: Date.now(),
      expires: Date.now() + life,
      hardEnd: Date.now() + ask, // the webhost keeps it until then
      lastData: 0, // when something other than a keepalive last went through it
      bytes: 0,
      vpn: false,
      c2s: P.hkdf(sharedSecret, salt, 'umbra/tunnel/c2s/' + sid, 32),
      s2c: P.hkdf(sharedSecret, salt, 'umbra/tunnel/s2c/' + sid, 32),
      psk: vpnOn && !two ? wg.pskFrom(sharedSecret, salt, sid) : null,
      keys: vpnOn || like ? wg.genKeypair() : null,
      like,
      decoy,
      switchAt: Date.now() + life - rand(...this.switchBefore),
      heard: false, // has anything come back through it?
      since: 0, // since when packets that want an answer have had none
    };
    if (decoy) this.decoys.set(sid, tun);
    else if (next) this.next = tun;
    else {
      this.tunnel = tun;
      this.turned = false;
    }
    const msg = { sid, salt: salt.toString('hex'), ct: C.toHex(cipherText), life: Math.round(ask) };
    // (padding against traffic patterns, on the stretch between this computer and the webhost it is linked to)
    if (vpnOn && this.steady())
      tun.steady = msg.steady = this.steady(); // (then nothing is left for padding to hide)
    else if ((vpnOn || like) && this._padKind() !== 'off' && peer.caps && peer.caps.has(CAP_FRONT)) {
      // (light unless stronger was chosen; a session that stands in for the VPN asks as the VPN would)
      tun.pad = this._padKind();
      msg.pad = tun.pad === 'full' ? true : 'light';
    }
    if (two && middle) {
      const x = this._sealForExit(tun, exit, Math.round(ask));
      msg.via = this._sealForMiddle(tun, middle, x, Math.round(ask));
    } else if (two) {
      msg.via = this._sealForExit(tun, exit, Math.round(ask));
      // (an entry that passes on a second request gets one here too, of random bytes: it cannot tell)
      if (peer.caps && peer.caps.has(CAP_HOP3)) msg.via.via2 = this._decoyVia2(msg.via);
    }
    else if (vpnOn || like) {
      if (like) msg.like = true; // (to the webhost that answers it, and to nobody else)
      msg.wgPub = tun.keys.publicKey;
      msg.relay = true;
    } // WireGuard rides inside this (disguised) link
    peer.send('tun-open', msg);
    this._say(
      `Asking webhost ${tun.label} for ${decoy ? (this.vpn && this.vpn.enabled ? 'a decoy tunnel' : 'a second fake session') : like ? 'a fake session' : `${next ? 'the next tunnel' : 'a tunnel'}${two ? ' to a second webhost' : ''}`}`,
    );
  }

  /* ---------- two hops ---------- */

  /** The exit for a tunnel that enters at this peer: a webhost that offers the VPN, at another place. */
  _pickExit(entry, like = false, fits = null) {
    if (!entry.caps || !entry.caps.has(CAP_HOP)) return null;
    const wh = this.getWebhosts();
    const at = (w) => hostOf((w && w.endpoint) || '');
    const first = at(wh.get(entry.wallet));
    const now = Date.now();
    const linked = new Map([...this.p2p.peers.values()].map((p) => [p.wallet, p]));
    // (the other circuits': never an exit where one of them begins or ends, or a middle of one)
    const elsewhere = fits ? new Set() : this._laneHosts().all;
    const could = [...wh].filter(
      ([a, w]) =>
        a !== entry.wallet &&
        a !== this.wallet.address &&
        !elsewhere.has(a) &&
        w &&
        w.wg &&
        w.kemPub &&
        w.endpoint &&
        (fits ? fits(a) : like || !this.wants || this.wants(a)) &&
        (!like || !!(this.standInHosts && this.standInHosts(a))) &&
        now - (this.badExits.get(a) || 0) > EXIT_SHORT_MS &&
        (!linked.has(a) || this._there(linked.get(a), now) !== false) &&
        (this.sameHost || (at(w) !== first && at(w) !== entry.remoteHost)) &&
        // (one this wallet is linked to says whether it can; of the others the entry finds out)
        (!linked.has(a) || (linked.get(a).caps && linked.get(a).caps.has(CAP_HOP))),
    );
    // (one that failed is left alone for long, but tried again sooner where there is no other)
    const rested = could.filter(([a]) => now - (this.badExits.get(a) || 0) > EXIT_REST_MS);
    const fit = rested.length ? rested : could;
    // (the one that websites have seen so far, if that is wished)
    const kept = !like && !fits && this.stay && this.stay.get();
    const same =
      (!like && !fits && this.again && fit.find(([a]) => a === this.again)) || (kept && fit.find(([a]) => a === kept));
    if (same) return { address: same[0], ...same[1] };
    // Not one of the same owner, as far as can be told, nor one that this wallet's tunnels begin at,
    // and rather one it has no link to: that one does not even know that this computer exists. The first
    // rule holds while it leaves somebody (two hops that may be one owner's beat none), the other two while
    // they leave enough to change among: the same last webhost every time would see all that is opened.
    // And not the one that the VPN ends at now.
    const last = !like && !fits && this.tunnel && this.tunnel.exit ? this.tunnel.exit.address : null;
    const me = this._known(entry.wallet, wh.get(entry.wallet), entry);
    let from = fit;
    const here = this.countryOf(entry.wallet);
    for (const [least, ok] of [
      [1, ([a, w]) => !related(me, this._known(a, w, linked.get(a)))],
      // (a country other than the entry's: not where a country was chosen for the exit, which decides that)
      [1, ([a]) => !here || !!this.wants || this.countryOf(a) !== here],
      [EXITS_LEAST, ([a]) => !this.entries || this.oneHop() || !this.entries.has(a)],
      [EXITS_LEAST, ([a]) => !linked.has(a)],
      [1, ([a]) => a !== last],
    ]) {
      const left = from.filter(ok);
      if (left.length >= least) from = left;
    }
    const [one] = sample(from, 1);
    return one ? { address: one[0], ...one[1] } : null;
  }

  _hopKeys(ss, salt, sid) {
    const P = C.provider();
    return {
      out: P.hkdf(ss, salt, 'umbra/tunnel/hop/' + sid, 32),
      back: P.hkdf(ss, salt, 'umbra/tunnel/hop-back/' + sid, 32),
      psk: wg.pskFrom(ss, salt, sid),
      // (a route of its own: what is inside it, between the wallet and this webhost)
      sOut: P.hkdf(ss, salt, 'umbra/tunnel/stream/' + sid, 32),
      sBack: P.hkdf(ss, salt, 'umbra/tunnel/stream-back/' + sid, 32),
    };
  }

  /** What the entry passes on to the exit unread. */
  _sealForExit(tun, exit, life) {
    // (k: 1 for a stand-in session, 2 for a route of its own. The entry sees a box of the same length either way)
    const { cipherText, sharedSecret } = C.provider().kem.encapsulate(
      this.fresh ? this.fresh.pubFor(exit.address, exit.kemPub) : C.fromHex(exit.kemPub),
    );
    const salt = nodeCrypto.randomBytes(32);
    const sid = nodeCrypto.randomBytes(16).toString('hex');
    const k = this._hopKeys(sharedSecret, salt, sid);
    tun.exit = { address: exit.address, endpoint: exit.endpoint, sid, back: k.back };
    tun.psk = k.psk;
    if (tun.stream) tun.inside = { send: Buffer.from(k.sOut), recv: Buffer.from(k.sBack) };
    return {
      to: exit.address,
      sid,
      salt: salt.toString('hex'),
      ct: C.toHex(cipherText),
      box: C.aeadSeal(
        k.out,
        // (as long as a middle's, 1.16.0: the entry cannot tell two hops from three by it)
        Buffer.from(
          JSON.stringify({ wgPub: tun.keys.publicKey, life, k: tun.stream ? 2 : tun.like ? 1 : 0 }).padEnd(BOX_LEN, ' '),
        ),
        sid,
      ),
    };
  }

  /** The second webhost of three: another place than the entry and the exit, of another owner as far as can be told. */
  _pickMiddle(entry, exitAddr) {
    const wh = this.getWebhosts();
    const at = (w) => hostOf((w && w.endpoint) || '');
    const linked = new Map([...this.p2p.peers.values()].map((p) => [p.wallet, p]));
    const places = new Set([at(wh.get(entry.wallet)), entry.remoteHost, at(wh.get(exitAddr))]);
    const me = this._known(entry.wallet, wh.get(entry.wallet), entry);
    const ex = this._known(exitAddr, wh.get(exitAddr), linked.get(exitAddr));
    const now = Date.now();
    const elsewhere = this._laneHosts().all;
    let could = [...wh].filter(
      ([a, w]) =>
        a !== entry.wallet &&
        a !== exitAddr &&
        a !== this.wallet.address &&
        !elsewhere.has(a) &&
        w &&
        w.kemPub &&
        w.endpoint &&
        now - (this.badExits.get(a) || 0) > EXIT_SHORT_MS &&
        (this.sameHost || !places.has(at(w))) &&
        (!linked.has(a) || (linked.get(a).caps && linked.get(a).caps.has(CAP_HOP3))),
    );
    const apart = could.filter(([a, w]) => {
      const k = this._known(a, w, linked.get(a));
      return !related(me, k) && !related(ex, k);
    });
    if (apart.length) could = apart;
    // (a third country, where there is one)
    const cc = new Set([this.countryOf(entry.wallet), this.countryOf(exitAddr)].filter(Boolean));
    const away = could.filter(([a]) => !cc.has(this.countryOf(a)));
    if (away.length) could = away;
    // (one known to pass on three first: of the others the entry finds out)
    const sure = could.filter(([a]) => linked.has(a));
    const [one] = sample(sure.length ? sure : could, 1);
    return one ? { address: one[0], ...one[1] } : null;
  }

  /** What the entry passes on to the middle: which exit to pass the exit's request to (sealed), and that request. */
  _sealForMiddle(tun, middle, x, life) {
    const { cipherText, sharedSecret } = C.provider().kem.encapsulate(
      this.fresh ? this.fresh.pubFor(middle.address, middle.kemPub) : C.fromHex(middle.kemPub),
    );
    const salt = nodeCrypto.randomBytes(32);
    const sid = nodeCrypto.randomBytes(16).toString('hex');
    const k = this._hopKeys(sharedSecret, salt, sid);
    tun.middle = { address: middle.address, sid };
    // (the exit's address and session in a box as long as a two-hop request's, so that its length says nothing)
    const inner = JSON.stringify({ k: 3, life, to: x.to, sid: x.sid });
    return {
      to: middle.address,
      sid,
      salt: salt.toString('hex'),
      ct: C.toHex(cipherText),
      box: C.aeadSeal(k.out, Buffer.from(inner.padEnd(BOX_LEN, ' ')), sid),
      via2: { salt: x.salt, ct: x.ct, box: x.box },
    };
  }
  /** A second request of random bytes, as long as a real one. */
  _decoyVia2(via) {
    const rnd = (n) => nodeCrypto.randomBytes(n).toString('hex');
    return {
      salt: rnd(32),
      ct: rnd(via.ct.length / 2),
      box: { iv: rnd(via.box.iv.length / 2), tag: rnd(via.box.tag.length / 2), ct: rnd(via.box.ct.length / 2) },
    };
  }

  /** As an entry: pass a customer's request on to the exit it names. */
  _hopOpen(sid, s, via) {
    const hex = (v, n) => typeof v === 'string' && v.length <= n && /^([0-9a-f]{2})+$/.test(v);
    const b = via && via.box;
    const w = via && this.getWebhosts().get(via.to);
    const fine =
      this.hops &&
      w &&
      via.to !== this.wallet.address &&
      hex(via.sid, 32) &&
      via.sid.length === 32 &&
      !this.hopBack.has(via.sid) &&
      !this.hosting.has(via.sid) &&
      hex(via.salt, 64) &&
      hex(via.ct, 2176) &&
      b &&
      hex(b.iv, 24) &&
      hex(b.tag, 32) &&
      hex(b.ct, 1024);
    if (!fine) return this._hopFailed(sid, s);
    // (a second request, for the webhost after the next: passed on unread, as the first)
    const v2 = via.via2;
    const b2 = v2 && v2.box;
    const two =
      v2 &&
      hex(v2.salt, 64) &&
      hex(v2.ct, 2176) &&
      b2 &&
      hex(b2.iv, 24) &&
      hex(b2.tag, 32) &&
      hex(b2.ct, 1024) &&
      v2.salt.length === 64;
    s.hop = {
      sid: via.sid,
      to: via.to,
      peerId: null,
      until: Date.now() + HOP_WAIT_MS,
      msg: {
        sid: via.sid,
        salt: via.salt,
        ct: via.ct,
        box: { iv: b.iv, tag: b.tag, ct: b.ct },
        ...(two ? { via2: { salt: v2.salt, ct: v2.ct, box: { iv: b2.iv, tag: b2.tag, ct: b2.ct } } } : {}),
      },
    };
    this.hopBack.set(via.sid, sid);
    for (const p of this.p2p.peers.values()) if (p.ready && p.wallet === via.to) return this._hopLinked(p);
    this.p2p.book.add(w.endpoint);
    this.p2p.dial(w.endpoint);
  }
  /** A link to a webhost: requests that waited for it go out. */
  _hopLinked(p) {
    if (!p.wallet || !this.hopBack.size) return;
    for (const sid of [...this.hopBack.values()]) {
      const s = this.hosting.get(sid);
      if (!s || !s.hop || !s.hop.msg || s.hop.to !== p.wallet) continue;
      if (!p.caps || !p.caps.has(CAP_HOP)) {
        this._hopFailed(sid, s);
        continue;
      }
      s.hop.peerId = p.id;
      p.send('hop-open', s.hop.msg);
      s.hop.msg = null;
    }
  }
  /** As an entry: the exit cannot be had (or is gone). */
  _hopFailed(sid, s) {
    // (the middle of three tells the entry as an exit would)
    if (s.middle) this.p2p.sendTo(s.peerId, 'hop-no', { sid });
    else this.p2p.sendTo(s.peerId, s.hop && s.hop.ok ? 'tun-gone' : 'tun-busy', { sid, why: 'exit' });
    this._closeHosted(sid, s);
  }
  /** As an exit: a tunnel that another webhost passes on. Who its customer is, is not said. */
  async _hopServe(d, peer) {
    const no = () => peer.send('hop-no', { sid: d.sid });
    if (typeof d.sid !== 'string' || !/^[0-9a-f]{32}$/.test(d.sid) || this.hosting.has(d.sid)) return;
    if (!this.hops || !this._isWebhost(peer.wallet) || !this.wallet.kemSecretKey) return no();
    if (this.refuseTunnels || this.hosting.size > HOSTED_MAX) return no();
    let from = 0;
    for (const h of this.hosting.values()) if (h.exit && h.peerId === peer.id) from++;
    if (from >= HOPS_PER_ENTRY) return no();
    const s = { peerId: peer.id, exit: true, expires: Date.now() + 5000 };
    this.hosting.set(d.sid, s);
    try {
      const own = ({ kemSecret }) => {
        const ss = C.provider().kem.decapsulate(C.fromHex(d.ct), kemSecret);
        const keys = this._hopKeys(ss, Buffer.from(String(d.salt), 'hex'), d.sid);
        return [keys, JSON.parse(Buffer.from(C.aeadOpen(keys.out, d.box, d.sid)).toString())];
      };
      const [k, ask] = this.fresh ? this.fresh.openWith(own) : own({ kemSecret: this.wallet.kemSecretKey });
      const life = Math.min(Math.max(+ask.life || 30_000, 5_000), ask.k === 2 ? ROUTE_LIFE_MS : 600_000);
      s.expires = Date.now() + life;
      if (ask.k === 3) {
        // the middle of three: pass the exit's request on, and its answer back as it is
        const v2 = d.via2;
        if (
          !v2 ||
          typeof ask.to !== 'string' ||
          typeof ask.sid !== 'string' ||
          !/^[0-9a-f]{32}$/.test(ask.sid) ||
          ask.to === peer.wallet ||
          !this._isWebhost(ask.to)
        )
          throw new Error('no exit named');
        s.middle = true;
        this.stats.middles = (this.stats.middles || 0) + 1;
        return void this._hopOpen(d.sid, s, { to: ask.to, sid: ask.sid, salt: v2.salt, ct: v2.ct, box: v2.box });
      }
      let info;
      const once = nodeCrypto.randomBytes(32); // (in every answer, so that all are of one length)
      if (ask.k === 1) {
        // a stand-in session: no peer of WireGuard, and an answer as long as if there were one
        s.like = true;
        this._siteFor(d.sid, s, peer);
        const v = this.vpnServer;
        info = {
          pub: wg.genKeypair().publicKey,
          port: (v && v.port) || 51820,
          ip: `10.77.${10 + ((random() * 90) | 0)}.${10 + ((random() * 90) | 0)}`,
          dns: (v && v.dns) || '1.1.1.1',
          relay: true,
          k: 1,
        };
      } else if (ask.k === 2) {
        const v = this.vpnServer;
        let open = 0;
        for (const h of this.hosting.values()) if (h.pipe) open++;
        if (!this.exitFor || !v || !v.up || open >= STREAMS_MAX) throw new Error('no connections for others here');
        this._streamFor(d.sid, s, peer, k, once);
        info = { pub: wg.genKeypair().publicKey, port: v.port, ip: '10.77.0.2', dns: v.dns, relay: true, k: 2 };
      } else {
        if (!this.vpnServer || !this.vpnServer.up) throw new Error('no VPN here');
        info = { ...(await this.vpnServer.addPeer(d.sid, ask.wgPub, k.psk, life)), relay: true, k: 0 };
        if (!this.hosting.has(d.sid)) return void this.vpnServer.removePeer(d.sid); // (closed meanwhile)
        this.stats.vpnSessions++;
      }
      this.stats.hosted++;
      this.stats.exits = (this.stats.exits || 0) + 1;
      peer.send('hop-ok', {
        sid: d.sid,
        box: C.aeadSeal(
          k.back,
          Buffer.from(JSON.stringify({ wg: info, region: this.region, n: once.toString('hex') })),
          d.sid,
        ),
      });
    } catch (e) {
      this._closeHosted(d.sid, s);
      no();
    }
  }
  /** Session here that this exit's message is about. */
  _hopOf(d, peer) {
    const sid = typeof d.sid === 'string' ? this.hopBack.get(d.sid) : null;
    const s = sid && this.hosting.get(sid);
    return s && s.hop && s.hop.peerId === peer.id ? [sid, s] : [null, null];
  }

  _closeHosted(sid, s) {
    this.hosting.delete(sid);
    if (s.line) s.line.stop();
    if (s.site) s.site.stop();
    if (s.pipe) {
      s.pipe.close();
      s.mux.close();
    }
    if (s.like) this._likeOver(sid, false);
    if (s.hop) {
      this.hopBack.delete(s.hop.sid);
      if (s.hop.peerId) this.p2p.sendTo(s.hop.peerId, 'hop-close', { sid: s.hop.sid });
    }
    if (s.udp) {
      try {
        s.udp.close();
      } catch (_) {
        /* closed */
      }
    }
    this.closedSids.set(sid, { peerId: s.peerId, at: Date.now() });
    if (this.vpnServer) this.vpnServer.removePeer(sid);
  }

  _seal(key, sid) {
    const payload = nodeCrypto.randomBytes((random() * (FRAME_SIZE - 2)) | 0);
    const framed = Buffer.alloc(FRAME_SIZE);
    framed.writeUInt16BE(payload.length, 0);
    payload.copy(framed, 2);
    nodeCrypto.randomFillSync(framed, 2 + payload.length);
    return C.aeadSeal(key, framed, sid);
  }

  _openFrame(key, sid, box) {
    try {
      const pt = Buffer.from(C.aeadOpen(key, box, sid));
      if (pt.length !== FRAME_SIZE || pt.readUInt16BE(0) > FRAME_SIZE - 2) throw new Error('bad frame');
      this.stats.framesVerified++;
      return true;
    } catch (_) {
      this.stats.frameFailures++;
      return false;
    }
  }

  async _direct(t, d, peer) {
    if (!d || typeof d !== 'object') return;
    if (t === 'tun-open') {
      if (!this._isWebhost(this.wallet.address) || !this.wallet.kemSecretKey) return;
      if (this.refuseTunnels) {
        // over the day's bandwidth limit (network/bandwidth.js): said at once, so the client
        // tries another webhost instead of waiting (older clients ignore it and time out)
        if (typeof d.sid === 'string' && /^[0-9a-f]{32}$/.test(d.sid)) peer.send('tun-busy', { sid: d.sid });
        return;
      }
      if (
        this.hosting.size > HOSTED_MAX ||
        typeof d.sid !== 'string' ||
        !/^[0-9a-f]{32}$/.test(d.sid) ||
        this.hosting.has(d.sid)
      )
        return;
      // a client needs one tunnel at a time (two while it switches): one peer can't take up
      // every slot and lock real customers out
      let mine = 0;
      for (const h of this.hosting.values()) if (h.peerId === peer.id) mine++;
      if (mine >= PER_PEER) return void peer.send('tun-busy', { sid: d.sid });
      const P = C.provider();
      const ss = P.kem.decapsulate(C.fromHex(d.ct), this.wallet.kemSecretKey);
      const salt = Buffer.from(String(d.salt), 'hex');
      // (longer only for one that is passed on: a route of its own may last an hour)
      const life = Math.min(Math.max(+d.life || 30_000, 5_000), d.via ? ROUTE_LIFE_MS : 600_000);
      const session = {
        peerId: peer.id,
        c2s: P.hkdf(ss, salt, 'umbra/tunnel/c2s/' + d.sid, 32),
        s2c: P.hkdf(ss, salt, 'umbra/tunnel/s2c/' + d.sid, 32),
        expires: Date.now() + life,
      };
      this.hosting.set(d.sid, session);
      if (d.steady !== undefined) {
        // (all the time and both ways, so not for everybody: 1 Mbit/s is 11 GB a day each way)
        let lines = 0;
        for (const h of this.hosting.values()) if (h.line) lines++;
        if (!this.steadies || !RATES.includes(d.steady) || lines >= LINES_MAX) {
          this.hosting.delete(d.sid);
          return void peer.send('tun-busy', { sid: d.sid });
        }
        this._lineFor(d.sid, session, peer, d.steady);
      } else if (d.pad === true && this.pads) this._padFor(d.sid, session, peer, BUDGET.host);
      else if (d.pad === 'light' && this.pads) this._padFor(d.sid, session, peer, LIGHT.host);
      if (d.via) return void this._hopOpen(d.sid, session, d.via); // (answered when the exit has)
      const reply = { sid: d.sid };
      if (d.like === true) {
        session.like = reply.like = true;
        this._siteFor(d.sid, session, peer);
      } else if (d.wgPub && this.vpnServer && this.vpnServer.up) {
        try {
          reply.wg = {
            ...(await this.vpnServer.addPeer(d.sid, d.wgPub, wg.pskFrom(ss, salt, d.sid), life)),
            relay: !!d.relay,
          };
          this.stats.vpnSessions++;
        } catch (e) {
          this.emit('event', { kind: 'error', text: `Could not add VPN client: ${e.message}` });
        }
      }
      this.stats.hosted++;
      peer.send('tun-ok', reply);
      this.emit('event', {
        kind: 'tunnel-open',
        text: `Your webhost opened a ${reply.wg ? 'system VPN' : ''} tunnel for peer ${peer.id.slice(0, 12)}...`.replace(
          'a  tunnel',
          'a tunnel',
        ),
      });
    } else if (t === 'tun-busy') {
      const tun = this._mine(d.sid, peer);
      if (!tun || tun.ok) return;
      if (d.why === 'exit' && tun.exit) {
        if (this.badExits.size > 1000) this.badExits.clear();
        this.badExits.set(tun.exit.address, Date.now());
      }
      if (tun.stream) return this._routeOver(tun, 'that webhost has no room');
      if (tun.decoy) return this._end(tun);
      if (tun.keys && !tun.like && !tun.exit) this._refusal(tun, 'are full, or at their limit for today');
      if (tun === this.next) this.next = null;
      else this.tunnel = null; // that webhost is at its bandwidth limit today: the next meeting tries another
    } else if (t === 'ping') {
      if (this.p2p.caps.includes('pong1')) peer.send('pong', {});
    } else if (t === 'tun-gone') {
      const tun = this._mine(d.sid, peer); // (the entry lost its link to the exit: this tunnel leads nowhere now)
      if (tun && tun.stream) this._routeOver(tun, 'its second webhost is gone');
      else if (tun && tun.exit) this._exitGone(tun);
    } else if (t === 'hop-open') {
      await this._hopServe(d, peer);
    } else if (t === 'hop-ok') {
      const [sid, s] = this._hopOf(d, peer);
      if (!s || s.hop.ok || !d.box) return;
      s.hop.ok = true;
      this.stats.hosted++;
      this.stats.passedOn = (this.stats.passedOn || 0) + 1;
      if (s.middle) this.p2p.sendTo(s.peerId, 'hop-ok', { sid, box: d.box });
      else this.p2p.sendTo(s.peerId, 'tun-ok', { sid, hop: d.box });
    } else if (t === 'hop-no') {
      const [sid, s] = this._hopOf(d, peer);
      if (s) this._hopFailed(sid, s);
    } else if (t === 'hop-close') {
      const s = this.hosting.get(d.sid);
      if (s && s.exit && s.peerId === peer.id) this._closeHosted(d.sid, s);
    } else if (t === 'tun-ok') {
      const tun = this._mine(d.sid, peer);
      if (!tun || tun.ok) return;
      let w = d.wg;
      let region = peer.region || null;
      let plays = d.like === true;
      let once = null;
      if (tun.exit) {
        // the exit's answer, which only the holder of its on-chain key can have written
        try {
          const a = JSON.parse(Buffer.from(C.aeadOpen(tun.exit.back, d.hop, tun.exit.sid)).toString());
          w = a.wg;
          plays = !!(w && w.k === 1);
          if (typeof a.n === 'string' && /^[0-9a-f]{64}$/.test(a.n)) once = Buffer.from(a.n, 'hex');
          region = typeof a.region === 'string' ? a.region : null;
        } catch (_) {
          if (tun.stream) this._routeOver(tun, 'the answer is not from the webhost that was chosen');
          else if (tun.decoy) this._end(tun);
          else this[tun === this.next ? 'next' : 'tunnel'] = null;
          peer.send('tun-close', { sid: tun.sid });
          throw new Error('the answer is not from the exit webhost this wallet chose');
        }
      }
      if (tun.stream) {
        if (!w || w.k !== 2 || !once) return this._routeOver(tun, 'that webhost opens no connections for others');
        tun.region = region;
        return this._routeReady(tun, once);
      }
      tun.ok = true;
      this.sessions++;
      this.stats.tunnelsOpened++;
      if (tun.like && tun.pad) this._padFor(tun.sid, tun, peer, tun.pad === 'full' ? BUDGET.client : LIGHT.client);
      if (tun.decoy) {
        if (!plays) return void this._end(tun);
        this.decoy = tun; // (the one before ends once something came back through this one)
        this.decoyVisitor.opened();
        this._say(`${this._second()} open through webhost ${tun.label}`);
        this.stats.decoys = (this.stats.decoys || 0) + 1;
        return;
      }
      if (tun.like) {
        // (the VPN was turned on meanwhile: this one is in its way)
        if (this.vpn && this.vpn.enabled) {
          this.turned = true;
          return void this._end(tun);
        }
        if (!plays) {
          // (it said that it plays along, and does not: a plain chance tunnel, no longer than one)
          tun.like = false;
          tun.plain = true;
          tun.expires = Math.min(tun.expires, Date.now() + rand(15e3, 45e3));
          this._strike(tun.hostAddr);
        } else {
          this.stats.standIns = (this.stats.standIns || 0) + 1;
          if (tun.exit) this.stats.standInsTwo = (this.stats.standInsTwo || 0) + 1;
          await this._take(tun, this.next === tun ? this.tunnel : null);
        }
      }
      const wgOk =
        w &&
        wg.isKey(w.pub) &&
        Number.isInteger(w.port) &&
        w.port > 0 &&
        w.port < 65536 &&
        wg.isIPv4(w.ip) &&
        (!w.dns || wg.isIPv4(w.dns));
      // (only where the webhost carries WireGuard inside this link, w.relay: a tunnel straight
      // to its WireGuard port would take this node's own links with it, see vpn/controller.js)
      if (tun.psk && this.vpn && this.vpn.enabled && wgOk && w.relay) {
        tun.vpn = true;
        tun.vpnSince = Date.now();
        if (tun.steady) this._lineFor(tun.sid, tun, peer, tun.steady);
        else if (tun.pad) this._padFor(tun.sid, tun, peer, tun.pad === 'full' ? BUDGET.client : LIGHT.client);
        // local UDP endpoint for WireGuard; packets travel inside the encrypted (disguised) link
        tun.relay = dgram.createSocket('udp4');
        tun.relay.on('message', (pkt, rinfo) => {
          tun.wgPort = rinfo.port;
          if (pkt.length !== KEEPALIVE) {
            tun.lastData = Date.now();
            if (!tun.since) tun.since = tun.lastData;
          }
          this.stats.relayOut = (this.stats.relayOut || 0) + 1;
          if (tun.line) return void tun.line.put(pkt);
          if (tun.front && pkt.length !== KEEPALIVE) tun.front.saw(pkt.length);
          this.p2p.peers
            .get(tun.peerId)
            ?.sendBinary(Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(tun.sid, 'hex'), pkt]));
        });
        tun.relay.on('error', () => {});
        await new Promise((r) => {
          tun.relay.bind(0, '127.0.0.1', r);
        });
        this._at(tun); // (its circuit again: another may have been looked after meanwhile)
        const relayEndpoint = `127.0.0.1:${tun.relay.address().port}`;
        // Umbra's own links stay outside the tunnel (vpn/controller.js says why): every peer,
        // every link still being opened, then the nodes the engine names (seeds, webhosts it
        // may turn to next), as far as the list has room
        const opening = [...(this.p2p.pending || [])].map((x) => x.remoteHost);
        const keep = [
          ...this.p2p.peerList().map((x) => x.host),
          ...opening,
          ...(this.keepHosts ? this.keepHosts() : []),
        ].filter((h) => h && h !== tun.host);
        tun.use = {
          label: tun.exit ? `${tun.label} and ${tun.exit.address.slice(0, 12)}…` : tun.label,
          keys: tun.keys,
          host: tun.host,
          wgInfo: w,
          psk: tun.psk,
          relayEndpoint,
          keep,
          // (shown on the app's VPN page: the country is what the webhost itself states)
          about: {
            country: region,
            address: tun.exit ? tun.exit.address : tun.hostAddr,
            expires: tun.expires,
            entry: tun.exit
              ? {
                  label: tun.label,
                  address: tun.hostAddr,
                  country: peer.region || null,
                  exitIp: hostOf(tun.exit.endpoint), // (where it is a name it is not looked up: that would tell a DNS server)
                }
              : null,
            // (three hops: the one between; its country as it states it, where it does)
            middle: tun.middle ? { address: tun.middle.address, country: this.countryOf(tun.middle.address) || null } : null,
          },
        };
        if (this.tunnel !== tun && this.next !== tun) return void tun.relay.close(); // (over meanwhile)
        const from = this.next === tun ? this.tunnel : null;
        if (!(await this._take(tun, from))) return;
      }
      if (tun.keys && !tun.like && !tun.vpn && !tun.plain && this.vpn && this.vpn.enabled)
        this._refusal(tun, 'offer the VPN, but their VPN is not running');
      if (this.next === tun) this._end(tun); // (it cannot carry the VPN: no use as the next one)
      this.emit('event', {
        kind: 'tunnel-open',
        local: true,
        text: `You met webhost ${tun.label}${tun.exit ? `, which passes this tunnel on to webhost ${tun.exit.address.slice(0, 12)}…` : ''} - ${tun.vpn ? "this computer's traffic now goes through it (WireGuard + ML-KEM key); Umbra's own links stay outside" : 'VPN tunnel opened (ML-KEM-768)'}, session ${d.sid.slice(0, 8)}`,
      });
    } else if (t === 'tun-frame') {
      const s = this.hosting.get(d.sid);
      if (s && s.peerId === peer.id && this._openFrame(s.c2s, d.sid, d.box) && (!this.rate || this.rate.room('out'))) {
        const before = this.p2p.netOut;
        peer.send('tun-back', { sid: d.sid, box: this._seal(s.s2c, d.sid) });
        if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
        this.stats.hostedBytes += 2 * FRAME_SIZE;
      }
    } else if (t === 'tun-back') {
      const tun = this._mine(d.sid, peer);
      if (tun && this._openFrame(tun.s2c, d.sid, d.box)) tun.bytes += FRAME_SIZE;
    } else if (t === 'tun-close') {
      const s = this.hosting.get(d.sid);
      if (s && s.peerId === peer.id) this._closeHosted(d.sid, s);
    } else if (t === 'tun-receipt') {
      const r = d.receipt;
      const sess = r && (this.hosting.get(r.sid) || this.closedSids.get(r.sid));
      if (!sess || sess.peerId !== peer.id || sess.receipted || sess.exit) return;
      if (!this.receiptInfo || r.host !== this.wallet.address || !verifyReceipt(r, this.receiptInfo().chainId)) return;
      sess.receipted = true;
      this.stats.receiptsReceived++;
      this.emit('receipt', r);
    }
  }

  /** WireGuard packets arriving over the link. */
  _binary(peer, buf) {
    if (buf.length < 18 || buf[0] !== WG_RELAY) return;
    const sid = buf.subarray(1, 17).toString('hex');
    const pkt = buf.subarray(17);
    const t = this._mine(sid, peer);
    if (isCell(pkt)) {
      // (a cell of a steady line: what is in it goes the way it would have come by itself)
      const x = t || this.hosting.get(sid);
      if (!x || !x.line || (!t && x.peerId !== peer.id)) return;
      const inside = unpack(pkt);
      if (!inside.length) this._padIn(peer, buf);
      for (const one of inside) if (one[0] !== 0xfe) this._binary(peer, Buffer.concat([buf.subarray(0, 17), one]));
      return;
    }
    if (t && t.stream) {
      if (t.pipe) t.pipe.got(pkt);
      return;
    }
    if (t && t.like) {
      if (isDummy(pkt)) return void this._padIn(peer, buf); // (the webhost's padding is not the page)
      t.heard = true;
      t.since = 0;
      this._coverIn(peer, buf.length);
      this.stats.likeIn = (this.stats.likeIn || 0) + pkt.length;
      if (t.lane && t === t.lane.tunnel) t.lane.visitor.got(pkt.length);
      else if (t === this.decoy) this.decoyVisitor.got(pkt.length);
      return;
    }
    const past = t ? undefined : this.pastLike.get(sid);
    if (past !== undefined) this._coverIn(peer, buf.length);
    if (past) return;
    if (t && t.relay) {
      if (isDummy(pkt)) return void this._padIn(peer, buf);
      t.heard = true;
      t.since = 0;
      if (pkt.length !== KEEPALIVE) t.lastData = Date.now();
      // client: hand to local WireGuard
      if (t.wgPort) t.relay.send(pkt, t.wgPort, '127.0.0.1');
      this.stats.relayIn = (this.stats.relayIn || 0) + 1;
      return;
    }
    const back = this.hopBack.get(sid); // entry: from the exit, to the customer
    const c = back && this.hosting.get(back);
    if (c) {
      if (c.hop && c.hop.ok && c.hop.peerId === peer.id) {
        if (c.line) return void c.line.put(pkt);
        if (c.front) c.front.saw(pkt.length);
        this._passOn(c.peerId, back, pkt);
      }
      return;
    }
    const s = this.hosting.get(sid); // webhost: hand to our WireGuard server
    if (s && s.hop) {
      // entry: from the customer, to the exit
      if (s.peerId === peer.id && isDummy(pkt)) return void this._padIn(peer, buf);
      if (s.peerId === peer.id && s.hop.ok) this._passOn(s.hop.peerId, s.hop.sid, pkt);
      return;
    }
    if (s && s.pipe && s.peerId === peer.id) {
      if (pkt.length === 148 && pkt[0] === 1) return void s.pipe.hello(92, 2);
      return void s.pipe.got(pkt);
    }
    if (s && s.like && s.peerId === peer.id) {
      if (isDummy(pkt)) return void this._padIn(peer, buf); // (the wallet's padding asks for nothing)
      this._coverIn(peer, buf.length);
      if (s.site) s.site.asked(pkt.length);
      return;
    }
    if (!s && this.hops && this._isWebhost(peer.wallet)) {
      // An entry still passes on a tunnel that is over here (their link broke for a moment, and
      // only this side noticed): said, at most once a second, so that its customer gets another.
      const now = Date.now();
      if (now - (peer.hopNoAt || 0) >= 1000) {
        peer.hopNoAt = now;
        peer.send('hop-no', { sid });
      }
      return;
    }
    if (!s || s.peerId !== peer.id || !this.vpnServer || !this.vpnServer.up) return;
    if (isDummy(pkt)) return void this._padIn(peer, buf);
    // Under --rate-limit (network/bandwidth.js) a customer's packets are passed on only while
    // the limit has room for this node to send them, out to the internet or back to the
    // customer, and dropped otherwise: the customer's connections slow down to what the
    // limit leaves, as on any slow line.
    const rate = this.rate;
    if (!s.udp) {
      s.udp = dgram.createSocket('udp4');
      s.udp.on('message', (reply) => {
        if (rate) {
          rate.spent('in', reply.length); // (it came from the internet, passed on or not)
          if (!rate.mayForward()) return;
        }
        if (s.line) return void s.line.put(reply);
        if (s.front) s.front.saw(reply.length);
        const before = this.p2p.netOut;
        peer.sendBinary(Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(sid, 'hex'), reply]));
        if (rate) rate.usedOnLink(this.p2p.netOut - before);
      });
      s.udp.on('error', () => {});
      s.udp.bind(0, '127.0.0.1');
    }
    if (rate) {
      if (!rate.mayForward()) return;
      rate.used('out', pkt.length); // (out to the internet: on no link, so counted here)
    }
    s.udp.send(pkt, this.vpnServer.port, '127.0.0.1');
    this.stats.relayHosted = (this.stats.relayHosted || 0) + 1;
  }

  /** A steady line for one tunnel, on the link to this peer (network/steady.js). */
  _lineFor(sid, x, peer, mbit) {
    const head = Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(sid, 'hex')]);
    x.line = new Steady({
      mbit,
      alive: () =>
        !peer.closed && (this._laneTunnels().includes(x) || this.hosting.get(sid) === x),
      room: () => peer.queued < LINE_FULL && (!this.rate || this.rate.mayForward()),
      send: (cell, empty) => {
        const before = this.p2p.netOut;
        peer.sendBinary(Buffer.concat([head, cell]), empty);
        if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
        if (empty) this.stats.padOut = (this.stats.padOut || 0) + cell.length;
      },
    });
  }
  /** Dummy packets for one tunnel, on the link to this peer (network/front.js). */
  _padFor(sid, x, peer, budget) {
    const head = Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(sid, 'hex')]);
    x.front = new Front({
      budget,
      room: () => {
        const mine = this._laneTunnels().includes(x) || this.decoys.get(sid) === x;
        if (peer.closed || !(mine || this.hosting.get(sid) === x)) {
          x.front.stop();
          return false;
        }
        return peer.queued < MAX_QUEUED && !this.p2p.quiet && (!this.rate || this.rate.mayForward());
      },
      send: (pkt) => {
        const before = this.p2p.netOut;
        peer.sendBinary(Buffer.concat([head, pkt]), true);
        if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
        this.stats.padOut = (this.stats.padOut || 0) + pkt.length;
      },
    });
  }
  /** The packet just come in on this link is cover: it was counted as a tunnel's (its padding as cover already). */
  _coverIn(peer, n) {
    peer.coverIn += n;
    peer.tunnelIn = Math.max(0, peer.tunnelIn - peer.binIn);
    peer.binIn = 0;
  }
  _padIn(peer, buf) {
    this._coverIn(peer, buf.length);
    this.stats.padIn = (this.stats.padIn || 0) + buf.length - 17;
  }

  /** As an entry: one packet of a customer's tunnel on to the other side, as it is. */
  _passOn(peerId, sid, pkt) {
    const to = this.p2p.peers.get(peerId);
    if (!to || (this.rate && !this.rate.mayForward())) return;
    const before = this.p2p.netOut;
    to.sendBinary(Buffer.concat([Buffer.from([WG_RELAY]), Buffer.from(sid, 'hex'), pkt]));
    if (this.rate) this.rate.usedOnLink(this.p2p.netOut - before);
    this.stats.relayPassed = (this.stats.relayPassed || 0) + 1;
  }

  /** Share of time (since start) that the system VPN carried all traffic. */
  vpnShare() {
    const now = Date.now();
    const t0 = this.lanes[0].tunnel;
    const live = t0 && t0.vpn && t0.vpnSince ? now - t0.vpnSince : 0;
    const span = now - this.startedAt;
    return span > 0 ? (this.vpnMs + live) / span : 0;
  }

  snapshot() {
    const peers = this.p2p.peerList();
    const wh = this.getWebhosts();
    const t = this.tunnel;
    const me = { id: 'you', ip: 'this device', loads: this.stats.coverLoads, peers: peers.length, local: true };
    return {
      cover: [
        me,
        ...peers
          .filter((p) => !this._isWebhost(p.wallet))
          .map((p) => ({ id: 'peer-' + p.id.slice(4, 10), ip: p.host, loads: 0, peers: 0, local: false })),
      ],
      hosts: peers
        .filter((p) => this._isWebhost(p.wallet))
        .map((p) => ({
          id: 'peer-' + p.id.slice(4, 10),
          ip: p.host,
          address: p.wallet,
          endpoint: (wh.get(p.wallet) || {}).endpoint || '',
          peers: 0,
          encounters: 0,
        })),
      clients: [
        {
          id: 'client-you',
          coverId: 'you',
          local: true,
          sessions: this.sessions,
          bytes: 0,
          tunnel:
            t && t.ok
              ? {
                  hostId: t.label,
                  sessionId: t.sid.slice(0, 12),
                  remaining: Math.max(0, t.expires - Date.now()),
                  bytes: t.bytes,
                  vpn: t.vpn,
                }
              : null,
        },
      ],
      stats: { ...this.stats },
      vpn: this.vpn ? this.vpn.info() : null,
      vpnServer: this.vpnServer ? this.vpnServer.info() : null,
    };
  }
}

module.exports = { NetMesh, CAP_HOP, CAP_HOP3 };
