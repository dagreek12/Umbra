'use strict';
/**
 * Stand-in VPN sessions: what a wallet's line looks like when its VPN is off.
 *
 * Whoever watches the line between a computer and its webhost cannot read it, but sees how
 * much moves and for how long. Until 1.13.0 a tunnel without the VPN lasted 15 to 45 seconds
 * and carried a few kilobytes, and one with it lasted minutes and carried everything: the
 * two were easily told apart. Now every wallet, whenever its VPN is off, keeps a tunnel open
 * exactly as the VPN does (2 to 6 minutes, the next one opened before it ends, one hop or
 * two at random) and moves in it what a person reading web pages moves. There is no switch
 * for it: one that some turn off would mark the others. It gives way to three things only: the
 * VPN itself, which takes its place; a data limit its user set; and webhosts that do not know
 * it yet (older than 1.13.0) or have no room.
 *
 * What goes in it is packets of WireGuard's sizes and outer form, filled with random bytes.
 * The webhost at the far end answers a request with as much as a web page's parts have.
 * Nothing is fetched from anywhere: it leaves the tunnel at neither end.
 *
 *   Visitor  the wallet's side: sittings of a few pages, requests, acknowledgements, and the
 *            small talk of programs in the background
 *   Site     the webhost's side: answers by the size of what it is sent
 *
 * Who can tell: the webhost at the end of the tunnel knows (it answers). On two hops the first
 * one does not: the word is in the sealed part, and both sides look the same to it. What it does
 * not do: a film or a large download still stands out against reading, and with the VPN on, this
 * computer's direct connections to websites are missing from its line, which nothing in here
 * can put back.
 */
const nodeCrypto = require('crypto');
const { random } = require('../core/rand');

const CAP = 'like1';
const FULL = 1452; // a full WireGuard packet of a tunnel with an MTU of 1420
const HELLO = 148;
const HELLO_BACK = 92;
const KEEP = 32;
const ACK = 96;
const SMALL = 224; // a program in the background asks for a little
const ASK_MIN = 300; // from here on a packet is a request for a part of a page

// reading: some 15 pages an hour, in sittings of four on average
const PAGES = 4;
const WITHIN_MS = 45_000;
const BETWEEN_MS = 13 * 60_000;
const PARTS = 22; // requests for one page, on average
const BACKGROUND_MS = 40_000;
const KEEPALIVE_MS = 25_000;

// answers: parts of a page, log-normal (median 18 KB, mean about 45 KB)
const PART_MEDIAN = 18_000;
const PART_SIGMA = 1.35;
const PART_MAX = 3 << 20;
const PER_MINUTE = 24 << 20; // bytes a webhost sends into one such tunnel in a minute, at most
const QUEUE_MAX = 8 << 20;

const exp = (mean) => -mean * Math.log(1 - random());
const normal = () => Math.sqrt(-2 * Math.log(1 - random())) * Math.cos(2 * Math.PI * random());
/** WireGuard pads what it carries to 16 bytes, up to the full packet. */
const round = (n) => Math.min(FULL, 32 + Math.ceil(Math.max(0, n - 32) / 16) * 16);

/** Packets as they look from outside: a type, a receiver, a counter, and what cannot be read. */
class Shape {
  constructor() {
    this.to = nodeCrypto.randomBytes(4);
    this.n = 0;
  }
  packet(size, type = 4) {
    const b = nodeCrypto.randomBytes(size);
    b.writeUInt32LE(type, 0);
    if (type !== 4) return b;
    this.to.copy(b, 4);
    b.writeBigUInt64LE(BigInt(this.n++), 8);
    return b;
  }
}

class Visitor {
  /** send(packet, wantsAnswer): into the tunnel that is open now, if one is */
  constructor({ send, pace = 1 }) {
    this.send = send;
    this.pace = pace; // (tests live faster)
    this.shape = new Shape();
    this.timers = new Set();
    this.on = false;
    this.unacked = 0;
    this.pages = 0;
  }
  _in(ms, fn) {
    const t = setTimeout(() => {
      this.timers.delete(t);
      if (this.on) fn();
    }, ms / this.pace);
    t.unref?.();
    this.timers.add(t);
  }
  /** A tunnel is open: said hello to in WireGuard's way, and the reading goes on (or begins). */
  opened() {
    this.shape = new Shape();
    this.unacked = 0;
    this.send(this.shape.packet(HELLO, 1), true);
    if (this.on) return;
    this.on = true;
    this.left = Math.floor(exp(PAGES)); // (somewhere in a sitting, or before the next one)
    this._in(random() < 0.5 ? exp(5000) : exp(BETWEEN_MS / 2), () => this._page());
    this._in(exp(BACKGROUND_MS), () => this._background());
    this._in(KEEPALIVE_MS, () => this._keep());
  }
  stop() {
    this.on = false;
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
  }
  _page() {
    this.pages++;
    const ask = () => this.send(this.shape.packet(round(ASK_MIN + 40 + random() * 420)), true);
    ask();
    const parts = Math.min(120, Math.floor(exp(PARTS)));
    for (let i = 0; i < parts; i++) this._in(180 + exp(700), ask);
    if (this.left-- > 0) this._in(4000 + exp(WITHIN_MS), () => this._page());
    else {
      this.left = Math.floor(exp(PAGES));
      this._in(60_000 + exp(BETWEEN_MS), () => this._page());
    }
  }
  _background() {
    this.send(this.shape.packet(SMALL), true);
    this._in(exp(BACKGROUND_MS), () => this._background());
  }
  _keep() {
    this.send(this.shape.packet(KEEP), false);
    this._in(KEEPALIVE_MS, () => this._keep());
  }
  /** Something came back: every second packet is acknowledged, as TCP does. */
  got(n) {
    if (!this.on || n <= HELLO_BACK) return;
    if (++this.unacked < 2) return;
    this.unacked = 0;
    this.send(this.shape.packet(ACK), false);
  }
}

class Site {
  /** send(packet): back into the tunnel; room(): whether there is room for one now */
  constructor({ send, room = () => true, now = Date.now }) {
    Object.assign(this, { send, room, now });
    this.shape = new Shape();
    this.queue = 0;
    this.minute = 0;
    this.spent = 0;
    this.burst = 10;
    this.last = 0;
    this.timer = null;
    this.waits = new Set();
  }
  asked(n) {
    if (n === HELLO) return void this.send(this.shape.packet(HELLO_BACK, 2));
    if (n < SMALL) return;
    const size =
      n < ASK_MIN ? 300 + random() * 5000 : Math.min(PART_MAX, 200 + PART_MEDIAN * Math.exp(PART_SIGMA * normal()));
    const now = this.now();
    if (now - this.minute > 60_000) {
      this.minute = now;
      this.spent = 0;
    }
    if (this.spent + size > PER_MINUTE || this.queue + size > QUEUE_MAX || this.waits.size > 256) return;
    this.spent += size;
    const t = setTimeout(
      () => {
        this.waits.delete(t);
        this.queue += size;
        if (!this.timer) this._go();
      },
      15 + exp(60),
    );
    t.unref?.();
    this.waits.add(t);
  }
  /** As a server sends: ten packets, then twice as many each time round, up to a fast line's worth. */
  _go() {
    this.timer = null;
    const now = this.now();
    if (now - this.last > 1000) this.burst = 10;
    this.last = now;
    for (let i = 0; i < this.burst && this.queue > 0; i++) {
      const n = Math.min(FULL, round(32 + this.queue));
      this.queue = Math.max(0, this.queue - (FULL - 32));
      if (this.room()) this.send(this.shape.packet(n));
    }
    this.burst = Math.min(64, this.burst * 2);
    if (this.queue <= 0) return;
    this.timer = setTimeout(() => this._go(), 30);
    this.timer.unref?.();
  }
  stop() {
    clearTimeout(this.timer);
    for (const t of this.waits) clearTimeout(t);
    this.waits.clear();
    this.timer = null;
    this.queue = 0;
  }
}

module.exports = { Visitor, Site, Shape, CAP, FULL, HELLO, ASK_MIN, PER_MINUTE };
