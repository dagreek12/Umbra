'use strict';
/**
 * Padding against traffic patterns in the VPN: light by default since 1.16.0, stronger on the VPN page
 * ("vpn on --pad"), none with "vpn on --no-pad".
 *
 * Whoever watches the line between a computer and its webhost sees no address and no name,
 * but does see when packets go which way, how many, and about how large they are. The start
 * of a page load is so typical of the page that programs trained on it can often tell which
 * of a known set of sites is being opened (website fingerprinting).
 *
 * This is FRONT (Gong and Wang, "Zero-delay Lightweight Defenses against Website
 * Fingerprinting", USENIX Security 2020): when a burst of traffic begins, each side picks a
 * random number of dummy packets, up to its budget, and random times for them from a Rayleigh
 * distribution whose width is random too, so that most fall into the first seconds and no two
 * loads of one page look alike. No real packet waits for anything. The client does it for
 * what it sends, its webhost for what it sends back; each needs nothing from the other.
 *
 * What it is worth: it makes such programs guess worse, not useless. Later attacks tell many
 * sites apart through padding of this kind, and nothing here hides that the VPN is in use,
 * how much is moved in all, or a long download. Hiding those takes delays or a constant rate,
 * which few would put up with. That is why it is a choice, with what it costs next to it.
 *
 * Ours: a burst begins after three quiet seconds, once six packets have gone out within one
 * (a program that says hello every few seconds is no page load); a dummy has the size of one
 * of the last real packets that way; and dummies never add up to more than the real traffic
 * plus a fixed allowance.
 */
const { randomInt } = require('crypto');

const CAP = 'front1';
const BUDGET = Object.freeze({ client: 400, host: 1000 }); // dummy packets at most, per burst
// Light padding (1.16.0, on unless switched off): a quarter as much, for everyone, and for the sessions that
// stand in for the VPN alike, so that padding no longer marks the few who chose it or which session is real
const LIGHT = Object.freeze({ client: 100, host: 250 });
const WIDTH = [1, 14]; // seconds
const QUIET_MS = 3000;
const BEGIN = 6;
const ALLOWANCE = 4 << 20; // bytes of dummies before they are measured against the real traffic
const DUMMY = 0xff; // the first byte of a WireGuard packet is 1 to 4
const SIZES = 64;
const MAX_QUEUED = 256 * 1024; // no dummies while this much waits on the link: a full line is no page start

const uniform = () => (randomInt(2 ** 47) + 0.5) / 2 ** 47;
/** Times in ms, soonest first: n of them, Rayleigh with a width drawn anew. */
function schedule(budget, rnd = uniform) {
  const n = 1 + Math.floor(rnd() * budget);
  const w = WIDTH[0] + rnd() * (WIDTH[1] - WIDTH[0]);
  return Array.from({ length: n }, () => 1000 * w * Math.sqrt(-2 * Math.log(rnd()))).sort((a, b) => a - b);
}
const isDummy = (pkt) => pkt.length > 0 && pkt[0] === DUMMY;

class Front {
  /** send(packet): put a dummy on the link; room(): whether there is room for one now */
  constructor({ budget, send, room = () => true, now = Date.now }) {
    Object.assign(this, { budget, send, room, now });
    this.sizes = [];
    this.at = 0;
    this.begun = []; // when the first packets of what may be a burst went out
    this.last = 0;
    this.plan = [];
    this.i = 0;
    this.t0 = 0;
    this.timer = null;
    this.real = 0;
    this.dummies = 0;
    this.sent = 0;
    this.bursts = 0;
  }
  /** A real packet of n bytes goes out this way. */
  saw(n) {
    const now = this.now();
    this.real += n;
    this.sizes[this.at++ % SIZES] = n;
    const quiet = now - this.last > QUIET_MS;
    this.last = now;
    if (quiet) this.begun = []; // (what is left of the padding before it gives way to this burst's)
    if (!this.begun) return; // (this burst has had its padding)
    this.begun.push(now);
    if (this.begun.length < BEGIN) return;
    if (now - this.begun[0] > 1000) return void this.begun.shift();
    this.begun = null;
    this.bursts++;
    this.plan = schedule(this.budget);
    this.i = 0;
    this.t0 = now;
    this._next();
  }
  _next() {
    clearTimeout(this.timer);
    if (this.i >= this.plan.length) {
      this.plan = [];
      this.i = 0;
      return;
    }
    this.timer = setTimeout(() => this._due(), Math.max(1, this.t0 + this.plan[this.i] - this.now()));
    this.timer.unref?.();
  }
  _due() {
    const now = this.now();
    while (this.i < this.plan.length && this.t0 + this.plan[this.i] <= now) {
      this.i++;
      const n = this.sizes[randomInt(this.sizes.length)];
      if (this.dummies + n > this.real + ALLOWANCE || !this.room()) continue;
      const pkt = Buffer.alloc(n);
      pkt[0] = DUMMY;
      this.dummies += n;
      this.sent++;
      this.send(pkt);
    }
    this._next();
  }
  stop() {
    clearTimeout(this.timer);
    this.timer = null;
    this.plan = [];
  }
}

module.exports = { Front, schedule, isDummy, CAP, BUDGET, MAX_QUEUED, ALLOWANCE, LIGHT };
