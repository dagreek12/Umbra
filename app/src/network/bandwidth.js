'use strict';
/**
 * A daily bandwidth limit for a server (--daily-limit <GB>): what the node sends and
 * receives on its peer links, tunnels included, plus its decoy website visits, counted per
 * UTC day. The count is kept in the data folder, so a restart doesn't reset it.
 *
 * What gives way, in order:
 *   - from 85% of the day's limit: the optional traffic, i.e. decoy website visits and the
 *     padding and chaff on its links (cover traffic);
 *   - at 100%: new customer tunnels (and with them the system-wide VPN) are refused;
 *     tunnels already open run out, within a minute.
 * Blocks, votes and transactions are never held back: a validator over its limit keeps
 * signing and is never jailed for it. So the limit is a target the node steers by, not a
 * hard cap: on a busy chain the network's own traffic can take it a little over.
 * All of it comes back at midnight UTC.
 */
const fs = require('fs');

const SOFT = 0.85;

const dayOf = (t) => new Date(t).toISOString().slice(0, 10);

class DailyBudget {
  /** limitBytes: the day's limit; file: where the count is kept (JSON) */
  constructor(limitBytes, file, now = Date.now()) {
    this.limit = limitBytes;
    this.file = file;
    this.day = dayOf(now);
    this.used = 0;
    try {
      const j = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (j && j.day === this.day && Number.isFinite(j.used) && j.used >= 0) this.used = j.used;
    } catch (_) {
      /* first day */
    }
    this.level = this._level();
  }

  /** 'ok', 'soft' (optional traffic off) or 'over' (no new tunnels). */
  _level() {
    if (this.used >= this.limit) return 'over';
    if (this.used >= this.limit * SOFT) return 'soft';
    return 'ok';
  }

  /** Count n more bytes; returns the level, and whether it changed (a new day included). */
  add(n, now = Date.now()) {
    const d = dayOf(now);
    if (d !== this.day) {
      this.day = d;
      this.used = 0;
    }
    if (Number.isFinite(n) && n > 0) this.used += n;
    const was = this.level;
    this.level = this._level();
    return { level: this.level, changed: was !== this.level };
  }

  save() {
    try {
      fs.writeFileSync(this.file + '.tmp', JSON.stringify({ day: this.day, used: Math.round(this.used) }));
      fs.renameSync(this.file + '.tmp', this.file);
    } catch (_) {
      /* the next save */
    }
  }

  status() {
    return {
      day: this.day,
      usedGB: +(this.used / 1e9).toFixed(3),
      limitGB: +(this.limit / 1e9).toFixed(3),
      level: this.level,
    };
  }
}

/**
 * A constant limit for a server (--rate-limit <Mbit/s>): how fast the node sends and how fast
 * it receives. Counted like the daily limit (its peer links, tunnels included, and its decoy
 * website visits), and also what the VPN customers of a webhost send to the internet and get
 * from it through that webhost, which the daily limit leaves out.
 *
 * Blocks, votes and transactions are never held back and never dropped: a validator held
 * back would be jailed. So the limit works on the node's optional traffic alone, which is
 * given what the rest leaves. For each direction the node keeps two numbers:
 *
 *   owed    what had to go (the chain's own traffic) and has not been made up for yet;
 *   level   what optional traffic may use at this moment. It fills at the limit's rate, less
 *           the part that pays off what is owed, and holds one second of the limit at most.
 *
 * The part that pays grows with what is owed: owed / (60 s x limit) of the limit's rate, all
 * of it from a minute's worth on. A steady stream of blocks and votes of c Mbit/s therefore
 * leaves optional traffic (limit - c) Mbit/s, and the node's traffic adds up to the limit. A
 * burst (a validator's proposal goes to every peer at once: megabytes) is made up for over
 * the next minutes by optional traffic running a little slower, not by stopping it. So the
 * limit holds on average over a minute or two, not second by second. Only when the chain's
 * own traffic is at or above the limit does optional traffic stop, and then the limit is a
 * target the node steers by and not a hard cap. No more than 90 seconds' worth is ever
 * owed, so optional traffic is back within a minute after such a time is over.
 *
 * Optional traffic asks first. While the level for sending is used up
 *   - customers' VPN packets are not passed on, neither out to the internet nor back to the
 *     customer (either way it is this node that sends them), so their connections slow down
 *     to what the limit leaves, as they would on any slow line. What reaches the node it
 *     cannot refuse; a sender slows down because its packets are dropped;
 *   - no chaff is sent and tunnels carry no filler frames;
 *   - and when it has stayed (nearly) used up for ten seconds, because customers use all
 *     the limit leaves or the chain's own traffic leaves nothing, new customer tunnels are
 *     refused, as at the daily limit. The ten seconds start again only when there has been
 *     room for a whole second: the level a quarter full every time the node looked. A node
 *     that was busy for a moment (a slow machine checking a block's signatures) finds its
 *     level filled up meanwhile and sees it emptied at once by what waited; that is not room.
 * While the level for receiving is used up, no decoy website is visited.
 *
 * (A token bucket for the optional traffic, as the rate limits of routers and of Tor relays
 * are made; what it is filled with is steered by what is owed, in proportion.)
 */
const RATE_HOLDS_S = 1; // optional traffic may save up this many seconds of the limit
const RATE_PAY_S = 60; // owed this many seconds of the limit, all of the limit's rate pays it off
const RATE_OWED_S = 90; // never more than this many seconds of the limit are owed
const STARVED_MS = 10_000;
const ROOM_MS = 1000; // room has to last this long before the ten seconds start again
const DIRS = ['in', 'out'];

class RateBudget {
  constructor(mbit, now = Date.now()) {
    this.mbit = mbit;
    this.rate = mbit * 125_000; // bytes a second
    this.cap = this.rate * RATE_HOLDS_S;
    this.paySeconds = RATE_PAY_S;
    this.owedMax = this.rate * RATE_OWED_S;
    this.owed = { in: 0, out: 0 };
    this.level = { in: this.cap, out: this.cap };
    this.at = now;
    this.freeAt = now; // the last moment there was room for sending (see roomAt)
    // since when the level for sending has been a quarter full at every look (null: it is not)
    this.roomAt = now;
    this.onLink = 0; // optional bytes sent on peer links since the engine last counted the links
    this.total = { in: 0, out: 0 };
    this.mark = { at: now, in: 0, out: 0 }; // for the rates of the last seconds
    this.was = { in: 0, out: 0 };
    this.dropped = 0; // VPN packets not passed on
    this.held = 0; // times optional traffic of another kind was told to wait
  }

  /** The part (0 to 1) of the limit's rate that pays off what is owed in a direction. */
  _paying(dir) {
    return Math.min(1, this.owed[dir] / (this.paySeconds * this.rate));
  }

  _fill(now) {
    const dt = (now - this.at) / 1000;
    if (dt > 0) {
      this.at = now;
      // (worked out exactly for any length of time, so that it does not matter how often
      // the node looks: first, while more than paySeconds' worth is owed, all of the limit's
      // rate pays; from there what is owed falls off with a time constant of paySeconds)
      const full = this.paySeconds * this.rate;
      for (const dir of DIRS) {
        let owed = this.owed[dir];
        let left = dt;
        let free = 0;
        if (owed > full) {
          const all = Math.min(left, (owed - full) / this.rate);
          owed -= this.rate * all;
          left -= all;
        }
        if (left > 0) {
          const after = owed * Math.exp(-left / this.paySeconds);
          free = this.rate * left - (owed - after);
          owed = after < 1 ? 0 : after;
        }
        this.owed[dir] = owed;
        this.level[dir] = Math.min(this.cap, this.level[dir] + free);
      }
    }
    if (this.level.out < this.cap / 4) this.roomAt = null;
    else if (this.roomAt === null) this.roomAt = now;
    if (this.roomAt !== null && now - this.roomAt >= ROOM_MS) this.freeAt = now;
    if (now - this.mark.at >= 5000) {
      const sec = (now - this.mark.at) / 1000;
      this.was = { in: (this.total.in - this.mark.in) / sec, out: (this.total.out - this.mark.out) / sec };
      this.mark = { at: now, in: this.total.in, out: this.total.out };
    }
  }

  /** Bytes that had to go: sent ('out') or received ('in') and not optional. Never refused. */
  spent(dir, bytes, now = Date.now()) {
    if (!(bytes > 0)) return;
    this._fill(now);
    this.owed[dir] = Math.min(this.owedMax, this.owed[dir] + bytes);
    this.total[dir] += bytes;
  }

  /** Bytes of optional traffic that went: out of what optional traffic may use. */
  used(dir, bytes, now = Date.now()) {
    if (!(bytes > 0)) return;
    this._fill(now);
    this.level[dir] = Math.max(-this.owedMax, this.level[dir] - bytes);
    this.total[dir] += bytes;
  }

  /**
   * Optional bytes just sent on a peer link (a customer's packet, filler in a tunnel). The
   * engine's count of the links has them too: takeOnLink tells it how many were these.
   */
  usedOnLink(bytes, now = Date.now()) {
    if (!(bytes > 0)) return;
    this.used('out', bytes, now);
    this.onLink += bytes;
  }

  takeOnLink() {
    const n = this.onLink;
    this.onLink = 0;
    return n;
  }

  /** May optional traffic go now? dir: 'in', 'out', or both when left out. */
  room(dir, now = Date.now()) {
    this._fill(now);
    const yes = dir ? this.level[dir] > 0 : this.level.in > 0 && this.level.out > 0;
    if (!yes) this.held++;
    return yes;
  }

  /**
   * May a customer's VPN packet be passed on now? It is this node that sends it, out to the
   * internet or back over the customer's link, so it needs room for sending. Without room
   * it is dropped, and counted. (The caller takes its bytes out: used, usedOnLink.)
   */
  mayForward(now = Date.now()) {
    this._fill(now);
    if (this.level.out > 0) return true;
    this.dropped++;
    return false;
  }

  /** Nothing to speak of has been left for sending for ten seconds: a new tunnel would get nothing. */
  starved(now = Date.now()) {
    this._fill(now);
    return now - this.freeAt >= STARVED_MS;
  }

  status(now = Date.now()) {
    this._fill(now);
    const mbit = (bytesPerSecond) => +((bytesPerSecond * 8) / 1e6).toFixed(2);
    return {
      limitMbit: this.mbit,
      inMbit: mbit(this.was.in),
      outMbit: mbit(this.was.out),
      // what tunnels and cover traffic may send at the moment (the rest makes up for blocks and votes)
      leftMbit: +(this.mbit * (1 - this._paying('out'))).toFixed(2),
      room: this.level.out > 0,
      starved: now - this.freeAt >= STARVED_MS,
      dropped: this.dropped,
    };
  }
}

module.exports = { DailyBudget, RateBudget, SOFT };
