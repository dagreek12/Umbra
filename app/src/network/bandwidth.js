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

module.exports = { DailyBudget, SOFT };
