'use strict';
/**
 * A steady line for the VPN (optional; VPN page, "vpn on --steady 1"; 1.15.0).
 *
 * Whoever watches the line between a computer and its first webhost sees neither names nor
 * addresses, but when something is moved and how much. Padding (front.js) blurs that. This takes
 * it away: while the VPN is on, both ends send cells of one size at fixed moments, all the time,
 * whether there is anything to send or not. A page, a film and an empty room look the same.
 *
 * A cell is a marker, then packets one after another (two bytes of length, the packet), then
 * zeros; small packets share a cell. The moments come from the clock alone. What does not fit in
 * a second's worth of cells is dropped, which the connections inside take for a slow line, and
 * the line can never be faster than it is set to.
 *
 * What it does not hide: that the VPN is on, and what the first webhost sends on to the second.
 * Where the network itself is too slow for the rate, cells are left out, and that shows the
 * network's state, not the user's.
 */
const MARK = 0xfe; // the first byte of a WireGuard packet is 1 to 4, of a dummy (front.js) 0xff
const CAP = 'steady1';
const CELL = 1500;
const RATES = [1, 2, 5]; // Mbit/s each way
const TICK_MS = 20;
const MAX_QUEUED = 256 * 1024; // on the link: its network does not keep up
const BEHIND = 25; // ticks: after a sleep the line goes on from now and does not catch up

const isCell = (pkt) => pkt.length === CELL && pkt[0] === MARK;

/** The packets in a cell. */
function unpack(cell) {
  const out = [];
  for (let i = 1; i + 2 <= cell.length; ) {
    const n = cell.readUInt16BE(i);
    if (!n || i + 2 + n > cell.length) break;
    out.push(cell.subarray(i + 2, i + 2 + n));
    i += 2 + n;
  }
  return out;
}

class Steady {
  /** send(cell, empty): put it on the link; room(): false while the link is full; alive(): false once the tunnel is over */
  constructor({ mbit, send, room = () => true, alive = () => true, now = () => performance.now() }) {
    Object.assign(this, { mbit, send, room, alive, now });
    this.perMs = (mbit * 1e6) / 8 / CELL / 1000;
    this.queue = [];
    this.bytes = 0;
    this.most = (mbit * 1e6) / 8;
    this.t0 = now();
    this.done = 0; // moments that have passed since t0
    this.sent = 0;
    this.dropped = 0;
    this.timer = setInterval(() => this._due(), TICK_MS);
    this.timer.unref?.();
  }
  put(pkt) {
    if (pkt.length > CELL - 3 || this.bytes + pkt.length > this.most) return void this.dropped++;
    this.queue.push(Buffer.from(pkt));
    this.bytes += pkt.length;
  }
  _cell() {
    const cell = Buffer.alloc(CELL);
    cell[0] = MARK;
    let i = 1;
    while (this.queue.length && i + 2 + this.queue[0].length <= CELL) {
      const p = this.queue.shift();
      this.bytes -= p.length;
      cell.writeUInt16BE(p.length, i);
      p.copy(cell, i + 2);
      i += 2 + p.length;
    }
    return [cell, i === 1];
  }
  _due() {
    if (!this.alive()) return void this.stop();
    const at = Math.floor((this.now() - this.t0) * this.perMs);
    if (at - this.done > BEHIND * TICK_MS * this.perMs) this.done = at - 1;
    for (; this.done < at; this.done++) {
      if (!this.room()) continue;
      this.sent++;
      this.send(...this._cell());
    }
  }
  stop() {
    clearInterval(this.timer);
    this.queue = [];
    this.bytes = 0;
  }
}

module.exports = { Steady, unpack, isCell, CAP, CELL, RATES, MAX_QUEUED };
