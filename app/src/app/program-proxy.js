'use strict';
/**
 * A proxy on this computer for single programs (VPN page): a program whose own settings name it
 * (SOCKS5, 127.0.0.1) goes through two webhosts, on a route of its own, and the rest of the
 * computer as before. Any program of this computer can use it, as with any local proxy.
 */
const fs = require('fs');
const { VpnGate } = require('./vpn-gate');

const PORT = 17891;

class ProgramProxy {
  /** route(): a new route of its own (src/app/own-route.js). */
  constructor({ file, route, port = PORT }) {
    Object.assign(this, { file, route, want: port });
    this.gate = null;
    this.on = false;
    try {
      this.on = JSON.parse(fs.readFileSync(file, 'utf8')).on === true;
    } catch (_) {
      /* never used */
    }
  }
  view() {
    const r = this.gate && this.gate.route;
    return { on: this.on, port: this.gate ? this.gate.port : null, region: (r && r.region) || null };
  }
  /** The wallet is open. */
  async start() {
    if (!this.on || this.gate) return;
    const gate = new VpnGate({
      inside: () => false,
      state: () => ({ enabled: false, state: 'off' }),
      route: this.route(),
    });
    await gate.start(this.want);
    this.gate = gate;
  }
  stop() {
    if (this.gate) this.gate.stop();
    this.gate = null;
  }
  async change({ on }) {
    this.on = !!on;
    fs.writeFileSync(this.file, JSON.stringify({ on: this.on }), { mode: 0o600 });
    if (this.on) await this.start();
    else this.stop();
    return this.view();
  }
}

module.exports = { ProgramProxy, PORT };
