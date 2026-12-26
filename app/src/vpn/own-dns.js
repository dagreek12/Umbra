'use strict';
/**
 * The engines' part of this app's own DNS server (vpn/dns.js): made for the VPN controller,
 * and its settings. The same for the full node and the light wallet.
 *
 *   network.json  "vpnOwnDns": false     DNS goes through the tunnel as before 1.13.0
 *                 "splitDns"             "prefer" (default), "require" or "off": ask through two webhosts
 *                 "blockAds": false      look up ad servers and trackers too (refused by default)
 *                 "dnsServer"            the server asked over HTTPS (1.1.1.1)
 *   <folder>/dns-blocklist.txt           more names to refuse
 * What is chosen in the app is kept with the wallet's records and comes before network.json.
 */
const path = require('path');
const net = require('net');
const { LocalDns, MODES } = require('./dns');
const { ownList } = require('./trackers');

const LIST = 'dns-blocklist.txt';

const methods = {
  _localNames(n) {
    if (n.vpnOwnDns === false) return null;
    if (n.splitDns !== undefined && !MODES.includes(n.splitDns))
      throw new Error('"splitDns" in network.json is "prefer", "require" or "off"');
    if (n.dnsServer !== undefined && !net.isIPv4(n.dnsServer))
      throw new Error('"dnsServer" in network.json is the IPv4 address of a DNS server that answers over HTTPS');
    const saved = (this.meta && this.meta.vpnDns) || {};
    return new LocalDns({
      split: (q, ms) => this._splitName(q, ms),
      viaTunnel: (ip) => this.vpn.inside(ip),
      server: n.dnsServer || undefined,
      mode: MODES.includes(saved.mode) ? saved.mode : n.splitDns || 'prefer',
      block: typeof saved.block === 'boolean' ? saved.block : n.blockAds !== false,
      own: ownList(path.join(this.dir, LIST)),
      ...(this.opts.dnsOptions || {}),
    });
  },
  _splitName(q, timeoutMs) {
    const m = this.mesh;
    if (!this.asker || !m) return null;
    // (never by the webhosts that carry this computer's traffic, now or in a moment)
    const not = [];
    for (const t of [m.tunnel, m.next, m.prev]) if (t) not.push(t.hostAddr, ...(t.exit ? [t.exit.address] : []));
    return this.asker.askDns(q, { not: not.filter(Boolean), timeoutMs });
  },
  /** The VPN page's switches: { mode, block }, either may be left out. They hold from the next question on. */
  setVpnDns({ mode, block } = {}) {
    if (!this.running) throw new Error('wallet locked');
    const names = this.vpn && this.vpn.names;
    if (!names) throw new Error('network.json switches this app\'s own DNS off ("vpnOwnDns": false)');
    if (mode !== undefined) names.setMode(mode);
    if (block !== undefined) names.setBlock(!!block, ownList(path.join(this.dir, LIST)));
    names.forget();
    this.meta.vpnDns = { mode: names.mode, block: names.block };
    this._wtSaveMeta();
    return names.info();
  },
};

const addOwnDns = (Cls) => Object.assign(Cls.prototype, methods);

module.exports = { addOwnDns, LIST };
