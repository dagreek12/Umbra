'use strict';
/**
 * IPv4 lookups that remember their answers.
 *
 * With the VPN kill switch on, DNS is unreachable between tunnels, but the wallet
 * still has to reconnect to wss://some-site/... entrances to find the next tunnel.
 * When a fresh lookup fails, the last good answer for that name is used.
 * IPv4 only: the VPN keeps Umbra's own links outside the tunnel by IPv4 address, and
 * all IPv6 goes into the tunnel, so an IPv6 link to a webhost would loop.
 */
const dns = require('dns');
const net = require('net');

const cache = new Map(); // hostname -> address
const MAX = 1000;

function lookup(hostname, options, cb) {
  if (typeof options === 'function') {
    cb = options;
    options = {};
  }
  const all = !!(options && typeof options === 'object' && options.all);
  const reply = (err, address) => (all ? cb(err, err ? undefined : [{ address, family: 4 }]) : cb(err, address, 4));
  if (net.isIPv4(hostname)) return process.nextTick(reply, null, hostname);
  dns.lookup(hostname, { family: 4 }, (err, address) => {
    if (!err) {
      cache.delete(hostname);
      cache.set(hostname, address);
      if (cache.size > MAX) cache.delete(cache.keys().next().value);
      return reply(null, address);
    }
    const old = cache.get(hostname);
    return old ? reply(null, old) : reply(err);
  });
}

/** The IPv4 address of a host without asking anyone: the address itself, or the last answer for that name (null: none yet). */
const known = (host) => (net.isIPv4(host) ? host : cache.get(host) || null);

/** An address from an earlier run, for when DNS cannot be reached (src/app/always-on.js). */
const remember = (host, ip) => {
  if (!net.isIPv4(host) && net.isIPv4(ip) && !cache.has(host)) cache.set(host, ip);
};

/**
 * A lookup that gives this one address whatever the name: for a link that must go to exactly
 * the address that was looked at before it was opened (a name can have several).
 */
const fixed = (ip) => (hostname, options, cb) => {
  if (typeof options === 'function') cb = options;
  const all = !!(options && typeof options === 'object' && options.all);
  process.nextTick(() => (all ? cb(null, [{ address: ip, family: 4 }]) : cb(null, ip, 4)));
};

/** Promise form: hostname or IPv4 -> IPv4. */
const resolve4 = (host) =>
  new Promise((resolve, reject) => {
    lookup(host, {}, (e, a) => (e ? reject(e) : resolve(a)));
  });

/** Host part of "host:port", "wss://host/path" or a bare host. */
function hostOf(addr) {
  if (typeof addr !== 'string' || !addr) return null;
  if (/^wss?:\/\//.test(addr)) {
    try {
      return new URL(addr).hostname;
    } catch (_) {
      return null;
    }
  }
  return addr.split(/:(?=\d+$)/)[0] || null;
}

/** Port part of "host:port" or of a ws(s):// entrance (443 or 80 when it names none); 0: none. */
function portOf(addr) {
  if (typeof addr !== 'string' || !addr) return 0;
  if (/^wss?:\/\//.test(addr)) {
    try {
      const u = new URL(addr);
      return +u.port || (u.protocol === 'wss:' ? 443 : 80);
    } catch (_) {
      return 0;
    }
  }
  const m = /:(\d{1,5})$/.exec(addr);
  const port = m ? +m[1] : 0;
  return port > 0 && port < 65536 ? port : 0;
}

module.exports = { lookup, resolve4, hostOf, portOf, known, remember, fixed };
