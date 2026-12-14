'use strict';
/**
 * WireGuard pieces for the system-wide VPN.
 *
 * WireGuard itself uses X25519, which a quantum computer could break later. Every
 * Umbra tunnel therefore also sets WireGuard's pre-shared key from the ML-KEM-768
 * secret agreed during the chance encounter (the approach Rosenpass uses). An
 * attacker would have to break both to read the traffic.
 */
const nodeCrypto = require('crypto');
const C = require('../core/crypto');

const KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/;
const b64urlToB64 = (s) => s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);

/** A WireGuard keypair as base64 strings (raw 32-byte X25519 keys). */
function genKeypair() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('x25519');
  const jwk = privateKey.export({ format: 'jwk' });
  return { privateKey: b64urlToB64(jwk.d), publicKey: b64urlToB64(publicKey.export({ format: 'jwk' }).x) };
}

/** Pre-shared key both ends derive from the tunnel's ML-KEM shared secret. */
function pskFrom(sharedSecret, salt, sid) {
  return Buffer.from(C.provider().hkdf(sharedSecret, salt, 'umbra/wg-psk/' + sid, 32)).toString('base64');
}

const isKey = (k) => typeof k === 'string' && KEY_RE.test(k);
const isIPv4 = (s) =>
  typeof s === 'string' &&
  /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(s) &&
  s.split('.').every((x) => +x <= 255);
const isCidr4 = (s) =>
  typeof s === 'string' && /^[\d.]+\/\d{1,2}$/.test(s) && isIPv4(s.split('/')[0]) && +s.split('/')[1] <= 32;
const isHostPort = (s) =>
  typeof s === 'string' && /^[A-Za-z0-9.\-]{1,253}:\d{1,5}$/.test(s) && +s.split(':').pop() <= 65535;

/**
 * Routes for "everything except this one IPv4 address": 32 CIDRs covering 0.0.0.0/0
 * minus host/32, plus all of IPv6. Needed when WireGuard runs through the disguised
 * link: the link's own connection to the webhost must stay outside the tunnel.
 */
function allowedExcluding(host) {
  return allowedExcludingAll([host]);
}

/**
 * AllowedIPs covering every IPv4 address except the given ones (plus all of IPv6).
 * Used to keep the wallet's own links to Umbra nodes outside the tunnel: the link
 * that carries the tunnel, and the links it needs to reach the next webhost.
 */
const MAX_EXCLUDED = 12;
function allowedExcludingAll(hosts) {
  const ips = [...new Set((hosts || []).filter(isIPv4))]
    .slice(0, MAX_EXCLUDED)
    .map((h) => h.split('.').reduce((n, o) => ((n << 8) >>> 0) + +o, 0) >>> 0)
    .sort((x, y) => x - y);
  // (nothing to leave out: still two halves and not 0.0.0.0/0, which wg-quick routes in a
  // different way; changing between the two ways means taking the interface down and up)
  if (!ips.length) return ['0.0.0.0/1', '128.0.0.0/1', '::/0'];
  const out = [];
  const fmt = (n, len) => `${[24, 16, 8, 0].map((sh) => (n >>> sh) & 255).join('.')}/${len}`;
  const walk = (base, len, list) => {
    if (!list.length) return out.push(fmt(base, len));
    if (len === 32) return undefined; // an excluded address
    const half = 2 ** (31 - len);
    const mid = (base + half) >>> 0;
    walk(
      base,
      len + 1,
      list.filter((ip) => ip < mid),
    );
    walk(
      mid,
      len + 1,
      list.filter((ip) => ip >= mid),
    );
    return undefined;
  };
  walk(0, 0, ips);
  out.push('::/0');
  return out;
}

/** Hands out 10.77.x.y/32 addresses to clients from a /16. */
class AddressPool {
  constructor(base = '10.77') {
    this.base = base;
    this.used = new Set();
    this.next = 2;
  }
  take() {
    for (let i = 0; i < 65000; i++) {
      const n = this.next;
      this.next = this.next >= 65000 ? 2 : this.next + 1;
      if (!this.used.has(n)) {
        this.used.add(n);
        return `${this.base}.${Math.floor(n / 256)}.${n % 256}`;
      }
    }
    throw new Error('address pool exhausted');
  }
  release(ip) {
    const p = ip.split('.');
    this.used.delete(+p[2] * 256 + +p[3]);
  }
}

module.exports = {
  genKeypair,
  pskFrom,
  isKey,
  isIPv4,
  isCidr4,
  isHostPort,
  AddressPool,
  allowedExcluding,
  allowedExcludingAll,
  MAX_EXCLUDED,
};
