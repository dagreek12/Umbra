'use strict';
/**
 * Country from IP address, from an offline database file, for the website's network map
 * (network/traffic.js). Nothing is looked up online: no outside service learns which
 * addresses this node talks to. Only two-letter country codes leave this module; the map
 * never shows an address.
 *
 * The file: DB-IP's free "IP to Country Lite" database (CSV, CC BY 4.0), as downloaded:
 *   https://db-ip.com/db/download/ip-to-country-lite  ->  dbip-country-lite-YYYY-MM.csv.gz
 * Lines are  first-address,last-address,CC  for IPv4 and IPv6 ranges. Any CSV of that shape
 * works, gzipped or not. Give it to the node with --geoip <file> (or "geoip" in network.json).
 */
const fs = require('fs');
const zlib = require('zlib');
const net = require('net');

const CC_RE = /^[A-Z]{2}$/;

function v4num(ip) {
  const p = ip.split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    const v = Number(x);
    if (!Number.isInteger(v) || v < 0 || v > 255 || x === '') return null;
    n = n * 256 + v;
  }
  return n;
}
function v6num(ip) {
  let s = ip;
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(s); // ::ffff:1.2.3.4 and the like
  if (tail) {
    const n = v4num(tail[1]);
    if (n === null) return null;
    s = s.slice(0, -tail[1].length) + ((n >>> 16) & 0xffff).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const a = halves[0] ? halves[0].split(':') : [];
  const b = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - a.length - b.length : 0;
  if (fill < 0 || (halves.length === 1 && a.length !== 8)) return null;
  const parts = [...a, ...Array(fill).fill('0'), ...b];
  let n = 0n;
  for (const h of parts) {
    if (!/^[0-9a-f]{1,4}$/i.test(h)) return null;
    n = (n << 16n) | BigInt(parseInt(h, 16));
  }
  return n;
}

class GeoIP {
  /** rows: CSV text of first,last,CC lines */
  constructor(text) {
    const v4 = [];
    const v6 = [];
    for (const line of text.split('\n')) {
      const f = line.replace(/"/g, '').trim().split(',');
      if (f.length < 3) continue;
      const cc = f[2].trim().toUpperCase();
      if (!CC_RE.test(cc) || cc === 'ZZ') continue;
      const lo = f[0].trim();
      const hi = f[1].trim();
      if (net.isIPv4(lo) && net.isIPv4(hi)) v4.push([v4num(lo), v4num(hi), cc]);
      else if (net.isIPv6(lo) && net.isIPv6(hi)) v6.push([v6num(lo), v6num(hi), cc]);
    }
    v4.sort((x, y) => x[0] - y[0]);
    v6.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
    this.v4lo = Float64Array.from(v4, (r) => r[0]);
    this.v4hi = Float64Array.from(v4, (r) => r[1]);
    this.v4cc = v4.map((r) => r[2]);
    this.v6 = v6;
    this.size = v4.length + v6.length;
  }

  static load(file) {
    let buf = fs.readFileSync(file);
    if (buf[0] === 0x1f && buf[1] === 0x8b) buf = zlib.gunzipSync(buf);
    return new GeoIP(buf.toString('utf8'));
  }

  /** Two-letter country code for an address, or null (private, unknown or not an address). */
  lookup(ip) {
    if (typeof ip !== 'string') return null;
    let a = ip.trim().replace(/^\[|\]$/g, '');
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a);
    if (mapped) a = mapped[1];
    if (net.isIPv4(a)) {
      const n = v4num(a);
      let lo = 0;
      let hi = this.v4lo.length - 1;
      while (lo <= hi) {
        const m = (lo + hi) >> 1;
        if (this.v4lo[m] > n) hi = m - 1;
        else if (this.v4hi[m] < n) lo = m + 1;
        else return this.v4cc[m];
      }
      return null;
    }
    if (net.isIPv6(a)) {
      const n = v6num(a);
      if (n === null) return null;
      let lo = 0;
      let hi = this.v6.length - 1;
      while (lo <= hi) {
        const m = (lo + hi) >> 1;
        const r = this.v6[m];
        if (r[0] > n) hi = m - 1;
        else if (r[1] < n) lo = m + 1;
        else return r[2];
      }
    }
    return null;
  }
}

module.exports = { GeoIP };
