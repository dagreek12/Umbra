'use strict';
/**
 * Live cover traffic for THIS machine (off by default).
 *
 * When enabled, it visits random sites from the on-chain list the way a browser
 * does: it loads the page, then fetches the page's own images, scripts and styles
 * (up to 40 of them, 6 at a time, about 4 MB at most). To your ISP a decoy visit
 * then looks like a real one in its connections and volume, not like a lone
 * request. Visits are spaced by random (Poisson) gaps so their timing has no
 * pattern; the rate is set by the chosen intensity.
 *
 * It only ever starts from sites on the registry, one visit at a time, so it stays
 * a polite browser-like load and never becomes a flood against any site.
 */
const { EventEmitter } = require('events');

const INTENSITY = { low: 30, medium: 120, high: 360 }; // decoy page visits per hour
const MAX_PAGE_BYTES = 4 * 1024 * 1024;
const MAX_SUBRESOURCES = 40;
const PARALLEL = 6;
const TIMEOUT_MS = 12_000;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/** Same-page resources a browser would fetch: images, scripts, stylesheets, icons. */
function subresources(html, base) {
  const out = new Set();
  const re = /<(?:img|script|link|source)\b[^>]*?\b(?:src|href)\s*=\s*["']([^"'#]+)["'][^>]*>/gi;
  let m;
  while ((m = re.exec(html)) && out.size < MAX_SUBRESOURCES) {
    const tag = m[0].toLowerCase();
    if (tag.startsWith('<link') && !/rel\s*=\s*["']?(stylesheet|icon|preload|apple-touch-icon)/.test(tag)) continue;
    try {
      const u = new URL(m[1].trim(), base);
      if (u.protocol === 'https:' || u.protocol === 'http:') out.add(u.href);
    } catch (_) { /* not a URL */ }
  }
  return [...out];
}

class CoverTraffic extends EventEmitter {
  constructor(getSites) {
    super();
    this.getSites = getSites;
    this.enabled = false;
    this.intensity = 'medium';
    this.timer = null;
    this.stats = { loads: 0, bytes: 0, requests: 0, failures: 0, onMs: 0, onSince: null };
  }

  setEnabled(on, intensity) {
    if (intensity && INTENSITY[intensity]) this.intensity = intensity;
    const was = this.enabled;
    this.enabled = !!on;
    clearTimeout(this.timer);
    if (this.enabled && !was) this.stats.onSince = Date.now();
    if (!this.enabled && was && this.stats.onSince) { this.stats.onMs += Date.now() - this.stats.onSince; this.stats.onSince = null; }
    if (this.enabled) this._schedule(2000);
    this.emit('event', { kind: 'cover-live', text: on ? `Live cover traffic ON (${this.intensity}: about ${INTENSITY[this.intensity]} decoy visits an hour)` : 'Live cover traffic OFF' });
  }

  /** Measured decoy visits per hour and bytes per hour while switched on. */
  rate() {
    const ms = this.stats.onMs + (this.stats.onSince ? Date.now() - this.stats.onSince : 0);
    const hours = ms / 3_600_000;
    return { hours, visitsPerHour: hours > 0.01 ? this.stats.loads / hours : null, bytesPerHour: hours > 0.01 ? this.stats.bytes / hours : null, target: INTENSITY[this.intensity] };
  }

  _schedule(ms) {
    this.timer = setTimeout(() => this._visit().finally(() => {
      if (!this.enabled) return;
      const mean = 3_600_000 / INTENSITY[this.intensity];
      this._schedule(Math.min(mean * 6, -Math.log(1 - Math.random()) * mean)); // exponential gaps
    }), ms);
  }

  async _get(url, budget, signal) {
    const res = await fetch(url, { signal, redirect: 'follow', headers: { 'User-Agent': UA, Accept: 'text/html,application/xhtml+xml,image/avif,image/webp,*/*;q=0.8', 'Accept-Language': 'en-US,en;q=0.9' } });
    let bytes = 0;
    const chunks = [];
    const wantText = /text\/html/.test(res.headers.get('content-type') || '');
    if (res.body) {
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.length;
        if (wantText && bytes < 1_500_000) chunks.push(value);
        if (bytes >= budget) { try { await reader.cancel(); } catch (_) { /* fine */ } break; }
      }
    }
    this.stats.requests++;
    return { status: res.status, bytes, html: wantText ? Buffer.concat(chunks).toString('utf8') : '', url: res.url || url };
  }

  async _visit() {
    const sites = this.getSites().filter((u) => /^https?:\/\//.test(u));
    if (!sites.length) return;
    const url = sites[Math.floor(Math.random() * sites.length)];
    const ctl = new AbortController();
    const to = setTimeout(() => ctl.abort(), TIMEOUT_MS * 3);
    const started = Date.now();
    let total = 0, count = 0;
    try {
      const page = await this._get(url, MAX_PAGE_BYTES, ctl.signal);
      total += page.bytes; count++;
      const subs = subresources(page.html, page.url);
      let i = 0;
      const worker = async () => {
        while (i < subs.length && total < MAX_PAGE_BYTES) {
          const u = subs[i++];
          try { const r = await this._get(u, MAX_PAGE_BYTES - total, ctl.signal); total += r.bytes; count++; } catch (_) { /* one missing asset is normal */ }
        }
      };
      await Promise.all(Array.from({ length: PARALLEL }, worker));
      this.stats.loads++; this.stats.bytes += total;
      this.emit('event', { kind: 'cover-live', text: `Decoy visit: ${new URL(url).host} -> HTTP ${page.status}, ${count} requests, ${(total / 1024).toFixed(0)} KB in ${Date.now() - started} ms` });
    } catch (e) {
      this.stats.failures++;
      this.emit('event', { kind: 'cover-live', text: `Decoy visit to ${new URL(url).host} failed (${e.name === 'AbortError' ? 'timeout' : e.message})` });
    } finally {
      clearTimeout(to);
    }
  }
}

module.exports = { CoverTraffic, INTENSITY, subresources };
