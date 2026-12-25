'use strict';
/**
 * Live cover traffic for THIS machine (off by default).
 *
 * When enabled, it visits random sites from the on-chain list the way a browser
 * does: it loads the page, then fetches the page's own images, scripts and styles
 * (up to 40 of them, 6 at a time, about 4 MB at most). To your ISP a decoy visit
 * then looks like a real one in its connections and volume, not like a lone
 * request. Which sites, which pages and when is browsing.js's part: habits of this
 * wallet's own and sittings of a few pages, as a person has; the rate is set by the
 * chosen intensity.
 *
 * It only ever visits sites on the registry and on the list that comes with the app, and no site gets more than
 * PER_SITE_HOURLY decoy visits an hour from one machine, so even the "spam" level
 * (meant for webhosts that want to add a lot of cover) stays a polite browser-like
 * load spread over many sites, never a flood against any one of them.
 */
const { random } = require('../core/rand');
const { EventEmitter } = require('events');
const { sameSiteLinks } = require('./browsing');

const INTENSITY = { low: 30, medium: 120, high: 360, spam: 1800 }; // decoy page visits per hour
const LOOPS = { low: 1, medium: 1, high: 1, spam: 3 }; // visits in progress at once
const PER_SITE_HOURLY = 12;
const MAX_PAGE_BYTES = 4 * 1024 * 1024;
const MAX_SUBRESOURCES = 40;
const PARALLEL = 6;
const TIMEOUT_MS = 12_000;
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/**
 * The desktop app makes decoy visits with Chromium's own network code (src/app/link-window.js),
 * so that their TLS hello is a browser's: Node's is not, and a watcher that compares hellos
 * could otherwise tell a decoy from a person's visit. Elsewhere Node's fetch is used.
 * @type {((url: string, init: any) => Promise<any>) | null}
 */
let browserFetch = null;
const setBrowserFetch = (fn) => {
  browserFetch = typeof fn === 'function' ? fn : null;
};
/** Whether an error from the browser's fetch is the network's doing (the site, the connection, a timeout). */
const networkError = (e, signal) =>
  (signal && signal.aborted) ||
  (e && (e.name === 'AbortError' || /^net::|ERR_|abort|network|fetch failed/i.test(String(e.message))));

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
    } catch (_) {
      /* not a URL */
    }
  }
  return [...out];
}

class CoverTraffic extends EventEmitter {
  /** browsing: a Browsing (network/browsing.js); without one, front pages at random, evenly. */
  constructor(getSites, browsing = null) {
    super();
    this.browsing = browsing;
    this.getSites = getSites;
    this.enabled = false;
    this.intensity = 'medium';
    this.timers = [];
    this.siteHits = new Map(); // host -> visit times in the last hour (politeness cap)
    this.stats = { loads: 0, bytes: 0, requests: 0, failures: 0, onMs: 0, onSince: null };
  }

  setEnabled(on, intensity) {
    if (intensity && INTENSITY[intensity]) this.intensity = intensity;
    const was = this.enabled;
    this.enabled = !!on;
    for (const t of this.timers) clearTimeout(t);
    this.timers = [];
    this.loopGen = (this.loopGen || 0) + 1; // visits still running from an older setting stop rescheduling
    if (this.enabled && !was) this.stats.onSince = Date.now();
    if (!this.enabled && was && this.stats.onSince) {
      this.stats.onMs += Date.now() - this.stats.onSince;
      this.stats.onSince = null;
    }
    if (this.enabled) for (let i = 0; i < LOOPS[this.intensity]; i++) this._schedule(2000 + i * 700, this.loopGen);
    this.emit('event', {
      kind: 'cover-live',
      text: on
        ? `Live cover traffic ON (${this.intensity}: about ${INTENSITY[this.intensity]} decoy visits an hour)`
        : 'Live cover traffic OFF',
    });
  }

  /** Measured decoy visits per hour and bytes per hour while switched on. */
  rate() {
    const ms = this.stats.onMs + (this.stats.onSince ? Date.now() - this.stats.onSince : 0);
    const hours = ms / 3_600_000;
    return {
      hours,
      visitsPerHour: hours > 0.01 ? this.stats.loads / hours : null,
      bytesPerHour: hours > 0.01 ? this.stats.bytes / hours : null,
      target: INTENSITY[this.intensity],
    };
  }

  _schedule(ms, gen, sitting = null) {
    const t = setTimeout(() => {
      this.timers = this.timers.filter((x) => x !== t);
      this._visit(sitting).then((next) => {
        if (!this.enabled || gen !== this.loopGen) return;
        const mean = (3_600_000 / INTENSITY[this.intensity]) * LOOPS[this.intensity]; // each loop's share of the rate
        if (this.browsing) this._schedule(this.browsing.gap(mean, !!next), gen, next);
        else this._schedule(Math.min(mean * 6, -Math.log(1 - random()) * mean), gen); // exponential gaps
      });
    }, ms);
    t.unref?.();
    this.timers.push(t);
  }

  /** A random registry site that hasn't had its hourly share of decoy visits yet. */
  _pick(sites, page = null) {
    const now = Date.now();
    for (let tries = 0; tries < (page ? 1 : 12); tries++) {
      const url = page || (this.browsing ? this.browsing.site(sites) : sites[Math.floor(random() * sites.length)]);
      let host;
      try {
        host = new URL(url).host;
      } catch (_) {
        continue;
      }
      const hits = (this.siteHits.get(host) || []).filter((t) => now - t < 3_600_000);
      if (hits.length >= PER_SITE_HOURLY) {
        this.siteHits.set(host, hits);
        continue;
      }
      hits.push(now);
      this.siteHits.set(host, hits);
      if (this.siteHits.size > 10_000) this.siteHits.delete(this.siteHits.keys().next().value);
      return url;
    }
    return null; // every site tried has had enough for this hour
  }

  async _get(url, budget, signal) {
    const headers = {
      Accept: 'text/html,application/xhtml+xml,image/avif,image/webp,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.9',
    };
    let res = null;
    if (browserFetch) {
      try {
        // (the browser's own user agent goes with its own hello)
        res = await browserFetch(url, { signal, redirect: 'follow', headers });
        this.stats.viaBrowser = (this.stats.viaBrowser || 0) + 1;
      } catch (e) {
        if (networkError(e, signal)) throw e;
        // not the network: this fetch can't be used here. Node's from now on, and say so once.
        browserFetch = null;
        this.emit('event', {
          kind: 'error',
          text: `Decoy visits are using Node's network code, which does not look like a browser's (${e.message})`,
        });
      }
    }
    if (!res) res = await fetch(url, { signal, redirect: 'follow', headers: { 'User-Agent': UA, ...headers } });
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
        if (bytes >= budget) {
          try {
            await reader.cancel();
          } catch (_) {
            /* fine */
          }
          break;
        }
      }
    }
    this.stats.requests++;
    return {
      status: res.status,
      bytes,
      html: wantText ? Buffer.concat(chunks).toString('utf8') : '',
      url: res.url || url,
    };
  }

  /** One page. sitting {url, left}: the page to go on with. Returns the next of the sitting, or null at its end. */
  async _visit(sitting = null) {
    // (gate: set by the engine under --rate-limit; no room at this moment, so not this visit)
    if (this.gate && !this.gate()) return null;
    const sites = this.getSites().filter((u) => /^https?:\/\//.test(u));
    if (!sites.length) return null;
    const url = this._pick(sites, sitting && sitting.url);
    if (!url) return null;
    let next = null;
    const ctl = new AbortController();
    const to = setTimeout(() => ctl.abort(), TIMEOUT_MS * 3);
    const started = Date.now();
    let total = 0,
      count = 0;
    try {
      const page = await this._get(url, MAX_PAGE_BYTES, ctl.signal);
      total += page.bytes;
      count++;
      const subs = subresources(page.html, page.url);
      let i = 0;
      const worker = async () => {
        while (i < subs.length && total < MAX_PAGE_BYTES) {
          const u = subs[i++];
          try {
            const r = await this._get(u, MAX_PAGE_BYTES - total, ctl.signal);
            total += r.bytes;
            count++;
          } catch (_) {
            /* one missing asset is normal */
          }
        }
      };
      await Promise.all(Array.from({ length: PARALLEL }, worker));
      this.stats.loads++;
      const left = this.browsing ? (sitting ? sitting.left - 1 : this.browsing.pages()) : 0;
      if (left > 0 && page.html) {
        const links = sameSiteLinks(page.html, page.url);
        if (links.length) next = { url: links[Math.floor(random() * links.length)], left };
      }
      this.stats.bytes += total;
      this.emit('event', {
        kind: 'cover-live',
        text: `Decoy visit: ${new URL(url).host} -> HTTP ${page.status}, ${count} requests, ${(total / 1024).toFixed(0)} KB in ${Date.now() - started} ms`,
      });
    } catch (e) {
      this.stats.failures++;
      this.emit('event', {
        kind: 'cover-live',
        text: `Decoy visit to ${new URL(url).host} failed (${e.name === 'AbortError' ? 'timeout' : e.message})`,
      });
    } finally {
      clearTimeout(to);
    }
    return next;
  }
}

/** The desktop app's browser fetch, when it has given one (null: Node's own). */
const getBrowserFetch = () => browserFetch;

module.exports = { CoverTraffic, INTENSITY, PER_SITE_HOURLY, subresources, setBrowserFetch, getBrowserFetch };
