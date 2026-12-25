'use strict';
/**
 * Which pages decoy visits go to, and when: so that they look like one person's browsing.
 *
 * Until 1.10.0 every visit was a front page, picked evenly from the public list on the chain,
 * at gaps that never bunched. Anyone with that list could pick decoys out: no person visits
 * nineteen front pages equally often. Now
 *
 *   - the list on the chain is one part; the app brings another (SITES);
 *   - each wallet has habits of its own: some 40 sites out of all of them, a few visited often
 *     and most seldom (a Zipf curve, as measured of people), drawn from a secret that stays on
 *     this computer. A third of them change from week to week;
 *   - a visit is a sitting: one page, then links on it to the same site, some seconds to a
 *     minute apart, then a longer pause. The number of pages an hour stays what was chosen.
 *
 * What this does not hide: the sites are well-known ones, and someone who sees every visit for
 * weeks still sees which names never appear in them. Links to other sites are never followed:
 * what is on the other end is not this program's to decide for its user.
 */
const nodeCrypto = require('crypto');
const { random } = require('../core/rand');

const HABITS = 40;
const LOOSE = 1 / 3; // of the habits, drawn anew each week
const PAGES_MEAN = 4; // in one sitting
const WITHIN = 0.5; // the gap between pages of a sitting, as a part of the mean gap
const WEEK = 7 * 86_400_000;

/** Large, general, harmless sites (reference, news, software, science, culture, shops, travel). */
const SITES = `
www.wikipedia.org en.wikipedia.org www.wiktionary.org commons.wikimedia.org archive.org www.gutenberg.org
www.britannica.com www.merriam-webster.com dictionary.cambridge.org www.wolframalpha.com
www.bbc.com www.reuters.com apnews.com www.theguardian.com www.npr.org www.dw.com www.france24.com
www.aljazeera.com www.cbc.ca www.abc.net.au www.nytimes.com www.economist.com www.theverge.com
arstechnica.com www.wired.com www.engadget.com techcrunch.com news.ycombinator.com lobste.rs
github.com gitlab.com stackoverflow.com superuser.com developer.mozilla.org www.mozilla.org www.w3.org
nodejs.org www.python.org www.rust-lang.org go.dev www.php.net www.gnu.org www.kernel.org www.debian.org
ubuntu.com fedoraproject.org archlinux.org www.freebsd.org www.postgresql.org sqlite.org nginx.org
httpd.apache.org www.docker.com www.npmjs.com pypi.org crates.io www.raspberrypi.com www.arduino.cc
www.nasa.gov www.esa.int www.noaa.gov www.weather.gov www.usgs.gov www.nature.com www.science.org
www.scientificamerican.com www.newscientist.com phys.org arxiv.org www.cern.ch home.cern
www.nationalgeographic.com www.smithsonianmag.com www.si.edu www.metmuseum.org www.moma.org www.louvre.fr
www.britishmuseum.org www.rijksmuseum.nl www.loc.gov www.bl.uk www.europeana.eu
www.imdb.com www.rottentomatoes.com www.allmusic.com bandcamp.com www.discogs.com www.goodreads.com
www.openstreetmap.org www.lonelyplanet.com www.tripadvisor.com www.booking.com www.airbnb.com
www.allrecipes.com www.seriouseats.com www.bbcgoodfood.com www.epicurious.com www.kingarthurbaking.com
www.ikea.com www.etsy.com www.ebay.com www.bestbuy.com www.target.com www.newegg.com www.rei.com
www.espn.com www.skysports.com www.fifa.com www.nba.com www.mlb.com www.formula1.com olympics.com
www.khanacademy.org www.coursera.org www.edx.org ocw.mit.edu www.duolingo.com www.ted.com
www.instructables.com www.ifixit.com www.wikihow.com www.howstuffworks.com www.consumerreports.org
www.gsmarena.com www.anandtech.com www.tomshardware.com www.rtings.com www.dpreview.com
www.chess.com lichess.org boardgamegeek.com www.nintendo.com www.playstation.com store.steampowered.com
www.who.int www.un.org europa.eu www.eff.org www.torproject.org www.creativecommons.org
`
  .trim()
  .split(/\s+/)
  .map((h) => `https://${h}`);

/** Links on a page to other pages of the same site: at most 200. */
function sameSiteLinks(html, base) {
  const out = new Set();
  const re = /<a\b[^>]*?\bhref\s*=\s*["']([^"'#]+)/gi;
  const from = new URL(base);
  let m;
  while ((m = re.exec(html)) && out.size < 200) {
    try {
      const u = new URL(m[1].trim().replace(/&amp;/g, '&'), from);
      // pages only: nothing that does something (signing in or out, carts, votes) or is a download
      if (u.protocol !== 'https:' || u.host !== from.host || u.href === from.href || u.search.length > 60) continue;
      if (
        /log-?(in|out|off)|sign-?(in|out|up)|account|auth|cart|basket|checkout|delete|remove|edit|vote|like|flag|report|subscribe|register|api\//i.test(
          u.pathname + u.search,
        )
      )
        continue;
      if (/\.(?!html?$|php$|aspx?$)[a-z0-9]{2,5}$/i.test(u.pathname) && u.pathname.includes('/')) continue;
      out.add(u.href);
    } catch (_) {
      /* not a URL */
    }
  }
  return [...out];
}

class Browsing {
  /** secret: bytes this computer keeps to itself. opts.now: a clock (tests). */
  constructor(secret, { extra = SITES, now = Date.now } = {}) {
    this.secret = Buffer.from(secret);
    this.extra = extra;
    this.now = now;
  }
  _rank(tag, url) {
    return nodeCrypto.createHmac('sha256', this.secret).update(`umbra-browsing:${tag}:${url}`).digest('hex');
  }

  /** This wallet's sites this week, most visited first. */
  habits(sites) {
    const week = Math.floor(this.now() / WEEK);
    const key = `${week}:${sites.length}:${sites[0]}:${sites[sites.length - 1]}`;
    if (this._was && this._was.key === key) return this._was.list;
    const all = [...new Set([...sites.map((u) => u.replace(/\/$/, '')), ...this.extra])];
    const by = (tag, list, k) =>
      list
        .map((u) => [this._rank(tag, u), u])
        .sort((a, b) => (a[0] < b[0] ? -1 : 1))
        .slice(0, k)
        .map((x) => x[1]);
    const n = Math.min(HABITS, all.length);
    const kept = by('kept', all, n - Math.floor(n * LOOSE));
    const loose = by(
      'week' + week,
      all.filter((u) => !kept.includes(u)),
      n - kept.length,
    );
    const list = by('order', [...kept, ...loose], n);
    this._was = { key, list };
    return list;
  }
  /** One of them, the k-th as likely as 1/k^0.9. */
  site(sites) {
    const list = this.habits(sites);
    const w = list.map((_, i) => 1 / (i + 1) ** 0.9);
    let x = random() * w.reduce((a, b) => a + b, 0);
    for (let i = 0; i < list.length; i++) if ((x -= w[i]) <= 0) return list[i];
    return list[list.length - 1];
  }

  /** How many more pages a sitting has, after its first (mean PAGES_MEAN - 1). */
  pages() {
    let n = 0;
    while (n < 15 && random() < 1 - 1 / PAGES_MEAN) n++;
    return n;
  }
  /** Milliseconds until the next page: within a sitting, or until the next one. Together they come to `mean`. */
  gap(mean, within) {
    if (within) {
      // (log-normal, as reading times are; exp(0.32) is its mean over its median)
      const z = Math.sqrt(-2 * Math.log(1 - random())) * Math.cos(2 * Math.PI * random());
      return Math.min(mean * 4, (mean * WITHIN * Math.exp(0.8 * z)) / Math.exp(0.32));
    }
    const rest = PAGES_MEAN - (PAGES_MEAN - 1) * WITHIN;
    return Math.min(mean * rest * 6, -Math.log(1 - random()) * mean * rest);
  }
}

module.exports = { Browsing, SITES, sameSiteLinks, HABITS };
