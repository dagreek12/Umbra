// @ts-check
'use strict';
/**
 * Reads a TLS ClientHello: the first message of an HTTPS connection, sent in the clear.
 *
 * Whoever watches a connection (an internet provider, a firewall) sees this message, and
 * it differs from one TLS library to the next: which ciphers are offered and in what
 * order, which extensions, which key exchanges. Two published summaries of it are widely
 * used to tell programs apart, JA3 (Salesforce, 2017) and JA4 (FoxIO, 2023); both are
 * computed here exactly as published, so what this module prints can be compared with
 * other tools.
 *
 * Umbra uses it to check its own disguise. A disguised link is meant to look like a
 * browser visiting a website. The app sends those links through Chromium's own network
 * code (p2p/browser-link.js) and reads the hello that actually left, so "looks like
 * Chrome" is something it has measured, not something it hopes.
 *
 * Nothing here is secret, and nothing here changes a connection.
 */
const nodeCrypto = require('crypto');

/** GREASE values (RFC 8701): made-up numbers browsers add so servers stay tolerant. */
const isGrease = (v) => (v & 0x0f0f) === 0x0a0a && v >> 8 === (v & 0xff);

const GROUPS = {
  0x0017: 'P-256',
  0x0018: 'P-384',
  0x0019: 'P-521',
  0x001d: 'X25519',
  0x001e: 'X448',
  0x0100: 'ffdhe2048',
  0x0101: 'ffdhe3072',
  0x11eb: 'SecP256r1MLKEM768',
  0x11ec: 'X25519MLKEM768',
  0x6399: 'X25519Kyber768Draft00',
};
const POST_QUANTUM = new Set([0x11eb, 0x11ec, 0x6399]);
const hex4 = (v) => v.toString(16).padStart(4, '0');

/**
 * How many bytes the first TLS record needs, once its 5-byte header is there (null: not yet
 * known; -1: this is not a TLS handshake record).
 * @param {Buffer} buf
 */
function recordLength(buf) {
  if (buf.length < 5) return null;
  if (buf[0] !== 0x16 || buf[1] !== 0x03) return -1;
  return 5 + buf.readUInt16BE(3);
}

/**
 * Parse a ClientHello from the bytes a client sent first. Returns null when they are not
 * one (or not all of it yet). Never throws: the bytes come from the network.
 * @param {Buffer} buf
 */
function parseClientHello(buf) {
  try {
    const need = recordLength(buf);
    if (need === null || need < 0 || buf.length < need) return null;
    let o = 5;
    if (buf[o] !== 0x01) return null; // handshake type: client_hello
    const hsLen = buf.readUIntBE(o + 1, 3);
    o += 4;
    const end = Math.min(o + hsLen, need);
    const u16 = () => {
      const v = buf.readUInt16BE(o);
      o += 2;
      return v;
    };
    const legacyVersion = u16();
    o += 32; // random
    o += 1 + buf[o]; // session id
    const cipherBytes = u16();
    const ciphers = [];
    const stop = o + cipherBytes;
    while (o + 2 <= stop) {
      ciphers.push(buf.readUInt16BE(o));
      o += 2;
    }
    o = stop;
    o += 1 + buf[o]; // compression methods
    /** @type {{type: number, data: Buffer}[]} */
    const extensions = [];
    if (o + 2 <= end) {
      const extEnd = o + 2 + buf.readUInt16BE(o);
      o += 2;
      while (o + 4 <= Math.min(extEnd, end)) {
        const type = u16();
        const len = u16();
        if (o + len > end) return null;
        extensions.push({ type, data: buf.subarray(o, o + len) });
        o += len;
      }
    }
    if (o > end) return null;
    const ext = (t) => {
      const e = extensions.find((x) => x.type === t);
      return e ? e.data : null;
    };
    const list16 = (d, lenBytes) => {
      const out = [];
      if (!d || d.length < lenBytes) return out;
      const n = lenBytes === 2 ? d.readUInt16BE(0) : d[0];
      for (let i = lenBytes; i + 1 < Math.min(d.length, lenBytes + n); i += 2) out.push(d.readUInt16BE(i));
      return out;
    };
    let sni = null;
    const s = ext(0);
    if (s && s.length >= 5 && s[2] === 0) sni = s.subarray(5, 5 + s.readUInt16BE(3)).toString('latin1');
    const alpn = [];
    const a = ext(16);
    if (a && a.length >= 2)
      for (let i = 2; i < a.length; i += 1 + a[i]) alpn.push(a.subarray(i + 1, i + 1 + a[i]).toString('latin1'));
    const keyShares = [];
    const k = ext(51);
    if (k && k.length >= 2)
      for (let i = 2; i + 4 <= k.length; i += 4 + k.readUInt16BE(i + 2)) keyShares.push(k.readUInt16BE(i));
    const pf = ext(11);
    return {
      legacyVersion,
      ciphers,
      extensions: extensions.map((x) => x.type),
      sni,
      alpn,
      groups: list16(ext(10), 2),
      pointFormats: pf && pf.length ? [...pf.subarray(1, 1 + pf[0])] : [],
      sigAlgs: list16(ext(13), 2),
      versions: list16(ext(43), 1),
      keyShares,
      bytes: need,
    };
  } catch (_) {
    return null; // cut short or malformed
  }
}

/** JA3 (https://github.com/salesforce/ja3): the text and its MD5. */
function ja3(h) {
  const dec = (l) => l.filter((v) => !isGrease(v)).join('-');
  const text = [h.legacyVersion, dec(h.ciphers), dec(h.extensions), dec(h.groups), h.pointFormats.join('-')].join(',');
  let hash = null;
  try {
    hash = nodeCrypto.createHash('md5').update(text).digest('hex');
  } catch (_) {
    /* a TLS library without MD5: the text is still there */
  }
  return { text, hash };
}

/**
 * JA4 (https://github.com/FoxIO-LLC/ja4, the TLS client part). Unlike JA3 it sorts the
 * extensions, so it stays the same for Chrome, which sends them in a new order every time.
 */
function ja4(h) {
  const sha12 = (t) => (t ? nodeCrypto.createHash('sha256').update(t).digest('hex').slice(0, 12) : '000000000000');
  const ciphers = h.ciphers.filter((v) => !isGrease(v));
  const exts = h.extensions.filter((v) => !isGrease(v));
  const best = Math.max(0, ...(h.versions.length ? h.versions.filter((v) => !isGrease(v)) : [h.legacyVersion]));
  const ver = { 0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3' }[best] || '00';
  const first = h.alpn[0] || '';
  const alnum = (c) => /^[0-9A-Za-z]$/.test(c);
  // (first and last character of the first protocol; when either isn't a letter or digit,
  // the specification takes them from its hex form instead)
  let ap = '00';
  if (first) {
    const hx = Buffer.from(first, 'latin1').toString('hex');
    ap =
      alnum(first[0]) && alnum(first[first.length - 1])
        ? first[0] + first[first.length - 1]
        : hx[0] + hx[hx.length - 1];
  }
  const two = (n) => String(Math.min(99, n)).padStart(2, '0');
  const a = `t${ver}${h.sni ? 'd' : 'i'}${two(ciphers.length)}${two(exts.length)}${ap}`;
  const b = sha12(ciphers.map(hex4).sort().join(','));
  const sorted = exts
    .filter((v) => v !== 0 && v !== 16)
    .map(hex4)
    .sort()
    .join(',');
  // (GREASE is left out here too, as the reference implementation does everywhere: Chrome
  // has since begun to add a made-up value to this list as well)
  const sig = h.sigAlgs
    .filter((v) => !isGrease(v))
    .map(hex4)
    .join(',');
  const c = sha12(sig ? `${sorted}_${sig}` : sorted);
  return `${a}_${b}_${c}`;
}

/**
 * What a hello says about the program that sent it, in words a person can check.
 * chromium: it has the marks of Chrome and the browsers built on it (made-up GREASE values
 * among ciphers and extensions, certificate compression, signed certificate timestamps, and
 * none of OpenSSL's own extensions). That is what Umbra's disguised links should show.
 * @param {NonNullable<ReturnType<typeof parseClientHello>>} h
 */
function describe(h) {
  const has = (t) => h.extensions.includes(t);
  const grease = h.ciphers.some(isGrease) && h.extensions.some(isGrease);
  const chromium =
    grease &&
    has(27) && // compress_certificate
    has(18) && // signed_certificate_timestamp
    // application_settings (old and new number) goes with HTTP/2: a WebSocket's hello, which
    // offers http/1.1 alone, leaves it out
    (!h.alpn.includes('h2') || has(17513) || has(17613)) &&
    !has(22); // encrypt_then_mac: OpenSSL sends it, Chrome never does
  return {
    ja3: ja3(h).hash,
    ja4: ja4(h),
    sni: h.sni,
    alpn: h.alpn,
    tls13: h.versions.includes(0x0304),
    ciphers: h.ciphers.filter((v) => !isGrease(v)).length,
    extensions: h.extensions.filter((v) => !isGrease(v)).length,
    groups: h.groups.filter((v) => !isGrease(v)).map((g) => GROUPS[g] || '0x' + hex4(g)),
    keyShares: h.keyShares.filter((v) => !isGrease(v)).map((g) => GROUPS[g] || '0x' + hex4(g)),
    postQuantum: h.keyShares.some((g) => POST_QUANTUM.has(g)),
    encryptedHello: has(65037),
    grease,
    chromium,
    looksLike: chromium ? 'Chrome' : has(22) ? 'OpenSSL (Node.js, curl and others)' : 'another TLS library',
    bytes: h.bytes,
  };
}

/**
 * Collects the first TLS record from a stream of chunks without holding anything up.
 * feed(chunk) returns true once it needs no more (done, or not TLS); result() is the parsed
 * hello or null.
 */
function helloCollector(limit = 16 * 1024 + 5) {
  /** @type {Buffer[]} */
  let chunks = [];
  let have = 0;
  let done = false;
  /** @type {ReturnType<typeof parseClientHello>} */
  let hello = null;
  return {
    feed(chunk) {
      if (done) return true;
      chunks.push(chunk);
      have += chunk.length;
      const buf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, have);
      const need = recordLength(buf);
      if (need === null && have < limit) return false;
      if (need !== null && need > 0 && have < need && need <= limit) return false;
      hello = need !== null && need > 0 && need <= limit ? parseClientHello(buf) : null;
      done = true;
      chunks = [];
      return true;
    },
    result: () => hello,
  };
}

module.exports = { parseClientHello, recordLength, ja3, ja4, describe, helloCollector, isGrease, GROUPS };
