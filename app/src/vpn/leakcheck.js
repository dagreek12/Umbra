// @ts-check
'use strict';
/**
 * "Is anything getting out around the VPN?" - looked at from this computer, on request.
 *
 * Six things, each one something the app can see or try for itself:
 *
 *   tunnel     whether a tunnel is up, and through which webhost
 *   firewall   whether the helper's firewall is loaded next to it (scripts/vpn-helper.js),
 *              and if not, why not and what that leaves open
 *   dns        which DNS servers this computer asks, and whether a question to them goes
 *              into the tunnel. The usual leak: the home router is the DNS server, the home
 *              network is outside the tunnel, so every name looked up goes to the router and
 *              on to the internet provider
 *   ipv6       whether this computer has a public IPv6 address, and whether a public IPv6
 *              address can be reached right now. The tunnel carries IPv4 only: with a tunnel
 *              up, IPv6 that connects has gone around it
 *   address    the address websites see, asked of one place (by default 1.1.1.1, the same
 *              party that already answers the tunnel's DNS): the webhost's, or this
 *              computer's own
 *   links      how Umbra's own disguised links look on the wire: a browser's TLS, or Node's
 *
 * Nothing here changes anything. Two of the six send something out: one connection attempt to
 * a public IPv6 address and one HTTPS request for the address check; both can be turned off
 * (network.json "leakCheckUrl": false, "leakCheckIpv6": false).
 *
 * Every answer is one of: ok, warn (not a leak, but less than it could be), bad (something
 * leaves around the tunnel), info (nothing to judge: the VPN is off).
 */
const os = require('os');
const fs = require('fs');
const dns = require('dns');
const net = require('net');

const TRACE_URL = 'https://1.1.1.1/cdn-cgi/trace';
const PROBE6 = '2606:4700:4700::1111'; // a public IPv6 address that answers on 443 (Cloudflare's DNS)
const PRIVATE4 =
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;

/** An IPv6 address that is only good on this link or this site (fe80::/10, fc00::/7), or this computer. */
const local6 = (a) => /^(fe[89ab]|f[cd])/i.test(a) || a === '::1';

/**
 * The DNS servers this computer asks. Where systemd-resolved answers on 127.0.0.53, the ones
 * it asks in turn (it keeps that list in a file for programs that want it).
 * @returns {{servers: string[], through: string|null}}
 */
function systemDns() {
  const tidy = (s) =>
    String(s)
      .replace(/^\[(.*)\](:\d+)?$/, '$1')
      .replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1')
      .replace(/%.*$/, '');
  let servers = dns.getServers().map(tidy);
  let through = null;
  const stub = servers.length > 0 && servers.every((s) => s.startsWith('127.') || s === '::1');
  if (stub && process.platform === 'linux') {
    try {
      const up = fs
        .readFileSync('/run/systemd/resolve/resolv.conf', 'utf8')
        .split('\n')
        .map((l) => /^\s*nameserver\s+(\S+)/.exec(l))
        .filter(Boolean)
        .map((m) => tidy(/** @type {RegExpExecArray} */ (m)[1]));
      if (up.length) {
        servers = up;
        through = 'systemd-resolved';
      }
    } catch (_) {
      /* another local resolver: what it asks is not known here */
    }
  }
  return { servers: [...new Set(servers)], through };
}

/** This computer's public IPv6 addresses, on interfaces other than the tunnel's. */
function publicV6() {
  const out = [];
  for (const [name, addrs] of Object.entries(os.networkInterfaces()))
    for (const a of addrs || [])
      if (a.family === 'IPv6' && !a.internal && !local6(a.address) && !/^(umbra|utun)/.test(name)) out.push(a.address);
  return out;
}

/** Whether a TCP connection to a public IPv6 address opens within the time given. */
function connect6(host = PROBE6, ms = 2500) {
  return new Promise((resolve) => {
    let done = false;
    const end = (v) => {
      if (done) return;
      done = true;
      s.destroy();
      resolve(v);
    };
    const s = net.connect({ host, port: 443, family: 6 });
    s.setTimeout(ms, () => end(false));
    s.once('connect', () => end(true));
    s.once('error', () => end(false));
  });
}

/** The address a website sees, and the country it is placed in, from a "key=value per line" answer. */
async function seenAddress(fetchImpl, url, ms) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  try {
    const res = await fetchImpl(url, { signal: ctl.signal, redirect: 'error' });
    const text = String(await res.text()).slice(0, 4000);
    const get = (k) => {
      const m = new RegExp(`^${k}=(.+)$`, 'm').exec(text);
      return m ? m[1].trim() : null;
    };
    const ip = get('ip');
    return ip && (net.isIP(ip) ? { ip, country: get('loc') } : null);
  } finally {
    clearTimeout(timer);
  }
}

const WORST = { info: 0, ok: 1, warn: 2, bad: 3 };

/**
 * @param {object} o
 * @param {any} o.vpn                 VpnController
 * @param {any} [o.look]              p2p/ws.js linkLook()
 * @param {any[]} [o.peers]           p2p.peerList()
 * @param {any} [o.fetchImpl]         how to make the one HTTPS request (the desktop app: its browser's)
 * @param {string|false} [o.traceUrl] where to ask "what address do you see"; false: do not ask
 * @param {boolean} [o.ipv6]          false: do not try a public IPv6 address
 * @param {{directIp?: string|null}} [o.memory] kept between runs: the address seen with the VPN off
 * @param {number} [o.timeoutMs]
 * @param {string[]} [o.skip]         checks to leave out, by id (a tool with no links of its own: ['links'])
 * @param {object} [o.io]             the look at the system, for tests: dns(), v6(), connect6(), seen(), helper()
 */
async function leakCheck({
  vpn,
  look = null,
  peers = [],
  fetchImpl = globalThis.fetch,
  traceUrl = TRACE_URL,
  ipv6 = true,
  memory = {},
  timeoutMs = 5000,
  skip = [],
  io = {},
}) {
  const sys = {
    dns: io.dns || systemDns,
    v6: io.v6 || publicV6,
    connect6: io.connect6 || (() => connect6()),
    seen: io.seen || (() => seenAddress(fetchImpl, /** @type {string} */ (traceUrl), timeoutMs)),
    helper: io.helper || (() => vpn.helper.handle({ op: 'status' })),
  };
  const info = vpn.info();
  /** @type {any} */
  let hs = null;
  try {
    hs = await sys.helper();
  } catch (_) {
    /* no helper */
  }
  const fw = info.firewall || { available: false, on: false, reason: null };
  const guard = (hs && hs.guard) || {};
  // a tunnel this app did not bring up (another Umbra app on this computer is using the VPN)
  const elsewhere = !info.enabled && !!hs && !!hs.up;
  const connected = info.state === 'connected' || elsewhere;
  const fwOn = !!(fw.on || guard.on);
  // the kill switch is holding everything back: no tunnel, and it was asked to block
  const blocked =
    !connected &&
    (info.state === 'blocked' ||
      info.state === 'switching' ||
      (info.enabled && info.killSwitch && fwOn) ||
      (!info.enabled && fwOn));
  const checks = [];
  const add = (id, status, title, detail, fix = null) => {
    if (!skip.includes(id)) checks.push({ id, status, title, detail, fix });
  };

  /* tunnel */
  if (elsewhere)
    add(
      'tunnel',
      'ok',
      'A tunnel is up',
      'Another Umbra app on this computer has the system VPN on. The checks below are about its tunnel.',
    );
  else if (info.state === 'connected')
    add(
      'tunnel',
      'ok',
      `A tunnel is up through ${info.via || 'a webhost'}`,
      `This computer's traffic leaves from ${info.entry ? `the second webhost${info.entry.exitIp ? `, ${info.entry.exitIp}` : ''}` : info.webhostIp || 'the webhost'}. Umbra's own links stay outside the tunnel, on purpose.`,
    );
  else if (blocked)
    add(
      'tunnel',
      'ok',
      'No tunnel: the internet is blocked',
      'The kill switch is holding everything back until the next tunnel opens.',
    );
  else if (info.enabled)
    add(
      'tunnel',
      info.killSwitch ? 'warn' : 'info',
      'No tunnel yet',
      info.killSwitch
        ? 'The VPN is on and waiting for a webhost. Until the first tunnel opens, traffic goes out directly: there is no firewall on this computer to hold it back.'
        : 'The VPN is on and waiting for a webhost. Until a tunnel opens, traffic goes out directly.',
    );
  else
    add('tunnel', 'info', 'The VPN is off', 'Everything goes out directly. Turn the system VPN on to check a tunnel.');

  /* firewall */
  const why = String(fw.reason || guard.reason || '');
  if (fwOn && guard.restored)
    add(
      'firewall',
      'warn',
      'The firewall is on again',
      `Something else on this computer had removed its rules (a tool that reloads the system's firewall can clear every rule, this one included). The helper has put them back ${guard.restored === 1 ? 'once' : guard.restored + ' times'} since it started; while they were gone, only the routes held traffic in the tunnel.`,
      'If it keeps happening, look for a firewall service that reloads with "flush ruleset" (nftables.service does) and let it keep the table inet umbra_guard.',
    );
  else if (fwOn)
    add(
      'firewall',
      'ok',
      'The firewall is on',
      "Only the tunnel, your local network and Umbra's own links can leave this computer, whatever the routes say. A network cannot route your traffic around the tunnel.",
    );
  else if (fw.available || guard.available)
    add('firewall', 'info', 'The firewall is ready', 'It is loaded with the tunnel, or at once with the kill switch.');
  else {
    const fix =
      why === 'old-helper'
        ? 'Install the VPN helper again ("Update VPN helper" in the app, or the install script): the one on this computer is from before the firewall.'
        : /nft/.test(why)
          ? 'Install nftables (Ubuntu or Debian: sudo apt install nftables · Fedora: sudo dnf install nftables), then turn the VPN off and on.'
          : null;
    add(
      'firewall',
      hs ? 'warn' : 'info',
      'No firewall next to the tunnel',
      `${
        /Linux/.test(why)
          ? 'On this operating system the VPN works on routes alone.'
          : why === 'old-helper'
            ? 'The VPN helper on this computer is an older one.'
            : why
              ? `It cannot be used here: ${why}.`
              : hs
                ? 'It is not in use.'
                : 'The VPN helper is not installed.'
      } The kill switch then blocks between tunnels but not before the first one, and a network that hands out its own routes could send traffic around the tunnel.`,
      fix,
    );
  }

  /* dns */
  {
    const { servers, through } = sys.dns();
    const where = (ip) => {
      if (net.isIPv6(ip)) return local6(ip) ? 'local' : 'v6';
      if (ip.startsWith('127.')) return 'self';
      if (vpn.local(ip) || PRIVATE4.test(ip)) return 'local';
      return 'public';
    };
    const list = servers.length ? servers.join(', ') : 'none found';
    const local = servers.filter((s) => where(s) === 'local');
    const by = info.dnsBy || (hs && hs.dnsBy) || null;
    const asked = `This computer asks ${list}${through ? ` (through ${through})` : ''}.`;
    if (!connected && blocked)
      add('dns', 'ok', 'DNS is blocked with everything else', `${asked} No question gets out until a tunnel is up.`);
    else if (!connected) add('dns', 'info', 'DNS goes out directly', `${asked} With the VPN off that is as expected.`);
    else if (info.ownDns)
      add(
        'dns',
        'ok',
        'This app answers DNS itself',
        'Questions end on this computer. What the app does not know it asks through two webhosts, or over HTTPS through the tunnel, never outside it.',
      );
    else if (fwOn && (guard.dns || by === 'firewall'))
      add(
        'dns',
        'ok',
        'DNS goes through the tunnel',
        `${asked} Whichever server a program asks, the firewall sends the question into the tunnel${guard.dns ? `, to ${guard.dns}` : ''}. DNS over TLS to a server on your local network is refused.`,
      );
    else if (by === 'resolved')
      // (systemd-resolved keeps every network's servers on its list; which one it asks is its
      // own decision, and the helper told it: the tunnel's, for every name)
      add(
        'dns',
        'ok',
        'DNS goes through the tunnel',
        `systemd-resolved knows ${list}, and was told to ask the tunnel's DNS server for every name while the tunnel is up. A program that asks a DNS server of its own choosing is not covered by that; the firewall would cover it too.`,
      );
    else if (local.length)
      add(
        'dns',
        'bad',
        'DNS leaves around the tunnel',
        `${asked} ${local.join(', ')} is on your local network, which is outside the tunnel: the name of every site you open goes to it, and from there usually to your internet provider.`,
        why === 'old-helper'
          ? 'Install the VPN helper again: its firewall sends DNS into the tunnel.'
          : 'Install nftables so that the firewall can send DNS into the tunnel, or set a public DNS server (1.1.1.1) in your network settings.',
      );
    else if (!servers.length || servers.every((s) => where(s) === 'self'))
      add(
        'dns',
        'warn',
        'Could not tell where DNS goes',
        `${asked} A program on this computer answers DNS; which servers it asks in turn cannot be seen from here.`,
      );
    else
      add(
        'dns',
        'ok',
        'DNS goes through the tunnel',
        `${asked} ${servers.some((s) => where(s) === 'v6') ? 'The tunnel carries no IPv6, so the IPv6 ones are not reached; the others are' : 'They are'} public addresses, and those are routed into the tunnel.`,
      );
  }

  /* ipv6 */
  {
    const mine = sys.v6();
    // (tried only where an answer would mean something: with a tunnel up, or everything blocked)
    const reach = ipv6 === false || !(connected || blocked) ? null : await sys.connect6();
    if (connected && reach)
      add(
        'ipv6',
        'bad',
        'IPv6 leaves around the tunnel',
        `A public IPv6 address answered. The tunnel carries IPv4 only, so that connection went out directly${mine.length ? `, from ${mine[0]}` : ''}. Sites that offer IPv6 see this computer's own address.`,
        'Install nftables (or the newer VPN helper) so that the firewall refuses IPv6 while the VPN is on, or turn IPv6 off in your network settings.',
      );
    else if (blocked && reach)
      add(
        'ipv6',
        'bad',
        'IPv6 gets out although the kill switch is on',
        'A public IPv6 address answered while everything should be blocked.',
      );
    else if (connected || blocked)
      add(
        'ipv6',
        'ok',
        reach === null ? 'IPv6 was not tried' : 'No IPv6 gets out',
        reach === null
          ? 'The check is turned off.'
          : `${mine.length ? 'This computer has a public IPv6 address, but a' : 'A'} public IPv6 address could not be reached${fwOn ? ': the firewall refuses IPv6 while the VPN is on' : ''}.`,
      );
    else
      add(
        'ipv6',
        'info',
        mine.length ? 'This network has IPv6' : 'No public IPv6 address',
        mine.length
          ? `This computer's IPv6 address is ${mine[0]}. With the VPN on, IPv6 is ${fw.available ? 'refused by the firewall' : 'sent into the tunnel, where it goes nowhere'}: sites are reached over IPv4, through the tunnel.`
          : 'There is nothing to leak over IPv6 on this network.',
      );
  }

  /* the address websites see */
  if (traceUrl === false)
    add('address', 'info', 'The address check is turned off', 'network.json has "leakCheckUrl": false.');
  else {
    let seen = null;
    try {
      seen = await sys.seen();
    } catch (_) {
      /* nothing came back */
    }
    const place = seen && seen.country ? ` (placed in ${seen.country})` : '';
    if (seen && !connected && !blocked) memory.directIp = seen.ip;
    if (blocked)
      seen
        ? add(
            'address',
            'bad',
            'The internet is reachable although the kill switch is on',
            `A website was reached, and saw ${seen.ip}${place}.`,
          )
        : add(
            'address',
            'ok',
            'Nothing gets out',
            'The address check could not reach the internet, as it should not while the kill switch is blocking.',
          );
    else if (!seen)
      add(
        'address',
        connected ? 'warn' : 'info',
        'The address check got no answer',
        connected
          ? 'The tunnel may not be carrying traffic right now. Try again in a moment.'
          : 'This computer may be offline.',
      );
    else if (!connected)
      add(
        'address',
        'info',
        `Websites see ${seen.ip}`,
        `That is this computer's own address${place}. It is kept for comparison when you check again with the VPN on.`,
      );
    else if (memory.directIp && seen.ip === memory.directIp)
      add(
        'address',
        'bad',
        `Websites see your own address, ${seen.ip}`,
        'That is the address this computer had with the VPN off: this request did not go through the tunnel.',
      );
    else if (info.entry && info.webhostIp && seen.ip === info.webhostIp)
      add(
        'address',
        'info',
        `Websites see the first webhost, ${seen.ip}`,
        `Two webhosts were asked for, and the second should be the one websites see. Both may belong to one operator${place}.`,
      );
    else if (
      (info.entry ? info.entry.exitIp : info.webhostIp) &&
      seen.ip === (info.entry ? info.entry.exitIp : info.webhostIp)
    )
      add('address', 'ok', `Websites see the webhost, ${seen.ip}`, `Not this computer's own address${place}.`);
    else if (memory.directIp)
      add(
        'address',
        'ok',
        `Websites see ${seen.ip}`,
        `Not this computer's own address (${memory.directIp} with the VPN off)${place}. The webhost sends traffic out from another address than the one its entrance is at.`,
      );
    else
      add(
        'address',
        'info',
        `Websites see ${seen.ip}`,
        `${info.webhostIp && !info.entry ? `The webhost's entrance is at ${info.webhostIp}; a webhost can send traffic out from another address. ` : ''}To be sure this is not your own address${place}, run this check once with the VPN off: the two are then compared.`,
      );
  }

  /* how Umbra's own links look */
  {
    const disguised = peers.filter((p) => p.disguised && !p.inbound).length;
    const plain = peers.filter((p) => !p.disguised && !p.inbound).length;
    const h = look && look.hello;
    if (look && look.using === 'browser' && h && h.chromium)
      add(
        'links',
        plain ? 'warn' : 'ok',
        `Disguised links look like ${look.browser || 'Chrome'}`,
        `The HTTPS that carries them is made by the browser engine inside this app, so its TLS greeting is a browser's${h.postQuantum ? ', post-quantum key exchange included' : ''} (JA4 ${h.ja4}).${plain ? ` ${plain} of this wallet's links ${plain === 1 ? 'is' : 'are'} to a plain Umbra address, though: anyone watching the network can see that this computer uses Umbra.` : ''}`,
        plain ? 'Use wss:// entrances as seeds (network.json) to hide that Umbra is in use.' : null,
      );
    else if (look && look.using === 'browser' && h)
      add(
        'links',
        'warn',
        'Disguised links: not recognised as a browser',
        `They are made by the browser engine inside this app, but their TLS greeting was read as "${h.looksLike}" (JA4 ${h.ja4}).`,
      );
    else if (look && look.using === 'starting')
      add(
        'links',
        'info',
        'Disguised links: starting',
        'The browser engine that makes them has not said it is ready yet. Check again in a moment.',
      );
    else if (disguised || (look && look.viaNodeTls))
      add(
        'links',
        'warn',
        "Disguised links use Node's TLS",
        `They are HTTPS to a webhost's site, but the TLS greeting is Node's, not a browser's: a network that looks at greetings can tell the two apart${look && look.reason ? ` (${look.reason})` : ''}.`,
        look && look.mode === 'off'
          ? 'Remove "browserTls": "off" from network.json.'
          : 'The desktop app makes these links with its browser engine.',
      );
    else if (plain)
      add(
        'links',
        'warn',
        'This wallet links to plain Umbra addresses',
        `${plain} link${plain === 1 ? '' : 's'} to host:port. Anyone watching the network can see that this computer uses Umbra (not what it does with it).`,
        'Use wss:// entrances as seeds (network.json) to hide that Umbra is in use.',
      );
    else add('links', 'info', 'No links to judge yet', 'This wallet is not connected to a node right now.');
  }

  const worst = checks.reduce((w, c) => (WORST[c.status] > WORST[w] ? c.status : w), 'info');
  return { at: Date.now(), state: elsewhere ? 'connected' : info.state, connected, blocked, worst, checks };
}

/** The same as text, one check per paragraph (the command-line wallet). */
function leakText(r) {
  const mark = { ok: '✓', warn: '!', bad: '✗', info: '·' };
  return r.checks
    .map((c) => `${mark[c.status]} ${c.title}\n    ${c.detail}${c.fix ? `\n    What to do: ${c.fix}` : ''}`)
    .join('\n');
}

module.exports = { leakCheck, leakText, systemDns, publicV6, seenAddress, TRACE_URL };
