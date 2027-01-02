#!/usr/bin/env node
'use strict';
/*
 * Umbra VPN helper - the only part of Umbra that runs with administrator rights.
 *
 * The desktop app is NOT root, but switching the computer's traffic into a
 * WireGuard tunnel needs root. This small daemon runs as root, listens on a local
 * socket that only the installing user's group can open, and accepts exactly eleven
 * commands: up, set-peer, take, drop, reroute, clear-peer, down, status, stats, guard, nodes. Every field is
 * validated against strict patterns, and the WireGuard config and the firewall rules are
 * written by the helper itself; commands run with execFile (no shell), so nothing the
 * app sends can become a shell command.
 *
 * The firewall (Linux, nftables)
 * ------------------------------
 * Routes alone decide badly: a narrower route beats the tunnel's (a network can hand one
 * out with its DHCP answer), the local network's DNS server is reached around the tunnel,
 * and with no interface at all there is nothing to stop traffic. So next to the tunnel the
 * helper keeps one nftables table, "inet umbra_guard". While it is loaded, a packet may
 * leave this computer only
 *
 *   - on the loopback or into the tunnel (IPv4; the tunnel carries no IPv6, so that is
 *     refused at once instead of timing out),
 *   - to an Umbra node this app is linked to: an address AND a port, never a whole address,
 *   - to the local network's private addresses, but never DNS,
 *   - as DHCP, or what IPv6 needs to keep its addresses (nothing that leaves the link).
 *
 * Everything else is refused, whatever the routes say. DNS asked of any other server is
 * sent to the tunnel's own DNS server, inside the tunnel. The same table is the kill
 * switch: the app can ask for it before the first tunnel exists ("guard"), and it then
 * stays between tunnels and after the helper is restarted.
 *
 * The decision is made twice: where packets are created (so that what is refused fails at
 * once), and again after routing, on the interface the packet really leaves by. The second
 * one is what holds: an address rewrite can change the route after the first.
 *
 * On macOS the same is done with pf, the system's own packet filter: rules in an anchor of
 * their own (pfScript), so that no file of the system is changed. Two things differ. pf cannot
 * point a program's DNS at another server, so DNS outside the tunnel is refused instead
 * (this helper sets the system's DNS while the tunnel is up). And what goes through the tunnel is
 * not counted by kind.
 *
 * The app may answer DNS itself (src/vpn/dns.js): it then gives the port of its server on
 * 127.0.0.1 ("dnsPort"). On Linux the firewall sends every DNS question of this computer
 * there. On macOS, where only root may use port 53 of that address, the helper listens on it
 * and hands each question to the app's port, unread. Only while the tunnel has a peer.
 *
 * This file is self-contained (Node built-ins only) so the installer can copy it
 * to a root-owned folder where the unprivileged app cannot modify it.
 *
 * Install: deploy/vpn/install-helper-linux.sh or install-helper-macos.sh
 */
const fs = require('fs');
const net = require('net');
const dgram = require('dgram');
const path = require('path');
const { execFile } = require('child_process');

const VERSION = 8; // 2: the firewall ("guard", "nodes"); 3: counts ("stats"); 4: "set-peer" takes a new address and key; 5: "dnsPort"; 6: no new command (Linux: keys reach wg at all, 1.14.3; Windows: every packet is looked at); 7: "take" and "drop", two tunnels taking turns (Linux, 1.16.0); 8: three circuits on macOS and Windows too (1.18.0)
// What the firewall counts, for the app's VPN page: packets it stopped from leaving outside
// the tunnel ("kept"), and what went into the tunnel and came out of it, by kind. Counts
// only: no address and no port is kept, and nothing of a packet is looked at but its protocol
// and whether it is DNS.
const COUNTERS = ['kept', 'out_tcp', 'out_udp', 'out_dns', 'out_other', 'in_tcp', 'in_udp', 'in_dns', 'in_other'];
const IFACE = 'umbra0';
/*
 * Two tunnels taking turns (Linux, version 7). The next webhost's tunnel comes up on the other
 * interface while the one in use goes on, and new connections move to it once it has shaken
 * hands: there is no moment without a tunnel. Connections that were open stay in the tunnel they
 * began in, by their source address (a rule of their own, and the old routes in a table of their
 * own), until the app says they are done ("drop"). Both names are in the firewall at all times.
 */
// (circuits, 1.17.0: circuit c takes turns on umbra<2c> and umbra<2c+1>; circuit 0 is umbra0 and umbra1)
const CIRCUITS = 3;
const IFACES = Array.from({ length: 2 * CIRCUITS }, (_, i) => 'umbra' + i);
const IF_SET = `{ ${IFACES.map((n) => `"${n}"`).join(', ')} }`;
const TURN_TABLE = Object.fromEntries(IFACES.map((n, i) => [n, 51828 + i]));
const slotsOf = (c) => ['umbra' + 2 * c, 'umbra' + (2 * c + 1)];
const TURN_PRIO = 5180;
/*
 * Linux: each connection that begins in a tunnel is marked with that tunnel (conntrack, by the
 * interface its first packet goes to), and its later packets are routed by that mark through its
 * tunnel's own table. (Not by source address: two webhosts may well give this computer the same
 * address in their tunnels.) Connections that begin outside the tunnels, to the local network or to
 * Umbra's own nodes, are not marked and go by the main routes as before.
 */
const TURN_MARK = Object.fromEntries(IFACES.map((n, i) => [n, 0x5180 + i]));
const TURNS_NFT = 'umbra_turns';
function turnsScript() {
  const hex = (n) => '0x' + n.toString(16);
  const keep = IFACES.map((n) => `    ct mark & 0xffff == ${hex(TURN_MARK[n])} meta mark set ${hex(TURN_MARK[n])}`);
  return [
    `table inet ${TURNS_NFT}`,
    `delete table inet ${TURNS_NFT}`,
    `table inet ${TURNS_NFT} {`,
    '  chain out {',
    '    type route hook output priority mangle; policy accept;',
    ...IFACES.map(
      (n) => `    ct state new oifname "${n}" ct mark & 0xffff == 0 ct mark set ct mark | ${hex(TURN_MARK[n])}`,
    ),
    ...keep,
    '  }',
    '  chain seen {',
    '    type filter hook prerouting priority mangle; policy accept;',
    ...keep,
    '  }',
    '}',
    '',
  ].join('\n');
}
const SHAKE_MS = 2500; // how long the next tunnel has to shake hands before new connections move to it anyway
const GUARD = 'umbra_guard';
// (the main rules every Mac comes with evaluate every anchor below com.apple)
const ANCHOR = 'com.apple/umbra_guard';
const MAX_NODES = 256;
const KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/;
const IP_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const EP_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}:\d{1,5}$/; // IPv4:port only, resolved by the app
const okKey = (k) => typeof k === 'string' && KEY_RE.test(k);
const okIp = (s) => typeof s === 'string' && IP_RE.test(s);
const CIDR_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/;
const okAllowed = (a) =>
  a === undefined ||
  (Array.isArray(a) && a.length >= 1 && a.length <= 400 && a.every((c) => c === '::/0' || CIDR_RE.test(c)));
const allowedOf = (p) => p.allowed || ['0.0.0.0/0', '::/0'];
const okEp = (s) => typeof s === 'string' && EP_RE.test(s) && +s.split(':')[1] > 0 && +s.split(':')[1] < 65536;
/** A list of "IPv4:port" (the Umbra nodes this app is linked to), or nothing. */
const okNodes = (a) => a === undefined || (Array.isArray(a) && a.length <= MAX_NODES && a.every(okEp));
/** Which app asked: a short hex name it makes up for itself, so that it can tell its own leftovers from another app's. */
const okOwner = (s) => s === undefined || s === null || (typeof s === 'string' && /^[0-9a-f]{8,64}$/.test(s));

/** The port of the app's own DNS server on 127.0.0.1, or nothing. */
const okPort = (p) => p === undefined || p === null || (Number.isInteger(p) && p > 1023 && p < 65536);
/** Which circuit (0 unless said): 0 .. CIRCUITS - 1. */
function okCircuit(c) {
  if (c === undefined || c === null) return 0;
  if (!Number.isInteger(c) || c < 0 || c >= CIRCUITS) throw new Error('invalid circuit');
  return c;
}

/** both: what the command printed as an error or a notice too (pfctl says some things only there). */
function realExec(cmd, args, input, both = false) {
  // (what Node gives a program as its input is a socket, and Linux lets nobody open a socket by its
  // name: "wg ... /dev/stdin" fails with "No such device or address". Through cat it is a pipe)
  const [file, list] = args.includes('/dev/stdin')
    ? ['/bin/sh', ['-c', 'cat | "$@"', 'sh', cmd, ...args]]
    : [cmd, args];
  return new Promise((resolve, reject) => {
    const p = execFile(file, list, { timeout: 20_000 }, (err, stdout, stderr) =>
      err
        ? reject(new Error(`${cmd} ${args[0] || ''}: ${String(stderr || err.message).trim()}`))
        : resolve(both ? `${stdout}\n${stderr}` : stdout),
    );
    if (input !== undefined && p.stdin) {
      p.stdin.on('error', () => {}); // (a command that is not installed: the error comes through the callback)
      p.stdin.write(input);
      p.stdin.end();
    }
  });
}

/** Whether a program is installed (the places a root service looks in). */
const installed = (name) =>
  ['/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/local/sbin', '/usr/local/bin'].some((d) =>
    fs.existsSync(path.join(d, name)),
  );

/**
 * The firewall rules, as one nftables script that replaces the table in a single step (there
 * is no moment without it). Every value in it has passed the patterns above.
 *
 *   dns       the tunnel's DNS server: DNS asked of anyone else is sent there instead. Only
 *             given while the tunnel has a peer; without it DNS is refused like the rest.
 *   dnsPort   the port of the app's own DNS server here: what this computer asks goes there
 *             (what a container or virtual machine asks still goes to `dns`)
 *   nodes     "ip:port" of the Umbra nodes this app opened links to
 *   inbound   "ip:port" of nodes that opened a link to this one: their address, our port
 *   endpoint  the tunnel's WireGuard endpoint, when it is not on this computer
 *   address   this computer's address inside the tunnel, while the interface is there: what
 *             is sent to it from anywhere but the tunnel (or this computer) is dropped. That
 *             is how someone on the local network feels for a tunnel from outside, to learn
 *             its address and what is open in it (CVE-2019-14899); wg-quick sets the same
 *             rule itself when it is given a default route, which Umbra's routes are not.
 */
function guardScript({ dns = null, dnsPort = null, nodes = [], inbound = [], endpoint = null, address = null } = {}) {
  if (dns !== null && !okIp(dns)) throw new Error('invalid DNS server');
  if (!okPort(dnsPort)) throw new Error('invalid DNS port');
  const addrs = address === null ? [] : Array.isArray(address) ? [...new Set(address)] : [address];
  if (!addrs.every(okIp) || addrs.length > IFACES.length || (address !== null && !addrs.length))
    throw new Error('invalid tunnel address');
  if (!okNodes(nodes) || !okNodes(inbound)) throw new Error('invalid node list');
  const eps = endpoint === null ? [] : Array.isArray(endpoint) ? [...new Set(endpoint)] : [endpoint];
  if (!eps.every(okEp) || eps.length > IFACES.length || (endpoint !== null && !eps.length))
    throw new Error('invalid endpoint');
  const pair = (e) => e.replace(/:(\d+)$/, ' . $1');
  const set = (name, list) => [
    `  set ${name} {`,
    '    type ipv4_addr . inet_service',
    ...(list.length ? [`    elements = { ${[...new Set(list)].map(pair).join(', ')} }`] : []),
    '  }',
  ];
  const refuse = ['    meta l4proto tcp reject with tcp reset', '    reject with icmpx type admin-prohibited'];
  const remotes = eps.filter((e) => !e.startsWith('127.')).map((e) => e.split(':'));
  const lines = [
    // (make sure it exists, delete it, write it again: one transaction)
    `table inet ${GUARD}`,
    `delete table inet ${GUARD}`,
    `table inet ${GUARD} {`,
    ...COUNTERS.map((c) => `  counter ${c} { }`),
    ...set('umbra_nodes', nodes),
    ...set('umbra_inbound', inbound),
    '  set local_nets {',
    '    type ipv4_addr',
    '    flags interval',
    // private and link-local addresses, local multicast, broadcast: nothing that is routed on the internet
    '    elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, 239.0.0.0/8, 255.255.255.255 }',
    '  }',
    '  chain guard_permit {',
    '    oifname "lo" accept',
    `    meta nfproto ipv4 oifname ${IF_SET} accept`,
    '    ip daddr . tcp dport @umbra_nodes accept',
    '    ip daddr . tcp sport @umbra_inbound accept',
    ...remotes.map(([ip, port]) => `    ip daddr ${ip} udp dport ${port} accept`),
    '    ip daddr @local_nets meta l4proto { tcp, udp } th dport != { 53, 853 } accept',
    '    ip daddr @local_nets meta l4proto != { tcp, udp } accept',
    '    udp sport 68 udp dport 67 accept',
    '    ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report } accept',
    '    ip6 saddr fe80::/10 ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept',
    '  }',
    '  chain guard_out {',
    '    type filter hook output priority filter; policy accept;',
    '    jump guard_permit',
    // (DNS that was just pointed at the tunnel's server: where it really leaves is checked in guard_post)
    ...(dns ? [`    ct status dnat ip daddr ${dns} meta l4proto { tcp, udp } th dport 53 accept`] : []),
    ...(dns && dnsPort
      ? [`    ct status dnat ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport ${dnsPort} accept`]
      : []),
    '    counter name kept',
    ...refuse,
    '  }',
    '  chain guard_forward {',
    '    type filter hook forward priority filter; policy accept;',
    '    jump guard_permit',
    '    counter name kept',
    ...refuse,
    '  }',
    // (what goes into the tunnel is counted here and nowhere else: every packet that leaves
    // passes this hook once, whether this computer made it or passed it on)
    '  chain guard_count_out {',
    '    meta l4proto { tcp, udp } th dport 53 counter name out_dns return',
    '    meta l4proto tcp counter name out_tcp return',
    '    meta l4proto udp counter name out_udp return',
    '    counter name out_other',
    '  }',
    '  chain guard_count_in {',
    '    meta l4proto { tcp, udp } th sport 53 counter name in_dns return',
    '    meta l4proto tcp counter name in_tcp return',
    '    meta l4proto udp counter name in_udp return',
    '    counter name in_other',
    '  }',
    '  chain guard_post {',
    '    type filter hook postrouting priority filter; policy accept;',
    `    meta nfproto ipv4 oifname ${IF_SET} jump guard_count_out`,
    '    jump guard_permit',
    '    counter name kept',
    '    drop',
    '  }',
    '  chain guard_seen {',
    // (it only counts: nothing is decided here)
    '    type filter hook prerouting priority filter; policy accept;',
    `    meta nfproto ipv4 iifname ${IF_SET} jump guard_count_in`,
    '  }',
    '  chain guard_source {',
    // what enters the tunnel carries the tunnel's address (the far end takes nothing else)
    '    type nat hook postrouting priority srcnat; policy accept;',
    `    meta nfproto ipv4 oifname ${IF_SET} masquerade`,
    '  }',
  ];
  if (dns)
    lines.push(
      '  chain guard_dns_out {',
      '    type nat hook output priority dstnat; policy accept;',
      dnsPort
        ? `    meta nfproto ipv4 oifname != "lo" meta l4proto { tcp, udp } th dport 53 redirect to :${dnsPort}`
        : `    meta nfproto ipv4 oifname != { "lo", ${IFACES.map((n) => `"${n}"`).join(', ')} } meta l4proto { tcp, udp } th dport 53 dnat ip to ${dns}`,
      '  }',
      '  chain guard_dns_in {',
      // (DNS passing through from a container or a virtual machine; not what is asked of this computer itself)
      '    type nat hook prerouting priority dstnat; policy accept;',
      `    meta nfproto ipv4 iifname != { "lo", ${IFACES.map((n) => `"${n}"`).join(', ')} } fib daddr type != local meta l4proto { tcp, udp } th dport 53 dnat ip to ${dns}`,
      '  }',
    );
  if (addrs.length)
    lines.push(
      '  chain guard_in {',
      '    type filter hook prerouting priority raw; policy accept;',
      // (not on the loopback, where nothing from outside arrives: the answers of the app's own
      // DNS server come back there under the address of the server that was asked)
      `    iifname != { "lo", ${IFACES.map((n) => `"${n}"`).join(', ')} } ip daddr ${addrs.length > 1 ? `{ ${addrs.join(', ')} }` : addrs[0]} fib saddr type != local drop`,
      '  }',
    );
  lines.push('}', '');
  return lines.join('\n');
}

/**
 * The same rules for macOS's pf, as the whole content of the anchor (pfctl replaces it in one
 * step). ifname: the tunnel's utun, once it is there. No rule keeps state: every packet is
 * judged by the rules as they are now, also one of a connection that was allowed a moment ago.
 */
function pfScript({ nodes = [], inbound = [], endpoint = null, address = null, ifname = null } = {}) {
  const list = (v) => (v === null ? [] : Array.isArray(v) ? [...new Set(v)] : [v]);
  const addrs = list(address);
  const ifs = list(ifname);
  const eps = list(endpoint);
  if (!addrs.every(okIp) || addrs.length > 2 || (address !== null && !addrs.length))
    throw new Error('invalid tunnel address');
  if (!okNodes(nodes) || !okNodes(inbound)) throw new Error('invalid node list');
  if (!eps.every(okEp) || eps.length > 2 || (endpoint !== null && !eps.length)) throw new Error('invalid endpoint');
  if (!ifs.every((n) => /^utun\d{1,4}$/.test(n)) || ifs.length > 2 || (ifname !== null && !ifs.length))
    throw new Error('invalid tunnel interface');
  const two = (e) => e.split(':');
  const remotes = eps.filter((e) => !e.startsWith('127.')).map(two);
  const local =
    '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/24, 239.0.0.0/8, 255.255.255.255 }';
  return [
    'pass out quick on lo0 all no state',
    ...ifs.map((n) => `pass out quick on ${n} inet all no state`),
    ...[...new Set(nodes)]
      .map(two)
      .map(([ip, port]) => `pass out quick inet proto tcp from any to ${ip} port ${port} no state`),
    ...[...new Set(inbound)]
      .map(two)
      .map(([ip, port]) => `pass out quick inet proto tcp from any port ${port} to ${ip} no state`),
    ...remotes.map(([ip, port]) => `pass out quick inet proto udp from any to ${ip} port ${port} no state`),
    'block return out quick proto { tcp, udp } from any to any port { 53, 853 } label "kept"',
    `pass out quick inet from any to ${local} no state`,
    'pass out quick inet proto udp from any port 68 to any port 67 no state',
    'pass out quick inet6 proto icmp6 from any to { fe80::/10, ff02::/16 } icmp6-type { routersol, neighbrsol, neighbradv } no state',
    'pass out quick inet6 proto udp from fe80::/10 port 546 to { fe80::/10, ff02::/16 } port 547 no state',
    'block return out quick all label "kept"',
    // (someone on the local network feeling for the tunnel's address from outside: see guardScript)
    ...(ifs.length && addrs.length
      ? [
          'pass in quick on lo0 all no state',
          // (pf's "on !" takes one interface: with two tunnels, what reaches an address of theirs on any other is dropped)
          ...(ifs.length === 1
            ? addrs.map((a) => `block drop in quick on ! ${ifs[0]} inet from any to ${a}`)
            : [
                ...ifs.map((n) => `pass in quick on ${n} inet from any to { ${addrs.join(', ')} } no state`),
                `block drop in quick inet from any to { ${addrs.join(', ')} }`,
              ]),
        ]
      : []),
    '',
  ].join('\n');
}

/** Only the two lists of nodes, replaced in one step (the rules stay as they are). */
function nodesScript({ nodes = [], inbound = [] } = {}) {
  if (!okNodes(nodes) || !okNodes(inbound)) throw new Error('invalid node list');
  const pair = (e) => e.replace(/:(\d+)$/, ' . $1');
  const lines = [];
  for (const [name, list] of [
    ['umbra_nodes', nodes],
    ['umbra_inbound', inbound],
  ]) {
    lines.push(`flush set inet ${GUARD} ${name}`);
    if (list.length) lines.push(`add element inet ${GUARD} ${name} { ${[...new Set(list)].map(pair).join(', ')} }`);
  }
  return lines.join('\n') + '\n';
}

class VpnHelper {
  /**
   * @param {{confDir?: string, exec?: Function, platform?: string, stateFile?: string|null,
   *          has?: (program: string) => boolean, firewall?: boolean}} [o]
   *   stateFile: where "the kill switch is on, and who asked" is kept for a restart of the
   *   helper (a folder that a reboot empties, like the rules themselves); firewall: false
   *   leaves the firewall out altogether
   */
  constructor({
    confDir = process.platform === 'darwin' ? '/usr/local/etc/wireguard' : '/etc/wireguard',
    exec = realExec,
    platform = process.platform,
    stateFile = null,
    has = installed,
    firewall = true,
    nameDir = '/var/run/wireguard',
    dnsFile = '/var/db/umbra-vpn-dns.json',
  } = {}) {
    this.confDir = confDir;
    this.nameDir = nameDir; // (macOS: where wg-quick notes which utun stands for the tunnel)
    this.dnsFile = dnsFile; // (macOS: the DNS servers to go back to)
    this.exec = exec;
    this.platform = platform;
    this.stateFile = stateFile;
    this.has = has;
    this.state = { up: false, peer: null, killSwitch: false, address: null, dnsBy: null };
    this.iface = null; // interface settings kept for a restart when the route mode changes
    this.allowed = null; // AllowedIPs the routes currently match
    this.owner = null; // the app that last brought the tunnel up or asked for the firewall
    // the firewall: whether it can be used here, whether it is loaded, whether it was asked to
    // stay without a tunnel (kill switch), and what is in it
    this.guard = {
      available: (platform === 'linux' || platform === 'darwin') && firewall !== false ? null : false, // null: not tried yet
      reason: firewall === false ? 'turned off' : null,
      token: null, // (macOS: pf stays on for as long as someone holds a token; this is ours)
      on: false,
      armed: false,
      adopted: false,
      dns: null, // the DNS server that DNS is sent to (only while the tunnel has a peer)
      endpoint: null,
      address: null, // this computer's address in the tunnel (only while the interface is there)
      nodes: [],
      inbound: [],
      script: null, // the script the loaded table was written from
      restored: 0,
    };
    this.queue = Promise.resolve();
    this.relay = null; // (macOS) port 53 of 127.0.0.1, handed on to the app's own DNS server
    // what tables that have since been replaced or removed had counted (a new table starts at zero)
    this.carried = {};
    this.cur = IFACE; // (Linux) the interface new connections go into: umbra0 or umbra1
    this.turned = false; // (Linux) "take" has set up a second interface or its rules
    this.extra = new Map(); // (Linux) circuit 1, 2 ... -> {cur, old, peer, address, allowed}: the circuits after the first
    this.spareMade = false; // (Linux) umbra1 was made (by this helper, or by one that was killed: not known, so null at adopt)
    this.marks = null; // (Linux) connections are marked with their tunnel: true, false (it could not be done), null (not yet)
    this.old = null; // (Linux) the tunnel before, kept for the connections it has: {ifname, peer, address, allowed}
  }

  /**
   * Run one command after the previous one has finished, whoever sent it. Two at once (a
   * "down" while an "up" is still bringing the interface up) could leave the interface,
   * its routes and the kill switch in a mixed state.
   */
  run(cmd) {
    const p = this.queue.then(() => this.handle(cmd));
    this.queue = p.catch(() => {});
    return p;
  }

  /**
   * The tunnel interface as the system names it: umbra0, or on macOS the utun that stands for
   * it. Routes, and WireGuard's own "wg" command, know the tunnel by this name only (on macOS
   * "wg set umbra0" finds nothing: wg-quick alone knows the other name).
   */
  _ifname(name = this.cur) {
    if (this.platform !== 'darwin') return name;
    let ifn = '';
    try {
      ifn = fs.readFileSync(path.join(this.nameDir, `${name}.name`), 'utf8').trim();
    } catch (_) {
      /* no such file: the interface is not up */
    }
    if (!/^utun\d{1,4}$/.test(ifn)) throw new Error('cannot find the tunnel interface');
    return ifn;
  }

  /**
   * When the tunnel moves to another webhost the set of addresses kept outside it
   * changes too, so the system routes must change with it (wg-quick only sets them
   * at "up"). New routes are added before old ones are removed: no gap where traffic
   * could leave outside the tunnel.
   */
  async _updateRoutes(oldList, newList, phase) {
    const v4 = (l) => new Set((l || []).filter((c) => c !== '::/0'));
    const o = v4(oldList);
    const n = v4(newList);
    const add = phase === 'remove' ? [] : [...n].filter((c) => !o.has(c));
    const del = phase === 'add' ? [] : [...o].filter((c) => !n.has(c));
    if (!add.length && !del.length) return;
    if (this.platform === 'darwin') {
      const ifn = this._ifname();
      for (const c of add)
        await this.exec('route', ['-q', '-n', 'add', '-inet', c, '-interface', ifn]).catch(() =>
          this.exec('route', ['-q', '-n', 'change', '-inet', c, '-interface', ifn]),
        );
      for (const c of del)
        await this.exec('route', ['-q', '-n', 'delete', '-inet', c, '-interface', ifn]).catch(() => {});
    } else {
      const dev = this._ifname();
      for (const c of add) await this.exec('ip', ['-4', 'route', 'replace', c, 'dev', dev]);
      for (const c of del) await this.exec('ip', ['-4', 'route', 'del', c, 'dev', dev]).catch(() => {});
      // (and in its own table, which its connections go by)
      if (this.marks) {
        const t = String(TURN_TABLE[dev]);
        for (const c of add) await this.exec('ip', ['-4', 'route', 'replace', c, 'dev', dev, 'table', t]);
        for (const c of del) await this.exec('ip', ['-4', 'route', 'del', c, 'dev', dev, 'table', t]).catch(() => {});
      }
    }
  }

  /**
   * wg-quick sets DNS through resolvconf on Linux; only ask for it where it will work. On macOS
   * this helper does it itself (_macDns): there wg-quick sets the system's servers again two
   * seconds after every change of a route, also when it has just put the old ones back because
   * the tunnel ended. What then stayed was a server that nobody runs any more, for good.
   */
  _quickDns() {
    return this.platform !== 'darwin' && this.has('resolvconf');
  }

  /* ---------- macOS: the system's DNS servers ---------- */

  /** What the system used before: on disk, so that a crash or a power cut does not lose it. */
  _dnsRecord() {
    try {
      const j = JSON.parse(fs.readFileSync(this.dnsFile, 'utf8'));
      const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
      if (j && Array.isArray(j.services))
        return {
          ours: list(j.ours),
          services: j.services
            .filter((s) => s && typeof s.name === 'string')
            .map((s) => ({ name: s.name, dns: list(s.dns), search: list(s.search) })),
        };
    } catch (_) {
      /* none */
    }
    return { ours: [], services: [] };
  }
  /** One setting of a network service: [] when it has none ("There aren't any ... set on Wi-Fi."). */
  async _netGet(what, name) {
    const out = String(await this.exec('networksetup', [what, name])).trim();
    return out && !out.includes(' ') ? out.split(/\s*\n\s*/) : [];
  }
  /** Point every network service at this server; whether any is. */
  async _macDns(server) {
    const rec = this._dnsRecord();
    const names = String(await this.exec('networksetup', ['-listallnetworkservices']))
      .split('\n')
      .slice(1) // (a line that explains the asterisk)
      .map((l) => l.replace(/^\*/, '').trim())
      .filter(Boolean);
    if (!names.length) return false;
    if (!rec.ours.includes(server)) rec.ours.push(server);
    for (const name of names)
      if (!rec.services.some((s) => s.name === name))
        try {
          let dns = await this._netGet('-getdnsservers', name);
          // (this helper holds port 53 of 127.0.0.1 now: whoever left that here is gone)
          if (server === '127.0.0.1' && dns.join() === server) dns = [];
          rec.services.push({ name, dns, search: await this._netGet('-getsearchdomains', name) });
        } catch (_) {
          /* a service that cannot be asked is left as it is */
        }
    fs.mkdirSync(path.dirname(this.dnsFile), { recursive: true });
    fs.writeFileSync(this.dnsFile, JSON.stringify(rec), { mode: 0o600 }); // (first: no change that is not on record)
    let done = 0;
    for (const s of rec.services)
      if (names.includes(s.name))
        try {
          await this.exec('networksetup', ['-setdnsservers', s.name, server]);
          await this.exec('networksetup', ['-setsearchdomains', s.name, 'Empty']);
          done++;
        } catch (_) {
          /* the others count */
        }
    return done > 0;
  }
  /** Put back what the system used before, where it still has what this helper set; and look that it is so. */
  async _macDnsBack() {
    if (this.platform !== 'darwin' || !fs.existsSync(this.dnsFile)) return;
    const rec = this._dnsRecord();
    const left = [];
    for (const s of rec.services) {
      const orNone = (v) => (v.length ? v : ['Empty']);
      try {
        // (servers that the user has set meanwhile stay)
        for (let i = 0; i < 3 && rec.ours.includes((await this._netGet('-getdnsservers', s.name)).join()); i++) {
          await this.exec('networksetup', ['-setdnsservers', s.name, ...orNone(s.dns)]);
          if (rec.ours.includes(s.dns.join())) break; // (the same before as while the VPN was on)
        }
        if (s.search.length && !(await this._netGet('-getsearchdomains', s.name)).length)
          await this.exec('networksetup', ['-setsearchdomains', s.name, ...s.search]);
      } catch (_) {
        left.push(s); // (tried again when the helper starts next, or the VPN ends next)
      }
    }
    // (a service that is no longer there cannot be asked: it does not keep the record for ever)
    const names = left.length
      ? String(await this.exec('networksetup', ['-listallnetworkservices']).catch(() => '')).split('\n')
      : [];
    const again = left.filter((s) => names.some((l) => l.replace(/^\*/, '').trim() === s.name));
    if (again.length) fs.writeFileSync(this.dnsFile, JSON.stringify({ ...rec, services: again }), { mode: 0o600 });
    else fs.rmSync(this.dnsFile, { force: true });
  }

  _conf(c) {
    const lines = ['[Interface]', `PrivateKey = ${c.privateKey}`, `Address = ${c.address}/32`];
    if (c.dns && this._quickDns()) lines.push(`DNS = ${c.dns}`);
    lines.push(
      '',
      '[Peer]',
      `PublicKey = ${c.peer.publicKey}`,
      `PresharedKey = ${c.peer.psk}`,
      `Endpoint = ${c.peer.endpoint}`,
      `AllowedIPs = ${allowedOf(c.peer).join(', ')}`,
      'PersistentKeepalive = 25',
      '',
    );
    return lines.join('\n');
  }

  /**
   * Point the system's DNS at the tunnel's server, and say how it was done. wg-quick does it
   * where resolvconf is installed. Where it is not (a stock Ubuntu desktop), systemd-resolved
   * is told the same two things resolvconf would have told it. Failing both, the firewall
   * still sends every DNS question into the tunnel; with neither, the system keeps asking
   * whoever it asked before, which on most home networks is the router, outside the tunnel.
   */
  async _dns(c) {
    if (!c.dns) return null;
    if (this._quickDns()) return 'wg-quick';
    if (this.platform === 'darwin')
      try {
        if (await this._macDns(c.dns)) return 'the system settings';
      } catch (_) {
        /* the firewall, if there is one, still refuses every other server */
      }
    if (this.platform === 'linux' && this.has('resolvectl'))
      try {
        await this.exec('resolvectl', ['dns', this._ifname(), c.dns]);
        await this.exec('resolvectl', ['domain', this._ifname(), '~.']);
        return 'resolved';
      } catch (_) {
        /* not running: the firewall, if there is one */
      }
    return this.guard.on && this.guard.dns ? 'firewall' : 'none';
  }

  /**
   * The next webhost gives this computer another address in its tunnel, and takes packets from
   * that address only; and each tunnel has a WireGuard key of its own. (Until version 4 the
   * address of the first tunnel stayed: with the kill switch, where the interface stays up
   * between tunnels, nothing came through the ones after it.) Called with no peer on the
   * interface, so nothing leaves it in between.
   */
  async _renew(cmd, routes = []) {
    if (cmd.privateKey)
      await this.exec('wg', ['set', this._ifname(), 'private-key', '/dev/stdin'], cmd.privateKey + '\n');
    const was = this.state.address;
    if (cmd.address && cmd.address !== was) {
      const ifn = this._ifname();
      if (this.platform === 'darwin') {
        await this.exec('ifconfig', [ifn, 'inet', `${cmd.address}/32`, cmd.address, 'alias']);
        if (was) await this.exec('ifconfig', [ifn, 'inet', was, '-alias']).catch(() => {});
        // (On macOS a route belongs to an address, not only to an interface: those made with the
        // old one are gone or lead nowhere now, and "route change" leaves them so. Each is taken
        // out and made again. Meanwhile the firewall stops what would leave by the default route.)
        for (const c of routes) {
          await this.exec('route', ['-q', '-n', 'delete', '-inet', c, '-interface', ifn]).catch(() => {});
          await this.exec('route', ['-q', '-n', 'add', '-inet', c, '-interface', ifn]);
        }
      } else {
        await this.exec('ip', ['-4', 'address', 'replace', `${cmd.address}/32`, 'dev', this._ifname()]);
        if (was) await this.exec('ip', ['-4', 'address', 'del', `${was}/32`, 'dev', this._ifname()]).catch(() => {});
      }
      this.state.address = cmd.address;
    }
    if (cmd.dns && this.iface && cmd.dns !== this.iface.dns) {
      this.iface.dns = cmd.dns;
      this.state.dnsBy = await this._dns({ dns: cmd.dns });
    }
    if (this.iface)
      Object.assign(this.iface, { address: this.state.address }, cmd.privateKey && { privateKey: cmd.privateKey });
  }

  _checkPeer(p) {
    if (!p || !okKey(p.publicKey) || !okKey(p.psk) || !okEp(p.endpoint) || !okAllowed(p.allowed))
      throw new Error('invalid peer');
  }

  /* ---------- the firewall ---------- */

  /** Whether the firewall can be used on this computer (asked once). */
  async _canGuard() {
    if (this.guard.available !== null) return this.guard.available;
    if (this.platform === 'darwin') {
      try {
        const main = await this.exec('pfctl', ['-sr'], undefined, true);
        this.guard.available = /^\s*anchor "com\.apple\/\*"/m.test(String(main));
        // (a program that put its own main rules in place: an anchor of ours would never be looked at)
        if (!this.guard.available)
          this.guard.reason = "the system's main firewall rules were replaced by another program";
      } catch (e) {
        this.guard.available = false;
        this.guard.reason = e.message;
      }
      return this.guard.available;
    }
    try {
      await this.exec('nft', ['--version']);
      this.guard.available = true;
    } catch (e) {
      this.guard.available = false;
      this.guard.reason = /ENOENT|not found/i.test(e.message)
        ? 'nftables (the nft command) is not installed'
        : e.message;
    }
    return this.guard.available;
  }

  /**
   * Give nft a script. From a file that only root can read, not on its standard input: nft
   * 1.0.9 takes a file or a pipe there and nothing else, and what Node hands a child process
   * is neither.
   */
  async _nft(script) {
    fs.mkdirSync(this.confDir, { recursive: true, mode: 0o700 });
    const file = path.join(this.confDir, 'umbra-guard.nft');
    fs.writeFileSync(file, script, { mode: 0o600 });
    try {
      await this.exec('nft', ['-f', file]);
    } finally {
      fs.rmSync(file, { force: true });
    }
  }

  /**
   * What the loaded table has counted so far, by counter: {} with no table loaded, null if it
   * cannot be read (an nft without JSON output, or one that fails).
   */
  async _countsNow() {
    const now = {};
    if (this.platform === 'darwin') return this.guard.on ? null : now;
    if (!this.guard.on) return now;
    try {
      const j = JSON.parse(await this.exec('nft', ['-j', 'list', 'counters', 'table', 'inet', GUARD]));
      if (!j || !Array.isArray(j.nftables)) return null;
      const whole = (x) => Number.isSafeInteger(x) && x >= 0;
      for (const o of j.nftables) {
        const c = o && o.counter;
        if (c && COUNTERS.includes(c.name) && whole(c.packets) && whole(c.bytes))
          now[c.name] = { packets: c.packets, bytes: c.bytes };
      }
    } catch (_) {
      return null;
    }
    return now;
  }

  /** Take along what a table counted, once it has been replaced or removed. */
  _carry(had) {
    for (const [name, c] of Object.entries(had || {})) {
      const a = this.carried[name] || { packets: 0, bytes: 0 };
      this.carried[name] = { packets: a.packets + c.packets, bytes: a.bytes + c.bytes };
    }
  }

  /**
   * The counts since this helper started: those of the loaded table and of the tables before
   * it. Null where the loaded table cannot be read: a figure that leaves part out is not given.
   */
  async _counts() {
    const now = await this._countsNow();
    if (!now) return null;
    const out = {};
    for (const name of COUNTERS) {
      const a = this.carried[name] || { packets: 0, bytes: 0 };
      const b = now[name] || { packets: 0, bytes: 0 };
      out[name] = { packets: a.packets + b.packets, bytes: a.bytes + b.bytes };
    }
    return out;
  }

  /**
   * macOS: put the rules in the anchor, and see that pf is on. The first time, every
   * connection pf knows is forgotten: one it had allowed before would go on past the rules.
   */
  async _pf(script) {
    fs.mkdirSync(this.confDir, { recursive: true, mode: 0o700 });
    const file = path.join(this.confDir, 'umbra-guard.pf');
    fs.writeFileSync(file, script, { mode: 0o600 });
    try {
      await this.exec('pfctl', ['-a', ANCHOR, '-f', file]);
    } finally {
      fs.rmSync(file, { force: true });
    }
    if (this.guard.token) return;
    const said = String(await this.exec('pfctl', ['-E'], undefined, true));
    const m = /Token\s*:\s*(\d{1,20})/.exec(said);
    if (!m) {
      await this.exec('pfctl', ['-a', ANCHOR, '-F', 'all']).catch(() => {});
      throw new Error('pf could not be turned on');
    }
    this.guard.token = m[1];
    await this.exec('pfctl', ['-F', 'states']).catch(() => {});
  }
  async _pfOff() {
    await this.exec('pfctl', ['-a', ANCHOR, '-F', 'all']);
    if (this.guard.token) await this.exec('pfctl', ['-X', this.guard.token]).catch(() => {});
    this.guard.token = null;
  }
  /** macOS: whether the rules are loaded and pf is on. */
  async _pfThere() {
    const rules = String(await this.exec('pfctl', ['-a', ANCHOR, '-sr']));
    const info = String(await this.exec('pfctl', ['-si'], undefined, true));
    return /block return out quick/.test(rules) && /Status:\s*Enabled/.test(info);
  }

  /** Load the firewall, or change it to these settings. Throws if the system refuses it: what was loaded before then still is. */
  async _guardApply({
    dns = null,
    dnsPort = (this.iface && this.iface.dnsPort) || null,
    endpoint = null,
    address = null,
    names = null, // (macOS) the tunnels to let out, where they are not the one in use and the one before
  } = {}) {
    const mac = this.platform === 'darwin';
    let ifname = null;
    if (mac && address) {
      const ifs = [];
      for (const n of names || this._names())
        try {
          if (n) ifs.push(this._ifname(n));
        } catch (_) {
          /* not up yet: written again once it is */
        }
      ifname = ifs.length ? ifs : null;
    }
    const script = mac
      ? pfScript({ nodes: this.guard.nodes, inbound: this.guard.inbound, endpoint, address, ifname })
      : guardScript({
          dns,
          dnsPort: dns ? dnsPort : null,
          nodes: this.guard.nodes,
          inbound: this.guard.inbound,
          endpoint,
          address,
        });
    if (this.guard.on && script === this.guard.script) return;
    const had = await this._countsNow();
    await (mac ? this._pf(script) : this._nft(script));
    this._carry(had);
    this.guard.on = true;
    this.guard.adopted = false;
    this.guard.dns = dns;
    this.guard.endpoint = endpoint;
    this.guard.address = address;
    this.guard.script = script;
    this._remember();
  }

  async _guardOff() {
    if (this.guard.available === false && !this.guard.on) return;
    const had = await this._countsNow();
    if (this.platform === 'darwin') await this._pfOff();
    else await this._nft(`table inet ${GUARD}\ndelete table inet ${GUARD}\n`);
    this._carry(had);
    this.guard.on = false;
    this.guard.adopted = false;
    this.guard.dns = null;
    this.guard.endpoint = null;
    this.guard.address = null;
    this.guard.script = null;
    this._remember();
  }

  /**
   * The table can be taken away from outside: a tool that reloads "the firewall" by clearing
   * every rule on the system takes this one with them. So whenever the app asks how things
   * stand, the helper looks, and puts the table back if it is gone (and says that it did).
   */
  async _guardCheck() {
    if (!this.guard.on) return;
    try {
      if (this.platform !== 'darwin') {
        await this.exec('nft', ['list', 'table', 'inet', GUARD]);
        return;
      }
      if (await this._pfThere()) return;
      this.guard.token = null; // (pf was turned off, or our rules taken out: a new token)
    } catch (_) {
      /* gone */
    }
    this.guard.script = null;
    this.guard.restored++;
    try {
      await this._guardApply({ dns: this.guard.dns, endpoint: this.guard.endpoint, address: this.guard.address });
    } catch (e) {
      this.guard.on = false;
      this.guard.available = false;
      this.guard.reason = e.message;
    }
  }

  /** The firewall as it should be with no tunnel: still there if it was asked to stay, gone if not. */
  async _guardSettle() {
    if (this.guard.armed) await this._guardApply({ dns: null });
    else if (this.guard.on) await this._guardOff();
  }

  /** Take these lists of nodes (when given) as the ones the firewall lets through. */
  _takeNodes(cmd) {
    if (!okNodes(cmd.nodes) || !okNodes(cmd.inbound) || !okOwner(cmd.owner))
      throw new Error('invalid firewall settings');
    if (cmd.nodes) this.guard.nodes = cmd.nodes.slice();
    if (cmd.inbound) this.guard.inbound = cmd.inbound.slice();
  }

  _guardInfo() {
    const g = this.guard;
    return {
      available: g.available === null ? this.platform === 'linux' || this.platform === 'darwin' : g.available,
      reason: g.available === false ? g.reason : null,
      on: g.on,
      armed: g.armed,
      adopted: g.adopted,
      dns: g.dns,
      nodes: g.nodes.length,
      inbound: g.inbound.length,
      restored: g.restored, // times the table was found gone and put back
    };
  }

  /** Keep "the kill switch is on, and for whom" where a restarted helper finds it. */
  _remember() {
    if (!this.stateFile) return;
    try {
      if (this.guard.on || this.state.up)
        fs.writeFileSync(
          this.stateFile,
          JSON.stringify({
            owner: this.owner,
            armed: this.guard.armed,
            guard: this.guard.on,
            up: this.state.up,
            ...(this.turned ? { turned: true } : {}),
            ...(this.guard.token ? { token: this.guard.token } : {}),
            nodes: this.guard.nodes,
            inbound: this.guard.inbound,
          }),
          { mode: 0o600 },
        );
      else fs.rmSync(this.stateFile, { force: true });
    } catch (_) {
      /* a restart then starts from nothing */
    }
  }

  /**
   * What a helper that was killed left behind. Its tunnel is taken down: the app it carried
   * WireGuard for is not known to still be there. A firewall that was asked to stay without a
   * tunnel (kill switch) stays, with the lists it has; one that only went with the tunnel
   * goes with it.
   */
  async adopt() {
    let saved = {};
    try {
      if (this.stateFile) saved = JSON.parse(fs.readFileSync(this.stateFile, 'utf8')) || {};
    } catch (_) {
      /* none */
    }
    const file = path.join(this.confDir, IFACE + '.conf');
    if (fs.existsSync(file)) {
      await this.exec('wg-quick', ['down', file]).catch(() => {});
      fs.rmSync(file, { force: true });
      // (and the second interface and its rules, where it had set them up)
      if (saved.turned) {
        this.spareMade = null;
        await this._turnsDown().catch(() => {});
      }
    }
    await this._macDnsBack().catch(() => {});
    if (!['linux', 'darwin'].includes(this.platform) || this.guard.available === false) return;
    let table = false;
    try {
      if (this.platform === 'darwin') {
        table = /block return out quick/.test(String(await this.exec('pfctl', ['-a', ANCHOR, '-sr'])));
        if (table && /^\d{1,20}$/.test(saved.token || '')) this.guard.token = saved.token;
      } else {
        await this.exec('nft', ['list', 'table', 'inet', GUARD]);
        table = true;
      }
    } catch (_) {
      /* no table (or no nft: asked again when it is needed) */
    }
    if (!table) return this._remember();
    this.guard.available = true;
    if (saved.armed) {
      this.guard.on = true;
      this.guard.armed = true;
      this.guard.adopted = true;
      this.owner = okOwner(saved.owner) ? saved.owner || null : null;
      // (the lists that are in the table, so that writing it again leaves the same links through)
      if (Array.isArray(saved.nodes) && okNodes(saved.nodes)) this.guard.nodes = saved.nodes;
      if (Array.isArray(saved.inbound) && okNodes(saved.inbound)) this.guard.inbound = saved.inbound;
      this._remember();
    } else await this._guardOff().catch(() => {});
  }

  /**
   * The DNS server to give the system: the one the app named, or on macOS 127.0.0.1 once this
   * helper listens there for the app's own server. (Where it cannot, as when another program
   * has the port, DNS goes to the named server through the tunnel as before.)
   */
  async _dnsFor(cmd) {
    if (this.platform !== 'darwin') return cmd.dns;
    if (!cmd.dnsPort) return (this._dnsStop(), cmd.dns);
    try {
      await this._dnsServe(cmd.dnsPort);
      return '127.0.0.1';
    } catch (_) {
      this._dnsStop();
      return cmd.dns;
    }
  }
  /** Whether this computer's DNS ends at the app's own server now. */
  _ownDns() {
    if (this.platform === 'darwin') return !!this.relay;
    return this.guard.on && !!this.guard.dns && !!(this.iface && this.iface.dnsPort);
  }
  async _dnsServe(to, port = 53) {
    if (this.relay) return void (this.relay.to = to);
    const r = (this.relay = { to, udp: dgram.createSocket('udp4'), tcp: null, links: new Set(), asks: 0 });
    r.udp.on('message', (m, from) => {
      if (r.asks >= 256) return;
      r.asks++;
      const s = dgram.createSocket('udp4');
      let open = true;
      const end = () => {
        if (!open) return;
        open = false;
        r.asks--;
        clearTimeout(t);
        s.close();
      };
      const t = setTimeout(end, 10_000);
      s.on('error', end);
      s.on('message', (a, who) => {
        if (who.port !== r.to || who.address !== '127.0.0.1') return;
        if (this.relay === r) r.udp.send(a, from.port, from.address, () => {});
        end();
      });
      s.send(m, r.to, '127.0.0.1', (e) => e && end());
    });
    await new Promise((resolve, reject) => {
      r.udp.once('error', reject);
      r.udp.bind({ port, address: '127.0.0.1', exclusive: true }, () => resolve());
    });
    r.udp.on('error', () => {});
    r.tcp = net.createServer((a) => {
      const b = net.connect(r.to, '127.0.0.1');
      for (const [x, y] of [
        [a, b],
        [b, a],
      ]) {
        r.links.add(x);
        x.setTimeout(15_000, () => x.destroy());
        x.on('error', () => y.destroy());
        x.on('close', () => (r.links.delete(x), y.destroy()));
        x.pipe(y);
      }
    });
    r.tcp.maxConnections = 64;
    await new Promise((resolve, reject) => {
      r.tcp.once('error', reject);
      r.tcp.listen({ port, host: '127.0.0.1', exclusive: true }, () => resolve());
    });
    r.tcp.on('error', () => {});
  }
  _dnsStop() {
    const r = this.relay;
    if (!r) return;
    this.relay = null;
    try {
      r.udp.close();
    } catch (_) {
      /* was not open */
    }
    if (r.tcp) r.tcp.close(() => {});
    for (const s of r.links) s.destroy();
  }


  /* ---------- Linux: two tunnels taking turns ---------- */

  /** This computer's addresses in its tunnels: the one in use, and the one before while it is kept. */
  _addrs() {
    const a = [this.state.address, this.old && this.old.address];
    for (const e of this.extra.values()) a.push(e.address, e.old && e.old.address);
    const b = [...new Set(a.filter(Boolean))];
    return b.length ? b : null;
  }

  /** The WireGuard endpoints the firewall lets through: this one, and that of the tunnel before while it is kept. */
  _eps(ep) {
    const a = [ep, this.old && this.old.peer.endpoint];
    for (const e of this.extra.values()) a.push(e.peer && e.peer.endpoint, e.old && e.old.peer.endpoint);
    const b = [...new Set(a.filter(Boolean))];
    return b.length > 1 ? b : b[0] || null;
  }

  /** (macOS) every tunnel interface that may carry traffic now: each circuit's, and the one before of each. */
  _names() {
    const a = [this.cur, this.old && this.old.ifname];
    for (const e of this.extra.values()) if (e.peer || e.old) a.push(e.peer && e.cur, e.old && e.old.ifname);
    return [...new Set(a.filter(Boolean))];
  }

  /** Whether "take" can keep two tunnels side by side here (else it does what "set-peer" does). */
  _turns() {
    return (this.platform === 'linux' && this.marks !== false) || this.platform === 'darwin';
  }

  /** The routes of one tunnel, in its own table (what connections marked with it go by). */
  async _fill(ifname, allowed) {
    const table = TURN_TABLE[ifname];
    const lines = allowed.filter((c) => c !== '::/0').map((c) => `route replace ${c} dev ${ifname} table ${table}`);
    await this.exec('ip', ['-4', 'route', 'flush', 'table', String(table)]).catch(() => {});
    await this._ipBatch(lines);
  }

  /**
   * Linux, once the first tunnel is up: connections are marked from the start, so that every one of
   * them can stay in its tunnel at the first change too. Where it cannot be set up (no nftables),
   * "take" does what "set-peer" does.
   */
  async _marksUp() {
    if (this.platform !== 'linux' || this.marks === false) return;
    try {
      fs.mkdirSync(this.confDir, { recursive: true, mode: 0o700 });
      const file = path.join(this.confDir, 'umbra-turns.nft');
      fs.writeFileSync(file, turnsScript(), { mode: 0o600 });
      try {
        await this.exec('nft', ['-f', file]);
      } finally {
        fs.rmSync(file, { force: true });
      }
      this.turned = true;
      this._remember();
      for (const n of IFACES) {
        await this.exec('ip', ['-4', 'rule', 'del', 'priority', String(TURN_PRIO + IFACES.indexOf(n))]).catch(() => {});
        await this.exec('ip', [
          '-4',
          'rule',
          'add',
          'priority',
          String(TURN_PRIO + IFACES.indexOf(n)),
          'fwmark',
          `0x${TURN_MARK[n].toString(16)}/0xffff`,
          'lookup',
          String(TURN_TABLE[n]),
        ]);
      }
      await this._fill(IFACE, this.allowed || []);
      await this._loose(IFACE);
      this.marks = true;
    } catch (_) {
      this.marks = false;
      await this._turnsDown().catch(() => {});
    }
  }
  /** Replies of a connection come in by the tunnel it is in, which need not be the one the main routes name. */
  async _loose(ifname) {
    await this.exec('sysctl', ['-qw', `net.ipv4.conf.${ifname}.rp_filter=2`]).catch(() => {});
  }


  /** Routes as one batch for ip: each line is a whole command ("route replace ..."). */
  async _ipBatch(lines) {
    if (lines.length) await this.exec('ip', ['-4', '-force', '-batch', '-'], lines.join('\n') + '\n');
  }

  /** The connections with this source address go on in this interface's tunnel, whatever the main routes say. */
  async _stick(ifname, address, allowed) {
    if (this.platform === 'darwin') {
      // (macOS: routes scoped to the old utun; a connection whose address is that utun's is sent by them)
      const ifn = this._ifname(ifname);
      for (const c of allowed.filter((x) => x !== '::/0'))
        await this.exec('route', ['-q', '-n', 'add', '-inet', '-ifscope', ifn, c, '-interface', ifn]).catch(() => {});
      return;
    }
    // (Linux: its connections carry its mark, and its table has its routes since it was set up)
    void address;
    void allowed;
  }

  /** What _stick set up for this interface, taken away again. */
  async _unstick(ifname, address, allowed = null) {
    if (this.platform === 'darwin') {
      if (!allowed) return;
      let ifn;
      try {
        ifn = this._ifname(ifname);
      } catch (_) {
        return; // (the utun is gone, and its routes with it)
      }
      for (const c of allowed.filter((x) => x !== '::/0'))
        await this.exec('route', ['-q', '-n', 'delete', '-inet', '-ifscope', ifn, c, '-interface', ifn]).catch(() => {});
      return;
    }
    void address;
    await this.exec('ip', ['-4', 'route', 'flush', 'table', String(TURN_TABLE[ifname])]).catch(() => {});
  }

  /** The main routes (new connections) into this interface, and those it does not have out of them. */
  async _routesTo(ifname, next, was) {
    const v4 = (l) => (l || []).filter((c) => c !== '::/0');
    const keep = new Set(v4(next));
    if (this.platform === 'darwin') {
      const ifn = this._ifname(ifname);
      for (const c of v4(next)) await this._macMove(c, ifn);
      for (const c of v4(was).filter((x) => !keep.has(x)))
        await this.exec('route', ['-q', '-n', 'delete', '-inet', c]).catch(() => {});
      return;
    }
    await this._ipBatch([
      ...v4(next).map((c) => `route replace ${c} dev ${ifname}`),
      ...v4(was)
        .filter((c) => !keep.has(c))
        .map((c) => `route del ${c}`),
    ]);
  }

  /**
   * (macOS) A route into this utun, from wherever it led. "route change" keeps a route on the interface it
   * was on, and "route add" of one that is there already says it did and changes nothing (seen on a real
   * Mac), so it moves by way of its two halves: they go into the utun first (more specific, they win at
   * once), then the route itself goes and comes anew in the utun, then the halves go. At no moment does the
   * prefix lack a route into a tunnel. (A single address has no halves: it is put there anew.)
   */
  async _macMove(cidr, ifn) {
    const add = (c) => this.exec('route', ['-q', '-n', 'add', '-inet', c, '-interface', ifn]);
    const del = (c) => this.exec('route', ['-q', '-n', 'delete', '-inet', c]).catch(() => {});
    const [ip, len] = cidr.split('/');
    const n = len === undefined ? 32 : +len;
    if (n >= 32) {
      await del(cidr);
      return add(cidr);
    }
    const num = ip.split('.').reduce((x, o) => x * 256 + +o, 0);
    const dot = (v) => [24, 16, 8, 0].map((sh) => Math.floor(v / 2 ** sh) % 256).join('.');
    const halves = [`${dot(num)}/${n + 1}`, `${dot(num + 2 ** (31 - n))}/${n + 1}`];
    // (the halves once, not theirs in turn: a route as specific as a half is not one of this helper's)
    for (const h of halves) {
      await del(h);
      await add(h);
    }
    await del(cidr);
    await add(cidr);
    for (const h of halves) await del(h);
  }

  /** The interface's WireGuard handshake time in seconds, or 0 while it has none. */
  async _shook(ifname) {
    let ifn = ifname;
    try {
      ifn = this._ifname(ifname);
    } catch (_) {
      return 0;
    }
    const hs = String(await this.exec('wg', ['show', ifn, 'latest-handshakes']).catch(() => ''))
      .trim()
      .split(/\s+/);
    return typeof hs[1] === 'string' && /^\d{1,12}$/.test(hs[1]) ? +hs[1] : 0;
  }

  /** The interface that is not in use now: made if it is not there (umbra0 is made by wg-quick at "up"). */
  async _spare(to, cmd = null) {
    if (this.platform === 'darwin') {
      // (a utun is made by wg-quick, which notes its name; one made before is set up anew by _take)
      try {
        this._ifname(to);
        return false;
      } catch (_) {
        /* not there yet */
      }
      const file = path.join(this.confDir, to + '.conf');
      fs.writeFileSync(
        file,
        [
          '[Interface]',
          `PrivateKey = ${cmd.privateKey}`,
          `Address = ${cmd.address}/32`,
          'Table = off',
          '',
          '[Peer]',
          `PublicKey = ${cmd.peer.publicKey}`,
          `PresharedKey = ${cmd.peer.psk}`,
          `Endpoint = ${cmd.peer.endpoint}`,
          `AllowedIPs = ${allowedOf(cmd.peer).join(', ')}`,
          'PersistentKeepalive = 25',
          '',
        ].join('\n'),
        { mode: 0o600 },
      );
      await this.exec('wg-quick', ['up', file]);
      return true;
    }
    let there = true;
    await this.exec('ip', ['link', 'show', 'dev', to]).catch(() => (there = false));
    if (!there) await this.exec('ip', ['link', 'add', 'dev', to, 'type', 'wireguard']);
    if (to === 'umbra1') this.spareMade = true;
    let mtu = '';
    try {
      mtu = fs.readFileSync(`/sys/class/net/${this.cur}/mtu`, 'utf8').trim();
    } catch (_) {
      /* the size the system chooses */
    }
    await this.exec('ip', ['link', 'set', 'dev', to, ...(/^\d{3,5}$/.test(mtu) ? ['mtu', mtu] : []), 'up']);
    await this._loose(to);
  }

  /**
   * The tunnel before goes: its connections are done, or its place is needed. Only where it is the
   * one that was asked for (match), so that a word that comes late never takes the one in use.
   */
  async _dropOld(match = null) {
    const o = this.old;
    if (!o) return false;
    if (match && (match.address !== o.address || match.publicKey !== o.peer.publicKey)) return false;
    this.old = null;
    await this._unstick(o.ifname, o.address, o.allowed);
    let dev = o.ifname;
    try {
      dev = this._ifname(o.ifname);
    } catch (_) {
      /* gone */
    }
    await this.exec('wg', ['set', dev, 'peer', o.peer.publicKey, 'remove']).catch(() => {});
    if (o.address && this.platform === 'darwin') await this.exec('ifconfig', [dev, 'inet', o.address, '-alias']).catch(() => {});
    else if (o.address)
      await this.exec('ip', ['-4', 'address', 'del', `${o.address}/32`, 'dev', o.ifname]).catch(() => {});
    if (this.guard.on)
      await this._guardApply({
        dns: this.guard.dns,
        endpoint: this._eps(this.state.peer ? this.state.peer.endpoint : null),
        address: this._addrs(),
      }).catch(() => {});
    return true;
  }

  /**
   * Move new connections to the next tunnel, on the other interface, and keep this one for the
   * connections it has. The firewall lets both through all along, and every route points into one
   * of the two: nothing can leave around them at any moment.
   */
  async _take(cmd) {
    this.turned = true; // (_turnsDown has something to take away)
    this._remember();
    const next = allowedOf(cmd.peer);
    const from = this.cur;
    const to = IFACES.find((n) => n !== from);
    const o = this.old;
    const back = o && o.peer.publicKey === cmd.peer.publicKey && o.address === cmd.address;
    if (o && !back) await this._dropOld();
    const made = !back && (await this._spare(to, cmd));
    const dev = this._ifname(to);
    if (!back && !made) {
      await this.exec('wg', ['set', dev, 'private-key', '/dev/stdin'], cmd.privateKey + '\n');
      await this.exec(
        'wg',
        [
          'set',
          dev,
          'peer',
          cmd.peer.publicKey,
          'preshared-key',
          '/dev/stdin',
          'endpoint',
          cmd.peer.endpoint,
          'allowed-ips',
          next.join(','),
          'persistent-keepalive',
          '25',
        ],
        cmd.peer.psk + '\n',
      );
      if (this.platform === 'darwin') {
        const had = this.slotAddr && this.slotAddr[to];
        await this.exec('ifconfig', [dev, 'inet', `${cmd.address}/32`, cmd.address, 'alias']);
        if (had && had !== cmd.address) await this.exec('ifconfig', [dev, 'inet', had, '-alias']).catch(() => {});
      } else await this.exec('ip', ['-4', 'address', 'replace', `${cmd.address}/32`, 'dev', to]);
    }
    this.slotAddr = { ...(this.slotAddr || {}), [to]: cmd.address };
    // the firewall first: both addresses, both interfaces (the names are always in it)
    let guardError = null;
    if (this.guard.on)
      try {
        await this._guardApply({
          dns: cmd.dns || null,
          endpoint: [cmd.peer.endpoint, this.state.peer && this.state.peer.endpoint].filter(Boolean),
          address: [cmd.address, this.state.address].filter(Boolean),
          names: [to, from],
        });
      } catch (e) {
        guardError = e.message;
      }
    // (persistent-keepalive sends at once: the handshake is under way. New connections wait for it
    // here, not in the tunnel, while the ones that are open go on in the one before)
    const began = Date.now();
    let shook = await this._shook(to);
    while (!shook && Date.now() - began < SHAKE_MS) {
      await new Promise((r) => setTimeout(r, 25));
      shook = await this._shook(to);
    }
    // open connections stay where they are, then new ones go to the next tunnel
    const was = { ifname: from, peer: this.state.peer, address: this.state.address, allowed: this.allowed };
    if (this.platform === 'linux') {
      // (its table before the main routes change: a connection that begins in it is routed by it at once)
      await this._fill(to, next);
    } else {
      if (was.peer && was.address) await this._stick(from, was.address, was.allowed || next);
      await this._unstick(to, back ? cmd.address : null, back ? o.allowed : null);
    }
    await this._routesTo(to, next, this.allowed);
    this.cur = to;
    this.old = was.peer && was.address ? was : null;
    this.allowed = next;
    this.state.peer = { publicKey: cmd.peer.publicKey, endpoint: cmd.peer.endpoint };
    this.state.address = cmd.address;
    if (this.iface)
      Object.assign(this.iface, { address: cmd.address, privateKey: cmd.privateKey, dnsPort: cmd.dnsPort || null });
    // DNS that the system keeps per interface goes with the new one
    if (cmd.dns && this.state.dnsBy === 'resolved') {
      await this.exec('resolvectl', ['dns', to, cmd.dns]).catch(() => {});
      await this.exec('resolvectl', ['domain', to, '~.']).catch(() => {});
      await this.exec('resolvectl', ['revert', from]).catch(() => {});
    }
    if (this.iface && cmd.dns) this.iface.dns = cmd.dns;
    return {
      ok: true,
      turned: true,
      shook: !!shook,
      shakeMs: Date.now() - began,
      guard: { ...this._guardInfo(), error: guardError },
      ownDns: this._ownDns(),
    };
  }

  /**
   * A circuit after the first (Linux, 1.17.0): its own two interfaces, taking turns as the first's do.
   * Its addresses' routes lead into it from the moment it has a tunnel; until then they lead nowhere
   * (blackhole routes, set at "up"), so that nothing of its share of the internet goes around it.
   */
  async _takeExtra(c, cmd) {
    this.turned = true;
    this._remember();
    const mac = this.platform === 'darwin';
    const [a, b] = slotsOf(c);
    const e = this.extra.get(c) || { cur: a, old: null, peer: null, address: null, allowed: [] };
    this.extra.set(c, e);
    const next = allowedOf(cmd.peer);
    const back = e.old && e.old.peer.publicKey === cmd.peer.publicKey && e.old.address === cmd.address;
    if (e.old && !back) await this._dropExtra(c);
    const from = e.cur;
    // (macOS keeps connections by their address: a next tunnel with the same one takes the place of the one in use)
    const inPlace = mac && e.peer && !back && cmd.address === e.address;
    const to = back ? e.old.ifname : e.peer && !inPlace ? (from === a ? b : a) : from;
    if (mac && !back) {
      const made = await this._spare(to, cmd);
      if (!made) {
        const dev = this._ifname(to);
        if (to === from && e.peer) await this.exec('wg', ['set', dev, 'peer', e.peer.publicKey, 'remove']).catch(() => {});
        await this.exec('wg', ['set', dev, 'private-key', '/dev/stdin'], cmd.privateKey + '\n');
        await this.exec(
          'wg',
          ['set', dev, 'peer', cmd.peer.publicKey, 'preshared-key', '/dev/stdin', 'endpoint', cmd.peer.endpoint, 'allowed-ips', next.join(','), 'persistent-keepalive', '25'],
          cmd.peer.psk + '\n',
        );
        const had = this.slotAddr && this.slotAddr[to];
        await this.exec('ifconfig', [dev, 'inet', `${cmd.address}/32`, cmd.address, 'alias']);
        if (had && had !== cmd.address) await this.exec('ifconfig', [dev, 'inet', had, '-alias']).catch(() => {});
      }
      this.slotAddr = { ...(this.slotAddr || {}), [to]: cmd.address };
    } else if (!back) {
      let there = true;
      await this.exec('ip', ['link', 'show', 'dev', to]).catch(() => (there = false));
      if (!there) await this.exec('ip', ['link', 'add', 'dev', to, 'type', 'wireguard']);
      await this.exec('ip', ['link', 'set', 'dev', to, 'up']);
      await this._loose(to);
      if (to === from && e.peer) await this.exec('wg', ['set', to, 'peer', e.peer.publicKey, 'remove']).catch(() => {});
      await this.exec('wg', ['set', to, 'private-key', '/dev/stdin'], cmd.privateKey + '\n');
      await this.exec(
        'wg',
        [
          'set',
          to,
          'peer',
          cmd.peer.publicKey,
          'preshared-key',
          '/dev/stdin',
          'endpoint',
          cmd.peer.endpoint,
          'allowed-ips',
          next.join(','),
          'persistent-keepalive',
          '25',
        ],
        cmd.peer.psk + '\n',
      );
      const had = to === from ? e.address : null;
      await this.exec('ip', ['-4', 'address', 'replace', `${cmd.address}/32`, 'dev', to]);
      if (had && had !== cmd.address) await this.exec('ip', ['-4', 'address', 'del', `${had}/32`, 'dev', to]).catch(() => {});
    }
    const was = to !== from && e.peer ? { ifname: from, peer: e.peer, address: e.address, allowed: e.allowed } : null;
    // the firewall first, with every circuit's
    let guardError = null;
    const prev = { peer: e.peer, address: e.address };
    Object.assign(e, { peer: { publicKey: cmd.peer.publicKey, endpoint: cmd.peer.endpoint }, address: cmd.address });
    if (was) e.old = was;
    if (this.guard.on)
      try {
        await this._guardApply({
          dns: this.guard.dns,
          endpoint: this._eps(this.state.peer ? this.state.peer.endpoint : null),
          address: this._addrs(),
          names: mac ? [...this._names(), to] : null,
        });
      } catch (err) {
        guardError = err.message;
      }
    const began = Date.now();
    let shook = await this._shook(to);
    while (!shook && Date.now() - began < SHAKE_MS) {
      await new Promise((r) => setTimeout(r, 25));
      shook = await this._shook(to);
    }
    if (this.marks) await this._fill(to, next);
    // its share of the main routes into it (from where they led nowhere, or into its tunnel before)
    const keep = new Set(next.filter((x) => x !== '::/0'));
    if (mac) {
      // (the open connections of the one before stay in it by routes scoped to it)
      if (was) await this._stick(from, was.address, was.allowed || next);
      if (back) await this._unstick(to, cmd.address, e.old.allowed);
      // (a share that led nowhere: its blackhole goes, and the route into the tunnel comes at once after;
      // in between, what starts goes by the first circuit's tunnel, never around the VPN)
      if (!prev.peer) await this._unhold([...keep]);
      await this._routesTo(to, next, e.allowed);
    } else
      await this._ipBatch([
        ...[...keep].map((x) => `route replace ${x} dev ${to}`),
        ...(e.allowed || []).filter((x) => x !== '::/0' && !keep.has(x)).map((x) => `route del ${x}`),
      ]);
    e.cur = to;
    e.allowed = next;
    if (!was && back) e.old = null;
    return { ok: true, turned: !!was, shook: !!shook, shakeMs: Date.now() - began, guard: { ...this._guardInfo(), error: guardError } };
  }
  async _dropExtra(c, match = null) {
    const e = this.extra.get(c);
    const o = e && e.old;
    if (!o) return false;
    if (match && (match.address !== o.address || match.publicKey !== o.peer.publicKey)) return false;
    e.old = null;
    await this._unstick(o.ifname, o.address, o.allowed);
    let dev = o.ifname;
    try {
      dev = this._ifname(o.ifname);
    } catch (_) {
      /* gone */
    }
    await this.exec('wg', ['set', dev, 'peer', o.peer.publicKey, 'remove']).catch(() => {});
    if (o.address && this.platform === 'darwin') await this.exec('ifconfig', [dev, 'inet', o.address, '-alias']).catch(() => {});
    else if (o.address) await this.exec('ip', ['-4', 'address', 'del', `${o.address}/32`, 'dev', o.ifname]).catch(() => {});
    if (this.guard.on)
      await this._guardApply({
        dns: this.guard.dns,
        endpoint: this._eps(this.state.peer ? this.state.peer.endpoint : null),
        address: this._addrs(),
      }).catch(() => {});
    return true;
  }
  /** The share of a circuit that is not up yet, or that another circuit has let go of: leads nowhere. */
  async _hold(list) {
    const v4 = list.filter((x) => x !== '::/0');
    if (this.platform !== 'darwin') return this._ipBatch(v4.map((x) => `route replace blackhole ${x}`));
    for (const x of v4) {
      await this.exec('route', ['-q', '-n', 'delete', '-inet', x]).catch(() => {});
      await this.exec('route', ['-q', '-n', 'add', '-inet', x, '127.0.0.1', '-blackhole']);
    }
  }
  /** (macOS) the blackholes of a share taken away, just before its routes into a tunnel come. */
  async _unhold(list) {
    for (const x of list.filter((y) => y !== '::/0')) await this.exec('route', ['-q', '-n', 'delete', '-inet', x]).catch(() => {});
  }

  /** Whatever two tunnels taking turns left: the second interface, its rules and tables. */
  async _turnsDown() {
    if (!this._turns()) return;
    const o = this.old;
    this.old = null;
    this.slotAddr = null;
    if (this.platform === 'darwin') {
      if (o) await this._unstick(o.ifname, o.address, o.allowed);
      // (the other circuits: their shares' routes, then their tunnels; a utun takes its routes with it)
      for (const e of this.extra.values()) {
        if (e.old) await this._unstick(e.old.ifname, e.old.address, e.old.allowed);
        if (!e.peer) await this._unhold(e.allowed || []);
      }
      this.extra.clear();
      for (const n of IFACES.slice(1)) {
        const file = path.join(this.confDir, n + '.conf');
        if (fs.existsSync(file)) await this.exec('wg-quick', ['down', file]).catch(() => {});
        fs.rmSync(file, { force: true });
      }
      this.cur = IFACE;
      this.turned = false;
      return;
    }
    void o;
    await this.exec('nft', ['delete', 'table', 'inet', TURNS_NFT]).catch(() => {});
    for (const n of IFACES) await this._unstick(n, null);
    // (rules left by a helper that was killed: every one at these priorities is ours)
    for (const n of IFACES.slice(2)) {
      if (this.spareMade === false && !this.extra.size) break;
      await this.exec('ip', ['link', 'del', 'dev', n]).catch(() => {});
    }
    this.extra.clear();
    for (const prio of IFACES.map((_, i) => TURN_PRIO + i))
      for (let i = 0; i < 4; i++)
        if (!(await this.exec('ip', ['-4', 'rule', 'del', 'priority', String(prio)]).then(() => true, () => false)))
          break;
    if (this.spareMade !== false) await this.exec('ip', ['link', 'del', 'dev', 'umbra1']).catch(() => {});
    this.spareMade = false;
    this.cur = IFACE;
    this.turned = false;
  }

  async _ifaceDown() {
    this._dnsStop();
    if (this.turned) await this._turnsDown().catch(() => {});
    try {
      await this.exec('wg-quick', ['down', path.join(this.confDir, IFACE + '.conf')]);
    } finally {
      fs.rmSync(path.join(this.confDir, IFACE + '.conf'), { force: true });
      await this._macDnsBack().catch(() => {});
    }
    this.state = { up: false, peer: null, killSwitch: false, address: null, dnsBy: null };
    this.allowed = null;
  }

  async handle(cmd) {
    switch (cmd && cmd.op) {
      case 'status':
        await this._canGuard();
        await this._guardCheck();
        return {
          version: VERSION,
          ...this.state,
          peer: this.state.peer && { publicKey: this.state.peer.publicKey, endpoint: this.state.peer.endpoint },
          owner: this.owner,
          guard: this._guardInfo(),
          turns: this._turns(),
          circuits: (this.platform === 'linux' && this.marks) || this.platform === 'darwin' ? CIRCUITS : 1,
          old: this.old ? { address: this.old.address } : null,
        };
      case 'stats': {
        // Counts only, for the app's VPN page: when the tunnel last heard from the webhost,
        // and the firewall's counters. No key and no address is asked of anything or passed on.
        const out = { version: VERSION, up: this.state.up, ifname: null, handshake: null, counts: null };
        if (this.state.up) {
          try {
            const ifn = this._ifname();
            out.ifname = ifn;
            // (one line per peer: its public key, then the time in seconds; only the time is kept)
            const hs = String(await this.exec('wg', ['show', ifn, 'latest-handshakes']))
              .trim()
              .split(/\s+/);
            out.handshake = typeof hs[1] === 'string' && /^\d{1,12}$/.test(hs[1]) ? +hs[1] : null;
          } catch (_) {
            /* no interface at this moment */
          }
        }
        if (this.guard.on) out.counts = await this._counts();
        return out;
      }
      case 'up': {
        if (!okKey(cmd.privateKey) || !okIp(cmd.address) || (cmd.dns && !okIp(cmd.dns)) || !okPort(cmd.dnsPort))
          throw new Error('invalid interface settings');
        this._checkPeer(cmd.peer);
        this._takeNodes(cmd);
        if (this.state.up) await this._ifaceDown();
        if (cmd.owner) this.owner = cmd.owner;
        cmd = { ...cmd, dns: await this._dnsFor(cmd) };
        fs.mkdirSync(this.confDir, { recursive: true, mode: 0o700 });
        const file = path.join(this.confDir, IFACE + '.conf');
        fs.writeFileSync(file, this._conf(cmd), { mode: 0o600 });
        // The firewall first, the interface second: nothing leaves around the tunnel while it
        // comes up. Where the firewall cannot be loaded the tunnel still comes up, on its
        // routes alone as before, and "status" says so.
        const guard = cmd.guard !== false && (await this._canGuard());
        let guardError = null;
        if (guard)
          try {
            await this._guardApply({
              dns: cmd.dns || null,
              dnsPort: cmd.dnsPort || null,
              endpoint: cmd.peer.endpoint,
              address: cmd.address,
            });
          } catch (e) {
            guardError = e.message;
          }
        try {
          await this.exec('wg-quick', ['up', file]);
        } catch (e) {
          this._dnsStop();
          await this._macDnsBack().catch(() => {});
          await this._guardSettle().catch(() => {});
          throw e;
        }
        this.state = {
          up: true,
          peer: { publicKey: cmd.peer.publicKey, endpoint: cmd.peer.endpoint },
          killSwitch: !!cmd.killSwitch,
          address: cmd.address,
          dnsBy: null,
        };
        this.iface = {
          privateKey: cmd.privateKey,
          address: cmd.address,
          dns: cmd.dns,
          dnsPort: cmd.dnsPort || null,
          killSwitch: !!cmd.killSwitch,
          guard: cmd.guard,
        };
        this.allowed = allowedOf(cmd.peer);
        // (macOS names the interface only now: until here the rules let nothing into it)
        if (this.platform === 'darwin' && this.guard.on)
          try {
            await this._guardApply({ dns: cmd.dns || null, endpoint: cmd.peer.endpoint, address: cmd.address });
          } catch (e) {
            guardError = e.message;
          }
        this.state.dnsBy = await this._dns(cmd);
        await this._marksUp();
        // (the shares of the circuits that are not up yet, by circuit: nowhere, until they are)
        if (cmd.hold && typeof cmd.hold === 'object' && (this.platform === 'linux' || this.platform === 'darwin')) {
          for (const [k, list] of Object.entries(cmd.hold)) {
            const c = okCircuit(+k);
            if (!c || !okAllowed(list)) throw new Error('invalid hold');
            await this._hold(list);
            this.extra.set(c, { cur: slotsOf(c)[0], old: null, peer: null, address: null, allowed: list });
          }
          if (this.extra.size) this.turned = true;
        }
        this._remember();
        return {
          ok: true,
          guard: { ...this._guardInfo(), error: guardError },
          dnsBy: this.state.dnsBy,
          ownDns: this._ownDns(),
        };
      }
      case 'set-peer': {
        if (!this.state.up) throw new Error('interface is down');
        this._checkPeer(cmd.peer);
        if (
          (cmd.privateKey !== undefined && !okKey(cmd.privateKey)) ||
          (cmd.address !== undefined && !okIp(cmd.address)) ||
          (cmd.dns !== undefined && !okIp(cmd.dns)) ||
          !okPort(cmd.dnsPort)
        )
          throw new Error('invalid interface settings');
        this._takeNodes(cmd);
        const next = allowedOf(cmd.peer);
        const fullDefault = (l) => (l || []).includes('0.0.0.0/0');
        if (fullDefault(this.allowed) !== fullDefault(next)) {
          // direct-UDP webhost <-> disguised (relayed) webhost: wg-quick routes these two
          // differently, so restart the interface with the new peer
          const more = {};
          for (const k of ['privateKey', 'address', 'dns', 'dnsPort']) if (cmd[k]) more[k] = cmd[k];
          return this.handle({ op: 'up', ...this.iface, ...more, peer: cmd.peer });
        }
        if (cmd.dns !== undefined) {
          // (macOS: whether questions end at the app is decided when the interface comes up)
          if (this.platform !== 'darwin') {
            if (this.iface) this.iface.dnsPort = cmd.dnsPort || null;
          } else if (this.relay) {
            if (cmd.dnsPort) this.relay.to = cmd.dnsPort;
            cmd = { ...cmd, dns: '127.0.0.1' };
          }
        }
        if (!fullDefault(next)) await this._updateRoutes(this.allowed, next, 'add'); // new routes first
        // (the same webhost with other routes, as when one more address is left outside the
        // tunnel: changed in place, so the tunnel does not have to be set up again)
        const renew = !!(cmd.privateKey || cmd.address || cmd.dns);
        if (this.state.peer && (renew || this.state.peer.publicKey !== cmd.peer.publicKey)) {
          await this.exec('wg', ['set', this._ifname(), 'peer', this.state.peer.publicKey, 'remove']);
          this.state.peer = null;
        }
        if (renew)
          await this._renew(
            cmd,
            [...new Set([...(this.allowed || []), ...next])].filter((c) => c !== '::/0'),
          );
        await this.exec(
          'wg',
          [
            'set',
            this._ifname(),
            'peer',
            cmd.peer.publicKey,
            'preshared-key',
            '/dev/stdin',
            'endpoint',
            cmd.peer.endpoint,
            'allowed-ips',
            next.join(','),
            'persistent-keepalive',
            '25',
          ],
          cmd.peer.psk + '\n',
        );
        if (!fullDefault(next)) await this._updateRoutes(this.allowed, next, 'remove'); // then drop the old ones
        this.allowed = next;
        this.state.peer = { publicKey: cmd.peer.publicKey, endpoint: cmd.peer.endpoint };
        // (the tunnel carries traffic again: DNS goes into it, to its own server)
        let guardError = null;
        if (this.guard.on)
          try {
            await this._guardApply({
              dns: (this.iface && this.iface.dns) || null,
              endpoint: this._eps(cmd.peer.endpoint),
              address: this._addrs(),
            });
          } catch (e) {
            guardError = e.message;
          }
        return { ok: true, guard: { ...this._guardInfo(), error: guardError }, ownDns: this._ownDns() };
      }
      case 'take': {
        // the next tunnel beside the one in use (Linux); elsewhere, and for a tunnel that does
        // not ride inside Umbra's link, what "set-peer" does
        if (!this.state.up) throw new Error('interface is down');
        this._checkPeer(cmd.peer);
        if (!okKey(cmd.privateKey) || !okIp(cmd.address) || (cmd.dns && !okIp(cmd.dns)) || !okPort(cmd.dnsPort))
          throw new Error('invalid interface settings');
        const circuit = okCircuit(cmd.circuit);
        if (circuit > 0) {
          // (another circuit: only where connections can be marked with their tunnel)
          if (!(this.platform === 'darwin' || (this.platform === 'linux' && this.marks)))
            throw new Error('more circuits need macOS, or Linux and nftables');
          this._takeNodes(cmd);
          return this._takeExtra(circuit, cmd);
        }
        const back = this.old && this.old.peer.publicKey === cmd.peer.publicKey && this.old.address === cmd.address;
        if (
          !this._turns() ||
          // (macOS keeps connections by their address: two tunnels with one address cannot be told apart there)
          (this.platform === 'darwin' && !back && cmd.address === this.state.address) ||
          // (no tunnel in use, as after one that went dead: the next one takes its place, and the one
          // before, if there is one, goes on for its connections)
          (!this.state.peer && !back) ||
          allowedOf(cmd.peer).includes('0.0.0.0/0') ||
          (this.allowed || []).includes('0.0.0.0/0')
        )
          return this.handle({ ...cmd, op: 'set-peer' });
        this._takeNodes(cmd);
        if (cmd.dns !== undefined && this.iface) this.iface.dnsPort = cmd.dnsPort || null;
        return this._take(cmd);
      }
      case 'reroute': {
        // a circuit's share anew (another address to keep outside): what it no longer has goes out of it
        const c = okCircuit(cmd.circuit);
        if (!c || !okAllowed(cmd.allowed) || !['linux', 'darwin'].includes(this.platform)) throw new Error('invalid reroute');
        const e = this.extra.get(c);
        if (!e) return { ok: true };
        const keep = new Set(cmd.allowed.filter((x) => x !== '::/0'));
        if (this.platform === 'darwin') {
          const gone = (e.allowed || []).filter((x) => x !== '::/0' && !keep.has(x));
          if (e.peer) await this._routesTo(e.cur, cmd.allowed, e.allowed);
          else {
            await this._hold([...keep]);
            await this._unhold(gone);
          }
          e.allowed = cmd.allowed;
          return { ok: true };
        }
        await this._ipBatch([
          ...[...keep].map((x) => (e.peer ? `route replace ${x} dev ${e.cur}` : `route replace blackhole ${x}`)),
          ...(e.allowed || []).filter((x) => x !== '::/0' && !keep.has(x)).map((x) => `route del ${x}`),
        ]);
        if (e.peer && this.marks) await this._fill(e.cur, cmd.allowed);
        e.allowed = cmd.allowed;
        return { ok: true };
      }
      case 'drop': {
        // the tunnel before is done with (its connections have ended): only the one named
        if (!okIp(cmd.address) || !okKey(cmd.publicKey)) throw new Error('invalid tunnel');
        const c = okCircuit(cmd.circuit);
        const dropped =
          c > 0
            ? await this._dropExtra(c, { address: cmd.address, publicKey: cmd.publicKey })
            : await this._dropOld({ address: cmd.address, publicKey: cmd.publicKey });
        return { ok: true, dropped, guard: this._guardInfo() };
      }
      case 'clear-peer': {
        // kill switch: interface and routes stay, so traffic is blocked until the next tunnel
        const c = okCircuit(cmd.circuit);
        if (c > 0) {
          // (another circuit's share leads into its interface without a peer: it goes nowhere)
          const e = this.extra.get(c);
          let dev = e && e.cur;
          try {
            if (e) dev = this._ifname(e.cur);
          } catch (_) {
            /* gone */
          }
          if (e && e.peer) await this.exec('wg', ['set', dev, 'peer', e.peer.publicKey, 'remove']).catch(() => {});
          if (e) e.peer = null;
          if (e) e.address = e.address || null;
          return { ok: true, guard: this._guardInfo() };
        }
        if (this.state.up && this.state.peer)
          await this.exec('wg', ['set', this._ifname(), 'peer', this.state.peer.publicKey, 'remove']);
        this.state.peer = null;
        // (no tunnel to send DNS into: it is refused at once, like everything else)
        if (this.guard.on)
          await this._guardApply({
            dns: null,
            endpoint: this._eps(null),
            address: this.state.up ? this._addrs() : null,
          }).catch(() => {});
        return { ok: true, guard: this._guardInfo() };
      }
      case 'down': {
        // disarm: the kill switch is over too (the VPN was turned off, not just between tunnels)
        if (cmd.disarm) this.guard.armed = false;
        if (this.state.up) await this._ifaceDown();
        await this._guardSettle();
        this._remember();
        return { ok: true, guard: this._guardInfo() };
      }
      case 'guard': {
        // The kill switch, from the moment it is asked for: before the first tunnel, between
        // tunnels, and until "guard off" or "down" with disarm.
        this._takeNodes(cmd);
        if (cmd.on) {
          if (!(await this._canGuard())) throw new Error(`the firewall cannot be used here: ${this.guard.reason}`);
          const was = this.guard.armed;
          this.guard.armed = true;
          if (cmd.owner) this.owner = cmd.owner;
          try {
            const peer = this.state.up && this.state.peer;
            await this._guardApply({
              dns: peer ? (this.iface && this.iface.dns) || null : null,
              endpoint: peer ? peer.endpoint : null,
              address: this.state.up ? this.state.address : null,
            });
          } catch (e) {
            this.guard.armed = was;
            throw e;
          }
          this._remember();
        } else {
          this.guard.armed = false;
          if (!this.state.up) await this._guardSettle();
          this._remember();
        }
        return { ok: true, guard: this._guardInfo() };
      }
      case 'nodes': {
        // which Umbra nodes this app is linked to has changed
        this._takeNodes(cmd);
        if (this.guard.on) {
          const lists = { nodes: this.guard.nodes, inbound: this.guard.inbound };
          try {
            if (this.platform === 'darwin') throw new Error('written whole');
            await this._nft(nodesScript(lists));
            this.guard.script = null; // (the table no longer matches the script it was written from)
            this._remember();
          } catch (_) {
            // (not the table this helper wrote: write it whole)
            await this._guardApply({
              dns: this.guard.dns,
              endpoint: this.guard.endpoint,
              address: this.guard.address,
            });
          }
        }
        return { ok: true, guard: this._guardInfo() };
      }
      default:
        throw new Error('unknown command');
    }
  }
}

function serve(sockPath, group) {
  const helper = new VpnHelper({
    stateFile: process.platform === 'darwin' ? '/var/run/umbra-vpn-helper.json' : '/run/umbra-vpn-helper.json',
  });
  try {
    fs.rmSync(sockPath, { force: true });
  } catch (_) {
    /* none */
  }
  const server = net.createServer((sock) => {
    let buf = '';
    sock.on('data', (d) => {
      buf += d;
      if (buf.length > 65536) return sock.destroy();
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        let cmd;
        try {
          cmd = JSON.parse(line);
        } catch (_) {
          sock.write(JSON.stringify({ ok: false, error: 'bad json' }) + '\n');
          continue;
        }
        helper.run(cmd).then(
          (r) => sock.write(JSON.stringify({ ok: true, ...r }) + '\n'),
          (e) => sock.write(JSON.stringify({ ok: false, error: e.message }) + '\n'),
        );
      }
    });
    sock.on('error', () => {});
  });
  // (first what an earlier helper left behind, then commands)
  helper.queue = helper.adopt().catch((e) => console.error('leftovers:', e.message));
  server.listen(sockPath, () => {
    fs.chmodSync(sockPath, 0o660);
    if (group) {
      try {
        require('child_process').execFileSync('chgrp', [group, sockPath]);
      } catch (e) {
        console.error('chgrp failed:', e.message);
      }
    }
    console.log(`umbra-vpn-helper listening on ${sockPath}`);
  });
  // Stopped (an update of the helper, a shutdown): the tunnel goes down. A kill switch that
  // was asked for stays in the firewall, and the next helper finds it there.
  const stop = () => {
    helper.run({ op: 'down' }).finally(() => process.exit(0));
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (require.main === module) {
  const sock = process.argv[2] || (process.platform === 'darwin' ? '/var/run/umbra-vpn.sock' : '/run/umbra-vpn.sock');
  serve(sock, process.argv[3]);
}

module.exports = {
  turnsScript,
  VpnHelper,
  guardScript,
  pfScript,
  nodesScript,
  ANCHOR,
  okKey,
  okIp,
  okEp,
  IFACE,
  GUARD,
  VERSION,
  MAX_NODES,
  COUNTERS,
};
