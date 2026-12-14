// @ts-check
'use strict';
/**
 * Umbra's own links, and the public payments a wallet sends, stay outside the VPN.
 *
 * The system-wide VPN sends the computer's traffic out through a webhost. Two things must
 * never leave that way:
 *
 *   - a node's links to other nodes: the first message on a link says which node this is and
 *     which wallet runs it;
 *   - a payment that shows this wallet's address as its sender (every payment that isn't
 *     private, and a private one that moves coins in from the public balance).
 *
 * Either would tell whoever receives it "this wallet is browsing through that webhost right
 * now", and with that tie everything else coming out of the same exit to the wallet. The
 * VPN's cover would be gone, and it would be the wallet's own software that gave it away.
 *
 * So, in both engines (the full node and the light wallet):
 *
 *   1. when a tunnel opens, the addresses of every peer are routed around it
 *      (network/net-mesh.js), and a link to an address that can't be is closed first;
 *   2. while a tunnel is up, a node is dialled only after its address has been routed around
 *      the tunnel too, and the link then goes to exactly that address. When there is no room
 *      for another address, or the kill switch is waiting for its next tunnel, the link is
 *      not opened;
 *   3. a link says nothing before it has been asked about: one that is connected through
 *      the tunnel after all is closed without a word (p2p/node.js, Peer._begin);
 *   4. a payment that shows the wallet's address is sent only on links that are outside the
 *      tunnel, whatever 1 to 3 did. If there is none, it is not sent, and the wallet says so.
 *
 * Rule 3 is the one that holds the others up: it is asked at the last moment, about the
 * address the link is really connected to.
 */
const { hostOf, resolve4 } = require('../p2p/dns-cache');

/** Whether a transaction shows the address of the wallet that sends it (anything but a payment between private notes). */
const showsSender = (tx) => !tx || tx.type !== 'shielded' || (tx.amount || 0) > 0;

/**
 * Wire rules 1 to 3 into a node. vpn: VpnController; p2p: P2PNode; log(kind, text).
 * Returns { viaVpn(peer), outside(peers) } for rule 4.
 * @param {{vpn: any, p2p: any, log?: (kind: string, text: string) => void}} o
 */
function keepLinksOutside({ vpn, p2p, log = () => {} }) {
  /** Whether what is sent to this peer travels through the tunnel (or, between tunnels with the kill switch, nowhere). */
  const viaVpn = (peer) => !!vpn && vpn.inside(peer.remoteHost);
  if (vpn) {
    const name = (peer) => String(peer.id || peer.dialAddr || peer.remoteHost).slice(0, 24);
    const close = (peer) => {
      log('net', `Closed the link to ${name(peer)}: it would run through the VPN`);
      peer.close('link would run through the VPN');
    };
    const links = () => [...p2p.peers.values(), ...(p2p.pending || [])];
    // 1. before a tunnel's routes are set: links to addresses that will not be outside it
    vpn.on('routes', (list) => {
      for (const peer of links()) if (!vpn.outsideWith(list, peer.remoteHost)) close(peer);
    });
    // 2. before a link is opened
    p2p.gate = async (addr) => {
      const host = hostOf(addr);
      if (!host) return false;
      if (!vpn.routing) return true;
      const ip = await resolve4(host);
      return (await vpn.keepOutside([ip])) ? ip : false;
    };
    // 3. before a link says who this node is
    p2p.allow = (peer) => {
      if (!viaVpn(peer)) return true;
      // (said only for links this node opened: what others try is not this node's news)
      if (peer.initiator) log('net', `Did not link with ${name(peer)}: the link would run through the VPN`);
      return false;
    };
    // (and once more whenever the routes have changed, should anything have slipped by)
    const sweep = () => {
      for (const peer of links()) if (viaVpn(peer)) close(peer);
    };
    p2p.on('peer', (peer) => viaVpn(peer) && close(peer));
    vpn.on('status', (s) => {
      if (s.state === 'connected' || s.state === 'blocked' || s.state === 'error') sweep();
    });
  }
  return {
    viaVpn,
    /** The peers a payment that shows this wallet's address may be sent to. */
    outside: (peers) => peers.filter((p) => !viaVpn(p)),
  };
}

module.exports = { keepLinksOutside, showsSender };
