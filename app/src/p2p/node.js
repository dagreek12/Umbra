'use strict';
/**
 * Umbra peer-to-peer transport.
 *
 * Every connection is a TCP stream protected by a post-quantum handshake:
 *   1. Both sides send HELLO (chain id, genesis hash, node ML-DSA key, a fresh
 *      ephemeral ML-KEM-768 key, random nonce).
 *   2. Each side encapsulates a secret to the other's ephemeral ML-KEM key and
 *      signs the handshake transcript + its ciphertext with its ML-DSA node key.
 *   3. Both secrets + the transcript hash go through HKDF to make two AES-256-GCM
 *      keys (one per direction). Ephemeral KEM keys give forward secrecy: a node
 *      key stolen later cannot decrypt recorded traffic.
 * After that every frame is AES-256-GCM with a per-direction counter nonce, so
 * replayed, reordered or altered frames are rejected.
 *
 * On top: gossip with a seen-cache (flooded, or passed on by telling who has it: see
 * "Passing gossip on by telling" below), peer exchange, and direct messages.
 */
const { random } = require('../core/rand');
const net = require('net');
const nodeCrypto = require('crypto');
const zlib = require('zlib');
const { EventEmitter } = require('events');
const C = require('../core/crypto');
const { canonical } = require('../core/chain');
const { createWsServer, connectWs, isWsUrl } = require('./ws');
const { sample } = require('../core/sample');

const PROTOCOL = 1;
// Abilities a node announces in its handshake. Peers without them get the old behaviour.
//   txrelay2: announce-then-fetch tx relay with binary batches
//   light:    a wallet: wants headers only (no transactions, no consensus votes)
//   blocks2:  takes catch-up blocks as binary parts (any block size; see core/engine.js)
//   shape1:   understands padded and chaff frames (see "Link shaping" below)
// txin2: this node takes binary transaction frames from any peer, wallets included
// absent1: proves missing state; notes1: serves the records of private payments to light wallets (both 0.6.0)
// tip1: answers 'gettip', the newest block with what a light wallet needs to check it without the headers before it (0.6.2)
// mix1: passes private payments on as cells when it is a registered webhost, and says which webhosts it is linked to do (1.7.0, network/route.js)
// mix2: takes payments that show their sender off the private route too (1.11.0)
// hop2: passes VPN tunnels on to another webhost, or takes them from one, when it is a registered webhost (1.11.0, network/net-mesh.js "Two hops")
// hop3: passes a second sealed request on as an entry, and is the middle of three hops (1.16.0, network/net-mesh.js "Three hops")
// ask1: passes sealed questions of light wallets on to another webhost, and answers those passed to it, when it is a registered webhost (1.12.0, network/ask.js)
// dns1: looks names up for light wallets' VPNs, asked as ask1 (1.13.0, vpn/dns.js)
// fresh1: keeps and passes on the webhosts' signed short-lived keys (1.13.0, network/fresh-keys.js)
// front1: pads VPN tunnels against traffic patterns when their customer asks for it (1.13.0, network/front.js)
// like1: plays the far end of a wallet's stand-in VPN session (1.13.0, network/standin.js)
// stream1: opens connections for a route of a wallet's own (1.14.0, network/streams.js)
// quiet1: a light wallet with it is sent new blocks only where it asks for them ("follow"; 1.14.0)
// steady1: keeps the line to a customer of its VPN steady, for those who ask (1.15.0, network/steady.js)
// pong1: answers a ping, so that a wallet whose tunnel is silent can tell which webhost is gone (1.15.0)
// lazy1: is told which votes, proposals and blocks a peer has and asks for the ones it lacks, instead of being sent them all (1.8.0, "Passing gossip on by telling" below)
// pack1: takes gossip packed: deflated, and with the parts it already has given as copies from the messages it has them in (1.9.0, "Packed frames" below)
const CAPS = [
  'txrelay2',
  'light',
  'blocks2',
  'shape1',
  'txin2',
  'absent1',
  'notes1',
  'tip1',
  'lightcp1',
  'mix1',
  'mix2',
  'hop2',
  'hop3',
  'ask1',
  'dns1',
  'fresh1',
  'front1',
  'steady1',
  'pong1',
  'like1',
  'quiet1',
  'stream1',
  'lazy1',
  'pack1',
  'rekey1',
  'wallet1',
];
/** What a full node announces unless told otherwise. */
const DEFAULT_CAPS = Object.freeze([
  'txrelay2',
  'blocks2',
  'shape1',
  'txin2',
  'absent1',
  'notes1',
  'tip1',
  'lightcp1',
  'lazy1',
  'pack1',
  'rekey1',
  'wallet1',
  'fresh1',
  'quiet1',
  'pong1',
]);
// Links beyond maxPeers that node.extra may let in (the engine: between webhosts that pass cells
// on to each other, so that a cell's next webhost can be reached when both are full).
const EXTRA_LINKS = 8;
/*
 * Fresh keys on long-lived links (rekey1, 1.10.0). A link's keys come from its handshake, and a
 * link can last for weeks. Every ten minutes or so the side that opened the link sends a new
 * ML-KEM public key inside it, the other side answers with a ciphertext, and both go over to
 * keys made from that new secret together with a chain secret carried on from the handshake
 * (HKDF; so the new keys are never weaker than the old). Each side starts using its new sending
 * key straight after the message that says so: frames arrive in order, so the other side knows
 * from which frame on. The keys before are overwritten. Someone who copies a link's keys out
 * of a machine can read neither what was sent before the last change nor, unless they also
 * stand in the middle of the link at the time, what is sent after the next.
 */
const REKEY_MS = 600_000; // on average; each wait is drawn anew, 0.75 to 1.25 of this
const REKEY_LEAST_MS = 60_000; // an answering node takes no more than one in this time (scaled down with node.rekeyMs in tests)
const REKEY_WAIT_MS = 60_000; // an answer that takes longer ends the link
// Two links to one node that came up within this long of each other were opened at the same
// moment, one from each side (P2PNode._onReady).
const TWIN_LINK_MS = 10_000;
/** Whether a light wallet wants this pushed: one that knows "quiet1" gets blocks from the node it follows only. */
const followed = (p, kind) => kind !== 'block' || !p.caps.has('quiet1') || p.follow === true;
const floodsTo = (x) => !x.caps || !(x.caps.has('txrelay2') || x.caps.has('light')); // who still gets transaction floods
const BIN_VPN = 1; // binary frame kinds (first plaintext byte); anything else is JSON
const BIN_TXS = 2;
const BIN_BLOCK = 3;
// a cell of the private route (network/route.js). A kind of its own, counted on its own
// (cellIn, cellOut): with the tunnels' bytes, or with the link's, a webhost's public traffic
// report (network/traffic.js) would show how many cells it took and passed on each minute.
const BIN_CELL = 4;
/*
 * Packed frames (pack1, 1.9.0). What nodes pass on is mostly signatures written as text: a
 * vote is a 3,309-byte signature in 6,618 hex characters, a proposal repeats the 6,618
 * characters of every precommit of the block before, which every node was sent a block
 * earlier, and a traffic report repeats the node's key and its wallet's signature, the same
 * every minute. Three things are done about it, all between the message and the link's
 * encryption, so that the message itself, its ID and everything checked on it stay byte for
 * byte what they are:
 *
 *   deflated   text through DEFLATE (RFC 1951, zlib), starting from the words such messages
 *              are made of (PACK_DICT). Only gossip is packed, which is public
 *              and the same for every peer: nothing a link carries for one peer alone (tunnel
 *              frames, cells, VPN packets, requests and their answers) goes through a
 *              compressor, so the size of what is sent says nothing about a secret (the
 *              weakness of compressing before encrypting, as in CRIME, needs a secret and
 *              attacker-chosen text in one compressed stream).
 *   as bytes   a long stretch of lowercase hex text is sent as the bytes it stands for, half
 *              its length (DEFLATE gets hex to 53%, never to 50), and written out as the same
 *              text again on arrival.
 *   by copy    "the n bytes at offset o of the message with ID x" for a part the receiver has
 *              in a message it was sent (a vote's signature inside a proposal or a decided
 *              block, a node's key in its traffic report of the minute before). The receiver
 *              puts the frame together and checks its SHA-256 before anything else looks at
 *              it; if it lacks a message that is named, or the hash is another, it asks for
 *              the frame whole. The same idea as compact block relay (BIP 152), applied to
 *              signatures.
 *
 * What a packed frame may cost the node that takes it. A node passes gossip on before the
 * engine has judged it, so whatever a peer can make a node take, it can have carried to
 * every node; and a frame that is cheap to send and large once unpacked would make that
 * cheap. So:
 *
 *   - only what is packed on the way out is taken packed: gossip of the kinds that are told
 *     of, and tellings. Anything else in a packed frame closes the link.
 *   - DEFLATE may make a body four times its size and no more (PACK_RATIO; what nodes pass on
 *     packs to between a half and three quarters). Hex as bytes is twice, by its nature.
 *   - a frame put together from copies can be hundreds of times what was sent for it. It is
 *     taken only when the engine finds it sound before anything is done with it (the kind's
 *     `sound`: for a proposal the proposer's signature, the block's hash over all of it and
 *     not a character besides, once a round; for a traffic report its signatures, once in a
 *     while a node); a decided block, which the chain judges, is passed on to nobody until
 *     the chain has taken it. So nobody but the one validator whose turn it is can have a
 *     node put a proposal together, and what is put together is the message that validator
 *     signed. What is not sound is dropped and asked for whole, as a frame that lacks a copy.
 *   - a link may have so many bytes put together from copies and no more (COPY_BURST,
 *     COPY_PER_S), and so many unpacked in all (PACK_BURST, PACK_PER_S); past the first a
 *     frame is asked for whole, past the second the link is closed.
 *
 * A packed frame is [BIN_PACK][flags][body]. Without PACK_OPS the body is the frame, deflated
 * (PACK_Z). With PACK_OPS it is [u32 n][the pieces, n bytes][bytes], the pieces deflated if
 * PACK_Z, and the pieces are
 *
 *   [0][u32 the frame's length]                              a frame with no copies, or
 *   [1][u32 the frame's length][32 its SHA-256][kind][id]    one with copies ([n][n bytes] each)
 *
 * and then, in the order of the frame, any number of
 *
 *   [1][u32 n][n bytes]              text as it is
 *   [2][n][id][u32 o][u32 n]         n bytes at offset o of the kept message with that ID
 *   [3][u32 n]                       2n characters of hex: the next n of the bytes after the pieces
 *
 * A frame is packed only for a peer that announced pack1, and only where that makes it
 * smaller.
 */
const BIN_PACK = 5;
const PACK_Z = 1;
const PACK_OPS = 2;
const PACK_MIN = 48; // a frame smaller than this is sent as it is
// What a deflated body may grow to: four times its size (and never more than a frame may
// be). What nodes pass on is hex, base64 and the same few words of JSON, which pack to
// between a half and three quarters. A body that claims more is a peer making this node
// work for little sent, and the link is closed; a frame of this node's own that would pack
// further is sent as it is.
const PACK_RATIO = 4;
const PACK_FLOOR = 4096; // (a small body may always grow to this: the words of PACK_DICT are a few hundred bytes for a few)
/*
 * The text DEFLATE starts from (a preset dictionary: zlib's deflateSetDictionary): the words
 * that votes, proposals, blocks, traffic reports and tells are made of, so that the 250
 * characters around a vote's signature pack to 115 bytes and not 200. It is part of pack1:
 * both ends start from the same text, so it is never changed (another text is another
 * capability). What comes most often stands last.
 */
const PACK_DICT = Buffer.from(
  [
    // a traffic report
    '{"t":"gossip","d":{"kind":"netstat","body":{"v":3,"chainId":"umbra-5","node":"umb1',
    '","wallet":"umb1',
    '","region":null,"t":17',
    ',"window":60,"up":',
    ',"down":',
    ',"tunnel":0,"tunnels":0,"peers":',
    ',"links":{"??":',
    '},"cover":0,"chaff":0,"via":{"umb1',
    '":',
    ',"umb1',
    '},"dsaPub":"',
    '","walletSig":"',
    // a decided block, a proposal
    '"}]}}}}',
    ',"commit":{"round":0,"sigs":[{"v":"umb1',
    '{"t":"gossip","d":{"kind":"block","body":{"height":',
    '{"t":"gossip","d":{"kind":"cons","body":{"kind":"proposal","height":',
    ',"round":0,"validRound":-1,"block":{"height":',
    ',"chainId":"umbra-5","prevHash":"',
    '","round":0,"timestamp":17',
    ',"proposer":"umb1',
    '","proposerPub":"',
    '","lastCommit":{"round":0,"sigs":[{"v":"umb1',
    '"},{"v":"umb1',
    '","s":"',
    '"}]},"txRoot":"0000000000000000000000000000000000000000000000000000000000000000","txCount":0,"stateRoot":"',
    '","valHash":"',
    '","txs":[],"signal":',
    ',"hash":"',
    '","sig":"',
    '"},"proposer":"umb1',
    // what a peer is told of
    '{"t":"gh","d":{"k":"block","ids":["',
    '{"t":"gh","d":{"k":"netstat","ids":["',
    '"],"n":[0,',
    '{"t":"gh","d":{"k":"cons","ids":["',
    '","',
    '"]}}',
    // a vote
    ',"resend":0.',
    '{"t":"gossip","d":{"kind":"cons","body":{"kind":"vote","type":"precommit","height":',
    ',"round":0,"hash":null,"validator":"umb1',
    '{"t":"gossip","d":{"kind":"cons","body":{"kind":"vote","type":"prevote","height":',
    ',"round":0,"hash":"',
    '","validator":"umb1',
    '","sig":"',
    '"}}}',
  ].join(''),
  'latin1',
);
// (level 1: text like this packs as well at any level, in less time)
const packDeflate = (buf) => zlib.deflateRawSync(buf, { level: 1, dictionary: PACK_DICT });
const HEX_MIN = 128; // hex text shorter than this stays text (hashes and addresses: DEFLATE does as well)
const REF_MIN = 512; // a part shorter than this is not worth naming
const REF_KEY = 48; // a message's part is found by its first characters, then compared whole
const REF_PARTS = 4; // parts of one message that later ones may copy
const REF_PIECES_MAX = 4096; // pieces in one frame
const REF_FRAME_MIN = 8 * 1024; // a frame smaller than this (a vote) repeats nothing: no copies looked for
// What a link may have unpacked for it: 16 MB a second, 64 MB at once (all the votes and
// proposals of a thousand validators through one link are 6 MB a second). And of that, what
// may be put together from copies, where a few kilobytes sent come to megabytes: 1 MB a
// second, 4 MB at once (a proposal and a decided block of 150 validators every four seconds,
// through one link). Past that a frame is asked for whole, which costs its sender the frame.
const PACK_BURST = 64 * 1024 * 1024;
const PACK_PER_S = 16 * 1024 * 1024;
const COPY_BURST = 4 * 1024 * 1024;
const COPY_PER_S = 1024 * 1024;
/*
 * Link shaping, on disguised links (WebSocket inside HTTPS, e.g. behind Apache2).
 * An observer of such a link sees only TLS records: their sizes and timing. Without
 * shaping, sizes give away what is inside (a WireGuard handshake is always 148 bytes, a
 * keepalive 32, a vote ~7 KB) and timing gives away which links carry a VPN. So on these
 * links, when both ends support it:
 *   - every frame is padded to a size class (1 KB steps to 4 KB, 4 KB steps to 16 KB,
 *     then 16 KB steps): [0xFE][u32 length][frame][zero padding], all inside AES-GCM
 *   - chaff frames ([0xFD][padding], thrown away on arrival) go out at random
 *     (exponential) intervals whenever the link has been quiet, so idle links, links with
 *     cover tunnels and links carrying a VPN share the same baseline
 * Real traffic above that baseline still shows as volume; padding and chaff remove the
 * shapes, not the amount.
 */
const SHAPED = 0xfe;
const CHAFF = 0xfd;
/** The first plaintext byte of a frame, as a buffer ready for the cipher (made once, not for every frame). */
const KIND_BYTE = Object.fromEntries(
  [BIN_VPN, BIN_TXS, BIN_BLOCK, BIN_CELL, BIN_PACK, CHAFF].map((k) => [k, Buffer.from([k])]),
);
const padTo = (n) =>
  n <= 1024
    ? 1024
    : n <= 4096
      ? Math.ceil(n / 1024) * 1024
      : n <= 16384
        ? Math.ceil(n / 4096) * 4096
        : Math.ceil(n / 16384) * 16384;
const CHAFF_SIZES = [1024, 1024, 1024, 2048, 2048, 4096];
const ZEROS = Buffer.alloc(16384);
const zeros = (n) => (n <= ZEROS.length ? ZEROS.subarray(0, n) : Buffer.alloc(n));
const MAX_FRAME = 32 * 1024 * 1024; // older peers may still send a whole block as one JSON frame
const MAX_HELLO_FRAME = 64 * 1024; // before the handshake: hello and key exchange are ~15 KB
const MAX_INFLIGHT = 384 * 1024 * 1024; // all peers' half-received large frames together
// Who is let in (1.4.8). A connection from this same machine (a wallet on the server, say) always
// is: a full node used to turn even those away. A node that serves the API (openInbound) lets in
// every node that connects to it, however many; one that doesn't keeps to maxPeers as before. What
// stays limited on an open node is how many connections are in the middle of their (post-quantum,
// so costly) handshake at once, so that no one can flood it with them.
const MAX_HANDSHAKES = 64;
const isLoopback = (a) => /^(127\.|::1$|::ffff:127\.)/.test(String(a || ''));
const BIG_FRAME = 1024 * 1024;
const HANDSHAKE_MS = 10_000;
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 60_000; // messages per peer per window: room for a gateway passing on several thousand wallet tx/s
const BINARY_RATE_MAX = 200_000; // tunnelled VPN packets get their own, larger budget
const SEEN_MAX = 50_000;
// dedup key for a gossip message: SHA-256 of its exact bytes (hardware SHA on most CPUs);
// hashing canonical JSON with SHA3 cost ~20 µs per transaction
const gidOf =
  typeof nodeCrypto.hash === 'function'
    ? (buf) => nodeCrypto.hash('sha256', buf, 'base64')
    : (buf) => nodeCrypto.createHash('sha256').update(buf).digest('base64');

/*
 * Passing gossip on by telling (lazy1).
 *
 * A flood sends every message over every link, usually in both directions. With V validators
 * whose nodes each link to P others, a node sends each of a block's 2V votes P times and the
 * block's proposal as often: on the main network at the end of 2026 (30 validators, about 25
 * links each) some 17 MB for every block, 390 GB a day for every node, 99% of all traffic.
 *
 * For the kinds of gossip the engine names (node.lazy), a node now tells its peers the ID
 * of a message it has ('gh') instead of sending them the message. A peer that lacks it asks
 * for it ('gw') and gets it as the same gossip frame as before. What a node makes itself it
 * still sends whole to every peer where the kind says so (`push`: votes and proposals, which
 * everyone needs and at once). So on a well-connected network a vote reaches each node once,
 * from its maker, and the telling costs some 25 bytes a link.
 *
 * A node that is told of a message waits a moment before it asks (LAZY_GRACE_MS): the
 * message is usually on its way from its maker. Then it asks one of the peers that told it,
 * and when nothing has come after LAZY_RETRY_MS, another. A peer that tells and does not
 * send when asked has broken its word: that is counted against it (Peer.lazyMiss, halved
 * every minute, taken back as it sends what it is asked for), and a peer with fewer such
 * misses is always asked before it. Between peers that are equal in this the engine's
 * choice decides (node.lazyPrefer: validators' nodes), then chance. So a peer that tells and
 * never sends costs a node a wait or two, not the message, and stake buys no place in front
 * of peers that keep their word. (As the broken promises that libp2p's gossipsub 1.1 counts
 * against a peer.)
 *
 * Two nodes that both have a message would each tell the other: on a well-connected network,
 * where nearly every node has a vote from its maker, two tellings a link for nothing. So one
 * end of a link names a message first, and the other holds its telling back for LAZY_HOLD_MS
 * and drops it when the message has been named to it meanwhile. Which end goes first is
 * decided by the message (the last character of its ID) and the two node IDs, so both ends
 * agree and each goes first for half the messages. A peer that asks for a message it was told
 * of late shows that it depends on this node's telling: it is told everything at once for
 * the next minute (LAZY_NEEDS_MS), and again when a message was late for it after that. So
 * of what a peer depends on this node for, about one telling a minute is late, by
 * LAZY_HOLD_MS, and no peer can make a node hold back what it tells others. And a node that so far knows a message only from peers that
 * have broken their word waits for the tellings that are held back before it asks one of
 * those. (1.9.0. A peer of an older release always tells at once: with it only this end's
 * half is saved.)
 *
 * Of a large message (LAZY_BIG and up) a node also says how many bytes it has. A proposal is
 * hundreds of kilobytes and takes a far peer a second to receive from its maker, by which
 * time nearer peers have told of it. So a node that is told of a large message looks first whether a
 * frame of that size is arriving from some peer and is at least half here, and if so waits
 * for it instead of fetching a second copy (twice at most, LAZY_RETRY_MS each: a peer that
 * wants to hold a node up this way has to send half the message to gain under a second).
 *
 * A message is asked for by ID and judged when it arrives exactly as a flooded one is, so
 * nothing is taken on a peer's word. And a validator still sends its own votes again when a
 * block takes long (consensus/tendermint.js): the copy has the vote's ID, and a node that
 * has the vote tells it once more to the peers that have not shown they have it. A node
 * that missed a vote the first time is therefore offered it again, as a flood would have
 * brought it again.
 *
 * A decided block is told of by its height and hash, and every validator's copy of it differs
 * (its own set of the signatures). Whether a copy is the block only the chain can say. So a
 * node tells of a block, and keeps a copy for those that ask, only once its own chain has
 * taken the block, and the copy is its own (gossip, offer): a copy that is passing through
 * is neither kept nor told of, and nobody can make a node hand out a bad copy under a good
 * block's name.
 *
 * Peers without lazy1 are sent everything whole as before, and what they flood is taken as
 * before: a network may be part old, part new. (This is lazy push as in epidemic broadcast
 * trees, Leitao, Pereira and Rodrigues 2007, and as IHAVE/IWANT in libp2p's gossipsub.)
 */
const LAZY_ID_RE = /^[A-Za-z0-9+/:=_-]{8,100}$/;
const LAZY_BATCH_MS = 15; // IDs for a peer are collected this long and sent in one frame
// What a peer has named in the meantime is not named back to it (Peer._sendTells). A timer
// that is due runs before what has arrived on the links is read, and on a busy node much may
// have arrived: so a telling that was held back goes out after that has been read, in the
// same turn of the loop.
const afterInput = (fn) => setImmediate(fn);
const LAZY_HOLD_MS = 150; // the end of a link that does not go first holds its telling this long
const LAZY_NEEDS_MS = 60_000; // a peer that asked for what it was told of late is told at once for this long
const LAZY_GRACE_MS = 80; // told of a message: wait this long (and up to half as long again) for it to come by itself
const LAZY_RETRY_MS = 400; // asked and nothing came: ask the next peer that has it
const LAZY_TRIES = 5;
const LAZY_IDS_PER_FRAME = 400;
const LAZY_KEEP_MS = 120_000; // how long a message stays ready for peers that ask for it
const LAZY_KEEP_BYTES = 96 * 1024 * 1024;
const LAZY_WANTS_MAX = 8192; // messages a node may be waiting for at once
const LAZY_KNOWN_MAX = 8192; // IDs remembered for one link
const LAZY_MISS = 2; // counted against a peer that told of a message and did not send it when asked
const LAZY_MISS_MAX = 64;
const LAZY_MISS_HALF_MS = 60_000;
const LAZY_SLOW_WAITS = 2; // a frame that may be the message is arriving and half here: wait this often more for it
const LAZY_BIG = 32 * 1024; // from this size a message is looked for among the frames that are arriving

const dnsCache = require('./dns-cache');
const REGION_RE = /^[A-Z]{2}$/; // ISO 3166 country code
const OWNER_RE = /^[0-9a-f]{16}$/; // a hash of what the operator of several webhosts calls himself
/** Any name, the same for all his webhosts. Only its hash is sent; it says that two belong together, not whose they are. */
const ownerTag = (name) =>
  typeof name === 'string' && name.trim() ? C.toHex(C.hash('umbra-webhost-owner:' + name.trim())).slice(0, 16) : null;
const cleanHost = (h) => String(h || '').replace(/^::ffff:/, '');

/** The address a node proves is its wallet's ({wallet, walletPub, walletSig} over its node ID), or null. */
function provenWallet(h, nodeId) {
  return typeof h.wallet === 'string' &&
    h.walletPub &&
    h.walletSig &&
    C.addressFromPub(C.fromHex(h.walletPub)) === h.wallet &&
    C.provider().dsa.verify(C.fromHex(h.walletPub), C.hash('umbra-node-wallet:' + nodeId), C.fromHex(h.walletSig))
    ? h.wallet
    : null;
}

class Peer extends EventEmitter {
  constructor(node, socket, initiator, dialAddr) {
    super();
    this.node = node;
    this.socket = socket;
    this.caps = new Set();
    this.initiator = initiator;
    this.dialAddr = dialAddr || null;
    this.chunks = [];
    this.have = 0;
    this.need = -1;
    this.big = 0; // receive buffer (see _data)
    this.bytesIn = 0;
    this.bytesOut = 0;
    this.tunnelIn = 0;
    this.binIn = 0; // what the binary frame being handled added to it
    this.tunnelOut = 0;
    // cells of the private route on this link: left out of what a node publishes about its
    // traffic (network/traffic.js), so that the report of a minute does not show a cell pass
    this.cellIn = 0;
    this.cellOut = 0;
    this.shaped = false;
    this.coverOut = 0;
    this.coverIn = 0;
    this.lastReal = 0;
    this.chaffTimer = null; // link shaping
    this.lazyKnows = new Set(); // IDs of messages the node at the other end has (lazy1)
    this.lazyTold = new Set(); // IDs it was told of by this node, and has not shown it has
    this.lazyWhole = new Set(); // IDs it was sent a second time, whole, because it asked for that (pack1)
    this.lazySent = new Set(); // IDs it asked for and was sent
    this.lazyMiss = 0; // it told of messages and did not send them when asked (halves every minute)
    this.lazyMissAt = 0;
    this.lazyOut = null; // kind -> IDs waiting to be told
    this.lazyTimer = null;
    this.lazyHeld = null; // ID -> { kind, size, at }: tellings held back (LAZY_HOLD_MS), oldest first
    this.lazyHoldTimer = null;
    this.lazyLate = new Set(); // IDs it was told of after such a wait
    this.lazyAskedAt = 0; // when it last asked for a message it depends on this node for
    this.ready = false;
    this.closed = false;
    this.sendCtr = 0n;
    this.recvCtr = 0n;
    this.sendIv = Buffer.alloc(12); // the counters are written into these for each frame
    this.recvIv = Buffer.alloc(12);
    this.rate = { start: Date.now(), n: 0, bin: 0 };
    this.remoteHost = cleanHost(socket.remoteAddress) || (dialAddr ? dialAddr.split(/:(?=\d+$)/)[0] : '');
    this.eph = C.provider().kem.keygen();
    this.nonce = nodeCrypto.randomBytes(32).toString('hex');
    this.myHello = null;
    this.timer = setTimeout(() => this.close('handshake timeout'), HANDSHAKE_MS);
    if (socket.setNoDelay) socket.setNoDelay(true);
    socket.on('data', (d) => this._data(d));
    // (with the system's reason: ECONNRESET is the other side or a firewall cutting the link,
    // ETIMEDOUT or EHOSTUNREACH a host that cannot be reached, ECONNREFUSED nothing listening)
    socket.on('error', (e) => this.close(`socket error${e && e.code ? ': ' + e.code : ''}`));
    socket.on('close', () => this.close('closed'));
    // a link this node opened says hello once it is connected, when it is known where to
    if (initiator) socket.once('connect', () => this._begin());
    else this._begin();
  }

  /**
   * Send the first message of the link. It says which node this is and which wallet runs
   * it, in the clear, so it is the node's last chance to keep quiet: with node.allow set
   * (the engines: not on a link that would leave through the VPN) the link is asked about
   * first, by the address it is really connected to, and closed unsaid if the answer is no.
   */
  _begin() {
    if (this.closed || this.myHello) return;
    this.remoteHost = cleanHost(this.socket.remoteAddress) || this.remoteHost;
    if (this.node.allow && !this.node.allow(this)) {
      this.close('not allowed');
      return;
    }
    this.myHello = this.node._hello(this.eph.publicKey, this.nonce);
    this.saidWallet = !!this.myHello.wallet;
    this._writeRaw(Buffer.from(JSON.stringify(this.myHello)));
  }

  _writeRaw(payload) {
    this._writeFrame([payload]);
  }

  /** One length-prefixed frame from several pieces, without copying big pieces together. */
  _writeFrame(parts) {
    if (this.closed) return;
    let n = 0;
    for (const b of parts) n += b.length;
    this.bytesOut += n + 4;
    this.node.netOut += n + 4; // (all links together: network/bandwidth.js)
    const len = Buffer.allocUnsafe(4);
    len.writeUInt32BE(n, 0);
    if (n >= 64 * 1024 && typeof this.socket.cork === 'function') {
      this.socket.cork();
      this.socket.write(len);
      for (const b of parts) this.socket.write(b);
      process.nextTick(() => this.socket.uncork());
    } else {
      this.socket.write(Buffer.concat([len, ...parts], n + 4));
    }
  }

  /**
   * Incoming bytes. Pieces are only collected until a whole frame is there, then joined
   * once: joining on every TCP read made a 30 MB frame cost gigabytes of copying.
   */
  _data(d) {
    this.bytesIn += d.length;
    this.node.netIn += d.length;
    this.heardAt = Date.now();
    if (this.closed) return;
    this.chunks.push(d);
    this.have += d.length;
    for (;;) {
      if (this.need < 0) {
        if (this.have < 4) return;
        if (this.chunks[0].length < 4) this.chunks = [Buffer.concat(this.chunks, this.have)];
        const len = this.chunks[0].readUInt32BE(0);
        const cap = this.recvKey ? MAX_FRAME : MAX_HELLO_FRAME;
        if (len > cap) return this.close('frame too large');
        if (len >= BIG_FRAME) {
          if (this.node.inflight + len > MAX_INFLIGHT) return this.close('busy: too much half-received data');
          this.big = len;
          this.node.inflight += len;
        }
        this.need = len;
      }
      if (this.have < 4 + this.need) return;
      const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.have);
      const frame = all.subarray(4, 4 + this.need);
      const rest = all.subarray(4 + this.need);
      this.chunks = rest.length ? [rest] : [];
      this.have = rest.length;
      this.need = -1;
      if (this.big) {
        this.node.inflight -= this.big;
        this.big = 0;
      }
      try {
        this._frame(frame);
      } catch (e) {
        return this.close('bad frame: ' + e.message);
      }
      if (this.closed) return;
    }
  }

  _frame(frame) {
    if (!this.peerHello) return this._onHello(JSON.parse(frame.toString()));
    if (!this.recvKey) return this._onKex(JSON.parse(frame.toString()));
    // encrypted
    const now = Date.now();
    if (now - this.rate.start > RATE_WINDOW_MS) this.rate = { start: now, n: 0, bin: 0 };
    if (this.rate.n > RATE_MAX) throw new Error('rate limit');
    if (frame.length < 17) throw new Error('short frame');
    const iv = this.recvIv; // (the cipher copies it: one buffer per link, not one per frame)
    iv.writeBigUInt64BE(this.recvCtr++, 4);
    const d = nodeCrypto.createDecipheriv('aes-256-gcm', this.recvKey, iv, { authTagLength: 16 });
    d.setAuthTag(frame.subarray(frame.length - 16));
    const pt = d.update(frame.subarray(0, frame.length - 16));
    d.final(); // throws unless the tag checks out: nothing below runs on unauthenticated bytes
    return this._plain(pt, frame.length);
  }

  _plain(pt, frameLen) {
    if (pt[0] === SHAPED || pt[0] === CHAFF) {
      if (!this.node.caps.includes('shape1')) throw new Error('unexpected shaped frame');
      if (pt[0] === CHAFF) {
        this.coverIn += frameLen + 4;
        this.rate.n++;
        return undefined;
      }
      if (pt.length < 5) throw new Error('short shaped frame');
      const n = pt.readUInt32BE(1);
      if (5 + n > pt.length || n === 0) throw new Error('bad shaped frame');
      this.coverIn += pt.length - 5 - n;
      pt = pt.subarray(5, 5 + n);
    }
    const frame = { length: frameLen };
    if (pt[0] === BIN_VPN) {
      // binary channel (VPN packets): no JSON
      if (++this.rate.bin > BINARY_RATE_MAX) throw new Error('binary rate limit');
      this.tunnelIn += this.binIn = frame.length + 4; // (binIn: for a listener that finds it is cover)
      return this.node.emit('binary', this, pt.subarray(1));
    }
    if (pt[0] === BIN_TXS) {
      // a batch of transactions, binary encoded: from relaying nodes, or from wallets when this
      // node takes them (txin2)
      if (!this.caps.has('txrelay2') && !this.node.caps.includes('txin2')) throw new Error('unexpected binary frame');
      this.rate.n++;
      return this.node.emit('txbatch', this, pt.subarray(1));
    }
    if (pt[0] === BIN_BLOCK) {
      // part of a catch-up block we asked for (the engine checks that)
      if (!this.node.caps.includes('blocks2')) throw new Error('unexpected binary frame');
      this.rate.n++;
      return this.node.emit('blockpart', this, pt.subarray(1));
    }
    if (pt[0] === BIN_CELL) {
      // a cell of the private route: only nodes that said they pass cells on are sent any; and
      // answers to questions this node asked through a webhost (network/ask.js; 5: an answer)
      if (!this.node.caps.includes('mix1') && !(this.node.asks && pt[1] === 5))
        throw new Error('unexpected binary frame');
      this.rate.n++;
      this.cellIn += frame.length + 4;
      return this.node.emit('cell', this, pt.subarray(1));
    }
    this.rate.n++;
    let packed = null;
    if (pt[0] === BIN_PACK) {
      // a packed frame: the frame it stands for, or nothing yet (a message it copies from is
      // not here: the whole frame has been asked for)
      if (!this.node.packOn) throw new Error('unexpected packed frame');
      packed = this.node._unpack(this, pt);
      if (!packed) return undefined;
      pt = packed.pt;
    }
    const msg = JSON.parse(pt.toString());
    if (!msg || typeof msg.t !== 'string') throw new Error('bad message');
    if (packed && !this.node._packedOk(this, msg, pt, packed)) return undefined;
    this.node._onMessage(this, msg, pt, !!(packed && packed.copied));
  }

  _onHello(h) {
    const node = this.node;
    if (!this.myHello) throw new Error('hello before this side was ready'); // (nothing is answered before _begin)
    if (h.v !== PROTOCOL) throw new Error('protocol version mismatch');
    if (h.chainId !== node.chainId || h.genesis !== node.genesisHash) throw new Error('different chain');
    const dsaPub = C.fromHex(h.dsaPub);
    if (C.addressFromPub(dsaPub) !== h.nodeId) throw new Error('node id mismatch');
    if (h.nodeId === node.id) throw new Error('connected to self');
    this.peerHello = h;
    this.id = h.nodeId;
    this.listenPort = Number.isInteger(h.port) && h.port > 0 && h.port < 65536 ? h.port : null;
    this.url = isWsUrl(h.url) ? h.url : null; // disguised (HTTPS/WebSocket) entrance, if it has one
    this.region = typeof h.region === 'string' && REGION_RE.test(h.region) ? h.region : null; // self-declared country, optional
    this.owner = typeof h.owner === 'string' && OWNER_RE.test(h.owner) ? h.owner : null; // the same for all of one operator's webhosts, optional
    this.caps = new Set(Array.isArray(h.caps) ? h.caps.filter((x) => typeof x === 'string' && CAPS.includes(x)) : []);
    this.height = h.height || 0;
    // wallet binding (optional): proves which on-chain address runs this node
    this.wallet = provenWallet(h, h.nodeId);
    const { cipherText, sharedSecret } = C.provider().kem.encapsulate(C.fromHex(h.kemPub));
    this.ssOut = sharedSecret;
    this.kemSizes = [this.eph.publicKey.length, cipherText.length]; // (of key changes: rekey1)
    this.transcript = C.hash(canonical(this.initiator ? { i: this.myHello, r: h } : { i: h, r: this.myHello }));
    const role = this.initiator ? 'I' : 'R';
    const ctHex = C.toHex(cipherText);
    const sig = C.provider().dsa.sign(
      node.identity.secretKey,
      C.hash(C.toHex(this.transcript) + ':' + role + ':' + ctHex),
    );
    this._writeRaw(Buffer.from(JSON.stringify({ ct: ctHex, sig: C.toHex(sig) })));
  }

  _onKex(k) {
    const role = this.initiator ? 'R' : 'I';
    const ok = C.provider().dsa.verify(
      C.fromHex(this.peerHello.dsaPub),
      C.hash(C.toHex(this.transcript) + ':' + role + ':' + k.ct),
      C.fromHex(k.sig),
    );
    if (!ok) throw new Error('handshake signature invalid');
    const ssIn = C.provider().kem.decapsulate(C.fromHex(k.ct), this.eph.secretKey);
    const ssIR = this.initiator ? this.ssOut : ssIn;
    const ssRI = this.initiator ? ssIn : this.ssOut;
    const okm = C.provider().hkdf(new Uint8Array([...ssIR, ...ssRI]), this.transcript, 'umbra-p2p-v1', 64);
    const kIR = Buffer.from(okm.slice(0, 32)),
      kRI = Buffer.from(okm.slice(32, 64));
    this.sendKey = this.initiator ? kIR : kRI;
    this.recvKey = this.initiator ? kRI : kIR;
    this.eph = null;
    this.ssOut = null; // forget ephemeral secrets
    // (what the link's next keys are made from, together with a new secret: see REKEY_MS)
    this.chainSecret = Buffer.from(
      C.provider().hkdf(new Uint8Array([...ssIR, ...ssRI]), this.transcript, 'umbra-p2p-v1/next', 32),
    );
    this.rekeys = 0;
    clearTimeout(this.timer);
    this.ready = true;
    this.node._onReady(this);
  }

  /* ---------- fresh keys (rekey1, see REKEY_MS) ---------- */
  _rekeyLater() {
    if (this.closed || !this.initiator || !this.caps.has('rekey1') || !this.node.caps.includes('rekey1')) return;
    this.rekeyTimer = setTimeout(() => this._rekey(), this.node.rekeyMs * (0.75 + random() / 2));
    this.rekeyTimer.unref?.();
  }
  _rekey() {
    if (this.closed || !this.ready || this.rekeyEph) return;
    this.rekeyEph = C.provider().kem.keygen();
    this.send('rk1', { k: Buffer.from(this.rekeyEph.publicKey).toString('base64') });
    clearTimeout(this.rekeyTimer);
    this.rekeyTimer = setTimeout(() => this.close('no answer to new keys'), REKEY_WAIT_MS);
    this.rekeyTimer.unref?.();
  }
  /** The keys that follow, for both directions; the chain secret goes on with them. */
  _nextKeys(secret, pub, ct) {
    const salt = Buffer.from(C.hash(Buffer.concat([this.transcript, pub, ct]))); // (Electron's own crypto has no SHA-3)
    const ikm = Buffer.concat([Buffer.from(secret), this.chainSecret]);
    const okm = Buffer.from(C.provider().hkdf(new Uint8Array(ikm), salt, 'umbra-p2p-rekey1', 96));
    ikm.fill(0);
    if (secret.fill) secret.fill(0);
    this.chainSecret.fill(0);
    this.chainSecret = Buffer.from(okm.subarray(64, 96));
    const next = { ir: Buffer.from(okm.subarray(0, 32)), ri: Buffer.from(okm.subarray(32, 64)) };
    okm.fill(0);
    return next;
  }
  _useSend(key) {
    this.sendKey.fill(0);
    this.sendKey = key;
    this.sendCtr = 0n;
  }
  _useRecv(key) {
    this.recvKey.fill(0);
    this.recvKey = key;
    this.recvCtr = 0n;
  }
  /** rk1 (a new public key), rk2 (its answer, the last frame under that side's old key), rk3 (the same from the opener). */
  _onRekey(t, d) {
    if (!this.caps.has('rekey1') || !this.node.caps.includes('rekey1')) return;
    const bytes = (v, n) => {
      const b = typeof v === 'string' && v.length <= 4096 ? Buffer.from(v, 'base64') : null;
      if (!b || b.length !== n) throw new Error('bad key change');
      return b;
    };
    if (t === 'rk1') {
      const now = Date.now();
      const least = Math.min(REKEY_LEAST_MS, this.node.rekeyMs / 10);
      if (this.initiator || this.nextRecv || now - (this.rekeyAt || 0) < least)
        throw new Error('unexpected key change');
      this.rekeyAt = now;
      const pub = bytes(d && d.k, this.kemSizes[0]);
      const { cipherText, sharedSecret } = C.provider().kem.encapsulate(new Uint8Array(pub));
      const next = this._nextKeys(sharedSecret, pub, cipherText);
      this.send('rk2', { c: Buffer.from(cipherText).toString('base64') });
      this._useSend(next.ri);
      this.nextRecv = next.ir; // from the opener's rk3 on
    } else if (t === 'rk2') {
      if (!this.rekeyEph) throw new Error('unexpected key change');
      const ct = bytes(d && d.c, this.kemSizes[1]);
      const secret = C.provider().kem.decapsulate(new Uint8Array(ct), this.rekeyEph.secretKey);
      const next = this._nextKeys(secret, this.rekeyEph.publicKey, ct);
      if (this.rekeyEph.secretKey.fill) this.rekeyEph.secretKey.fill(0);
      this.rekeyEph = null;
      this._useRecv(next.ri);
      this.send('rk3', {});
      this._useSend(next.ir);
      this.rekeys++;
      clearTimeout(this.rekeyTimer);
      this._rekeyLater();
    } else {
      if (!this.nextRecv) throw new Error('unexpected key change');
      this._useRecv(this.nextRecv);
      this.nextRecv = null;
      this.rekeys++;
    }
  }

  /** Encrypt and send one frame: an optional kind byte, then the plaintext (in one or more pieces). */
  _sendEncrypted(kind, ...pts) {
    if (!this.ready || this.closed) return 0;
    let n = kind === null ? 0 : 1;
    for (const pt of pts) n += pt.length;
    const iv = this.sendIv; // (the cipher copies it: one buffer per link, not one per frame)
    iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    const parts = [];
    let pad = 0;
    if (this.shaped) {
      // [0xFE][u32 n][frame][padding] up to the size class
      const head = Buffer.allocUnsafe(5);
      head[0] = SHAPED;
      head.writeUInt32BE(n, 1);
      parts.push(c.update(head));
      pad = padTo(5 + n) - 5 - n;
      this.lastReal = Date.now();
    }
    if (kind !== null) parts.push(c.update(KIND_BYTE[kind]));
    for (const pt of pts) parts.push(c.update(pt));
    if (pad) {
      parts.push(c.update(zeros(pad)));
      this.coverOut += pad;
    }
    const fin = c.final();
    if (fin.length) parts.push(fin);
    parts.push(c.getAuthTag());
    this._writeFrame(parts);
    return n + 16;
  }

  /** Start link shaping, if this is a disguised link and the peer understands it. */
  _startShaping() {
    const disguised =
      (this.dialAddr && isWsUrl(this.dialAddr)) ||
      (this.socket && this.socket.constructor && this.socket.constructor.name === 'WsSocket');
    this.shaped = !!(disguised && this.node.caps.includes('shape1') && this.caps.has('shape1'));
    if (this.shaped) {
      if (this.socket.setPing) this.socket.setPing(0); // the chaff keeps proxies from idling the link out
      this._chaffLater();
    }
  }

  _chaffLater() {
    if (this.closed || !this.shaped) return;
    const mean = this.node.chaffMs;
    const gap = Math.min(mean * 5, -Math.log(1 - random()) * mean); // exponential: no rhythm to spot
    this.chaffTimer = setTimeout(() => {
      // (quiet: over 85% of the day's bandwidth limit; spare: room under --rate-limit; network/bandwidth.js)
      if (!this.node.quiet && (!this.node.spare || this.node.spare()) && Date.now() - this.lastReal >= mean)
        this._sendChaff(CHAFF_SIZES[(random() * CHAFF_SIZES.length) | 0]);
      this._chaffLater();
    }, gap);
    this.chaffTimer.unref?.();
  }

  _sendChaff(size) {
    if (!this.ready || this.closed) return;
    const iv = this.sendIv;
    iv.writeBigUInt64BE(this.sendCtr++, 4);
    const c = nodeCrypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
    const parts = [c.update(KIND_BYTE[CHAFF]), c.update(zeros(size - 1))];
    const fin = c.final();
    if (fin.length) parts.push(fin);
    parts.push(c.getAuthTag());
    this.coverOut += size + 20;
    this.node.chaffOut += size + 24; // (as it is on the wire: network/bandwidth.js)
    this._writeFrame(parts);
  }

  /** Send a binary-encoded transaction batch (only to peers with the txrelay2 ability). */
  sendTxBatch(buf) {
    this._sendEncrypted(BIN_TXS, buf);
  }

  /** One part of a catch-up block (only to peers with the blocks2 ability). */
  sendBlockPart(head, data) {
    this._sendEncrypted(BIN_BLOCK, head, data);
  }

  /** A cell of the private route (only to peers with the mix1 ability). */
  sendCell(buf) {
    const out = this.bytesOut;
    const pad = this.coverOut;
    this._sendEncrypted(BIN_CELL, buf);
    // (all it took on the wire, a shaped link's padding included: none of it is reported)
    this.cellOut += this.bytesOut - out;
    this.coverOut = pad;
  }

  /** Raw bytes on the encrypted link (used for VPN packets). */
  /** dummy: padding for a tunnel (network/front.js): cover, not traffic. */
  sendBinary(buf, dummy = false) {
    const pad = this.coverOut;
    const n = this._sendEncrypted(BIN_VPN, buf);
    if (dummy) this.coverOut = pad + n + 4;
    else this.tunnelOut += n + 4;
  }

  send(t, d) {
    const pt = Buffer.from(JSON.stringify({ t, d }));
    // (the IDs a peer is told of are public and the same for every peer: packed like gossip)
    if (t === 'gh') return void this.sendPlain(pt);
    this._sendEncrypted(null, pt);
  }

  /** Bytes queued to this peer and not yet sent. */
  get queued() {
    return (this.socket && this.socket.writableLength) || 0;
  }

  /**
   * May this peer be sent a reply that costs this node work or bandwidth (blocks, headers,
   * proofs, sites, a block's details)? Not while more than 16 MB already wait to go out to
   * it, and no more than 50 a second (a burst of 100): a peer could otherwise ask for 6,000
   * a second, each of which can be megabytes, and fill this node's memory and processor.
   */
  heavyOk() {
    if (this.queued > 16 * 1024 * 1024) return false;
    const now = Date.now();
    const b = this._heavy || (this._heavy = { t: now, n: 100 });
    b.n = Math.min(100, b.n + ((now - b.t) * 50) / 1000);
    b.t = now;
    if (b.n < 1) return false;
    b.n -= 1;
    return true;
  }

  /**
   * An already-serialized message (gossip is serialized once, not once per peer). Packed for
   * a peer that takes packed frames, where that is smaller (BIN_PACK above); `ref`: the same
   * frame as pieces, for a peer that has every message it copies from; false: as it is (what
   * is not gossip of a kind that is told of is never packed).
   */
  sendPlain(pt, ref = null) {
    if (ref !== false && this.node.packOn && this.caps.has('pack1') && pt.length >= PACK_MIN) {
      if (ref && ref.ids.every((id) => this.lazyKnows.has(id) || this.lazyTold.has(id) || this.lazySent.has(id))) {
        this.node.packStats.byCopy++;
        this.node.packStats.saved += pt.length - ref.buf.length;
        return void this._sendEncrypted(BIN_PACK, ref.buf);
      }
      const z = this.node._packed(pt);
      if (z) {
        this.node.packStats.deflated++;
        this.node.packStats.saved += pt.length - z.length;
        return void this._sendEncrypted(BIN_PACK, z);
      }
    }
    this._sendEncrypted(null, pt);
  }

  /** The node at the other end has the message with this ID (lazy1). */
  _knows(id) {
    if (this.lazyKnows.size >= LAZY_KNOWN_MAX) this.lazyKnows.clear(); // (it is then told of some again: harmless)
    this.lazyKnows.add(id);
  }

  /**
   * Tell the other end that this node has a message (of `size` bytes); IDs go out together a
   * moment later.
   */
  _tell(kind, id, size = 0, now = false) {
    if (this.lazyTold.size >= LAZY_KNOWN_MAX) this.lazyTold.clear();
    this.lazyTold.add(id);
    if (!now && this._holds(id)) {
      const held = this.lazyHeld || (this.lazyHeld = new Map());
      if (!held.has(id)) held.set(id, { kind, size, at: Date.now() });
      if (held.size >= LAZY_KNOWN_MAX) return void this._tellHeld(true); // (bounded like everything kept for a link)
      if (!this.lazyHoldTimer) {
        this.lazyHoldTimer = setTimeout(() => afterInput(() => this._tellHeld()), this.node.lazyHoldMs);
        this.lazyHoldTimer.unref?.();
      }
      return;
    }
    if (this.lazyHeld) this.lazyHeld.delete(id);
    const q = this.lazyOut || (this.lazyOut = new Map());
    let ids = q.get(kind);
    if (!ids) q.set(kind, (ids = new Map()));
    ids.set(id, size);
    if (!this.lazyTimer) {
      this.lazyTimer = setTimeout(() => this._tellNow(), LAZY_BATCH_MS);
      this.lazyTimer.unref?.();
    }
  }

  /**
   * Is the telling of this message to this peer held back? Yes where the other end names it
   * first (see LAZY_HOLD_MS above), unless the peer depends on what this node tells it.
   */
  _holds(id) {
    const node = this.node;
    if (!(node.lazyHoldMs > 0) || Date.now() - this.lazyAskedAt <= LAZY_NEEDS_MS) return false;
    const lowerFirst = (id.charCodeAt(id.length - 1) & 1) === 0;
    return node.id < this.id !== lowerFirst;
  }

  _tellNow() {
    this.lazyTimer = null;
    const q = this.lazyOut;
    this.lazyOut = null;
    if (!q || this.closed || !this.ready) return;
    this._sendTells(q, false);
  }

  /** Tell what was held back long enough (all: whatever was held back) and has not been named by the other end. */
  _tellHeld(all = false) {
    clearTimeout(this.lazyHoldTimer);
    this.lazyHoldTimer = null;
    const held = this.lazyHeld;
    if (!held) return;
    if (this.closed || !this.ready) {
      this.lazyHeld = null;
      return;
    }
    const now = Date.now();
    const hold = this.node.lazyHoldMs;
    const q = new Map();
    for (const [id, x] of held) {
      if (!all && now - x.at < hold - LAZY_BATCH_MS) break; // (oldest first: the rest is younger)
      held.delete(id);
      let ids = q.get(x.kind);
      if (!ids) q.set(x.kind, (ids = new Map()));
      ids.set(id, x.size);
    }
    this._sendTells(q, true);
    if (!held.size) this.lazyHeld = null;
    else {
      const first = held.values().next().value;
      this.lazyHoldTimer = setTimeout(
        () => afterInput(() => this._tellHeld()),
        Math.max(LAZY_BATCH_MS, first.at + hold - now),
      );
      this.lazyHoldTimer.unref?.();
    }
  }

  /** q: kind -> (ID -> size). late: these were held back. */
  _sendTells(q, late) {
    for (const [k, map] of q) {
      // (what the other end has named or sent meanwhile is not named back)
      for (const id of [...map.keys()])
        if (this.lazyKnows.has(id)) {
          map.delete(id);
          this.node.lazyStats.spared++;
        }
      if (!map.size) continue;
      const ids = [...map.keys()];
      if (late) {
        if (this.lazyLate.size + ids.length > LAZY_KNOWN_MAX) this.lazyLate.clear();
        for (const id of ids) this.lazyLate.add(id);
      }
      // (sizes only where a message is large: for the rest the list would be a fifth more bytes)
      const sizes = [...map.values()].map((n) => (n >= LAZY_BIG ? n : 0));
      for (let i = 0; i < ids.length; i += LAZY_IDS_PER_FRAME) {
        const d = { k, ids: ids.slice(i, i + LAZY_IDS_PER_FRAME) };
        const n = sizes.slice(i, i + LAZY_IDS_PER_FRAME);
        if (n.some((x) => x > 0)) d.n = n;
        this.send('gh', d);
      }
    }
  }

  /** How much counts against this peer for telling and not sending (lazy1), as of now. */
  _misses(now = Date.now()) {
    if (this.lazyMiss > 0 && now - this.lazyMissAt >= 1000) {
      this.lazyMiss *= Math.pow(0.5, (now - this.lazyMissAt) / LAZY_MISS_HALF_MS);
      this.lazyMissAt = now;
      if (this.lazyMiss < 0.5) this.lazyMiss = 0;
    }
    return this.lazyMiss;
  }

  /** It did not send what it was asked for (n > 0), or it did (n < 0). */
  _missed(n, now = Date.now()) {
    this.lazyMiss = Math.max(0, Math.min(LAZY_MISS_MAX, this._misses(now) + n));
    this.lazyMissAt = now;
  }

  close(reason) {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.chaffTimer);
    clearTimeout(this.rekeyTimer);
    clearTimeout(this.lazyTimer);
    clearTimeout(this.lazyHoldTimer);
    if (this.big) {
      this.node.inflight -= this.big;
      this.big = 0;
    }
    this.chunks = [];
    this.have = 0;
    clearTimeout(this.timer);
    this.socket.destroy();
    this.node._onClose(this, reason);
  }
}

class P2PNode extends EventEmitter {
  /**
   * identity : node ML-DSA keypair {address, publicKey, secretKey}
   * wallet   : optional wallet keypair, to prove which on-chain address this node is
   */
  /**
   * ws        : optional {host, port, path} - also accept WebSocket links (behind Apache2)
   * publicUrl : optional "wss://site/secret-path" - the disguised entrance others should use
   * seeds     : "host:port" or "wss://..." entries
   */
  /**
   * relay : pass other nodes' gossip on (light wallets don't: they are leaves)
   */
  constructor({
    chainId,
    genesisHash,
    identity,
    wallet = null,
    port = 7447,
    host = '0.0.0.0',
    seeds = [],
    maxPeers = 24,
    openInbound = false,
    getHeight = () => 0,
    listen = true,
    ws = null,
    publicUrl = null,
    region = null,
    owner = null,
    caps = DEFAULT_CAPS,
    relay = true,
    chaffMs = 400,
  }) {
    super();
    Object.assign(this, {
      chainId,
      genesisHash,
      identity,
      wallet,
      port,
      host,
      seeds,
      maxPeers,
      openInbound: !!openInbound,
      getHeight,
      listenEnabled: listen,
      ws,
      publicUrl: isWsUrl(publicUrl) ? publicUrl : null,
      region: typeof region === 'string' && REGION_RE.test(region) ? region : null,
      owner: ownerTag(owner),
    });
    this.id = identity.address;
    this.peers = new Map(); // nodeId -> Peer
    this.noFlood = new Set(); // gossip kinds relayed by announcement instead (set by the engine)
    // Gossip kinds passed on by telling who has them (lazy1; set by the engine):
    //   kind -> { push, id, has }
    //   push: what this node makes itself goes whole to every peer (otherwise it is told too)
    //   id(body, bytes, gid): the message's ID; messages with one ID must be the same to
    //     whoever gets them (default: the first 22 characters of the frame's SHA-256)
    //   has(id): whether this node has it (default: a frame with that ID has arrived or left)
    this.lazy = new Map();
    this.lazyPrefer = null; // (peer) -> true: asked first for a message several peers have
    this.lazyStore = new Map(); // ID -> { kind, pt, at }: frames ready for peers that ask, oldest first
    this.lazyBytes = 0;
    this.lazyHave = new Map(); // IDs of the kinds without a `has` of their own
    this.lazyWant = new Map(); // ID -> { kind, from, asked, last, tries, timer }: told of, not here yet
    this.lazyStats = { told: 0, asked: 0, served: 0, again: 0, missed: 0, retold: 0, spared: 0 };
    this.lazyHoldMs = LAZY_HOLD_MS; // (0: this node holds no telling back)
    this.dupIn = 0; // gossip frames that arrived a second time, and their bytes
    this.dupBytes = 0;
    // What light wallets get of each gossip kind: null = nothing, a function = a slimmer
    // copy (e.g. block headers without their transaction lists). Set by the engine.
    this.lightViews = new Map();
    this.relayFilter = null; // (kind, body) -> false to not pass a message on, or (peer) -> bool to pass it to some peers only (set by the engine)
    this.relayEnabled = relay;
    this.chaffMs = chaffMs; // mean gap between chaff frames on disguised links (lower = more cover)
    this.netIn = 0; // bytes on all links since the start (network/bandwidth.js)
    this.netOut = 0;
    this.chaffOut = 0; // of those sent, the chaff frames
    this.quiet = false; // no chaff for now (near the day's bandwidth limit)
    this.spare = null; // () -> false: no chaff at this moment (--rate-limit; set by the engine)
    this.inflight = 0; // bytes of large frames half-received from all peers
    this.caps = caps.filter((x) => CAPS.includes(x));
    this.lazyOn = this.caps.includes('lazy1');
    // (pack1 rests on lazy1: a piece is copied from a message that was kept for the peers
    // that ask. A node that floods takes no packed frames, and does not say it does.)
    if (!this.lazyOn) this.caps = this.caps.filter((x) => x !== 'pack1');
    this.packOn = this.caps.includes('pack1');
    this.packCache = new WeakMap(); // frame -> its packed form, or null where that is no smaller
    this.refCache = new WeakMap(); // frame -> its form as pieces ({buf, ids}), or null
    this.refIndex = new Map(); // the first characters of a kept message's part -> { id, off, len }
    this.packStats = { deflated: 0, byCopy: 0, saved: 0, unpacked: 0, missing: 0, unsound: 0, dropped: 0 };
    this.heldBack = new Map(); // IDs of decided blocks that came as copies and were passed on to nobody yet
    this.closedIn = 0;
    this.closedOut = 0; // bytes on links that have since closed
    this.pending = new Set();
    this.gate = null; // see dial()
    this.gating = new Set();
    this.allow = null; // see Peer._begin()
    this.extra = null; // (peer) -> true: this link may be one of EXTRA_LINKS beyond maxPeers
    this.book = new Set(seeds); // "host:port"
    this.rekeyMs = REKEY_MS;
    this.showWallet = null; // () -> false: links open without saying which wallet runs this node
    this.seen = new Map();
    this.timer = null;
  }

  _hello(kemPub, nonce) {
    const h = {
      v: PROTOCOL,
      chainId: this.chainId,
      genesis: this.genesisHash,
      nodeId: this.id,
      dsaPub: C.toHex(this.identity.publicKey),
      kemPub: C.toHex(kemPub),
      nonce,
      port: this.listenEnabled ? this.port : 0,
      height: this.getHeight(),
      agent: 'umbra/0.4',
    };
    if (this.publicUrl) h.url = this.publicUrl;
    if (this.region) h.region = this.region;
    if (this.owner) h.owner = this.owner;
    h.caps = this.caps;
    if (this.wallet && (!this.showWallet || this.showWallet())) Object.assign(h, this._walletProof());
    return h;
  }
  _walletProof() {
    return {
      wallet: this.wallet.address,
      walletPub: C.toHex(this.wallet.publicKey),
      walletSig: C.toHex(C.provider().dsa.sign(this.wallet.secretKey, C.hash('umbra-node-wallet:' + this.id))),
    };
  }
  /**
   * This node's wallet has become one to show (showWallet: it is a validator or a webhost now):
   * tell the peers whose link opened before. A release before 1.10.0 learns it only when a
   * link opens, so one such link at a time is closed, to be opened again. Called now and then
   * by the engine; does nothing once every peer knows.
   */
  tellWallet() {
    if (!this.wallet || (this.showWallet && !this.showWallet())) return;
    let proof = null;
    let older = null;
    for (const p of this.peers.values()) {
      if (p.saidWallet || !p.ready) continue;
      if (p.caps.has('wallet1')) {
        p.saidWallet = true;
        p.send('wallet', (proof = proof || this._walletProof()));
      } else older = older || p;
    }
    if (older && Date.now() - (this.renewedAt || 0) > 10_000) {
      this.renewedAt = Date.now();
      older.close('opened again to show the validator it belongs to');
    }
  }

  async start() {
    if (this.listenEnabled) {
      this.server = net.createServer((s) => {
        const local = isLoopback(s.remoteAddress);
        if (
          !local &&
          (this.openInbound
            ? this.pending.size >= MAX_HANDSHAKES
            : this.peers.size + this.pending.size >= this.maxPeers * 2)
        )
          return s.destroy();
        const p = new Peer(this, s, false);
        p.local = local;
        this._track(p);
      });
      await new Promise((res, rej) => {
        this.server.once('error', rej);
        this.server.listen(this.port, this.host, res);
      });
      this.port = this.server.address().port;
    }
    if (this.ws) {
      this.wsServer = createWsServer({
        ...this.ws,
        onSocket: (sock) => {
          // (these all come through Apache, from 127.0.0.1: none counts as local)
          if (
            this.openInbound
              ? this.pending.size >= MAX_HANDSHAKES
              : this.peers.size + this.pending.size >= this.maxPeers * 2
          )
            return sock.destroy();
          this._track(new Peer(this, sock, false));
        },
      });
      await new Promise((res, rej) => {
        this.wsServer.once('error', rej);
        this.wsServer.once('listening', res);
      });
    }
    this.timer = setInterval(() => this._maintain(), 5000);
    this._maintain();
  }

  stop() {
    clearInterval(this.timer);
    this.timer = null;
    if (this.server) this.server.close();
    if (this.wsServer) this.wsServer.close();
    for (const p of [...this.peers.values(), ...this.pending]) p.close('shutdown');
    for (const w of this.lazyWant.values()) clearTimeout(w.timer);
    this.lazyWant.clear();
  }

  _track(p) {
    this.pending.add(p);
  }

  /**
   * Open a link to addr ("host:port" or a ws(s):// entrance). With a gate set (node.gate =
   * async (addr) => false | true | "the IPv4 address to use"), the link is only opened once
   * the gate has said yes, and to exactly the address it named: the engines use it to route
   * an address around the VPN before anything is sent to it.
   */
  dial(addr) {
    if (!this.gate) return this._dial(addr);
    if (this.gating.has(addr) || this._linked(addr)) return;
    this.gating.add(addr);
    Promise.resolve()
      .then(() => this.gate(addr))
      .catch(() => false)
      .then((ok) => {
        this.gating.delete(addr);
        if (ok && this.timer) this._dial(addr, typeof ok === 'string' ? ok : null);
      });
  }
  _linked(addr) {
    for (const p of [...this.peers.values(), ...this.pending]) if (p.dialAddr === addr) return true;
    return false;
  }
  _dial(addr, ip = null) {
    if (this._linked(addr)) return;
    const lookup = ip ? dnsCache.fixed(ip) : dnsCache.lookup;
    let peer;
    if (isWsUrl(addr)) peer = new Peer(this, connectWs(addr, lookup), true, addr);
    else {
      const [host, portStr] = addr.split(/:(?=\d+$)/);
      const port = +portStr;
      if (!host || !port) return;
      const s = net.connect({ host, port, lookup });
      s.once('error', () => {});
      peer = new Peer(this, s, true, addr);
    }
    peer.dialIp = ip; // the address the gate named, known before the link is connected (vpn/outside.js)
    this._track(peer);
  }

  _maintain() {
    if (this.peers.size >= this.maxPeers) return;
    const live = [...this.peers.values(), ...this.pending];
    const connected = new Set(
      live.flatMap((p) => [p.dialAddr, p.url, p.listenPort && `${p.remoteHost}:${p.listenPort}`]).filter(Boolean),
    );
    const candidates = [...this.book].filter(
      (a) => !connected.has(a) && a !== `127.0.0.1:${this.port}` && a !== this.publicUrl,
    );
    // (a few at random, each as likely as the next: no sorting of the whole address book)
    for (const a of sample(candidates, Math.max(1, this.maxPeers - this.peers.size))) this.dial(a);
    if (this.peers.size) this.sendRandom('getpeers', {});
  }

  _onReady(p) {
    this.pending.delete(p);
    const have = this.peers.get(p.id);
    if (have) {
      // Two nodes that dial each other at the same moment get two links. Were each to keep
      // the one that came up first on its own side, the two could each close a link (not the
      // same one), dial again in step, and never stay linked. So of two links that came up
      // within seconds of each other, both keep the one the node with the lower ID opened.
      // A link that has been up for longer is not given up for a new one.
      const byLower = (x) => (x.initiator ? this.id < x.id : x.id < this.id);
      if (byLower(have) || !byLower(p) || Date.now() - (have.readyAt || 0) > TWIN_LINK_MS) return p.close('duplicate');
      have.close('duplicate'); // (the other node closes the same one)
    }
    p.readyAt = Date.now();
    p._rekeyLater();
    if (
      this.peers.size >= this.maxPeers &&
      !(!p.initiator && (p.local || this.openInbound)) &&
      !(this.extra && this.peers.size < this.maxPeers + EXTRA_LINKS && this.extra(p))
    )
      return p.close('full');
    this.peers.set(p.id, p);
    p._startShaping();
    if (p.url) this.book.add(p.url);
    else if (p.listenPort) this.book.add(`${p.remoteHost}:${p.listenPort}`);
    this.emit('peer', p);
  }

  _onClose(p, reason) {
    this.pending.delete(p);
    if (p.id && this.peers.get(p.id) === p) {
      this.peers.delete(p.id);
      this.closedIn += p.bytesIn;
      this.closedOut += p.bytesOut;
      this.emit('peer-gone', p, reason);
    }
  }

  /** rebuilt: the frame was put together from copies of what this node has (pack1). */
  _onMessage(p, msg, pt, rebuilt = false) {
    if (msg.t === 'getpeers') {
      const list = [...this.peers.values()]
        .filter((x) => x !== p && (x.url || x.listenPort))
        .map((x) => x.url || `${x.remoteHost}:${x.listenPort}`)
        .slice(0, 30);
      return p.send('peers', list);
    }
    if (msg.t === 'peers') {
      if (Array.isArray(msg.d))
        for (const a of msg.d.slice(0, 30))
          if (typeof a === 'string' && (isWsUrl(a) || /^[\w.\-:[\]]+:\d+$/.test(a)) && this.book.size < 2000)
            this.book.add(a);
      return;
    }
    if (msg.t === 'rk1' || msg.t === 'rk2' || msg.t === 'rk3') return p._onRekey(msg.t, msg.d);
    if (msg.t === 'wallet') {
      // (a node that became a validator or webhost after this link opened: see showWallet)
      if (p.wallet || p.toldWallet || !msg.d) return;
      p.toldWallet = true; // one signature check per link
      p.wallet = provenWallet(msg.d, p.id);
      if (p.wallet) this.emit('peer-wallet', p);
      return;
    }
    if (msg.t === 'gh') return this._onHave(p, msg.d);
    if (msg.t === 'gw') return this._onWant(p, msg.d);
    if (msg.t === 'gossip') {
      const d = msg.d && typeof msg.d === 'object' ? msg.d : {};
      if (!pt) pt = Buffer.from(JSON.stringify(msg));
      const gid = gidOf(pt);
      // (lazy1) the peer has this message, and a wait for it may be over
      const id = this._lazyId(d.kind, d.body, pt, gid);
      // a message this node has, in other bytes: its maker sent it again (only where the ID
      // is the message's own bytes, so that nothing but a true copy can have it)
      let again = false;
      if (id) {
        again = !this.lazy.get(d.kind).has && this.lazyHave.has(id);
        p._knows(id);
        this._lazyCame(d.kind, id, p);
      }
      if (this._seen(gid)) {
        this.dupIn++;
        this.dupBytes += pt.length;
        return;
      }
      const rf = this.relayFilter ? this.relayFilter(d.kind, d.body) : true;
      if (this.relayEnabled && rf !== false) {
        // the same bytes go on to the other peers: serialized once, deduplicated the same way everywhere
        const flood = this.noFlood.has(d.kind) ? floodsTo : null;
        const some = typeof rf === 'function' ? rf : null;
        this._relayPlain(
          pt,
          d,
          p,
          flood && some ? (x) => flood(x) && some(x) : flood || some,
          id,
          false,
          again,
          rebuilt,
        );
      }
      return this.emit('gossip', d.kind, d.body, p);
    }
    this.emit('direct', msg.t, msg.d, p);
  }

  _seen(id) {
    if (this.seen.has(id)) return true;
    this.seen.set(id, 1);
    if (this.seen.size > SEEN_MAX) this.seen.delete(this.seen.keys().next().value); // oldest first, O(1)
    return false;
  }

  /**
   * Pass a serialized gossip message to peers. Light wallets get the slimmer view of it
   * (or nothing) as the engine defined; that copy is made once, not per wallet.
   * id: the message's ID if its kind is passed on by telling (lazy1): peers that understand
   * that are told the ID, unless `whole` (a message of this node's own, of a kind it pushes).
   * again: the message has come round a second time: peers that were told of it and have not
   * shown they have it are told once more.
   * rebuilt: it was put together from copies (pack1).
   */
  _relayPlain(pt, d, except, only = null, id = null, whole = false, again = false, rebuilt = false) {
    // (a kind the engine judges, a decided block, that came from a peer: passing through.
    // This node vouches for it when it has it, with its own copy: offer)
    const passing = !!(id && except && this.lazy.get(d.kind).has);
    if (passing) {
      // Put together from copies, it cost its sender next to nothing: it goes to nobody (not
      // to peers that flood, not to light wallets) until this node's chain has taken it, and
      // then as this node's own copy (offer).
      if (rebuilt) {
        this.heldBack.set(id, 1);
        if (this.heldBack.size > 256) this.heldBack.delete(this.heldBack.keys().next().value);
        return;
      }
      this.heldBack.delete(id); // (a whole copy is passing through: they get that one)
    }
    if (id && !passing) this._lazyKeep(d.kind, id, pt, d.body);
    let ref; // (pack1) the frame as pieces: made when the first peer that takes packed frames is sent it whole
    let lightPt; // undefined = not made yet, null = light wallets get nothing
    for (const p of this.peers.values()) {
      if (p === except || (only && !only(p))) continue;
      if (p.caps && p.caps.has('light') && this.lightViews.has(d.kind)) {
        if (!followed(p, d.kind)) continue;
        if (lightPt === undefined) {
          const view = this.lightViews.get(d.kind);
          lightPt = view ? Buffer.from(JSON.stringify({ t: 'gossip', d: { kind: d.kind, body: view(d.body) } })) : null;
        }
        if (lightPt) p.sendPlain(lightPt, false);
        continue;
      }
      if (id && p.caps.has('lazy1')) {
        if (passing) continue;
        if (whole) p._knows(id);
        else {
          if (!p.lazyKnows.has(id) && (again || !p.lazyTold.has(id))) {
            if (p.lazyTold.has(id)) this.lazyStats.retold++;
            p._tell(d.kind, id, pt.length, again); // (once more: at once)
            this.lazyStats.told++;
          }
          continue;
        }
      }
      if (ref === undefined)
        ref = this.packOn && p.caps.has('pack1') ? this._pieces(d.kind, d.body, pt, id) : undefined;
      p.sendPlain(pt, id ? ref || null : false);
    }
  }

  /**
   * Send a message to the whole network (deduplicated by its exact bytes). only(peer): an
   * extra filter for who gets it from this node.
   */
  gossip(kind, body, only = null) {
    const d = { kind, body };
    const pt = Buffer.from(JSON.stringify({ t: 'gossip', d }));
    const gid = gidOf(pt);
    this._seen(gid);
    const flood = this.noFlood.has(kind) ? floodsTo : null;
    const id = this._lazyId(kind, body, pt, gid);
    this._relayPlain(
      pt,
      d,
      null,
      only && flood ? (p) => flood(p) && only(p) : only || flood,
      id,
      !!(id && this.lazy.get(kind).push),
    );
  }

  /**
   * Offer a message this node has to the peers that are told of messages (lazy1): each asks
   * for it if it lacks it. Nothing goes to the other peers: what reached this node whole went
   * on to them when it came. What reached it as copies did not (_relayPlain): they are sent
   * it now. For a block this node took from a peer's copy: from now on it has the block, and
   * its own copy to hand out.
   */
  offer(kind, body, only = null) {
    const d = { kind, body };
    const pt = Buffer.from(JSON.stringify({ t: 'gossip', d }));
    const gid = gidOf(pt);
    const id = this._lazyId(kind, body, pt, gid);
    if (!id) return; // (this node floods, or the kind is not one that is told of)
    this._seen(gid);
    this._lazyKeep(kind, id, pt, body);
    const late = this.heldBack.delete(id);
    const flood = this.noFlood.has(kind) ? floodsTo : null;
    let lightPt; // (as in _relayPlain)
    for (const p of this.peers.values()) {
      if (!p.caps || (only && !only(p))) continue;
      if (p.caps.has('light') && this.lightViews.has(kind)) {
        if (!late || !followed(p, kind)) continue;
        if (lightPt === undefined) {
          const view = this.lightViews.get(kind);
          lightPt = view ? Buffer.from(JSON.stringify({ t: 'gossip', d: { kind, body: view(body) } })) : null;
        }
        if (lightPt) p.sendPlain(lightPt, false);
        continue;
      }
      if (!p.caps.has('lazy1')) {
        if (late && (!flood || flood(p))) p.sendPlain(pt, false);
        continue;
      }
      if (p.lazyKnows.has(id) || p.lazyTold.has(id)) continue;
      p._tell(kind, id, pt.length);
      this.lazyStats.told++;
    }
  }

  /** The ID of a message whose kind is passed on by telling (lazy1), or null. */
  _lazyId(kind, body, pt, gid) {
    const lz = this.lazyOn ? this.lazy.get(kind) : null;
    if (!lz) return null;
    let id = null;
    try {
      id = lz.id ? lz.id(body, pt, gid) : gid.slice(0, 22);
    } catch (_) {
      id = null;
    }
    return typeof id === 'string' && LAZY_ID_RE.test(id) ? id : null;
  }

  _lazyHas(kind, id) {
    const lz = this.lazy.get(kind);
    return lz.has ? !!lz.has(id) : this.lazyHave.has(id);
  }

  _lazyMark(kind, id) {
    if (this.lazy.get(kind).has) return;
    this.lazyHave.set(id, 1);
    if (this.lazyHave.size > SEEN_MAX) this.lazyHave.delete(this.lazyHave.keys().next().value);
  }

  /**
   * Keep a frame ready for peers that ask for it, for a while and within a size. body: the
   * message in it, for a kind whose messages have a piece that later ones repeat (pack1).
   */
  _lazyKeep(kind, id, pt, body = null) {
    this._lazyMark(kind, id);
    if (this.lazyStore.has(id)) return;
    const now = Date.now();
    const e = { kind, pt, at: now, refKeys: null };
    this.lazyStore.set(id, e);
    this.lazyBytes += pt.length;
    const lz = this.lazy.get(kind);
    // Only where the ID is the frame's own bytes: then every node that has a message under
    // this ID has these bytes at this place. (A decided block's ID is its height and hash,
    // and each node keeps its own copy of it: nothing is copied from those.)
    if (this.packOn && body && lz && lz.part && !lz.has) {
      // (a kind whose newest message is the one to copy from: this frame as pieces first,
      // from the message that had the place until now)
      if (lz.renew) this._pieces(kind, body, pt, id);
      let parts = null;
      try {
        parts = lz.part(body);
      } catch (_) {
        parts = null;
      }
      if (typeof parts === 'string') parts = [parts];
      if (Array.isArray(parts)) {
        for (const part of parts.slice(0, REF_PARTS)) {
          if (typeof part !== 'string' || part.length < REF_MIN || !/^[\x21-\x7e]+$/.test(part)) continue;
          const off = pt.indexOf(part, 0, 'latin1');
          const key = part.slice(0, REF_KEY);
          // (the first message with this text keeps the place: a later frame that repeats it
          // cannot make this node name a message its peers were never sent. Not so for a kind
          // that says `renew`: there each message repeats the one before, and the newest is
          // the one peers still have)
          if (off < 0 || (!lz.renew && this.refIndex.has(key))) continue;
          (e.refKeys || (e.refKeys = [])).push(key);
          this.refIndex.set(key, { id, off, len: part.length });
        }
      }
    }
    for (const [k, x] of this.lazyStore) {
      if (this.lazyBytes <= LAZY_KEEP_BYTES && now - x.at <= LAZY_KEEP_MS) break;
      this.lazyStore.delete(k);
      this.lazyBytes -= x.pt.length;
      if (x.refKeys)
        for (const key of x.refKeys) {
          const r = this.refIndex.get(key);
          if (r && r.id === k) this.refIndex.delete(key);
        }
    }
  }

  /* ---------- packed frames (pack1) ---------- */

  /**
   * The stretches of a frame that are lowercase hex text, HEX_MIN characters or more (an even
   * number of them): [[start, end], ...] in order. Signatures are written that way, two
   * characters for a byte. (Byte by byte, once through: no pattern that could be made to
   * look at the same text again and again.)
   */
  _hexRuns(pt) {
    const runs = [];
    let start = -1;
    for (let i = 0; i <= pt.length; i++) {
      const c = i < pt.length ? pt[i] : 0;
      if ((c >= 48 && c <= 57) || (c >= 97 && c <= 102)) {
        if (start < 0) start = i;
      } else if (start >= 0) {
        if (i - start >= HEX_MIN) runs.push([start, start + ((i - start) & ~1)]);
        start = -1;
      }
    }
    return runs;
  }

  /**
   * A frame as pieces (see BIN_PACK above for how they are written). copies: [{pos, len, id,
   * off}], the parts of it that are in kept messages, in order and not overlapping; runs: its
   * hex text, from _hexRuns. {script, raw}: the pieces, and the bytes of the hex text among
   * them; null where the pieces would be more than a frame may have.
   */
  _ops(pt, copies, runs) {
    const script = [];
    const raw = [];
    let count = 0;
    let at = 0;
    const head = (op, n) => {
      const b = Buffer.allocUnsafe(5);
      b[0] = op;
      b.writeUInt32BE(n, 1);
      return b;
    };
    const text = (to) => {
      if (to <= at) return;
      script.push(head(1, to - at), pt.subarray(at, to));
      count++;
      at = to;
    };
    let c = 0;
    let r = 0;
    while (c < copies.length || r < runs.length) {
      // the next piece that is not plain text: a copy, or a stretch of hex outside every copy
      const copy = c < copies.length ? copies[c] : null;
      const run = r < runs.length ? runs[r] : null;
      if (run && (run[0] < at || (copy && run[1] > copy.pos && run[0] < copy.pos + copy.len))) {
        r++; // (inside a copy, or begun before where the pieces stand now)
        continue;
      }
      if (copy && (!run || copy.pos <= run[0])) {
        text(copy.pos);
        const b = Buffer.allocUnsafe(10 + copy.id.length);
        b[0] = 2;
        b[1] = copy.id.length;
        b.write(copy.id, 2, 'latin1');
        b.writeUInt32BE(copy.off, 2 + copy.id.length);
        b.writeUInt32BE(copy.len, 6 + copy.id.length);
        script.push(b);
        at = copy.pos + copy.len;
        c++;
      } else {
        text(run[0]);
        const bytes = Buffer.from(pt.toString('latin1', run[0], run[1]), 'hex');
        script.push(head(3, bytes.length));
        raw.push(bytes);
        at = run[1];
        r++;
      }
      count++;
    }
    text(pt.length);
    return count <= REF_PIECES_MAX ? { script, raw } : null;
  }

  /**
   * The body of a packed frame from its pieces: [flags][u32 n][the pieces, n bytes][the bytes
   * of its hex text]. The pieces are deflated where that makes them smaller; the bytes are
   * signatures, which no compressor makes smaller.
   */
  _packBody(head, ops) {
    let script = Buffer.concat([head, ...ops.script]);
    let flags = PACK_OPS;
    const d = packDeflate(script);
    if (d.length < script.length && script.length <= Math.max(PACK_FLOOR, PACK_RATIO * d.length)) {
      script = d;
      flags |= PACK_Z;
    }
    const first = Buffer.allocUnsafe(5);
    first[0] = flags;
    first.writeUInt32BE(script.length, 1);
    return Buffer.concat([first, script, ...ops.raw]);
  }

  /**
   * A frame packed for any peer that takes packed frames: its hex text as bytes and the rest
   * deflated, or all of it deflated where it has little hex. The body of a packed frame
   * ([flags]...), or null where packing makes it no smaller.
   */
  _packed(pt) {
    let z = this.packCache.get(pt);
    if (z !== undefined) return z;
    z = null;
    try {
      const runs = this._hexRuns(pt);
      let hex = 0;
      for (const [a, b] of runs) hex += b - a;
      const ops = hex * 4 >= pt.length ? this._ops(pt, [], runs) : null;
      if (ops) {
        const head = Buffer.allocUnsafe(5);
        head[0] = 0; // (no copies in it: the pieces are all of the frame)
        head.writeUInt32BE(pt.length, 1);
        z = this._packBody(head, ops);
      } else {
        const d = packDeflate(pt);
        if (pt.length <= Math.max(PACK_FLOOR, PACK_RATIO * d.length))
          z = Buffer.concat([Buffer.from([PACK_Z]), d], d.length + 1);
      }
      if (z && z.length + 1 > pt.length * 0.9) z = null;
    } catch (_) {
      z = null;
    }
    this.packCache.set(pt, z);
    return z;
  }

  /**
   * A frame with the parts a peer already has given as copies from the messages it has them
   * in (the kind's `parts` says which strings in the message may be such parts). {buf, ids}:
   * the packed frame's body and the IDs of the messages it copies from, or null where too
   * little of the frame is such copies.
   */
  _pieces(kind, body, pt, id) {
    if (!this.packOn || !id || pt.length < REF_FRAME_MIN) return null;
    let ref = this.refCache.get(pt);
    if (ref !== undefined) return ref;
    ref = null;
    const lz = this.lazy.get(kind);
    try {
      const list = lz && lz.parts ? lz.parts(body) : null;
      if (Array.isArray(list) && list.length) {
        // where each part stands in this frame, and where in the message it is copied from.
        // (The list is in the order of the frame: each is looked for after the one before,
        // so that the whole frame is gone through once.)
        const copies = [];
        const ids = new Set();
        let from = 0;
        let copied = 0;
        for (const str of list) {
          if (copies.length >= REF_PIECES_MAX / 4) break;
          if (typeof str !== 'string' || str.length < REF_MIN) continue;
          const r = this.refIndex.get(str.slice(0, REF_KEY));
          if (!r || r.id === id || r.len !== str.length) continue;
          const e = this.lazyStore.get(r.id);
          if (!e || e.pt.length < r.off + r.len) continue;
          const pos = pt.indexOf(str, from, 'latin1');
          if (pos < 0) break; // (not in that order after all: what was found so far is used)
          if (e.pt.compare(pt, pos, pos + r.len, r.off, r.off + r.len) !== 0) continue;
          copies.push({ pos, len: r.len, id: r.id, off: r.off });
          ids.add(r.id);
          copied += r.len;
          from = pos + r.len;
        }
        const ops = copied * 4 >= pt.length ? this._ops(pt, copies, this._hexRuns(pt)) : null;
        if (ops) {
          const len = Buffer.allocUnsafe(5);
          len[0] = 1; // (with copies: its SHA-256, and what to ask for if it cannot be put together)
          len.writeUInt32BE(pt.length, 1);
          const head = Buffer.concat([
            len,
            nodeCrypto.createHash('sha256').update(pt).digest(),
            Buffer.from([kind.length]),
            Buffer.from(kind, 'latin1'),
            Buffer.from([id.length]),
            Buffer.from(id, 'latin1'),
          ]);
          ref = { buf: this._packBody(head, ops), ids: [...ids] };
        }
      }
    } catch (_) {
      ref = null;
    }
    this.refCache.set(pt, ref);
    return ref;
  }

  /**
   * The frame a packed frame stands for: { pt, copied, kind, id } (copied: it was put
   * together from copies, and is the message `id` of that kind by its sender's word). Throws
   * on one that is not written as packed frames are, or that asks for more work than a link
   * may (the link is closed); returns null where a message it copies from is not here, the
   * link has had as much put together from copies as it may, or what came together is not
   * the frame it said it was: then the frame is asked for whole.
   */
  _unpack(p, pt) {
    if (pt.length < 3) throw new Error('short packed frame');
    const flags = pt[1];
    if (flags === 0 || flags & ~(PACK_Z | PACK_OPS)) throw new Error('bad packed frame');
    let body = pt.subarray(2);
    let raw = null;
    if (flags & PACK_OPS) {
      // [u32 n][the pieces, n bytes][the bytes of the hex text]
      if (body.length < 4) throw new Error('short packed frame');
      const n = body.readUInt32BE(0);
      if (n > body.length - 4) throw new Error('bad packed frame');
      raw = body.subarray(4 + n);
      body = body.subarray(4, 4 + n);
    }
    // (what this link has had unpacked lately: PACK_BURST, PACK_PER_S)
    const now = Date.now();
    const room = p.packRoom || (p.packRoom = { t: now, n: PACK_BURST });
    room.n = Math.min(PACK_BURST, room.n + ((now - room.t) * PACK_PER_S) / 1000);
    room.t = now;
    const spend = (bytes) => {
      room.n -= bytes;
      if (room.n < 0) throw new Error('more packed frames than a link may send');
    };
    if (flags & PACK_Z) {
      const most = Math.min(MAX_FRAME, Math.max(PACK_FLOOR, PACK_RATIO * body.length));
      const first = Math.min(most, 8 * body.length);
      spend(first); // (before the work is done; the rest once it is known)
      try {
        body = zlib.inflateRawSync(body, { maxOutputLength: most, dictionary: PACK_DICT });
      } catch (_) {
        throw new Error('a packed frame that does not unpack');
      }
      spend(Math.max(0, body.length - first));
    }
    this.packStats.unpacked++;
    if (!(flags & PACK_OPS)) {
      if (body[0] !== 0x7b) throw new Error('a packed frame that is no message'); // ("{": packed frames hold JSON messages only)
      return { pt: body, copied: false, kind: null, id: null };
    }
    // the pieces: [0 or 1][u32 the frame's length], with copies [32 its SHA-256][kind][id], then each piece
    if (body.length < 5 || body[0] > 1) throw new Error('bad packed frame');
    const hashed = body[0] === 1;
    const total = body.readUInt32BE(1);
    if (total < 2 || total > MAX_FRAME) throw new Error('bad packed frame');
    spend(total);
    let o = 5;
    const str = () => {
      const n = body[o++];
      if (!(n > 0) || o + n > body.length) throw new Error('bad packed frame');
      const v = body.toString('latin1', o, o + n);
      o += n;
      return v;
    };
    let hash = null;
    let kind = null;
    let id = null;
    if (hashed) {
      if (o + 32 > body.length) throw new Error('bad packed frame');
      hash = body.subarray(o, o + 32);
      o += 32;
      kind = str();
      id = str();
      if (!this.lazy.has(kind) || !LAZY_ID_RE.test(id)) throw new Error('bad packed frame');
    }
    const parts = [];
    let n = 0;
    let r = 0; // (how far into the bytes of the hex text)
    let count = 0;
    let copies = 0; // (bytes that are copies)
    let missing = false;
    while (o < body.length) {
      const op = body[o++];
      if (++count > REF_PIECES_MAX) throw new Error('bad packed frame');
      if (op === 1 || op === 3) {
        // text as it is, or hex text given as its bytes
        if (o + 4 > body.length) throw new Error('bad packed frame');
        const len = body.readUInt32BE(o);
        o += 4;
        if (len === 0 || len > MAX_FRAME) throw new Error('bad packed frame');
        if (op === 1) {
          if (o + len > body.length) throw new Error('bad packed frame');
          parts.push(body.subarray(o, o + len));
          o += len;
          n += len;
        } else {
          if (r + len > raw.length) throw new Error('bad packed frame');
          parts.push(Buffer.from(raw.toString('hex', r, r + len), 'latin1'));
          r += len;
          n += 2 * len;
        }
      } else if (op === 2) {
        // a copy from a message this node was sent (only a frame that gives its hash has these)
        if (!hashed) throw new Error('bad packed frame');
        const from = str();
        if (!LAZY_ID_RE.test(from) || o + 8 > body.length) throw new Error('bad packed frame');
        const off = body.readUInt32BE(o);
        const len = body.readUInt32BE(o + 4);
        o += 8;
        if (len === 0 || len > MAX_FRAME) throw new Error('bad packed frame');
        const e = this.lazyStore.get(from);
        // (only from a message whose ID is its bytes, as on the sending side)
        if (!e || this.lazy.get(e.kind).has || off + len > e.pt.length) missing = true;
        else parts.push(e.pt.subarray(off, off + len));
        n += len;
        copies += len;
      } else throw new Error('bad packed frame');
      if (n > total) throw new Error('bad packed frame');
    }
    if (n !== total || r !== raw.length) throw new Error('bad packed frame');
    if (hashed && !missing) {
      // (what this link has had put together from copies lately: COPY_BURST, COPY_PER_S)
      const c = p.copyRoom || (p.copyRoom = { t: now, n: COPY_BURST });
      c.n = Math.min(COPY_BURST, c.n + ((now - c.t) * COPY_PER_S) / 1000);
      c.t = now;
      if (c.n < copies)
        missing = true; // (not put together: asked for whole, like a frame that lacks a copy)
      else c.n -= copies;
    }
    let full = missing ? null : Buffer.concat(parts, total);
    // (a frame begins with text of its own, never with a copy: "{", as every JSON message)
    if (full && full[0] !== 0x7b) throw new Error('a packed frame that is no message');
    // (with copies: a kept message here may not be, byte for byte, what the sender has under that ID)
    if (full && hashed && !nodeCrypto.createHash('sha256').update(full).digest().equals(hash)) full = null;
    if (full) return { pt: full, copied: hashed, kind, id };
    // not to be had from what this node holds: the whole frame, from that peer or another
    this.packStats.missing++;
    this._wantWhole(p, kind, id);
    return null;
  }

  /**
   * May the message a packed frame came to be taken (the frame as it arrived unpacked: pt)?
   * Throws where a packed frame may never hold such a message; false where it was put
   * together from copies and is not sound: then it has been asked for whole.
   */
  _packedOk(p, msg, pt, packed) {
    // only what is packed on the way out is taken packed: tellings, and gossip of the kinds that are told of
    if (msg.t === 'gh' && !packed.copied) return true;
    const d = msg.t === 'gossip' && msg.d && typeof msg.d === 'object' ? msg.d : null;
    const lz = d && typeof d.kind === 'string' ? this.lazy.get(d.kind) : null;
    if (!lz) throw new Error('a packed frame of a kind that is not packed');
    if (!packed.copied) return true;
    if (d.kind !== packed.kind) throw new Error('bad packed frame');
    // Put together from copies, it cost its sender a fraction of its size. A kind the chain
    // judges (a decided block) goes to nobody before the chain has taken it (_relayPlain);
    // any other is taken only if the engine finds it sound, here, before anything is done
    // with it. A kind that says neither takes no copies.
    // (`sound` may also say null: not taken, and not worth having whole either, as a proposal
    // for a block that is decided. Then it counts as had, so that it is not fetched again.)
    let ok = false;
    if (lz.has) ok = true;
    else if (lz.sound) {
      try {
        ok = lz.sound(d.body, pt);
      } catch (_) {
        ok = false;
      }
    }
    if (ok === true) return true;
    const id = this._lazyId(d.kind, d.body, pt, gidOf(pt));
    if (ok === null) {
      this.packStats.dropped++;
      if (id) {
        p._knows(id);
        this._lazyCame(d.kind, id, p);
      }
      return false;
    }
    this.packStats.unsound++;
    if (id) this._wantWhole(p, d.kind, id);
    return false;
  }

  /** Ask for a message whole: a packed frame of it could not be put together here, or was not sound. */
  _wantWhole(p, kind, id) {
    if (!this.lazyOn || this._lazyHas(kind, id)) return;
    let w = this.lazyWant.get(id);
    const fresh = !w;
    if (!w) {
      if (this.lazyWant.size >= LAZY_WANTS_MAX) return;
      w = { kind, from: [], asked: new Set(), last: null, tries: 0, slow: 0, size: 0, timer: null, at: Date.now() };
      this.lazyWant.set(id, w);
    }
    if (w.kind !== kind) return;
    w.whole = true;
    if (Math.round(p._misses()) > 0) {
      // A peer that has told of messages lately and not sent them waits its turn like any
      // other. (It could otherwise put itself first for a message this node is waiting for,
      // again and again, by sending pieces of it that come to nothing, and hold each up
      // for a wait.)
      if (w.from.length < 16 && !w.from.includes(p.id)) w.from.push(p.id);
      if (!fresh) return;
    } else {
      // the peer that sent the pieces has the frame: asked first, also if it was asked before
      w.from = [p.id, ...w.from.filter((x) => x !== p.id)].slice(0, 16);
      w.asked.delete(p.id);
      w.last = null;
    }
    clearTimeout(w.timer);
    w.timer = setTimeout(() => this._lazyAsk(id), 0);
    w.timer.unref?.();
  }

  /** A message with this ID has arrived whole, from peer p. */
  _lazyCame(kind, id, p = null) {
    this._lazyMark(kind, id);
    const w = this.lazyWant.get(id);
    if (!w) return;
    clearTimeout(w.timer);
    if (p && w.asked.has(p.id)) p._missed(-1); // it sent what it was asked for
    w.last = null;
    if (this._lazyHas(kind, id)) {
      this.lazyWant.delete(id);
      return;
    }
    // (a kind whose `has` is the engine's: it is still being checked. Look again later, and
    // ask someone else if what came was no good.)
    w.timer = setTimeout(() => this._lazyAsk(id), LAZY_RETRY_MS * 2);
    w.timer.unref?.();
  }

  /** 'gh': a peer says which messages it has. */
  _onHave(p, d) {
    if (!this.lazyOn || !p.caps.has('lazy1') || !d || typeof d.k !== 'string') return;
    if (!this.lazy.has(d.k) || !Array.isArray(d.ids) || d.ids.length > LAZY_IDS_PER_FRAME) return;
    const sizes = Array.isArray(d.n) && d.n.length === d.ids.length ? d.n : null;
    for (let i = 0; i < d.ids.length; i++) {
      const id = d.ids[i];
      if (typeof id !== 'string' || !LAZY_ID_RE.test(id)) continue;
      p._knows(id);
      if (this._lazyHas(d.k, id)) continue;
      // (how large the peer says the message is: only ever used to decide how long to wait)
      const size = sizes && Number.isSafeInteger(sizes[i]) && sizes[i] > 0 && sizes[i] <= MAX_FRAME ? sizes[i] : 0;
      let w = this.lazyWant.get(id);
      if (w) {
        if (w.from.length < 16 && !w.from.includes(p.id)) w.from.push(p.id);
        if (!w.size) w.size = size;
        continue;
      }
      if (this.lazyWant.size >= LAZY_WANTS_MAX) continue;
      w = {
        kind: d.k,
        from: [p.id],
        asked: new Set(),
        last: null,
        tries: 0,
        slow: 0,
        size,
        timer: null,
        at: Date.now(),
      };
      w.timer = setTimeout(() => this._lazyAsk(id), LAZY_GRACE_MS * (1 + random() / 2));
      w.timer.unref?.();
      this.lazyWant.set(id, w);
    }
  }

  /** Ask one peer for a message this node was told of and still lacks. */
  _lazyAsk(id) {
    const w = this.lazyWant.get(id);
    if (!w) return;
    const now = Date.now();
    if (this._lazyHas(w.kind, id)) {
      this.lazyWant.delete(id);
      return;
    }
    const wait = () => {
      w.slow++;
      w.timer = setTimeout(() => this._lazyAsk(id), LAZY_RETRY_MS);
      w.timer.unref?.();
    };
    if (w.last) {
      const q = this.peers.get(w.last);
      // (a frame from it is arriving this moment and is half here: a large message on a slow
      // link takes longer than one wait, and asking the next peer would bring it twice)
      if (q && !q.closed && w.slow < LAZY_SLOW_WAITS && this._halfHere(q)) return wait();
      // the peer asked last said it had the message and has not sent it
      if (q && !q.closed) q._missed(LAZY_MISS, now);
      this.lazyStats.missed++;
      w.last = null;
    }
    if (w.tries >= LAZY_TRIES) {
      this.lazyWant.delete(id);
      return;
    }
    // A large message, and a frame of its size is arriving from some peer and half here:
    // as often as not it is the message, on its way from its maker over a slower line.
    if (w.size >= LAZY_BIG && w.slow < LAZY_SLOW_WAITS)
      for (const x of this.peers.values()) if (!x.closed && this._halfHere(x, w.size)) return wait();
    const open = w.from.map((x) => this.peers.get(x)).filter((x) => x && !x.closed && !w.asked.has(x.id));
    if (!open.length) {
      this.lazyWant.delete(id);
      return;
    }
    // those that have kept their word best; among them a validator's node if there is one
    let least = Infinity;
    const miss = open.map((x) => {
      const m = Math.round(x._misses(now));
      if (m < least) least = m;
      return m;
    });
    // Every peer that has told of it so far has broken its word lately, and the peers that
    // hold their telling back (LAZY_HOLD_MS) have not had the time to tell: they are waited
    // for, once. (A peer that tells at once and never sends would otherwise be the only one
    // known when the first wait is over, and be asked each time.)
    if (least > 0 && !w.held) {
      const until = w.at + LAZY_HOLD_MS + 2 * LAZY_BATCH_MS;
      if (now < until) {
        w.held = true;
        w.timer = setTimeout(() => this._lazyAsk(id), until - now);
        w.timer.unref?.();
        return;
      }
    }
    let pool = open.filter((_, i) => miss[i] === least);
    if (this.lazyPrefer && pool.length > 1) {
      const preferred = pool.filter((x) => this.lazyPrefer(x));
      if (preferred.length) pool = preferred;
    }
    const p = pool[(random() * pool.length) | 0];
    w.asked.add(p.id);
    w.last = p.id;
    if (w.tries++) this.lazyStats.again++;
    this.lazyStats.asked++;
    p.send('gw', w.whole ? { k: w.kind, ids: [id], whole: 1 } : { k: w.kind, ids: [id] });
    w.timer = setTimeout(() => this._lazyAsk(id), LAZY_RETRY_MS);
    w.timer.unref?.();
  }

  /**
   * Is a frame arriving from p at this moment that is at least half here? With `size`: one
   * that could hold a message of that many bytes (the frame is the message, the tag, and on
   * a disguised link a header and padding to the next 16 KB).
   */
  _halfHere(p, size = 0) {
    if (!(p.need > 0) || p.have >= 4 + p.need || p.have < p.need / 2) return false;
    // (from a peer that packs frames, 1.9.0, it may be down to 45% of that: its signatures
    // as bytes. As copies of what this node has it is a few kilobytes, and here in one piece.)
    const least = this.packOn && p.caps.has('pack1') ? size * 0.45 : size + 16;
    return !size || (p.need >= least && p.need <= size + 16 + 5 + 16384);
  }

  /** 'gw': a peer asks for messages. Each is sent to it once, and no faster than other costly replies. */
  _onWant(p, d) {
    if (!this.lazyOn || !p.caps.has('lazy1') || !d || typeof d.k !== 'string') return;
    if (!Array.isArray(d.ids) || d.ids.length > LAZY_IDS_PER_FRAME) return;
    // whole: the peer could not put a packed frame of the message together (it lacks a
    // message that one copies from). It is sent once more for that, never as pieces.
    const whole = d.whole === 1 || d.whole === true;
    // It asks for a message it was told of late: it depends on what this node tells it, and
    // is told everything at once for LAZY_NEEDS_MS from here. (Only that asking counts. Were
    // any asking to keep it so, a peer once told at once would stay so for good: it is then
    // often the first to tell, so it is asked, so it tells at once. After the time it is held
    // back from again, and if the peer still depends on this node the next message that is
    // late for it says so.)
    if (!whole) {
      let late = false;
      for (const id of d.ids) if (typeof id === 'string' && p.lazyLate.delete(id)) late = true;
      if (late) {
        p.lazyAskedAt = Date.now();
        if (p.lazyHeld) p._tellHeld(true);
      }
    }
    for (const id of d.ids) {
      if (typeof id !== 'string') continue;
      const e = this.lazyStore.get(id);
      if (!e || e.kind !== d.k) continue;
      if (p.lazySent.has(id) && !(whole && !p.lazyWhole.has(id))) continue;
      // What this node told the peer of, it hands over when asked: one copy of a message to a
      // peer, which is what passing it on always cost, however many there are (a node behind
      // one link gets every vote of every validator this way, hundreds a second on a large
      // network). Only a message the peer was not told of over this link counts as an answer
      // that costs work, of which a link gets so many a second (heavyOk). Until 1.9.0 every
      // answer did, and a node with one link stopped getting votes above 50 a second.
      // (And a message sent a second time, whole: a node asks for that when a packed frame
      // came to nothing, which is seldom. It is a second copy, and counts.)
      if ((whole || !p.lazyTold.has(id)) && !p.heavyOk()) break;
      if (p.lazySent.size >= LAZY_KNOWN_MAX) p.lazySent.clear();
      p.lazySent.add(id);
      if (whole) {
        if (p.lazyWhole.size >= LAZY_KNOWN_MAX) p.lazyWhole.clear();
        p.lazyWhole.add(id);
      }
      p._knows(id);
      p.sendPlain(e.pt, whole ? null : this._piecesOfKept(e, id));
      this.lazyStats.served++;
    }
  }

  /** A kept frame as pieces (the message in it is read again for that: once, then remembered). */
  _piecesOfKept(e, id) {
    if (!this.packOn) return null;
    const lz = this.lazy.get(e.kind);
    if (!lz || !lz.parts) return null;
    const known = this.refCache.get(e.pt);
    if (known !== undefined) return known;
    let body = null;
    try {
      body = JSON.parse(e.pt.toString()).d.body;
    } catch (_) {
      body = null;
    }
    return this._pieces(e.kind, body, e.pt, id);
  }

  sendTo(id, t, d) {
    const p = this.peers.get(id);
    if (p) p.send(t, d);
    return !!p;
  }
  sendRandom(t, d) {
    const list = [...this.peers.values()];
    if (list.length) list[(random() * list.length) | 0].send(t, d);
  }
  /** Bytes received and sent on all peer links since start. */
  byteTotals() {
    let i = this.closedIn;
    let o = this.closedOut;
    for (const p of this.peers.values()) {
      i += p.bytesIn;
      o += p.bytesOut;
    }
    return { bytesIn: i, bytesOut: o };
  }

  /** Cover bytes (padding and chaff) sent and received on all live links since they opened. */
  coverTotals() {
    let i = 0;
    let o = 0;
    for (const p of this.peers.values()) {
      i += p.coverIn;
      o += p.coverOut;
    }
    return { coverIn: i, coverOut: o };
  }

  peerList() {
    return [...this.peers.values()].map((p) => ({
      id: p.id,
      host: p.remoteHost,
      port: p.listenPort,
      url: p.url,
      height: p.height,
      wallet: p.wallet,
      region: p.region,
      bytesIn: p.bytesIn,
      bytesOut: p.bytesOut,
      inbound: !p.initiator,
      disguised: !!(p.dialAddr && isWsUrl(p.dialAddr)) || p.socket.constructor.name === 'WsSocket',
      shaped: p.shaped,
      coverOut: p.coverOut,
    }));
  }
}

module.exports = { CAPS, DEFAULT_CAPS, P2PNode, PROTOCOL, Peer, PACK_DICT }; // Peer, PACK_DICT: for tools/fuzz.js
