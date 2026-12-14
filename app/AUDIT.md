# Umbra security review guide

This is the starting point for an outside security review of Umbra 0.6.2. It covers what
to review, what each part must guarantee, where the risk is concentrated, and what is
already known. Everything here can be checked against the code and the tests.

Umbra has had no external audit yet. The internal work so far is listed under
"Work already done". It is a starting point for a reviewer, not a replacement for one.

## What Umbra is

Umbra is a proof-of-stake ledger with Tendermint-style BFT finality and post-quantum
cryptography throughout:

- ML-DSA-65 and ML-DSA-44 signatures (FIPS 204).
- ML-KEM-768 key exchange (FIPS 203).
- SHA3-256 hashing.
- AES-256-GCM encryption.
- Optional private payments (feature `shielded`, experimental): a zero-knowledge proof
  system built in this repository from SHAKE and GF(2^128) arithmetic, following
  VOLE-in-the-head and QuickSilver. PRIVACY-DESIGN.md is its specification.

It runs in four forms:

- an Electron desktop app (founder and customer editions);
- a headless node (`scripts/node.js`);
- a light wallet (`scripts/wallet.js`);
- a read-only public API for the website.

Nodes also relay encrypted tunnels and a system-wide WireGuard VPN, and hide their links
inside HTTPS with cover traffic.

## Scope, by priority

Line counts are for 0.6.2. Paths are relative to the app folder.

### 1. Consensus and ledger rules (a bug here can lose or create money, or split the network)

| File | Lines | What it does |
|---|---|---|
| `src/core/chain.js` | 1,544 | Transaction rules (`applyTx`) and IDs, blocks and what fits in one (ordinary payments and private payments have separate room), commits, slashing, downtime, rewards, webhost pay pool |
| `src/core/rotation.js` | 211 | Whose turn it is to propose (feature `proposer-rotation`, new in 0.6.2): turns in proportion to stake from the validator set alone, following Tendermint's rotation, with its rules for validators that join and leave |
| `src/core/state.js`, `params.js`, `canonical.js` | 482 | The ledger state and its tree leaves (the rotation's record among them), protocol numbers, canonical JSON |
| `src/core/upgrades.js` | 268 | Feature signalling, lock-in and activation (new in 0.6.0) |
| `src/core/shared.js` | 186 | Shared (m-of-n) accounts (new in 0.6.0) |
| `src/core/shielded.js` | 521 | Private payments: the rules around the proof (the three payment sizes and the block room each takes, rings, nullifiers, the pool's turnstile, what the proof is bound to), the running hash over payment records that light wallets check against, and the ID that covers a proof by its hash so that old proofs can be removed. New in 0.6.0 and experimental |
| `src/consensus/tendermint.js` | 399 | Rounds, votes, locking, timeouts |
| `src/core/state-tree.js`, `merkle.js`, `layer-map.js` | 344 | State Merkle tree, proofs, copy-on-write state layers |

### 2. Cryptography use

Signatures, key exchange, hashing and encryption use standard primitives from audited
libraries; there what matters is how they are used. The exception is `src/zk`: the
zero-knowledge proof system for private payments is implemented here, from published
constructions, and has not been reviewed by anyone outside the project. It is the part of
Umbra where a specialist's time is best spent, and it is switched off by default.

| File | Lines | What it does |
|---|---|---|
| `src/core/crypto.js` | 574 | Three providers: native OpenSSL 3.5, noble (pure JavaScript), and a test-only stand-in refused unless `UMBRA_TEST_CRYPTO=1`. Seeds, keystore encryption (scrypt + GCM) |
| `src/core/sig-check.js`, `verify-pool.js` | 415 | Signature checks off the main thread, result caching and ordering |
| `src/core/snap.js` | 78 | How a transaction's remembered ID and encoding tell that `tx.data` is still what they were computed from (by its shape and leaves, where 0.6.0 compared its JSON) |
| `src/core/hd.js`, `phrase.js`, `memo.js` | ~250 | Key derivation (HKDF-SHA256), BIP-39 recovery phrase, private notes (ML-KEM + GCM) |
| `src/p2p/node.js` | 718 | Link handshake (ML-KEM + ML-DSA), per-direction AES-GCM keys, counters, framing, rate limits |
| `src/network/mesh.js`, `net-mesh.js` | 762 | Tunnel key exchange and the derived WireGuard pre-shared key |
| `src/zk/proof.js` | 698 | The proof system: GGM tree commitments, the consistency check, the QuickSilver check, the Fiat-Shamir transcript |
| `src/zk/transfer.js` | 631 | The statement of a private payment as constraints, for 0, 1, 2, 4 or 8 notes spent: 2 to 26 SHA3-256 calls, ring membership, amounts |
| `src/vpn/controller.js`, `outside.js` | 395 | Which addresses a tunnel's routes leave outside it, and the rule that Umbra's own links and the payments that show a wallet's address never go through the system-wide VPN |
| `src/zk/gf128.js`, `keccak.js`, `keccak-wasm.js` | 668 | GF(2^128) arithmetic; Keccak on lanes, on bits and on field elements; a WebAssembly Keccak assembled at start-up for runtimes without SHA-3 |
| `src/zk/kernel.js`, `field-wasm.js` | 753 | The proof system's inner loops a second time, in WebAssembly assembled at start-up: two SHAKE128 streams per SIMD vector and the row sums; Keccak rounds on field elements, GF(2^128) multiplication on 64-bit words and the ring lookup. Used after reproducing the JavaScript results on test inputs; verification depends on them wherever they run |
| `src/zk/pool.js`, `worker.js` | 263 | Proofs made and checked on worker threads: one check per payment, a waiting block's proofs first |
| `src/core/shielded-wallet.js` | 734 | Private addresses, note encryption (ML-KEM + HKDF + GCM), finding and spending the wallet's notes, choosing notes and combining them; shared by full nodes and light wallets |
| `src/light/shielded.js` | 606 | Private payments in a light wallet: what it asks nodes for and what it accepts (records checked against the state tree, encrypted notes against the records, rings built only from verified commitments) |
| `src/core/shielded-node.js`, `src/storage/notelog.js` | 519 | A full node's store of payment records, how it is rebuilt from blocks, and what it sends light wallets |

### 3. Parsing of untrusted bytes

| File | What it parses |
|---|---|
| `src/core/txcodec.js` | Binary transactions and batches from peers and wallets, with a binary form for a private payment's data (0.6.2) |
| `src/storage/blockcodec.js`, `blockstore.js` | Block records (store and catch-up sync); the rewrite of old segments without signatures and proofs |
| `src/p2p/ws.js` | WebSocket framing for the disguised (Apache2) links |
| `src/core/engine.js` | Message handlers (`_direct`, catch-up sync, compact block rebuilding) |
| `src/light/client.js` | Header and proof verification in light wallets, and the one-step catch-up (`skipTo`) |

### 4. Privileged code

- `scripts/vpn-helper.js` runs as root and is reached over a local socket. It only runs
  `wg`, `ip` and `iptables` with checked arguments, one command at a time.
- `src/vpn/server.js` holds the firewall rules ("fence") that keep VPN clients off the
  webhost and its private networks.
- The Electron app: `main.js` (IPC allowlist, context isolation, sandbox, CSP) and
  `renderer/app.js`.

### Out of scope unless asked

- The website. It is static, reads only the public API, and is kept outside this
  repository.
- Build scripts and the dependencies themselves (`@noble/*`, Electron, OpenSSL).

## Threat model

- **Hostile peers** can send any bytes. They can open many links (rate limits apply per
  link) and can lie about heights and holdings.
- **Up to a third of the stake can be Byzantine.** Safety must hold; liveness may be lost
  while more than a third is offline or hostile.
- **A hostile full node serving a light wallet** can withhold data but must not be able to
  forge it. The light wallet checks headers by commit signatures and state by Merkle proof.
- **A network observer (an ISP)** sees encrypted links. The goal is that disguised links
  look like ordinary HTTPS to a web server, with padding and cover traffic.
- **Malware in the renderer** (for example through a hostile site name) must not reach
  keys or the file system. The renderer only reaches allowlisted engine methods.
- **Theft of the keystore file without the passphrase** must not give up the key: scrypt
  (N = 2^15) protects it.

## Invariants a reviewer should try to break

1. The total supply is exactly 1,000,000,000 UMB after every block (checked in
   `buildProposal` and `validateProposal`).
2. A transaction that `applyTx` refuses leaves the state untouched.
3. A block is final only with precommits from more than 2/3 of the stake. Every listed
   signature is verified, and forged entries never count, including for downtime.
4. Every node computes the same state root for the same block, whatever its history:
   - replaying from genesis;
   - starting from a saved snapshot, including one saved by 0.5.0 (the upgrade counts are
     rebuilt from headers);
   - receiving the block compact or whole, or with old signatures and proofs removed.
5. Network upgrades:
   - no block is ever refused because of its `signal` field;
   - a feature's rules apply exactly from its activation height;
   - before activation, the state root is what 0.5.0 computes.
6. Shared accounts: nothing can move coins out of one except a proposal approved by
   `need` current members, and no key can sign for the account address.
7. Webhost pay (with `pay-holders` on): a customer counts only if it holds the minimum in
   the payout block.
8. An encoding that decodes is either the exact encoding of the decoded object or has
   none. No transaction can change on the wire.
9. An absence proof verifies only if the bucket it shows is complete, sorted, all in the
   right bucket, without the key, and hashes up to the trusted state root.
10. The link handshake gives forward-secret, mutually authenticated session keys. A frame is
   never processed before its GCM tag checks out, and counters never repeat.
11. Light wallets accept no header without a valid commit from the previous validator set,
    and no state value without a Merkle proof to a trusted header's state root. A wallet
    that was away may take a later header in one step (`LightClient.skipTo`, 0.6.2), and
    then only if all of this holds: the header before it hashes to its `prevHash` and names
    the validator set that signed it; more than 2/3 of that set's stake signed its commit;
    and validators the wallet already trusts, holding more than 2/3 of the stake it trusts
    them with, signed the same commit, checked with the keys the wallet already has.
12. With `proposer-rotation` on, who proposes a block follows from the validator sets of
    the blocks before it and nothing else: no choice of timestamp, transactions or any
    other block content changes whose turn is next, and over any stretch with the same
    validators each proposes in proportion to its stake, never more than a turn or so off.
13. A copy of a transaction that fails its own checks (a broken signature, a private
    payment without its proof, a field no transaction has) never stands in for the real
    transaction with the same ID: it is not used to rebuild a block, and it does not keep
    the real one from being fetched.
14. Nothing that no rule reads is stored or passed on. A node takes no transaction with a
    field outside `TX_FIELDS` from a peer or a wallet; it keeps a block's own commit as the
    valid precommits and nothing else; and with `strict-blocks` on, no block is valid that
    holds such a transaction, a header over 16 KB, or a previous commit with anything in it
    but one valid precommit per validator.
15. Private payments (with `shielded` on):
    - no proof verifies unless the prover knows a witness for the statement in
      PRIVACY-DESIGN.md section 2.3, and a proof shows nothing about that witness;
    - a nullifier is accepted once; a ring holds only notes that existed before the block;
    - the two totals of a payment are equal as numbers, not merely in the bits they share:
      every bit of either total is in a rule (0.6.2 added sizes whose totals differ in
      length; an unchecked top bit there would mint 2^53 micro-UMB);
    - no two notes ever share a `rho`, whoever makes them: it comes from the payment's
      nullifiers, or, for a payment with none, from its sender and transaction number, and
      such a payment is only accepted from an account that pays coins in (never from a
      one-time sender, which leaves no transaction number behind);
    - the proof is bound to every other field of its transaction, so nothing can be changed
      or reused afterwards;
    - a payment has one ID, with its proof or with the proof's SHA3-256 in its place, and
      two different proofs never share one; the form without the proof is accepted only in
      a block whose commit verifies (never as a new payment or in a proposal), and then
      everything but the proof is checked as usual;
    - the coins counted in the pool never go below zero and are part of the total supply
      (invariant 1 holds even if the proof system fails);
    - verification gives the same answer on every platform and hashing back end, with the
      WebAssembly kernels and without them, takes bounded time, and never throws;
    - a block holds no more private payments than its room for them (in units of proof
      size) and no more ordinary payments than its room for those; neither kind can use
      the other's room, and a block over either limit is refused before any proof is
      checked; a node holds no more waiting ones than three blocks' room;
    - a payment that is valid, and stays valid, reaches a block: a node that is sent one
      before its sender's earlier one holds it until its turn (it used to drop it when the
      earlier one was itself still waiting), and a wallet's node offers its own waiting
      payments again;
    - a light wallet takes a payment record, an encrypted note or a ring commitment only
      if it hashes to a leaf of the state tree under a header it has verified. A node can
      delay it; a node cannot make it credit a note that isn't on the chain, miss one that
      is (where absence can be proven), or build a ring that differs from the chain's.

16. The system-wide VPN never carries what names a wallet. A link sends nothing before the
    address it is connected to has been found to be outside the tunnel (`Peer._begin`,
    `node.allow`); a node is dialled only after its address has been routed around the
    tunnel, and to that address; a link to an address the next tunnel's routes will not
    leave outside is closed before those routes are set; and a payment that shows the
    wallet's address is sent or announced only on links outside the tunnel. While routes
    are being changed, and after a change has failed, an address counts as outside only if
    it is outside both before and after.

## Where the risk is concentrated

- **`applyTx` (chain.js).** All money movement. Content-only checks are cached per
  transaction ID (`TX_STATIC`); check that nothing state-dependent hides in that cache.
- **Caches tied to object identity.** Signature results (`TX_SIG_OK`, `VERIFIED`), the
  encoding memo (`txcodec`), validated proposals (`_rememberValid` / `_validResult`) and
  copy-on-write layers. If any of these can be fooled into reuse after a change, a check
  is skipped. The ID and encoding memos remember `tx.data` by its shape and leaves
  (`snap.js`); the claim to test is that this never passes for unchanged a value whose
  JSON differs.
- **Compact blocks and catch-up sync (engine.js).** A block is rebuilt from mempool
  transactions, and a proposer signature is checked before rebuilding. Look for ways to
  make a node do unbounded work, or to accept a block with different transactions. A
  transaction's ID covers neither its signature nor (for a private payment) its proof's
  bytes, and a node keeps what peers send under its ID before checking it (`knownTx`): the
  claim to test is invariant 13 (`_intake`, `_usable`, `_forget`).
- **What an ID doesn't cover.** A transaction's ID leaves out `sig`, `id` and (because
  blocks are hashed by the same helper) `hash`; a block's hash leaves out `txs`, `txIds`,
  `sig`, `hash`, `id`, `commit`, `vals` and `_txn`. Each of those is a place where someone
  passing data on can change it without changing what it is called. Up to 0.6.1 a `hash`
  field of any size rode along on a transaction; look for the next one (`txFieldsOk`,
  `cleanCommit`, and the end of `addBlock`).
- **Blocks taken on their commit.** `addBlock` checks the commit first and then accepts
  transactions without signatures, and private payments without proofs, in that block.
  Everything hangs on the commit check coming first and on `allowPruned` never being set
  on any other path (proposals, the mempool).
- **The proposer rotation (`rotation.js`).** Small and pure, with exact arithmetic. It is
  consensus-critical in every block: two nodes that disagree on a priority split. Compare
  it with CometBFT's `types/validator_set.go`, which it follows step for step but has not
  been run against.
- **Upgrade bookkeeping.** It sits outside the Merkle root until activation (on purpose,
  so older nodes keep following). A wrong count only shows up at activation, as a
  state-root mismatch.
- **The root VPN helper and its firewall rules.**
- **What goes into the tunnel (`vpn/controller.js`, `vpn/outside.js`).** The rule is
  invariant 16; everything rests on `inside(address)` never saying "outside" for an address
  the system routes into the tunnel. It answers from three things: the list of addresses
  last routed around the tunnel (only after the helper confirmed it), the networks this
  computer is attached to directly (read from the operating system, on the argument that
  their routes are narrower than any the tunnel gets as long as no address inside them is
  ever left out one by one), and whether the interface is up (taken from the helper, not
  assumed). Look for a route the controller does not know about: other software's policy
  routing, IPv6 (all of it goes into the tunnel, so an IPv6 link counts as inside), a name
  that resolves to several addresses (a dialled link is pinned to the one that was looked
  at), a helper that fails halfway.
- **Private payments.** New cryptographic code (`src/zk`) and new rules
  (`core/shielded.js`). Look first at: the constraints in `transfer.js` (is every committed
  bit that matters constrained, and is the degree bound respected?); the mask and the
  consistency check in `proof.js`; the proof cache (`state._zkc`), which is keyed by
  transaction ID and relies on a ring's contents never changing once its notes are in a
  finalized block; and the one-time sender that leaves no account (replay must be stopped by
  the nullifiers alone). The WebAssembly kernels (`kernel.js`, `field-wasm.js`) are a
  second implementation of the loops that decide whether a proof verifies: any input on
  which they and the JavaScript disagree would split nodes that run them from nodes that
  don't, so compare them hard (the tests do it for whole proofs, for each step and on
  random states; `UMBRA_ZK_KERNEL=off` runs everything on the JavaScript). In the node
  (`engine.js`): proofs of a block are checked on worker threads before the chain looks at
  it, only after the proposer's signature or the commit and the block's own hash were
  checked, and never for more payments than a block may hold; look for a way to make a node
  spend worker time on proofs nobody signed for. For light wallets (`light/shielded.js`): that nothing unverified
  reaches a ring (a ring that holds only some of the true notes would let a node learn
  which note a wallet spends from whether its payment goes through), that the cache of
  commitments is re-checked on every use, and where a new wallet begins reading the pool
  (a wallet that begins too late misses notes; the rule is in `_lsStart`).

## Known limitations

- **Absence proofs need the incremental state tree and a 0.6.0 peer.** Since 0.6.0 a node
  proves that a key is absent (its bucket of the state tree and the bucket's path), and a
  light wallet talking to such a peer treats an unproven "absent" as unknown. On networks
  still using the legacy tree, or with only older peers, an unproven absence is accepted as
  before. A bucket whose values exceed 1 MB isn't sent, and the key then stays unknown.
- **Ordinary payments are visible on the ledger.** Fresh receive addresses keep payers from
  linking payments to the same recipient, and private notes hide what a note says. Sender,
  recipient address and amount remain public. Moving coins between one's own addresses
  links them.
- **Private payments are experimental.** The proof system is implemented from published
  constructions but is unaudited; it works at the 128-bit level (NIST category 1, and about
  124 bits for the final check) while Umbra's signatures are category 3; a spend hides among
  the 16,384 notes of its ring, not among all notes; coins entering and leaving the pool are
  visible with their amounts; a payment's size shows how many notes it could spend (0, 1,
  2, 4 or 8), and since 0.6.2 a wallet uses the one-note size when one note covers a
  payment, so that much is public about it; the prover's field arithmetic is not
  constant-time. The turnstile limits a failure of the proof system to the coins inside the
  pool. PRIVACY-DESIGN.md sections 4 to 6 list all of it.
- **Privacy at the network level depends on cover traffic.** Its strength is a matter of
  traffic analysis, not cryptography, and should be judged that way.
- **A wallet's payments leave on links that name it.** Every link begins by saying which
  node this is and which wallet runs it, so the nodes a wallet is linked to know which
  wallet sent a payment, a private one included (not what it pays, or to whom). 0.6.2 makes
  sure none of it ever leaves through the system-wide VPN, where it would tie the wallet to
  everything else coming out of the same webhost; it does not hide the wallet from the
  nodes it talks to. A link without a name for private payments would; there is none yet.
- **With the VPN on, a node keeps at most twelve addresses outside the tunnel** (the webhost
  that carries it, and eleven others, apart from the networks the computer is attached to
  directly). Links to other addresses are closed while a tunnel is up, and a node is dialled
  only if there is room. A validator, or any node meant to serve many peers, should not turn
  the system-wide VPN on: it is for a wallet's computer. Looking up a node's name still
  goes to the system's resolver, inside or outside the tunnel as the system has it.
- **Proposers are known in advance.** With `proposer-rotation` on (the default for new
  networks from 0.6.2), the order of proposers follows from the validator set. Someone who
  wants to hold up the network knows whom to attack next; the cost of success is a round
  (a few seconds), after which the next validator in line proposes.
- **Networks that started before 0.6.2 draw the proposer from the previous block's hash
  until they switch.** That draw can be steered: a proposer picks its block's timestamp, so
  it can try timestamps until the draw falls on itself again (about 1/share tries), and then
  proposes every block. Earlier versions of this guide called the effect slight; it is not.
  Such a validator takes every proposer reward and fee, chooses the transactions, and casts
  every upgrade signal, so it can also keep the switch to `proposer-rotation` from locking
  in. Blocks stay valid and final, since the other validators still sign them.
- **Unstaked coins are out of reach of a slashing after 30 blocks.** Evidence of
  double-signing is accepted for 10,000 blocks, but the penalty is taken from the stake the
  offender has when the evidence arrives, and unstaked coins are released after 30 blocks
  (two minutes). A validator that double-signs and unstakes at once loses nothing. A longer
  unbonding period, with the penalty also taken from coins still unbonding, would close
  this; it is a change to the network's rules and to what stakers can expect, and has not
  been made.
- **A light wallet that was away relies on the validators it knew.** From 0.6.2 it goes to
  the newest block in one step when validators it already trusts, with more than 2/3 of the
  stake it trusts them with, signed that block (before, it read every header: about 13 KB
  per validator each, 1.4 GB for a day away with four validators). That is as strong as
  reading every header, since a forger needs the keys of 2/3 of the trusted stake either
  way; and like reading every header it has nothing to say about keys that validators stop
  guarding after they leave (see the next point but one). When more than a third of the
  trusted stake has left the validator set, or the node asked is older than 0.6.2, the
  wallet reads the headers one by one as before; it does not yet try a block halfway.
- **Commits are stored twice, as text.** Each block record holds its own commit and the
  previous block's, with signatures in hexadecimal: about 13 KB per validator per block
  (0.3 GB a day per validator), whatever the traffic. Neither is removed from old blocks.
- **Removing signatures and proofs can fall behind at the very top of the load.** The store
  rewrites old segments on the node's main thread at about 16 MB a second, a little under
  what blocks full of ordinary payments add (20 MB a second).
- **Single-machine measurements.** Throughput figures come from one 2-core machine;
  multi-machine measurements are still to come (`tools/loadtest.js --remote`, see
  LAUNCH.md).

## Work already done

| Area | What exists |
|---|---|
| Unit and integration tests | `scripts/selftest.js` (25 checks), `scripts/featuretest.js` (16; the proposer rotation among them: exact shares, the old rule steered by a timestamp and the new one not, validators joining, snapshots; and a light wallet's one-step catch-up: the same trusted state as header by header, every changed part refused, a made-up chain with a full commit by unknown keys refused, the fall-back when validators have left; and the `strict-blocks` rules beside the old ones), `scripts/nettest.js` (26: four networked validators taking turns by the rotation, a pending payment sent ahead with a broken signature, private payments between them, a light wallet that makes and receives private payments and is lied to by nodes, a light wallet that joins 60 blocks late and catches up in one step, a full node that catches up on those blocks with its worker threads, another that catches up from a node which has removed old proofs, six payments made one right after another by one account all reaching a block, the command-line wallet, a disguised entrance, the VPN with a payment sent while it is up), `scripts/vpntest.js` (13: among them what a tunnel's routes leave outside it, on stand-ins and on a running wallet, that a failed change of routes leaves only what is certain, and on real sockets that a link sends nothing before it has been asked about), `scripts/traffictest.js`. All run in CI on Node 24 (native crypto) and Node 22 (JavaScript crypto) |
| Private payments | `scripts/zktest.js` (32 checks): field arithmetic against a bit-by-bit reference; Keccak in three forms against OpenSSL; the tag correlation; honest proofs verify; a prover that skips its own check and breaks any single rule is refused (coins from nothing, a note outside the ring, a note without its key, single changed wires); no committed wire is unconstrained (any one flipped bit breaks a rule); every field of a proof and of its public input is bound; a known-answer proof pins the format across platforms and hashing back ends; the same for the four-note and eight-note sizes; the one-note and no-note sizes with their own forgeries (among them totals that wrap around by 2^53, shown to break exactly one rule), every wire constrained, and their own known answers; the WebAssembly kernels against the JavaScript (each step, whole proofs byte for byte, the same verdict on changed proofs); the chain rules (double spends, replays, rings, the turnstile, fees, the separate block room of private and ordinary payments, snapshots, replay from genesis; for a payment without nullifiers that its notes are numbered from its sender and transaction number, that it is refused from a sender that pays nothing in, and that its proof serves no other sender or number); the ID that covers a proof by its hash, the form without the proof refused as a new payment and in a proposal and accepted in a final block with nothing else changeable, the block store removing old proofs and a node catching up from it; proofs of a block checked on worker threads before the chain looks at it, and only for a block whose signed hash matches its body; the wallet (choosing notes, combining more than eight by itself); the node's store of records (rebuilt when lost, cut short, damaged or interrupted); and a light wallet on a made-up pool of 8,492 payments: what it reads, and that it refuses a changed, missing or reordered record, a false encrypted note, an unproven pool size, and drops the node that sent it |
| Interoperability | `scripts/interoptest.js`: native and JavaScript implementations verify and decrypt each other's output, both parameter sets |
| Fuzzing | `tools/fuzz.js` (30 s in CI): mutated input to the transaction and block codecs, `applyTx` (all types), the link before and after the handshake, WebSocket framing, a node's request handlers, payment requests, recovery phrases, notes and upgrade signals, private payments with real proofs, private addresses and encrypted notes, and the answers a light wallet is sent about private payments (it must never throw, and never keep anything that isn't true of the chain); the memo check for `tx.data` (a changed value must never pass for the unchanged one); and the proposer rotation under validators joining, leaving and changing stake at random, against a second implementation written out plainly. Invariants: refusals leave state untouched, accepted transactions move only their fee, decoded data re-encodes exactly, no input takes over a second, nothing throws past the link. Run it longer with `node tools/fuzz.js --seconds 3600`; replay a failure with `--seed` |
| QR codes | `tools/qr-check.py`: every version (1-40) and error-correction level decoded exactly by an independent reader (ZXing via OpenCV) |
| Internal reviews | Two code reviews (0.5.0 and 0.6.0), and the reading that went with the 0.6.2 changes, which found that a proposer could steer the choice of the next proposer to itself, that an unchecked copy of a transaction could stand in for the real one, and that a transaction (and a block) could carry megabytes that no hash covered. Fixes are listed in LAUNCH.md. In 0.6.0 the review found that the transaction codec looked type names up on an object with a prototype (`'constructor' in CODE`), so a transaction with such a type could encode as a different type. It would still have been refused by signature, but the codec now uses a prototype-free table |

## How to run everything

```sh
npm install
node scripts/selftest.js && node scripts/featuretest.js
node scripts/zktest.js             # private payments; --full also changes every byte of a proof
node scripts/nettest.js && node scripts/vpntest.js && node scripts/traffictest.js
node scripts/interoptest.js        # needs Node 24+ and the noble packages
node tools/fuzz.js --seconds 600
node tools/loadtest-private.js     # throughput of private payments on a local network
UMBRA_ZK_KERNEL=off node scripts/zktest.js   # the same checks without the WebAssembly kernels
node tools/qr-dump.js | python3 tools/qr-check.py   # needs python3 with opencv-contrib
```

`UMBRA_TEST_CRYPTO=1` lets the tests run with classical stand-in crypto where no
post-quantum library is installed. Never use it for a real network.

## Reporting

Send findings privately to the maintainer before publishing them. Please include the
commit, a description, and a reproduction (a failing test or a fuzz seed) if possible.
