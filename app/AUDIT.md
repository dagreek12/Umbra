# Umbra security review guide

This is the starting point for an outside security review of Umbra 1.0.0. It covers what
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

Line counts are for 1.0.0. Paths are relative to the app folder.

### 1. Consensus and ledger rules (a bug here can lose or create money, or split the network)

| File | Lines | What it does |
|---|---|---|
| `src/core/chain.js` | 1,874 | Transaction rules (`applyTx`) and IDs, blocks and what fits in one (ordinary payments and private payments have separate room), commits, slashing, downtime, rewards, webhost pay pool |
| `src/core/rotation.js` | 212 | Whose turn it is to propose (feature `proposer-rotation`, new in 0.6.2): turns in proportion to stake from the validator set alone, following Tendermint's rotation, with its rules for validators that join and leave |
| `src/core/state.js`, `params.js`, `canonical.js` | 891 | The ledger state and its tree leaves (the rotation's record among them, and since 1.0.0 the coins waiting after an unstake and the webhost pay ledger, each in leaves of their own), protocol numbers, canonical JSON |
| `src/core/upgrades.js` | 298 | Feature signalling, lock-in and activation (new in 0.6.0) |
| `src/core/shared.js` | 186 | Shared (m-of-n) accounts (new in 0.6.0) |
| `src/core/shielded.js` | 598 | Private payments: the rules around the proof (the three payment sizes and the block room each takes, rings, nullifiers, the pool's turnstile, what the proof is bound to), the running hash over payment records that light wallets check against, and the ID that covers a proof by its hash so that old proofs can be removed. New in 0.6.0 and experimental |
| `src/consensus/tendermint.js` | 827 | Rounds, votes, locking, timeouts; since 1.7.1 what a validator does after a restart (`_slot`, `_resume`), when it holds a vote back and how it makes it afterwards (`_held`, `_payOwed`), and the prevotes that go out with a block proposed again (`_sendProof`) |
| `src/consensus/journal.js` | 427 | New in 1.7.1: what a validator signed, on disk before it signs, and the block it is locked on with the prevotes that prove the lock |
| `src/core/state-tree.js`, `merkle.js`, `layer-map.js` | 967 | State Merkle tree (rewritten in 1.0.0: hashes as bytes, a number of buckets the genesis sets), proofs, copy-on-write state layers, and the map that keeps public keys as bytes (on disk, in the key log, for a node) |

### 2. Cryptography use

Signatures, key exchange, hashing and encryption use standard primitives from audited
libraries; there what matters is how they are used. The exception is `src/zk`: the
zero-knowledge proof system for private payments is implemented here, from published
constructions, and has not been reviewed by anyone outside the project. It is the part of
Umbra where a specialist's time is best spent, and it is switched off by default.

| File | Lines | What it does |
|---|---|---|
| `src/core/crypto.js` | 591 | Three providers: native OpenSSL 3.5, noble (pure JavaScript), and a test-only stand-in refused unless `UMBRA_TEST_CRYPTO=1`. Seeds, keystore encryption (scrypt + GCM) |
| `src/core/sig-check.js`, `verify-pool.js` | 434 | Signature checks off the main thread, result caching and ordering |
| `src/core/snap.js` | 78 | How a transaction's remembered ID and encoding tell that `tx.data` is still what they were computed from (by its shape and leaves, where 0.6.0 compared its JSON) |
| `src/core/hd.js`, `phrase.js`, `memo.js` | ~250 | Key derivation (HKDF-SHA256), BIP-39 recovery phrase, private notes (ML-KEM + GCM) |
| `src/p2p/node.js` | 2,139 | Link handshake (ML-KEM + ML-DSA), per-direction AES-GCM keys, counters, framing, rate limits; gossip passed on by telling (1.8.0, invariant 25) and packed frames (1.9.0, invariant 28) |
| `src/network/mesh.js`, `net-mesh.js` | 769 | Tunnel key exchange and the derived WireGuard pre-shared key |
| `src/network/onion.js`, `route.js` | 1,300 | The private route (1.7.0): a payment wrapped once per webhost (ML-KEM-768, HKDF-SHA256, AES-256-GCM, one-message keys), and what webhosts and wallets do with such cells. The format is this project's own composition and has no proof of its own (PRIVACY-DESIGN.md 9.6). Things to try: a cell that two webhosts can recognise as the same one (anything a layer shows besides its class, its expiry rounded to 64 blocks and its own delay); a cell taken twice; a way for a peer to choose which webhosts a wallet uses, beyond leaving some out; anything the node that sends its own payment does with it before it comes back from the network; a cell that makes a webhost do unbounded work or hold unbounded bytes, or one webhost that fills another's room for waiting cells; with quiet sending (a payment leaves in the place of a cover cell), anything a wallet does or sends that differs between a moment when it has a payment waiting and one when it has none, the size of the cell apart |
| `src/zk/proof.js` | 860 | The proof system in two forms: GGM tree commitments (16 trees of 256 leaves, or 17 of 256 and 128 with grinding), the stream generator (SHAKE128, or AES-128-CTR for strings of 4 KB and more in the second form), the consistency check, the QuickSilver check, the Fiat-Shamir transcript |
| `src/zk/transfer.js` | 632 | The statement of a private payment as constraints, for 0, 1, 2, 4 or 8 notes spent: 2 to 26 SHA3-256 calls, ring membership, amounts |
| `src/vpn/meter.js` | 447 | The VPN page's figures: the tunnel interface's counters read once a second, the firewall's counters from the helper, and thirty minutes of where traffic left from; counts only (invariant 27) |
| `src/vpn/controller.js`, `outside.js` | 414 | Which addresses a tunnel's routes leave outside it, and the rule that Umbra's own links and the payments that show a wallet's address never go through the system-wide VPN |
| `src/zk/gf128.js`, `keccak.js`, `keccak-wasm.js` | 668 | GF(2^128) arithmetic; Keccak on lanes, on bits and on field elements; a WebAssembly Keccak assembled at start-up for runtimes without SHA-3 |
| `src/zk/kernel.js`, `field-wasm.js` | 753 | The proof system's inner loops a second time, in WebAssembly assembled at start-up: two SHAKE128 streams per SIMD vector and the row sums; Keccak rounds on field elements, GF(2^128) multiplication on 64-bit words and the ring lookup. Used after reproducing the JavaScript results on test inputs; verification depends on them wherever they run |
| `src/zk/pool.js`, `worker.js` | 270 | Proofs made and checked on worker threads: one check per payment, a waiting block's proofs first |
| `src/core/shielded-wallet.js` | 752 | Private addresses, note encryption (ML-KEM + HKDF + GCM), finding and spending the wallet's notes, choosing notes and combining them; shared by full nodes and light wallets |
| `src/light/shielded.js` | 610 | Private payments in a light wallet: what it asks nodes for and what it accepts (records checked against the state tree, encrypted notes against the records, rings built only from verified commitments) |
| `src/core/shielded-view.js` | 340 | View keys: what one holds, the line a wallet writes for them into its own notes, and what is believed of it (1.12.0) |
| `src/core/shielded-parts.js` | 270 | Coins in and out of the pool in standard amounts at random times (1.12.0) |
| `src/network/fresh-keys.js` | 330 | Webhosts' short-lived keys: when they are made and erased, whose signature counts, and what happens when a webhost gives out two (1.13.0) |
| `src/vpn/dns.js` | 520 | The app's own DNS server: parsing what programs and servers send, what leaves the computer and which way (1.13.0) |
| `src/network/front.js` | 130 | Padding of VPN tunnels (1.13.0) |
| `src/network/standin.js` | 250 | Sessions that stand in for the VPN while it is off: that the first of two webhosts cannot tell one, and that they give way to the VPN and to data limits (1.13.0) |
| `src/core/pay-account.js` | 230 | The separate account that signs webhost receipts (1.13.0) |
| `src/network/ask.js` | 480 | A light wallet's questions through one webhost to another: the sealed boxes (RFC 9458's arrangement), what a webhost passes on and for whom (1.12.0) |
| `deploy/vpn/windows/UmbraVpnHelper.cs` | 970 | The VPN helper for Windows: runs as SYSTEM. Look at what it checks before anything reaches a command line, who may open its pipe, and the order of the firewall's rules (1.12.0) |
| `src/core/shielded-node.js`, `src/storage/notelog.js` | 537 | A full node's store of payment records, how it is rebuilt from blocks, and what it sends light wallets |

### 3. Parsing of untrusted bytes

| File | What it parses |
|---|---|
| `src/core/txcodec.js` | Binary transactions and batches from peers and wallets, with a binary form for a private payment's data (0.6.2) and for a claim's receipts (1.0.0) |
| `src/storage/blockcodec.js`, `blockstore.js` | Block records (store and catch-up sync); the rewrite of old segments without signatures and proofs; the key log as the place a node keeps its committed public keys (`KeyLogHandle`, 1.0.0) |
| `src/storage/snapfile.js`, `scripts/lib/state-sync.js` | A snapshot's two files (the state in lines, the public keys as records), read from disk and, by a node starting from a checkpoint, fetched from a peer part by part and written to disk before anything is checked |
| `src/p2p/ws.js` | WebSocket framing for the disguised (Apache2) links |
| `src/core/engine.js` | Message handlers (`_direct`, catch-up sync, compact block rebuilding) |
| `src/light/client.js` | Header and proof verification in light wallets, and the one-step catch-up (`skipTo`) |

### 4. Privileged code

- `scripts/vpn-helper.js` runs as root and is reached over a local socket. It only runs
  `wg-quick`, `wg`, `ip`, `nft` and `resolvectl` with checked arguments, one command at a
  time. From 1.6.0 it also writes one nftables table (`guardScript`): every value in it has
  passed a pattern (IPv4 addresses, ports, nothing else), it reaches `nft` as a file only
  root can read, and it is replaced in one transaction. Things to try: a value that gets a
  rule into the table that the app did not mean; a state (helper restarted, tunnel failed
  halfway, rules cleared by another tool) in which the table is gone while the app believes
  the kill switch is on; a packet that leaves around the tunnel with the table loaded
  (`scripts/guardtest.js` sends real ones). From 1.9.0 it answers `stats` (invariant 27):
  it runs `wg show <interface> latest-handshakes` (never `dump`, which prints keys) and
  `nft -j list counters`, and passes on only figures that are whole numbers.
- `src/p2p/browser-link.js` (desktop app): a local HTTP CONNECT relay on 127.0.0.1 for the
  hidden page that opens disguised links. It serves only a connection the wallet itself is
  waiting for (host and port of a link it just asked for), and connects it to the address the
  wallet chose. Any program on the computer can reach the port: look for a way to make it
  connect anywhere else.
- `src/vpn/server.js` holds the firewall rules ("fence") that keep VPN clients off the
  webhost and its private networks.
- The Electron app: `main.js` (IPC allowlist, context isolation, sandbox, CSP) and
  `renderer/app.js`, `renderer/vpn-page.js`. Text that comes from the network (a webhost's
  label, name, address) is put into the page as text, never as markup.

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
   - receiving the block compact or whole, or with old signatures and proofs removed;
   - keeping the tree from block to block or building it from a saved state. The tree
     (`state-tree.js`, rewritten in 1.0.0) keeps hashes as bytes in one-byte texts: a bucket
     is its sorted keys and one text with every level of its small tree, which is rewritten
     when a leaf changes value (`updateBucket`); above the buckets the tree lies in blocks
     of four levels, one text each; and a new tree shares every page it does not write to
     with the tree it was made from. The claims to test: this gives the root and the proofs
     of a tree built from scratch with `merkle.js`, for every number of buckets a genesis
     may set (the fuzzer's `tree` target does that, 16 to 24 bits); with 65,536 buckets the
     roots and proofs are those of every release since 0.4.0; and a tree never changes once
     another has been made from it;
   - with any number of buckets the genesis names (`params.stateTreeBits`, 16 to 24; 16 if
     it names none). The number is read from the genesis by every node and light wallet
     and from nowhere else;
   - under `key-leaves`, where an account's leaf holds `k: 1` and its key is the leaf
     `p:<address>`. The block that switches the rule on makes the tree anew
     (`State._syncTree`), and what a node saves is the same maps either way.
5. Network upgrades:
   - no block is ever refused because of its `signal` field;
   - a feature's rules apply exactly from its activation height;
   - before activation, the state root is what 0.5.0 computes.
6. Shared accounts: nothing can move coins out of one except a proposal approved by
   `need` current members, and no key can sign for the account address.
7. Webhost pay (with `pay-holders` on): a customer counts only if it holds the minimum in
   the payout block. With `pay-leaves` on (1.0.0), the ledger is kept in leaves of its own
   (`State.payAdd`, `payEach`, `payClose`, `payClear`) and:
   - every webhost is paid what the older rule pays it for the same customers
     (`payOutPool` is the one pay-out for both; the tests run two chains side by side);
   - a customer counts once for a webhost in a period: a claim with a receipt that would
     count it again, or the same customer twice, is refused whole; no customer counts for
     more than 64 webhosts in a period;
   - a receipt without the customer's key verifies against the key the chain holds for
     that address and against no other;
   - the queue of a period, the entries of its customers and the head counts say the same
     thing at every block (the fuzzer's `ledger` target holds them against a model), a
     paid-out period is cleared 512 customers a block, and what is left of it is never read
     again (claims for it are refused from the block that pays it out);
   - the pools are part of the supply check (`State.pools`, a running total).
8. An encoding that decodes is either the exact encoding of the decoded object or has
   none. No transaction can change on the wire. A claim has two encodings since 1.0.0 (its
   receipts as JSON, or as bytes once `pay-leaves` is on: `txcodec.js`, `compactClaims`);
   both decode to the same transaction, and what it takes of a block's room is counted by
   the JSON form whichever a node holds (`roomBytes`), so nodes that write different forms
   agree on whether a block is too large.
9. An absence proof verifies only if the bucket it shows is complete, sorted, all in the
   right bucket, without the key, and hashes up to the trusted state root by a path of
   exactly as many steps as the network's tree has levels. That number comes from the
   genesis. (A path one step longer, begun at one of the two leaves of a bucket, reaches the
   same root: a check that took the size from the proof would accept it as proof that the
   other leaf is absent in one case out of four. `featuretest.js` builds that forgery.)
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
    - a proof of the second form (`UZK2`, 1.1.0) is accepted only once `faster-proofs` is
      on at the block's height; a proof of either form verifies only against a statement of
      the same form (their tags, statement ids and layouts all differ); its challenge has
      bits 120 to 127 zero, and the counter that found it is what the verifier hashes;
    - a block holds no more private payments than its room for them (in tenths of a
      first-form hash's checking work, by the form of each proof; a removed proof counts
      as the cheaper form) and no more ordinary payments than its room for those; neither kind can use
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
17. With `unstake-wait` on, every coin that stood behind a validator's votes at a height can
    be reached by the penalty for as long as proof of a double signature at that height is
    accepted. Coins leave a stake only by an unstake, a penalty or an ejection
    (`stakes.set` in `chain.js` and `State.eject`); an unstake or ejection at height h puts
    them in a waiting entry marked with h and released at the start of block h + wait;
    proof of an offence at height H is accepted up to block H + wait - 1 and takes 5% of
    the stake and of every waiting entry marked H or later. An entry pays at most once
    (its `cut` mark), and the same two votes are never used twice (`proven`). The total of
    what is waiting (`State.waiting`) is part of the supply check.
18. A snapshot gives back the state it was taken of, or is not used. Since 1.0.0 it is two
    files (`storage/snapfile.js`): the public keys in a log that only grows, and the rest
    of the state in lines, the first of which says how much of the log is its own. Nothing
    in either file is trusted: `Chain` works out the state root of what it read and compares
    it with the block's, and the root covers every key (under either rule for where keys
    sit in the tree). The same holds for a node that starts from a checkpoint: it checks the
    block against the hash its operator gave before it fetches anything, writes what a peer
    sends to disk, and uses it only if the root, the validator sets, the commit and the
    supply fit (it checks the keys where they were written, and keeps the two files as its
    first snapshot). What to look for: a way to make a node keep or serve a snapshot whose
    keys the log does not hold (the log is made durable before the snapshot is renamed into
    place), and a peer that makes a starting node write without end (sizes are announced
    first and capped, and a part that does not fit what was announced ends the attempt).
    A node of a release before 1.0.0 is sent the same state as one text, made from the two
    files (`snapfile.js`, `olderText`), and only on a network whose rules it knows; one
    such text at a time, at most 256 MB, kept five minutes.
19. A public key reads back as the text it was stored as. Keys are kept as bytes
    (`layer-map.js`, `KeyMap`) and handed out as lower-case hex, which is what the tree's
    leaves are hashed from; a value that is not lower-case hex (a genesis written by hand)
    is kept as the text it is. The bytes a signature is checked against (`bytes`) are those
    of the key stored for that address and no other. A node keeps the committed keys on
    disk, in the key log (`blockstore.js`, `KeyLogHandle`), and holds for each only where it
    lies; a test or tool without a block store keeps them in memory, in slabs. The claims to
    test: the log holds exactly the committed keys, in the order they were committed (each
    is added when its block is merged, and a restart cuts the log back to the snapshot it
    starts from before applying the blocks after it); a place always reads back the key it
    was given for; and a chain whose log another chain has taken over, or whose store is
    closed, writes nothing more.
20. With `fee-by-size` on, a transaction other than a private payment pays at least
    MIN_FEE for every started 8 KB (`FEE_BYTES`) of block room it takes, counted by
    `txBytes`, the same measure a block's size limit uses. Every node must count the same
    size for the same transaction, or one would refuse what another accepts: `txBytes` is
    the length of the binary encoding (a claim's by its JSON form whichever form a node
    writes, invariant 8), and of the JSON text for the old formats that have none.

21. A light wallet takes no header once its newest trusted block is older than its
    trust window (`trustWindowMs`: two thirds of `unbondingBlocks` × the block time; 48
    hours by default), and no header more than 10 minutes ahead of its own clock or not
    later than the one before it. Past the window it moves only to a checkpoint the user
    gave (`height:hash`), and only if the block a node sends for it hashes to that hash,
    its validator list hashes to the header's `valHash`, and its time is within the window
    of now. A node's answer for another hash is refused without the node being cut off
    (it may be honest and the user's text wrong). A full node started with `--trust
    height:hash` takes no other block at that height and refuses to open a stored chain
    that has one.

22. The validators of a state are the addresses with at least the genesis's
    `minValidatorStake` staked (100,000 UMB where it names none), a known key and no jail
    term; where the genesis sets `maxValidators`, only that many with the largest stakes
    (equal stakes: the lower address). A state read back from JSON or a snapshot applies the
    same rules before its validator hash is compared (`setValidatorRules`).

23. A validator signs one thing for a height, round and step (proposal, prevote,
    precommit), and nothing for a step it has left: a round before the round of its last
    signature, or an earlier step of that round. This holds across restarts and crashes
    of the node, at any moment, since 1.7.1: the line that says what will be signed is
    flushed to the disk before the signature is made (`journal.js`, `record`; consensus
    asks through `_slot` and nowhere else), and a validator that starts again in a height
    it has signed at goes on in the round and step of its last signature (`_resume`). It
    is locked as it was: the lock is the block of its last precommit that was not for nil
    (rule L36 is the only place such a precommit is made), and that block is on disk with
    the proposer's signature and the 2/3 of prevotes before the precommit is recorded.
    What is read back from the two files is checked like input from the network (the
    proposer's signature, the block, each vote); a file that was changed can make a
    validator sign less, never more. The claims to test: no interleaving of stops and
    starts makes one key sign two different things for a slot or go back a step
    (`scripts/restarttest.js` checks both over every signature of every life of every
    validator, also in runs where the stops are random); a validator whose record
    cannot be opened or written signs nothing; and without the `consensus` folder (the
    first start of 1.7.1, a folder made anew) it signs nothing for ten seconds, and
    nothing while it knows it is behind (`_behind`: a height the chain already has, or
    fetched blocks being applied) or for half a block's time after a batch of fetched
    blocks when the peer has more (`onExternalCommit(more)`; the bound is what keeps a
    peer from silencing a validator with that claim). Holding a vote back must not turn
    into never casting it: while it waits, a validator takes no step in the block
    (`_begin`), and a vote or proposal that `_slot` could not let through for the moment
    is owed and made once it can be (`_cast`, `_payOwed`). With exactly 2/3 of the stake
    online, one vote that is never cast leaves every validator waiting in its step.
24. A block that a validator proposes again in a later round (its valid value) goes out
    with the prevotes of the round it became valid in (`_sendProof`), and those reach
    every validator: rule L28 lets a validator prevote such a block only once it holds
    2/3 of them. Before 1.7.1 they were never sent again, so validators that had been
    away could not follow the validators that were locked (LAUNCH.md, "Validators that
    are stopped and started again"). A vote passed on by another node is checked by its
    signature like any vote, and one a node already holds costs it a comparison.
25. Votes, proposals and decided blocks that nodes pass on by telling who has them
    (1.8.0: `p2p/node.js`, "Passing gossip on by telling"; `network/gossip-ids.js`) reach
    a node as a flood would have, and cost a node no more than a flood would have:
    - **One ID, one message.** A vote's or proposal's ID is a hash of the frame's bytes,
      with only the `"resend":<number>` at the very end of a copy that is sent again left
      out (`consId`). Two frames have one ID only if their kind and body are equal but for
      that number, which nothing reads. A decided block's ID is its height and hash, and
      whether a copy is the block only the chain says (`has`): a node counts a block as
      had when its chain has taken it, and never because a frame with that name arrived.
    - **A node vouches only for what it has.** It tells of a vote when the frame is in its
      hands, and of a block when its own chain has it, and then hands out its own copy
      (`offer`, `gossip`). A copy of a block that is passing through is neither kept nor
      told of (`_relayPlain`, `passing`).
    - **Asked, a node sends what a flood would have sent that peer, once**: a frame of the
      kind asked for that it keeps (two minutes, 96 MB at most), one copy per peer and ID,
      and only to a peer that announced `lazy1`. What it told the peer of it hands over
      whenever asked (1.9.0; until then that fell under the limit below, and a node behind
      one link stopped getting votes above 50 a second); anything else, and a second copy
      for a peer that could not put a packed frame together (28), at the rate of its other
      costly answers (`heavyOk`). A peer without `lazy1` is never told or asked and gets
      every frame whole, as before.
    - **What a peer can make a node remember is bounded**: 8,192 messages waited for,
      8,192 IDs in each of three sets per link, 16 tellers and 5 asks per message.
    - **What a peer can make a node wait is bounded.** A node holds an ask back while a
      frame that may be the message is arriving and at least half here (from the peer it
      asked; or, for a message of 32 KB and more, from any peer, of the size the teller
      named): twice 0.4 s at most for one message (`_halfHere`, `LAZY_SLOW_WAITS`). A peer
      has to send half a frame to gain that, and the size it names is used for nothing else.
    - **A peer that tells and does not send costs time, not the message.** The node asks
      the next teller after 0.4 s, and counts the miss against the peer (`lazyMiss`,
      halved every minute): a peer with fewer misses is always asked first, and being a
      validator's node decides only between peers that are equal in this. A message a
      node gave up on (five tellers that all withheld it) is offered again when its maker
      sends it again: every node that has it then tells the peers that have not shown
      they have it (`again`).
    - **A telling may be held back, never a message that a peer can only get here** (1.9.0).
      Two nodes that both have a vote would each tell the other. So for each message one
      end of a link goes first, by the last character of the message's ID and the two node
      IDs (each end for half the messages), and the other waits 150 ms (`LAZY_HOLD_MS`)
      and drops its telling if the message was named or sent to it meanwhile. A peer that
      asks for a message it was told of late shows that it depends on this node: it is
      told everything at once for a minute (`LAZY_NEEDS_MS`, `lazyLate`), and again when
      a message is late for it after that; so of what a peer depends on a node for, about
      one telling a minute is 150 ms late. Only that asking counts (were any asking to
      count, a peer once told at once would stay so). What a peer sends changes only
      what, and when, it is told itself. And a node that so far knows a message only from
      peers that have broken their word waits for the held-back tellings (180 ms from the
      first) before it asks one of those (`_lazyAsk`), so that a peer that tells at once
      and never sends is not the only one known when the first wait ends.
    The claims to test: no frame other than a true copy passes for a vote a node has; no
    input from a peer makes a node hand out a frame it does not keep, a block copy it did
    not make, or one frame twice; a node with one honest peer that has a vote gets it, at
    the latest when the vote is sent again; and old and new releases keep one chain in
    any mix; and no peer can make a node hold back, for longer than 150 ms, the telling
    of a message that another peer can get nowhere else (`scripts/gossiptest.js`, with
    `--old` against the own code of 1.7.2, which floods, and of 1.8.0, which tells and takes
    nothing packed; `tools/fuzz.js --only gossip`).
26. A bandwidth limit never holds back or drops a block, a vote or a transaction
    (`network/bandwidth.js`). `RateBudget.spent`, which counts them, returns nothing;
    the calls that can say no (`room`, `mayForward`) are made only for chaff
    (`p2p.spare`), decoy visits (`cover.gate`), filler and echo frames in tunnels,
    customers' VPN packets (`net-mesh.js`, `_binary`), cells of the private route that
    a webhost may decline, and new tunnels (`refuseTunnels`). The claim to test: a
    validator on a node with `--rate-limit` signs every block whatever its customers
    send through it (`scripts/ratetest.js`: 88 Mbit/s offered to a webhost limited to 4).
27. What the app shows of the VPN tunnel is counted, never read (`vpn/meter.js`, the
    helper's `stats`, `renderer/vpn-page.js`; 1.9.0). The figures are the tunnel
    interface's own counters and nine named counters in the helper's firewall (by protocol
    and port 53, and what was stopped); the helper's answer holds counts, the interface's
    name and the time of the last handshake, and is built field by field, so no key and no
    address can ride along. The counting rules have no verdict (`guard_count_out`,
    `guard_count_in`, and `guard_seen`, which accepts everything): loading them changes
    nothing about what may leave. Nothing is kept on disk, and the meter reads only while
    the VPN is on. The claims to test: a `stats` answer or a page that shows an address or
    port of something the computer talked to; a packet whose fate differs with the counters
    loaded (`scripts/guardtest.js` sends real ones through them).

28. A packed frame (1.9.0, the capability `pack1`: `p2p/node.js`, "Packed frames") is
    the frame it stands for, byte for byte, or nothing; and it costs the node that takes
    it no more than it cost its sender, but for the small factors below. This matters
    because a node passes gossip on before the engine has judged it (25): a frame that is
    cheap to send and large on arrival would make it cheap to have rubbish carried to
    every node.
    - **Only public gossip is packed**: votes, proposals, decided blocks and traffic
      reports (the kinds in `node.lazy`) and tellings. `Peer.sendPlain` is the one place
      that packs, and on arrival anything else in a packed frame closes the link
      (`_packedOk`). Nothing that is for one peer alone goes through DEFLATE: tunnel
      frames, cells, VPN packets, requests and their answers. Each frame is deflated on
      its own from a fixed dictionary (`PACK_DICT`); no state runs from one frame to the
      next. So the length of a packed frame depends on public text only: what CRIME and
      BREACH need, a secret and chosen text in one compressed stream, does not occur.
    - **DEFLATE grows a body four times at most** (`PACK_RATIO`; 4 KB is always allowed).
      Hex text sent as its bytes is twice, by its nature. A body that would grow further
      closes the link, and a frame of this node's own that packs further is sent as it is.
    - **A frame put together from copies is taken only when the engine finds it sound**
      (the kind's `sound`), before it is kept, told of or handed to anything. Such a frame
      can be hundreds of times what was sent for it. For a proposal
      (`engine._soundProposal`): it is for the height being decided, from the proposer of
      its round, with that validator's signature on the block's hash; the hash is
      recomputed (it covers everything in the block, the previous commit's signatures
      among it, except the block's own signature, which is checked, and its transactions,
      which must be IDs that come to its transaction root); the message has its seven
      fields in their order and no other; both signatures are lowercase hex; the frame is
      equal to `JSON.stringify` of what was read from it; and no other frame has been
      taken this way for the round. For a traffic report (`_soundReport`): `checkReport`
      (both signatures, the wallet's stake), canonical base64, the same equality, and one
      a node in twenty seconds. So nobody but the validator whose turn it is can have a
      node put a proposal together, and that validator once a round. A decided block,
      which the chain judges (`has`), is handed to the engine and passed on to nobody,
      not to peers that flood and not to light wallets, until the chain has taken it,
      and then as the node's own copy (`heldBack`, `offer`). A kind that says neither
      takes no copies. What is not sound is asked for whole, which costs its sender the
      frame; a proposal for a block the chain already has is dropped.
    - **Per link**: 4 MB at once and 1 MB a second put together from copies (past that a
      frame is asked for whole), 64 MB at once and 16 MB a second unpacked in all (past
      that the link is closed), 4,096 pieces in a frame, and copies only from a message
      whose ID is its bytes (never from a decided block, whose copies differ from node
      to node).
    - **Asking for a frame whole**: the peer that sent the pieces is asked first only if
      it has no recent miss against it, and the second copy counts as a costly answer.
    The claims to test: a packed frame that comes to other bytes than the frame it was
    made from; a frame taken from copies that the round's proposer did not sign, or that
    differs in one byte from what that validator's node wrote; rubbish that reaches a
    second node for less than a quarter of its size sent; any byte of a tunnel, a cell, a
    request or an answer that passes through DEFLATE (`scripts/gossiptest.js`, checks 15
    and 18, where 19 ways of changing a true proposal and 7 of changing a report are each
    refused and each of the rules was taken out in turn to see the check fail;
    `tools/fuzz.js --only packed`, where a second reader of the format, written out
    plainly in the fuzzer, must agree with the node on every frame).

## Where the risk is concentrated

- **`applyTx` (chain.js).** All money movement. Content-only checks are cached per
  transaction ID (`TX_STATIC`); check that nothing state-dependent hides in that cache.
- **Caches tied to object identity.** Signature results (`TX_SIG_OK`, `VERIFIED`), the
  encoding memo (`txcodec`), validated proposals (`_rememberValid` / `_validResult`) and
  copy-on-write layers. If any of these can be fooled into reuse after a change, a check
  is skipped. The ID and encoding memos remember `tx.data` by its shape and leaves
  (`snap.js`); the claim to test is that this never passes for unchanged a value whose
  JSON differs.
- **Bytes where 1.0.0 used to keep text.** Tree hashes live in one-byte texts and are
  worked on in buffers that are reused from one bucket to the next (`state-tree.js`: `WORK`,
  `PREV`, `BLOCK`, the two root buffers); public keys live in slabs, and the map hands out
  views into them (`KeyMap.bytes`, one view per key, kept for the last 100,000 asked for).
  Look for a view or a work buffer that is read after something else was written over it,
  and for a key's view surviving the key's replacement (keys are never replaced by the
  chain; `_put` and `delete` drop the view all the same). A view must never be posted to a
  worker thread as it is: the message would carry the megabyte behind it
  (`verify-pool.js` sends keys as text).
- **The key log as the home of the committed keys (`blockstore.js`, `KeyLogHandle`, with
  `KeyMap` in `layer-map.js`).** The node holds a number per key, the place of its bytes in
  the log, so the log and the map must never part: a restart cuts the log back to the
  snapshot's part (`reset`), keys are added when a block is merged and written then
  (`flush`), and a second chain opened on the same store takes the log over (the first
  one's reads then throw). Look for a way to make a place point at other bytes (a log
  rewritten under a live map, a truncation the map does not know of), and at what the
  engine does when the snapshot it read turns out unusable (it starts again from the
  genesis, which writes the log anew). A key the chain refuses to read stops the node
  rather than changing what it accepts.
- **The pay ledger's bookkeeping (`state.js`, `pay*`).** Four kinds of leaf that must agree,
  changed by claims, the pay-out and the clearing that follows it over many blocks; and the
  one block that takes the older ledger over (`payAdopt`), where the order of customers is
  fixed by sorting their addresses because the older ledger kept them in an order that
  nodes started from different snapshots do not share.
- **Three things 1.0.0 keeps instead of working out again** (all in `chain.js` and
  `state.js`), each of which would skip a check or change a result if it went stale:
  - `VOTE_OK`: votes whose signature checked out, by the signature's text. An entry
    answers only for the same key, chain, height, round, type and block hash, compared as
    plain numbers and strings; a vote with anything else in those fields takes the long way.
  - The validator list. It is made from an index of validator-sized stakes (`State._big`,
    kept by `setStake`) and carried from a state to its copies. The claims to test: every
    change of a stake goes through `setStake` (a state whose `stakes` map was written
    directly notices by the map's write count and reads all stakes once), and the list is
    made again when a stake, a jail term, or the key of an address that has the stake
    changes.
  - `TX_STATIC`: the length of a transaction's data, measured with its content-only checks
    and kept with its ID.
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
- **The root VPN helper and its firewall rules.** On Linux the rules, not the routes, are
  what holds traffic in the tunnel (invariant 16's second line of defence): the set of
  Umbra nodes let through is by address and port, kept by `vpn/outside.js` from the links
  the node has and the one it is about to open. A link to an address a peer made up still
  goes out directly (it is an Umbra link, and says nothing before it is asked about), so
  the list can be made to hold an address and port of an attacker's choosing for as long as
  a dial takes: look at what else on the computer could use that hole.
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

- **Gossip by telling (1.8.0) trades a little time for the traffic.** A node that is not
  linked to a vote's maker waits 80 to 120 ms for the vote to come by itself and then asks
  one peer for it: on a network with few links per node that is 0.1 to 0.2 s more per hop,
  where a flood passed the vote on at once. A peer that tells and withholds adds 0.4 s
  once and is asked last afterwards; five such peers that are all asked before an honest
  one (each new to the node, so none has a miss against it yet) keep a vote from it until
  its maker sends it again, two seconds later on a block that takes that long. The fall-back
  is `--flood-gossip`, per node. What an observer learns is unchanged: a node proves its
  wallet address to its peers when a link opens, so they knew whose votes it makes.
- **A bandwidth limit is a target, not a cap, wherever the chain's own traffic exceeds
  it**, and it works on what a node sends: what reaches a node cannot be refused, only
  dropped so that its sender slows down. `--rate-limit` holds on average over a minute or
  two (a validator's proposal is megabytes at once and is made up for afterwards). A
  customer who floods a limited webhost's uplink crowds out the answers coming back to
  the webhost's customers, his own among them: packets are passed on first come, first
  served, with no share per customer.
- **Most of what is left of a node's traffic is the signatures themselves** (1.9.0). With
  30 validators a node receives 58 votes for a block, 3,309 bytes of signature each: 192 KB
  of the 247 KB a block costs it. Less than that needs smaller or fewer signatures,
  which is a change to the chain's rules and not to how nodes talk (ML-DSA-44 for
  validators' votes would be 2,420 bytes, at security category 2 instead of 3; no
  standardised post-quantum scheme lets many signatures be folded into one).
- **Hex text is read in small letters and capitals alike** (`C.fromHex`), so a vote or a
  proposal can be written in more than one way that verifies, and each way is a frame of
  its own to the nodes that pass it on. Nothing is gained by it that sending any other
  frame whole would not gain: each costs its sender its full size. Where size and cost
  part, frames put together from copies, only the one way of writing is taken (28).
- **Telling held back (1.9.0) saves half the tellings only between nodes that hear each
  other within 135 ms.** On a slower link both ends tell, as under 1.8.0. A node that
  depends on one peer for what it is told gets about one telling a minute 150 ms late.
  The fall-back is `--plain-gossip`, per node: nothing packed, every telling at once.
- **What a restarted validator still does not know (1.7.1).** Its own votes and the block
  of its lock with its proof are on disk; the votes it received from others are not, apart
  from that proof. Three consequences. (1) A block with more than 1,000 payments is written
  a quarter of a second after the lock and only if it is still undecided then
  (`journal.js`, `putValidLater`): a validator that is killed in that quarter second, not
  stopped, knows the hash of its lock and not the block, and waits for another validator to
  propose it; if a third of the stake is in that state and nobody else holds the block, the
  chain waits until those validators' `.signed` files are removed, which puts them where
  every release before 1.7.1 was after any restart. (2) In a block that has taken several
  rounds, validators that are lost for good at the moment the others restart take with them
  votes only they and the others' memory held, and the others can wait in different rounds.
  (3) Two nodes running one validator key at the same time are outside what any local
  record can prevent. The first start of 1.7.1 on a validator has no record of what the
  older release signed: for that restart the old risk stands (two different votes if the
  chain stood still at the block it had voted on), less the ten seconds it waits.

- **Two forms of proof, and a second primitive in one of them.** Since 1.1.0 a private
  payment's proof may take FAEST version 3's layout (17 trees, grinding) and, for payments
  that spend notes, AES-128-CTR as its stream generator (PRIVACY-DESIGN.md section 2.9).
  Proofs of the first form stay valid for good, so both verifiers must stay correct. The
  second form's soundness against a forger is the first form's (about 2^124 hash
  evaluations), but it now also rests on AES-128 as a pseudorandom function, and on the
  length rule that picks AES or SHAKE (a function of the statement's size alone). An
  outside review should cover `src/zk/proof.js` in both forms.

- **Absence proofs need the incremental state tree and a 0.6.0 peer.** Since 0.6.0 a node
  proves that a key is absent (its bucket of the state tree and the bucket's path), and a
  light wallet talking to such a peer treats an unproven "absent" as unknown. On networks
  still using the legacy tree, or with only older peers, an unproven absence is accepted as
  before. A bucket whose values exceed 1 MB isn't sent, and the key then stays unknown:
  with 65,536 buckets that is reached at about fifteen million accounts (a bucket then holds
  250 public keys of 4 KB), with the million buckets of a genesis made by 1.0.0 sixteen
  times later.
- **The state other than the public keys is held in memory.** About 0.9 KB per account
  that has ever sent a payment (its public key stays on disk since 1.0.0) and 0.4 KB per
  account that has only received. Nothing a rule depends on, but it sets how much memory
  a node needs: 0.9 GB per million sending accounts, nearly all of it in Node's heap.
  Accounts are never removed, and making one costs its maker two fees (0.002 UMB).
- **Before 1.0.0 a snapshot was one text, and none could be written once about 138,000
  accounts had sent a payment** (the text of their keys passed 512 MB). A node then
  restarts from its last snapshot and replays every block since, and no new node can start
  from a checkpoint. 1.0.0 writes snapshots that have no such limit; a network on an older
  release has it.
- **Networks without `pay-leaves` read the whole webhost pay ledger for every block**, and
  a webhost can make it as large as it likes for a flat fee (invariant 7 and LAUNCH.md,
  "Network rules that changed"). New networks have the rule from block 0.
- **Networks without `fee-by-size` let a transaction of any size pay the least fee.** A
  claim of 20 receipts takes 140 to 220 KB of a block's room for the fee of a payment.
  New networks have the rule from block 0 (invariant 20).
- **Releases before 1.0.0 start from a 1.0.0 checkpoint only while the state is small**
  (they read it as one text: up to 256 MB, about 60,000 accounts with keys) and only while
  no rule they do not know is in force. They follow the chain block by block as before,
  until such a rule is switched on.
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
  pool, and `private-limit` (1.12.0, voted in before private payments) limits the pool to
  1,000,000 UMB. `--pause-private` lets operators with a third of the stake stop them at once:
  look at `_heldBack` in `consensus/tendermint.js`, which withholds a prevote only from a block
  proposed for the first time while the validator is not locked. PRIVACY-DESIGN.md sections 4 to 6 list all of it.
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
- **Networks without `unstake-wait` release unstaked coins after 30 blocks.** There the
  penalty for a double signature is taken from the stake the offender has when the proof
  arrives, and unstaked coins are back after two minutes: a validator that signs twice and
  unstakes at once loses nothing. 1.0.0 closes this with `unstake-wait` (invariant 17):
  coins wait 21 days and the penalty reaches them. New networks have it from block 0; a
  running one has the gap until its validators switch the rule on.
- **What the penalty for a double signature still does not do** (with `unstake-wait` on):
  - It is a flat 5%, once per coin, whatever the offence was meant to achieve. Validators
    with more than 1/3 of the stake who sign two chains lose 5% of it; whether that is
    enough is for the network to decide before launch (`PARAMS.SLASH_PERCENT`).
  - It takes 5% of the stake as it is when the proof arrives, coins added after the
    offence included.
  - Proof has to reach a block within the wait (21 days less a block). Every validator
    that sees two votes submits it and any proposer can include it, so keeping it out
    takes every proposer of 21 days.
  - The wait is counted in blocks. A network whose blocks come slower than every 4 seconds
    waits longer than 21 days, and one whose blocks come faster waits less; a genesis for
    another block time sets `unbondingBlocks` to match.
  - Records of penalties (`proven`) are kept for good: one small leaf per penalty.
- **A light wallet that was away relies on the validators it knew.** From 0.6.2 it goes to
  the newest block in one step when validators it already trusts, with more than 2/3 of the
  stake it trusts them with, signed that block (before, it read every header: about 13 KB
  per validator each, 1.4 GB for a day away with four validators). That is as strong as
  reading every header, since a forger needs the keys of 2/3 of the trusted stake either
  way; and like reading every header it has nothing to say about keys that validators stop
  guarding after they leave (see the next point but one). When more than a third of the
  trusted stake has left the validator set, or the node asked is older than 0.6.2, the
  wallet reads the headers one by one as before; it does not yet try a block halfway.
  A wallet trusts what it knows for two thirds of the unstaking wait (14 days with the
  21-day wait), counted from the time of the newest block it checked; past that it takes
  no header and asks for a checkpoint (invariant 21). So a wallet can no longer be led onto
  a second chain signed by validators whose coins have left. The cost falls on the user:
  a wallet away for longer than the window needs a `height:hash` from a source they trust
  (the website, another wallet, a node operator) before it shows a balance. The length of
  the wait, and so of the window, is a decision for mainnet (MAINNET.md).
- **A full node that catches up from the genesis has the same weak spot.** It checks every
  commit with the keys of the validators of the time, and those may have left long ago.
  `--state-sync` and `--trust height:hash` close it with a hash from a source the operator
  trusts; a node started with neither believes the first chain it is shown that is valid
  from the genesis. Seed nodes and validators should be started with one.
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
| Unit and integration tests | `scripts/selftest.js` (25 checks), `scripts/featuretest.js` (27; the proposer rotation among them: exact shares, the old rule steered by a timestamp and the new one not, validators joining, snapshots; and a light wallet's one-step catch-up: the same trusted state as header by header, every changed part refused, a made-up chain with a full commit by unknown keys refused, the fall-back when validators have left; and the `strict-blocks` rules beside the old ones; and `unstake-wait`: release at the block and not one earlier, the limit of 8, a validator that signs twice and unstakes in the same block losing 5% of the coins that left, once, coins that left before the offence untouched, proof taken in the last block of the window and refused in the next, the old rule unchanged beside it, and the switch on a running chain; and `key-leaves`: both leaves proving against the root, the tree kept from block to block equal to one rebuilt from a saved state under either rule, and a node stopped before the switch reaching the same root), `scripts/nettest.js` (27: four networked validators taking turns by the rotation, a pending payment sent ahead with a broken signature, private payments between them, a light wallet that makes and receives private payments and is lied to by nodes, a light wallet that joins 60 blocks late and catches up in one step, a full node that catches up on those blocks with its worker threads, another that catches up from a node which has removed old proofs, six payments made one right after another by one account all reaching a block, a light wallet that stakes, unstakes and sees its waiting coins and their return by proof, a double signature that costs a validator 5% and puts the rest of its stake in line, the command-line wallet, a disguised entrance, the VPN with a payment sent while it is up), `scripts/vpntest.js` (13: among them what a tunnel's routes leave outside it, on stand-ins and on a running wallet, that a failed change of routes leaves only what is certain, and on real sockets that a link sends nothing before it has been asked about), `scripts/traffictest.js`. New in `featuretest.js` with the second round of 1.0.0: the pay ledger under both rules side by side over three periods, and the switch between them on a running chain; a webhost's node and its receipts; snapshots in two files, with damage of every kind; a claim's two encodings; a network with a million buckets end to end, and a forged proof of absence that only the genesis's number refuses. With the third: fees by size (the largest ordinary transactions still pay the least fee, a claim pays for its size and is refused with less); public keys on disk (the same state roots as with keys in memory, the log cut back and written again on a restart, after a crash that left half a record, and when a second chain takes the log over); the one-text snapshot for older releases. All run in CI on Node 24 (native crypto) and Node 22 (JavaScript crypto). Not in CI, run by hand for 1.0.0 on both: `tools/upgrade-from-062.js`, with the code of 0.6.2 beside this release's: a data folder left by a 0.6.2 node is taken over (and given back), a 0.6.2 node starts from a checkpoint this release serves (and is told there is none once the new rules are in force), and a network of a 0.6.2 validator and a 1.0.0 validator makes blocks ("How to run everything") |
| Private payments | `scripts/zktest.js` (35 checks; the ceiling on the pool and the operators' stop among them; `scripts/privatevotetest.js` rehearses the vote that switches them on; the second form of proof among them: its layout, both paths byte for byte, every field changed, another grinding counter, cheating provers, every size, neither form passing for the other, a known answer, and the rule and room on a chain): field arithmetic against a bit-by-bit reference; Keccak in three forms against OpenSSL; the tag correlation; honest proofs verify; a prover that skips its own check and breaks any single rule is refused (coins from nothing, a note outside the ring, a note without its key, single changed wires); no committed wire is unconstrained (any one flipped bit breaks a rule); every field of a proof and of its public input is bound; a known-answer proof pins the format across platforms and hashing back ends; the same for the four-note and eight-note sizes; the one-note and no-note sizes with their own forgeries (among them totals that wrap around by 2^53, shown to break exactly one rule), every wire constrained, and their own known answers; the WebAssembly kernels against the JavaScript (each step, whole proofs byte for byte, the same verdict on changed proofs); the chain rules (double spends, replays, rings, the turnstile, fees, the separate block room of private and ordinary payments, snapshots, replay from genesis; for a payment without nullifiers that its notes are numbered from its sender and transaction number, that it is refused from a sender that pays nothing in, and that its proof serves no other sender or number); the ID that covers a proof by its hash, the form without the proof refused as a new payment and in a proposal and accepted in a final block with nothing else changeable, the block store removing old proofs and a node catching up from it; proofs of a block checked on worker threads before the chain looks at it, and only for a block whose signed hash matches its body; the wallet (choosing notes, combining more than eight by itself); the node's store of records (rebuilt when lost, cut short, damaged or interrupted); and a light wallet on a made-up pool of 8,492 payments: what it reads, and that it refuses a changed, missing or reordered record, a false encrypted note, an unproven pool size, and drops the node that sent it |
| Validators that restart | `scripts/restarttest.js` (14 checks): consensus instances on a network the test controls, stopped at exact points (after a proposal, a prevote, a precommit, between writing the locked block and recording the precommit) and at random, with every signature of every validator in every life checked for a second, different one and for a step backwards; the fault of the releases up to 1.7.0 shown with 1.4.9's own code as a control; four whole nodes stopped in the middle of a block with payments; older and newer validators on one network |
| Gossip and bandwidth | `scripts/gossiptest.js` (18 checks; nodes with real links and signatures): the IDs, a peer's junk, every message a peer was told of handed over when asked (600 votes at once) and the limit for the rest, a vote that comes round again, peers that tell and never send, decided blocks vouched for only by nodes that have them, flooding against telling on seven validators, old and new nodes mixed (with `--old`: the previous release's own code, updated one validator at a time and one put back), a ring, a node without stake, a chain that stands still, a restart. Since 1.9.0: packed frames (what a vote, a proposal and a traffic report go out as and that each comes out byte for byte; a frame that lacks a copy asked for whole; who is sent what; and what a packed frame may cost: the kinds, the factor of four, frames from copies taken only when sound, a decided block from copies passed on to nobody before the chain has it, the two allowances of a link), telling held back (on stand-ins and on real links), and what the engine takes as copies on four real validators (a true proposal, with and without payments in its block; 19 ways of changing one and 7 of changing a traffic report refused; rubbish made of true signatures put together, found not sound and passed on to nobody). `scripts/ratetest.js` (3): the limiter on a moved clock, and a limited webhost under a customer's flood with its validator signing every block. `tools/gossip-cost.js` measures what a block costs each node, by kind, and what a limit leaves. |
| Interoperability | `scripts/interoptest.js`: native and JavaScript implementations verify and decrypt each other's output, both parameter sets |
| Fuzzing | `tools/fuzz.js` (30 s in CI): mutated input to the transaction and block codecs, `applyTx` (all types), the link before and after the handshake, WebSocket framing, a node's request handlers, payment requests, recovery phrases, notes and upgrade signals, private payments with real proofs, private addresses and encrypted notes, and the answers a light wallet is sent about private payments (it must never throw, and never keep anything that isn't true of the chain); the memo check for `tx.data` (a changed value must never pass for the unchanged one); the proposer rotation under validators joining, leaving and changing stake at random, against a second implementation written out plainly; and the coins waiting after an unstake (per-address lists and a queue per height) against a plain model over runs of blocks that are committed or thrown away, with penalties at random, where the tree kept from block to block must have the root of one built from scratch, also across the block that switches `key-leaves` on; and the state tree itself (`tree`): leaves set, changed and removed in crowded buckets over trees made one from another, against a second implementation that builds from scratch (twelve mistakes planted in that code one at a time were each caught). Since the second round of 1.0.0: the tree with every number of buckets a genesis may set, with proofs of absence held to that number and trees made earlier checked for not having changed; the webhost pay ledger in leaves of its own against a plain model (who counts for whom, the order of the queue, the head counts, clearing, the older ledger taken over), over blocks that are committed or thrown away; and a claim in both of its encodings. Fifty-three mistakes were planted one at a time in the ledger, the tree, the key map, the snapshot files, the claim codec and a webhost's handling of receipts: every one that changes a result was caught by a test or a fuzz target (one only costs time). Invariants: refusals leave state untouched, accepted transactions move only their fee, decoded data re-encodes exactly, no input takes over a second, nothing throws past the link. Since 1.8.0 a target for gossip passed on by telling (`gossip`): what a peer tells, asks and sends, random and changed, against the bounds and rules of invariant 25. Since 1.9.0 a target for packed frames (`packed`): what one node packs, another unpacks to the same bytes, also as copies of what it keeps, and to nothing where it lacks a copy or has other bytes under an ID; frames written by hand and changed frames are read a second time by a plain reader of the format in the fuzzer, and the node must refuse exactly what that refuses and come to the same bytes otherwise (four mistakes planted in the node's reader were each caught); and a link's allowance holds. Run it longer with `node tools/fuzz.js --seconds 3600`; replay a failure with `--seed` |
| QR codes | `tools/qr-check.py`: every version (1-40) and error-correction level decoded exactly by an independent reader (ZXing via OpenCV) |
| Internal reviews | Two code reviews (0.5.0 and 0.6.0), and the reading that went with the 0.6.2 changes, which found that a proposer could steer the choice of the next proposer to itself, that an unchecked copy of a transaction could stand in for the real one, and that a transaction (and a block) could carry megabytes that no hash covered. Fixes are listed in LAUNCH.md. In 0.6.0 the review found that the transaction codec looked type names up on an object with a prototype (`'constructor' in CODE`), so a transaction with such a type could encode as a different type. It would still have been refused by signature, but the codec now uses a prototype-free table. The reading for 1.0.0 looked for work done more often than needed, in two rounds. The first found, besides wasted work, that unstaked coins were out of a penalty's reach after two minutes. The second asked what grows with the network and found that no snapshot could be written once about 138,000 accounts had sent a payment; that the webhost pay ledger was read whole for every block and could be filled at will by a webhost; that a webhost's node claimed (and the chain kept) a receipt for every tunnel of every customer; that receipts were lost when a claim was refused; and that a proof of absence must not say for itself how large the tree is. The fixes and measurements are in LAUNCH.md ("Network rules that changed", "The same work with less effort"). A last review for 1.0.0 went over the code for bugs: it gave light wallets and full nodes their trust window (above), limited how often a peer may ask for costly answers, made every random choice that an observer could learn from (cover traffic, peer choice, timing) come from the system's secure random source instead of `Math.random()`, made the amount parser refuse "1,5", "1e3" and more than 6 decimals instead of guessing, wrote keystores and node keys so that a crash cannot leave half a file, escaped every value from the network shown in the app, and capped the proposals a validator keeps for rounds ahead. Details in LAUNCH.md ("1.0.0"). The reading for 1.1.0 measured where checking a private payment's proof spends its time (61% rebuilding trees and stretching seeds) and moved the proof to FAEST version 3's layout and stream generator as a second form; it also found that the explorer showed a removed proof's size as if it were known, which it no longer can be (it depends on the form) |

## How to run everything

```sh
npm install
node scripts/selftest.js && node scripts/featuretest.js
node scripts/zktest.js             # private payments; --full also changes every byte of a proof
node scripts/nettest.js && node scripts/vpntest.js && node scripts/traffictest.js
node scripts/restarttest.js        # validators stopped and started in the middle of a block; --old <app folder> adds an older release as control and partner
node scripts/gossiptest.js         # votes and blocks passed on by telling, packed frames; --old <app folder of an older release> runs its own code beside this one's (1.7.2 floods, 1.8.0 takes nothing packed)
sudo node scripts/pftest.js         # macOS only: the VPN helper's firewall, by what gets out of a real Mac
node scripts/veiltest.js         # this app's DNS, trackers, names through two webhosts, webhosts' short-lived keys, padding, sessions that stand in for the VPN, who signs for webhosts' pay
node scripts/privacytest.js        # fresh keys on links, wallet addresses shown, a light wallet's lookups, receipts, decoy visits
node scripts/ratetest.js           # the constant bandwidth limit: the limiter, and a limited webhost under load
node tools/gossip-cost.js 30 30 4000   # what a block costs each of 30 validators in traffic, and what --rate-limit leaves (five minutes)
node scripts/linktest.js           # disguised links through the Chrome or Chromium on this machine
sudo node scripts/guardtest.js     # the helper's firewall, with real packets between network namespaces (Linux)
node scripts/interoptest.js        # needs Node 24+ and the noble packages
node tools/fuzz.js --seconds 600
node tools/loadtest-private.js     # throughput of private payments on a local network
UMBRA_ZK_KERNEL=off node scripts/zktest.js   # the same checks without the WebAssembly kernels
node tools/qr-dump.js | python3 tools/qr-check.py   # needs python3 with opencv-contrib
```

One test needs the code of the release before this one, which the repository has in its
history: a node of 0.6.2 runs a small network for 51 blocks and stops, and this release
takes its data folder over (snapshots, unclaimed receipts, an unstake that is waiting, an
open pay period), switches the rules of 1.0.0 on by signalling, and then applies every
block again from the genesis.

```sh
mkdir /tmp/umbra-062 && git archive eaf63f4 app | tar -x -C /tmp/umbra-062
node tools/upgrade-from-062.js old /tmp/umbra-062/app /tmp/upgrade
node tools/upgrade-from-062.js new . /tmp/upgrade && node tools/upgrade-from-062.js replay . /tmp/upgrade
```

The same tool tries the way back (`quiet`, `back`, `forth`: this release without signalling,
0.6.2 on the same folder again, then this release once more), a 0.6.2 node starting from a
checkpoint this release serves (`serve`), and a network of one validator of each release
(`mixed`); its first lines say how.

The wallet RPC has a tool of its own, `tools/rpc-upgrade.js`: an exchange node (`--plain`,
wallet RPC) is run by the older release's code and left with deposits, sweeps, a withdrawal
in a block and one that was signed but is in no block; this release then opens the same
folders and must list the same transactions field for field, answer each `request_id` with
the transaction it had, send the stored withdrawal exactly once, credit new deposits, and
find nothing new on a rescan.

```sh
mkdir /tmp/umbra-149 && git archive v1.4.9 app | tar -x -C /tmp/umbra-149
node tools/rpc-upgrade.js old /tmp/umbra-149/app /tmp/rpc-upgrade
node tools/rpc-upgrade.js new . /tmp/rpc-upgrade
```

`UMBRA_TEST_CRYPTO=1` lets the tests run with classical stand-in crypto where no
post-quantum library is installed. Never use it for a real network.

## Reporting

Send findings privately to the maintainer before publishing them. Please include the
commit, a description, and a reproduction (a failing test or a fuzz seed) if possible.
