# Umbra: code guide

This folder holds all of Umbra: the ledger, BFT consensus, the post-quantum P2P network, block storage, the light client, cover traffic, the system-wide VPN, the Electron app, the headless node and the command-line wallet. This guide explains how the code fits together. The repository's [front page](../README.md) covers what Umbra is, and [LAUNCH.md](LAUNCH.md) explains how to run a network.

- [Run it](#run-it)
- [How the pieces fit](#how-the-pieces-fit)
- [The life of a transaction](#the-life-of-a-transaction)
- [Module guide](#module-guide)
- [Data formats](#data-formats)
- [Performance design](#performance-design)
- [Configuration](#configuration)
- [Where data lives](#where-data-lives)
- [Development](#development)
- [What this build is and isn't](#what-this-build-is-and-isnt)

## Run it

```bash
npm install                 # Electron, plus the JavaScript post-quantum fallback (noble)
npm start                   # the desktop app
node scripts/node.js --help # headless validator / webhost
node scripts/wallet.js help # command-line light wallet
```

Exchanges and payment services run a node with `--plain --wallet-rpc <port>`: a Bitcoin-style JSON-RPC wallet (deposit addresses, deposits with confirmations, withdrawals). See [WALLET-RPC.md](WALLET-RPC.md).

Use Node.js 24 for servers. Its OpenSSL 3.5 provides ML-DSA and ML-KEM natively, and `src/core/crypto.js` uses them automatically. The JavaScript fallback is there for runtimes without them (Electron's BoringSSL, Node 22) and for keys stored in the older expanded format. Both produce and accept identical keys and signatures (`scripts/interoptest.js`).

Wallets sign with ML-DSA-65 by default. A wallet can be created with ML-DSA-44 instead (`wallet.js create --sig ml-dsa-44`, or the checkbox when the app creates a personal wallet). Its signatures are 2,420 bytes instead of 3,309 and take about a third less work to check. Its security is NIST category 2 instead of 3. The key's length tells every node which set it is, and an address is a hash of its key, so an address can never switch sets. Validators, blocks, votes and node identities stay on ML-DSA-65.

The app runs in one of two modes:

* **Devnet** (no `network.json`): a preview network on this computer, with the other validators simulated.
* **Network:** a `network.json` (see `deploy/network.example.json`) and a `genesis.json` next to the app or in its data folder. `"light": true` makes it a light wallet; otherwise it's a full node.
  Privacy settings in `network.json`, all optional: `"browserTls"` (`"prefer"`, the default: disguised links through the app's browser engine, Node's TLS if that cannot be had; `"require"`; `"off"`), `"vpnFirewall": false` (the VPN on routes alone, without the helper's firewall), `"leakCheckUrl"` (where "Check for leaks" asks which address websites see; `false` to not ask), `"leakCheckIpv6": false`, and for the private route `"privateRoute"` (`"prefer"`, the default: payments between notes are passed on by webhosts when a route can be had, else sent the usual way; `"require"`: by the route or not at all; `"quiet"`: only in the place of the wallet's cover cells, for a wallet that stays open; `"off"`), `"routeHops"` (2 to 4, default 3), `"routeCover": false` or `"routeCoverMinutes"` (cover cells, every 20 minutes on average), `"routeHoldSeconds"` and `"routeQuietHoldSeconds"` (how long the second webhost holds a cell on average: 15 and 120), and on a webhost `"routeRelay": false` (pass nothing on). The app has the choice of `prefer`, `require`, `quiet` and `off` under Wallet > Private payments, and keeps it with the wallet.

## How the pieces fit

```mermaid
flowchart TB
  subgraph ui["Interfaces"]
    app["Electron app<br/>main.js, renderer/"]
    cli["CLI wallet<br/>scripts/wallet.js"]
    srv["Headless node<br/>scripts/node.js"]
  end
  subgraph engines["Engines"]
    full["UmbraEngine<br/>core/engine.js"]
    light["LightEngine<br/>light/engine.js"]
  end
  subgraph core["Ledger"]
    chain["Chain, State, applyTx<br/>core/chain.js"]
    layers["copy-on-write state<br/>core/layer-map.js"]
    tree["state tree / Merkle<br/>core/state-tree.js, merkle.js"]
    pool["signature workers<br/>core/verify-pool.js"]
  end
  cons["BFT consensus<br/>consensus/tendermint.js"]
  store["block store<br/>storage/blockstore.js + blockcodec.js"]
  p2p["P2P transport<br/>p2p/node.js, ws.js"]
  relay["tx relay<br/>network/txrelay.js"]
  mesh["mesh, tunnels, cover<br/>network/net-mesh.js, cover-traffic.js"]
  vpn["system VPN<br/>vpn/"]
  api["public API<br/>api/server.js"]
  app --> full & light
  cli --> light
  srv --> full
  full --> chain & cons & store & p2p & relay & mesh & api & pool
  light --> p2p & mesh
  chain --> layers & tree
  mesh --> vpn
  relay --> p2p
  cons --> chain
```

## The life of a transaction

```mermaid
sequenceDiagram
  participant W as Wallet
  participant N as Node (main thread)
  participant P as OpenSSL thread pool
  participant C as Chain
  participant V as Other validators
  W->>N: binary transaction (encrypted frame; JSON gossip for older nodes)
  N->>N: decode (the received bytes are kept as its encoding), tx ID (SHA3 of canonical JSON)
  N->>P: ML-DSA verify on OpenSSL's thread pool (key object cached per sender)
  P-->>N: valid (answers come back in submission order)
  N->>C: submitTx: rules checked against the pending state (1.6 µs)
  N->>V: announce its ID ('inv'); peers fetch what they lack as a binary batch
  Note over N,C: when this validator proposes
  C->>C: buildProposal: choose, execute and sign in one pass
  N->>V: proposal as a list of tx IDs (peers rebuild it from their mempools)
  V-->>N: prevotes, precommits (ML-DSA)
  N->>C: addBlock: commit checked first, earlier execution reused, state fork merged
  C->>C: block store: binary record, made durable in the background
```

Every transaction is executed **once per node per block**. It is checked against the pending state when it arrives, then executed in the block, either by the proposer building it or by each validator validating it. That result is reused when the block commits.

## Module guide

| File | Responsibility |
|---|---|
| `src/core/crypto.js` | Crypto provider: native OpenSSL ML-DSA-65 and ML-DSA-44 (chosen by key length) and ML-KEM-768, with a noble fallback; SHA3 (one-shot), HKDF, AES-GCM, scrypt keystores. |
| `src/core/chain.js`, `snap.js` | The rules: genesis, `applyTx` (every transaction rule), block building and validation (with separate room for ordinary and for private payments), commits, the mempool and its pending state; how a transaction's remembered ID and encoding notice a change to its data. |
| `src/core/state.js`, `params.js`, `canonical.js` | The ledger's state with its Merkle tree, membership and absence proofs; the protocol's fixed numbers; deterministic JSON. |
| `src/core/explorer.js` | The public API's views and the explorer index (methods of the full-node engine). |
| `src/core/upgrades.js` | Network upgrades without a flag day: block signals, lock-in at 80% of a window, activation a day later, status. |
| `src/core/rotation.js` | Whose turn it is to propose a block: validators take turns in proportion to stake (the rotation Tendermint uses), from the validator set alone. Nothing a proposer puts in its block changes who is next. |
| `src/core/shared.js` | Shared (m-of-n) accounts: create, propose, approve, cancel; built from ordinary single-signature transactions. |
| `src/core/shielded.js`, `shielded-wallet.js` | Private payments (experimental): the chain's rules around the proof (payment sizes, rings, nullifiers, the pool's turnstile, the running hash over payment records; a payment's ID covers its proof by the proof's hash, so the proof can be removed from an old block); the wallet side, shared by every kind of wallet (private addresses, encrypted notes, finding, choosing, spending and combining notes). |
| `src/core/shielded-node.js`, `src/storage/notelog.js` | What a full node adds: a store of the records of private payments, rebuilt from blocks when needed, read by its own wallet and sent to light wallets with proofs. |
| `src/light/shielded.js` | Private payments in a light wallet: it reads those records from nodes, checks them against the state tree, and builds rings only from what it verified. |
| `src/zk/` | The zero-knowledge proof system behind private payments, from hash functions only: `proof.js` (VOLE-in-the-head with a QuickSilver check, in two forms: FAEST version 1's layout and version 3's), `transfer.js` (a payment as constraints), `gf128.js`, `keccak.js` and `keccak-wasm.js` (field arithmetic; Keccak on lanes, bits and field elements, with a WebAssembly version for runtimes without SHA-3), `kernel.js` and `field-wasm.js` (the inner loops in WebAssembly, assembled at start-up and checked against the JavaScript: two SHAKE128 streams per SIMD vector, field arithmetic on 64-bit words), `pool.js` and `worker.js` (proofs on worker threads, a waiting block's first). [PRIVACY-DESIGN.md](PRIVACY-DESIGN.md) is the specification. |
| `src/core/amount.js` | UMB and micro-UMB amounts, batch payment checks. |
| `src/core/wallet.js`, `wallet-tools.js` | The encrypted keystore (create, restore); the wallet features both engines share: receive addresses, payment requests, notes, contacts, shared accounts, recovery phrase. |
| `src/core/phrase.js`, `bip39-english.js`, `hd.js` | 24-word recovery phrase (BIP-39 encoding, word list checked by its hash); receive and note keys derived from the seed with HKDF. |
| `src/core/memo.js`, `payreq.js`, `qr.js` | Private notes (ML-KEM-768 + AES-256-GCM, fixed size), `umbra:` payment requests, a QR code encoder (checked against ZXing by `tools/qr-check.py`). |
| `src/core/release.js`, `release-keys.js`, `updates.js` | Signed release manifests (ML-DSA-65), the release keys this build trusts, on-request update checks. |
| `src/core/layer-map.js` | Copy-on-write maps behind the state: a block runs on an O(1) fork, and committing merges O(changes). The map of public keys keeps them as bytes; in a node, the committed ones stay on disk in the key log, and the map holds where each lies (a number instead of 2 KB, or 4 KB of text before 1.0.0). |
| `src/core/state-tree.js`, `merkle.js` | The incremental state tree: roots cost per change, not per account. 65,536 buckets, or the number the genesis sets (`stateTreeBits`; a million in a genesis made with this release). Hashes are kept as bytes: each bucket is one text with the levels of its own small tree, so a changed leaf costs the hashes above it and a proof is read off. Merkle proofs for light wallets. |
| `src/core/sample.js` | A few items of a list picked at random (peers to dial, records to ask for) without sorting the list. |
| `src/core/txcodec.js` | Binary form of a transaction (about 30% smaller than JSON; 28 bytes per batch recipient; a private payment's proof as bytes, a quarter smaller than base64). Exact round trip, or JSON. Each transaction is encoded at most once per node; bytes received from a peer are reused as its encoding when they are exact. |
| `src/core/verify-pool.js`, `verify-worker.js`, `sig-check.js` | Signature checks off the main thread: on OpenSSL's own thread pool with native crypto (no copies, about 2 µs of main-thread time each), on worker threads otherwise. Results in order; refusal rather than inline checks when overloaded. |
| `src/core/engine.js` | `UmbraEngine`, a full node: wires the chain, consensus, store, P2P, relay, mesh, VPN, API and explorer together; sync. |
| `src/consensus/tendermint.js` | BFT consensus (propose, prevote, precommit, rounds, locking), with double-sign evidence. |
| `src/consensus/journal.js` | What a validator signed, on disk before it signs (1.7.1), and the block it is locked on with the prevotes that prove the lock: started again in the middle of a block, it goes on where it was and never signs a second, different vote. In the data folder's `consensus` folder. |
| `src/storage/blockstore.js`, `blockcodec.js` | Segmented block database: binary records with the header first, a byte-bounded cache, durability off the main thread, pruning (signatures and the proofs of private payments from old blocks; whole bodies if asked), and starting from a checkpoint. The key log, where a node keeps its committed public keys (`KeyLogHandle`). |
| `src/storage/snapfile.js` | A snapshot of the state as two files: the public keys in a log that each is written to once, and the rest in lines of a few KB. (One text of everything, as before 1.0.0, could not be written past 138,000 accounts with keys.) |
| `src/p2p/node.js` | Post-quantum handshake (ML-KEM + ML-DSA), AES-GCM frames, gossip, capabilities, link shaping, rate and memory limits. Since 1.8.0 votes, proposals and decided blocks are passed on by telling peers who has them (`lazy1`): a peer asks for what it lacks, and a node sends whole only what it made itself. Since 1.9.0 they travel packed (`pack1`): a signature as its bytes instead of hexadecimal text, a proposal as copies of the votes a peer already has, the rest deflated; and of two nodes that both have a message only one tells the other. |
| `src/network/gossip-ids.js` | The IDs that telling goes by: a vote or proposal by a hash of its bytes (a copy that is sent again has the vote's ID), a decided block by height and hash. |
| `src/p2p/ws.js` | WebSocket transport for links that hide inside HTTPS behind Apache2. In the desktop app the link is made by the browser engine (below); elsewhere with Node's TLS, in browser order with X25519MLKEM768. |
| `src/p2p/browser-link.js`, `src/app/link-window.js`, `renderer/link.js` | Disguised links through the app's own browser engine, so their TLS is Chromium's: a hidden sandboxed page opens the WebSocket, and a local relay connects it to exactly the address the wallet chose, one connection per link asked for. `tls-hello.js` reads the greeting that goes out (JA3, JA4) for the leak check and the tests. |
| `src/network/txrelay.js` | Announce-then-fetch relay: each node downloads each transaction about once. |
| `src/network/net-mesh.js` | Random contacts, chance tunnels, WireGuard relay, service receipts. |
| `src/network/standin.js` | Sessions that stand in for the VPN while it is off (1.13.0): as long as the VPN's, one webhost or two, with as much in them as reading web pages. |
| `src/network/route.js`, `onion.js` | The private route (1.7.0): a payment between notes leaves through a chance tunnel as a cell wrapped once for each of three webhosts (ML-KEM-768, HKDF, AES-256-GCM), which pass it on and hand it to the network, so that no node sees both the wallet and the payment. The hold at the second webhost, cover cells, quiet sending (a payment in the place of a cover cell), limits, retries. PRIVACY-DESIGN.md section 9. |
| `src/network/cover-traffic.js` | Decoy website visits (low to spam), with a per-site hourly cap. |
| `src/network/bandwidth.js` | A server's bandwidth limits: per day (`--daily-limit`) and as a constant rate (`--rate-limit`). Both work on tunnels and cover traffic alone; blocks and votes are never held back. |
| `src/network/traffic.js` | Signed per-minute traffic and cover reports behind the website's map and cover meter. |
| `src/light/` | Light client (headers by commit, balances by Merkle proof; after an absence it goes to the newest block in one step when enough of the validators it trusts signed it; past its trust window, two thirds of the unstaking wait, it needs a `height:hash` checkpoint) and `LightEngine` for customers. |
| `src/vpn/` | The system-wide VPN: WireGuard keys, the client controller and helper, and the webhost server. `outside.js` keeps Umbra's own links, and the payments that show a wallet's address, out of the tunnel, and keeps the list of those links for the helper's firewall. `leakcheck.js` is "Check for leaks": DNS, IPv6, the address websites see. |
| `src/vpn/meter.js`, `renderer/vpn-page.js` | The app's VPN page: where traffic leaves from (the country a webhost states, the last half hour of tunnels) and the tunnel's traffic live, from the interface's own counters and the firewall's. Counts only: no packet is opened, no address or port kept |
| `renderer/styles.css`, `renderer/fonts/` | The app's look, and its three typefaces (Chakra Petch, Instrument Sans, JetBrains Mono; SIL Open Font License, texts beside them). Nothing is loaded from outside the app |
| `scripts/vpn-helper.js` | The root helper: WireGuard through `wg-quick`, and on Linux one nftables table next to it (only the tunnel, the local network and Umbra nodes by address and port may leave; DNS into the tunnel; the kill switch). Self-contained, every field checked, no shell. |
| `src/core/backup.js`, `wallet-switch.js` | A wallet backup as one file (the sealed keystore and the wallet's own records, checked when made and before it is restored); switching the app to another wallet file. Neither ever deletes a wallet. |
| `src/rpc/wallet-rpc.js` | The wallet RPC for exchanges (`--wallet-rpc`): reads each block for payments to and from the wallet's addresses, sweeps deposits to the main account, and keeps each signed withdrawal on disk before sending it. [WALLET-RPC.md](WALLET-RPC.md). |
| `src/api/server.js`, `metrics.js` | Read-only public API for the website (each answer reused for a second within a block); local Prometheus metrics for operators. |
| `scripts/` | `node.js`, `wallet.js`, key, genesis and release tools, state sync (`lib/state-sync.js`), the VPN helper and the test suites. |
| `tools/` | `loadtest.js` (local or `--remote` network, real crypto), `loadtest-private.js` (the same for private payments), `zk-bench.js` (making and checking a proof, both forms, every size), `fuzz.js`, `bench.js`, the QR check, `upgrade-from-062.js` (a data folder left by 0.6.2 taken over by this release, a 0.6.2 node starting from this release's checkpoint, and validators of both releases on one network), and `rpc-upgrade.js` (an exchange node's folder left by an older release, 1.4.9 say, taken over by this one: the wallet RPC lists the same transactions and pays no withdrawal twice). |

## Data formats

**Transaction (v2).** JSON fields: `v, type, chainId, from, to?, amount?, fee, nonce, timestamp, pubKey?, data?, sig`.

- The ID is SHA3-256 of the canonical JSON (sorted keys), without `sig` and `id`. For a private payment, `data.proof` is replaced by `data.ph`, the SHA3-256 of the proof's bytes, before hashing: the same ID with the proof and without it.
- A transaction has these fields and no others. A node takes nothing else from peers or wallets, and with `strict-blocks` on no block may hold a transaction with more.
- `pubKey` and `sig` are base64. `pubKey` is only needed on an address's first transaction. ML-DSA-65: 1,952-byte keys and 3,309-byte signatures; ML-DSA-44: 1,312 and 2,420.
- Types: `transfer`, `multi_transfer` (a batch payment: `data.outputs` = 2 to 500 `[address, amount]` pairs, with a fee of at least 0.001 UMB per 4 recipients), `stake`, `unstake`, `register_webhost`, `register_site`, `service_claim`, `evidence`, `unjail`.
- Fees: at least 0.001 UMB, and with `fee-by-size` 0.001 UMB for every started 8 KB of block room the transaction takes (`txBytes`); every ordinary transaction is under 8 KB. Wallets sign with `signTxWithFee` (core/chain.js), which works the fee out. Private payments have their own fee (core/shielded.js).

**Binary transaction** (`txcodec.js`), used between nodes and in storage:

```
u8 version  u8 type  u8 flags(1 to, 2 pubKey, 4 data, 8 amount, 16 no signature, 32 batch outputs, 64 private payment)
20B from  [20B to]  f64 amount  f64 fee  f64 nonce  f64 timestamp
[u16 + pubKey]  [u32 + data JSON | u16 n + n x (20B address + f64 amount) | private payment]  [u16 + signature]

private payment: u8 marks(1 out, 2 proof removed)  u8 n + n x 32B nullifiers  u8 n + n x 32B commitments
                 u8 n + n x (u32 ring, u16 notes used)  [f64 out]  u8 n + n x (u16 + encrypted note)
                 u32 + proof | 32B hash of the removed proof
```

A transaction without its signature, or a private payment without its proof, is only read from stored or synced blocks, never from the relay.

**Block record** (`blockcodec.js`):

```
u8 1 | u32 header length | u32 tx count | header JSON | (n+1) x u32 tx offsets | transactions
```

The header comes first, so summaries never read transactions, and the offset table lets one transaction be read alone. Blocks with older-format transactions are stored as JSON.

**Block store layout:** `db/blocks/seg-<first height>.log|.idx` holds 1,000 blocks per segment. A `.p` segment is one whose signatures, and proofs of private payments, were removed. `db/snapshots/` holds the state snapshots.

## Performance design

Measured on a 2-core test machine with real ML-DSA. Each row includes the rows above it.

| Change | Effect |
|---|---|
| Native OpenSSL ML-DSA, verification on worker threads | Verify 170 µs instead of about 2.5 ms; uses every core |
| Announce-then-fetch relay, binary transactions | Each node downloads each transaction about once, 30% smaller |
| Execute each block once (content-keyed reuse, single-pass build) | Proposer ran each block 4 times, others twice |
| One-shot SHA3/SHA-256, Merkle hashing without hex round trips | About half the cost per hash; 40,000+ hashes per full block |
| Identity-checked caches for transaction IDs, keys and static checks | No repeated canonical JSON, key decoding or regexes |
| Decoding moved to the workers; answers in order; no inline fallback when busy | Main thread free; nonce order kept under overload |
| Copy-on-write state, running supply totals | Fork 0.2 ms instead of 1.24 s at a million accounts; supply check O(1) |
| Binary block records, durability off the main thread, byte-bounded cache | No 30 MB fsync stalls; bounded memory |
| Linear frame assembly; gossip serialized once, deduplicated by SHA-256 of bytes | No quadratic copies; no per-peer JSON |
| Votes, proposals and decided blocks told of by ID, sent whole only by their maker or when asked for (1.8.0) | With 30 validators a node sends 670 KB a block instead of about 20 MB: 15 GB a day instead of 420 |
| Chunked binary catch-up sync; commit checked first; synced signatures checked on the workers | Blocks of any size sync; junk is rejected cheaply |
| Batch payments | One signature for up to 500 payments: 107 bytes and 15 µs per payment |
| Each transaction encoded once per node (remembered until its block is written) | Block writes 2.5x cheaper; peers fetching it reuse the same bytes |
| Blocks built from a heap of per-sender queues; pending state rebuilt in acceptance order | Linear in the mempool: 3x faster when fees rise with the nonce, rebuild 2x faster |
| Verify queue without front splices; validator set, stake totals and pay ledger shared until changed | No O(queue) or O(accounts) work per transaction or block |
| API answers reused for a second per block; explorer entries packed; snapshot and size scans off the hot path | Website viewers and housekeeping don't take time from transactions |
| Verification on OpenSSL's thread pool instead of JavaScript workers, with a backlog per thread | Main thread 2 µs per check instead of about 14; the pool never idles while a block is built |
| Wallets send binary transactions; received bytes kept as the encoding; signature checked from those bytes | 28% fewer bytes from wallets; no base64 round trips; nothing re-encoded |
| Transaction IDs written in canonical key order directly | Half the cost per ID; same bytes (fuzz-tested) |
| ML-DSA-44 wallets (optional) | 27% smaller transactions, 36% less verification work |
| An account's public key in a leaf of its own (`key-leaves`), and state tree buckets that keep their levels (1.0.0) | State root of a full block in less than half the time (813 ms to 366 ms at 100,000 accounts); a light wallet's balance proof 1.3 KB instead of 5.2 KB |
| Tree hashes as bytes, public keys on disk, and a changed account noted by its address (1.0.0) | Memory per account with a key 5 KB to 0.9 KB (a key read from disk in 3 µs, the latest 32,000 to 65,000 from memory in 0.2 µs); the rules for one transfer 2.5 µs to 1.3 µs; the root after a small block 1.7 ms to 0.6 ms |
| The webhost pay ledger in leaves of its own, one receipt per customer and period (`pay-leaves`, 1.0.0) | A block no longer reads the whole ledger: 0.8 ms where it took 19 ms with 10,000 customers and 1.2 seconds once they had been connected for an hour; a claim's receipts 5.3 KB each as bytes instead of 10.6 KB |
| Snapshots in two files (1.0.0) | 12 MB and 0.16 s per 100,000 accounts instead of 387 MB and 1.6 s, and no limit at 138,000 accounts |
| A balance change walks the state's layers once; a checked vote is remembered by its signature; the validator list is kept from an index of validator-sized stakes (1.0.0) | A transfer's rules in 1.9 µs instead of 2.5; a commit of 100 validators read again in 0.03 ms instead of 3.6; no work per block for stakes that did not change |
| Default blocks: 25,000 payments, 80 MB | Room for 5,000+ transactions a second |

Results with one validator on the 2-core test machine, which also runs the load generator, on the default network:

| Wallets sign with | Steady throughput | CPU per transaction | Bytes per transaction received |
|---|---|---|---|
| ML-DSA-44 | **5,751 tx/s** | 0.22 ms | 2,559 |
| ML-DSA-65 (default) | **4,724 tx/s** (best block 5,375/s) | 0.29 ms | 3,464 |
| Batch payments of 100 | 12,500 payments/s | | 107 per payment |

The two cores are the limit in these runs. At 0.29 ms per transaction, a validator with 4 cores has room for 5,000+ tx/s with ML-DSA-65 wallets, though that hasn't been measured. CPU per transaction per validator was 1.32 ms in the first version.

**Private payments** (experimental, off unless a network switches them on) have their own room in every block, beside the ordinary payments, counted by the work of checking a proof: 32 two-note payments with first-form proofs by default, and 53 with the second form that 1.1.0 adds ("faster-proofs", [PRIVACY-DESIGN.md](PRIVACY-DESIGN.md) section 2.9), which checks in 47% to 76% of the time by size. One validator on the same 2-core machine (`tools/loadtest-private.js`, both forms measured in the same session):

| | First form | Second form (1.1.0) |
|---|---|---|
| Payments that spend two notes | 7.9 a second (32 a block) | **13.0** (53 a block); validator CPU 0.078 s a payment |
| Payments that one note covers | 12.7 (51 a block) | **18.1** (73 a block); 0.048 s |
| Coins moved in from public balances | 20.2 (what one proof thread kept up with) | **38.8** (160 a block); 0.026 s |
| Payments that spend up to eight notes | 2.2 (9 a block) | **4.0** (16 a block); 0.20 s |

Earlier measurements, first form:

| | Private payments a second | |
|---|---|---|
| Default limit, payments that spend two notes | **8.0** | 32 in every block, blocks on time; validator CPU 0.09 s a payment |
| Default limit, payments that one note covers (0.6.2) | **12.7** | 51 in every block, blocks on time; 0.056 s a payment |
| Default limit, coins moved in from public balances (0.6.2) | **21.5** | 128 in the first block; after that what this machine's one proof thread checks. The room allows 32 a second; 0.026 s a payment |
| With 25,000 ordinary payments in every block as well | 7.2 | and 5,900 ordinary payments a second (batch payments) |
| Limit raised to 64 a block, one proof thread | 10.9 | what one core checks |
| Limit raised to 96 a block, two proof threads | 19.7 | both cores |

A two-note proof takes a validator 0.08 s to check and a wallet 0.3 s to make (0.26 s and 1 s for the largest payment; 0.055 s and 0.2 s for a one-note payment, 0.025 s and 0.08 s for coins moved in). In 0.6.0 the first two were 0.18 s and 0.8 s, private payments shared the room of ordinary ones, and six fit a block (1.5 a second). [PRIVACY-DESIGN.md](PRIVACY-DESIGN.md), section 3, has the details and what the default assumes of a validator.

## Configuration

**Node flags** (`node scripts/node.js --help`): `--data`, `--genesis`, `--port`, `--host`, `--seeds`, `--block-ms`, `--verify-threads`, `--cover off|low|medium|high|spam`, `--keep-signatures`, `--archive`, `--prune-bodies`, `--state-sync`, `--no-signal`, `--metrics-port`, `--region`, `--owner`, `--daily-limit`, `--rate-limit`, `--max-peers`, `--flood-gossip`, `--plain-gossip`, `--api-port`, `--api-host`, `--ws-listen`, `--ws-path`, `--public-url`, `--vpn-server`, `--no-vpn-server`, `--no-vpn-install`, `--create-wallet`, `--passphrase-file`.

A node whose wallet is registered as a webhost with a VPN serves the VPN by itself. It installs WireGuard where that is missing, and needs root for it, or a `sudo` that asks for no password. When it can't, its log says `THE VPN OF THIS WEBHOST IS NOT RUNNING` and why.

**Genesis parameters** (`genesis.params`). These are network rules, so every validator uses the same values:

| Parameter | Default | Meaning |
|---|---|---|
| `maxBlockTxBytes` | 80 MB | Transaction bytes per block (binary size); 1 to 128 MB |
| `maxTxsPerBlock` | 25,000 | Payments per block (a batch counts once per recipient); 100 to 50,000 |
| `minValidatorStake` | 2,000 UMB (100,000 UMB where a genesis names none) | The stake that makes a validator, in micro-UMB (`minValidatorStakeUmb` in a ceremony file). Who signs blocks follows from it, so it is fixed at genesis |
| `maxValidators` | 100 (no limit where a genesis names none) | How many validators sign blocks at most: those with the largest stakes (equal stakes: the lower address); 4 to 1,000 |
| `maxShieldedPerBlock` | 32 | Room for private payments per block, in two-note payments with first-form proofs (a larger one takes 1.75 or 3.25 times as much, a second-form proof 0.6 to 0.8 times as much: 53 two-note payments of the second form fit), apart from the room for ordinary payments; 4 to 256. Only matters where private payments are switched on |
| `stakingRewardPercent` | 60 | Block reward share for the proposer; the rest goes to the webhost pool |
| `serviceEpoch`, `serviceGrace` | 900, 90 | Webhost pay period and receipt grace, in blocks |
| `livenessWindow`, `minSignedPercent`, `downtimeSlashBps`, `jailBlocks` | 100, 50, 10, 600 | Downtime rules |
| `unbondingBlocks` | 453,600 | Blocks that coins taken out of a stake wait before they return to the balance, with `unstake-wait` on: 21 days at one block every 4 seconds. Proof of a double signature is accepted for one block less; 10 to 10,000,000 |
| `stateTree` | 2 | Incremental state tree (new networks) |
| `stateTreeBits` | 16 (20 in a genesis made by `make-genesis.js`) | The state tree has 2^n buckets: 65,536 or, for new networks, a million. More buckets keep new accounts and proofs of absence cheap with tens of millions of accounts, for 64 MB more memory. Fixed by the genesis for good. |
| `features` | all (new networks) | Upgrades on from block 0: `pay-holders`, `shared-accounts`, `memos`, `strict-blocks`, `proposer-rotation`, `unstake-wait`, `key-leaves`, `pay-leaves`, `fee-by-size` (`shielded`, private payments, and `private-limit`, a ceiling of 1,000,000 UMB on them, only when listed by name) |
| `upgradeWindow`, `upgradeThreshold`, `upgradeDelay` | 1,000, 80, 21,600 | Upgrade signalling: window in blocks, percent of a window to lock in, blocks until activation |

## Where data lives

Everything is in the app's data folder, or in `--data` for a server:

* `founder.keystore.json`: your wallet key, encrypted with your passphrase (scrypt + AES-256-GCM). Back it up together with the passphrase, or write down the 24-word recovery phrase (Security > Recovery phrase, or `wallet.js phrase`), which restores the wallet with a new passphrase.
* `wallet-meta.json`: receive-address labels, contacts and followed shared accounts, encrypted with a key derived from the wallet seed.
* `*.umbrabackup` (wherever you save it; `backups/` for the wallet RPC): both files above in one, made by Security > Backup, `wallet.js backup` or the RPC's `backupwallet`. As private as the keystore, and opened by the same passphrase.
* `wallets/<address>/`: wallets used here before (after switching wallet files or restoring a backup). Nothing is deleted from it.
* `node-key.json`: the node's P2P identity.
* `db/blocks/`, `db/snapshots/`: the block database and state snapshots.
* `devnet-validators.json` (devnet only): the local preview network, including its simulated validators' keys. Never reuse those keys on a real network.

## Development

```bash
node scripts/selftest.js      # single process: ledger, storage, pruning, batches, layers, wallet
node scripts/featuretest.js   # upgrades, unstaking, the pay ledger, fees by size, snapshots, keys on disk, shared accounts, notes, phrase, requests, QR, state sync, releases
node scripts/zktest.js        # private payments: the proof system from the field up (JavaScript and WebAssembly), chain rules, wallets, light wallets (a minute and a half)
node tools/fuzz.js --seconds 60   # mutated input against every decoder and the transaction rules; the state tree, the unstaking lists and the pay ledger against plainer second implementations
node scripts/nettest.js       # real nodes on localhost: consensus, sync, private payments, light wallet, CLI wallet, shaping, VPN, API
node scripts/routetest.js     # the private route: the cell format, a webhost's rules, a wallet's choices, the hold, quiet sending, and six webhosts with light wallets on real links
node scripts/vpntest.js       # CLI wallet VPN through Apache2-style HTTPS webhosts; the helper's firewall on a stand-in for nft; the leak check
node scripts/linktest.js      # disguised links through a real browser (Chrome or Chromium on this machine): the TLS greeting, the relay, a whole Umbra link
sudo node scripts/guardtest.js   # the helper's firewall with real packets between network namespaces (Linux; needs root, nft and ip)
npx electron scripts/electron-smoke.js   # the same links, and a decoy visit, inside the app's own browser engine
UMBRA_SMOKE=1 npx electron .  # the app starts, loads its window and ends
node scripts/traffictest.js   # traffic and cover reports
node scripts/gossiptest.js    # votes and blocks passed on by telling who has them: IDs, bounds, peers that withhold, packed frames and what they may cost, telling held back, old and new nodes mixed (--old <app folder> runs an older release's own code)
sudo node scripts/pftest.js    # macOS only: the VPN helper's firewall on a real Mac (blocks its internet for some seconds)
node scripts/browsertest.js   # Firefox profiles and the VPN-only way out (UMBRA_FIREFOX=... for a real Firefox)
node scripts/startuptest.js   # always on: nothing gets out between opening and the VPN
node scripts/countrytest.js   # the chosen country, and a webhost that lies about its own
node scripts/resttest.js      # one node sends a wallet its blocks, none while it rests
node scripts/streamtest.js    # routes of their own for browser profiles and single programs
node scripts/hiddentest.js    # a second wallet behind another passphrase
node scripts/veiltest.js    # this app's DNS, trackers, names through two webhosts, webhosts' short-lived keys, padding, sessions that stand in for the VPN, who signs for webhosts' pay
node scripts/privacytest.js   # what other nodes learn of a wallet: fresh keys on links, who shows a wallet address, spread and mixed lookups, receipts, decoy visits
node scripts/ratetest.js      # the constant bandwidth limit (--rate-limit): the limiter by itself, and a limited webhost under a customer's flood
node scripts/interoptest.js   # native and noble crypto agree (needs npm install)
UMBRA_TEST_CRYPTO=1 node scripts/selftest.js   # fast stand-in crypto while developing
```

* **Load and profile:** `node tools/loadtest.js --help` covers the options (`--validators`, `--rate`, `--batch`, `--block-mb`, `--profile`). `--profile` writes a CPU profile of a validator.
* **Type checking:** files that start with `// @ts-check` are checked by the TypeScript compiler (`npx tsc -p tsconfig.json`, in CI). Add the line to a file once its JSDoc types are right; 32 modules have it so far (all of `src/zk` among them), `chain.js` and `engine.js` not yet.
* **Formatting:** Prettier with `.prettierrc.json` (120 columns, single quotes). Run `npx prettier --write "src/**/*.js" "scripts/**/*.js" "tools/**/*.js"`.
* **Conventions:**
  * Every rule a block must follow lives in `chain.js`.
  * Anything changing what a valid block is counts as a consensus change. Put it behind a new feature in `upgrades.js` (a new bit, never a reused one) so it switches on by signalling, and note it in LAUNCH.md.
  * New wire features go behind a handshake capability (`CAPS` in `p2p/node.js`), so old and new nodes keep working together.

## What this build is and isn't

* **Real and tested:**
  * the ledger, consensus (validators take turns proposing in proportion to stake), P2P network, sync, storage and pruning;
  * light wallets;
  * downtime and double-sign penalties;
  * the system-wide VPN on Linux and macOS;
  * Apache2 webhosts with link shaping;
  * cover traffic;
  * the public API;
  * network upgrades, shared accounts, recovery phrases, receive addresses and private notes;
  * state sync from a checkpoint and body pruning.
* **Real, tested, and experimental:**
  * private payments: sender, recipient and amount hidden behind a zero-knowledge proof built from SHA-3 only. They work in the app as a full node, in the app as a light wallet, and in the command-line wallet; a payment spends up to eight notes at once and combines more by itself, and one that needs a single note, or only moves coins in, carries a proof two thirds or a third as long. A block has room for 32 two-note payments beside its ordinary ones (8 a second; 12 a second of one-note payments, up to 32 of coins moved in), and a node keeps their proofs (96% of their size) for its newest 1,000 to 2,000 blocks only. The design follows published work (VOLE-in-the-head, QuickSilver), but the implementation is new and unaudited, so the feature is off unless a network's genesis or its validators switch it on. See [PRIVACY-DESIGN.md](PRIVACY-DESIGN.md).
* **Still before mainnet:**
  * the Windows VPN helper;
  * an independent security audit (start from [AUDIT.md](AUDIT.md));
  * code-signing certificates and the release key (see "Signed installers and releases" in LAUNCH.md);
  * load measurements on separate machines (`tools/loadtest.js --remote`);
  * the items marked "you" in [MAINNET.md](MAINNET.md).

**Safety scope.**

* Nodes only dial peers that joined the overlay network; nothing scans the internet.
* Decoy visits only go to sites on the on-chain registry and on the list that comes with the app (`src/network/browsing.js`), at most 12 an hour per site from one node.
