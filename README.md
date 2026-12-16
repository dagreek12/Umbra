# Umbra

**A privacy network that hides your browsing in a crowd of decoys, on a post-quantum proof-of-stake blockchain.**

[![tests](https://github.com/dagreek12/umbra/actions/workflows/test.yml/badge.svg)](https://github.com/dagreek12/umbra/actions/workflows/test.yml)

Umbra mixes three things:

- **Cover traffic.** Nodes visit ordinary websites from an on-chain list, the way a browser does, so your real visits are one among many.
- **Chance tunnels.** Your node meets webhosts at random. When it does, a VPN tunnel can open through that webhost. The tunnel rides inside an ordinary HTTPS connection to the webhost's real website, behind Apache2. Umbra's own links, and every payment that shows your address, stay outside it: sent through a webhost they would tie your wallet to everything else leaving it.
- **A blockchain that pays for it.** Validators secure the chain and webhosts are paid by the customers they carry. Every signature, key exchange and link uses the NIST post-quantum standards.

```mermaid
flowchart LR
  subgraph device["Your computer"]
    app["Umbra app or CLI wallet<br/>(light client)"]
  end
  sites[("Websites on the<br/>on-chain list")]
  subgraph webhost["Webhost server"]
    apache["Apache2<br/>real website on 443"] --> node1["Umbra node"]
  end
  vals["Validators<br/>BFT proof of stake"]
  net(("Internet"))
  app -. "decoy visits" .-> sites
  app == "HTTPS to the website<br/>(ML-KEM + ML-DSA inside,<br/>padded, with chaff)" ==> apache
  node1 -- "your traffic leaves here<br/>(WireGuard)" --> net
  node1 --- vals
```

To your internet provider, a tunnel is a visit to a website: the same port and the same TLS, with traffic padded to fixed sizes and kept busy with chaff. Decoy visits are real page loads.

The wallet has:

- **a 24-word recovery phrase;**
- **a fresh address for every payer**, with payment requests and QR codes;
- **private notes** on payments that only the recipient can read;
- **an address book;**
- **shared accounts**, which pay out only when, say, 2 of 3 members approve;
- **private payments** (experimental): sender, recipient and amount hidden behind a zero-knowledge proof built from symmetric cryptography alone (SHA-3, and AES for the longer strings since 1.1.0), so nothing in it is broken by a quantum computer. They work in the app, in a light wallet and from the command line, at 13 a second for a payment that spends two notes and up to 39 a second for coins moved in, beside the ordinary payments (a block has separate room for them; 1.1.0's proofs check in about 60% of the time, so the same room holds more). It is new and unaudited, and off unless a network switches it on. [The design, the measurements and the limits](app/PRIVACY-DESIGN.md).

New network rules switch on by validator vote, a day after 80% of stake is ready, so nobody has to update at one agreed moment.

Validators take turns proposing blocks in proportion to their stake, in an order nothing in a block can change. A light wallet that was closed for a while catches up in one step instead of reading every block header since. One closed for longer than its trust window (14 days with the 21-day unstaking wait) asks for a recent block's `height:hash` first, so validators whose coins have left can't lead it onto another chain.

## Performance

These numbers were measured with real post-quantum signatures on the default network settings. Each transaction entered the network the way a wallet sends it. Everything ran on one 2-core test machine (Intel Xeon, 2.1 GHz), load generator included, so the two cores are the limit.

| | Result |
|---|---|
| One validator, wallets signing with ML-DSA-44 | **5,751 transactions/s** |
| One validator, wallets signing with ML-DSA-65 (default) | **4,724 transactions/s** (best block 5,375/s) |
| Batch payments, 100 recipients each | **12,500 payments/s** |
| CPU per transaction per validator | **0.22 ms** (ML-DSA-44), **0.29 ms** (ML-DSA-65); was 1.32 ms |
| Bytes each validator receives per payment | 2,559 (ML-DSA-44), 3,464 (ML-DSA-65), **107** in a batch |
| Private payments (experimental), one validator | **8 a second** beside the ordinary ones when each spends two notes: 32 in every block, blocks on time. 0.09 s of validator CPU and 150 KB each (4 KB once the block is old and its proofs are removed); 20 a second with room for 96 a block and two cores checking proofs |
| The same, payments that one note covers | **12.7 a second**: 51 in every block. 0.056 s and 99 KB each |
| The same, coins moved in from public balances | **21.5 a second** on these two cores (the block's room allows 32). 0.026 s and 48 KB each |

Where the time goes per transaction: about 110 µs (ML-DSA-44) or 170 µs (ML-DSA-65) to check its signature, done on OpenSSL's own thread pool across every core, and about 100 µs on the main thread for networking, mempool, block building and storage. A validator with 4 cores has room for 5,000+ transactions a second with either signature set, though that hasn't been measured. Bandwidth (13 to 17 MB/s each way at 5,000/s) and the block size, a genesis setting (default 25,000 payments and 80 MB per 4-second block), set the rest.

Wallets choose their signature set when they are created. ML-DSA-65 (NIST category 3) is the default; ML-DSA-44 (category 2) makes every transaction 27% smaller and quicker to check.

Reproduce:

```bash
cd app
node tools/loadtest.js --validators 1 --senders 2500 --per 40 --rate 6200 --sig ml-dsa-44 --verbose
node tools/loadtest.js --validators 1 --senders 2500 --per 40 --rate 5200 --verbose
node tools/loadtest.js --validators 1 --senders 1000 --per 6 --batch 100 --rate 500 --block-mb 96 --block-txs 50000
```

How it got there is described in [app/README.md](app/README.md#performance-design).

## Quick start

Umbra needs Node.js 22 or newer. Use **Node.js 24** for validators and webhosts: its OpenSSL 3.5 has ML-DSA and ML-KEM built in, about 15 times faster than the JavaScript fallback.

```bash
cd app
npm install
npm start                 # the desktop app (a local preview network until you join a real one)
node scripts/wallet.js    # command-line wallet: balance, send, send-many, stake, vpn on, ...
node scripts/node.js      # headless validator or webhost (see app/LAUNCH.md)
```

On Linux the desktop app also needs, once: `sudo chown root:root node_modules/electron/dist/chrome-sandbox && sudo chmod 4755 node_modules/electron/dist/chrome-sandbox`.

## Run a validator or a webhost

[app/LAUNCH.md](app/LAUNCH.md) walks through servers, keys, the genesis ceremony, Apache2 webhosts, the system-wide VPN and the public API. [app/MAINNET.md](app/MAINNET.md) is the mainnet checklist. The flags you'll reach for most:

| Flag | What it does |
|---|---|
| `--verify-threads <n>` | Worker threads that check signatures (default: cores − 1) |
| `--cover off\|low\|medium\|high\|spam` | This node's cover traffic. `spam` is for webhosts adding a lot: about 1,800 decoy visits an hour, plus four times the random contacts and chaff. |
| `--keep-signatures <n>` | Keep transaction signatures for the newest n blocks (default 2,000); older blocks keep their commits |
| `--archive` | Never remove signatures (for explorers and audits) |
| `--ws-listen`, `--ws-path`, `--public-url` | The disguised HTTPS entrance behind Apache2 (`deploy/apache/setup-apache-webhost.sh` prints these) |
| `--vpn-server <udp port>` | Offer the system-wide VPN as a webhost |
| `--region <CC>` | Country shown on the website's traffic map |

## Security

| Purpose | Algorithm |
|---|---|
| Transaction, block, vote and handshake signatures | ML-DSA-65 (FIPS 204) |
| Key exchange for peer links and tunnels | ML-KEM-768 (FIPS 203) |
| Outer HTTPS layer (client side, and Apache2 where its OpenSSL allows) | X25519MLKEM768 hybrid |
| Link and tunnel encryption | AES-256-GCM with per-direction counters |
| Hashes, addresses, Merkle and state roots | SHA3-256 |
| Keystores | scrypt + AES-256-GCM |
| Private payments (experimental) | A zero-knowledge proof from SHAKE128/256 only (VOLE-in-the-head with a QuickSilver check, FAEST-128f parameters); notes and nullifiers are SHA3-256; new notes travel under ML-KEM-768 and AES-256-GCM |

Consensus is Tendermint-style BFT: a block is final once validators holding more than two thirds of the stake have signed it. Each block's commit is checked before any of its transactions run. Old blocks may drop their transactions' signatures and are then accepted on the strength of that commit. Every signature that decides validity uses OpenSSL's ML-DSA, not a homemade implementation. The one piece of cryptography implemented in this repository is the proof system for private payments ([`app/src/zk`](app/src/zk)): it follows published constructions, is unaudited, works at the 128-bit level, and stays off unless a network switches it on.

What Umbra does not hide: that you run Umbra, your total traffic volume and timing, DNS lookups made outside the tunnel, and anything you reveal by signing in to a site. A Node.js TLS hello also can't match a browser's byte for byte. Have the protocol independently audited before anyone holds real value on it.

## Repository layout

| Folder | What it is |
|---|---|
| [`app/`](app) | All the code: chain, consensus, P2P network, storage, light client, VPN, the Electron app, the headless node, the CLI wallet, deploy files, tests and tools. [Code guide](app/README.md). |
| [`editions/customer/`](editions/customer) | The few files that turn `app/` into the customer desktop app. |
| [`editions/wallet-cli/`](editions/wallet-cli) | The few files that make the standalone command-line wallet. |
| [`scripts/build.sh`](scripts/build.sh) | Assembles the three download packages and their zips. |

## Tests

```bash
cd app
node scripts/selftest.js      # 25 checks: chain, storage, pruning, batch payments, state layers, wallet, both signature sets
node scripts/featuretest.js   # 27 checks: the public API behind a proxy, who is a validator, how long a light wallet trusts what it knows, upgrades, unstaked coins waiting 21 days and the penalty that still reaches them, an account's key in a leaf of its own, the webhost pay ledger in leaves of its own (both rules side by side), fees by size, a webhost's receipts, snapshots in two files, public keys kept on disk, a claim's two encodings, whose turn it is to propose, nothing extra in blocks, a light wallet catching up in one step, shared accounts, webhost pay, notes, recovery phrase, requests, QR, absence proofs, state sync, releases
node scripts/zktest.js        # 34 checks: the zero-knowledge proof system from the field up (JavaScript and WebAssembly) in both forms, every size of private payment with its forgeries, private payments on the chain, in the wallet and in a light wallet
node scripts/nettest.js       # 29 checks: a light wallet and a full node that need a checkpoint, 4 validators taking turns, sync, a light wallet that stakes and unstakes, a broken copy of a payment sent ahead of it, private payments (full nodes, a light wallet, the command-line wallet, a node that catches up, another that catches up from a node without old proofs), receive addresses and shared accounts, link shaping, VPN relay, slashing, API
node scripts/vpntest.js       # 13 checks: CLI wallet VPN through Apache2-style HTTPS webhosts, root helper, webhost firewall, and that Umbra's own links and public payments stay outside the tunnel
node scripts/traffictest.js   # traffic and cover reports behind the website
node tools/fuzz.js --seconds 60   # mutated input against every decoder, the transaction rules and the wallet parsers; the state tree (every size a genesis may set), the unstaking lists and the webhost pay ledger against plainer second implementations
node tools/zk-bench.js            # how long a proof takes to make and check, both forms, every size
node tools/upgrade-from-062.js    # with the 0.6.2 code beside it (the first lines of the file say how): a 0.6.2 node's data folder taken over and given back, a 0.6.2 node starting from this release's checkpoint, a network of one validator of each release
```

For outside reviewers, [app/AUDIT.md](app/AUDIT.md) sets out the scope, threat model and invariants.

`UMBRA_TEST_CRYPTO=1` swaps in fast stand-in crypto while developing. CI runs every suite with the real post-quantum crypto on Node 22 and 24 on each push. The code is formatted with Prettier (`app/.prettierrc.json`).

## Build the downloads and release

```bash
bash scripts/build.sh                      # dist/downloads/: umbra-app.zip, umbra-wallet.zip, umbra-node.zip, SHA256SUMS.txt
git tag v0.1.0 && git push origin v0.1.0   # GitHub builds macOS, Windows and Linux installers
```

The installers are unsigned until you add code-signing certificates. Before the first release, replace `CHANGE-ME@example.com` in `editions/customer/package.json`.

## Never commit

Keystores, passphrase files, node keys and chain data are ignored by `.gitignore`. Keep it that way: a keystore in a public repository can be attacked offline, and the mainnet founder key belongs on an offline computer.
