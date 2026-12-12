# Launching the Umbra testnet

This is the runbook for going from the devnet on your laptop to a public test network of independent computers. Once the testnet has run for a while and been audited, follow **MAINNET.md** to start the main network.

## What the software does

| Area | What's built |
|---|---|
| Peer-to-peer networking | TCP links with a post-quantum handshake: ephemeral ML-KEM-768, ML-DSA-65 node identities, then AES-256-GCM frames. Also gossip, peer exchange, rate limits, and nodes behind home routers. |
| Consensus and finality | Byzantine-fault-tolerant consensus (the Tendermint algorithm), weighted by stake. A block is final once validators with more than 2/3 of the stake sign it. If less than 2/3 is online, the chain halts rather than forks. |
| Block database | An append-only block log with an index, crash repair, and a state snapshot every 200 blocks, so a restart replays only the recent blocks. |
| Light wallets | Customer apps keep only verified headers, a few hundred KB. Each header is checked against its validator signatures. Balances, stakes and webhosts are read with Merkle proofs against the state root. |
| Downtime penalties | A validator that signs fewer than 50% of the blocks in a 100-block window loses 0.1% of its stake and is jailed for 600 blocks. It can then send an unjail transaction. All of these rules are adjustable in the genesis. |
| Double-sign slashing | Signing two conflicting votes costs 5% of stake, and the validator is removed. |
| System-wide VPN | **Linux and macOS:**<br>• When a chance tunnel opens, all of the computer's traffic goes through that webhost over WireGuard.<br>• WireGuard's pre-shared key comes from the tunnel's ML-KEM secret.<br>• An optional kill switch blocks the internet between tunnels.<br>• A small root helper, installed once with the admin password, does the switching.<br>• Webhost servers run the WireGuard and NAT side.<br><br>**Windows:** not yet. |
| Public API and explorer | A read-only HTTP API on any node. The website shows live height, block time, stake, reserve, webhosts, latest blocks and validators. |
| Reward split | Each block's 2 UMB is split, 60% to the validator who made it and 40% to a webhost pool. Every hour the pool is paid to webhosts by signed customer receipts. Each customer wallet holding 100+ UMB counts once, split across the webhosts it used. Webhost nodes submit receipts automatically. |
| Founder vesting | Part of the founder allocation can be locked in the genesis, unlocking linearly over time. |
| Launch tools | `keygen.js`, `make-genesis.js`, `verify-genesis.js`, the headless `node.js`, systemd units, a Dockerfile, a Caddyfile, and the VPN helper installers. |

The tests are `npm test` (17 checks) and `npm run test:network` (16 checks). The network test starts real nodes on localhost and covers:
* consensus,
* one validator down,
* half the validators down, where the chain must halt,
* recovery,
* light-wallet sync and proofs,
* the faucet,
* the WireGuard VPN handshake, with both ends deriving the same pre-shared key,
* the kill switch,
* a webhost being paid from the pool for a real customer receipt,
* the public API,
* slashing,
* a wrong-genesis node being refused,
* a forged commit being rejected.

The VPN tests check every WireGuard command and config the helper and server produce. Bringing up a real WireGuard interface needs real machines, which is step 7 below.

---

## 1. Get the seed servers

Rent 3–4 small Linux servers (1 vCPU, 1–2 GB RAM, Ubuntu 24.04), using at least two providers. On each one:
* Install Node 22.
* Install WireGuard and iptables: `sudo apt install wireguard-tools iptables`.
* Open TCP 7447, for the network.
* Open UDP 51820, for VPN clients.
* Give it a DNS name, such as `seed1.yourdomain.org`.

## 2. Make the keys

Each operator runs this on their own machine. The founder uses an offline machine:

```bash
node scripts/keygen.js --out keys/<name>
```

Each operator keeps `founder.keystore.json` secret and sends only `public.json`. For a first testnet you can generate one key per seed server yourself.

## 3. Build and check the genesis

1. Copy `launch-kit/testnet/ceremony.testnet.json` to `ceremony.json` and fill it in.
2. Build and check it:

```bash
node scripts/make-genesis.js --config ceremony.json --out genesis.json
node scripts/verify-genesis.js genesis.json
```

3. Send `genesis.json` to every operator. Each operator runs `verify-genesis.js genesis.json --expect <hash>`.

## 4. Start the seeds

On each server:
1. Copy the `founder-app` folder to `/opt/umbra`, then run `npm install --omit=dev`.
2. Put `genesis.json` in `/etc/umbra/`.
3. Put that server's own keystore in `/var/lib/umbra/`.
4. Pick a unit file:
   * `deploy/umbra-webhost.service` for webhosts. It offers the system VPN and runs as root, because WireGuard and NAT need it.
   * `deploy/umbra-node.service` for plain validators.
5. Follow the instructions at the top of the unit file, and set `--seeds` to the other servers.

Then start it:

```bash
sudo systemctl enable --now umbra-webhost     # or umbra-node
journalctl -u umbra-webhost -f
```

Expect to see, in this order:
1. "Connected to peer … post-quantum handshake ok"
2. "System VPN server up on UDP 51820"
3. "Block #1 …"

Blocks are made while validators with more than 2/3 of the stake are online. With 4 equal validators, 3 must be up.

**Faucet:** on one seed, add `--faucet 1000` to give out test coins. Then send that seed's wallet a supply of coins from the founder wallet.

**Public API:** on one seed, add `--api-port 8080 --api-host 127.0.0.1`, then put `deploy/Caddyfile` in front of it for HTTPS. Set the website's `API_URL` to that address.

## 4b. Hide webhosts behind Apache2 (recommended)

Each webhost can look like an ordinary website. Apache2 serves a real site over HTTPS on port 443 and passes only WebSocket requests on a secret path to the Umbra node. Everything else on the server, including someone visiting the secret path in a browser, gets the site's normal pages or a normal 404. VPN traffic rides inside that same HTTPS connection, so the server needs no other open ports for customers.

You need a domain whose DNS A record points at the server. Then, on the server:

```bash
cd ~/Umbra/founder-app
sudo bash deploy/apache/setup-apache-webhost.sh host1.example.com you@example.com
```

The script installs Apache2 and a free Let's Encrypt certificate, writes the site, and prints two things:

1. Flags to add to this server's node, for example
   `--ws-listen 127.0.0.1:7443 --ws-path /assets/3f9c... --public-url wss://host1.example.com/assets/3f9c...`
   (in `deploy/umbra-webhost.service` they are already in the `ExecStart` line; replace the placeholders).
2. A seed for `network.json`: `"seeds": ["wss://host1.example.com/assets/3f9c..."]`. Wallets and apps accept `wss://` seeds alongside plain `host:port` ones.

Replace `/var/www/<domain>/index.html` with real content: a site that has nothing on it looks less like a real site.

3. Register the webhost from the node's wallet folder so wallets can use it as a VPN (it needs 100,000 UMB staked):
   `./umbra-wallet register-webhost wss://host1.example.com/assets/3f9c... --vpn-port 51820 --data <node data folder>`
   The address becomes public on the chain, so wallets find it, but so can a prober. To keep the secret path private, register `host1.example.com:443` instead and share the `wss://` address only through `network.json` or `vpn on --via`.

Command-line wallets use these webhosts automatically. `umbra-wallet webhosts` lists them, and `umbra-wallet vpn on --via wss://...` picks one. See the wallet's README.

After that you can close UDP 51820 in the firewall: the WireGuard packets are carried inside the encrypted link. The tunnel's AllowedIPs exclude the webhost's own address, so the link itself never loops back into the tunnel.

What this does and doesn't hide:
- Your provider sees HTTPS to a website with a valid certificate, on port 443, and Apache's own responses to any probe.
- Someone who knows the secret path can connect and find the Umbra handshake behind it. Keep the path in `network.json` files rather than on public pages.
- Node's TLS handshake doesn't look exactly like a browser's, so a provider who fingerprints TLS clients could tell it apart from Chrome.
- Volume and timing are visible: a long, busy HTTPS session to one small website stands out over time. Decoy traffic (next section) and many webhosts help.

## Decoy traffic and what your provider sees

The app's Mesh page has a "What your ISP can see" panel, and the website has the same calculator. The model is:

- Decoys needed per hour = real page visits seen × target ÷ (1 − target)
- Data = decoys × the median page size, 2.36 MB on mobile (HTTP Archive, July 2025)

At 30 pages an hour with nothing tunnelled, keeping 90% of visible visits as decoys takes about 270 decoy visits an hour: about 0.67 GB an hour, or 5.3 GB over an 8-hour day. Reaching 99% takes about 2,970 an hour (about 7 GB an hour), which is why the better route to full hiding is the system VPN with the kill switch: real visits then don't appear as site visits at all, for about 11% tunnel overhead. The decoy intensity setting runs about 30, 120 or 360 visits an hour; each visit fetches the page and its images, scripts and styles, like a browser does.

## Traffic map on the website

Each validator and webhost sends a signed traffic summary once a minute: bytes sent and received, VPN tunnel bytes, and bytes per peer country. Wallets never report. Add `--region <country code>` to a node's flags to place it on the map (optional). The website's API node serves the totals at `/api/traffic`. See the website's README.

## Throughput

Measured with `tools/loadtest.js`, using real ML-DSA-65 and ML-KEM-768 with each transfer entering the network at one node, as a wallet's would. Everything ran on one 2-core test machine, load generator included.

| | Before the rework | Now |
|---|---|---|
| One validator, full blocks (steady state) | 141 | **1,238 transfers/s** |
| One validator, 30,000 transfers start to finish | — | **1,071 transfers/s** |
| Four validators sharing the 2 cores | 141 | **598 transfers/s** (CPU-bound on the test machine) |
| CPU per transfer per validator | 1.32 ms | **0.59–0.74 ms** |
| Bytes each validator receives per transfer | 18,818 | **~4,900–5,700** |
| Block limit | 4 MB, 2,000 transactions | **16 MB, 10,000 transactions** |

The four-validator number is limited by the test machine: four validators at 0.74 ms per transfer plus the load generator need about 2.8 cores, and there were 2. On real servers each validator has its own CPU, and 0.74 ms per transfer is about 1,350 transfers/s per core. Above that the block size sets the limit: a full block is 4,954 transfers every 4 seconds, about **1,240/s**. To go higher, all validators can agree on shorter blocks (`--block-ms 2000`), at the cost of more bandwidth.

What changed:
- **Native post-quantum crypto.** On Node.js 24 or newer, ML-DSA and ML-KEM come from OpenSSL 3.5 built into Node, which uses the CPU's vector instructions: about 178 µs to verify a signature, roughly 15× faster than the JavaScript library. Signature checks run on worker threads across all cores (`--verify-threads`). The JavaScript library is still used where native isn't available (the desktop app) and for keys made before this change. Both make and accept the same keys and signatures. **Run servers on Node.js 24.**
- **Announce-then-fetch relay.** Nodes announce transaction IDs and peers fetch only what they lack, so each node downloads each transaction about once instead of once per peer. Older nodes keep getting floods, so old and new nodes work together.
- **Binary transactions between nodes.** About 28% smaller than JSON, and the block limit is counted in this size. Transactions on the chain are unchanged; this is only how they travel.
- **Wallets no longer receive every transaction.** Light wallets announce themselves and get blocks only.
- **Less repeated work.** Each transaction's ID and signature result are worked out once and reused, and a pattern check that cost a quarter of a node's CPU was redundant and is gone.
- **Consensus fixes.** A validator could re-propose an already-decided block and then wait with no timeout. A single-validator network stalled at block 1, and larger networks lost rounds. Blocks are now also paced from the previous block's time, so a busy validator still makes one every 4 seconds instead of 4 seconds plus processing time.
- **Per-peer message limit raised** from 20,000 to 60,000 per 10 seconds, so a gateway can pass on several thousand wallet transactions a second.

### Signatures removed from old blocks

An ML-DSA signature is 95% of a transfer: 4,634 bytes with it, 213 without. At 1,000 transfers/s that is 400 GB a day with signatures and 18 GB without.

Once a block is final, its transactions' signatures aren't needed to trust it. More than 2/3 of stake signed the block's commit after checking every signature, and a transaction's ID doesn't include its signature, so changing anything in it still breaks the block. So each node keeps signatures only for the newest blocks and removes them from older ones in the background:

- `--keep-signatures <n>`: keep them for the newest n blocks (default 10,000, about 11 hours; minimum 1,000).
- `--archive`: never remove them. Run one or two archive nodes for explorers and audits.

Blocks are stored in segments of 1,000 (`db/blocks/`). A whole segment is rewritten without signatures into a temporary file, then swapped in, so a crash at any point leaves either the old segment or the finished new one. Existing databases (`blocks.log`) are converted to segments the first time the new version opens them; this is crash-safe too. Pruned blocks are accepted, from your own disk or from peers, only when their commit verifies first, and never as new proposals. The app shows how far signatures have been removed, and the website's explorer says so on old transactions.

Upgrading: the larger block limit is a consensus rule, and so is accepting old blocks without signatures. Upgrade every validator before blocks get anywhere near the old limit of 2,000 transactions; validators still on the old version would reject bigger blocks and couldn't sync from pruned peers. Wallets and apps keep working with either.

## 5. Point the apps at the testnet

In `customer-app/`:
1. Copy `launch-kit/testnet/network.testnet.json` to `network.json`. It has `"light": true`, so customers run light wallets. Fill in your seed hostnames.
2. Put `genesis.json` next to it.
3. Push a version tag. GitHub builds the installers.

Customers can then:
* create a wallet,
* press **Request test UMB**,
* stake or run a webhost,
* turn on the **System-wide VPN** on the Mesh page.

The first time they turn on the VPN, the app asks for the admin password to install the helper. It needs WireGuard tools: `sudo apt install wireguard-tools` on Linux, `brew install wireguard-tools` on macOS. On Linux, the VPN helper needs Umbra installed from the `.deb`, not the AppImage.

To run your founder wallet in the app:
1. Start the founder app once with a `network.json`, then close it.
2. Copy your keystore into the folder named on its first screen.
3. Reopen the app and unlock with your passphrase.

## 6. Run it for 2–3 months

* Invite outside validators.
* Publish a bug bounty.
* Practise restarts, adding a validator with a `stake` transaction, jailing and unjailing, and a coordinated upgrade.

## 7. Test the VPN on real machines

On a Linux or macOS laptop:
1. Install the `.deb` or `.dmg`.
2. Turn on the system VPN.
3. Wait for "All traffic is going through peer-…".
4. Check that https://ifconfig.me shows the webhost's IP address.
5. Turn on the kill switch and check that the internet stops between tunnels.

## 8. Audit, then mainnet

Hire an independent blockchain security firm, such as Trail of Bits, Least Authority, NCC Group or Zellic, to review:
* `src/consensus`
* `src/p2p`
* `src/core/chain.js`
* `src/light`
* `src/vpn`
* `scripts/vpn-helper.js`

Fix the findings, run the testnet again, then follow **MAINNET.md**.
