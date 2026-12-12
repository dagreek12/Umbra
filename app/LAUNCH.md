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

**About 220 transactions per second** at the default 4-second blocks, up from about 97.

What sets the limit, in order:

1. **Block space.** A block holds up to 4 MB and 2,000 transactions. A transfer is about 4.7 KB: the 3,309-byte ML-DSA-65 signature in base64, and no public key once the chain knows the sender's key. A wallet's very first transaction carries its key and is about 7.3 KB. 4 MB ÷ 4.7 KB ≈ 890 transfers a block ≈ 223 a second.
2. **Signature checks.** Each transaction's signature is checked once per node (it used to be about 6 times). Gossiped transactions are checked on worker threads, one per spare CPU core (`--verify-threads <n>`, default cores − 1). The JavaScript ML-DSA-65 library verifies roughly 370 signatures a second per core on a fast laptop, less on a typical VPS core. A 2-core VPS is roughly at the block-space limit; use 4 cores for headroom.
3. **Everything else** is now about 0.4 ms per transaction at 50,000 accounts and 0.8 ms at 200,000, measured with `bench.js`. It used to be about 44 ms at 50,000 accounts. Most of that was copying the whole state for every transaction and rehashing every account each block.
4. **Bandwidth.** Transaction gossip at full load is about 1 MB/s per peer link. Proposals and committed blocks now travel as lists of transaction IDs, about 60 KB instead of up to 4 MB, re-sent every 2 seconds. Peers fetch only the transactions they're missing.

Changes that affect consensus (all validators must run the same version):
- New transaction format (`"v": 2`): base64, key only on first use. Old hex transactions are still accepted, so existing blocks replay.
- Up to 2,000 transactions per block (was 500).
- New networks use an incremental state tree (`"stateTree": 2` in genesis params, added automatically by `make-genesis`). It splits accounts into 65,536 buckets, so a block only rehashes what it changed. Proofs keep the same format. A genesis without this setting, such as an existing testnet, keeps the old tree and still works. To switch a testnet to the new tree, make a new genesis.

Upgrading a running testnet: stop all validators, update them all, then start them all. An old node rejects new-format transactions and blocks with more than 500 transactions. Update the CLI wallets and apps at the same time.

Further levers, not on by default: shorter blocks (2 s roughly doubles throughput if validators are close together and have the bandwidth; epoch lengths in blocks would then cover half the time), and a bigger block-size limit.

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
