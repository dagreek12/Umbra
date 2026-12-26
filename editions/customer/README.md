# Umbra (customer app)

This is the app your users download. It differs from your founder app in three ways:

| | Founder app | Customer app (this folder) |
|---|---|---|
| Wallet | Your 100,000,000 UMB founder allocation | A new personal wallet for each user |
| Network | Your devnet (`umbra-devnet-1`) | A preview network on the user's own computer (`umbra-preview-1`) |
| Coins | Real allocation | 150,000 **test UMB** from a preview faucet, so users can try staking (100k) and running a webhost |

The only file that makes this the customer app is `edition.json` (`{"edition": "customer"}`). Everything else is the same code as the founder app. The customer app keeps its data in a separate folder (`umbra-wallet`), so both apps can be installed on the same computer without clashing.

**Why a preview network?** It lets anyone try everything before your public network is up: staking, running a webhost and real post-quantum tunnels, all on their own computer with test coins and nothing to set up. The founder allocation on each preview network belongs to a throwaway local faucet key, so your real 100M is never involved. Ship `network.json` (below) and the same app joins your real network instead.

## Switching customers to the real network

Without network files, the app runs the preview network described above. Once your testnet is running (see [LAUNCH.md](LAUNCH.md)):

1. Put two files in this folder:
   * `genesis.json`: from the genesis ceremony.
   * `network.json`: copy `deploy/testnet/network.testnet.json` (or `deploy/mainnet/network.mainnet.json` at launch) and put in your seed servers. It runs the app as a **light wallet** (`"light": true`), which stores only verified headers.
2. Rebuild the installers with `npm run dist`, or push a new version tag so GitHub builds them.

The new installers:
* create a wallet,
* connect to your seed servers,
* check every header's validator signatures and the wallet balance by Merkle proof.

On the testnet, customers press **Request test UMB** to get coins.

On Windows, macOS and Linux (.deb), the Mesh page has the **System-wide VPN** switch. The first time it's turned on, it installs a small helper with the administrator password, which needs WireGuard tools (on Windows: WireGuard for Windows, from wireguard.com/install).

On Linux the helper also keeps a firewall next to the tunnel (it needs `nftables`: `sudo apt install nftables`). With it the kill switch blocks the internet from the moment it is turned on, DNS stays inside the tunnel, and a network cannot route your traffic around the VPN. If the app says the helper is from before the firewall, press **Update VPN helper**. **Check for leaks**, under the switch, shows where DNS goes, whether IPv6 gets out and which address websites see: run it once with the VPN off and once with it on.

The links to webhosts that look like visits to a website are made by the browser engine inside the app, so they also look like a browser's to a network that inspects them.

**Security > Backup** saves the wallet as one file: the sealed keys, your receive addresses, labels and contacts. It opens only with your passphrase. Keep a copy somewhere that is not this computer; "Restore from a backup…" (also on the first screen) brings it back.

Existing preview wallets aren't affected. Network data is kept in its own folder.

## Signature choice

When the app creates a wallet, the user can tick **Smaller, faster signatures (ML-DSA-44)**. Their transactions are then 27% smaller and quicker for the network to check, at NIST security category 2 instead of 3. Left unticked, the wallet uses ML-DSA-65. The choice is fixed for that wallet. ML-DSA-44 wallets need validators on version 0.5.0 or later; recovery phrases, receive addresses, notes and shared accounts need 0.6.0.

## Private payments (experimental)

On the preview network the Wallet page has **Private payments**: make coins private, pay a private address (`uz1…`) so that the ledger shows no sender, recipient or amount, and make coins public again. Each one carries a zero-knowledge proof built from SHA-3 only. Making it takes the app about a second or less and costs 0.1 UMB (0.175 or 0.325 UMB when it spends more than two, or more than four, of the wallet's notes at once).

Two things to know before offering it on a real network:

* It is **experimental**. The design follows published cryptography, but this implementation has had no outside audit, so a network has it only if its genesis or its validators switch it on (see "Private payments" in [LAUNCH.md](LAUNCH.md) and [PRIVACY-DESIGN.md](PRIVACY-DESIGN.md)).
* From 1.7.0 a payment between private notes **leaves the app through a chance tunnel and is passed on by three webhosts**, so that no node sees both the customer's wallet and the payment (before, the nodes the app was linked to saw the wallet hand it over). It needs nothing from the customer; the Wallet page says whether a route can be had and how each payment left. It needs at least two of your webhosts on 1.7.0, registered at different hosts, and it protects customers from each webhost only as far as the webhosts are run by different people: an operator who runs all of them can still match a wallet to a payment by time. The second webhost holds each payment for a random time, 15 seconds on average, so a private payment takes that much longer to reach a block than it did. The customer can choose how payments leave under Wallet > Private payments: by the route when there is one (the default), by the route only, **quiet** (a payment waits, 20 minutes on average, and leaves in the place of one of the cells the app sends anyway, so that what the app sends is the same whether the customer pays or not), or the old way. The choice is kept with the wallet; `"privateRoute"` in `network.json` sets what a new wallet starts with (`"prefer"`, `"require"`, `"quiet"`, `"off"`). See "Private payments leave through chance tunnels" in [LAUNCH.md](LAUNCH.md) and section 9 of [PRIVACY-DESIGN.md](PRIVACY-DESIGN.md).
* It works in a **light wallet** (`"light": true` in `network.json`, the usual customer setup) as well as in a full node. A light wallet reads the record of every private payment made since it began from your nodes, about 3 KB each, and checks each against the state the validators signed, so a node can keep it waiting but can't mislead it. For that, keep at least one of your nodes with every block (started from genesis, without `--prune-bodies`): a customer who restores a wallet from its 24 words needs the old records to find old notes.

## Cover traffic

The Mesh page's **Live cover** switch makes the app load real decoy websites in the background, so a user's own browsing blends in. The intensity runs from **Low** (about 30 visits an hour) through Medium and High to **Spam** (about 1,800 an hour, meant for webhosts, which also meet more random contacts and send more decoy messages on their links). The website's cover meter shows how much of the network's traffic is cover and whether the network as a whole is covered.

## Command-line wallet

Users without a desktop, such as on servers or over SSH, can use the wallet from a terminal inside this folder:

```bash
node scripts/wallet.js create              # new wallet
node scripts/wallet.js balance
node scripts/wallet.js faucet              # test networks only
node scripts/wallet.js send umb1… 25
node scripts/wallet.js send-many payroll.csv  # 2-500 "address,amount" lines, one transaction
node scripts/wallet.js stake 100000
node scripts/wallet.js vpn on --kill-switch   # system VPN until Ctrl+C (helper installed)
node scripts/wallet.js vpn check              # look for leaks: DNS, IPv6, the address websites see
node scripts/wallet.js backup ~/usb           # the wallet as one file (asks for the passphrase)
```

It reads `network.json` from the current folder and shares the app's wallet folder. Add `--json` for output scripts can read, or `--data <folder>` to use another wallet.

## Webhost pay

Customers sign a receipt automatically each time a tunnel closes. Webhosts are paid from the webhost pool (40% of every block reward) by those receipts. Customer wallets need at least 100 UMB for their receipts to count, a rule set in the genesis.

## Run it from source

```bash
npm install
npm test     # 25 checks, including the customer edition
npm start
```

**Linux sandbox error:** if `npm start` stops with "chrome-sandbox … owned by root and has mode 4755", run:

```bash
sudo chown root:root node_modules/electron/dist/chrome-sandbox
sudo chmod 4755 node_modules/electron/dist/chrome-sandbox
```

The `.deb` installer sets this up by itself, so your users won't see this error.

## Build the installers

The website's download buttons point at these exact file names:

| Platform | File | Build where |
|---|---|---|
| macOS (Apple silicon + Intel) | `Umbra.dmg` | a Mac: `npm run dist:mac` |
| Windows | `Umbra-Setup.exe` | Windows: `npm run dist:win` |
| Linux (Ubuntu/Debian) | `Umbra.deb` | Linux: `npm run dist:linux` |
| Linux (other) | `Umbra.AppImage` | built with the `.deb` |

The installers appear in `dist/`. Each platform has to be built on that platform, so for macOS you need a Mac.

### Easiest: let GitHub build all three

1. Before you set this up, edit `package.json`:
   * Set `repository` to your repository's address.
   * Replace `CHANGE-ME@example.com` with your email in both `author` and `linux.maintainer`.
   * Replace the `homepage` placeholder with your website's address.
2. Create a GitHub repository and push this folder to it.
3. Push a version tag:
   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```
4. GitHub's machines then:
   * run the tests,
   * build `Umbra.dmg`, `Umbra-Setup.exe`, `Umbra.deb` and `Umbra.AppImage`,
   * attach them to a release.

Once that's done, each file is always at
`https://github.com/OWNER/umbra-app/releases/latest/download/<file>`.
The README that comes with the website explains how to point the download buttons there.

### Code signing

These installers are unsigned. Users will see warnings when they open them:

* **macOS:** "Apple could not verify…". The user right-clicks the app and chooses **Open**.
* **Windows:** SmartScreen shows "Windows protected your PC". The user clicks **More info**, then **Run anyway**.

To remove the warnings, buy a code-signing certificate: an Apple Developer ID ($99 a year) and a Windows code-signing certificate. Then add them as GitHub secrets. electron-builder picks them up automatically.

## Project layout

Same as the founder app. See the code comments in `src/` for the chain, wallet, mesh and crypto.
