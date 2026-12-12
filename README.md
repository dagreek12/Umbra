# Umbra

A privacy network that hides browsing in decoy traffic and opens VPN tunnels only when nodes meet by chance. It is a proof-of-stake blockchain secured with the NIST post-quantum standards ML-DSA-65 and ML-KEM-768.

## What's in this repository

| Folder | What it is |
|---|---|
| `app/` | All the code: chain, consensus, P2P network, light client, VPN, the Electron app, the headless node (`scripts/node.js`), the command-line wallet (`scripts/wallet.js`), deploy files and tests. Also the launch guides `LAUNCH.md` and `MAINNET.md`. |
| `editions/customer/` | The few files that turn `app/` into the customer desktop app. |
| `editions/wallet-cli/` | The few files that make the standalone command-line wallet. |
| `website/` | The website: front page with the live traffic map and explorer, and the setup guide. |
| `scripts/build.sh` | Assembles the three download packages into `dist/` and their zips into `website/downloads/`. |

The code lives once, in `app/`; the editions only add their own `package.json`, README and a marker file.

## Run it

Needs Node.js 22 or newer; use **Node.js 24** for validators and webhosts, where ML-DSA and ML-KEM are built in and about 15× faster to verify.

```bash
cd app
npm install
npm start                 # desktop app (founder edition)
node scripts/node.js      # headless validator or webhost; see LAUNCH.md
node scripts/wallet.js    # command-line wallet
```

On Linux, after `npm install`, the desktop app needs `sudo chown root:root node_modules/electron/dist/chrome-sandbox && sudo chmod 4755 node_modules/electron/dist/chrome-sandbox`.

## Test it

```bash
cd app
node scripts/selftest.js      # chain, consensus, wallet, VPN helper
node scripts/nettest.js       # 4 validators, light wallet, WebSocket entrance, VPN relay
node scripts/vpntest.js       # CLI wallet VPN through Apache2-style HTTPS webhosts
node scripts/traffictest.js   # traffic reports behind the website map
```

Set `UMBRA_TEST_CRYPTO=1` to run them with fast stand-in crypto during development. They run with the real post-quantum crypto on every push (`.github/workflows/test.yml`).

## Build the downloads

```bash
bash scripts/build.sh
```

This writes `umbra-app.zip`, `umbra-wallet.zip`, `umbra-node.zip` and `SHA256SUMS.txt` to `website/downloads/`. The zips are build output and are not committed.

## Release installers

Push a version tag and GitHub builds the macOS, Windows and Linux installers and attaches them to a release (`.github/workflows/release.yml`):

```bash
git tag v0.1.0 && git push origin v0.1.0
```

They're unsigned until you add code-signing certificates. Before the first release, replace `CHANGE-ME@example.com` in `editions/customer/package.json` with your contact address.

## Never commit

Keystores, passphrase files, node keys and chain data are ignored by `.gitignore`. Keep it that way: a keystore in a public repository can be attacked offline, and the mainnet founder key belongs on an offline computer.
