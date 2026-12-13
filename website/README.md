# Umbra website

Two pages and a downloads folder, all static. Upload the whole folder to any web host (or a GitHub Pages / Netlify site) as it is.

- `index.html`: the home page, with the live traffic map, explorer, wallet checker, privacy calculator and downloads.
- `setup.html`: step-by-step setup for the desktop app, the command-line wallet, and validators/webhosts (including Apache2), plus fixes for common errors. Commands switch between Linux, macOS and Windows.
- `downloads/`:
  - `umbra-app.zip`: the desktop app (runs with `npm install` and `npm start`)
  - `umbra-wallet.zip`: the command-line wallet
  - `umbra-node.zip`: the node and webhost kit for servers
  - `SHA256SUMS.txt`: checksums, so people can check a download with `sha256sum -c SHA256SUMS.txt`

If you rebuild any zip, update `SHA256SUMS.txt` with `cd downloads && sha256sum *.zip > SHA256SUMS.txt`.

## The live traffic map (front page)

The map shows bandwidth by country and the traffic between countries, from reports that validators and webhosts send once a minute. Until the page is connected to a node it shows sample traffic, labelled as such.

To show the live network:

1. On each validator or webhost, add its country to the node's flags: `--region DE` (two-letter ISO code). It's optional; nodes without one are counted but not placed on the map.
2. On one node, serve the API (`--api-port 8080 --api-host 127.0.0.1`) behind HTTPS, and set `API_URL` near the bottom of `index.html` to that address. The explorer uses the same address. The map reads `/api/traffic`.

What it shows and what it doesn't:
- Only server-to-server traffic between staked validators and webhosts. Wallets never report, so no customer appears on the map.
- Countries are declared by node operators, at country level only. Reports carry no IP addresses.
- Reports are signed and only accepted from staked operators. The figures are still each node's own account of its traffic.

**Coastline file.** The map draws land from Natural Earth's 1:110m dataset (public domain). It loads `assets/land-110m.json` if present, otherwise jsDelivr's copy. To serve it yourself, so visitors never contact a third party, run this once in the website folder:

    curl -o assets/land-110m.json https://cdn.jsdelivr.net/npm/world-atlas@2/land-110m.json

`assets/d3-geo.min.js` is a small bundle of d3-geo (ISC licence) used to draw it.

## The cover meter (front page, "Cover")

The meter answers one question: is the private traffic hidden in a crowd? It splits what nodes send into three parts:

- **Cover:** decoy website visits, plus the padding and decoy messages on disguised links.
- **Chain:** blocks, transactions and votes.
- **Private:** traffic inside VPN tunnels.

The verdict compares cover with private traffic over the last minute:

| Verdict | When |
|---|---|
| Covered | at least as much cover as private traffic, or cover flowing with no private traffic |
| Partly covered | cover is a quarter to all of the private traffic |
| Not covered | less cover than a quarter of the private traffic |
| Quiet right now | neither was reported |

Below it, a chart shows cover against all traffic over the last two hours (hover or tap for the figures at any minute), with 24-hour totals. Webhost operators raise cover with `--cover high` or `--cover spam` on their nodes.

It reads the `cover` block and `history` from `/api/traffic`, the same endpoint as the map, every 15 seconds. The `cover` fields are `coverBps`, `decoyBps`, `chaffBps`, `privateBps`, `chainBps`, `totalBps`, `share`, `perPrivate`, `status`, `reporting` (how many nodes include cover in their reports; older versions don't) and the 24-hour totals `coverDay` and `totalDay`. Without an API it shows sample figures, labelled as such.

## One-click installers (optional)

When you have built installers (`npm run dist` in the app folder, on each system), copy them into `downloads/` with exactly these names:

    Umbra.dmg          macOS
    Umbra-Setup.exe    Windows
    Umbra.deb          Ubuntu / Debian
    Umbra.AppImage     other Linux

The page checks for them when it is served from a web server and shows their buttons automatically; the main button then offers the installer for the visitor's system. Until then, those rows stay hidden.

## Explorer, wallet checker and privacy calculator

The live section reads these endpoints from your node's API (`--api-port`):

- `/api/status`, `/api/blocks`, `/api/block/<height>`, `/api/validators`
- `/api/address/<umb1…>`: balance, spendable, staked, vesting lock, unbonding, roles, recent transactions
- `/api/tx/<id>` and `/api/search?q=<height | block hash | tx id | address>`

Visitors can type any of those into the search box. Links like `index.html#/address/umb1…`, `#/tx/<id>` and `#/block/123` open straight to that item, so you can share them. Transaction history covers the last 100,000 blocks the node has indexed. These figures come from your node; the apps and CLI wallet verify balances themselves with Merkle proofs.

The "What your internet provider sees" calculator runs entirely in the page and needs no API.
