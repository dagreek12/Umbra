#!/usr/bin/env node
'use strict';
/*
 * Umbra command-line wallet: everything the app's wallet does, without a display.
 * It is a light wallet (verified headers + Merkle proofs; for private payments, records
 * checked against the chain's state), uses the same network.json / genesis.json and, by
 * default, the same wallet folder as the app.
 *
 *   node scripts/wallet.js <command> [options]
 *
 * Commands
 *   create [--sig ml-dsa-44]       make a new wallet (asks for a passphrase). Signatures are ML-DSA-65
 *                                  by default; ML-DSA-44 makes every transaction 27% smaller and
 *                                  faster for the network to check (NIST security category 2 instead of 3)
 *   restore                        re-make a wallet from its 24-word recovery phrase (asks for the words
 *                                  and a new passphrase; --phrase-file <f> or UMBRA_PHRASE for scripts;
 *                                  --sig ml-dsa-44 only if asked)
 *   phrase                         show this wallet's 24-word recovery phrase (write it on paper; anyone
 *                                  with it has the wallet)
 *   address                        show this wallet's address
 *   backup [file or folder] [--force]
 *                                  save a backup of this wallet as one file: the sealed keys, receive
 *                                  addresses, labels and contacts. Asks for the passphrase, since a backup
 *                                  only helps if you can open it; the file is read back and checked.
 *                                  Without a name: umbra-backup-<address>-<date>.umbrabackup, here
 *   backup-check <file>            check a backup: that it is whole, whose wallet it holds, and that
 *                                  your passphrase opens it
 *   backup-restore <file> [--replace]
 *                                  make the wallet in a backup the wallet in this folder. A wallet that
 *                                  is here already is kept (wallets/<its address>/), and only replaced
 *                                  with --replace
 *   balance                        balance, stake, validator/webhost status (alias: status)
 *   send <address> <amount>        send UMB
 *   send-many <file>               pay 2-500 recipients in one transaction (one signature):
 *                                  a file of "address,amount" lines (or "address amount")
 *   stake <amount>                 stake UMB (the network's validator stake makes you a validator: 2,000 UMB on a network made with 1.2.0)
 *   unstake <amount>               start unstaking: the coins return to the balance after 21 days
 *                                  (453,600 blocks; two minutes on a network without that rule yet)
 *   unjail                         rejoin as a validator after a downtime jail
 *   register-webhost <address> [--vpn-port <n>]
 *                                  offer tunnels as a webhost (needs 100,000 staked; 10,000 or 2,000 once "webhost-stake-10k" or "webhost-stake-2k" is on). <address> is
 *                                  host:port, or the wss://domain/secret entrance printed by
 *                                  setup-apache-webhost.sh for a webhost behind Apache2.
 *                                  --vpn-port: the node's --vpn-server port, to offer VPN tunnels
 *   add-site <url>                 add a decoy site (webhosts only)
 *   faucet                         ask the test network faucet for test UMB
 *   peers                          list connected nodes
 *   vpn on [--kill-switch] [--one-hop|--three-hop] [--steady 1|2|5] [--light-pad|--no-pad] [--allow-ads] [--check] [--via <entrance>]
 *                                  route this computer's traffic through webhost tunnels until
 *                                  Ctrl+C. Umbra's own links, and payments that show your
 *                                  address, stay outside them. Works through Apache2 webhosts:
 *                                  the tunnel then looks like an HTTPS visit to their website.
 *                                  --via wss://domain/secret uses only that webhost; without
 *                                  it, any VPN webhost can be met by chance.
 *                                  It goes through two webhosts: the first sees you but not your
 *                                  traffic, the second the traffic but not you (since 1.15.0 unless
 *                                  you say --one-hop, which is faster; --via names the first)
 *                                  --steady 1 (or 2, 5) sends as much all the time, whatever you do:
 *                                  Mbit/s each way, and the VPN is no faster than that
 *                                  --three-hop: through three webhosts (slower)
 *                                  strong padding against traffic patterns is on; --light-pad
 *                                  uses less data, --no-pad switches it off
 *                                  known ad servers and trackers are not looked up;
 *                                  --allow-ads lets them through
 *                                  --kill-switch blocks the internet whenever no tunnel is up:
 *                                  from this moment on where the helper has a firewall (Linux
 *                                  with nftables, macOS), else between tunnels. --check looks for leaks once the
 *                                  first tunnel is up
 *   vpn check                      look for leaks now: where DNS goes, whether IPv6 gets out,
 *                                  which address websites see (also from a second terminal
 *                                  while "vpn on" runs in the first)
 *   webhosts                       list webhosts, which offer a VPN and which hide behind HTTPS
 *   watch                          stay connected and print activity until Ctrl+C
 *
 * Receiving privately
 *   receive [--amount <n>] [--label <text>] [--light-terminal]
 *                                  a fresh address for one payer, as a payment request and a QR code.
 *                                  Payers can't see each other's payments or the rest of your wallet.
 *   request [<index>] [--amount <n>] [--label <text>]   the request for an existing address (0 = main)
 *   addresses [--find]             every address of this wallet with its balance; --find looks for used
 *                                  receive addresses (after a restore), 20 past the last one found
 *   pay <request> [--amount <n>] [--note <text>] [--from <index>]
 *                                  pay an umbra: payment request; --note is encrypted so only the
 *                                  recipient can read it (needs the "memos" upgrade on the network)
 *   send-from <index> <address> <amount>   send from one of your receive addresses
 *   sweep <index>                  move a receive address's coins to the main account (this links the two
 *                                  addresses in public; leave them apart for privacy)
 *
 * Private payments (experimental; the network must have switched them on, see "upgrades")
 *   private [--rescan]             your private address (uz1...), private balance and notes. Reads the
 *                                  private payments made since last time first, checking each against
 *                                  the chain. --rescan looks through all of them again
 *   shield <amount> [--to <uz1... address>] [--note <text>]
 *   shield <amount> --parts [--over <hours>]       in standard amounts (10, 100, 1,000 ... UMB) at random
 *                                  times over that many hours (24 unless said), so that the amount doesn't tie
 *                                  what goes in to what comes out. The command runs until all have moved;
 *                                  stopped and started again it goes on where it was
 *   unshield <amount> --parts [--over <hours>] [--to <umb1... address> | --fresh]   the same way out;
 *                                  --fresh: a new receive address of this wallet for each part
 *   private --new-address <label>  another private address, for one person or purpose: two people with
 *                                  different ones can't tell that they pay the same wallet
 *   view-key [--address <number>]    a key that shows this wallet's private payments and can't spend (or what
 *                                  comes in on one private address). It can't be taken back once given
 *   watch-wallet <uv1... key> [--name <text>]      look at someone's private payments with their view key;
 *                                  "private" shows them. unwatch-wallet <number> stops it
 *   private --stop-parts           leave the parts that have not moved where they are
 *                                  move coins from your public balance into a private note: your own,
 *                                  or someone's private address. This step and its amount are public;
 *                                  what happens to the note afterwards is not
 *   send-private <uz1... address> <amount> [--note <text>]
 *                                  pay from your private balance. The ledger shows no sender, no
 *                                  recipient and no amount; only the recipient can read --note.
 *                                  Spends up to 8 of your notes at once and combines more by itself
 *   unshield <amount> [--to <umb1... address>]
 *                                  move coins from your private balance to a public address (yours
 *                                  unless --to is given). The amount and that address are public
 *   combine                        merge up to eight of your smallest private notes into one
 *                                  Fees: 0.025 UMB to move coins in, 0.0625 for a payment that one of
 *                                  your notes covers, 0.1 up to 2 notes, 0.175 up to 4, 0.325 up to 8.
 *                                  Making the proof takes this computer from 0.2 to 4 seconds
 *   --route prefer|require|off     how send-private, unshield and combine leave this wallet (1.7.0).
 *                                  By the private route they go into a chance tunnel and are passed on
 *                                  by webhosts, so that the nodes this wallet is linked to do not see
 *                                  it hand over a private payment (PRIVACY-DESIGN.md, section 9).
 *                                  prefer (default): by the route when there is one, else the usual
 *                                  way. require: by the route or not at all. off: the usual way.
 *                                  The default can be set as "privateRoute" in network.json. ("quiet",
 *                                  there or chosen in the app, is for a wallet that stays open: a
 *                                  command that pays and ends counts it as require.)
 *                                  Waiting for a chance tunnel can take up to a minute
 *
 * Where a public payment comes from
 *   --route-public off|prefer|require
 *                                  how send, send-many, stake, unstake, pay, shield and shared
 *                                  account actions leave this wallet (1.11.0). The usual way (off, the
 *                                  default) the nodes this wallet is linked to see which internet
 *                                  address a payment comes from. By the private route they do not;
 *                                  the ledger shows sender, recipient and amount either way. It takes
 *                                  half a minute or more. prefer: by the route when there is one, else
 *                                  the usual way. require: by the route or not at all. Can be set as
 *                                  "publicRoute" in network.json
 *
 * Address book (stored encrypted with the wallet)
 *   contacts                       list contacts
 *   contact-add <name> <address or payment request> [--note <text>]
 *   contact-remove <address>
 *
 * Shared accounts (needs the "shared-accounts" upgrade on the network)
 *   shared-create --members <a,b,c> --need <n> [--amount <n>]
 *                                  an account that pays out only when n of its members approve
 *   shared [<account>]             show followed shared accounts (or one), with open proposals
 *   shared-follow <account>        watch a shared account you are a member of
 *   shared-propose <account> <to> <amount>       propose a payment (counts as your approval)
 *   shared-members <account> --members <a,b,c> --need <n>   propose new members / approval count
 *   shared-approve <account> <id>  approve proposal <id>; it runs when enough members have approved
 *   shared-cancel <account> <id>   withdraw your own proposal
 *
 * Network
 *   upgrades                       network upgrades active on the network (verified by proof)
 *
 * Options
 *   --network <file>     network settings (default: ./network.json, then next to the wallet, then the app's)
 *   --seed <a,b,…>       extra entrances to connect to (host:port or wss://domain/secret), comma-separated
 *   --checkpoint <height:hash>   start from this block (from a source you trust): needed by a wallet
 *                        that has not checked the chain for longer than validators can be held to
 *                        what they sign (two thirds of the unstaking wait), and by a new wallet on an
 *                        older network. Nodes print one ("light wallets can start here with --checkpoint ..."). It can
 *                        also be set as "checkpoint" in the network settings
 *   --data <dir>         wallet folder (default: the app's folder for this network)
 *   --passphrase-file <f> or UMBRA_PASSPHRASE   avoid the prompt (for scripts)
 *   --json               machine-readable output
 *   --no-wait            submit a transaction without waiting for it to be included
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const C = require('../src/core/crypto');
const { Keystore } = require('../src/core/wallet');
const { ADDR_RE } = require('../src/core/chain');
const { aboutHours } = require('../src/core/amount');
const { args, passphrase, secretLine, die } = require('./lib/cli');
const { leakCheck, leakText } = require('../src/vpn/leakcheck');

const a = args();
const cmd = a._[0];
const json = !!a.json;
const out = (human, obj) => {
  if (json) console.log(JSON.stringify(obj));
  else console.log(human);
};
const sleep = (ms) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
const nf = (n) => Number(n).toLocaleString('en-US', { maximumFractionDigits: 6 });

function appDir() {
  if (process.platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'Umbra');
  if (process.platform === 'win32')
    return path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Umbra');
  return path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'Umbra');
}

function loadNetwork() {
  // current folder, then the wallet's own folder (standalone install), then the app's settings folder
  const candidates = a.network
    ? [path.resolve(a.network)]
    : [
        ...new Set([
          path.resolve('network.json'),
          path.resolve(__dirname, '..', 'network.json'),
          path.join(appDir(), 'network.json'),
        ]),
      ];
  for (const f of candidates) {
    if (!fs.existsSync(f)) continue;
    const cfg = JSON.parse(fs.readFileSync(f, 'utf8'));
    if (cfg.mode !== 'network') continue;
    const gfile = path.resolve(path.dirname(f), cfg.genesis || 'genesis.json');
    if (!fs.existsSync(gfile)) die(`${f} points to ${gfile}, which does not exist`);
    return { ...cfg, genesis: JSON.parse(fs.readFileSync(gfile, 'utf8')), file: f };
  }
  die(`no network.json found (looked in ${candidates.join(', ')}). Pass --network <file>.`);
}

async function waitFor(fn, ms, what) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await fn()) return true;
    await sleep(300);
  }
  throw new Error(`timed out ${what}`);
}

(async () => {
  if (!cmd || cmd === 'help' || a.help) {
    const doc = /\/\*([\s\S]*?)\*\//.exec(fs.readFileSync(__filename, 'utf8'))[1];
    console.log(
      doc
        .split('\n')
        .map((l) => l.replace(/^ \* ?/, ''))
        .join('\n')
        .trim(),
    );
    return;
  }
  await C.init();
  if (!C.provider().quantumSafe && process.env.UMBRA_TEST_CRYPTO !== '1')
    die('post-quantum crypto not loaded; run npm install');
  const net = loadNetwork();
  const dataDir = path.resolve(a.data || path.join(appDir(), 'network-' + net.genesis.chainId));
  const ks = new Keystore(dataDir);

  if (cmd === 'create') {
    if (ks.exists()) die(`a wallet already exists in ${dataDir}; move it aside first or use --data <new folder>`);
    const sig = a.sig === undefined || a.sig === true ? 'ml-dsa-65' : String(a.sig).toLowerCase();
    if (!['ml-dsa-65', 'ml-dsa-44'].includes(sig)) die('--sig takes ml-dsa-65 (default) or ml-dsa-44');
    const kp = ks.create(await passphrase(a, 'Choose a passphrase (10+ characters): ', true), { sig });
    return out(
      `Created wallet ${kp.address} (${sig.toUpperCase()} signatures)\nStored (encrypted) in ${ks.file}\nBack up that file and your passphrase.`,
      { address: kp.address, keystore: ks.file, sig },
    );
  }
  if (cmd === 'restore') {
    if (ks.exists()) die(`a wallet already exists in ${dataDir}; move it aside first or use --data <new folder>`);
    const { fromPhrase, chooseAlg } = require('../src/core/phrase');
    const typed = await secretLine(a, 'Recovery phrase (24 words, not shown): ', 'phrase-file', 'UMBRA_PHRASE');
    let parsed;
    try {
      parsed = fromPhrase(typed);
    } catch (e) {
      die(e.message);
    }
    let sig;
    try {
      sig = chooseAlg(parsed.algs, a.sig === true ? undefined : a.sig);
    } catch (e) {
      if (parsed.algs.length < 2) die(e.message);
      // the phrase in 256 that fits both kinds of wallet: show both, the owner knows their address
      const { phraseWallets } = require('../src/core/wallet-tools');
      die(
        [
          'this phrase fits two kinds of wallet (one phrase in 256 does). Run restore again with the one that is yours:',
          ...phraseWallets(typed).map(
            (w) => `  --sig ${w.sig.toLowerCase()}   restores ${w.address || '(a wallet this build cannot make)'}`,
          ),
          'A wallet is ml-dsa-65 unless it was created with --sig ml-dsa-44 (or "Smaller, faster signatures" in the app).',
        ].join('\n'),
      );
    }
    const kp = ks.restore(await passphrase(a, 'New passphrase (10+ characters): ', true), parsed.seed, sig);
    return out(
      `Restored wallet ${kp.address} (${sig.toUpperCase()} signatures)\nStored (encrypted) in ${ks.file}\nReceive addresses come back as you ask for them again ("receive" numbers them in order).`,
      { address: kp.address, keystore: ks.file, sig },
    );
  }
  if (cmd === 'address') {
    if (!ks.exists()) die(`no wallet in ${dataDir}. Run: node scripts/wallet.js create`);
    const info = ks.publicInfo();
    return out(info.address, { address: info.address });
  }
  // a backup of the wallet as one file, and a wallet back from one (src/core/backup.js)
  if (cmd === 'backup' || cmd === 'backup-check' || cmd === 'backup-restore') {
    const backup = require('../src/core/backup');
    const given = typeof a._[1] === 'string' ? path.resolve(a._[1]) : null;
    const wrong = (e) =>
      die(e.message === 'wrong passphrase' ? 'that passphrase does not open this wallet' : e.message);
    if (cmd === 'backup') {
      if (!ks.exists()) die(`no wallet in ${dataDir}. Run: node scripts/wallet.js create`);
      const name = backup.backupName(ks.publicInfo().address);
      // A folder (one that exists, or a name that ends in a slash): the backup goes into it
      // under its own name. Anything else is the file's name, with ".umbrabackup" added if it
      // has not got it.
      const asked = typeof a._[1] === 'string' ? a._[1] : '';
      const isDir = given && (/[\\/]$/.test(asked) || (fs.existsSync(given) && fs.statSync(given).isDirectory()));
      const file = !given
        ? path.resolve(name)
        : isDir
          ? path.join(given, name)
          : given.endsWith(backup.EXT)
            ? given
            : given + backup.EXT;
      if (fs.existsSync(file) && !a.force)
        die(`${file} exists already: choose another name, or add --force to replace it`);
      const pass = await passphrase(a, 'Wallet passphrase (the backup opens with it): ');
      let app = null;
      try {
        app = require('../package.json').version;
      } catch (_) {
        /* not kept next to this tool */
      }
      let r;
      try {
        r = backup.writeBackup(dataDir, file, {
          passphrase: pass,
          chainId: net.genesis.chainId,
          app,
          overwrite: !!a.force,
        });
      } catch (e) {
        wrong(e);
      }
      return out(
        `Saved a backup of wallet ${r.address}\n  ${r.file}\n  It holds ${r.files.map((f) => f.name).join(', ')} (${nf(r.bytes)} bytes in all), and was read back and checked: your passphrase opens it.${r.skipped.length ? `\n  Left out because of its size: ${r.skipped.map((f) => f.name).join(', ')}` : ''}\nCopy it somewhere that is not this computer. Without the passphrase it is worth nothing, to you as to anyone.`,
        r,
      );
    }
    if (!given) die(`usage: wallet.js ${cmd} <file>${cmd === 'backup-restore' ? ' [--replace]' : ''}`);
    if (!fs.existsSync(given)) die(`${given}: no such file`);
    if (cmd === 'backup-check') {
      const pass = await passphrase(a, 'Passphrase of the wallet in the backup: ');
      let b;
      try {
        b = backup.readBackup(given, { passphrase: pass });
      } catch (e) {
        die(e.message);
      }
      const about = {
        file: given,
        address: b.address,
        created: b.created,
        app: b.app,
        chainId: b.chainId,
        files: b.files,
        opens: b.opens,
      };
      if (!b.opens) {
        out(`${given} is a whole backup of wallet ${b.address}, but that passphrase does NOT open it.`, about);
        process.exit(3);
      }
      return out(
        `${given} is a whole backup of wallet ${b.address}\n  made ${b.created || 'at an unknown time'}${b.app ? ` by Umbra ${b.app}` : ''}${b.chainId ? ` on ${b.chainId}` : ''}\n  ${b.files.map((f) => `${f.name} (${nf(f.bytes)} bytes)`).join(', ')}\n  your passphrase opens it.`,
        about,
      );
    }
    if (ks.exists() && !a.replace)
      die(
        `a wallet (${ks.publicInfo().address}) is in ${dataDir} already. Add --replace to put the backup's wallet in its place: the one that is here is kept, in ${path.join(dataDir, 'wallets')}. Or use --data <new folder>.`,
      );
    const pass = await passphrase(a, 'Passphrase of the wallet in the backup: ');
    let r;
    try {
      r = backup.restoreBackup(dataDir, given, { passphrase: pass });
    } catch (e) {
      wrong(e);
    }
    return out(
      `Restored wallet ${r.address} from ${given}\n  ${r.files.map((f) => f.name).join(', ')}${r.previous ? `\n  The wallet that was here (${r.previous}) is kept in ${path.join(dataDir, 'wallets')}.` : ''}`,
      { ...r, dataDir },
    );
  }
  // commands that need only the wallet's keys and records: no network connection
  const OFFLINE = ['phrase', 'receive', 'request', 'contacts', 'contact-add', 'contact-remove'];
  if (OFFLINE.includes(cmd)) {
    if (!ks.exists()) die(`no wallet in ${dataDir}. Run: node scripts/wallet.js create`);
    const { OfflineWallet } = require('../src/core/wallet-tools');
    const QR = require('../src/core/qr');
    const w = new OfflineWallet(dataDir, net.genesis.chainId, ks);
    const pass = await passphrase(a, 'Wallet passphrase: ');
    try {
      w.unlock(pass);
    } catch (e) {
      die(e.message === 'wrong passphrase' ? 'that passphrase does not unlock this wallet' : e.message);
    }
    const showRequest = (r) => {
      const q = QR.encode(r.shortUri, { ecc: 'M' });
      out(
        [
          `Address ${r.index ? '#' + r.index : '(main)'}  ${r.address}`,
          '',
          'Payment request (with your note key, so the payer can add a private note):',
          r.uri,
          '',
          'QR code (address and amount; scan with an Umbra wallet):',
          QR.terminal(q, { light: !!a['light-terminal'] }),
        ].join('\n'),
        { index: r.index, address: r.address, request: r.uri, shortRequest: r.shortUri },
      );
    };
    try {
      switch (cmd) {
        case 'phrase': {
          const r = w.recoveryPhrase({ password: pass });
          if (json) return out('', { words: r.words, sig: r.sig, address: r.address, fitsBoth: r.fitsBoth });
          console.log(`Recovery phrase for ${r.address} (${r.sig}). Write it on paper and keep it offline;`);
          console.log('anyone who has these words has this wallet.');
          if (r.fitsBoth)
            console.log(
              `These words are among the few (1 in 256) that fit both kinds of wallet: write "${r.sig}" beside them,\nand restore with --sig ${r.sig.toLowerCase()}.`,
            );
          console.log('');
          r.words.forEach((wd, i) =>
            process.stdout.write(`${String(i + 1).padStart(2)}. ${wd.padEnd(10)}${i % 4 === 3 ? '\n' : '  '}`),
          );
          return;
        }
        case 'receive':
          return showRequest(
            w.newReceiveAddress({
              label: a.label === true ? '' : a.label,
              amount: a.amount === undefined ? undefined : a.amount,
            }),
          );
        case 'request':
          return showRequest(
            w.paymentRequest({
              index: +(a._[1] || 0),
              amount: a.amount === undefined ? undefined : a.amount,
              label: a.label,
            }),
          );
        case 'contacts': {
          const c = w.contacts().contacts;
          return out(
            c.map((x) => `${x.name.padEnd(24)} ${x.address}${x.note ? '  (' + x.note + ')' : ''}`).join('\n') ||
              'no contacts yet',
            c,
          );
        }
        case 'contact-add': {
          if (!a._[1] || !a._[2])
            die('usage: wallet.js contact-add <name> <address or payment request> [--note <text>]');
          w.saveContact({ name: a._[1], address: a._[2], note: a.note === true ? '' : a.note });
          return out(`Saved ${a._[1]}.`, { saved: a._[1] });
        }
        case 'contact-remove':
          w.removeContact({ address: a._[1] });
          return out('Removed.', { removed: a._[1] });
      }
    } catch (e) {
      die(e.message);
    }
  }
  if (cmd === 'vpn' && a._[1] === 'check') {
    // What gets out around the VPN right now, seen from this computer. It needs no wallet, no
    // passphrase and no node, and works from a second terminal while "vpn on" runs in the
    // first: the VPN helper says whether a tunnel is up, whoever turned it on.
    const { VpnController } = require('../src/vpn/controller');
    const vpn = new VpnController();
    await vpn.probe();
    const r = await leakCheck({
      vpn,
      traceUrl: net.leakCheckUrl === false ? false : net.leakCheckUrl || undefined,
      ipv6: net.leakCheckIpv6 !== false,
      skip: ['links'], // (this process has no links of its own to look at)
    });
    out(
      `${leakText(r)}\n· Links\n    The command-line wallet makes its HTTPS links to webhosts with Node's TLS; the desktop app makes them with its browser engine, and its own leak check shows how they look.`,
      r,
    );
    process.exit(r.worst === 'bad' ? 3 : 0);
  }
  if (cmd === 'vpn' && a._[1] === 'on' && process.env.SSH_CONNECTION && !a.force) {
    // Run over SSH from another network: this session's answers are not local traffic. They go
    // into the tunnel once one is up, and with the kill switch they are blocked from the first
    // moment (on Linux, by the helper's firewall), until the VPN is off again.
    const from = process.env.SSH_CONNECTION.split(' ')[0] || '';
    const near = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe[89ab]|f[cd])/i.test(from);
    if (!near && a['kill-switch'])
      die(
        `you are connected over SSH from ${from}. The kill switch would cut this session the moment it is on, and it stays on until the VPN is turned off: you could be locked out until this computer is restarted. Run it at the computer itself, or add --force if this session comes in another way (a VPN of its own, a console).`,
      );
    if (!near)
      console.error(
        `Note: you are connected over SSH from ${from}. While a tunnel is up this session will stop answering (its answers go into the tunnel); it comes back between tunnels.`,
      );
  }
  if (!ks.exists())
    die(`no wallet in ${dataDir}. Run "node scripts/wallet.js create", or copy a founder.keystore.json there.`);

  const { LightEngine } = require('../src/light/engine');
  // check arguments before connecting
  const { isWsUrl } = require('../src/p2p/ws');
  const isEntrance = (x) => typeof x === 'string' && (isWsUrl(x) || /^[A-Za-z0-9.-]+:\d{1,5}$/.test(x));
  const extraSeeds =
    a.seed && a.seed !== true
      ? String(a.seed)
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean)
      : [];
  const badSeed = extraSeeds.find((x) => !isEntrance(x));
  if (badSeed) die(`--seed ${badSeed}: use host:port or wss://domain/path`);
  if (a.via !== undefined && !isEntrance(a.via))
    die('--via needs a webhost entrance: wss://domain/secret (Apache2) or host:port');
  const vpnPortOk =
    a['vpn-port'] === undefined || (Number.isInteger(+a['vpn-port']) && +a['vpn-port'] > 0 && +a['vpn-port'] < 65536);
  const need = {
    send: () => ADDR_RE.test(a._[1] || '') && +a._[2] > 0,
    stake: () => +a._[1] > 0,
    unstake: () => +a._[1] > 0,
    'register-webhost': () => isEntrance(a._[1]) && a._[1].length <= 100 && vpnPortOk,
    'add-site': () => /^https?:\/\//.test(a._[1] || ''),
    vpn: () => a._[1] === 'on' || a._[1] === 'check',
    shield: () => +a._[1] > 0 && (a.to === undefined || /^uz1[A-Za-z0-9_-]+$/.test(a.to)),
    'send-private': () => /^uz1[A-Za-z0-9_-]+$/.test(a._[1] || '') && +a._[2] > 0,
    unshield: () => +a._[1] > 0 && (a.to === undefined || ADDR_RE.test(a.to)),
  };
  const usage = {
    send: 'send <umb1… address> <amount>',
    'send-many': 'send-many <file of "address,amount" lines>',
    stake: 'stake <amount>',
    unstake: 'unstake <amount>',
    'register-webhost':
      'register-webhost <host:port | wss://domain/secret> [--vpn-port <1-65535>]   (at most 100 characters)',
    'add-site': 'add-site <https://…>',
    vpn: 'vpn on [--kill-switch] [--one-hop|--three-hop] [--steady 1|2|5] [--light-pad|--no-pad] [--allow-ads] [--check] [--via wss://domain/secret]  |  vpn check',
    shield: 'shield <amount> [--to <uz1… private address>] [--note <text>] | shield <amount> --parts [--over <hours>]',
    'send-private': 'send-private <uz1… private address> <amount> [--note <text>]',
    unshield: 'unshield <amount> [--parts [--over <hours>]] [--to <umb1… address> | --fresh]',
  };
  const known = [
    'balance',
    'status',
    'send',
    'stake',
    'unstake',
    'unjail',
    'register-webhost',
    'add-site',
    'faucet',
    'peers',
    'vpn',
    'watch',
    'webhosts',
    'addresses',
    'pay',
    'send-from',
    'sweep',
    'shared',
    'shared-create',
    'shared-follow',
    'shared-propose',
    'shared-members',
    'shared-approve',
    'shared-cancel',
    'upgrades',
    'private',
    'shield',
    'send-private',
    'unshield',
    'combine',
    'view-key',
    'watch-wallet',
    'unwatch-wallet',
  ];
  const PRIVATE = [
    'watch-wallet',
    'unwatch-wallet',
    'view-key',
    'private',
    'shield',
    'send-private',
    'unshield',
    'combine',
  ];
  if (!known.includes(cmd)) die(`unknown command "${cmd}". Run: node scripts/wallet.js help`);
  if (a.route !== undefined && !['prefer', 'require', 'off'].includes(a.route))
    die('--route takes one of: prefer, require, off');
  if (a['route-public'] !== undefined && !['off', 'prefer', 'require'].includes(a['route-public']))
    die('--route-public takes one of: off, prefer, require');
  if (need[cmd] && !need[cmd]()) die('usage: node scripts/wallet.js ' + usage[cmd]);
  {
    // a private address has a check built in: catch a typing mistake before connecting
    const priv = cmd === 'send-private' ? a._[1] : cmd === 'shield' ? a.to : undefined;
    if (priv !== undefined)
      try {
        require('../src/core/shielded-wallet').decodeAddress(priv);
      } catch (e) {
        die(e.message);
      }
  }
  const engine = new LightEngine(dataDir, {
    parts: !!a.parts,
    network: { ...net, lightPollMs: 700, ...(typeof a.checkpoint === 'string' ? { checkpoint: a.checkpoint } : {}) },
    ephemeralNodeKey: true,
    extraSeeds,
    privateRoute: a.route,
    publicRoute: a['route-public'],
    // (the app or network.json may ask for "quiet" sending, where a payment waits for one of
    // the wallet's cover cells: that takes a wallet that stays open. A command that pays and
    // ends sends by the route at once instead, and never the usual way.)
    routeOneShot: true,
    via: cmd === 'vpn' ? a.via : undefined,
    // ("vpn on" clears away what an earlier "vpn on" in this folder left behind when it was killed)
    ...(cmd === 'vpn' && a._[1] === 'on' ? { vpnTidy: 'cli' } : {}),
  });
  await engine.init();
  const verbose = cmd === 'watch' || cmd === 'vpn';
  engine.on('event', (e) => {
    if (verbose && e.kind !== 'cover') console.log(`${new Date(e.t).toTimeString().slice(0, 8)}  ${e.text}`);
    else if (
      !json &&
      /^Payment \S+ (waits for|went into|is sent the usual way|is not in a block yet|was not taken)/.test(e.text)
    )
      process.stderr.write(`\n${e.text}\n`);
    // a private payment can take a few steps (combining notes first, waiting for a chance tunnel,
    // going again by other webhosts): say what is happening
    else if (
      !json &&
      PRIVATE.includes(cmd) &&
      /^This private payment needs|^Looking through|^Private payment \S+ (waits for a chance tunnel|went into the chance tunnel|is sent the usual way|is not in a block yet|was not taken|reached the network by the private route after all)/.test(
        e.text,
      )
    )
      process.stderr.write(`\n${e.text}\n`);
  });
  try {
    engine.unlock(await passphrase(a, 'Wallet passphrase: '));
  } catch (e) {
    die(e.message === 'wrong passphrase' ? 'that passphrase does not unlock this wallet' : e.message);
  }
  const finish = (code = 0) => {
    engine.stop();
    // (with the VPN on: once the helper has answered that it is down, four seconds at most)
    Promise.race([
      Promise.resolve(engine.vpnStopping),
      new Promise((r) => {
        setTimeout(r, 4000);
      }),
    ]).then(() => setTimeout(() => process.exit(code), 200));
  };
  // (also when the terminal goes away or the process is told to end: a VPN left on by a
  // wallet that is gone would keep this computer in a tunnel with nothing behind it)
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'])
    process.on(signal, () => {
      if (!json) console.log('\nstopping');
      finish(0);
    });

  try {
    if (!json && !verbose) process.stderr.write(`Connecting to ${net.genesis.chainId}…`);
    await waitFor(
      () => engine.p2p.peers.size > 0,
      30_000,
      `connecting to any node; check the seeds in ${net.file}${a.via ? ` and that ${a.via} is reachable` : ''}`,
    );
    // a checkpoint given here is used even when the wallet is behind it by little
    if (typeof a.checkpoint === 'string') engine.useCheckpoint(a.checkpoint);
    await waitFor(
      () => {
        const t = engine.trustStatus();
        if (t.needsCheckpoint)
          throw new Error(
            `${t.problem ? t.problem + '. ' : ''}this wallet last checked the chain at block ${t.height}, longer ago than validators can be held to what they sign (${require('../src/light/client').span(t.windowMs)}). Get a recent checkpoint from someone you trust who runs a node (it prints "light wallets can start here with --checkpoint <height:hash>") and run again with --checkpoint <height:hash>`,
          );
        const best = Math.max(0, ...[...engine.p2p.peers.values()].map((p) => p.height || 0));
        return best > 0 && engine.lc.height >= best && engine.accountHeight === engine.lc.height;
      },
      90_000,
      'verifying the chain',
    );
    if (!json && !verbose) process.stderr.write(` verified up to block ${engine.lc.height}\n`);

    const o = () => engine.overview();
    const show = () => {
      const x = o(),
        f = x.founder;
      const roles = [
        f.isFounder && 'founder',
        f.isValidator && 'validator',
        f.isWebhost && 'webhost',
        f.jailedUntil != null && `JAILED until block ${f.jailedUntil}`,
      ].filter(Boolean);
      out(
        [
          `Wallet     ${f.address}${roles.length ? '  (' + roles.join(', ') + ')' : ''}`,
          `Balance    ${nf(f.balance)} UMB`,
          `Staked     ${nf(f.staked)} UMB${f.unbonding ? `   unbonding ${nf(f.unbonding)} UMB` : ''}`,
          ...(f.unbondingNext
            ? [
                `           ${nf(f.unbondingNext.amount)} UMB returns at block ${f.unbondingNext.release}${f.unbondingNext.hours >= 1 ? `, in ${aboutHours(f.unbondingNext.hours)}` : `, in ${f.unbondingNext.blocks} blocks`}`,
              ]
            : []),
          `Network    ${x.chainId}, block ${x.height}, ${x.network.peers.length} peer(s), verified by light client`,
        ].join('\n'),
        {
          address: f.address,
          balance: f.balance,
          staked: f.staked,
          unbonding: f.unbonding,
          unbondingNext: f.unbondingNext,
          roles,
          chainId: x.chainId,
          height: x.height,
          peers: x.network.peers.length,
        },
      );
    };

    /** Submit, then wait until the network includes it (the nonce moves past it). */
    const tx = async (fn, done) => {
      const before = engine.account.n;
      const r = fn();
      // (by the private route it waits for a chance tunnel first: it has left when this resolves)
      const how = await engine.leftBy(r.id);
      if (a['no-wait']) return out(`Submitted ${r.id}`, { id: r.id, status: 'submitted', via: how.via });
      if (!json) process.stderr.write(`Submitted ${r.id.slice(0, 16)}… waiting for a block`);
      await waitFor(
        () => {
          if (how.via === 'route') {
            // (nothing is asked for on its account: see light/engine.js)
            if (engine.route.stateOf(r.id) === 'lost')
              throw new Error(
                'this payment went into the private route and has not arrived. It was not sent another way. It may still arrive within a quarter of an hour; look at your balance then before you send it again',
              );
          } else engine._needProofs = true;
          return engine.account.n > before;
        },
        how.via === 'route' ? 900_000 : 120_000,
        'for the transaction to be included',
      );
      if (!json) process.stderr.write('\n');
      out(done(), {
        id: r.id,
        status: 'included',
        via: how.via,
        balance: o().founder.balance,
        staked: o().founder.staked,
      });
    };

    /** Read the private payments this wallet hasn't seen (each is checked against the chain), showing progress. */
    const privSync = async () => {
      const v0 = engine.shieldedOverview();
      if (!v0.available) throw new Error(v0.why || 'this wallet has no private address');
      if (!json) process.stderr.write('Reading private payments…');
      // a restored wallet on a busy network has a lot to read: go on for as long as it moves
      let last = -1;
      let moved = Date.now();
      for (;;) {
        try {
          await engine.shieldedSync({ timeoutMs: 2000 });
          break;
        } catch (e) {
          if (/not switched on|locked/.test(e.message)) throw e;
          const v = engine.shieldedOverview();
          const at = v.scanned || 0;
          if (at !== last) {
            last = at;
            moved = Date.now();
          } else if (Date.now() - moved > 90_000) throw e;
          if (!json && v.pool && at < v.pool.notes)
            process.stderr.write(`\rReading private payments… ${nf(at / 2)} of ${nf(v.pool.notes / 2)}`);
        }
      }
      if (!json) process.stderr.write(' up to date\n');
      return engine.shieldedOverview();
    };
    /** Someone else's private payments, by the view key they gave. */
    const watchedText = (w) => [
      `${w.label}: ${w.all ? `${nf(w.balance)} UMB in private notes, as its owner wrote it down` : `${nf(w.received)} UMB came in on this address (what was spent is not shown)`}`,
      ...w.payments
        .slice(0, 20)
        .map(
          (e) =>
            `    block ${String(e.h).padEnd(9)} ${e.kind.padEnd(16)} ${(e.amount === null ? '?' : nf(e.amount)).padStart(12)} UMB${e.to ? `   to ${e.to}` : ''}${e.memo ? `   "${e.memo}"` : ''}`,
        ),
    ];
    /**
     * The public balance is proven on its own: wait for one as new as the block the payment is
     * in, so that what is printed is the balance after it. (Not asked for early on account of a
     * payment that webhosts pass on: see privTx.)
     */
    const balanceAt = (height, ask) =>
      waitFor(
        () => {
          if (engine.accountHeight >= height) return true;
          if (ask) engine._needProofs = true;
          return false;
        },
        20_000,
        'for the balance',
      ).catch(() => {});
    /** A private payment: catch up, make it (the proof takes a few seconds), wait for its block. */
    /** How a payment left this wallet, for the line that reports it. */
    const leftBy = (r) =>
      r.via === 'route'
        ? ` It left through a chance tunnel and was passed on by ${r.hops} webhosts: none of them saw both this wallet and the payment.`
        : '';
    const privTx = async (fn, done) => {
      await privSync();
      if (!json) process.stderr.write('Making the proof…');
      const r = await fn();
      const made = `${(r.proveMs / 1000).toFixed(1)} s`;
      if (a['no-wait']) {
        if (!json) process.stderr.write('\n');
        // (by the route, a payment that gets lost is sent again only while this wallet runs)
        return out(
          `Submitted ${r.id} (proof made in ${made}).${r.via === 'route' ? ' It went into a chance tunnel; without waiting, it is not sent again should it get lost on the way.' : ''}`,
          { ...r, status: 'submitted' },
        );
      }
      if (!json)
        process.stderr.write(
          ` ${made}. Submitted ${r.id.slice(0, 16)}… waiting for a block${r.via === 'route' ? ' (webhosts hold it for a random time on its way: a minute or so at most)' : ''}`,
        );
      await waitFor(
        () => {
          // (a payment that webhosts pass on is looked for when the wallet next reads the chain,
          // as it does every few seconds anyway: asking for it now would tell the nodes this
          // wallet is linked to that the cell it just sent was no cover cell)
          if (r.via !== 'route') engine._lsKick();
          const h = engine.shieldedOverview().history.find((x) => x.tx === r.id);
          if (h && h.lost) throw new Error('the network did not include this payment; nothing was spent');
          if (h && h.stuck)
            throw new Error(
              `this payment went into the private route and has not arrived. It was not sent another way (a webhost that drops payments would otherwise learn who sends them). Its notes are held ${h.until ? `until block ${h.until.toLocaleString('en-US')}, the last one it can be in` : 'for up to a quarter of an hour in case it still arrives'}; if it does not arrive, nothing was spent. Look with "private" in a while, then send it again`,
            );
          return !!(h && h.height);
        },
        240_000,
        'for the private payment to be included',
      );
      const v = await engine.shieldedSync({ timeoutMs: 30_000 }).catch(() => engine.shieldedOverview());
      const { height } = v.history.find((x) => x.tx === r.id);
      await balanceAt(height, r.via !== 'route');
      if (!json) process.stderr.write('\n');
      out(done(r, v) + leftBy(r), {
        ...r,
        status: 'included',
        height,
        privateBalance: v.balance,
        balance: o().founder.balance,
      });
    };
    /** Coins in or out in standard parts: started, or gone on with, and followed until all have moved. */
    const inParts = async (dir) => {
      const v = await privSync();
      const cmdOf = (d) => (d === 'in' ? 'shield' : 'unshield');
      if (v.plan && v.plan.dir !== dir)
        throw new Error(
          `this wallet is still moving ${nf(v.plan.amount)} UMB in parts the other way: go on with "${cmdOf(v.plan.dir)} ${v.plan.amount} --parts", or stop it with "private --stop-parts"`,
        );
      let of = v.plan;
      if (!of) {
        const p = engine.startParts({
          dir,
          amount: a._[1],
          hours: a.over === undefined ? 24 : +a.over,
          to: a.to,
          fresh: !!a.fresh,
        });
        of = p.plan;
        if (!json)
          console.error(
            `${p.parts.length} parts will move at random times: ${p.parts.map(nf).join(', ')} UMB${p.rest ? `; ${nf(p.rest)} UMB stays where it is` : ''}. Fees about ${nf(p.fee)} UMB. Leave this running.`,
          );
      } else if (!json) console.error(`Going on: ${of.done} of ${of.parts} parts have moved.`);
      let done = of.done;
      let why = '';
      for (;;) {
        await new Promise((r) => {
          setTimeout(r, 500);
        });
        const p = engine.shieldedOverview().plan;
        if (!p) break;
        if (!json && p.done > done)
          console.error(`${new Date().toTimeString().slice(0, 8)}  ${p.done} of ${p.parts} have moved`);
        done = p.done;
        if (!json && p.why && p.why !== why) console.error(`A part waits for another moment: ${p.why}`);
        why = p.why;
      }
      const end = engine.shieldedOverview();
      await balanceAt(Math.max(0, ...end.history.map((x) => x.height || 0)), false);
      out(`All ${of.parts} parts have moved (${nf(of.amount)} UMB). Private balance now ${nf(end.balance)} UMB.`, {
        status: 'moved',
        parts: of.parts,
        amount: of.amount,
        privateBalance: end.balance,
        balance: o().founder.balance,
      });
    };
    const note = a.note === true || a.note === undefined ? undefined : String(a.note);

    switch (cmd) {
      case 'balance':
      case 'status':
        show();
        break;
      case 'private': {
        if (a.rescan) {
          await privSync();
          engine.rescanShielded();
          if (!json) console.error('Looking through every private payment again.');
        }
        const v = await privSync();
        if (a['new-address'] !== undefined) {
          const r = engine.newPrivateAddress({ label: a['new-address'] === true ? '' : String(a['new-address']) });
          out(`${r.label ? `For ${r.label}: ` : ''}${r.address}`, r);
          break;
        }
        if (a['stop-parts']) {
          const r = engine.stopParts();
          out(`Stopped. ${r.left} part(s) stay where they are.`, r);
          break;
        }
        const hidden = (x) =>
          x.hiddenAmong ? `hidden among ${nf(x.hiddenAmong)} notes` : 'spendable from the next block';
        out(
          [
            `Private address  ${v.address}`,
            ...v.addresses
              .slice(1)
              .map((x) => `  ${(x.label || `number ${x.index}`).slice(0, 14).padEnd(14)} ${x.address}`),
            `Private balance  ${nf(v.balance)} UMB${v.pending ? `   (${nf(v.pending)} UMB more is in a payment not yet in a block)` : ''}`,
            `Notes            ${v.notes.length}${v.notes.length > v.maxNotes ? `   (a payment spends up to ${v.maxNotes} at once and combines more by itself)` : ''}`,
            ...v.notes.map(
              (x) =>
                `    ${nf(x.value).padStart(14)} UMB   block ${x.height}   ${x.pending ? 'being spent' : hidden(x)}${x.memo ? `   "${x.memo}"` : ''}`,
            ),
            `Network          ${nf(v.pool.notes)} private notes in all, holding ${nf(v.pool.coins)} UMB; this wallet has read every payment since number ${nf(v.since + 1)}`,
            ...(v.route
              ? [
                  `Private route    ${
                    v.route.mode === 'off'
                      ? 'off: payments between notes go the usual way (the nodes this wallet is linked to see it hand them over)'
                      : v.route.ready
                        ? `ready: payments between notes leave through a chance tunnel and ${Math.min(v.route.hops, v.route.relays)} webhosts (${v.route.relays} pass payments on)`
                        : `no route right now (${v.route.why}); payments between notes ${v.route.mode === 'require' ? 'are not sent until there is one ("require")' : 'go the usual way'}`
                  }`,
                ]
              : []),
            ...(v.plan
              ? [
                  `In parts         ${v.plan.done} of ${v.plan.parts} have moved ${v.plan.dir === 'in' ? 'in' : 'out'}; run "${v.plan.dir === 'in' ? 'shield' : 'unshield'} ${v.plan.amount} --parts" to go on, or "private --stop-parts"`,
                ]
              : []),
            ...v.watched.flatMap((w, i) => [`Looking at (${i + 1})`, ...watchedText(w).map((l) => '  ' + l)]),
            `Fees             ${v.fees.map((f) => (f.notes === 0 ? `${f.fee} UMB to move coins in` : f.notes === 1 ? `${f.fee} UMB when one note covers a payment` : `${f.fee} UMB up to ${f.notes} notes`)).join(', ')}`,
            ...(v.history.length
              ? [
                  'Payments made from this wallet',
                  ...v.history
                    .slice(0, 10)
                    .map(
                      (h) =>
                        `    ${h.kind.padEnd(16)} ${nf(h.amount).padStart(12)} UMB   ${h.height ? 'block ' + h.height : h.lost ? 'not included' : h.stuck ? 'not arrived (notes held)' : 'waiting for a block'}${h.to ? '   to ' + (h.to.length > 30 ? h.to.slice(0, 24) + '…' : h.to) : ''}`,
                    ),
                ]
              : []),
            ...(v.gap ? [`Payments before number ${nf(v.gap)} could not be read from this network's nodes.`] : []),
          ].join('\n'),
          v,
        );
        break;
      }
      case 'view-key': {
        const r = engine.viewKey({
          password: await passphrase(a, 'Passphrase again, to make a view key: '),
          address: a.address === undefined ? undefined : +a.address,
        });
        if (!json)
          console.error(
            r.all
              ? `Whoever has this key sees every private payment of this wallet, past and future, on its ${r.addresses} private address(es). They can't spend. It can't be taken back.`
              : 'Whoever has this key sees what comes in on this private address, past and future. They cannot spend. It cannot be taken back.',
          );
        out(r.key, r);
        break;
      }
      case 'watch-wallet': {
        await privSync();
        const r = engine.watchWallet({ key: a._[1], label: a.name });
        const v = await privSync();
        const w = v.watched.find((x) => x.id === r.id);
        out(watchedText(w).join('\n'), w);
        break;
      }
      case 'unwatch-wallet': {
        const w = engine.shieldedOverview().watched[+a._[1] - 1];
        if (!w) die('usage: wallet.js unwatch-wallet <its number in "private">');
        engine.unwatchWallet({ id: w.id });
        out(`No longer looking at ${w.label}.`, { removed: w.id });
        break;
      }
      case 'shield':
        if (a.parts) {
          await inParts('in');
          break;
        }
        await privTx(
          () => engine.shield({ amount: a._[1], to: a.to, memo: note }),
          (r, v) =>
            a.to
              ? `Paid ${nf(a._[1])} UMB from your public balance into a private note for ${String(a.to).slice(0, 20)}… (fee ${r.fee} UMB).`
              : `Moved ${nf(a._[1])} UMB into your private balance (fee ${r.fee} UMB). Private balance now ${nf(v.balance)} UMB.`,
        );
        break;
      case 'send-private':
        await privTx(
          () => engine.sendShielded({ to: a._[1], amount: a._[2], memo: note }),
          (r, v) =>
            `Sent ${nf(a._[2])} UMB privately (fee ${r.fee} UMB, ${r.notes} of your notes spent). The ledger shows no sender, recipient or amount. Private balance now ${nf(v.balance)} UMB.`,
        );
        break;
      case 'unshield':
        if (a.parts) {
          await inParts('out');
          break;
        }
        await privTx(
          () => engine.unshield({ amount: a._[1], to: a.to }),
          (r, v) =>
            `Moved ${nf(a._[1])} UMB out of your private balance to ${a.to || 'your public address'} (fee ${r.fee} UMB). Private balance now ${nf(v.balance)} UMB.`,
        );
        break;
      case 'combine':
        await privTx(
          () => engine.combineShielded(),
          (r, v) =>
            `Combined ${r.notes} notes into one (fee ${r.fee} UMB). You now have ${v.notes.length} note(s) holding ${nf(v.balance)} UMB.`,
        );
        break;
      case 'send': {
        const [to, amt] = [a._[1], a._[2]];
        if (!ADDR_RE.test(to || '') || !(+amt > 0)) die('usage: wallet.js send <umb1… address> <amount>');
        await tx(
          () => engine.send({ to, amount: amt }),
          () => `Sent ${nf(amt)} UMB to ${to}. Balance now ${nf(o().founder.balance)} UMB.`,
        );
        break;
      }
      case 'send-many': {
        const file = a._[1];
        if (!file || !fs.existsSync(file)) die('usage: wallet.js send-many <file of "address,amount" lines>');
        const outputs = fs
          .readFileSync(file, 'utf8')
          .split(/\r?\n/)
          .map((l) => l.replace(/#.*/, '').trim())
          .filter(Boolean)
          .map((l) => {
            const [to, amount] = l.split(/[\s,;]+/);
            if (!ADDR_RE.test(to || '') || !(+amount > 0))
              die(`bad line in ${file}: "${l}" (expected: address,amount)`);
            return { to, amount };
          });
        const total = outputs.reduce((t, x) => t + +x.amount, 0);
        await tx(
          () => engine.sendMany({ outputs }),
          () =>
            `Paid ${outputs.length} recipients ${nf(total)} UMB in one transaction. Balance now ${nf(o().founder.balance)} UMB.`,
        );
        break;
      }
      case 'stake':
      case 'unstake': {
        const amt = a._[1];
        if (!(+amt > 0)) die(`usage: wallet.js ${cmd} <amount>`);
        await tx(
          () => engine[cmd]({ amount: amt }),
          () =>
            cmd === 'stake'
              ? `Staked ${nf(amt)} UMB. Total staked ${nf(o().founder.staked)} UMB.`
              : `Unstaking ${nf(amt)} UMB; it returns to your balance after ${o().params.unbonding} blocks${o().params.unbondingHours >= 1 ? ` (${aboutHours(o().params.unbondingHours)})` : ''}.`,
        );
        break;
      }
      case 'unjail':
        await tx(
          () => engine.unjail(),
          () => 'Unjailed. Your validator is back in the set.',
        );
        break;
      case 'register-webhost': {
        const ep = a._[1];
        const wgPort = a['vpn-port'] !== undefined ? +a['vpn-port'] : undefined;
        await tx(
          () => engine.registerWebhost({ endpoint: ep, wgPort }),
          () =>
            `Registered as a webhost at ${ep}${isWsUrl(ep) ? ' (behind HTTPS)' : ''}${wgPort ? `, offering VPN tunnels (the node must run with --vpn-server ${wgPort})` : ''}.`,
        );
        break;
      }
      case 'webhosts': {
        const hosts = engine.overview().webhosts;
        const live = new Set([...engine.p2p.peers.values()].map((p) => p.wallet));
        const rows = hosts.map((w) => ({
          ...w,
          disguised: isWsUrl(w.endpoint) && w.endpoint.startsWith('wss://'),
          connected: live.has(w.address),
        }));
        out(
          rows
            .map(
              (w) =>
                `${w.address.slice(0, 16)}…  ${w.vpn ? 'VPN ' : 'tunnels'}  ${w.disguised ? 'HTTPS (Apache2)' : 'direct         '}  ${w.connected ? 'connected' : '         '}  ${w.endpoint}${w.you ? '  (you)' : ''}`,
            )
            .join('\n') || 'no webhosts registered yet',
          rows,
        );
        break;
      }
      case 'add-site': {
        if (!a._[1]) die('usage: wallet.js add-site <https://…>');
        await tx(
          () => engine.addSite({ url: a._[1] }),
          () => `Added ${a._[1]} to the decoy list.`,
        );
        break;
      }
      case 'faucet': {
        const start = engine.account.b;
        engine.requestFaucet();
        if (!json) process.stderr.write('Asked the faucet; waiting for test UMB');
        await waitFor(
          () => {
            engine._needProofs = true;
            return engine.account.b > start;
          },
          120_000,
          'for the faucet (is a faucet node running, and has this wallet asked before?)',
        );
        if (!json) process.stderr.write('\n');
        out(`Received ${nf((engine.account.b - start) / 1e6)} test UMB. Balance ${nf(o().founder.balance)} UMB.`, {
          received: (engine.account.b - start) / 1e6,
          balance: o().founder.balance,
        });
        break;
      }
      case 'peers': {
        const ps = engine.p2p.peerList();
        out(
          ps
            .map(
              (p) =>
                `${p.id.slice(0, 18)}…  ${p.url || `${p.host}:${p.port || '-'}`}${p.disguised ? '  (via HTTPS)' : ''}  height ${p.height}${p.wallet ? '  wallet ' + p.wallet.slice(0, 14) + '…' : ''}`,
            )
            .join('\n') || 'no peers',
          ps,
        );
        break;
      }
      case 'vpn': {
        if (a._[1] !== 'on')
          die(
            'usage: wallet.js vpn on [--kill-switch] [--one-hop|--three-hop] [--steady 1|2|5] [--light-pad|--no-pad] [--allow-ads] [--check] [--via wss://domain/secret]   (stops when you press Ctrl+C)\n       wallet.js vpn check',
          );
        const root = path.resolve(__dirname, '..');
        try {
          if (a['allow-ads'] && engine.vpn && engine.vpn.names) engine.vpn.names.setBlock(false);
          if (engine.setVpnSteady) engine.setVpnSteady({ mbit: a.steady === undefined ? 0 : +a.steady });
          await engine.vpnEnable({ killSwitch: !!a['kill-switch'], twoHop: !a['one-hop'], threeHop: !!a['three-hop'], pad: a['no-pad'] ? 'off' : !a['light-pad'] });
        } catch (e) {
          die(
            e.message === 'helper-missing'
              ? process.platform === 'win32'
                ? `the VPN helper is not installed. Install WireGuard for Windows (wireguard.com/install), then once, in an administrator PowerShell:\n  powershell -ExecutionPolicy Bypass -File "${path.join(root, 'deploy', 'vpn', 'windows', 'install-helper-windows.ps1')}" <the SID that "whoami /user" shows>`
                : `the VPN helper is not installed. Install it once with:\n  sudo bash "${root}/deploy/vpn/install-helper-${process.platform === 'darwin' ? 'macos' : 'linux'}.sh" "$(command -v node)" "${root}/scripts/vpn-helper.js" "$USER"`
              : e.message,
          );
        }
        const vpnHosts = engine.overview().webhosts.filter((w) => w.vpn && !w.you);
        const https = vpnHosts.filter((w) => String(w.endpoint).startsWith('wss://')).length;
        console.log(
          `System VPN on${a['kill-switch'] ? ' with kill switch' : ''}. ${a.via ? `Using only the webhost at ${a.via}.` : `${vpnHosts.length} webhost(s) offer a VPN, ${https} of them behind HTTPS (Apache2).`} Ctrl+C turns it off.`,
        );
        if (!a.via && !vpnHosts.length)
          console.log(
            'No webhost offers a VPN yet, so no tunnel can open. A webhost needs: node --vpn-server, then register-webhost … --vpn-port.',
          );
        {
          // the firewall next to the tunnel, or why there is none
          const fw = engine.vpn.info().firewall;
          const why = String(fw.reason || '');
          console.log(
            fw.on
              ? "Firewall on: the internet is blocked from now until the first tunnel opens (kill switch). Umbra's own links stay open."
              : fw.available
                ? 'Firewall ready: it is loaded with each tunnel, and only the tunnel, your local network and Umbra nodes may then leave this computer.'
                : why === 'old-helper'
                  ? `No firewall: the VPN helper on this computer is from before it. Install it again to get it:\n  sudo bash "${root}/deploy/vpn/install-helper-linux.sh" "$(command -v node)" "${root}/scripts/vpn-helper.js" "$USER"`
                  : `No firewall next to the tunnel (${why || 'not available'}): the VPN works on routes alone${a['kill-switch'] ? ', and the kill switch blocks between tunnels only' : ''}.`,
          );
        }
        const t = () => new Date().toTimeString().slice(0, 8);
        let checked = !a.check;
        engine.on('vpn', (v) => {
          if (v.state === 'connected' && !checked) {
            // --check: look for leaks once, a moment after the first tunnel is up
            checked = true;
            setTimeout(
              () =>
                engine
                  .vpnCheck()
                  .then((r) => console.log(`${t()}  Leak check:\n${leakText(r)}`))
                  .catch((e) => console.log(`${t()}  Leak check failed: ${e.message}`)),
              3000,
            );
          }
          if (v.state === 'connected')
            console.log(
              `${t()}  VPN: connected via ${v.via}${v.entry ? ' (two hops)' : ''}, inside HTTPS to ${v.webhostIp} (looks like a website visit); Umbra's own links and the payments that show your address stay outside the tunnel`,
            );
          else if (v.state === 'switching')
            console.log(
              'Between two webhosts: traffic waits for the next tunnel (a minute at most, without --kill-switch)',
            );
          else if (v.state === 'blocked')
            console.log(`${t()}  VPN: tunnel ended; kill switch is blocking traffic until the next one`);
          else console.log(`${t()}  VPN: ${v.state}${v.error ? ' - ' + v.error : v.why ? ' - ' + v.why : ''}`);
        });
        return; // keep running
      }
      case 'addresses': {
        if (a.find) {
          const f = await engine.findUsedAddresses();
          if (!json)
            console.log(
              f.found.length
                ? `Found ${f.found.length} used receive address(es).`
                : 'No more used receive addresses found.',
            );
        }
        await sleep(1500); // the first proofs for the extra addresses
        const r = engine.receiveAddresses().addresses;
        out(
          r
            .map(
              (x) =>
                `${String(x.index).padStart(4)}  ${x.address}  ${x.balance === null ? '…' : nf(x.balance) + ' UMB'}${x.label ? '  ' + x.label : ''}`,
            )
            .join('\n'),
          r,
        );
        break;
      }
      case 'pay': {
        if (!a._[1]) die('usage: wallet.js pay <umbra:… request> [--amount <n>] [--note <text>] [--from <index>]');
        const info = engine.readRequest({ request: a._[1] });
        const amt = a.amount !== undefined ? a.amount : info.amount;
        if (+(a.from || 0) >= 1) {
          // from a receive address: the main account's nonce doesn't move, so don't wait on it
          const r = engine.payRequest({
            request: a._[1],
            amount: a.amount,
            note: a.note === true ? '' : a.note,
            fromIndex: +a.from,
          });
          out(`Submitted ${r.id}: ${nf(amt)} UMB from receive address #${a.from}.`, r);
          break;
        }
        await tx(
          () =>
            engine.payRequest({
              request: a._[1],
              amount: a.amount,
              note: a.note === true ? '' : a.note,
              fromIndex: +(a.from || 0),
            }),
          () =>
            `Paid ${nf(amt)} UMB to ${info.label ? info.label + ' (' + info.address + ')' : info.address}${a.note ? ' with a private note' : ''}.`,
        );
        break;
      }
      case 'send-from': {
        const [idx, to, amt] = [+a._[1], a._[2], a._[3]];
        if (!(idx >= 1) || !ADDR_RE.test(to || '') || !(+amt > 0))
          die('usage: wallet.js send-from <index> <address> <amount>');
        await sleep(1500);
        const r = engine.sendFrom({ fromIndex: idx, to, amount: amt });
        out(`Submitted ${r.id} from receive address #${idx}.`, r);
        break;
      }
      case 'sweep': {
        const idx = +a._[1];
        if (!(idx >= 1)) die('usage: wallet.js sweep <index>');
        await sleep(1500);
        const r = engine.sweep({ index: idx });
        out(`Moving receive address #${idx}'s coins to the main account (${r.id}).`, r);
        break;
      }
      case 'shared':
      case 'shared-follow': {
        if (a._[1]) engine.sharedFollow({ account: a._[1] });
        await sleep(2500);
        const list = engine.sharedAccounts().accounts.filter((x) => !a._[1] || x.address === a._[1]);
        out(
          list
            .map((x) =>
              [
                `${x.address}  ${x.balance === null ? '…' : nf(x.balance) + ' UMB'}  ${x.exists ? `${x.need} of ${x.members.length} approvals` : x.loaded ? 'not found' : 'checking…'}`,
                ...(x.members || []).map((m) => `    member ${m}${m === engine.wallet.address ? '  (you)' : ''}`),
                ...(x.open || []).map(
                  (p) =>
                    `    #${p.id} ${p.kind === 'payment' ? `pay ${nf(p.amount)} UMB to ${p.to}` : `members -> ${p.members.length}, need ${p.need}`}  approved by ${p.approvals.length}, needs ${p.missing} more  (expires at block ${p.expiresAt})`,
                ),
              ].join('\n'),
            )
            .join('\n\n') || 'no shared accounts followed yet (shared-follow <account>)',
          list,
        );
        break;
      }
      case 'shared-create': {
        if (!a.members || !(+a.need >= 1))
          die('usage: wallet.js shared-create --members <a,b,c> --need <n> [--amount <n>]');
        let made;
        await tx(
          () => (made = engine.sharedCreate({ members: String(a.members), need: +a.need, amount: a.amount })),
          () =>
            `Created shared account ${made.account} (${a.need} approvals needed). Share its address with the other members.`,
        );
        break;
      }
      case 'shared-propose': {
        const [acct, to, amt] = [a._[1], a._[2], a._[3]];
        if (!ADDR_RE.test(acct || '') || !ADDR_RE.test(to || '') || !(+amt > 0))
          die('usage: wallet.js shared-propose <account> <to> <amount>');
        await tx(
          () => engine.sharedPropose({ account: acct, to, amount: amt }),
          () =>
            `Proposed paying ${nf(amt)} UMB to ${to}. Other members approve with: shared-approve ${acct} <id> (see: shared ${acct}).`,
        );
        break;
      }
      case 'shared-members': {
        if (!ADDR_RE.test(a._[1] || '') || !a.members || !(+a.need >= 1))
          die('usage: wallet.js shared-members <account> --members <a,b,c> --need <n>');
        await tx(
          () => engine.sharedProposeMembers({ account: a._[1], members: String(a.members), need: +a.need }),
          () => 'Proposed the new member list. It applies once enough members approve.',
        );
        break;
      }
      case 'shared-approve':
      case 'shared-cancel': {
        if (!ADDR_RE.test(a._[1] || '') || !(+a._[2] >= 1)) die(`usage: wallet.js ${cmd} <account> <id>`);
        await tx(
          () => engine[cmd === 'shared-approve' ? 'sharedApprove' : 'sharedCancel']({ account: a._[1], id: +a._[2] }),
          () => (cmd === 'shared-approve' ? `Approved proposal #${a._[2]}.` : `Cancelled proposal #${a._[2]}.`),
        );
        break;
      }
      case 'upgrades': {
        await sleep(1500);
        const u = engine.upgrades();
        out(
          u.features
            .map(
              (f) =>
                `${f.name.padEnd(16)} ${f.state}${f.since !== undefined ? ' since block ' + f.since : ''}  ${f.title}`,
            )
            .join('\n'),
          u,
        );
        break;
      }
      case 'watch':
        show();
        console.log('Watching; Ctrl+C to stop.');
        engine.on('block', (b) =>
          console.log(
            `${new Date().toTimeString().slice(0, 8)}  block ${b.height}  ${b.txCount} tx  ${b.commitSigs} signatures`,
          ),
        );
        return; // keep running
      default:
        die(`unknown command "${cmd}". Run: node scripts/wallet.js help`);
    }
    finish(0);
  } catch (e) {
    if (!json) process.stderr.write('\n');
    console.error('error: ' + e.message);
    finish(1);
  }
})().catch((e) => die(e.message));
