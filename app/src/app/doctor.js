'use strict';
/**
 * "Find the problem" on the VPN page: what usually keeps the VPN from working, looked for on this
 * computer, said in plain words, each with the button that sets it right where Umbra can.
 *
 * look()     collects the facts. Nothing is asked of the network, and nothing is changed
 * examine()  facts -> findings: { id, level: "problem" | "maybe", title, text, fix: { id, label } | null }
 *
 * A fix never happens by itself: some of them give up a choice the user made (two hops, a country),
 * and nothing here turns a protection of the system off. What only the user can do (another VPN
 * program, Smart App Control) is said, without a button.
 */
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const OTHER_VPN =
  /nord(lynx|vpn)|proton|mullvad|expressvpn|surfshark|cyberghost|windscribe|privateinternet|openvpn|\btap\b|tap-windows|^tun\d|^wg\d|^ppp\d|tunnelbear|hotspot ?shield|cloudflare ?warp|anyconnect|cisco|forti(client|net)|globalprotect|pangp|pulse ?secure|softether/i;
const CLOCK_MS = 10 * 60_000; // what light/client.js allows

/** Names of network interfaces that belong to another VPN and are up. */
function otherVpns(ifaces) {
  return Object.entries(ifaces)
    .filter(
      ([name, a]) =>
        !/umbra/i.test(name) && OTHER_VPN.test(name) && (a || []).some((x) => !x.internal && x.family === 'IPv4'),
    )
    .map(([name]) => name);
}

const run = (file, args) =>
  new Promise((resolve) => {
    execFile(file, args, { timeout: 8000, windowsHide: true }, (e, out) => resolve(String(out || '')));
  });

/** The helper's service and Smart App Control, as Windows shows them to anybody. */
async function windowsFacts(exec = run) {
  const sys = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
  const [state, conf, sac] = await Promise.all([
    exec(path.join(sys, 'sc.exe'), ['query', 'UmbraVpnHelper']),
    exec(path.join(sys, 'sc.exe'), ['qc', 'UmbraVpnHelper']),
    exec(path.join(sys, 'reg.exe'), [
      'query',
      'HKLM\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy',
      '/v',
      'VerifiedAndReputablePolicyState',
    ]),
  ]);
  // (numbers, not words: Windows says those in the user's language)
  const n = /:\s+(\d)\s+[A-Z_]+\s*$/m.exec(
    state.split(/\r?\n/).find((l) => /STATE|:\s+\d\s+(RUNNING|STOPPED|START|STOP|PAUSE)/.test(l)) || '',
  );
  const service = !n ? 'none' : n[1] === '4' ? 'running' : /:\s+4\s+DISABLED/.test(conf) ? 'disabled' : 'stopped';
  const v = /0x([0-9a-f]+)/i.exec(sac);
  return { service, smartAppControl: v ? parseInt(v[1], 16) === 1 : false };
}

/** engine: the light wallet's; always: src/app/always-on.js or null. */
async function look({
  engine,
  always = null,
  platform = process.platform,
  ifaces = os.networkInterfaces(),
  exec = run,
  now = Date.now(),
}) {
  const v = engine.vpn;
  const st = await engine.vpnStatus();
  const hosts = [...engine.webhosts.values()].filter((w) => w && w.wg).length;
  const peers = [...engine.p2p.peers.values()];
  const head = engine.lc && engine.lc.trusted;
  const best = Math.max(0, ...peers.map((p) => p.height || 0));
  return {
    platform,
    ...(platform === 'win32' ? await windowsFacts(exec) : {}),
    helper: !!(st.probe && st.probe.helper),
    helperVersion: st.helperVersion || null,
    wireguard: !(st.probe && st.probe.wireguard === false),
    enabled: !!v.enabled,
    state: st.state,
    error: st.error || null,
    twoHop: !!v.twoHop,
    killSwitch: !!v.killSwitch,
    firewall: st.firewall || {},
    holding: !!(always && always.view().holding),
    country: (st.countries && st.countries.want) || null,
    countryHosts:
      st.countries && st.countries.want
        ? (st.countries.list.find((x) => x.cc === st.countries.want) || { n: 0 }).n
        : null,
    stay: !!st.stay,
    why: st.why || null,
    // online at all: an interface of its own address, and nodes on the other end
    network: Object.values(ifaces).some((a) =>
      (a || []).some((x) => !x.internal && !/^169\.254\.|^fe80:/i.test(x.address)),
    ),
    others: otherVpns(ifaces),
    peers: peers.length,
    linked: peers.filter((p) => p.wallet && (engine.webhosts.get(p.wallet) || {}).wg).length,
    hosts,
    // a clock that is behind sees blocks "from the future"; one that is ahead sees only old ones
    clockBehind: !!(engine.lc && engine.lc.futureAt && now - engine.lc.futureAt < 5 * 60_000),
    clockAhead: !!(head && peers.length && best && head.height >= best - 1 && now - head.timestamp > CLOCK_MS),
    checkpoint: !!(engine.trustStatus && engine.trustStatus().needsCheckpoint),
  };
}

function examine(f) {
  const out = [];
  const add = (id, level, title, text, fix = null) => out.push({ id, level, title, text, fix });
  const win = f.platform === 'win32';
  const REPAIR = { id: 'helper', label: 'Reinstall VPN helper' };

  if (!f.network)
    add(
      'offline',
      'problem',
      'This computer is not connected to a network',
      'Connect to Wi-Fi or plug in the cable, then try again.',
    );
  if (!f.enabled && (f.firewall.on || f.holding))
    add(
      'blocked',
      'problem',
      'The internet is blocked while the VPN is off',
      f.holding
        ? '"Always on" keeps this computer offline until the VPN is up. Turn the VPN on, or let the computer online without it.'
        : 'The kill switch was left on. This lets the internet through again.',
      { id: 'unblock', label: 'Let the internet through' },
    );
  if (win && !f.wireguard)
    add('wireguard', 'problem', 'WireGuard is missing', 'The VPN needs WireGuard for Windows.', {
      id: 'wireguard',
      label: 'Install WireGuard',
    });
  if (!f.helper) {
    const sac = win && f.smartAppControl;
    const text = sac
      ? "Smart App Control is on. It blocks programs that aren't signed, and Umbra's helper isn't signed yet. Umbra can't change that: the VPN works here once Umbra is signed, or if you decide to turn Smart App Control off in Windows Security."
      : f.service === 'disabled'
        ? 'Its service was switched off on this computer. Installing it again switches it back on.'
        : f.service === 'stopped'
          ? "It is installed and not running. If installing it again doesn't help, look for umbra-vpn-helper in your antivirus."
          : f.service === 'running'
            ? 'It runs, but belongs to another user of this computer or does not answer. Install it again as the user who wants the VPN.'
            : 'The VPN needs a small helper that is installed once, with an administrator.';
    add(
      'helper',
      'problem',
      f.service && f.service !== 'none' ? 'The VPN helper does not run' : 'The VPN helper is not installed',
      text,
      sac ? null : f.service && f.service !== 'none' ? REPAIR : { ...REPAIR, label: 'Install VPN helper' },
    );
  } else if (f.helperVersion && f.helperVersion < (f.platform === 'darwin' ? 5 : 6))
    add(
      'old-helper',
      'problem',
      'The VPN helper is from an older Umbra',
      win
        ? 'The newer one checks every packet as it leaves, not only the start of a connection.'
        : 'It can lose the connection when the webhost changes.',
      REPAIR,
    );
  else if (f.helperVersion && f.helperVersion < 8)
    add(
      'old-helper',
      'maybe',
      'A newer VPN helper runs three circuits at once',
      'With it, the websites you open are spread over three separate tunnels through different webhosts, so no exit sees all of them; open connections also finish in the tunnel they began in when the webhost changes.',
      REPAIR,
    );

  if (f.others.length)
    add(
      'other-vpn',
      'maybe',
      'Another VPN seems to be on',
      `Two VPNs at once usually block each other. Turn this one off in its own program: ${f.others.slice(0, 3).join(', ')}.`,
    );
  if (f.clockBehind || (f.clockAhead && !f.clockBehind))
    add(
      'clock',
      'problem',
      f.clockBehind ? "This computer's clock is behind" : "This computer's clock seems to be ahead",
      win
        ? 'Umbra refuses blocks that do not fit the time, so it cannot follow the network. This has Windows set the clock from its time server.'
        : 'Umbra refuses blocks that do not fit the time, so it cannot follow the network. Turn on "set time automatically" in the system settings.',
      win ? { id: 'clock', label: 'Set the clock' } : null,
    );
  if (f.checkpoint)
    add(
      'checkpoint',
      'problem',
      'This wallet was away for too long',
      'It needs a checkpoint before it can follow the network again. Home shows where to enter one.',
    );
  if (f.network && !f.peers && !f.clockBehind)
    add(
      'no-nodes',
      'problem',
      'No node of the network can be reached',
      'A firewall, an antivirus or a public Wi-Fi with a sign-in page can cause this. Open a website to see whether you are online, allow Umbra in your antivirus, then search again.',
      { id: 'search', label: 'Search for nodes again' },
    );

  const ready = f.helper && f.wireguard && f.peers > 0;
  if (ready && !f.enabled && !out.length)
    add('off', 'problem', 'The VPN is off', 'Everything it needs is there.', { id: 'on', label: 'Turn the VPN on' });
  if (ready && f.enabled && f.state !== 'connected') {
    if (f.error)
      add(
        'refused',
        'problem',
        'The last try failed',
        f.error[0].toUpperCase() + f.error.slice(1) + (/[.!?]$/.test(f.error) ? '' : '.'),
        REPAIR,
      );
    if (f.twoHop)
      add(
        'two-hops',
        'maybe',
        'Two hops can be hard to find',
        'It needs two webhosts at different places that both run 1.11.0 or later. With one hop, one webhost sees both you and your traffic.',
        { id: 'one-hop', label: 'Use one hop' },
      );
    if (f.country && !f.countryHosts)
      add('country', 'problem', 'No webhost is known in the country you chose', 'Any country is easier to find.', {
        id: 'any-country',
        label: 'Use any country',
      });
    else if (f.country)
      add(
        'country',
        'maybe',
        'Only one country is allowed',
        `You chose a country with ${f.countryHosts} webhost${f.countryHosts > 1 ? 's' : ''}, and none of them may be free.`,
        {
          id: 'any-country',
          label: 'Use any country',
        },
      );
    if (!f.hosts)
      add(
        'no-hosts',
        'maybe',
        'This wallet has not found the webhosts yet',
        'That takes up to a minute after opening it. After that, search again.',
        {
          id: 'search',
          label: 'Search again',
        },
      );
    else
      add(
        'search',
        'maybe',
        f.linked ? 'The webhosts it is linked to gave no tunnel' : 'It is not linked to a webhost with a VPN',
        (f.why ? f.why[0].toUpperCase() + f.why.slice(1) + '. ' : '') +
          'This drops the nodes it is linked to and looks for others.',
        { id: 'search', label: 'Try other webhosts' },
      );
  }
  // (a repair needs the VPN off, and a kill switch is off with it: say so before the button is pressed)
  for (const x of out)
    if (f.enabled && x.fix && ['helper', 'wireguard'].includes(x.fix.id))
      x.text += ' The VPN and its kill switch are off during the repair, so traffic goes out directly for that time.';
  return out;
}

/**
 * One of the buttons. repair(what): main.js's repairs, with the system's administrator prompt;
 * setClock(): the same for the clock. Gives { said }, or throws what went wrong.
 */
async function fix(id, { engine, always = null, repair, setClock, platform = process.platform }) {
  const v = engine.vpn;
  const was = { killSwitch: v.killSwitch, twoHop: v.twoHop, pad: v.pad };
  const on = v.enabled;
  const off = async () => {
    await engine.vpnDisable();
    if (v.status.state === 'error') throw new Error(v.status.error);
  };
  switch (id) {
    case 'helper':
    case 'wireguard': {
      if (on) await off();
      let said;
      let err = null;
      try {
        ({ said } = await repair(id));
      } catch (e) {
        err = e;
      }
      if (on)
        try {
          await engine.vpnEnable(was);
          if (!err) said += ' The VPN is on again. Give it a minute.';
        } catch (_) {
          // the user had it on: never leave them thinking that it still is
          throw new Error(`${err ? err.message : said} The VPN is off now.`);
        }
      if (err) throw err;
      return { said };
    }
    case 'clock':
      if (platform !== 'win32') throw new Error('this is for Windows');
      return { said: await setClock() };
    case 'unblock':
      if (on) throw new Error('Turn the VPN off first');
      if (always) await always.release();
      await off();
      if (v.fw.on) throw new Error('The block is still there: it may belong to another Umbra on this computer');
      return { said: 'The internet is open again.' };
    case 'one-hop':
      // (without turning it off in between: the kill switch stays up)
      if (on) await engine.vpnEnable({ ...was, twoHop: false });
      if (always) always.used({ ...was, twoHop: false });
      return { said: 'Now with one hop. Give it a minute.' };
    case 'any-country':
      engine.setVpnCountry({ cc: null });
      return { said: 'Any country will do now. Give it a minute.' };
    case 'search':
      return {
        said: engine.findOthers().searching
          ? 'Looking for other nodes. Give it a minute.'
          : 'The VPN is connected now.',
      };
    default:
      throw new Error('unknown repair');
  }
}

module.exports = { look, examine, fix, windowsFacts, otherVpns };
