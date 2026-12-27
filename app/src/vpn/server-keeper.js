'use strict';
/**
 * Keeps a webhost's VPN running (Linux servers): installs what it needs where that is missing,
 * starts it, tries again when it could not, and says in the log what is wrong and what to do.
 *
 * Who runs it: a node started with --vpn-server, and one whose wallet is registered on the chain
 * as a webhost with a VPN (the wallet's "register-webhost ... --vpn-port"), also when that
 * happens while the node runs. Without this such a webhost was listed for the VPN, had none, and
 * its customers waited. --no-vpn-server: never. --no-vpn-install: nothing is installed.
 *
 * Rights: WireGuard's interface and the firewall need root. A node that is not root uses sudo
 * where that asks for no password, for these commands only; the node itself stays what it is.
 * Nothing here waits for the VPN: a validator takes part in the chain from the start.
 */
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { VpnServer, realExec, IFACE } = require('./server');

const LOOK_MS = 60_000; // how often a node looks whether it became a webhost
const AGAIN_MS = 10 * 60_000; // after a try that failed
const INSTALL_MS = 10 * 60_000;
const BIN = ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'];
const NEEDS = ['wg', 'iptables', 'ip'];

/** Each system's own installer, with the packages' names there. Never with a choice left to a prompt. */
const INSTALLERS = [
  {
    // (needrestart, which Ubuntu runs after an install, could restart this very node)
    cmd: 'apt-get',
    env: ['DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_SUSPEND=1'],
    first: ['-q', '-o', 'DPkg::Lock::Timeout=300', 'update'],
    args: ['-q', '-y', '-o', 'DPkg::Lock::Timeout=300', '--no-install-recommends', 'install'],
    names: ['wireguard-tools', 'iptables', 'iproute2'],
  },
  { cmd: 'dnf', args: ['-q', '-y', 'install'], names: ['wireguard-tools', 'iptables', 'iproute'] },
  { cmd: 'yum', args: ['-q', '-y', 'install'], names: ['wireguard-tools', 'iptables', 'iproute'] },
  { cmd: 'zypper', args: ['-n', '-q', 'install'], names: ['wireguard-tools', 'iptables', 'iproute2'] },
  { cmd: 'apk', args: ['add', '-q'], names: ['wireguard-tools', 'iptables', 'iproute2'] },
  { cmd: 'pacman', args: ['-S', '--noconfirm', '--needed'], names: ['wireguard-tools', 'iptables', 'iproute2'] },
];

/** Whether a program is on this computer. (looked for by name only: a user's PATH often lacks the sbin folders) */
const onDisk = (cmd) =>
  [...new Set([...(process.env.PATH || '').split(path.delimiter), ...BIN])].some((d) => {
    try {
      return !!d && fs.statSync(path.join(d, cmd)).isFile();
    } catch (_) {
      return false;
    }
  });

/** How this process may run a command as root: 'root', 'sudo', or why it can't. */
function rights({ uid = process.getuid ? process.getuid() : -1, has = onDisk } = {}) {
  if (uid === 0) return Promise.resolve({ how: 'root' });
  if (!has('sudo')) return Promise.resolve({ how: null, why: 'this node does not run as root' });
  return new Promise((resolve) => {
    execFile('sudo', ['-n', 'true'], { timeout: 10_000 }, (e, _out, err) =>
      resolve(
        !e
          ? { how: 'sudo' }
          : {
              how: null,
              why: /no new privileges/i.test(String(err))
                ? 'this node does not run as root, and its service forbids it to use sudo (NoNewPrivileges)'
                : 'this node does not run as root, and sudo asks for a password',
            },
      ),
    );
  });
}
const byHand = `Install it by hand (Ubuntu, Debian: sudo apt install wireguard-tools iptables) and run the node as root (deploy/umbra-webhost.service), or let its user use sudo without a password`;

class ServerKeeper {
  /**
   * wanted(): the UDP port to serve, or null while this node is no VPN webhost.
   * use(server): the engine takes the server it is given into its mesh.
   * @param {{ dataDir: string, wanted: () => number|null, use: (s: VpnServer) => void,
   *   log: (kind: string, text: string) => void, server?: VpnServer|null, install?: boolean,
   *   exec?: any, rightsOf?: any, has?: (cmd: string) => boolean, lookMs?: number, againMs?: number }} o
   */
  constructor({
    dataDir,
    wanted,
    use,
    log,
    server = null,
    install = true,
    exec = realExec,
    rightsOf = rights,
    has = onDisk,
    lookMs = LOOK_MS,
    againMs = AGAIN_MS,
  }) {
    Object.assign(this, { dataDir, wanted, use, log, server, install, exec, rightsOf, has, lookMs, againMs });
    this.why = null; // why there is no VPN right now
    this.next = 0;
    this.busy = null;
    this.stopped = false;
  }

  start() {
    this.timer = setInterval(() => this.look(), this.lookMs);
    this.timer.unref?.();
    return this.look();
  }
  stop() {
    this.stopped = true;
    clearInterval(this.timer);
    return this.server ? this.server.stop() : Promise.resolve();
  }

  /** One look: is a VPN due, and is it there? Never throws. */
  look() {
    if (this.busy) return this.busy;
    if (this.stopped || (this.server && this.server.up) || Date.now() < this.next) return Promise.resolve();
    const port = this.wanted();
    if (!port) return Promise.resolve();
    this.busy = this._bring(port)
      .then(() => {
        this.why = null;
        this.log('net', `System VPN server up on UDP ${port}`);
      })
      .catch((e) => {
        if (this.stopped) return;
        this.why = e.message;
        this.next = Date.now() + this.againMs;
        this.log(
          'error',
          `THE VPN OF THIS WEBHOST IS NOT RUNNING, so it can serve no VPN customer: ${e.message}. Next try in ${Math.round(this.againMs / 60_000)} minutes.`,
        );
      })
      .finally(() => {
        this.busy = null;
      });
    return this.busy;
  }

  async _bring(port) {
    const may = await this.rightsOf({ has: this.has });
    if (!may.how) throw new Error(`${may.why}. ${byHand}`);
    // (what a command reads as /dev/stdin comes from a pipe that root made: Ubuntu's rules for wg let it
    // open no file of another user, though it runs as root)
    const asRoot = (cmd, args, input) =>
      input === undefined ? ['-n', cmd, ...args] : ['-n', '/bin/sh', '-c', 'cat | "$@"', 'sh', cmd, ...args];
    const exec =
      may.how === 'sudo'
        ? (cmd, args, input, o) => this.exec('sudo', asRoot(cmd, args, input), input, o)
        : (cmd, args, input, o) => this.exec(cmd, args, input, o);
    const missing = NEEDS.filter((x) => !this.has(x));
    if (missing.length) await this._install(missing, exec);
    if (this.stopped) throw new Error('the node is stopping');
    if (!this.server) this.server = new VpnServer({ dataDir: this.dataDir, port });
    this.server.exec = exec;
    await this._notAnothers(exec);
    await this.server.start();
    if (this.stopped) return void (await this.server.stop());
    this.use(this.server);
  }

  /** A second node on this server has its own keys and would take the first one's interface down. */
  async _notAnothers(exec) {
    let pub = '';
    try {
      pub = (await exec('wg', ['show', IFACE, 'public-key'])).trim();
    } catch (_) {
      return; // no such interface: the usual case
    }
    if (pub && pub !== this.server.keys.publicKey)
      throw new Error(
        `another node on this server runs the VPN already (interface ${IFACE}). One webhost with a VPN per server; if no other runs, remove the old interface: sudo ip link del ${IFACE}`,
      );
  }

  async _install(missing, exec) {
    const what = missing.join(', ');
    if (!this.install) throw new Error(`${what} missing, and --no-vpn-install is set. ${byHand}`);
    const by = INSTALLERS.find((x) => this.has(x.cmd));
    if (!by) throw new Error(`${what} missing, and this system's package installer is not known. ${byHand}`);
    this.log(
      'net',
      `This webhost offers the VPN and ${what} is missing: installing ${by.names.join(', ')} (${by.cmd})`,
    );
    const run = (args) =>
      by.env
        ? exec('env', [...by.env, by.cmd, ...args], undefined, { timeout: INSTALL_MS })
        : exec(by.cmd, args, undefined, { timeout: INSTALL_MS });
    try {
      // (an old list is no reason to stop: the packages may still be found with it)
      if (by.first) await run(by.first).catch(() => {});
      await run([...by.args, ...by.names]);
    } catch (e) {
      throw new Error(`${what} could not be installed: ${e.message.trim().split('\n').pop().slice(0, 300)}. ${byHand}`);
    }
    const still = NEEDS.filter((x) => !this.has(x));
    if (still.length) throw new Error(`${still.join(', ')} still missing after the installation. ${byHand}`);
    this.log('net', 'WireGuard is installed');
  }

  info() {
    return { ...(this.server ? this.server.info() : { up: false, clients: 0 }), why: this.why };
  }
}

module.exports = { ServerKeeper, rights, onDisk, INSTALLERS };
