#!/usr/bin/env node
'use strict';
/*
 * Umbra VPN helper - the only part of Umbra that runs with administrator rights.
 *
 * The desktop app is NOT root, but switching the computer's traffic into a
 * WireGuard tunnel needs root. This small daemon runs as root, listens on a local
 * socket that only the installing user's group can open, and accepts exactly five
 * commands: up, set-peer, clear-peer, down, status. Every field is validated
 * against strict patterns and the config file is written by the helper itself;
 * commands run with execFile (no shell), so nothing the app sends can become a
 * shell command.
 *
 * This file is self-contained (Node built-ins only) so the installer can copy it
 * to a root-owned folder where the unprivileged app cannot modify it.
 *
 * Install: deploy/vpn/install-helper-linux.sh or install-helper-macos.sh
 */
const fs = require('fs');
const net = require('net');
const path = require('path');
const { execFile } = require('child_process');

const IFACE = 'umbra0';
const KEY_RE = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/;
const IP_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const EP_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}:\d{1,5}$/; // IPv4:port only, resolved by the app
const okKey = (k) => typeof k === 'string' && KEY_RE.test(k);
const okIp = (s) => typeof s === 'string' && IP_RE.test(s);
const CIDR_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(3[0-2]|[12]?\d)$/;
const okAllowed = (a) =>
  a === undefined ||
  (Array.isArray(a) && a.length >= 1 && a.length <= 400 && a.every((c) => c === '::/0' || CIDR_RE.test(c)));
const allowedOf = (p) => p.allowed || ['0.0.0.0/0', '::/0'];
const okEp = (s) => typeof s === 'string' && EP_RE.test(s) && +s.split(':')[1] > 0 && +s.split(':')[1] < 65536;

function realExec(cmd, args, input) {
  return new Promise((resolve, reject) => {
    const p = execFile(cmd, args, { timeout: 20_000 }, (err, stdout, stderr) =>
      err ? reject(new Error(`${cmd} ${args[0] || ''}: ${String(stderr || err.message).trim()}`)) : resolve(stdout),
    );
    if (input !== undefined) {
      p.stdin.write(input);
      p.stdin.end();
    }
  });
}

class VpnHelper {
  constructor({
    confDir = process.platform === 'darwin' ? '/usr/local/etc/wireguard' : '/etc/wireguard',
    exec = realExec,
  } = {}) {
    this.confDir = confDir;
    this.exec = exec;
    this.state = { up: false, peer: null, killSwitch: false, address: null };
    this.iface = null; // interface settings kept for a restart when the route mode changes
    this.allowed = null; // AllowedIPs the routes currently match
    this.queue = Promise.resolve();
  }

  /**
   * Run one command after the previous one has finished, whoever sent it. Two at once (a
   * "down" while an "up" is still bringing the interface up) could leave the interface,
   * its routes and the kill switch in a mixed state.
   */
  run(cmd) {
    const p = this.queue.then(() => this.handle(cmd));
    this.queue = p.catch(() => {});
    return p;
  }

  /**
   * When the tunnel moves to another webhost the set of addresses kept outside it
   * changes too, so the system routes must change with it (wg-quick only sets them
   * at "up"). New routes are added before old ones are removed: no gap where traffic
   * could leave outside the tunnel.
   */
  async _updateRoutes(oldList, newList, phase) {
    const v4 = (l) => new Set((l || []).filter((c) => c !== '::/0'));
    const o = v4(oldList);
    const n = v4(newList);
    const add = phase === 'remove' ? [] : [...n].filter((c) => !o.has(c));
    const del = phase === 'add' ? [] : [...o].filter((c) => !n.has(c));
    if (!add.length && !del.length) return;
    if (process.platform === 'darwin') {
      const ifn = fs.readFileSync(`/var/run/wireguard/${IFACE}.name`, 'utf8').trim();
      if (!/^utun\d+$/.test(ifn)) throw new Error('cannot find the tunnel interface');
      for (const c of add)
        await this.exec('route', ['-q', '-n', 'add', '-inet', c, '-interface', ifn]).catch(() =>
          this.exec('route', ['-q', '-n', 'change', '-inet', c, '-interface', ifn]),
        );
      for (const c of del)
        await this.exec('route', ['-q', '-n', 'delete', '-inet', c, '-interface', ifn]).catch(() => {});
    } else {
      for (const c of add) await this.exec('ip', ['-4', 'route', 'replace', c, 'dev', IFACE]);
      for (const c of del) await this.exec('ip', ['-4', 'route', 'del', c, 'dev', IFACE]).catch(() => {});
    }
  }

  _conf(c) {
    const lines = ['[Interface]', `PrivateKey = ${c.privateKey}`, `Address = ${c.address}/32`];
    // wg-quick sets DNS through resolvconf on Linux; only ask for it where it will work
    const canDns =
      process.platform === 'darwin' ||
      ['/usr/sbin/resolvconf', '/sbin/resolvconf', '/usr/bin/resolvconf'].some((f) => fs.existsSync(f));
    if (c.dns && canDns) lines.push(`DNS = ${c.dns}`);
    lines.push(
      '',
      '[Peer]',
      `PublicKey = ${c.peer.publicKey}`,
      `PresharedKey = ${c.peer.psk}`,
      `Endpoint = ${c.peer.endpoint}`,
      `AllowedIPs = ${allowedOf(c.peer).join(', ')}`,
      'PersistentKeepalive = 25',
      '',
    );
    return lines.join('\n');
  }

  _checkPeer(p) {
    if (!p || !okKey(p.publicKey) || !okKey(p.psk) || !okEp(p.endpoint) || !okAllowed(p.allowed))
      throw new Error('invalid peer');
  }

  async handle(cmd) {
    switch (cmd && cmd.op) {
      case 'status':
        return {
          ...this.state,
          peer: this.state.peer && { publicKey: this.state.peer.publicKey, endpoint: this.state.peer.endpoint },
        };
      case 'up': {
        if (!okKey(cmd.privateKey) || !okIp(cmd.address) || (cmd.dns && !okIp(cmd.dns)))
          throw new Error('invalid interface settings');
        this._checkPeer(cmd.peer);
        if (this.state.up) await this.handle({ op: 'down' });
        fs.mkdirSync(this.confDir, { recursive: true, mode: 0o700 });
        const file = path.join(this.confDir, IFACE + '.conf');
        fs.writeFileSync(file, this._conf(cmd), { mode: 0o600 });
        await this.exec('wg-quick', ['up', file]);
        this.state = {
          up: true,
          peer: { publicKey: cmd.peer.publicKey, endpoint: cmd.peer.endpoint },
          killSwitch: !!cmd.killSwitch,
          address: cmd.address,
        };
        this.iface = { privateKey: cmd.privateKey, address: cmd.address, dns: cmd.dns, killSwitch: !!cmd.killSwitch };
        this.allowed = allowedOf(cmd.peer);
        return { ok: true };
      }
      case 'set-peer': {
        if (!this.state.up) throw new Error('interface is down');
        this._checkPeer(cmd.peer);
        const next = allowedOf(cmd.peer);
        const fullDefault = (l) => (l || []).includes('0.0.0.0/0');
        if (fullDefault(this.allowed) !== fullDefault(next)) {
          // direct-UDP webhost <-> disguised (relayed) webhost: wg-quick routes these two
          // differently, so restart the interface with the new peer
          return this.handle({ op: 'up', ...this.iface, peer: cmd.peer });
        }
        if (!fullDefault(next)) await this._updateRoutes(this.allowed, next, 'add'); // new routes first
        // (the same webhost with other routes, as when one more address is left outside the
        // tunnel: changed in place, so the tunnel does not have to be set up again)
        if (this.state.peer && this.state.peer.publicKey !== cmd.peer.publicKey)
          await this.exec('wg', ['set', IFACE, 'peer', this.state.peer.publicKey, 'remove']);
        await this.exec(
          'wg',
          [
            'set',
            IFACE,
            'peer',
            cmd.peer.publicKey,
            'preshared-key',
            '/dev/stdin',
            'endpoint',
            cmd.peer.endpoint,
            'allowed-ips',
            next.join(','),
            'persistent-keepalive',
            '25',
          ],
          cmd.peer.psk + '\n',
        );
        if (!fullDefault(next)) await this._updateRoutes(this.allowed, next, 'remove'); // then drop the old ones
        this.allowed = next;
        this.state.peer = { publicKey: cmd.peer.publicKey, endpoint: cmd.peer.endpoint };
        return { ok: true };
      }
      case 'clear-peer': {
        // kill switch: interface and routes stay, so traffic is blocked until the next tunnel
        if (this.state.up && this.state.peer)
          await this.exec('wg', ['set', IFACE, 'peer', this.state.peer.publicKey, 'remove']);
        this.state.peer = null;
        return { ok: true };
      }
      case 'down': {
        if (this.state.up) {
          try {
            await this.exec('wg-quick', ['down', path.join(this.confDir, IFACE + '.conf')]);
          } finally {
            fs.rmSync(path.join(this.confDir, IFACE + '.conf'), { force: true });
          }
        }
        this.state = { up: false, peer: null, killSwitch: false, address: null };
        this.allowed = null;
        return { ok: true };
      }
      default:
        throw new Error('unknown command');
    }
  }
}

function serve(sockPath, group) {
  const helper = new VpnHelper();
  try {
    fs.rmSync(sockPath, { force: true });
  } catch (_) {
    /* none */
  }
  const server = net.createServer((sock) => {
    let buf = '';
    sock.on('data', (d) => {
      buf += d;
      if (buf.length > 65536) return sock.destroy();
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        let cmd;
        try {
          cmd = JSON.parse(line);
        } catch (_) {
          sock.write(JSON.stringify({ ok: false, error: 'bad json' }) + '\n');
          continue;
        }
        helper.run(cmd).then(
          (r) => sock.write(JSON.stringify({ ok: true, ...r }) + '\n'),
          (e) => sock.write(JSON.stringify({ ok: false, error: e.message }) + '\n'),
        );
      }
    });
    sock.on('error', () => {});
  });
  server.listen(sockPath, () => {
    fs.chmodSync(sockPath, 0o660);
    if (group) {
      try {
        require('child_process').execFileSync('chgrp', [group, sockPath]);
      } catch (e) {
        console.error('chgrp failed:', e.message);
      }
    }
    console.log(`umbra-vpn-helper listening on ${sockPath}`);
  });
  const stop = () => {
    helper.run({ op: 'down' }).finally(() => process.exit(0));
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (require.main === module) {
  const sock = process.argv[2] || (process.platform === 'darwin' ? '/var/run/umbra-vpn.sock' : '/run/umbra-vpn.sock');
  serve(sock, process.argv[3]);
}

module.exports = { VpnHelper, okKey, okIp, okEp, IFACE };
