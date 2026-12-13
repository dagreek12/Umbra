'use strict';
/**
 * Webhost side of the system-wide VPN (Linux servers).
 *
 * Runs a WireGuard interface "umbra-srv" on 10.77.0.1/16 and NATs client traffic
 * out of the server's internet interface. Each chance tunnel adds one peer:
 *   - the client's WireGuard public key (sent inside the encrypted P2P link)
 *   - a pre-shared key derived from the tunnel's ML-KEM-768 secret
 *   - one 10.77.x.y/32 address
 * and removes it again when the tunnel expires. Clients' traffic is never logged.
 *
 * Needs root (or CAP_NET_ADMIN) and wireguard-tools + iptables on the server.
 */
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const wg = require('./wireguard');

const IFACE = 'umbra-srv';

function realExec(cmd, args, input) {
  return new Promise((resolve, reject) => {
    const p = execFile(cmd, args, { timeout: 20_000 }, (err, stdout, stderr) =>
      err ? reject(new Error(`${cmd}: ${String(stderr || err.message).trim()}`)) : resolve(String(stdout)),
    );
    if (input !== undefined) {
      p.stdin.write(input);
      p.stdin.end();
    }
  });
}

class VpnServer {
  constructor({ dataDir, port = 51820, dns = '1.1.1.1', egress = null, exec = realExec }) {
    this.dataDir = dataDir;
    this.port = port;
    this.dns = dns;
    this.egress = egress;
    this.exec = exec;
    this.pool = new wg.AddressPool('10.77');
    this.peers = new Map(); // sid -> {pub, ip, expires}
    this.up = false;
    const keyFile = path.join(dataDir, 'wg-server.json');
    if (fs.existsSync(keyFile)) this.keys = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    else {
      this.keys = wg.genKeypair();
      fs.writeFileSync(keyFile, JSON.stringify(this.keys), { mode: 0o600 });
    }
  }

  async start() {
    let egress = this.egress;
    if (!egress) {
      const out = await this.exec('ip', ['-4', 'route', 'show', 'default']);
      const m = /dev (\S+)/.exec(out);
      egress = m ? m[1] : 'eth0';
    }
    if (!/^[A-Za-z0-9_.-]{1,15}$/.test(egress)) throw new Error('bad egress interface name');
    const conf = [
      '[Interface]',
      `PrivateKey = ${this.keys.privateKey}`,
      'Address = 10.77.0.1/16',
      `ListenPort = ${this.port}`,
      'SaveConfig = false',
      `PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -s 10.77.0.0/16 -o ${egress} -j MASQUERADE; iptables -A FORWARD -i ${IFACE} -j ACCEPT; iptables -A FORWARD -o ${IFACE} -m state --state RELATED,ESTABLISHED -j ACCEPT`,
      `PostDown = iptables -t nat -D POSTROUTING -s 10.77.0.0/16 -o ${egress} -j MASQUERADE; iptables -D FORWARD -i ${IFACE} -j ACCEPT; iptables -D FORWARD -o ${IFACE} -m state --state RELATED,ESTABLISHED -j ACCEPT`,
      '',
    ].join('\n');
    this.confFile = path.join(this.dataDir, IFACE + '.conf');
    fs.writeFileSync(this.confFile, conf, { mode: 0o600 });
    try {
      await this.exec('wg-quick', ['down', this.confFile]);
    } catch (_) {
      /* was not up */
    }
    await this.exec('wg-quick', ['up', this.confFile]);
    this.up = true;
    this.timer = setInterval(() => this._expire(), 10_000);
  }

  async stop() {
    clearInterval(this.timer);
    if (this.up) {
      try {
        await this.exec('wg-quick', ['down', this.confFile]);
      } catch (_) {
        /* ignore */
      }
    }
    this.up = false;
  }

  /** Add a client for one tunnel. Returns what the client needs to connect. */
  async addPeer(sid, clientPub, psk, lifetimeMs) {
    if (!this.up) throw new Error('VPN server not running');
    if (!wg.isKey(clientPub) || !wg.isKey(psk)) throw new Error('invalid client key');
    const ip = this.pool.take();
    await this.exec(
      'wg',
      ['set', IFACE, 'peer', clientPub, 'preshared-key', '/dev/stdin', 'allowed-ips', `${ip}/32`],
      psk + '\n',
    );
    this.peers.set(sid, { pub: clientPub, ip, expires: Date.now() + lifetimeMs + 30_000 });
    return { pub: this.keys.publicKey, port: this.port, ip, dns: this.dns };
  }

  async removePeer(sid) {
    const p = this.peers.get(sid);
    if (!p) return;
    this.peers.delete(sid);
    this.pool.release(p.ip);
    try {
      await this.exec('wg', ['set', IFACE, 'peer', p.pub, 'remove']);
    } catch (_) {
      /* gone */
    }
  }

  _expire() {
    const now = Date.now();
    for (const [sid, p] of this.peers) if (now > p.expires) this.removePeer(sid);
  }
  info() {
    return { up: this.up, port: this.port, publicKey: this.keys.publicKey, clients: this.peers.size };
  }
}

module.exports = { VpnServer, IFACE };
