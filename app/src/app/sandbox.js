'use strict';
/**
 * A sandbox around a whole Firefox profile (src/app/firefox.js), beside the one that Firefox has
 * for each page. Firefox's own keeps a page away from the computer; this one is for the day that a
 * page gets out of it: what it then finds is one profile, not the user's files, the wallet, the
 * other profiles or the network.
 *
 * Linux, with bubblewrap (the tool that Flatpak uses; it needs no rights of its own):
 *   - the user's folder is empty but for this profile and its own download folder; the system's
 *     folders can be read and not written
 *   - no other program can be seen, asked or reached (no D-Bus), and there is no camera
 *   - a profile that goes through Umbra has no network at all: one socket leads to its gate
 *     (src/app/vpn-gate.js), so that nothing can go around it, whatever Firefox does
 * Firefox's own sandbox works inside it as before. What stays open: with X11 (not with Wayland)
 * programs on one screen can watch each other's keys and windows, and the kernel is shared.
 *
 * A snap of Firefox is confined by the system already and cannot be put into another. macOS allows
 * no sandbox in a sandbox: one around Firefox would switch off the one for its pages. Windows has
 * none that Firefox can run in. There Firefox's own is what there is, and the app says so.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const GATE = '/run/umbra/gate'; // the way out, as the sandbox sees it
const ENV =
  /^(PATH|HOME|USER|LOGNAME|SHELL|LANG|LANGUAGE|LC_[A-Z]+|TZ|DISPLAY|XAUTHORITY|WAYLAND_DISPLAY|XDG_(RUNTIME_DIR|SESSION_TYPE|CURRENT_DESKTOP)|XCURSOR_(THEME|SIZE)|GDK_(BACKEND|SCALE|DPI_SCALE)|GTK_THEME|QT_SCALE_FACTOR)$/;

const real = (f) => {
  try {
    return fs.realpathSync(f);
  } catch (_) {
    return null;
  }
};

/** Where bubblewrap is, or null. Only a file that no one but the system can change. */
function findTool() {
  for (const f of ['/usr/bin/bwrap', '/usr/local/bin/bwrap', '/bin/bwrap']) if (real(f)) return f;
  return null;
}

/** Whether it works here: some systems let no program make namespaces. null, or what is in the way. */
function tryTool(tool) {
  return new Promise((resolve) => {
    if (!tool) {
      resolve(
        'The sandbox needs the program "bubblewrap". Install it (Ubuntu and Debian: sudo apt install bubblewrap), or turn the sandbox off for this profile',
      );
      return;
    }
    execFile(
      tool,
      [
        '--unshare-pid',
        '--unshare-net',
        '--unshare-uts',
        '--ro-bind',
        '/',
        '/',
        '--proc',
        '/proc',
        '--dev',
        '/dev',
        '/bin/true',
      ],
      { timeout: 10_000 },
      (e) =>
        resolve(
          e
            ? 'This system does not let bubblewrap make a sandbox, so this profile stays closed. Allow it, or turn the sandbox off for this profile'
            : null,
        ),
    );
  });
}

/**
 * The command that starts `file` in the sandbox: { file, args, env }.
 * dir: the profile's folder; downloads: its own, made here; gate: folder with the socket "gate", or
 * null for a profile that uses the network directly; id: 32 hex characters, this profile's own
 * @param {{ tool: string, file: string, args: string[], env: any, home: string, dir: string,
 *   downloads: string, gate: string | null, id: string }} o
 */
function wrap({ tool, file, args, env, home, dir, downloads, gate, id }) {
  const e = Object.fromEntries(Object.entries(env).filter(([k]) => ENV.test(k)));
  e.HOME = home;
  const run = e.XDG_RUNTIME_DIR && path.isAbsolute(e.XDG_RUNTIME_DIR) ? e.XDG_RUNTIME_DIR : null;
  const wayland = e.WAYLAND_DISPLAY;
  if (run && wayland && /^[\w.-]+$/.test(wayland) && real(path.join(run, wayland))) {
    // (Wayland alone: through X11, which such a desktop has as well, programs can watch each other)
    delete e.DISPLAY;
    delete e.XAUTHORITY;
    delete e.GDK_BACKEND;
    e.MOZ_ENABLE_WAYLAND = '1';
  } else delete e.WAYLAND_DISPLAY;
  const a = ['--unshare-pid', '--unshare-cgroup-try', '--new-session'];
  const ro = (f, to = f) => a.push('--ro-bind-try', f, to);
  if (gate) a.push('--unshare-net');
  // (X11 shares pictures through memory of the ipc namespace, and finds its permission by the computer's name)
  if (!e.DISPLAY) a.push('--unshare-ipc', '--unshare-uts', '--hostname', 'localhost');
  // the system, to be read
  ro('/usr');
  for (const d of ['/bin', '/sbin', '/lib', '/lib32', '/lib64']) {
    let to = null;
    try {
      to = fs.readlinkSync(d);
    } catch (_) {
      /* a folder, or not there */
    }
    if (to) a.push('--symlink', to, d);
    else ro(d);
  }
  ro('/etc');
  ro('/var/cache/fontconfig');
  a.push(
    '--proc',
    '/proc',
    '--dev',
    '/dev',
    '--tmpfs',
    '/dev/shm',
    '--tmpfs',
    '/tmp',
    '--tmpfs',
    '/run',
    '--tmpfs',
    '/var/tmp',
  );
  // the graphics card
  for (const d of ['/sys/dev/char', '/sys/devices', '/sys/class/drm', '/sys/bus/pci']) ro(d);
  a.push('--dev-bind-try', '/dev/dri', '/dev/dri');
  for (const d of ['nvidiactl', 'nvidia0', 'nvidia-modeset', 'nvidia-uvm', 'nvidia-uvm-tools'])
    a.push('--dev-bind-try', '/dev/' + d, '/dev/' + d);
  // the user's folder: empty, but for what is this profile's
  a.push('--tmpfs', home);
  const at = path.dirname(real(file) || file);
  if (!/^\/(usr|bin|lib|lib64)\//.test(at + '/')) ro(at);
  a.push('--bind', dir, dir, '--bind', downloads, downloads);
  // the screen and the sound
  if (run) {
    a.push('--perms', '0700', '--dir', run);
    if (e.WAYLAND_DISPLAY) ro(path.join(run, e.WAYLAND_DISPLAY));
    ro(path.join(run, 'pulse', 'native'));
  }
  const x = /^(?:unix)?:(\d+)/.exec(e.DISPLAY || '');
  if (x) ro(`/tmp/.X11-unix/X${x[1]}`);
  if (e.XAUTHORITY && real(e.XAUTHORITY)) {
    ro(e.XAUTHORITY, '/run/umbra/xauth');
    e.XAUTHORITY = '/run/umbra/xauth';
  } else if (x) {
    const f = path.join(home, '.Xauthority');
    if (real(f)) ro(f);
  }
  if (gate) ro(path.join(gate, 'gate'), GATE);
  // (names of websites are asked of the system)
  else for (const d of ['/run/systemd/resolve', '/run/resolvconf', '/run/NetworkManager/resolv.conf']) ro(d);
  // this computer's own number and name are not the profile's to know
  const ids = path.join(dir, 'umbra-machine-id');
  fs.rmSync(ids, { recursive: true, force: true });
  fs.writeFileSync(ids, id + '\n', { mode: 0o600, flag: 'wx' });
  if (real('/etc/machine-id')) ro(ids, '/etc/machine-id');
  if (!e.DISPLAY && real('/etc/hostname')) ro('/dev/null', '/etc/hostname');
  a.push('--chdir', home, '--', real(file) || file, ...args);
  return { file: tool, args: a, env: e };
}

/** A folder for one profile's gate, that only this user can open. */
const gateFolder = () => fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-gate-'));

module.exports = { findTool, tryTool, wrap, gateFolder, GATE };
