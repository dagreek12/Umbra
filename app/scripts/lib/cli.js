'use strict';
/* Small helpers shared by the command-line tools. */
const readline = require('readline');
const fs = require('fs');

// flags that never take a value, so "--json phrase" doesn't read "phrase" as the flag's value
const SWITCHES = new Set([
  'json',
  'help',
  'no-wait',
  'two-hop',
  'kill-switch',
  'no-pad',
  'light-pad',
  'api-unlimited',
  'three-hop',
  'pad',
  'light-terminal',
  'archive',
  'flood-gossip',
  'plain-gossip',
  'pause-private',
  'parts',
  'fresh',
  'stop-parts',
  'no-listen',
  'create-wallet',
  'find',
  'check',
  'force',
  'replace',
]);

function args(argv = process.argv.slice(2)) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      if (v !== undefined) out[k] = v;
      else if (!SWITCHES.has(k) && argv[i + 1] && !argv[i + 1].startsWith('--')) out[k] = argv[++i];
      else out[k] = true;
    } else out._.push(a);
  }
  return out;
}

/** Ask for a passphrase without echoing it. Uses UMBRA_PASSPHRASE or --passphrase-file if given. */
async function passphrase(opts, prompt = 'Passphrase: ', confirm = false) {
  if (opts['passphrase-file']) return fs.readFileSync(opts['passphrase-file'], 'utf8').replace(/\r?\n$/, '');
  if (process.env.UMBRA_PASSPHRASE) return process.env.UMBRA_PASSPHRASE;
  const ask = (q) =>
    new Promise((resolve) => {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
      rl._writeToOutput = (s) => {
        if (s.includes(q)) rl.output.write(q);
      };
      rl.question(q, (ans) => {
        rl.close();
        process.stdout.write('\n');
        resolve(ans);
      });
    });
  const p = await ask(prompt);
  if (confirm && (await ask('Repeat passphrase: ')) !== p) throw new Error('passphrases do not match');
  return p;
}

/** A secret line (a recovery phrase): from --<fileOpt> or env[envVar] if given, else typed without echo. */
async function secretLine(opts, prompt, fileOpt, envVar) {
  if (opts[fileOpt]) return fs.readFileSync(opts[fileOpt], 'utf8').trim();
  if (process.env[envVar]) return process.env[envVar];
  return passphrase({}, prompt);
}

function die(msg) {
  console.error('error: ' + msg);
  process.exit(1);
}

module.exports = { args, passphrase, secretLine, die };
