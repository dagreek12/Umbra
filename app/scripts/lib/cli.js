'use strict';
/* Small helpers shared by the command-line tools. */
const readline = require('readline');
const fs = require('fs');

function args(argv = process.argv.slice(2)) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      if (v !== undefined) out[k] = v;
      else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[k] = argv[++i];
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

function die(msg) {
  console.error('error: ' + msg);
  process.exit(1);
}

module.exports = { args, passphrase, die };
