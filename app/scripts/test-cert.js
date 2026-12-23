'use strict';
/*
 * A self-signed certificate for "localhost", made anew each time a test asks: the stand-in
 * for Apache's HTTPS in front of a test node. It protects nothing and is trusted by nothing;
 * tests that use it turn certificate checking off for themselves (UMBRA_INSECURE_TLS=1).
 *
 * Made with the openssl command (as scripts/vpntest.js makes its own), so that no private
 * key, not even a throwaway one, is kept in the repository.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'umbra-test-cert-'));
try {
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '2',
      '-subj',
      '/CN=localhost',
      '-keyout',
      path.join(dir, 'k.pem'),
      '-out',
      path.join(dir, 'c.pem'),
    ],
    { stdio: 'ignore' },
  );
  module.exports = {
    key: fs.readFileSync(path.join(dir, 'k.pem'), 'utf8'),
    cert: fs.readFileSync(path.join(dir, 'c.pem'), 'utf8'),
  };
} catch (e) {
  throw new Error(
    `this test needs the openssl command to make a certificate for its stand-in web server (${e.message})`,
  );
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
