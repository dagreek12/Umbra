'use strict';
/**
 * Public keys whose signature on a release manifest this app accepts (core/release.js), as
 * hex. Empty until the maintainer makes a release key:
 *
 *   node scripts/release.js key --out ~/umbra-release-key     (keep that folder offline)
 *
 * then pastes the printed public key here and ships a build with it. Several keys may be
 * listed (for example an old and a new one while changing keys).
 */
module.exports = [];
