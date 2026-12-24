'use strict';
/**
 * IDs for the gossip that nodes pass on by telling who has it (lazy1, p2p/node.js).
 *
 * A node that is told an ID it already has does not ask for the message, so two frames may
 * share an ID only if they are the same to whoever takes them. An ID is never trusted for
 * more than that: the frame that arrives is checked as every gossip frame is.
 */
const nodeCrypto = require('crypto');

/*
 * Proposals and votes. A message that is sent again (consensus/tendermint.js: when a block
 * takes long, and to a validator's node that has just connected) is the same message with
 * `"resend":<a random number>` put last, so that the copy is not dropped as seen before. Its
 * ID is that of the message without those bytes. So a node that has the vote does not fetch
 * the copy, and one that missed the vote does. Nothing else is left out of the ID: two frames
 * with one ID differ in that number alone.
 */
const RESEND_TAIL = /,"resend":[0-9.eE+-]{1,32}\}\}\}$/;
function consId(body, pt, gid) {
  if (!body || body.resend === undefined) return gid.slice(0, 22);
  const tail = pt.subarray(Math.max(0, pt.length - 64)).toString('latin1');
  const m = RESEND_TAIL.exec(tail);
  if (!m) return gid.slice(0, 22);
  const cut = pt.length - (tail.length - m.index);
  return nodeCrypto.createHash('sha256').update(pt.subarray(0, cut)).update('}}}').digest('base64').slice(0, 22);
}

/*
 * A decided block: its height and hash. Every validator sends the block with its own set of
 * the signatures that decided it, so the copies differ byte for byte, and any one of them
 * does for a node that lacks the block. A copy counts as had only when the chain has taken
 * the block (blockHeightOf, used by the engine): a copy that does not check out changes
 * nothing, and the node asks the next peer.
 */
function blockId(body) {
  if (!body || !Number.isSafeInteger(body.height) || body.height < 0) return null;
  if (typeof body.hash !== 'string' || !/^[0-9a-f]{64}$/.test(body.hash)) return null;
  return `${body.height}:${body.hash}`;
}
const blockHeightOf = (id) => Number(id.slice(0, id.indexOf(':')));

module.exports = { consId, blockId, blockHeightOf };
