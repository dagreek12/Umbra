'use strict';
/**
 * "What can my ISP see?" - a simple, explicit model of how well Umbra hides which
 * sites you visit from your internet provider.
 *
 * Per hour the ISP sees TLS connections to websites. Some are your real visits made
 * outside a VPN tunnel, the rest are decoy visits. Visits made while the system VPN
 * is connected only show up as HTTPS to a webhost's website, so they are not
 * visible as site visits at all.
 *
 *   exposed  = realVisits * (1 - vpnShare)
 *   p        = exposed / (exposed + decoys)     chance a visible visit is real
 *   hiding   = 1 - p                           share of visible visits that are decoys
 *   crowd    = 1 / p                           each real visit hides among this many
 *   decoys needed for hiding H = exposed * H / (1 - H)
 *   bandwidth = decoys * page weight
 *
 * Hiding never reaches 100% by adding decoys (the cost grows without limit); the
 * way to remove site visits from the ISP's view entirely is the system VPN with
 * the kill switch, which costs only the tunnel overhead.
 *
 * NOT modelled (the ISP may still learn these): that you use Umbra-like traffic at
 * all, total volume and timing patterns, DNS lookups outside the tunnel, browser
 * vs. Node TLS fingerprints, and anything you reveal by logging in to sites.
 */

// Median mobile home page in July 2025 (HTTP Archive, 2025 Web Almanac): 2,362 KB.
const MEDIAN_PAGE_MB = (2.362 * 1024 * 1024) / 1e6;
// WireGuard + WebSocket/TLS + Umbra link framing on ~1,400-byte packets.
const TUNNEL_OVERHEAD = 0.11;

function ispView({ realPerHour = 30, decoysPerHour = 0, vpnShare = 0, pageMB = MEDIAN_PAGE_MB, target = 0.9 } = {}) {
  const share = Math.min(1, Math.max(0, vpnShare));
  const exposed = Math.max(0, realPerHour) * (1 - share);
  const p = exposed > 0 ? exposed / (exposed + Math.max(0, decoysPerHour)) : 0;
  const t = Math.min(0.999, Math.max(0, target));
  const need = (exposed * t) / (1 - t);
  return {
    exposedRealPerHour: exposed,
    guessChance: p, // the ISP's odds of picking a real visit out of what it sees
    hiding: 1 - p,
    crowd: p > 0 ? 1 / p : null, // null = no real visits visible
    target: t,
    decoysNeededPerHour: need,
    mbPerHourNeeded: need * pageMB,
    gbPerDayNeeded: (need * pageMB * 24) / 1000,
    vpnOverheadPercent: TUNNEL_OVERHEAD * 100,
    pageMB,
  };
}

module.exports = { ispView, MEDIAN_PAGE_MB, TUNNEL_OVERHEAD };
