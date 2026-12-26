'use strict';
/**
 * Names of trackers and ad servers that the app refuses to look up while the VPN is on (dns.js),
 * with one webhost or two. The user can switch that off.
 *
 * The list is short and our own: well-known companies whose domains do nothing but measure
 * people, serve ads, or trade in both. A name on it covers every name below it. Domains that
 * also serve something people ask for (a login, a video, a map) are left out, so that pages
 * keep working; that also means it stops less than the long public lists do. Anyone who wants
 * one of those puts the file in the app's folder: dns-blocklist.txt, in the usual "hosts" form
 * or one name to a line (readList).
 *
 * It works by name only. It stops nothing that a site serves from its own domain, and a
 * browser that does its own DNS over HTTPS never asks here.
 */
const fs = require('fs');

const TRACKERS = `
2mdn.net 2o7.net 33across.com 3lift.com 4dex.io 4strokemedia.com a-ads.com a-mo.net aaxads.com
acuityplatform.com ad-delivery.net ad-stir.com ad.gt ad4m.at adacado.com adara.com adblade.com adcash.com
adcolony.com addthis.com addthisedge.com adextrem.com adform.com adform.net adformdsp.net adfox.ru adgrx.com
adhigh.net adjust.io adkernel.com adlightning.com adloox-tracking.com adloox.com adlooxtracking.com
admanmedia.com admantx.com admixer.net adnami.io adnxs-simple.com adnxs.com adotmob.com adroll.com
ads-twitter.com ads.linkedin.com ads.pinterest.com ads.reddit.com ads.yahoo.com ads.youtube.com
adsafeprotected.com adscale.de adsco.re adservice.google.com adskeeper.com adsrvr.org adsterra.com adswizz.com
adsymptotic.com adtech.com adtechus.com adtelligent.com adtheorent.com adtrue.com advangelists.com
advertising.com advertserve.com adzerk.net afy11.net agkn.com airpush.com alb.reddit.com alcmpn.com
amazon-adsystem.com amung.us an.facebook.com an.yandex.ru analytics.tiktok.com analytics.twitter.com
analytics.yahoo.com aniview.com api-js.mixpanel.com api.amplitude.com api.mixpanel.com api2.amplitude.com
app-measurement.com appboy.com appboycdn.com applovin.com applvn.com appmetrica.yandex.com appnexus.com
appsflyersdk.com aralego.com atdmt.com atemda.com audienceproject.com audiencerun.com avantisvideo.com axon.ai
bannersnack.com barometric.com basebanner.com bat.bing.com beachfront.com beeswax.com behave.com bidgear.com
bidr.io bidsopt.com bidswitch.net bidtellect.com bidtheatre.com bidvertiser.com bizible.com bizibly.com
blismedia.com blueconic.net bluekai.com bnmla.com bombora.com bounceexchange.com bouncex.net brandmetrics.com
brealtime.com btloader.com buysellads.com buysellads.net carbonads.com carbonads.net casalemedia.com
cdn.amplitude.com cdn.mixpanel.com chartbeat.com chartbeat.net chartboost.com clarity.ms clickagy.com
clickcease.com clickguard.com clicktale.com clicktale.net clicky.com clmbtech.com cnzz.com cognitivlabs.com
coinzilla.com colossusssp.com comscore.com connatix.com connectad.io content.hotjar.io contentsquare.net
contextweb.com conversantmedia.com conversions.appsflyer.com convertro.com cpmstar.com cpx.to crashlytics.com
crazyegg.com creativecdn.com criteo.com criteo.net crwdcntrl.net ct.pinterest.com ctnsnet.com cxense.com
deepintent.com demandbase.com demdex.net dianomi.com digitru.st districtm.io dmtry.com dotomi.com
doubleclick.com doubleclick.net doubleverify.com dstillery.com dtscout.com dv.tech dynad.net dynamicyield.com
e-planning.net edge.fullstory.com emxdgt.com emxdigital.com engageya.com events.appsflyer.com
events.redditmedia.com everestjs.net everesttech.net exelator.com exitbee.com exoclick.com exosrv.com
exponential.com extole.io eyeota.net eyereturn.com fastclick.net fksnk.com flashtalking.com fluct.jp
flurry.com foresee.com fout.jp freeskreen.com freewheel.com freewheel.tv fwmrm.net gammaplatform.com gemius.pl
getclicky.com getdrip.com glassboxdigital.io go-mpulse.net google-analytics.com googleadservices.com
googlesyndication.com googletagmanager.com googletagservices.com gscontxt.net gumgum.com gwallet.com
heapanalytics.com histats.com hs-analytics.net hubspotanalytics.com hybrid.ai iasds01.com id5-sync.com
imrworldwide.com in.hotjar.com indexww.com inmobi.com innovid.com insightexpressai.com inskinad.com
inspectlet.com intentiq.com intentmedia.net invitemedia.com ioam.de ipredictive.com iqzone.com ironsrc.com
ironsrc.mobi jivox.com juicyads.com justpremium.com kameleoon.eu kampyle.com kargo.com keywee.co
kissmetrics.com kissmetrics.io kochava.com komoona.com krushmedia.com krxd.net liadm.com liftoff.io lijit.com
liveintent.com liveramp.com lkqd.com lkqd.net lockerdome.com lockerdomecdn.com logrocket.io
logx.optimizely.com loopme.com loopme.me lotame.com luckyorange.com luckyorange.net marinsm.com marphezis.com
matheranalytics.com mathtag.com mc.yandex.ru media.net media6degrees.com mediago.io mediamath.com
mediaplex.com metric.gstatic.com metrika.yandex.ru mfadsrvr.com mgid.com minutemedia-prebid.com ml314.com
moatads.com moatpixel.com mobfox.com monetate.net monetizer101.com mookie1.com mopub.com mouseflow.com
mparticle.com mxpnl.com mxptint.net narrative.io nativo.com nativo.net navdmp.com nend.net netmng.com
netratings.com nexac.com nr-data.net ntv.io ogury.com ogury.io omnitagjs.com omtrdc.net onaudience.com
onetag-sys.com onetag.com onthe.io opentracker.net openx.com openx.net optnmstr.com outbrain.com
outbrainimg.com owneriq.net parsely.com permutive.app permutive.com petametrics.com pippio.com
pixel.facebook.com pixel.wp.com plista.com popads.net popcash.net popin.cc postrelease.com powerlinks.com
prebid.cloud prfct.co primis.tech propeller-tracking.com propellerads.com pubgenius.io publift.com
pubmatic.com pubmine.com pubnative.net pushcrew.com pushengage.com pushwoosh.com quantcast.com quantcount.com
quantserve.com quantummetric.com raygun.io realsrv.com realytics.io reson8.com resonate.com responsivead.com
retargetly.com revcontent.com revjet.com rezync.com rfihub.com rfihub.net richaudience.com richrelevance.com
rkdms.com rlcdn.com rs.fullstory.com rtbhouse.com rtmark.net rubiconproject.com sail-horizon.com samba.tv
sc-static.net scorecardresearch.com script.hotjar.com seedtag.com segment.io semasio.net servenobid.com
serving-sys.com sessioncam.com shareaholic.com sharethis.com sharethrough.com simpli.fi singular.net
sitemeter.com sitescout.com smaato.com smaato.net smartadserver.com smartclip.net smartlook.cloud
smartlook.com smartology.co smilewanted.com snowplow.io socdm.com sonobi.com spotx.tv spotxchange.com
springserve.com stackadapt.com startapp.com startappservice.com statcounter.com static.hotjar.com
stickyadstv.com supersonicads.com survicate.com t.appsflyer.com taboola.com taboolasyndication.com tapad.com
tapjoy.com tapjoyads.com teads.com teads.tv tealiumiq.com telaria.com telemetrydeck.com the-ozone-project.com
theadex.com thebrighttag.com themoneytizer.com tidaltv.com tns-counter.ru top.mail.ru tpdads.com
tr.snapchat.com trackjs.com traffichunt.com trafficjunky.com trafficjunky.net trafficstars.com tremorhub.com
tribalfusion.com triplelift.com truoptik.com trustx.org tsyndicate.com turn.com tvpixel.com tvsquared.com
tynt.com undertone.com unrulymedia.com useinsider.com valueclick.com valueclick.net vars.hotjar.com
veinteractive.com verve.com vidazoo.com videoamp.com vidoomy.com viralize.tv visualdna.com
visualwebsiteoptimizer.com vungle.com w55c.net weborama.com weborama.fr webtrends.com webtrendslive.com
widespace.com wisepops.com woopra.com wt-safetag.com yadro.ru yandexadexchange.net ybp.yahoo.com yieldify.com
yieldlab.net yieldlove.com yieldmanager.com yieldmo.com yieldoptimizer.com yldbt.com yottaa.net zedo.com
zemanta.com zeotap.com zergnet.com zeusadx.com zqtk.net
`
  .split(/\s+/)
  .filter(Boolean);

const NAME_RE = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/;
const MAX_LIST = 2_000_000;

/** The names in a list file: "0.0.0.0 name" (hosts), "||name^" (ad blockers) or a name to a line; the rest is passed over. */
function readList(text) {
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    const l = line
      .replace(/[#!].*$/, '')
      .trim()
      .toLowerCase();
    if (!l) continue;
    let x = null;
    const hosts = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+(\S+)/.exec(l);
    if (hosts) x = hosts[1];
    else if (/^\|\|[^/$*]+\^$/.test(l)) x = l.slice(2, -1);
    else if (!/\s/.test(l)) x = l.replace(/^\*\./, '');
    if (x && NAME_RE.test(x) && x !== 'localhost.localdomain') out.push(x);
    if (out.length > MAX_LIST) throw new Error('this list has more than two million names');
  }
  return out;
}
/** The user's own list, if there is one: [] otherwise. */
function ownList(file) {
  try {
    if (fs.statSync(file).size > 64 << 20) return [];
    return readList(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return [];
  }
}

/** name -> whether it, or a name above it, is on the list. */
function matcher(own = []) {
  const set = new Set([...TRACKERS, ...own]);
  return (name) => {
    let n = String(name).toLowerCase().replace(/\.$/, '');
    while (n.includes('.')) {
      if (set.has(n)) return true;
      n = n.slice(n.indexOf('.') + 1);
    }
    return false;
  };
}

module.exports = { TRACKERS, matcher, readList, ownList };
