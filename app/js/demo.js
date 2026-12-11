/* ES Lens — realistic demo log generator (deterministic). */
(function (root) {
  'use strict';

  function rng(seed) {
    return function () {
      seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  let R = rng(43);
  const pick = (a) => a[Math.floor(R() * a.length)];
  const digits = (n) => Array.from({ length: n }, () => Math.floor(R() * 10)).join('');
  const hexs = (n) => Array.from({ length: n }, () => Math.floor(R() * 16).toString(16)).join('');
  const rand = (n) => Array.from({ length: n }, () => Math.floor(R() * 256));
  const rid = () => hexs(12);
  const b64 = (bytes) => btoa(String.fromCharCode(...bytes));

  function attr(t, val) {
    const len = 2 + val.length;
    const padded = val.concat(Array((4 - (len % 4)) % 4).fill(0));
    return [t, (2 + padded.length) / 4, ...padded];
  }
  function strAttr(t, s) {
    const bytes = Array.from(new TextEncoder().encode(s));
    return attr(t, [bytes.length >> 8, bytes.length & 255, ...bytes]);
  }
  function eap(code, id, type, subtype, attrs) {
    const body = attrs.flat();
    const len = 8 + body.length;
    return b64([code, id, len >> 8, len & 255, type, subtype, 0, 0, ...body]);
  }
  const EAPB = {
    challenge: (id) => eap(1, id, 23, 1, [attr(1, [0, 0, ...rand(16)]), attr(2, [0, 0, ...rand(16)]), attr(11, [0, 0, ...rand(16)])]),
    challengeResp: (id) => eap(2, id, 23, 1, [attr(3, [0, 64, ...rand(8)]), attr(11, [0, 0, ...rand(16)])]),
    syncFail: (id) => eap(2, id, 23, 4, [attr(4, rand(14))]),
    authReject: (id) => eap(2, id, 23, 2, []),
    failure: (id) => b64([4, id, 0, 4]),
    notification: (id, code) => eap(1, id, 23, 12, [attr(12, [code >> 8, code & 255])])
  };

  const VENDORS = [
    { v: 'SM', models: ['SM-S928B', 'SM-S921B', 'SM-A556B'], sw: ['S928BXXU3AXK1', 'S921BXXS4AXJ2'], ua: 'Dalvik/2.1.0 (Linux; U; Android 14; %m)', ver: '9.0' },
    { v: 'GO', models: ['Pixel 9 Pro', 'Pixel 8a', 'Pixel 9'], sw: ['AP4A.241205.013', 'AP3A.241105.008'], ua: 'Dalvik/2.1.0 (Linux; U; Android 15; %m)', ver: '11.0' },
    { v: 'XI', models: ['23127PN0CG', '2406APNFAG'], sw: ['OS2.0.4.0.VNCEUXM'], ua: 'Dalvik/2.1.0 (Linux; U; Android 14; %m)', ver: '2.0' },
    { v: 'MO', models: ['motorola edge 50'], sw: ['U1UM34.37-8'], ua: 'Dalvik/2.1.0 (Linux; U; Android 14; %m)', ver: '9.0' }
  ];
  const APPLE_MODELS = ['iPhone16,2', 'iPhone17,1', 'iPhone15,3', 'iPad14,5', 'Watch7,3'];

  function device(kind) {
    if (kind === 'apple') {
      const m = pick(APPLE_MODELS);
      return { apple: true, imei: '35' + digits(13), imsi: '21407' + digits(10), model: m, deviceId: hexs(8).toUpperCase() + '-' + hexs(4).toUpperCase() + '-' + hexs(4).toUpperCase(), ip: `10.${20 + Math.floor(R() * 10)}.${Math.floor(R() * 255)}.${Math.floor(R() * 255)}`, ua: `${m} iOS/18.2 CFNetwork/1568.300.101 Darwin/24.2.0` };
    }
    const v = pick(VENDORS), m = pick(v.models);
    return { imei: '35' + digits(13), imsi: '21407' + digits(10), vendor: v.v, model: m, sw: pick(v.sw), ver: v.ver, ip: `10.${Math.floor(R() * 20)}.${Math.floor(R() * 255)}.${Math.floor(R() * 255)}`, ua: v.ua.replace('%m', m), eid: '89049032' + digits(24) };
  }

  const iso = (t) => new Date(t).toISOString();
  const eapId = (d) => `0${d.imsi}@nai.epc.mnc007.mcc214.3gppnetwork.org`;

  function q(d, extra, withToken) {
    const p = new URLSearchParams();
    p.set('terminal_id', d.imei);
    if (d.vendor) p.set('terminal_vendor', d.vendor);
    if (d.model) p.set('terminal_model', d.model);
    if (d.sw) p.set('terminal_sw_version', d.sw);
    p.set('vers', extra.vers ?? '0');
    if (d.ver) p.set('entitlement_version', d.ver);
    for (const a of [].concat(extra.app)) p.append('app', a);
    if (withToken && d.token) p.set('token', d.token); else if (!withToken) p.set('EAP_ID', eapId(d));
    for (const [k, v] of Object.entries(extra)) if (!['app', 'vers'].includes(k) && v != null) p.set(k, v);
    return '/?' + p.toString().replace(/%40/g, '@');
  }

  function xml(vers, token, apps) {
    let s = '<?xml version="1.0" encoding="utf-8"?>\n<wap-provisioningdoc version="1.1">\n';
    s += `  <characteristic type="VERS">\n    <parm name="version" value="${vers}"/>\n    <parm name="validity" value="172800"/>\n  </characteristic>\n`;
    if (token) s += `  <characteristic type="TOKEN">\n    <parm name="token" value="${token.t}"/>\n    <parm name="validity" value="${token.v}"/>\n  </characteristic>\n`;
    for (const a of apps) {
      s += '  <characteristic type="APPLICATION">\n';
      for (const [k, v] of Object.entries(a)) {
        if (v && typeof v === 'object') {
          s += `    <characteristic type="${k}">\n` + Object.entries(v).map(([kk, vv]) => `      <parm name="${kk}" value="${vv}"/>\n`).join('') + '    </characteristic>\n';
        } else s += `    <parm name="${k}" value="${String(v).replace(/&/g, '&amp;')}"/>\n`;
      }
      s += '  </characteristic>\n';
    }
    return s + '</wap-provisioningdoc>';
  }

  class Log {
    constructor() { this.lines = []; }
    req(t, r, d, method, url, body) {
      this.lines.push({ t, s: `${iso(t)} INFO  es-gw[${1000 + Math.floor(R() * 8)}] rid=${r} --> ${method} ${url} HTTP/1.1 client=${d.ip} ua="${d.ua}"` + (body ? '\n' + body : '') });
    }
    resp(t, r, status, lat, body, extraHdr) {
      this.lines.push({ t: t + lat, s: `${iso(t + lat)} ${status >= 500 ? 'ERROR' : status >= 400 ? 'WARN ' : 'INFO '} es-gw[${1000 + Math.floor(R() * 8)}] rid=${r} <-- HTTP/1.1 ${status} latency=${lat}ms${extraHdr ? ' ' + extraHdr : ''}` + (body ? '\n' + body : '') });
    }
    raw(t, s) { this.lines.push({ t, s }); }
    text() { return this.lines.sort((a, b) => a.t - b.t).map((l) => l.s).join('\n') + '\n'; }
  }

  const lat = (base) => Math.round(base * (0.6 + R() * 0.9) + (R() < 0.03 ? 2500 + R() * 3000 : 0));

  // ---------- scenario builders (return end time) ----------
  function eapAuth(L, t, d, app, opts = {}) {
    let r = rid();
    const url = q(d, { app, vers: '0' }, false);
    L.req(t, r, d, 'GET', url);
    L.resp(t, r, 200, lat(180), JSON.stringify({ 'eap-relay-packet': EAPB.challenge(1) }));
    t += 900 + R() * 800;
    if (opts.authReject) {
      r = rid();
      L.req(t, r, d, 'POST', '/', JSON.stringify({ 'eap-relay-packet': EAPB.authReject(1) }));
      L.resp(t, r, 200, lat(90), JSON.stringify({ 'eap-relay-packet': EAPB.failure(1) }));
      return { t: t + 500, ok: false };
    }
    if (opts.syncFail) {
      r = rid();
      L.req(t, r, d, 'POST', '/', JSON.stringify({ 'eap-relay-packet': EAPB.syncFail(1) }));
      if (opts.syncFail === 'unrecovered') { L.resp(t, r, 500, lat(4200), ''); return { t: t + 5000, ok: false }; }
      L.resp(t, r, 200, lat(350), JSON.stringify({ 'eap-relay-packet': EAPB.challenge(2) }));
      t += 900;
    }
    if (opts.abandon) return { t, ok: false };
    r = rid();
    d.token = hexs(32);
    L.req(t, r, d, 'POST', '/', JSON.stringify({ 'eap-relay-packet': EAPB.challengeResp(opts.syncFail ? 2 : 1) }));
    return { t, r, ok: true };
  }

  function voice(L, t, d, variant) {
    const apps = ['ap2003', 'ap2004', 'ap2005'];
    const a = eapAuth(L, t, d, apps, variant === 'abandon' ? { abandon: true } : {});
    if (!a.ok) return a.t;
    const vowifi = variant === 'addr'
      ? { AppID: 'ap2004', EntitlementStatus: 0, AddrStatus: 2, TC_Status: 1, ProvStatus: 1, ServiceFlow_URL: 'https://es.operador.es/vowifi/e911', ServiceFlow_UserData: 'token=' + hexs(16) }
      : variant === 'incompatible'
        ? { AppID: 'ap2004', EntitlementStatus: 2, MessageForIncompatible: 'Tu tarifa no incluye llamadas WiFi' }
        : { AppID: 'ap2004', EntitlementStatus: 1, AddrStatus: 1, TC_Status: 1, ProvStatus: 1 };
    L.resp(a.t, a.r, 200, lat(240), xml(1, { t: d.token, v: variant === 'shorttoken' ? 900 : 86400 }, [
      { AppID: 'ap2003', EntitlementStatus: 1, NetworkVoiceIRATCapablity: 'EPS-Only' }, vowifi, { AppID: 'ap2005', EntitlementStatus: 1 }
    ]));
    return a.t + 2000;
  }

  function voicePoll(L, t, d, status) {
    const r = rid();
    L.req(t, r, d, 'GET', q(d, { app: ['ap2003', 'ap2004', 'ap2005'], vers: '1' }, true));
    if (status === 511) { L.resp(t, r, 511, lat(40), ''); return t + 500; }
    if (status === 503) { L.resp(t, r, 503, lat(30), '', 'Retry-After: 120'); return t + 300; }
    L.resp(t, r, 200, lat(70), xml(1, null, [{ AppID: 'ap2003', EntitlementStatus: 1 }, { AppID: 'ap2004', EntitlementStatus: 1, AddrStatus: 1, TC_Status: 1, ProvStatus: 1 }, { AppID: 'ap2005', EntitlementStatus: 1 }]));
    return t + 400;
  }

  function odsa(L, t, d, variant) {
    const app = variant === 'companion' || variant === 'companion-incompat' ? 'ap2006' : 'ap2009';
    const a = eapAuth(L, t, d, app, variant === 'reject' ? { authReject: true } : variant === 'sync' ? { syncFail: true } : variant === 'sync-fail' ? { syncFail: 'unrecovered' } : {});
    if (!a.ok) return a.t;
    L.resp(a.t, a.r, 200, lat(260), xml(1, { t: d.token, v: 86400 }, [{ AppID: app, OperationResult: 1 }]));
    t = a.t + 1500;
    const comp = app === 'ap2006' ? { companion_terminal_id: '35' + digits(13), companion_terminal_vendor: 'SM', companion_terminal_model: 'SM-R960', companion_terminal_service: 'SharedNumber', companion_terminal_eid: '89049032' + digits(24) } : { terminal_eid: d.eid };
    let r = rid();
    L.req(t, r, d, 'GET', q(d, Object.assign({ app, vers: '1', operation: 'CheckEligibility' }, comp), true));
    const elig = variant === 'companion-incompat' ? 2 : 1;
    L.resp(t, r, 200, lat(320), xml(1, null, [Object.assign({ AppID: app, OperationResult: 1 }, app === 'ap2006' ? { CompanionAppEligibility: elig, NotEnabledURL: elig === 1 ? undefined : 'https://es.operador.es/esim/watch-no-compatible' } : { PrimaryAppEligibility: 1 })].map(clean)));
    if (elig !== 1) return t + 1000;
    t += 2500 + R() * 4000;
    r = rid();
    const iccid = '893407' + digits(13);
    L.req(t, r, d, 'GET', q(d, Object.assign({ app, vers: '1', operation: 'ManageSubscription', operation_type: '0' }, comp), true));
    if (variant === 'odsa-error') {
      L.resp(t, r, 200, lat(1800), xml(1, null, [{ AppID: app, OperationResult: 100 }]));
      return t + 3000;
    }
    if (variant === 'no-dlinfo') {
      L.resp(t, r, 200, lat(900), xml(1, null, [{ AppID: app, OperationResult: 1, SubscriptionResult: 2 }]));
      return t + 3000;
    }
    if (variant === 'web') {
      L.resp(t, r, 200, lat(600), xml(1, null, [{ AppID: app, OperationResult: 1, SubscriptionResult: 1, SubscriptionServiceURL: 'https://es.operador.es/esim/alta', SubscriptionServiceUserData: 'imei=' + d.imei }]));
      t += 60000 + R() * 120000;
      r = rid();
      L.req(t, r, d, 'GET', q(d, Object.assign({ app, vers: '1', operation: 'ManageSubscription', operation_type: '0' }, comp), true));
    }
    L.resp(t, r, 200, lat(1100), xml(1, null, [{ AppID: app, OperationResult: 1, SubscriptionResult: 2, DownloadInfo: { ProfileIccid: iccid, ProfileSmdpAddress: 'smdp.operador.es' } }]));
    return t + 2000;
  }
  function clean(o) { for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k]; return o; }

  function rcs(L, t, d, variant) {
    if (variant === 'clf') {
      const st = R() < 0.9 ? 200 : 503;
      L.raw(t, `${d.ip} - - [${new Date(t).toUTCString().replace(/^\w+, (\d+) (\w+) (\d+) ([\d:]+) GMT$/, '$1/$2/$3:$4 +0000')}] "GET /rcs/config?vers=${R() < 0.5 ? 0 : 3}&app=ap2002&terminal_id=${d.imei}&terminal_vendor=${d.vendor}&terminal_model=${encodeURIComponent(d.model)}&terminal_sw_version=${d.sw}&IMSI=${d.imsi}&client_vendor=goog&client_version=messages-20241120 HTTP/1.1" ${st} ${st === 200 ? 4120 : 0} "-" "${d.ua}" rt=0.${String(80 + Math.floor(R() * 400)).padStart(3, '0')}`);
      return t + 1000;
    }
    const r = rid();
    L.req(t, r, d, 'GET', q(d, { app: 'ap2002', vers: '0', IMSI: d.imsi, MSISDN: '+346' + digits(8) }, true).replace('/?', '/rcs/config?'));
    const vers = variant === 'disabled' ? -1 : 3;
    L.resp(t, r, 200, lat(150), xml(vers, null, vers < 0 ? [] : [{ AppID: 'ap2002', EntitlementStatus: 1, IMS: { 'Conf-Uri': 'sip:conf@rcs.operador.es', 'Pcscf-Address': 'pcscf.rcs.operador.es' }, SERVICES: { ChatAuth: 1, FtAuth: 1, presencePrfl: 0 } }]));
    return t + 1000;
  }

  function apple(L, t, d, variant) {
    const path = '/apple/es/v1';
    let r = rid();
    L.req(t, r, d, 'POST', path, JSON.stringify({ 'message-id': 1, 'action-name': 'getAuthentication', 'device-id': d.deviceId, 'imsi': d.imsi }));
    L.resp(t, r, 200, lat(200), JSON.stringify({ 'message-id': 1, status: 6000, 'eap-aka': EAPB.challenge(1) }));
    t += 1200;
    r = rid();
    L.req(t, r, d, 'POST', path, JSON.stringify({ 'message-id': 2, 'action-name': 'getAuthentication', 'device-id': d.deviceId, 'eap-aka': EAPB.challengeResp(1) }));
    L.resp(t, r, 200, lat(180), JSON.stringify({ 'message-id': 2, status: 6000, token: hexs(32) }));
    t += 900;
    r = rid();
    L.req(t, r, d, 'POST', path, JSON.stringify({ 'message-id': 3, 'action-name': 'getPhoneNumber', 'device-id': d.deviceId }));
    L.resp(t, r, 200, lat(120), JSON.stringify({ 'message-id': 3, status: 6000, 'phone-number': '+346' + digits(8) }));
    t += 1500;
    r = rid();
    const action = d.model.startsWith('Watch') ? 'checkEligibility' : (R() < 0.5 ? 'transferPlan' : 'manageSubscription');
    L.req(t, r, d, 'POST', path, JSON.stringify({ 'message-id': 4, 'action-name': action, 'device-id': d.deviceId, eid: '89049032' + digits(24) }));
    L.resp(t, r, 200, lat(variant === 'slow' ? 9000 : 700), JSON.stringify({ 'message-id': 4, status: variant === 'error' ? 6004 : 6000 }));
    return t + 2000;
  }

  function generate() {
    R = rng(43);
    const L = new Log();
    const day = new Date(); day.setUTCHours(7, 0, 0, 0);
    const T0 = day.getTime() - 86400000;
    const H = 3600000;
    const at = (h) => T0 + h * H + Math.floor(R() * 600000);

    // Highlighted stories
    odsa(L, at(1.0), device(), 'ok');
    odsa(L, at(1.5), device(), 'companion');
    odsa(L, at(2.0), device(), 'companion-incompat');
    odsa(L, at(2.5), device(), 'sync');
    odsa(L, at(3.0), device(), 'reject');
    odsa(L, at(3.3), device(), 'sync-fail');
    odsa(L, at(4.0), device(), 'web');
    odsa(L, at(4.5), device(), 'odsa-error');
    odsa(L, at(5.0), device(), 'no-dlinfo');
    voice(L, at(1.2), device(), 'addr');
    voice(L, at(1.8), device(), 'incompatible');
    voice(L, at(2.2), device(), 'abandon');
    voice(L, at(2.8), device(), 'shorttoken');
    const tk = device(); let t = voice(L, at(3.6), tk, 'ok'); t = voicePoll(L, t + 4 * H, tk, 511); voice(L, t + 1000, tk, 'ok');
    const storm = device(); t = at(6.0); for (let i = 0; i < 7; i++) t = voicePoll(L, t + 8000 + R() * 6000, storm, 503);
    rcs(L, at(2.6), device(), 'disabled');
    apple(L, at(3.9), device('apple'), 'error');
    apple(L, at(4.2), device('apple'), 'slow');
    // missing terminal_id
    const bad = device(); const r = rid();
    L.req(at(5.5), r, bad, 'GET', `/?app=ap2004&vers=0&EAP_ID=${encodeURIComponent(eapId(bad)).replace('%40', '@')}`);
    L.resp(at(5.5), r, 400, 35, '');

    // Background traffic over 10 hours
    for (let i = 0; i < 260; i++) {
      const h = R() * 10, x = R();
      if (x < 0.32) {
        const d = device(); let tt = voice(L, at(h), d, R() < 0.06 ? 'addr' : 'ok');
        for (let k = 0; k < 1 + Math.floor(R() * 3); k++) {
          const code = R() < 0.03 ? 511 : 200;
          tt = voicePoll(L, tt + (20 + R() * 60) * 60000, d, code);
          if (code === 511 && R() < 0.8) tt = voice(L, tt + 1500, d, 'ok');
        }
      } else if (x < 0.52) odsa(L, at(h), device(), R() < 0.08 ? pick(['companion-incompat', 'sync', 'odsa-error', 'reject']) : (R() < 0.4 ? 'companion' : 'ok'));
      else if (x < 0.72) rcs(L, at(h), device(), R() < 0.6 ? 'clf' : (R() < 0.05 ? 'disabled' : 'ok'));
      else apple(L, at(h), device('apple'), R() < 0.06 ? 'error' : 'ok');
    }
    return L.text();
  }

  root.ESDemo = { generate };
})(typeof self !== 'undefined' ? self : this);
