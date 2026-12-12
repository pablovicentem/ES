/* ES Lens — log parser. Works in window and in Web Workers (no DOM APIs). */
(function (root) {
  'use strict';
  const S = root.ESSpec;

  const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
  const RE_ISO = /(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,6}))?\s*(Z|[+-]\d{2}:?\d{2})?/;
  const RE_CLF = /\[?(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*([+-]\d{4})?\]?/;
  const RE_SYSLOG = /^(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/;
  const RE_REC_START = /^(?:\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{1,3}(?:\.\d{1,3}){3}\s|[0-9a-f:]+:[0-9a-f:]*\s+-\s|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\[\d{2}\/\w{3}\/\d{4}|\d{2}\/\w{3}\/\d{4}:)/i;
  const RE_REQ_LINE = /\b(GET|POST|PUT|DELETE|PATCH|HEAD)\s+((?:https?:\/\/[^\s"]+)|\/[^\s"]*)(?:\s+HTTP\/[\d.]+)?/;
  const RE_HTTP_STATUS_LINE = /\bHTTP\/[\d.]+\s+(\d{3})\b/;
  const RE_CLF_STATUS = /"\s+(\d{3})\s+(?:\d+|-)/;
  const RE_STATUS_KV = /\b(?:status|http_status|statusCode|status_code|http\.status_code|response_code|code)\s*["']?\s*[=:]\s*["']?(\d{3})\b/i;
  const RE_ARROW_STATUS = /(?:<--|<<|\bresponse\b|\bresp\b)\s*:?\s*(\d{3})\b/i;
  const RE_LATENCY = /\b(?:latency|duration|elapsed|request_time|response_time|took|rt|time_taken|upstream_response_time)\s*["']?\s*[=:]\s*["']?([\d.]+)\s*(ms|s|µs|us)?/i;
  const RE_REQID = /\b(?:request[_-]?id|req[_-]?id|rid|trace[_-]?id|x-request-id|correlation[_-]?id|txid|session[_-]?id)\s*["']?\s*[=:]\s*["']?([\w\-.:]{3,})/i;
  const RE_REQID_BR = /\[((?:req|rid|trace|tx)[-_][\w-]{3,})\]/i;
  const RE_IP = /(?:^|\s|client[_-]?ip\s*[=:]\s*|client\s*[=:]\s*|remote(?:_addr)?\s*[=:]\s*|ip\s*[=:]\s*)"?(\d{1,3}(?:\.\d{1,3}){3})\b/i;
  const RE_UA = /(?:User-Agent:\s*([^\r\n]+))|(?:\bua\s*=\s*"([^"]+)")|(?:"[^"]*"\s+"([^"]+)"\s*(?:$|\s))/i;
  const RE_RETRY_AFTER = /Retry-After:\s*(\d+)/i;
  const RE_XML = /(<\?xml[\s\S]*?<\/wap-provisioningdoc>|<wap-provisioningdoc[\s\S]*?<\/wap-provisioningdoc>|<characteristic[\s\S]*<\/characteristic>)/i;
  const RE_DIR_REQ = /(?:-->|>>|\bincoming request\b|\brequest\s*:|\bREQ\b)/i;
  const RE_DIR_RESP = /(?:<--|<<|\bresponse\b|\bRESP\b|HTTP\/[\d.]+\s+\d{3})/i;
  const KNOWN_PARAMS = Object.keys(S.REQUEST_PARAMS);
  const RE_KV_PARAM = new RegExp('\\b(' + KNOWN_PARAMS.map((k) => k.replace(/_/g, '[_]')).join('|') + ')\\s*[=:]\\s*"?([^\\s"&,;]+)', 'g');

  function parseTs(s, defaultYear) {
    if (s == null) return null;
    if (typeof s === 'number') return s > 1e12 ? s : s * 1000;
    if (/^\d{10}(\.\d+)?$/.test(s)) return parseFloat(s) * 1000;
    if (/^\d{13}$/.test(s)) return +s;
    let m = RE_ISO.exec(s);
    if (m) {
      const frac = m[3] ? ('.' + m[3].slice(0, 3).padEnd(3, '0')) : '';
      let tz = m[4] || '';
      if (tz && tz !== 'Z' && !tz.includes(':')) tz = tz.slice(0, 3) + ':' + tz.slice(3);
      const t = Date.parse(`${m[1]}T${m[2]}${frac}${tz || 'Z'}`);
      return isNaN(t) ? null : t;
    }
    m = RE_CLF.exec(s);
    if (m && MONTHS[m[2].toLowerCase()] !== undefined) {
      let t = Date.UTC(+m[3], MONTHS[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6], m[7] ? +m[7].slice(0, 3).padEnd(3, '0') : 0);
      if (m[8]) { const sign = m[8][0] === '-' ? -1 : 1; t -= sign * ((+m[8].slice(1, 3)) * 60 + (+m[8].slice(3, 5))) * 60000; }
      return t;
    }
    m = RE_SYSLOG.exec(s);
    if (m && MONTHS[m[1].toLowerCase()] !== undefined) {
      return Date.UTC(defaultYear || new Date().getUTCFullYear(), MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]);
    }
    return null;
  }

  function safeDecode(v) {
    try { return decodeURIComponent(v.replace(/\+/g, ' ')); } catch { return v; }
  }

  function parseQuery(url) {
    const out = {};
    const qi = url.indexOf('?');
    if (qi < 0) return out;
    for (const part of url.slice(qi + 1).split('#')[0].split('&')) {
      if (!part) continue;
      const eq = part.indexOf('=');
      const k = safeDecode(eq < 0 ? part : part.slice(0, eq));
      const v = eq < 0 ? '' : safeDecode(part.slice(eq + 1));
      if (k in out) out[k] = [].concat(out[k], v); else out[k] = v;
    }
    return out;
  }

  // ---------- EAP ----------
  function b64ToBytes(s) {
    s = String(s).trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');

  function decodeEap(b64) {
    let b;
    try { b = b64ToBytes(b64); } catch { return { error: 'Base64 inválido' }; }
    if (b.length < 4) return { error: 'Paquete EAP demasiado corto' };
    const r = { code: b[0], codeName: S.EAP.codes[b[0]] || `Code ${b[0]}`, id: b[1], length: (b[2] << 8) | b[3], attrs: [], raw: hex(b) };
    if (r.length !== b.length) r.lengthMismatch = true;
    if ((r.code === 1 || r.code === 2) && b.length >= 5) {
      r.type = b[4];
      r.typeName = S.EAP.types[r.type] || `Type ${r.type}`;
      if (r.type === 1) { r.identity = new TextDecoder().decode(b.slice(5)); return r; }
      if ((r.type === 23 || r.type === 50) && b.length >= 8) {
        r.subtype = b[5];
        r.subtypeName = S.EAP.subtypes[r.subtype] || `Subtype ${r.subtype}`;
        let p = 8;
        while (p + 2 <= b.length) {
          const t = b[p], len = b[p + 1] * 4;
          if (len === 0 || p + len > b.length) { r.malformed = true; break; }
          const val = b.slice(p + 2, p + len);
          const a = { type: t, name: S.EAP.attributes[t] || `AT_${t}`, hex: hex(val) };
          if (t === 14 || t === 132 || t === 133 || t === 23) {
            const l = (val[0] << 8) | val[1];
            a.text = new TextDecoder().decode(val.slice(2, 2 + l));
          } else if (t === 12) {
            a.value = (val[0] << 8) | val[1];
            a.text = S.EAP.notifications[a.value] || (a.value & 0x8000 ? 'Success' : 'Failure');
          } else if (t === 22 || t === 19 || t === 24) {
            a.value = (val[0] << 8) | val[1];
          } else if ([1, 2, 7, 11, 21].includes(t)) {
            // AT_RAND/AUTN/NONCE_MT/MAC/NONCE_S carry 2 reserved bytes; AT_AUTS (4) does not
            a.hex = hex(val.slice(2));
          }
          r.attrs.push(a);
          p += len;
        }
      }
    }
    return r;
  }

  // ---------- TS.43 config: XML ----------
  function parseCharacteristicXml(xml) {
    const rootNode = { type: 'ROOT', parms: {}, children: [] };
    const stack = [rootNode];
    const re = /<characteristic\b[^>]*?\btype\s*=\s*"([^"]*)"[^>]*?(\/?)>|<\/characteristic\s*>|<parm\b[^>]*?\bname\s*=\s*"([^"]*)"[^>]*?\bvalue\s*=\s*"([^"]*)"[^>]*?\/?>|<parm\b[^>]*?\bvalue\s*=\s*"([^"]*)"[^>]*?\bname\s*=\s*"([^"]*)"[^>]*?\/?>/gi;
    let m;
    while ((m = re.exec(xml))) {
      if (m[1] !== undefined) {
        const node = { type: m[1], parms: {}, children: [] };
        stack[stack.length - 1].children.push(node);
        if (!m[2]) stack.push(node);
      } else if (m[0].startsWith('</')) {
        if (stack.length > 1) stack.pop();
      } else {
        const name = m[3] !== undefined ? m[3] : m[6];
        const value = xmlUnescape(m[3] !== undefined ? m[4] : m[5]);
        const cur = stack[stack.length - 1].parms;
        if (name in cur) cur[name] = [].concat(cur[name], value); else cur[name] = value;
      }
    }
    return rootNode;
  }
  function xmlUnescape(s) {
    return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  }

  function flattenNode(node, into) {
    for (const [k, v] of Object.entries(node.parms)) if (!(k in into)) into[k] = v;
    for (const c of node.children) flattenNode(c, into);
    return into;
  }

  function configFromTree(tree) {
    const cfg = { applications: [], tree };
    (function walk(node) {
      const t = node.type.toUpperCase();
      if (t === 'VERS') { cfg.vers = node.parms.version; cfg.validity = node.parms.validity; }
      else if (t === 'TOKEN') { cfg.token = node.parms.token; cfg.tokenValidity = node.parms.validity; }
      else if (t === 'APPLICATION') {
        const params = flattenNode(node, {});
        cfg.applications.push({ AppID: params.AppID || params.APPID || '?', params });
        return;
      }
      node.children.forEach(walk);
    })(tree);
    // RCS documents: APPLICATION blocks use AppID ap2002 or have IMS/SERVICES subtrees
    return cfg;
  }

  // ---------- TS.43 config: JSON ----------
  function configFromJson(obj) {
    const cfg = { applications: [], json: obj };
    const lower = (o) => { const r = {}; for (const k of Object.keys(o)) r[k.toLowerCase()] = o[k]; return r; };
    const top = lower(obj);
    const vers = top.vers || top.version;
    if (vers && typeof vers === 'object') { cfg.vers = String(vers.version ?? vers.Version ?? ''); cfg.validity = vers.validity ?? vers.Validity; }
    const tok = top.token;
    if (tok && typeof tok === 'object') { cfg.token = tok.token ?? tok.Token; cfg.tokenValidity = tok.validity ?? tok.Validity; }
    const pushApp = (id, o) => {
      const params = {};
      (function flat(x) { for (const [k, v] of Object.entries(x)) { if (v && typeof v === 'object' && !Array.isArray(v)) flat(v); else params[k] = Array.isArray(v) ? v.map(String) : String(v); } })(o);
      cfg.applications.push({ AppID: id || params.AppID || '?', params });
    };
    for (const [k, v] of Object.entries(obj)) {
      if (/^ap\d{4}$/i.test(k) && v && typeof v === 'object') [].concat(v).forEach((x) => pushApp(k.toLowerCase(), x));
      if (/^application$/i.test(k)) [].concat(v).forEach((x) => x && typeof x === 'object' && pushApp(x.AppID || x.appid, x));
    }
    return cfg;
  }

  // ---------- JSON extraction ----------
  function extractJsonObjects(text) {
    const out = [];
    for (let i = 0; i < text.length && out.length < 6; i++) {
      if (text[i] !== '{') continue;
      let depth = 0, inStr = false, esc = false;
      for (let j = i; j < text.length; j++) {
        const c = text[j];
        if (inStr) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false; continue; }
        if (c === '"') inStr = true;
        else if (c === '{') depth++;
        else if (c === '}' && --depth === 0) {
          try { out.push({ obj: JSON.parse(text.slice(i, j + 1)), raw: text.slice(i, j + 1) }); i = j; } catch { /* not JSON */ }
          break;
        }
      }
    }
    return out;
  }

  const findKey = (o, names) => {
    for (const n of names) for (const k of Object.keys(o)) if (k.toLowerCase() === n) return o[k];
    return undefined;
  };

  // ---------- record → event ----------
  let seq = 0;
  function newEvent(src) {
    return {
      id: ++seq, src, ts: null, method: null, url: null, path: null, query: {}, apps: [], operation: null,
      operationType: null, status: null, latencyMs: null, clientIp: null, ua: null, requestId: null,
      reqBody: null, respBody: null, config: null, eapReq: null, eapResp: null, apple: null, retryAfter: null,
      raw: [], findings: []
    };
  }

  function applyRequest(ev, method, url) {
    ev.method = method;
    ev.url = url;
    ev.path = url.replace(/^https?:\/\/[^/]+/, '').split('?')[0] || '/';
    Object.assign(ev.query, parseQuery(url));
  }

  function absorbJson(ev, obj, raw, hint) {
    // Apple ES (action-name based, possibly wrapped in a messages array)
    const msgs = Array.isArray(obj.messages) ? obj.messages : (Array.isArray(obj.responses) ? obj.responses : [obj]);
    const m0 = msgs[0] && typeof msgs[0] === 'object' ? msgs[0] : obj;
    const action = findKey(m0, ['action-name', 'action_name', 'actionname']);
    const appleStatus = findKey(m0, ['status']);
    const eap = findKey(m0, ['eap-relay-packet', 'eap_relay_packet', 'eap-aka', 'eap-payload', 'eappacket']);
    const isAppleShape = action !== undefined || findKey(m0, ['message-id', 'device-id']) !== undefined;

    let dir = hint;
    if (eap) {
      const d = decodeEap(eap);
      // EAP Request/Success/Failure come from the server; EAP Response from the device
      dir = d.code === 2 ? 'req' : (d.code ? 'resp' : hint);
      if (dir === 'req') ev.eapReq = d; else ev.eapResp = d;
    }
    if (isAppleShape) {
      ev.apple = ev.apple || {};
      if (action !== undefined) ev.apple.action = String(action);
      const mid = findKey(m0, ['message-id']);
      if (mid !== undefined) ev.apple.messageId = mid;
      const dev = findKey(m0, ['device-id', 'unique-id']);
      if (dev !== undefined) ev.apple.deviceId = String(dev);
      if (appleStatus !== undefined && /^\d{4}$/.test(String(appleStatus))) { ev.apple.status = +appleStatus; dir = 'resp'; }
      else if (action !== undefined && !dir) dir = 'req';
      for (const k of ['imsi', 'msisdn', 'eid', 'iccid', 'imei', 'phone-number']) {
        const v = findKey(m0, [k]);
        if (v !== undefined) ev.apple[k] = String(v);
      }
    }
    const cfg = configFromJson(obj);
    if (cfg.applications.length || cfg.vers !== undefined || cfg.token) { ev.config = mergeCfg(ev.config, cfg); dir = 'resp'; }
    if (!dir) dir = ev.method && ev.status == null ? 'req' : 'resp';
    if (dir === 'req') { ev.reqBody = ev.reqBody ? ev.reqBody + '\n' + raw : raw; collectParams(ev, obj); }
    else ev.respBody = ev.respBody ? ev.respBody + '\n' + raw : raw;
  }

  function collectParams(ev, obj) {
    for (const [k, v] of Object.entries(obj)) {
      if (S.REQUEST_PARAMS[k] && (typeof v === 'string' || typeof v === 'number') && !(k in ev.query)) ev.query[k] = String(v);
    }
  }

  function mergeCfg(a, b) {
    if (!a) return b;
    a.applications.push(...b.applications);
    for (const k of ['vers', 'validity', 'token', 'tokenValidity']) if (a[k] === undefined && b[k] !== undefined) a[k] = b[k];
    return a;
  }

  function parseTextRecord(text, src, year) {
    const ev = newEvent(src);
    ev.raw = text;
    const firstLine = text.split('\n', 1)[0];
    ev.ts = parseTs(firstLine, year);

    let body = text;
    const xm = RE_XML.exec(text);
    if (xm) {
      ev.respBody = xm[1];
      ev.config = configFromTree(parseCharacteristicXml(xm[1]));
      body = text.replace(xm[1], ' ');
    }

    const req = RE_REQ_LINE.exec(body);
    if (req) applyRequest(ev, req[1], req[2]);

    let st = RE_HTTP_STATUS_LINE.exec(body) || (req && RE_CLF_STATUS.exec(body.slice(req.index))) || RE_STATUS_KV.exec(body) || RE_ARROW_STATUS.exec(body);
    if (st) ev.status = +st[1];

    const lat = RE_LATENCY.exec(body);
    if (lat) {
      let v = parseFloat(lat[1]);
      const unit = (lat[2] || '').toLowerCase();
      if (unit === 's' || (!unit && lat[1].includes('.') && v < 100)) v *= 1000;
      else if (unit === 'us' || unit === 'µs') v /= 1000;
      ev.latencyMs = Math.round(v);
    }
    const rid = RE_REQID.exec(body) || RE_REQID_BR.exec(body);
    if (rid) ev.requestId = rid[1];
    const ip = RE_IP.exec(body);
    if (ip) ev.clientIp = ip[1];
    const ua = RE_UA.exec(body);
    if (ua) ev.ua = (ua[1] || ua[2] || ua[3] || '').trim() || null;
    const ra = RE_RETRY_AFTER.exec(body);
    if (ra) ev.retryAfter = +ra[1];

    const dirHint = RE_DIR_RESP.test(firstLine) && !RE_DIR_REQ.test(firstLine) ? 'resp' : (RE_DIR_REQ.test(firstLine) ? 'req' : null);
    ev.dir = req ? 'req' : dirHint;
    for (const { obj, raw } of extractJsonObjects(body)) absorbJson(ev, obj, raw, ev.status != null && !req ? 'resp' : (req && ev.status == null ? 'req' : dirHint));

    // Loose key=value TS.43 parameters outside the URL
    RE_KV_PARAM.lastIndex = 0;
    let kv;
    const noUrl = ev.url ? body.replace(ev.url, ' ') : body;
    while ((kv = RE_KV_PARAM.exec(noUrl))) if (!(kv[1] in ev.query)) ev.query[kv[1]] = safeDecode(kv[2]);
    const imei = /\bimei\s*["']?\s*[=:]\s*["']?(\d{14,16})\b/i.exec(noUrl);
    if (imei && !ev.query.terminal_id) ev.query.terminal_id = imei[1];
    return ev;
  }

  function parseJsonRecord(obj, raw, src) {
    const ev = newEvent(src);
    ev.raw = raw;
    const flat = {};
    (function f(o, p) {
      for (const [k, v] of Object.entries(o)) {
        const key = (p ? p + '.' : '') + k;
        if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length < 80) f(v, key);
        else flat[key.toLowerCase()] = v;
      }
    })(obj, '');
    const pick = (...names) => {
      for (const n of names) for (const k of Object.keys(flat)) if (k === n || k.endsWith('.' + n)) return flat[k];
      return undefined;
    };
    ev.ts = parseTs(pick('@timestamp', 'timestamp', 'time', 'ts', 'date', 'datetime', 'time_local', 'eventtime'));
    const method = pick('method', 'http_method', 'request_method', 'http.method', 'verb');
    let url = pick('url', 'uri', 'request_uri', 'path', 'request', 'http.url', 'url.original', 'requesturl', 'full_url');
    if (typeof url === 'string') {
      const rl = RE_REQ_LINE.exec(url);
      if (rl) applyRequest(ev, rl[1], rl[2]);
      else {
        const q = pick('query', 'query_string', 'querystring', 'args');
        const full = q && !url.includes('?') ? `${url}?${q}` : url;
        applyRequest(ev, String(method || 'GET').toUpperCase(), full.startsWith('/') || full.startsWith('http') ? full : '/' + full);
      }
    }
    const st = pick('status', 'status_code', 'statuscode', 'http_status', 'response_code', 'http.status_code', 'response.status');
    if (st !== undefined && /^\d{3}$/.test(String(st))) ev.status = +st;
    let lat = pick('latency_ms', 'duration_ms', 'elapsed_ms', 'response_time_ms', 'latency', 'duration', 'elapsed', 'response_time', 'request_time', 'took');
    if (lat !== undefined) {
      lat = parseFloat(lat);
      const k = Object.keys(flat).find((x) => /request_time|duration$|response_time$/.test(x));
      if (k && lat < 100 && /request_time/.test(k)) lat *= 1000;
      if (!isNaN(lat)) ev.latencyMs = Math.round(lat);
    }
    ev.requestId = pick('request_id', 'requestid', 'req_id', 'reqid', 'trace_id', 'traceid', 'x-request-id', 'correlation_id', 'rid') ?? null;
    ev.clientIp = pick('client_ip', 'clientip', 'remote_addr', 'remote_ip', 'ip', 'client.ip', 'source.ip') ?? null;
    ev.ua = pick('user_agent', 'useragent', 'http_user_agent', 'user-agent', 'ua') ?? null;
    if (ev.requestId != null) ev.requestId = String(ev.requestId);
    const imei = pick('imei');
    if (!ev.query.terminal_id && imei != null && /^\d{14,16}$/.test(String(imei))) ev.query.terminal_id = String(imei);

    for (const [k, v] of Object.entries(flat)) {
      const short = k.split('.').pop();
      const canon = KNOWN_PARAMS.find((p) => p.toLowerCase() === short);
      if (canon && (typeof v === 'string' || typeof v === 'number') && !(canon in ev.query)) ev.query[canon] = String(v);
    }
    const deep = (names) => {
      let found;
      (function walk(o, d) {
        if (found !== undefined || !o || typeof o !== 'object' || d > 4) return;
        for (const [k, v] of Object.entries(o)) {
          if (names.includes(k.toLowerCase())) { found = v; return; }
        }
        for (const v of Object.values(o)) walk(v, d + 1);
      })(obj, 0);
      return found;
    };
    const bodies = [
      [deep(['request_body', 'requestbody', 'req_body']) ?? pick('request.body'), 'req'],
      [deep(['response_body', 'responsebody', 'resp_body']) ?? pick('response.body', 'body', 'message', 'msg', 'payload'), null]
    ];
    for (const [b, hint] of bodies) {
      if (b == null) continue;
      if (typeof b === 'object') { absorbJson(ev, b, JSON.stringify(b), hint); continue; }
      const s = String(b);
      const xm = RE_XML.exec(s);
      if (xm) { ev.respBody = xm[1]; ev.config = mergeCfg(ev.config, configFromTree(parseCharacteristicXml(xm[1]))); continue; }
      const sub = parseTextRecord(s, src);
      for (const { obj: o, raw: r } of extractJsonObjects(s)) absorbJson(ev, o, r, hint);
      if (!ev.method && sub.method) { ev.method = sub.method; ev.url = sub.url; ev.path = sub.path; Object.assign(ev.query, sub.query); }
      for (const [k, v] of Object.entries(sub.query)) if (!(k in ev.query)) ev.query[k] = v;
      if (ev.status == null && sub.status != null) ev.status = sub.status;
      if (ev.latencyMs == null && sub.latencyMs != null) ev.latencyMs = sub.latencyMs;
      if (!ev.requestId && sub.requestId) ev.requestId = sub.requestId;
    }
    if (obj['action-name'] || obj.messages || obj['eap-relay-packet']) absorbJson(ev, obj, raw, null);
    ev.dir = ev.method ? 'req' : (ev.status != null ? 'resp' : null);
    return ev;
  }

  function braceDelta(l) {
    let d = 0;
    for (let i = 0; i < l.length; i++) { const c = l.charCodeAt(i); if (c === 123) d++; else if (c === 125) d--; }
    return Math.max(d, -1000);
  }

  function isInteresting(ev) {
    return ev.method || ev.status != null || ev.config || ev.eapReq || ev.eapResp || ev.apple || ev.requestId || Object.keys(ev.query).length;
  }

  function hasResponse(ev) { return ev.status != null || ev.config || ev.eapResp || (ev.apple && ev.apple.status != null) || ev.respBody; }

  function mergeInto(req, resp) {
    for (const k of ['status', 'latencyMs', 'config', 'eapResp', 'respBody', 'retryAfter']) if (resp[k] != null && req[k] == null) req[k] = resp[k];
    if (resp.apple) req.apple = Object.assign({}, req.apple || {}, resp.apple, req.apple && req.apple.action ? { action: req.apple.action } : {});
    if (resp.ts && req.ts && req.latencyMs == null && resp.ts >= req.ts) req.latencyMs = resp.ts - req.ts;
    for (const [k, v] of Object.entries(resp.query)) if (!(k in req.query)) req.query[k] = v;
    req.raw = req.raw + '\n' + resp.raw;
    if (req.ranges && resp.ranges) for (const r of resp.ranges) req.ranges.push(r);
    req.merged = true;
  }

  // Streaming request/response correlation. Complete events are emitted immediately;
  // requests wait (bounded) for their response.
  function createCorrelator(emit) {
    const pendingById = new Map();
    const pending = [];
    const release = (ev) => { if (ev.requestId && pendingById.get(ev.requestId) === ev) pendingById.delete(ev.requestId); emit(ev); };
    return {
      push(ev) {
        const isReqOnly = ev.method && !hasResponse(ev);
        const isRespOnly = !ev.method && hasResponse(ev);
        if (isRespOnly) {
          let target = ev.requestId && pendingById.get(ev.requestId);
          if (!target && !ev.requestId) {
            for (let i = pending.length - 1; i >= 0; i--) {
              const p = pending[i];
              if (p.requestId) continue;
              if (ev.clientIp && p.clientIp && ev.clientIp !== p.clientIp) continue;
              if (ev.ts && p.ts && ev.ts - p.ts > 120000) break;
              target = p; break;
            }
          }
          if (target) {
            mergeInto(target, ev);
            pending.splice(pending.indexOf(target), 1);
            release(target);
            return;
          }
        }
        if (isReqOnly) {
          pending.push(ev);
          if (ev.requestId) pendingById.set(ev.requestId, ev);
          if (pending.length > 500) release(pending.shift());
          return;
        }
        emit(ev);
      },
      end() { while (pending.length) release(pending.shift()); },
      minStart() {
        let m = Infinity;
        for (const p of pending) if (p.ranges && p.ranges[0][0] < m) m = p.ranges[0][0];
        return m;
      },
      minLine() {
        let best = null;
        for (const p of pending) if (p.ranges && (!best || p.ranges[0][0] < best.ranges[0][0])) best = p;
        return best ? best.line : null;
      }
    };
  }

  function finalize(ev) {
    let apps = ev.query.app != null ? [].concat(ev.query.app).flatMap((a) => String(a).split(',')).map((a) => a.trim()).filter(Boolean) : [];
    if (ev.config) for (const a of ev.config.applications) if (a.AppID && !apps.includes(a.AppID)) apps.push(a.AppID);
    if (ev.apple && !apps.length) apps = ['apple'];
    if (!apps.length && /rcs|rcc|ims-config|\/rcsconfig/i.test(ev.path || '')) apps = ['ap2002'];
    ev.apps = apps;
    ev.operation = ev.query.operation || (ev.apple && ev.apple.action) || null;
    ev.operationType = ev.query.operation_type != null ? String(ev.query.operation_type) : null;
    const eapId = ev.query.EAP_ID || (ev.eapReq && ev.eapReq.identity) || null;
    let imsi = ev.query.IMSI || (ev.apple && ev.apple.imsi) || null;
    let realm = null;
    if (eapId) {
      const m = /^[0-7]?(\d{14,15})@(.*)$/.exec(eapId);
      if (m) { imsi = imsi || m[1]; realm = m[2]; }
    }
    ev.imsi = imsi;
    const plmn = realm && /mnc(\d{2,3})\.mcc(\d{3})/i.exec(realm);
    ev.plmn = plmn ? `${plmn[2]}-${plmn[1]}` : (imsi ? `${imsi.slice(0, 3)}-${imsi.slice(3, 5)}` : null);
    ev.imei = ev.query.terminal_id || (ev.apple && ev.apple.imei) || null;
    ev.vendor = ev.query.terminal_vendor || (ev.apple ? 'Apple' : (ev.ua && /iphone|ipad|watch|cfnetwork|darwin/i.test(ev.ua) ? 'Apple' : null));
    const uaModel = ev.ua && /\b((?:iPhone|iPad|Watch)\d+,\d+)/.exec(ev.ua);
    ev.model = ev.query.terminal_model || (uaModel ? uaModel[1] : null);
    ev.kind = ev.eapReq || ev.eapResp ? 'eap' : (ev.apple ? 'apple' : (ev.operation ? 'odsa' : (ev.apps.length ? 'config' : 'other')));
    if (ev.status == null && ev.apple && ev.apple.status != null) ev.status = 200;
    delete ev.dir;
    return ev;
  }

  const MAX_RECORD_CHARS = 1 << 20;
  const SNIFF_LINES = 400;

  /** Parse one record of a file whose mode ('jsonl' | 'text' | 'blocks') is already known. */
  function parseRecord(text, mode, src, year) {
    if (mode === 'jsonl') {
      const s = text.trim();
      try { return parseJsonRecord(JSON.parse(s), s, src); } catch { return parseTextRecord(s, src, year); }
    }
    return parseTextRecord(mode === 'blocks' ? text.trim() : text, src, year);
  }

  /**
   * Incremental parser: feed lines with their [start, end) offsets; emits finalized events carrying
   * `ranges` (offsets of the records that compose them) and `line`.
   *
   * Live tailing: `end({ hold: true })` keeps the open record and requests still waiting for their
   * response, and returns `resumeAt` (byte offset to re-parse from on the next increment), the line
   * number before it and the starts of events already emitted after it (pass them back as `skip`).
   */
  function createStream(fileName, emit, opts = {}) {
    const year = new Date().getUTCFullYear();
    const st = { mode: opts.mode || null, lines: 0, records: 0 };
    const sniff = [];
    const skip = opts.skip ? new Set(opts.skip) : null;
    let emitted = [];
    let n = opts.startLine || 0, cur = null;
    const corr = createCorrelator((ev) => {
      const s0 = ev.ranges[0][0];
      if (skip && skip.has(s0)) return;
      emitted.push(s0);
      if (emitted.length > 20000) {
        const lo = Math.min(cur ? cur.s : Infinity, corr.minStart());
        emitted = emitted.filter((s) => s >= lo);
      }
      emit(finalize(ev));
    });

    function record(text, s, e, num) {
      st.records++;
      const ev = parseRecord(text, st.mode, `${fileName}:${num}`, year);
      ev.ranges = [[s, e]];
      ev.line = num;
      if (isInteresting(ev)) corr.push(ev);
    }
    function flush() {
      if (!cur) return;
      record(cur.parts.join('\n'), cur.s, cur.e, cur.n);
      cur = null;
    }
    function open(l, s, e, num) { cur = { parts: [l], len: l.length, s, e, n: num, braces: braceDelta(l) }; }
    function append(l, e) {
      if (cur.len < MAX_RECORD_CHARS) { cur.parts.push(l); cur.len += l.length + 1; }
      cur.e = e;
      cur.braces += braceDelta(l);
    }
    function feed(l, s, e, num) {
      const blank = !l.trim();
      if (!blank) st.lines++;
      if (st.mode === 'jsonl') { if (!blank) record(l, s, e, num); return; }
      if (st.mode === 'blocks') {
        if (blank) flush(); else if (cur) append(l, e); else open(l, s, e, num);
        return;
      }
      if (RE_REC_START.test(l) && !(cur && cur.braces > 0)) { flush(); open(l, s, e, num); }
      else if (cur) append(l, e);
      else if (!blank) open(l, s, e, num);
    }
    function decide() {
      const ne = sniff.filter((x) => x[0].trim());
      const json = ne.filter((x) => x[0].trim().startsWith('{')).length;
      st.mode = ne.length && json / ne.length > 0.6 ? 'jsonl' : (ne.some((x) => RE_REC_START.test(x[0])) ? 'text' : 'blocks');
      for (const x of sniff) feed(x[0], x[1], x[2], x[3]);
      sniff.length = 0;
    }
    return {
      push(line, s, e) {
        n++;
        if (st.mode === null) {
          sniff.push([line, s, e, n]);
          if (sniff.length >= SNIFF_LINES) decide();
          return;
        }
        feed(line, s, e, n);
      },
      end({ hold = false, tailAt = Infinity } = {}) {
        if (st.mode === null) decide();
        const info = { mode: st.mode, format: st.mode === 'jsonl' ? 'JSON Lines' : 'Texto / HTTP', lines: st.lines, records: st.records };
        if (!hold) {
          flush();
          corr.end();
          return info;
        }
        // Resume from the earliest unfinished thing: open record, pending request or partial last line
        let resumeAt = tailAt, resumeLine = n;
        if (cur && cur.s < resumeAt) { resumeAt = cur.s; resumeLine = cur.n - 1; }
        const ps = corr.minStart();
        if (ps < resumeAt) { resumeAt = ps; resumeLine = corr.minLine() - 1; }
        return Object.assign(info, { resumeAt, resumeLine, emitted: emitted.filter((s) => s >= resumeAt) });
      }
    };
  }

  /** Whole-text convenience wrapper (decoder, small inputs). Offsets are character positions. */
  function parse(text, fileName) {
    const t0 = Date.now();
    const events = [];
    const stream = createStream(fileName, (ev) => events.push(ev));
    let pos = 0;
    while (pos <= text.length) {
      let nl = text.indexOf('\n', pos);
      if (nl < 0) nl = text.length;
      let line = text.slice(pos, nl);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      if (nl < text.length || line) stream.push(line, pos, nl);
      pos = nl + 1;
    }
    const info = stream.end();
    return Object.assign({ events, ms: Date.now() - t0 }, info);
  }

  root.ESParser = {
    parse, createStream, parseRecord, mergeInto, decodeEap, parseCharacteristicXml, configFromTree, configFromJson,
    parseQuery, parseTs, extractJsonObjects, parseTextRecord, finalize
  };
})(typeof self !== 'undefined' ? self : this);
