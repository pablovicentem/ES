/* ES Lens — diagnostics engine, flow reconstruction and statistics. */
(function (root) {
  'use strict';
  const S = root.ESSpec;
  const SEV_RANK = { crit: 4, err: 3, warn: 2, info: 1, ok: 0 };
  const FLOW_GAP_MS = 15 * 60 * 1000;

  function add(ev, sev, code, title, detail, fix, spec) {
    ev.findings.push({ sev, code, title, detail: detail || '', fix: fix || '', spec: spec || '' });
  }

  function statusLabel(map, v) {
    const e = S.STATUS_MAPS[map] && S.STATUS_MAPS[map][String(v)];
    return e ? e : [String(v), 'info'];
  }

  function eapRules(ev, d, fromServer) {
    if (!d || d.error) {
      if (d && d.error) add(ev, 'err', 'EAP-DECODE', 'Paquete EAP no decodificable', d.error, 'Verifica que eap-relay-packet sea Base64 estándar sin truncar.', 'RFC 4187');
      return;
    }
    if (d.lengthMismatch) add(ev, 'warn', 'EAP-LEN', 'Longitud EAP inconsistente', `Cabecera indica ${d.length} bytes`, 'Posible truncado del paquete en el log o en el transporte.', 'RFC 3748 §4');
    if (d.code === 4) add(ev, 'err', 'EAP-FAILURE', 'EAP-Failure enviado por el ES', 'La autenticación EAP-AKA ha fallado definitivamente.', 'Revisa el motivo previo (Auth-Reject, MAC inválido, suscriptor no provisionado en HSS/UDM).', 'RFC 4187 §4');
    if (d.code === 3) add(ev, 'ok', 'EAP-SUCCESS', 'EAP-Success', 'Autenticación EAP-AKA completada.', '', 'RFC 4187');
    switch (d.subtype) {
      case 1:
        if (fromServer) add(ev, 'info', 'EAP-CHALLENGE', `${d.typeName} Challenge emitido`, 'El ES ha obtenido un vector de autenticación del HSS/UDM (AT_RAND, AT_AUTN, AT_MAC).', '', 'TS.43 §2.8.1');
        else add(ev, 'info', 'EAP-CHALLENGE-RESP', 'Respuesta al Challenge (AT_RES)', 'El dispositivo ha calculado RES con la USIM.', '', 'TS.43 §2.8.1');
        break;
      case 2: add(ev, 'crit', 'EAP-AUTH-REJECT', 'AKA-Authentication-Reject: la USIM rechaza AUTN', 'Fallo de MAC en la USIM: la red no se ha autenticado ante la SIM.', 'Comprueba Ki/OPc/AMF en HSS/UDM para este IMSI, y que el vector no proviene de otro perfil (p.ej. IMSI reasignado).', 'RFC 4187 §9.5'); break;
      case 4: add(ev, 'err', 'EAP-SYNC-FAIL', 'AKA-Synchronization-Failure (AT_AUTS)', 'El SQN de la USIM y del HSS/AuC están desalineados.', 'El ES debe reenviar RAND+AUTS al HSS para resincronizar y emitir un nuevo Challenge. Si se repite, revisar el cálculo de SQN en el HSS.', 'RFC 4187 §6.3.1 / TS 33.102'); break;
      case 5: add(ev, 'info', 'EAP-IDENTITY', 'AKA-Identity', fromServer ? 'El ES solicita identidad permanente.' : 'El dispositivo envía su identidad.', '', 'RFC 4187 §4.1'); break;
      case 12: {
        const n = d.attrs.find((a) => a.type === 12);
        if (n && !(n.value & 0x8000)) add(ev, 'err', 'EAP-NOTIFICATION', `EAP Notification: ${n.text}`, `Código ${n.value}`, 'El ES indica fallo tras la autenticación (suscriptor sin servicio o acceso denegado).', 'RFC 4187 §6.1');
        break;
      }
      case 14: {
        const c = d.attrs.find((a) => a.type === 22);
        add(ev, 'err', 'EAP-CLIENT-ERROR', 'AKA-Client-Error del dispositivo', `AT_CLIENT_ERROR_CODE=${c ? c.value : '?'}`, 'El dispositivo no pudo procesar el Challenge (atributo inesperado o versión no soportada).', 'RFC 4187 §9.8');
        break;
      }
    }
    if (d.type === 50 && !d.attrs.some((a) => a.type === 23) && fromServer && d.subtype === 1)
      add(ev, 'warn', 'EAP-AKAP-KDF', "EAP-AKA' sin AT_KDF_INPUT", 'El Challenge AKA\' debería incluir el nombre de red.', 'Revisa la configuración AKA\' del ES.', 'RFC 5448');
  }

  function configRules(ev) {
    const c = ev.config;
    if (!c) return;
    if (c.vers !== undefined && S.VERS_MEANING[String(c.vers)]) {
      const [msg, sev] = S.VERS_MEANING[String(c.vers)];
      add(ev, sev, 'VERS-' + c.vers, `version=${c.vers}: ${msg}`, '', sev === 'err' ? 'Comprueba si el suscriptor/servicio ha sido deshabilitado intencionadamente.' : '', 'TS.43 §2.4 / RCC.14');
    }
    if (c.token && c.tokenValidity !== undefined && +c.tokenValidity > 0 && +c.tokenValidity < 3600)
      add(ev, 'info', 'TOKEN-SHORT', `Token con validez corta (${c.tokenValidity}s)`, 'Provocará re-autenticaciones EAP-AKA frecuentes y carga en HSS.', 'Considera aumentar la validez del token.', 'TS.43 §2.8.2');
    if (c.token) add(ev, 'ok', 'TOKEN-ISSUED', 'Token de re-autenticación emitido', '', '', 'TS.43 §2.8.2');

    for (const a of c.applications) {
      const p = a.params;
      const app = S.app(a.AppID);
      if (p.EntitlementStatus !== undefined) {
        const [lbl, sev] = statusLabel('EntitlementStatus', p.EntitlementStatus);
        if (sev !== 'ok') add(ev, sev, 'ENT-' + lbl, `${app.name}: EntitlementStatus=${lbl}`, p.MessageForIncompatible ? `Mensaje: "${p.MessageForIncompatible}"` : '',
          lbl === 'INCOMPATIBLE' ? 'Plan/tarifa o dispositivo no compatible: revisa reglas de elegibilidad (terminal_vendor/model, tarifa, roaming).' :
            lbl === 'DISABLED' ? 'Servicio no habilitado: revisa aprovisionamiento del suscriptor o redirige con ServiceFlow_URL.' : 'Aprovisionamiento en curso: el cliente debe reintentar más tarde.', 'TS.43 §3');
        else add(ev, 'ok', 'ENT-ENABLED', `${app.name}: ENABLED`, '', '', 'TS.43 §3');
      }
      for (const k of ['AddrStatus', 'TC_Status', 'ProvStatus']) {
        if (p[k] === undefined) continue;
        const [lbl, sev] = statusLabel(k, p[k]);
        if (sev === 'err') {
          const hasFlow = !!p.ServiceFlow_URL;
          add(ev, hasFlow ? 'warn' : 'err', `${k}-${lbl}`, `${app.name}: ${k}=${lbl}`,
            k === 'AddrStatus' ? 'Falta dirección de emergencia (E911/112) para VoWiFi.' : k === 'TC_Status' ? 'Términos y condiciones no aceptados.' : 'Aprovisionamiento no disponible.',
            hasFlow ? `El usuario debe completar el web-sheet: ${p.ServiceFlow_URL}` : 'Falta ServiceFlow_URL: el dispositivo no puede llevar al usuario a completar el paso.', 'TS.43 §3.2');
        }
      }
      if (p.OperationResult !== undefined) {
        const [lbl, sev] = statusLabel('OperationResult', p.OperationResult);
        if (sev !== 'ok') add(ev, sev, 'OP-' + lbl, `${ev.operation || 'ODSA'}: OperationResult=${p.OperationResult} ${lbl}`, '',
          lbl === 'ERROR_INVALID_PARAMETER' ? 'Revisa parámetros obligatorios (companion_terminal_id, terminal_iccid, operation_type…).' :
            lbl === 'ERROR_INVALID_OPERATION' ? 'Operación no válida en el estado actual de la suscripción.' : 'Revisa los logs del backend de provisión (BSS/SM-DP+).', 'TS.43 §6.5');
      }
      for (const k of ['CompanionAppEligibility', 'PrimaryAppEligibility']) {
        if (p[k] === undefined) continue;
        const [lbl, sev] = statusLabel(k, p[k]);
        if (sev !== 'ok') add(ev, sev, `${k}-${lbl}`, `${k}=${lbl}`, p.NotEnabledURL ? `NotEnabledURL: ${p.NotEnabledURL}` : '', 'Dispositivo/plan no elegible para eSIM: revisa catálogo de terminales y tarifa.', 'TS.43 §6.5.2');
      }
      if (p.ServiceStatus !== undefined) {
        const [lbl, sev] = statusLabel('ServiceStatus', p.ServiceStatus);
        if (sev === 'err' || sev === 'warn') add(ev, sev, 'SVC-' + lbl, `ServiceStatus=${lbl}`, '', lbl === 'DEACTIVATED_NO_REUSE' ? 'El perfil no puede reutilizarse: es necesario un nuevo perfil eSIM.' : '', 'TS.43 §6.5');
        else add(ev, sev, 'SVC-' + lbl, `ServiceStatus=${lbl}`, '', '', 'TS.43 §6.5');
      }
      if (p.SubscriptionResult !== undefined) {
        const [lbl, sev] = statusLabel('SubscriptionResult', p.SubscriptionResult);
        const smdp = p.ProfileSmdpAddress;
        if (lbl === 'DOWNLOAD_PROFILE' && !smdp && !p.ProfileActivationCode)
          add(ev, 'err', 'SUB-NO-DOWNLOADINFO', 'DOWNLOAD_PROFILE sin DownloadInfo', 'Falta ProfileSmdpAddress/ProfileActivationCode.', 'El ES debe incluir DownloadInfo para que el LPA descargue el perfil.', 'TS.43 §6.5.3');
        else add(ev, sev, 'SUB-' + lbl, `SubscriptionResult=${lbl}`, smdp ? `SM-DP+: ${smdp}${p.ProfileIccid ? ' · ICCID ' + p.ProfileIccid : ''}` : (p.SubscriptionServiceURL ? `Web-sheet: ${p.SubscriptionServiceURL}` : ''),
          lbl === 'CONTINUE_TO_WEBSITE' && !p.SubscriptionServiceURL ? 'Falta SubscriptionServiceURL.' : lbl === 'DELAYED_DOWNLOAD' ? 'El perfil estará disponible más tarde (p.ej. tras pago/verificación).' : '', 'TS.43 §6.5.3');
      }
    }
  }

  function requestRules(ev) {
    const q = ev.query;
    const isTs43Get = ev.method === 'GET' && ev.apps.length && !ev.apple && ev.apps[0] !== 'apple';
    if (!isTs43Get) return;
    if (!q.terminal_id) add(ev, 'err', 'REQ-NO-TERMINAL-ID', 'Falta terminal_id (obligatorio)', 'TS.43 exige terminal_id (IMEI) en todas las peticiones.', 'Corrige el cliente/OEM o revisa si un proxy elimina parámetros.', 'TS.43 §2.3');
    if (q.vers === undefined) add(ev, 'warn', 'REQ-NO-VERS', 'Falta vers', 'El ES no puede saber qué versión de configuración tiene el cliente.', '', 'TS.43 §2.3');
    if (q.entitlement_version === undefined) add(ev, 'info', 'REQ-NO-ENTV', 'Falta entitlement_version', 'El ES asumirá la versión por defecto (2.0).', 'Clientes modernos deberían enviar ≥ 2.0.', 'TS.43 §2.3');
    for (const k of ['terminal_vendor', 'terminal_model', 'terminal_sw_version'])
      if (!q[k]) { add(ev, 'info', 'REQ-NO-' + k.toUpperCase(), `Falta ${k}`, 'Limita la elegibilidad por modelo de terminal.', '', 'TS.43 §2.3'); break; }
    if (!q.token && !q.EAP_ID && !q.temporary_token && ev.status === 200 && !ev.eapResp)
      add(ev, 'info', 'REQ-NO-AUTH', 'Petición sin token ni EAP_ID', 'Autenticación por otro mecanismo (header enrichment / OpenID / IP).', '', 'TS.43 §2.8');
    if (ev.operation && !S.ODSA_OPERATIONS[ev.operation]) add(ev, 'warn', 'REQ-UNKNOWN-OP', `Operación ODSA desconocida: ${ev.operation}`, '', 'Verifica mayúsculas/minúsculas y versión de TS.43.', 'TS.43 §6');
    for (const a of ev.apps) if (!S.APPS[a]) add(ev, 'warn', 'REQ-UNKNOWN-APP', `AppID desconocido: ${a}`, '', '', 'TS.43 Tabla AppID');
  }

  function httpRules(ev) {
    const s = ev.status;
    if (s == null) return;
    if (s === 511) add(ev, 'err', 'HTTP-511', 'HTTP 511 — token inválido o caducado', 'El ES exige re-autenticación completa EAP-AKA.', 'El cliente debe descartar el token y reiniciar con EAP_ID. Si se repite con tokens recién emitidos, revisar caché/replicación de tokens en el ES.', 'TS.43 §2.8.2');
    else if (s === 403) add(ev, 'err', 'HTTP-403', 'HTTP 403 — acceso denegado', 'Token rechazado o suscriptor no autorizado para el AppID.', 'Revisa whitelist de PLMN/IMSI, estado del suscriptor y validez del token.', 'TS.43 §2.7');
    else if (s === 400) add(ev, 'err', 'HTTP-400', 'HTTP 400 — petición inválida', 'Parámetros obligatorios ausentes o con formato incorrecto.', 'Compara con la lista de parámetros obligatorios de TS.43 §2.3.', 'TS.43 §2.7');
    else if (s === 429) add(ev, 'warn', 'HTTP-429', 'HTTP 429 — throttling', ev.retryAfter ? `Retry-After: ${ev.retryAfter}s` : '', 'Comprueba que el cliente respete Retry-After.', 'TS.43 §2.7');
    else if (s === 503) add(ev, 'err', 'HTTP-503', 'HTTP 503 — ES no disponible', ev.retryAfter ? `Retry-After: ${ev.retryAfter}s` : 'Sin Retry-After', 'Revisar salud del ES y dependencias (HSS/UDM, BSS, SM-DP+).', 'TS.43 §2.7');
    else if (s >= 500) add(ev, 'err', 'HTTP-' + s, `HTTP ${s} — error del servidor`, (S.HTTP[s] || [''])[0], 'Revisar logs del ES y de los backends.', '');
    else if (s >= 400) add(ev, 'err', 'HTTP-' + s, `HTTP ${s}`, (S.HTTP[s] || [''])[0], '', '');
    if (s === 200 && ev.method === 'GET' && ev.apps.length && !ev.config && !ev.eapResp && !ev.respBody && ev.apps[0] !== 'apple')
      add(ev, 'info', 'HTTP-200-NOBODY', 'HTTP 200 sin cuerpo registrado', 'El log no incluye el cuerpo de la respuesta; el análisis de configuración es limitado.', 'Activa el logging del body (enmascarando PII) para un diagnóstico completo.', '');
    if (ev.latencyMs != null) {
      if (ev.latencyMs > 10000) add(ev, 'err', 'LAT-CRIT', `Latencia crítica: ${ev.latencyMs} ms`, 'Riesgo de timeout en el cliente (los OEM suelen cortar a 10-30 s).', 'Revisar latencia de HSS/UDM o BSS.', '');
      else if (ev.latencyMs > 3000) add(ev, 'warn', 'LAT-HIGH', `Latencia alta: ${ev.latencyMs} ms`, '', 'Revisar dependencias del ES.', '');
    }
  }

  function appleRules(ev) {
    if (!ev.apple || ev.apple.status == null) return;
    const st = ev.apple.status;
    const known = S.APPLE.status[st];
    const sev = known ? known[1] : S.APPLE.statusRange(st);
    if (sev === 'ok') add(ev, 'ok', 'APPLE-OK', `Apple ES ${ev.apple.action || ''}: status ${st}`, '', '', 'Apple ES');
    else if (sev) add(ev, 'err', 'APPLE-' + st, `Apple ES ${ev.apple.action || ''}: status ${st}`, known ? known[0] : 'Código de error Apple ES (6xxx ≠ 6000).', 'Consulta la tabla de códigos de tu versión de la especificación Apple ES y añádela en spec.js para descripciones detalladas.', 'Apple ES');
  }

  function analyzeEvent(ev) {
    ev.findings = [];
    httpRules(ev);
    requestRules(ev);
    eapRules(ev, ev.eapReq, false);
    eapRules(ev, ev.eapResp, true);
    configRules(ev);
    appleRules(ev);
    ev.sev = ev.findings.reduce((m, f) => (SEV_RANK[f.sev] > SEV_RANK[m] ? f.sev : m), 'ok');
    ev.ok = ev.status != null ? (ev.status < 400 && SEV_RANK[ev.sev] < 3) : SEV_RANK[ev.sev] < 3;
  }

  // ---------- labels (shared by UI and compact events) ----------
  function reqLabel(ev) {
    if (ev.eapReq) return `EAP ${ev.eapReq.subtypeName || ev.eapReq.typeName || ev.eapReq.codeName || '?'}`;
    if (ev.apple && ev.apple.action) return `Apple · ${ev.apple.action}`;
    if (ev.operation) return ev.operation + (ev.operationType ? ` (${S.OPERATION_TYPE[ev.operationType] || ev.operationType})` : '');
    if (ev.apps.length) return `Config ${ev.apps.join(' + ')}${ev.query.vers !== undefined ? ' · vers=' + ev.query.vers : ''}`;
    return ev.method ? `${ev.method} ${ev.path || ''}` : 'Registro de aplicación';
  }
  function reqSub(ev) {
    const auth = ev.query.EAP_ID ? 'EAP_ID' : ev.query.token ? 'token' : ev.query.temporary_token ? 'temp-token' : '';
    return `${ev.method || ''} ${(ev.path || '').slice(0, 40)}${auth ? ' · ' + auth : ''}`;
  }
  function respLabel(ev) {
    const parts = [];
    if (ev.status != null) parts.push(String(ev.status));
    if (ev.eapResp) parts.push(`EAP ${ev.eapResp.subtypeName || ev.eapResp.codeName || '?'}`);
    if (ev.apple && ev.apple.status != null) parts.push(`status ${ev.apple.status}`);
    if (ev.config) {
      if (ev.config.token) parts.push('TOKEN');
      for (const a of ev.config.applications.slice(0, 3)) {
        const p = a.params;
        const key = ['SubscriptionResult', 'CompanionAppEligibility', 'PrimaryAppEligibility', 'ServiceStatus', 'EntitlementStatus', 'OperationResult'].find((k) => p[k] !== undefined);
        if (key) parts.push(`${a.AppID} ${(S.STATUS_MAPS[key][p[key]] || [p[key]])[0]}`);
      }
      if (ev.config.vers !== undefined && +ev.config.vers <= 0) parts.push('vers=' + ev.config.vers);
    }
    if (!parts.length) parts.push('sin respuesta');
    return parts.join(' · ');
  }

  // ---------- PII masking (UI + exports) ----------
  function mask(v, on) {
    if (v == null || v === '') return v;
    const s = String(v);
    if (on === false) return s;
    if (s.length <= 6) return '•••' + s.slice(-1);
    const keep = Math.min(5, Math.ceil(s.length / 4));
    return s.slice(0, keep) + '•'.repeat(Math.min(10, s.length - keep - 3)) + s.slice(-3);
  }

  // ---------- compact events ----------
  const SEVS = ['ok', 'info', 'warn', 'err', 'crit'];
  const NOAPPS = [];

  /** Reduce an analyzed full event to the small record kept in memory. `fid` interns a finding. */
  function compact(ev, fid) {
    const q = ev.query, c = ev.config;
    const apps = c ? c.applications : null;
    const r = ev.ranges || [];
    return {
      id: 0, fi: 0, ln: ev.line || 0,
      s0: r[0] ? r[0][0] : 0, e0: r[0] ? r[0][1] : 0, s1: r[1] ? r[1][0] : -1, e1: r[1] ? r[1][1] : -1, rx: r.length > 2 ? r.slice(2) : null,
      ts: ev.ts, st: ev.status, lat: ev.latencyMs, sev: SEV_RANK[ev.sev], ok: !!ev.ok,
      apps: ev.apps.length ? ev.apps : NOAPPS, inh: false, op: ev.operation, m: ev.method, path: ev.path,
      ip: ev.clientIp, rid: ev.requestId != null ? String(ev.requestId) : null,
      imei: ev.imei, imsi: ev.imsi, tel: phoneOf(ev), plmn: ev.plmn, ven: ev.vendor, mdl: ev.model,
      adev: (ev.apple && ev.apple.deviceId) || null,
      xid: [q.terminal_eid, q.companion_terminal_id, q.companion_terminal_eid, q.target_terminal_id, q.old_terminal_id].filter(Boolean).join(' ') || null,
      plat: platformOf(ev),
      transfer: /transferPlan/i.test(ev.operation || '') || ev.operationType === '3' || !!(q.target_terminal_id || q.old_terminal_id),
      eqc: ev.eapReq ? (ev.eapReq.code || 0) : -1, eq: ev.eapReq ? (ev.eapReq.subtype || 0) : -1,
      erc: ev.eapResp ? (ev.eapResp.code || 0) : -1, er: ev.eapResp ? (ev.eapResp.subtype || 0) : -1,
      tok: !!(c && c.token), qt: !!q.token, qe: !!q.EAP_ID,
      aa: (ev.apple && ev.apple.action) || null, as: ev.apple && ev.apple.status != null ? ev.apple.status : null,
      ca: !!(apps && apps.length),
      ee: !!(apps && apps.some((a) => statusLabel('EntitlementStatus', a.params.EntitlementStatus ?? 1)[1] === 'err')),
      el: !!(apps && apps.some((a) => a.params.CompanionAppEligibility !== undefined || a.params.PrimaryAppEligibility !== undefined)),
      sd: !!(apps && apps.some((a) => a.params.ProfileSmdpAddress)),
      rl: reqLabel(ev), rs: reqSub(ev), pl: respLabel(ev),
      f: ev.findings.map(fid), dev: null, fl: 0
    };
  }

  function phoneOf(ev) {
    let t = ev.query.MSISDN || (ev.apple && (ev.apple['phone-number'] || ev.apple.msisdn)) || null;
    if (!t && ev.config) for (const a of ev.config.applications) if (a.params.MSISDN) { t = a.params.MSISDN; break; }
    return t ? String([].concat(t)[0]) : null;
  }
  const isEap = (e) => e.eqc !== -1 || e.erc !== -1;
  const hasF = (e, F, re) => { for (const i of e.f) if (re.test(F[i].code)) return true; return false; };
  const famCache = new Map();
  function platformOf(ev) {
    const text = [ev.vendor, ev.model, ev.ua, ev.query.terminal_sw_version].filter(Boolean).join(' ');
    if (ev.apple || /\b(apple|iphone|ipad|ios|ipados|watchos|cfnetwork|darwin)\b/i.test(text)) return 'apple';
    if (/\bandroid\b/i.test(text)) return 'android';
    return null;
  }
  function familyOf(apps) {
    let f = famCache.get(apps);
    if (f === undefined) { f = apps.length ? S.app(apps[0]).family : 'other'; famCache.set(apps, f); }
    return f;
  }

  // ---------- device keys & flows (compact events, sorted by time) ----------
  function assignDevices(events) {
    const byIp = new Map(), byImsi = new Map(), byTel = new Map(), lastApps = new Map(), keys = new Map();
    const K = (p, v) => { const k = p + v; let c = keys.get(k); if (c === undefined) { keys.set(k, k); c = k; } return c; };
    const traces = new Map();
    for (const ev of events) if (ev.rid && ev.imei && ev.ts) {
      let trace = traces.get(ev.rid);
      if (!trace) traces.set(ev.rid, (trace = { imei: ev.imei, times: [] }));
      if (trace.imei !== ev.imei) trace.imei = null;
      trace.times.push(ev.ts);
    }
    const traceDevice = (ev) => {
      const trace = ev.rid && ev.ts && traces.get(ev.rid);
      if (!trace || !trace.imei) return null;
      let lo = 0, hi = trace.times.length;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (trace.times[mid] < ev.ts) lo = mid + 1; else hi = mid; }
      const near = (lo < trace.times.length && Math.abs(trace.times[lo] - ev.ts) <= 120000) ||
        (lo > 0 && Math.abs(trace.times[lo - 1] - ev.ts) <= 120000);
      return near ? K('imei:', trace.imei) : null;
    };
    let lastKey = null, lastTs = null, lastEap = false, lastFi = null;
    for (const ev of events) {
      if (ev.inh) { ev.apps = NOAPPS; ev.inh = false; }
      const eap = isEap(ev);
      let key = ev.imei ? K('imei:', ev.imei) : null;
      if (!key && ev.adev) key = K('apple:', ev.adev);
      if (!key) key = traceDevice(ev);
      if (!key && ev.imsi && byImsi.has(ev.imsi)) key = byImsi.get(ev.imsi);
      if (!key && ev.imsi) key = K('imsi:', ev.imsi);
      if (!key && ev.tel && byTel.has(ev.tel)) key = byTel.get(ev.tel);
      if (!key && ev.tel) key = K('tel:', ev.tel);
      if (!key && ev.ip && byIp.has(ev.ip)) {
        const p = byIp.get(ev.ip);
        if (ev.fi === p.fi && ev.ts && p.ts && ev.ts - p.ts < 120000) key = p.key;
      }
      if (!key && eap && lastKey && lastEap && ev.fi === lastFi && ev.ts && lastTs && ev.ts - lastTs < 60000) key = lastKey;
      if (!key) key = ev.ip ? K(`ip:${ev.fi}:`, ev.ip) : `unknown:${ev.fi}:${ev.id}`;
      ev.dev = key;
      // EAP POSTs carry no app parameter: inherit the services of the request that started the exchange
      if (!ev.apps.length && eap && lastApps.has(key)) { ev.apps = lastApps.get(key); ev.inh = true; }
      if (ev.apps.length) lastApps.set(key, ev.apps);
      if (ev.imsi) byImsi.set(ev.imsi, key);
      if (ev.tel) byTel.set(ev.tel, key);
      if (ev.ip) byIp.set(ev.ip, { key, ts: ev.ts, fi: ev.fi });
      lastKey = key; lastTs = ev.ts; lastEap = eap; lastFi = ev.fi;
    }
  }

  // Flows reference their events through one shared Int32Array (order[off .. off+n)) to keep
  // memory flat with millions of flows.
  function buildFlows(events, F) {
    let byDev = new Map();
    for (let i = 0; i < events.length; i++) {
      const d = events[i].dev;
      let l = byDev.get(d);
      if (!l) byDev.set(d, (l = []));
      l.push(i);
    }
    const devices = byDev.size;
    const order = new Int32Array(events.length);
    const flows = [];
    let pos = 0;
    for (const [device, list] of byDev) {
      let cur = null;
      for (const i of list) {
        const ev = events[i];
        if (!cur || (ev.ts && cur.end && ev.ts - cur.end > FLOW_GAP_MS)) {
          cur = { id: flows.length + 1, device, off: pos, n: 0, start: ev.ts, end: ev.ts };
          flows.push(cur);
        }
        order[pos++] = i;
        cur.n++;
        if (ev.ts) cur.end = ev.ts;
        ev.fl = cur.id;
      }
    }
    byDev = null;
    const ctx = { events, order, F };
    for (const f of flows) analyzeFlow(f, flowEvents(ctx, f), F);
    return { flows, devices, order };
  }
  function flowEvents(ctx, f, max) {
    const n = max ? Math.min(max, f.n) : f.n;
    const out = new Array(n);
    for (let k = 0; k < n; k++) out[k] = ctx.events[ctx.order[f.off + k]];
    return out;
  }
  const EMPTY_LIST = Object.freeze([]);
  const appKeys = new Map(), stageKeys = new Map(), serviceKeys = new Map();
  function internKey(map, key, make) { let v = map.get(key); if (v === undefined) { v = Object.freeze(make()); map.set(key, v); } return v; }

  const FAM_ORDER = ['esim', 'apple', 'rcs', 'voice', 'other'];

  function analyzeFlow(f, evs, F) {
    const first = (k) => { for (const e of evs) if (e[k]) return e[k]; return null; };
    f.imei = first('imei'); f.imsi = first('imsi'); f.tel = first('tel'); f.vendor = first('ven'); f.model = first('mdl'); f.plmn = first('plmn');
    const appSet = new Set();
    for (const e of evs) for (const a of e.apps) appSet.add(a);
    const appList = [...appSet];
    f.apps = internKey(appKeys, appList.join(','), () => appList);
    f.family = f.apps.map((a) => S.app(a).family).sort((a, b) => FAM_ORDER.indexOf(a) - FAM_ORDER.indexOf(b))[0] || 'other';
    const platforms = new Set(evs.map((e) => e.plat).filter(Boolean));
    const platform = platforms.size === 1 ? [...platforms][0] : null;
    const groups = new Set();
    for (const e of evs) {
      const p = e.plat || platform || 'unknown';
      const kinds = new Set(e.apps.map((a) => S.app(a).family));
      const categories = [];
      if (kinds.has('esim') || (kinds.has('apple') && /plan|subscription|eligibility|profile/i.test(e.op || ''))) categories.push(`esim_${p}`);
      if (kinds.has('rcs')) categories.push(`rcs_${p}`);
      if (e.transfer) categories.push('transfer');
      e.groups = internKey(serviceKeys, categories.join(','), () => categories);
      for (const g of categories) groups.add(g);
    }
    const categories = groups.size ? [...groups] : ['other'];
    f.groups = internKey(serviceKeys, categories.join(','), () => categories);
    for (const e of evs) if (!e.groups.length && !e.apps.length) e.groups = f.groups;
    const findings = [];

    const stages = { auth: 'idle', config: 'idle', eligibility: 'idle', subscription: 'idle', download: 'idle' };
    let pendingWhy = null;
    for (const e of evs) {
      if (isEap(e) || e.qt || e.qe || /auth/i.test(e.aa || '')) {
        if (hasF(e, F, /EAP-(AUTH-REJECT|FAILURE|CLIENT-ERROR)/) || e.st === 403) stages.auth = 'fail';
        else if (e.tok || e.erc === 3 || (e.qt && e.st === 200) || e.as === 6000) stages.auth = 'ok';
        else if (stages.auth !== 'ok') stages.auth = e.st === 511 ? 'fail' : 'run';
      }
      if (e.st === 511 && stages.auth === 'ok') stages.auth = 'run';
      if (e.ca) {
        stages.config = e.ee ? 'fail' : 'ok';
        if (stages.auth !== 'fail') stages.auth = 'ok';
      }
      if (/CheckEligibility/i.test(e.op || '') || e.el) {
        stages.eligibility = hasF(e, F, /Eligibility-(INCOMPATIBLE|DISABLED)|OP-ERROR/) || !e.ok ? 'fail' : 'ok';
      }
      if (/ManageSubscription|transferPlan/i.test(e.op || '')) {
        stages.subscription = !e.ok || hasF(e, F, /OP-ERROR|SUB-NO-DOWNLOADINFO/) ? 'fail' : 'ok';
        if (hasF(e, F, /^SUB-(DELAYED_DOWNLOAD|CONTINUE_TO_WEBSITE)$/)) stages.subscription = 'run';
      }
      if (hasF(e, F, /^SUB-(DOWNLOAD_PROFILE|DONE)$/)) stages.download = 'ok';
      if (!pendingWhy) for (const i of e.f) if (/CONTINUE_TO_WEBSITE|DELAYED|NOT_AVAILABLE|PROVISIONING/.test(F[i].code)) { pendingWhy = F[i].title; break; }
    }
    f.stages = internKey(stageKeys, Object.values(stages).join(','), () => stages);
    f.pendingWhy = pendingWhy;

    // Flow-level rules (eventIdx = position inside the flow)
    const seen = new Map();
    for (let i = 0; i < evs.length; i++) {
      const e = evs[i];
      if (!e.m || (!e.apps.length && !e.op)) continue;
      const k = `${e.apps.join(',')}|${e.op || ''}|${e.m}`;
      let l = seen.get(k);
      if (!l) seen.set(k, (l = []));
      l.push(i);
    }
    for (const [k, list] of seen) {
      const idx = list.filter((i) => evs[i].ts);
      for (let j = 0; j + 4 < idx.length; j++) {
        if (evs[idx[j + 4]].ts - evs[idx[j]].ts < 120000) {
          findings.push({ sev: 'warn', code: 'FLOW-RETRY-STORM', title: `Tormenta de reintentos (${list.length}× ${k.split('|')[1] || k.split('|')[0]})`, detail: '≥5 peticiones idénticas en menos de 2 minutos.', fix: 'Verifica back-off exponencial del cliente y que el ES devuelva Retry-After en 429/503.', spec: 'TS.43 §2.7', idx: idx[j] });
          break;
        }
      }
    }
    let lastChallenge = -1;
    for (let i = evs.length - 1; i >= 0; i--) if (evs[i].er === 1) { lastChallenge = i; break; }
    if (lastChallenge >= 0 && !evs.some((e, i) => i > lastChallenge && e.eqc !== -1))
      findings.push({ sev: 'warn', code: 'FLOW-EAP-ABANDONED', title: 'Challenge EAP-AKA sin respuesta del dispositivo', detail: 'El dispositivo no devolvió AT_RES tras el Challenge.', fix: 'Posible fallo de acceso a la USIM (permisos de carrier privileges / ARA-M) o timeout del cliente.', spec: 'TS.43 §2.8.1', idx: lastChallenge });
    const syncFail = evs.findIndex((e) => hasF(e, F, /^EAP-SYNC-FAIL$/));
    if (syncFail >= 0) {
      const recovered = evs.some((e, i) => i > syncFail && (e.tok || e.erc === 3));
      findings.push({ sev: recovered ? 'info' : 'err', code: recovered ? 'FLOW-RESYNC-OK' : 'FLOW-RESYNC-FAIL', title: recovered ? 'Resincronización SQN completada' : 'Resincronización SQN no completada', detail: '', fix: recovered ? '' : 'El ES no emitió un nuevo Challenge válido tras AUTS: revisar interfaz SWx/N13 con HSS/UDM.', spec: 'TS 33.102 §6.3.5', idx: syncFail });
    }
    const e511 = evs.findIndex((e) => e.st === 511);
    if (e511 >= 0 && evs.some((e, i) => i > e511 && e.tok))
      findings.push({ sev: 'info', code: 'FLOW-511-RECOVERED', title: 'Token caducado y re-autenticación correcta', detail: '', fix: '', spec: 'TS.43 §2.8.2', idx: e511 });
    for (const x of findings) x.eventId = evs[x.idx].id;
    f.findings = findings.length ? findings : EMPTY_LIST;

    // Root cause: most severe, then most specific, then latest
    const specific = (code) => (/^(HTTP-|LAT-)/.test(code) ? 0 : 1);
    let worst = null;
    const consider = (def, idx) => {
      const r = SEV_RANK[def.sev];
      if (r < 3) return;
      if (!worst || r > worst.r || (r === worst.r && (specific(def.code) > worst.s || (specific(def.code) === worst.s && idx > worst.idx))))
        worst = { r, s: specific(def.code), idx, def };
    };
    let sev = 0;
    for (let i = 0; i < evs.length; i++) {
      if (evs[i].sev > sev) sev = evs[i].sev;
      for (const fid of evs[i].f) consider(F[fid], i);
    }
    for (const x of findings) { consider(x, x.idx); if (SEV_RANK[x.sev] > sev) sev = SEV_RANK[x.sev]; }

    const last = evs.length - 1, lastEv = evs[last];
    const anyFail = Object.values(stages).includes('fail');
    const lastOk = lastEv.ok && !anyFail;
    if (stages.download === 'ok' || (lastOk && (stages.config === 'ok' || lastEv.as === 6000 || stages.subscription === 'ok'))) f.outcome = 'success';
    else if (Object.values(stages).includes('run') && lastOk) f.outcome = 'pending';
    else if (worst || !lastEv.ok) f.outcome = 'failed';
    else f.outcome = lastEv.m ? 'success' : 'pending';
    if (f.outcome === 'success' && worst && worst.idx === last) f.outcome = 'failed';
    f.rootCause = f.outcome === 'failed'
      ? (worst ? Object.assign({}, worst.def, { eventId: evs[worst.idx].id }) : { title: 'Último paso con error', sev: 'err', code: 'LAST-STEP' })
      : null;
    f.sev = SEVS[sev];
    f.durationMs = f.start && f.end ? f.end - f.start : null;
  }

  // ---------- stats ----------
  function pct(sorted, n, p) {
    return n ? sorted[Math.min(n - 1, Math.floor((p / 100) * n))] : null;
  }

  function stats(events, flows, devices, F) {
    const byApp = {}, byStatus = {}, byFamily = {}, byOp = {}, byVendor = {}, findings = {};
    const lat = new Float64Array(events.length);
    let nl = 0, ok = 0, t0 = null, t1 = null;
    const eap = { challenges: 0, syncFail: 0, reject: 0, success: 0 };
    const addFinding = (def, evId) => {
      let g = findings[def.code];
      if (!g) g = findings[def.code] = { code: def.code, title: def.title.replace(/\(\d+s\)|\d+ ms|\(\d+×.*\)/g, '…'), sev: def.sev, count: 0, events: [], ex: def };
      g.count++;
      if (g.events.length < 300) g.events.push(evId);
    };
    for (const e of events) {
      if (e.apps.length) for (const a of e.apps) byApp[a] = (byApp[a] || 0) + 1; else byApp['—'] = (byApp['—'] || 0) + 1;
      const fam = e.groups.includes('transfer') ? 'transfer' : (e.groups[0] || 'other');
      const bf = byFamily[fam] || (byFamily[fam] = { total: 0, ok: 0 });
      bf.total++; if (e.ok) bf.ok++;
      const st = e.st != null ? String(e.st) : '—';
      byStatus[st] = (byStatus[st] || 0) + 1;
      if (e.op) { const o = byOp[e.op] || (byOp[e.op] = { total: 0, ok: 0 }); o.total++; if (e.ok) o.ok++; }
      if (e.ven) byVendor[e.ven] = (byVendor[e.ven] || 0) + 1;
      if (e.lat != null) lat[nl++] = e.lat;
      if (e.ok) ok++;
      if (e.ts) { if (t0 === null || e.ts < t0) t0 = e.ts; if (t1 === null || e.ts > t1) t1 = e.ts; }
      for (const i of e.f) if (SEV_RANK[F[i].sev] >= 2) addFinding(F[i], e.id);
      if (e.er === 1) eap.challenges++;
      if (e.eq === 4) eap.syncFail++;
      if (e.eq === 2) eap.reject++;
      if (e.erc === 3 || (e.eqc !== -1 && e.tok)) eap.success++;
    }
    for (const fl of flows) for (const x of fl.findings) if (SEV_RANK[x.sev] >= 2) addFinding(x, x.eventId);

    const buckets = [];
    if (t0 != null) {
      const span = Math.max(t1 - t0, 60000);
      const nb = 60, size = Math.ceil(span / nb);
      for (let i = 0; i < nb; i++) buckets.push({ t: t0 + i * size, ok: 0, err: 0 });
      for (const e of events) if (e.ts) { const b = buckets[Math.min(nb - 1, Math.floor((e.ts - t0) / size))]; if (e.ok) b.ok++; else b.err++; }
    }
    const limits = [100, 250, 500, 1000, 2000, 5000, 10000, Infinity];
    const histo = limits.map((lim) => ({ lim, n: 0 }));
    const sorted = lat.subarray(0, nl).sort();
    for (let i = 0; i < nl; i++) { const v = sorted[i]; histo[limits.findIndex((l) => v < l)].n++; }
    const outcomes = { success: 0, failed: 0, pending: 0 };
    const esim = flows.filter((f) => f.groups.some((g) => g.startsWith('esim_')));
    for (const f of flows) outcomes[f.outcome]++;
    return {
      total: events.length, ok, successRate: events.length ? ok / events.length : 0,
      devices, flows: flows.length, outcomes,
      p50: pct(sorted, nl, 50), p95: pct(sorted, nl, 95), p99: pct(sorted, nl, 99),
      byApp, byStatus, byFamily, byOp, byVendor, buckets, histo, t0, t1, eap,
      funnel: {
        total: esim.length,
        steps: [['Autenticación', 'auth'], ['Elegibilidad', 'eligibility'], ['Suscripción', 'subscription'], ['Descarga perfil', 'download']]
          .map(([label, k]) => [label, esim.filter((f) => f.stages[k] === 'ok').length])
      },
      topFindings: Object.values(findings).sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || b.count - a.count)
    };
  }

  /** Device assignment, flows and statistics over compact events already sorted by time. */
  function analyzeCompact(events, F) {
    assignDevices(events);
    const { flows, devices, order } = buildFlows(events, F);
    return { flows, order, stats: stats(events, flows, devices, F) };
  }

  root.ESAnalyzer = {
    analyzeEvent, analyzeCompact, compact, flowEvents, reqLabel, reqSub, respLabel, mask, familyOf, SEV_RANK, SEVS
  };
})(typeof self !== 'undefined' ? self : this);
