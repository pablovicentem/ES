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

  // ---------- device keys & flows ----------
  function assignDevices(events) {
    const byIp = new Map();
    const byImsi = new Map();
    const lastApps = new Map();
    let last = null;
    for (const ev of events) {
      let key = ev.imei ? 'imei:' + ev.imei : null;
      if (!key && ev.apple && ev.apple.deviceId) key = 'apple:' + ev.apple.deviceId;
      if (!key && ev.imsi && byImsi.has(ev.imsi)) key = byImsi.get(ev.imsi);
      if (!key && ev.imsi) key = 'imsi:' + ev.imsi;
      if (!key && ev.clientIp && byIp.has(ev.clientIp)) {
        const p = byIp.get(ev.clientIp);
        if (!ev.ts || !p.ts || ev.ts - p.ts < 120000) key = p.key;
      }
      if (!key && (ev.eapReq || ev.eapResp) && last && (!ev.ts || !last.ts || ev.ts - last.ts < 60000) && (last.ev.eapReq || last.ev.eapResp)) key = last.key;
      if (!key) key = ev.clientIp ? 'ip:' + ev.clientIp : 'unknown';
      ev.device = key;
      // EAP POSTs carry no app parameter: inherit the services of the request that started the exchange
      if (!ev.apps.length && (ev.eapReq || ev.eapResp) && lastApps.has(key)) {
        ev.apps = lastApps.get(key).slice();
      }
      if (ev.apps.length) lastApps.set(key, ev.apps);
      if (ev.imsi) byImsi.set(ev.imsi, key);
      if (ev.clientIp) byIp.set(ev.clientIp, { key, ts: ev.ts });
      last = { key, ts: ev.ts, ev };
    }
  }

  function buildFlows(events) {
    const byDev = new Map();
    for (const ev of events) {
      if (!byDev.has(ev.device)) byDev.set(ev.device, []);
      byDev.get(ev.device).push(ev);
    }
    const flows = [];
    for (const [device, list] of byDev) {
      let cur = null;
      for (const ev of list) {
        if (!cur || (ev.ts && cur.end && ev.ts - cur.end > FLOW_GAP_MS)) {
          cur = { id: flows.length + 1, device, events: [], start: ev.ts, end: ev.ts };
          flows.push(cur);
        }
        cur.events.push(ev);
        if (ev.ts) cur.end = ev.ts;
        ev.flowId = cur.id;
      }
    }
    flows.forEach(analyzeFlow);
    return flows;
  }

  function analyzeFlow(f) {
    const evs = f.events;
    const first = (pred) => evs.find(pred);
    f.imei = (first((e) => e.imei) || {}).imei || null;
    f.imsi = (first((e) => e.imsi) || {}).imsi || null;
    f.vendor = (first((e) => e.vendor) || {}).vendor || null;
    f.model = (first((e) => e.model) || {}).model || null;
    f.plmn = (first((e) => e.plmn) || {}).plmn || null;
    f.apps = [...new Set(evs.flatMap((e) => e.apps))];
    f.family = f.apps.map((a) => S.app(a).family).sort((a, b) => ['esim', 'apple', 'rcs', 'voice', 'other'].indexOf(a) - ['esim', 'apple', 'rcs', 'voice', 'other'].indexOf(b))[0] || 'other';
    f.findings = [];

    // Stages for the stepper
    const stages = { auth: 'idle', config: 'idle', eligibility: 'idle', subscription: 'idle', download: 'idle' };
    for (const e of evs) {
      if (e.eapResp || e.eapReq || e.query.token || e.query.EAP_ID || (e.apple && /auth/i.test(e.apple.action || ''))) {
        if (e.findings.some((x) => /EAP-(AUTH-REJECT|FAILURE|CLIENT-ERROR)/.test(x.code)) || e.status === 403) stages.auth = 'fail';
        else if (e.config && e.config.token || (e.eapResp && e.eapResp.code === 3) || (e.query.token && e.status === 200) || (e.apple && e.apple.status === 6000)) stages.auth = 'ok';
        else if (stages.auth !== 'ok') stages.auth = e.status === 511 ? 'fail' : 'run';
      }
      if (e.status === 511 && stages.auth === 'ok') stages.auth = 'run';
      if (e.config && e.config.applications.length) {
        stages.config = e.config.applications.some((a) => statusLabel('EntitlementStatus', a.params.EntitlementStatus ?? 1)[1] === 'err') ? 'fail' : 'ok';
        if (stages.auth !== 'fail') stages.auth = 'ok';
      }
      if (/CheckEligibility/i.test(e.operation || '') || e.config && e.config.applications.some((a) => a.params.CompanionAppEligibility !== undefined || a.params.PrimaryAppEligibility !== undefined)) {
        stages.eligibility = e.findings.some((x) => /Eligibility-(INCOMPATIBLE|DISABLED)|OP-ERROR/.test(x.code)) || !e.ok ? 'fail' : 'ok';
      }
      if (/ManageSubscription|manageSubscription|transferPlan/i.test(e.operation || '')) {
        stages.subscription = !e.ok || e.findings.some((x) => /OP-ERROR|SUB-NO-DOWNLOADINFO/.test(x.code)) ? 'fail' : 'ok';
        if (e.findings.some((x) => x.code === 'SUB-DELAYED_DOWNLOAD' || x.code === 'SUB-CONTINUE_TO_WEBSITE')) stages.subscription = 'run';
      }
      if (e.findings.some((x) => x.code === 'SUB-DOWNLOAD_PROFILE' || x.code === 'SUB-DONE')) stages.download = 'ok';
    }
    f.stages = stages;

    // Flow-level rules
    const seen = new Map();
    for (const e of evs) {
      const k = `${e.apps.join(',')}|${e.operation || ''}|${e.method}`;
      if (!seen.has(k)) seen.set(k, []);
      seen.get(k).push(e);
    }
    for (const [k, list] of seen) {
      const ts = list.map((e) => e.ts).filter(Boolean);
      for (let i = 0; i + 4 < ts.length; i++) {
        if (ts[i + 4] - ts[i] < 120000) {
          f.findings.push({ sev: 'warn', code: 'FLOW-RETRY-STORM', title: `Tormenta de reintentos (${list.length}× ${k.split('|')[1] || k.split('|')[0]})`, detail: '≥5 peticiones idénticas en menos de 2 minutos.', fix: 'Verifica back-off exponencial del cliente y que el ES devuelva Retry-After en 429/503.', spec: 'TS.43 §2.7', eventId: list[i].id });
          break;
        }
      }
    }
    const lastChallenge = [...evs].reverse().find((e) => e.eapResp && e.eapResp.subtype === 1);
    if (lastChallenge && !evs.some((e) => e.id > lastChallenge.id && e.eapReq))
      f.findings.push({ sev: 'warn', code: 'FLOW-EAP-ABANDONED', title: 'Challenge EAP-AKA sin respuesta del dispositivo', detail: 'El dispositivo no devolvió AT_RES tras el Challenge.', fix: 'Posible fallo de acceso a la USIM (permisos de carrier privileges / ARA-M) o timeout del cliente.', spec: 'TS.43 §2.8.1', eventId: lastChallenge.id });
    const syncFail = evs.find((e) => e.findings.some((x) => x.code === 'EAP-SYNC-FAIL'));
    if (syncFail) {
      const recovered = evs.some((e) => e.id > syncFail.id && (e.config && e.config.token || (e.eapResp && e.eapResp.code === 3)));
      f.findings.push({ sev: recovered ? 'info' : 'err', code: recovered ? 'FLOW-RESYNC-OK' : 'FLOW-RESYNC-FAIL', title: recovered ? 'Resincronización SQN completada' : 'Resincronización SQN no completada', detail: '', fix: recovered ? '' : 'El ES no emitió un nuevo Challenge válido tras AUTS: revisar interfaz SWx/N13 con HSS/UDM.', spec: 'TS 33.102 §6.3.5', eventId: syncFail.id });
    }
    const e511 = evs.find((e) => e.status === 511);
    if (e511 && evs.some((e) => e.id > e511.id && e.config && e.config.token))
      f.findings.push({ sev: 'info', code: 'FLOW-511-RECOVERED', title: 'Token caducado y re-autenticación correcta', detail: '', fix: '', spec: 'TS.43 §2.8.2', eventId: e511.id });

    const all = evs.flatMap((e) => e.findings.map((x) => Object.assign({ eventId: e.id }, x))).concat(f.findings);
    const lastEv = evs[evs.length - 1];
    const specific = (x) => (/^(HTTP-|LAT-)/.test(x.code) ? 0 : 1);
    const worst = all.filter((x) => SEV_RANK[x.sev] >= 3).sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || specific(b) - specific(a) || b.eventId - a.eventId)[0];
    const lastOk = lastEv.ok && !Object.values(stages).includes('fail');
    if (stages.download === 'ok' || (lastOk && (stages.config === 'ok' || (lastEv.apple && lastEv.apple.status === 6000) || stages.subscription === 'ok'))) f.outcome = 'success';
    else if (Object.values(stages).includes('run') && lastOk) f.outcome = 'pending';
    else if (worst || !lastEv.ok) f.outcome = 'failed';
    else f.outcome = 'success';
    if (f.outcome === 'success' && worst && worst.eventId === lastEv.id) f.outcome = 'failed';
    f.rootCause = f.outcome === 'failed' ? (worst || { title: 'Último paso con error', sev: 'err' }) : null;
    f.sev = all.reduce((m, x) => (SEV_RANK[x.sev] > SEV_RANK[m] ? x.sev : m), 'ok');
    f.durationMs = f.start && f.end ? f.end - f.start : null;
  }

  // ---------- stats ----------
  function pct(arr, p) {
    if (!arr.length) return null;
    const s = [...arr].sort((a, b) => a - b);
    return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
  }

  function stats(events, flows) {
    const byApp = {}, byStatus = {}, byFamily = {}, byOp = {}, byVendor = {}, findings = {};
    const lat = [];
    let ok = 0;
    for (const e of events) {
      (e.apps.length ? e.apps : ['—']).forEach((a) => { byApp[a] = (byApp[a] || 0) + 1; });
      const fam = e.apps.length ? S.app(e.apps[0]).family : 'other';
      byFamily[fam] = byFamily[fam] || { total: 0, ok: 0 };
      byFamily[fam].total++; if (e.ok) byFamily[fam].ok++;
      const st = e.status != null ? String(e.status) : '—';
      byStatus[st] = (byStatus[st] || 0) + 1;
      if (e.operation) byOp[e.operation] = byOp[e.operation] || { total: 0, ok: 0 }, byOp[e.operation].total++, e.ok && byOp[e.operation].ok++;
      if (e.vendor) byVendor[e.vendor] = (byVendor[e.vendor] || 0) + 1;
      if (e.latencyMs != null) lat.push(e.latencyMs);
      if (e.ok) ok++;
      for (const f of e.findings) if (SEV_RANK[f.sev] >= 2) (findings[f.code] = findings[f.code] || { code: f.code, title: f.title.replace(/\(\d+s\)|\d+ ms/g, '…'), sev: f.sev, count: 0, events: [] }).count++, findings[f.code].events.push(e.id);
    }
    for (const fl of flows) for (const f of fl.findings) if (SEV_RANK[f.sev] >= 2) (findings[f.code] = findings[f.code] || { code: f.code, title: f.title.replace(/\(\d+×.*\)/, ''), sev: f.sev, count: 0, events: [] }).count++, findings[f.code].events.push(f.eventId);

    const tss = events.map((e) => e.ts).filter(Boolean);
    let t0 = null, t1 = null;
    for (const t of tss) { if (t0 === null || t < t0) t0 = t; if (t1 === null || t > t1) t1 = t; }
    const buckets = [];
    if (t0 != null) {
      const span = Math.max(t1 - t0, 60000);
      const nb = 60, size = Math.ceil(span / nb);
      for (let i = 0; i < nb; i++) buckets.push({ t: t0 + i * size, ok: 0, err: 0 });
      for (const e of events) if (e.ts) { const b = buckets[Math.min(nb - 1, Math.floor((e.ts - t0) / size))]; e.ok ? b.ok++ : b.err++; }
    }
    const histo = [0, 100, 250, 500, 1000, 2000, 5000, 10000, Infinity].map((lim, i, a) => ({ lim, label: i === 0 ? '' : (a[i - 1] >= 1000 ? a[i - 1] / 1000 + 's' : a[i - 1] + 'ms'), n: 0 })).slice(1);
    for (const l of lat) { const h = histo.find((x) => l < x.lim); h.n++; }
    const outcomes = { success: 0, failed: 0, pending: 0 };
    for (const f of flows) outcomes[f.outcome]++;
    return {
      total: events.length, ok, successRate: events.length ? ok / events.length : 0,
      devices: new Set(events.map((e) => e.device)).size, flows: flows.length, outcomes,
      p50: pct(lat, 50), p95: pct(lat, 95), p99: pct(lat, 99),
      byApp, byStatus, byFamily, byOp, byVendor, buckets, histo, t0, t1,
      topFindings: Object.values(findings).sort((a, b) => SEV_RANK[b.sev] - SEV_RANK[a.sev] || b.count - a.count),
      eap: {
        challenges: events.filter((e) => e.eapResp && e.eapResp.subtype === 1).length,
        syncFail: events.filter((e) => e.eapReq && e.eapReq.subtype === 4).length,
        reject: events.filter((e) => e.eapReq && e.eapReq.subtype === 2).length,
        success: events.filter((e) => (e.eapResp && e.eapResp.code === 3) || (e.eapReq && e.config && e.config.token)).length
      }
    };
  }

  function analyze(events) {
    events.sort((a, b) => (a.ts || 0) - (b.ts || 0) || a.id - b.id);
    events.forEach(analyzeEvent);
    assignDevices(events);
    const flows = buildFlows(events);
    return { events, flows, stats: stats(events, flows) };
  }

  root.ESAnalyzer = { analyze, analyzeEvent, SEV_RANK };
})(typeof self !== 'undefined' ? self : this);
