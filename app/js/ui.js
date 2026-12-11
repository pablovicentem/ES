/* ES Lens — UI */
(function () {
  'use strict';
  const S = window.ESSpec, P = window.ESParser, A = window.ESAnalyzer, C = window.ESCharts;
  const { esc, fmt } = C;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const SEV_COLOR = { crit: 'var(--crit)', err: 'var(--err)', warn: 'var(--warn)', info: 'var(--info)', ok: 'var(--ok)' };
  const SEV_NAME = { crit: 'Crítico', err: 'Error', warn: 'Aviso', info: 'Info', ok: 'OK' };
  const OUTCOME = { success: ['Completado', 'ok'], failed: ['Fallido', 'err'], pending: ['Pendiente', 'warn'] };
  const TITLES = { dashboard: 'Dashboard', flows: 'Flujos por dispositivo', events: 'Explorador de eventos', diagnostics: 'Diagnóstico', decoder: 'Decodificador', reference: 'Referencia TS.43 · RCS · Apple' };

  const st = {
    data: null, byId: new Map(), view: 'dashboard', q: '', mask: localStorage.getItem('eslens.mask') !== '0',
    selFlow: null, evLimit: 300,
    fEv: { fam: 'all', res: 'all', sev: 'all' }, fFlow: { out: 'all', fam: 'all' }, refQ: '', decoderText: ''
  };

  // ---------- masking ----------
  function mask(v) {
    if (v == null || v === '') return v;
    const s = String(v);
    if (!st.mask) return s;
    if (s.length <= 6) return '•••' + s.slice(-1);
    const keep = Math.min(5, Math.ceil(s.length / 4));
    return s.slice(0, keep) + '•'.repeat(Math.min(10, s.length - keep - 3)) + s.slice(-3);
  }
  function maskText(t) {
    if (!st.mask || !t) return t || '';
    return String(t)
      .replace(/(name="(?:token|TemporaryToken|ProfileActivationCode|MSISDN|ProfileIccid)"\s+value=")([^"]+)/gi, (_, a, b) => a + mask(b))
      .replace(/(["']?(?:token|temporary_token|notif_token|device-id|unique-id|phone-number|eid|imsi|imei|iccid|msisdn)["']?\s*[:=]\s*["']?)([A-Za-z0-9+/_.\-]{6,})/gi, (_, a, b) => a + mask(b))
      .replace(/\+\d{9,15}\b/g, (m) => mask(m))
      .replace(/\b\d{14,32}\b/g, (m) => mask(m));
  }
  const dev = (k) => { if (!k) return '—'; const i = k.indexOf(':'); return i < 0 ? k : `${k.slice(0, i)}:${mask(k.slice(i + 1))}`; };

  // ---------- small renderers ----------
  const appChip = (a) => `<span class="app" style="--c:${esc(S.app(a).color)}" title="${esc(S.app(a).name)}">${esc(a)}</span>`;
  const sevBadge = (s) => `<span class="b ${s}">${SEV_NAME[s]}</span>`;
  const httpBadge = (s) => s == null ? '<span class="b n">—</span>' : `<span class="b ${s < 300 ? 'ok' : s < 400 ? 'info' : s === 429 ? 'warn' : 'err'}" title="${esc((S.HTTP[s] || [''])[0])}">${s}</span>`;
  const time = (t, full) => t ? new Date(t).toLocaleString([], full ? undefined : { hour: '2-digit', minute: '2-digit', second: '2-digit', day: '2-digit', month: '2-digit' }) : '—';
  const dur = (ms) => ms == null ? '—' : ms < 1000 ? ms + ' ms' : ms < 60000 ? (ms / 1000).toFixed(1) + ' s' : Math.round(ms / 60000) + ' min';
  const topFinding = (ev) => ev.findings.slice().sort((a, b) => A.SEV_RANK[b.sev] - A.SEV_RANK[a.sev])[0];
  const famOf = (ev) => ev.apps.length ? S.app(ev.apps[0]).family : 'other';

  function toast(msg, isError) {
    const t = $('#toast'); t.textContent = msg; t.hidden = false;
    t.classList.toggle('error', !!isError);
    t.title = isError ? 'Clic para cerrar' : '';
    clearTimeout(toast.h);
    if (!isError) toast.h = setTimeout(() => (t.hidden = true), 3000);
  }

  // ---------- data loading ----------
  async function loadFiles(fileList) {
    const list = [...fileList];
    if (!list.length) return;
    $('#loader').hidden = false;
    $('#loader-msg').textContent = `Leyendo ${list.length} fichero(s)…`;
    try {
      const files = await Promise.all(list.map((f) => f.text().then((text) => ({ name: f.name, text }))));
      analyze(files);
    } catch (err) {
      $('#loader').hidden = true;
      toast('No se pudo leer el fichero: ' + (err && err.message || err), true);
    }
  }

  function analyze(files) {
    const loader = $('#loader'); loader.hidden = false;
    $('#loader-msg').textContent = 'Analizando…';
    let worker;
    try { worker = new Worker('js/worker.js'); } catch { worker = null; }
    if (!worker) {
      setTimeout(() => {
        const events = []; const meta = [];
        for (const f of files) { const r = P.parse(f.text, f.name); for (const ev of r.events) events.push(ev); meta.push({ name: f.name, size: f.text.length, format: r.format, lines: r.lines, events: r.events.length, ms: r.ms }); }
        setData(Object.assign({ meta }, A.analyze(events)));
        loader.hidden = true;
      }, 30);
      return;
    }
    worker.onmessage = (e) => {
      const d = e.data;
      if (d.progress) { $('#loader-msg').textContent = d.progress; return; }
      worker.terminate(); loader.hidden = true;
      if (d.error) { toast('Error analizando: ' + d.error.split('\n')[0], true); console.error(d.error); return; }
      setData(d);
    };
    worker.onerror = (e) => { loader.hidden = true; toast('Error en el worker: ' + e.message, true); };
    worker.postMessage({ files });
  }

  function setData(d) {
    if (!d.events.length) {
      const names = d.meta.map((m) => `${m.name} (${m.lines} líneas)`).join(', ');
      toast(`No se han reconocido peticiones/respuestas de Entitlement Server en ${names}. Prueba con el Decodificador pegando unas líneas, o envía un fragmento anonimizado para adaptar el parser.`, true);
      return;
    }
    st.data = d;
    st.byId = new Map(d.events.map((e) => [e.id, e]));
    st.selFlow = null; st.evLimit = 300;
    if (['decoder', 'reference'].includes(st.view)) st.view = 'dashboard';
    $('#empty').hidden = true; $('#view').hidden = false;
    $('#btn-export').disabled = false;
    const ds = $('#dataset'); ds.hidden = false;
    ds.textContent = `${d.meta.length} fichero(s) · ${fmt(d.events.length)} eventos · ${d.meta.map((m) => m.format).filter((v, i, a) => a.indexOf(v) === i).join(', ')}`;
    ds.title = d.meta.map((m) => `${m.name}: ${m.lines} líneas → ${m.events} eventos (${m.format}, ${m.ms} ms)`).join('\n');
    $('#nb-flows').textContent = fmt(d.flows.length);
    $('#nb-events').textContent = fmt(d.events.length);
    const nErr = d.stats.topFindings.filter((f) => A.SEV_RANK[f.sev] >= 3).length;
    $('#nb-diag').textContent = nErr || '';
    render();
  }

  // ---------- search / filters ----------
  function evMatches(ev, q) {
    if (!q) return true;
    const hay = [ev.imei, ev.imsi, ev.device, ev.requestId, ev.operation, ev.path, ev.clientIp, ev.vendor, ev.model, ev.status, ev.plmn,
      ev.apple && ev.apple.deviceId, ev.query.terminal_eid, ev.query.companion_terminal_id, ...ev.apps, ...ev.apps.map((a) => S.app(a).name),
      ...ev.findings.map((f) => f.title + ' ' + f.code)].filter((x) => x != null).join(' ').toLowerCase();
    return q.toLowerCase().split(/\s+/).every((t) => hay.includes(t));
  }
  function filteredEvents() {
    const f = st.fEv;
    return st.data.events.filter((ev) =>
      (f.fam === 'all' || famOf(ev) === f.fam) &&
      (f.res === 'all' || (f.res === 'ok' ? ev.ok : !ev.ok)) &&
      (f.sev === 'all' || A.SEV_RANK[ev.sev] >= A.SEV_RANK[f.sev]) &&
      evMatches(ev, st.q));
  }
  function filteredFlows() {
    const f = st.fFlow;
    return st.data.flows.filter((fl) =>
      (f.out === 'all' || fl.outcome === f.out) && (f.fam === 'all' || fl.family === f.fam) &&
      (!st.q || fl.events.some((e) => evMatches(e, st.q))));
  }
  function seg(name, opts, cur) {
    return `<div class="seg" data-seg="${name}">${opts.map(([v, l]) => `<button data-v="${v}" class="${v === cur ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  }
  const famOpts = [['all', 'Todas'], ['esim', 'eSIM'], ['voice', 'Voz/SMS'], ['rcs', 'RCS'], ['apple', 'Apple'], ['other', 'Otros']];

  // ---------- views ----------
  function render() {
    $('#title').textContent = TITLES[st.view];
    $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === st.view));
    const v = $('#view');
    if (!st.data && !['decoder', 'reference'].includes(st.view)) { $('#empty').hidden = false; v.hidden = true; return; }
    $('#empty').hidden = true; v.hidden = false;
    v.style.animation = 'none'; void v.offsetWidth; v.style.animation = '';
    ({ dashboard: renderDashboard, flows: renderFlows, events: renderEvents, diagnostics: renderDiagnostics, decoder: renderDecoder, reference: renderReference })[st.view](v);
  }

  function renderDashboard(v) {
    const s = st.data.stats, d = st.data;
    const fam = Object.entries(s.byFamily).sort((a, b) => b[1].total - a[1].total);
    const apps = Object.entries(s.byApp).sort((a, b) => b[1] - a[1]);
    const statuses = Object.entries(s.byStatus).sort((a, b) => a[0].localeCompare(b[0]));
    const esimFlows = d.flows.filter((f) => f.family === 'esim');
    const funnel = [
      ['Autenticación', esimFlows.filter((f) => f.stages.auth === 'ok').length],
      ['Elegibilidad', esimFlows.filter((f) => f.stages.eligibility === 'ok').length],
      ['Suscripción', esimFlows.filter((f) => f.stages.subscription === 'ok').length],
      ['Descarga perfil', esimFlows.filter((f) => f.stages.download === 'ok').length]
    ];
    const ops = Object.entries(s.byOp).sort((a, b) => b[1].total - a[1].total).slice(0, 8);
    const range = s.t0 ? `${time(s.t0, true)} → ${time(s.t1, true)}` : '';

    v.innerHTML = `
      <div class="grid g-kpi">
        <div class="card kpi" style="--glow:#7c5cff44"><div class="l">Eventos</div><div class="v" data-count="${s.total}">0</div><div class="s">${esc(range)}</div></div>
        <div class="card kpi" style="--glow:#36e2b433"><div class="l">Tasa de éxito</div><div class="v ${s.successRate >= .95 ? 'ok' : s.successRate >= .85 ? 'warn' : 'err'}">${(s.successRate * 100).toFixed(1)}%</div><div class="s">${fmt(s.total - s.ok)} con error</div>${C.gauge(s.successRate)}</div>
        <div class="card kpi" style="--glow:#00d4ff33"><div class="l">Dispositivos</div><div class="v" data-count="${s.devices}">0</div><div class="s">${fmt(s.flows)} flujos</div></div>
        <div class="card kpi" style="--glow:#ff5d7a33"><div class="l">Flujos</div><div class="v"><span class="ok">${s.outcomes.success}</span><span class="dim"> / </span><span class="err">${s.outcomes.failed}</span></div><div class="s">completados / fallidos · ${s.outcomes.pending} pendientes</div></div>
        <div class="card kpi" style="--glow:#ffc35c33"><div class="l">Latencia p95</div><div class="v">${s.p95 != null ? fmt(s.p95) + '<small class="mut" style="font-size:14px"> ms</small>' : '—'}</div><div class="s">p50 ${s.p50 ?? '—'} ms · p99 ${s.p99 ?? '—'} ms</div></div>
        <div class="card kpi" style="--glow:#b18cff33"><div class="l">EAP-AKA</div><div class="v" data-count="${s.eap.challenges}">0</div><div class="s">challenges · <span class="err">${s.eap.syncFail} sync-fail</span> · <span class="crit">${s.eap.reject} reject</span></div></div>
      </div>

      <div class="card mt"><h3>Actividad en el tiempo <span class="sub"><span class="legend" style="margin:0;display:inline-flex"><span><i style="--c:linear-gradient(#00d4ff,#7c5cff)"></i>OK</span><span><i style="--c:#ff5d7a"></i>Error</span></span></span></h3>${C.timeline(s.buckets)}</div>

      <div class="grid g-3 mt">
        <div class="card"><h3>Servicios</h3><div class="donut-wrap">${C.donut(fam.map(([k, x]) => ({ label: S.FAMILIES[k].name, value: x.total, color: S.FAMILIES[k].color })), { center: fmt(s.total), sub: 'eventos' })}
          <div class="legend">${fam.map(([k, x]) => `<span><i style="--c:${S.FAMILIES[k].color}"></i>${esc(S.FAMILIES[k].name)} <b>${fmt(x.total)}</b> <small class="${x.ok / x.total >= .95 ? 'ok' : 'err'}">${((x.ok / x.total) * 100).toFixed(0)}%</small></span>`).join('')}</div></div></div>
        <div class="card"><h3>Códigos HTTP</h3>${C.vbars(statuses.map(([k, n]) => ({ label: k, value: n, color: k === '—' ? '#5d6590' : +k < 300 ? '#36e2b4' : +k < 400 ? '#5ca8ff' : +k === 429 ? '#ffc35c' : '#ff5d7a', tip: `${k}: ${n} · ${(S.HTTP[k] || ['Sin código'])[0]}` })))}</div>
        <div class="card"><h3>Latencia</h3>${C.vbars(s.histo.map((h, i) => ({ label: '<' + (h.lim === Infinity ? '∞' : h.lim >= 1000 ? h.lim / 1000 + 's' : h.lim), value: h.n, color: i < 4 ? '#00d4ff' : i < 6 ? '#ffc35c' : '#ff5d7a' })))}</div>
      </div>

      <div class="grid g-2 mt">
        <div class="card"><h3>Embudo eSIM (ODSA) <span class="sub">${esimFlows.length} flujos eSIM</span></h3>
          <div class="funnel">${funnel.map(([l, n], i) => `<div class="st"><b>${n}</b><small>${l}</small><div class="pc">${esimFlows.length ? Math.round((n / esimFlows.length) * 100) : 0}%</div></div>`).join('')}</div>
          <h3 class="mt">Operaciones</h3>
          ${ops.length ? C.hbars(ops.map(([op, x]) => ({ label: op, value: x.total, right: `${x.total} · ${Math.round((x.ok / x.total) * 100)}% OK`, color: x.ok / x.total >= .95 ? undefined : 'linear-gradient(90deg,#ff5d7a,#ffc35c)' }))) : '<div class="empty-mini">Sin operaciones ODSA / Apple</div>'}
        </div>
        <div class="card"><h3>Top problemas <span class="sub"><a class="mut" data-go="diagnostics" style="cursor:pointer">ver todo →</a></span></h3>
          ${s.topFindings.slice(0, 8).map((f) => `<div class="issue" data-diag="${esc(f.code)}"><span class="dot ${f.sev}" style="margin-top:5px"></span><div class="t"><b>${esc(f.title)}</b><small>${esc(f.code)}</small></div><span class="n ${f.sev}">${f.count}</span></div>`).join('') || '<div class="empty-mini">✔ Sin problemas detectados</div>'}
        </div>
      </div>

      <div class="grid g-11 mt">
        <div class="card"><h3>AppIDs</h3>${C.hbars(apps.slice(0, 10).map(([a, n]) => ({ html: `${appChip(a)} <span class="mut">${esc(S.app(a).name)}</span>`, label: a, value: n, color: S.app(a).color })))}</div>
        <div class="card"><h3>Fabricantes</h3>${Object.keys(s.byVendor).length ? C.hbars(Object.entries(s.byVendor).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, n]) => ({ label: k, value: n }))) : '<div class="empty-mini">Sin terminal_vendor</div>'}</div>
      </div>`;
    countUp(v);
  }

  function countUp(root) {
    $$('[data-count]', root).forEach((el) => {
      const target = +el.dataset.count, t0 = performance.now();
      const step = (t) => { const p = Math.min(1, (t - t0) / 900); el.textContent = fmt(Math.round(target * (1 - Math.pow(1 - p, 3)))); if (p < 1) requestAnimationFrame(step); };
      requestAnimationFrame(step);
    });
  }

  // ----- flows -----
  function renderFlows(v) {
    const flows = filteredFlows().sort((a, b) => ({ failed: 0, pending: 1, success: 2 }[a.outcome] - { failed: 0, pending: 1, success: 2 }[b.outcome]) || (b.start || 0) - (a.start || 0));
    if (!st.selFlow || !flows.some((f) => f.id === st.selFlow)) st.selFlow = flows[0] && flows[0].id;
    v.innerHTML = `
      <div class="filters">${seg('out', [['all', 'Todos'], ['failed', '✖ Fallidos'], ['pending', '◷ Pendientes'], ['success', '✔ OK']], st.fFlow.out)}
        ${seg('ffam', famOpts, st.fFlow.fam)}<span class="chip">${flows.length} flujos</span></div>
      <div class="flows">
        <div class="flow-list">${flows.slice(0, 400).map(flowCard).join('') || '<div class="empty-mini">Sin flujos</div>'}</div>
        <div class="flow-detail card" id="flow-detail"></div>
      </div>`;
    renderFlowDetail();
  }

  function flowCard(f) {
    const [lbl, cls] = OUTCOME[f.outcome];
    return `<div class="fcard ${f.id === st.selFlow ? 'sel' : ''}" data-flow="${f.id}" style="--c:${SEV_COLOR[cls]}">
      <div class="h"><b>${esc(f.vendor === 'Apple' ? '' : '')}${esc(f.model || f.vendor || 'Dispositivo')}</b><span class="b ${cls}" style="margin-left:auto">${lbl}</span></div>
      <div class="mono dim" style="font-size:11.5px">${esc(dev(f.device))} · ${f.events.length} ev · ${dur(f.durationMs)} · ${esc(time(f.start))}</div>
      <div class="apps">${f.apps.slice(0, 5).map(appChip).join('')}</div>
      ${f.rootCause ? `<div class="why">⚠ ${esc(f.rootCause.title)}</div>` : ''}</div>`;
  }

  function renderFlowDetail() {
    const box = $('#flow-detail');
    if (!box) return;
    const f = st.data.flows.find((x) => x.id === st.selFlow);
    if (!f) { box.innerHTML = '<div class="empty-mini">Selecciona un flujo</div>'; return; }
    const [lbl, cls] = OUTCOME[f.outcome];
    const steps = f.family === 'esim' || f.family === 'apple'
      ? [['auth', 'Autenticación'], ['eligibility', 'Elegibilidad'], ['subscription', 'Suscripción'], ['download', 'Descarga']]
      : [['auth', 'Autenticación'], ['config', 'Configuración']];
    const icon = { ok: '✓', fail: '✕', run: '…', idle: '·' };
    const fixFind = f.rootCause;
    const ids = [['IMEI', f.imei], ['IMSI', f.imsi], ['PLMN', f.plmn], ['Fabricante', f.vendor], ['Modelo', f.model], ['Inicio', time(f.start, true)], ['Duración', dur(f.durationMs)]].filter((x) => x[1]);
    box.innerHTML = `
      <div class="row"><h2 style="margin:0;font-size:18px">${esc(f.model || f.vendor || 'Dispositivo')}</h2><span class="b ${cls}">${lbl}</span>${f.apps.map(appChip).join(' ')}
        <button class="btn sm ghost" style="margin-left:auto" data-filter-dev="${esc(f.device)}">Ver eventos</button></div>
      <div class="ids">${ids.map(([k, x]) => `<div><small>${k}</small><span class="mono">${esc(['IMEI', 'IMSI'].includes(k) ? mask(x) : x)}</span></div>`).join('')}</div>
      <div class="section-t">Progreso del flujo</div>
      <div class="stepper">${steps.map(([k, l], i) => `${i ? `<div class="step-line ${f.stages[steps[i - 1][0]] === 'ok' ? 'ok' : ''}"></div>` : ''}<div class="step ${f.stages[k]}"><div class="c">${icon[f.stages[k]]}</div>${l}</div>`).join('')}</div>
      ${f.outcome === 'failed' && fixFind ? `<div class="rootcause"><h4 class="err">Causa raíz: ${esc(fixFind.title)}</h4><div class="mut">${esc(fixFind.detail || '')}</div>${fixFind.fix ? `<div class="fix">${esc(fixFind.fix)}</div>` : ''}${fixFind.spec ? `<div class="dim mono" style="margin-top:6px;font-size:11px">${esc(fixFind.spec)}</div>` : ''}</div>`
        : f.outcome === 'pending' ? `<div class="rootcause pending"><h4 class="warn">Flujo pendiente de acción del usuario o del operador</h4><div class="mut">${esc(((f.events.flatMap((e) => e.findings).find((x) => /CONTINUE_TO_WEBSITE|DELAYED|NOT_AVAILABLE|PROVISIONING/.test(x.code)) || {}).title) || 'Paso intermedio sin completar')}</div></div>`
          : `<div class="rootcause ok"><h4 class="ok">Flujo completado correctamente</h4><div class="mut">${f.events.length} intercambios con el Entitlement Server en ${dur(f.durationMs)}</div></div>`}
      ${f.findings.length ? `<div class="section-t">Hallazgos del flujo</div>${f.findings.map(findingHtml).join('')}` : ''}
      <div class="section-t">Diagrama de secuencia <span class="dim" style="text-transform:none;letter-spacing:0">· clic en un mensaje para ver el detalle</span></div>
      ${seqDiagram(f)}`;
  }

  function reqLabel(ev) {
    if (ev.eapReq) return `EAP ${ev.eapReq.subtypeName || ev.eapReq.typeName || ev.eapReq.codeName}`;
    if (ev.apple && ev.apple.action) return `Apple · ${ev.apple.action}`;
    if (ev.operation) return ev.operation + (ev.operationType ? ` (${S.OPERATION_TYPE[ev.operationType] || ev.operationType})` : '');
    if (ev.apps.length) return `Config ${ev.apps.join(' + ')}${ev.query.vers !== undefined ? ' · vers=' + ev.query.vers : ''}`;
    return `${ev.method || '?'} ${ev.path || ''}`;
  }
  function reqSub(ev) {
    const auth = ev.query.EAP_ID ? 'EAP_ID' : ev.query.token ? 'token' : ev.query.temporary_token ? 'temp-token' : '';
    return `${ev.method || ''} ${(ev.path || '').slice(0, 40)}${auth ? ' · ' + auth : ''}`;
  }
  function respLabel(ev) {
    const parts = [];
    if (ev.status != null) parts.push(String(ev.status));
    if (ev.eapResp) parts.push(`EAP ${ev.eapResp.subtypeName || ev.eapResp.codeName}`);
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

  function seqDiagram(f) {
    const evs = f.events.slice(0, 80);
    const W = 900, xD = 110, xE = 470, xB = 800, rowH = 58, top = 56;
    const H = top + evs.length * rowH + 20;
    const showBackend = evs.some((e) => e.eapResp || (e.config && e.config.applications.some((a) => a.params.ProfileSmdpAddress)) || e.status >= 500);
    let s = `<svg class="seq" viewBox="0 0 ${W} ${H}" width="100%" style="min-width:640px">
      <defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke"/></marker></defs>`;
    const lane = (x, t, sub) => `<rect x="${x - 80}" y="6" width="160" height="38" rx="10" fill="#151b40" stroke="#2d3466"/><text x="${x}" y="23" text-anchor="middle" style="fill:#e8ecff;font-weight:700;font-size:12.5px">${t}</text><text x="${x}" y="37" text-anchor="middle" style="font-size:10px">${sub}</text><line x1="${x}" x2="${x}" y1="44" y2="${H}" stroke="#2d3466" stroke-dasharray="4 5"/>`;
    s += lane(xD, f.vendor === 'Apple' ? 'Dispositivo Apple' : 'Dispositivo', esc(f.model || 'UE'));
    s += lane(xE, 'Entitlement Server', f.family === 'apple' ? 'Apple ES API' : 'TS.43');
    if (showBackend) s += lane(xB, 'Core / Backend', 'HSS·UDM · BSS · SM-DP+');
    evs.forEach((ev, i) => {
      const y = top + i * rowH + 14;
      const cReq = '#7c9cff', cResp = SEV_COLOR[ev.sev] || '#8b93b8';
      const t = ev.ts ? new Date(ev.ts).toLocaleTimeString() : '';
      s += `<g class="msg" data-ev="${ev.id}">
        <rect class="hl" x="0" y="${y - 14}" width="${W}" height="${rowH - 4}" fill="#7c5cff12" opacity="0" rx="8"/>
        <text x="4" y="${y + 4}" class="sub">${esc(t)}</text>
        <line x1="${xD}" x2="${xE - 4}" y1="${y}" y2="${y}" stroke="${cReq}" stroke-width="1.6" marker-end="url(#ar)"/>
        <text x="${(xD + xE) / 2}" y="${y - 5}" text-anchor="middle" class="lbl">${esc(reqLabel(ev))}</text>
        <text x="${(xD + xE) / 2}" y="${y + 12}" text-anchor="middle" class="sub">${esc(maskText(reqSub(ev)))}</text>`;
      if (showBackend && ev.eapResp && ev.eapResp.subtype === 1) {
        s += `<path d="M${xE} ${y + 6} L${xB - 4} ${y + 6}" stroke="#5d6590" stroke-dasharray="3 3" marker-end="url(#ar)"/><text x="${(xE + xB) / 2}" y="${y + 2}" text-anchor="middle" class="sub">MAR / vector AKA</text>`;
      }
      if (showBackend && ev.config && ev.config.applications.some((a) => a.params.ProfileSmdpAddress)) {
        s += `<path d="M${xE} ${y + 6} L${xB - 4} ${y + 6}" stroke="#5d6590" stroke-dasharray="3 3" marker-end="url(#ar)"/><text x="${(xE + xB) / 2}" y="${y + 2}" text-anchor="middle" class="sub">ES2+ DownloadOrder</text>`;
      }
      if (showBackend && ev.status >= 500) {
        s += `<path d="M${xE} ${y + 6} L${xB - 4} ${y + 6}" stroke="#ff5d7a" stroke-dasharray="3 3" marker-end="url(#ar)"/><text x="${(xE + xB) / 2}" y="${y + 2}" text-anchor="middle" class="sub" style="fill:#ff8aa0">backend ✕</text>`;
      }
      s += `<line x1="${xE}" x2="${xD + 4}" y1="${y + 22}" y2="${y + 22}" stroke="${cResp}" stroke-width="1.6" stroke-dasharray="${ev.status == null ? '4 4' : ''}" marker-end="url(#ar)"/>
        <text x="${(xD + xE) / 2}" y="${y + 36}" text-anchor="middle" class="lbl" style="fill:${cResp}">${esc(respLabel(ev))}</text>
        ${ev.latencyMs != null ? `<text x="${xE + 10}" y="${y + 26}" class="sub">${ev.latencyMs} ms</text>` : ''}
        ${ev.sev !== 'ok' && ev.sev !== 'info' ? `<circle cx="${xE + 10 + (ev.latencyMs != null ? 0 : 0)}" cy="${y + 8}" r="0"/>` : ''}
      </g>`;
    });
    if (f.events.length > evs.length) s += `<text x="${W / 2}" y="${H - 4}" text-anchor="middle">… ${f.events.length - evs.length} eventos más (ver explorador)</text>`;
    return s + '</svg>';
  }

  // ----- events -----
  function renderEvents(v) {
    const list = filteredEvents();
    v.innerHTML = `
      <div class="filters">${seg('fam', famOpts, st.fEv.fam)}${seg('res', [['all', 'Todos'], ['ok', '✔ OK'], ['err', '✖ Error']], st.fEv.res)}
        ${seg('sev', [['all', 'Cualquier sev.'], ['warn', '≥ Aviso'], ['err', '≥ Error'], ['crit', 'Crítico']], st.fEv.sev)}
        <span class="chip">${fmt(list.length)} eventos</span><button class="btn sm ghost" data-act="csv">⇩ CSV filtrado</button></div>
      <div class="tbl-wrap"><table><thead><tr><th></th><th>Hora</th><th>Dispositivo</th><th>Servicio</th><th>Operación</th><th>HTTP</th><th>Latencia</th><th>Hallazgo principal</th></tr></thead>
      <tbody>${list.slice(0, st.evLimit).map(evRow).join('')}</tbody></table>
      ${list.length > st.evLimit ? `<button class="btn more" data-act="more">Mostrar más (${fmt(list.length - st.evLimit)} restantes)</button>` : ''}
      ${!list.length ? '<div class="empty-mini">Ningún evento coincide con los filtros</div>' : ''}</div>`;
  }
  function evRow(ev) {
    const f = topFinding(ev);
    return `<tr data-ev="${ev.id}"><td><span class="dot ${ev.sev}"></span></td><td class="mono dim">${esc(time(ev.ts))}</td>
      <td class="mono trunc" style="max-width:190px">${esc(dev(ev.device))}</td><td>${ev.apps.slice(0, 3).map(appChip).join(' ')}</td>
      <td class="trunc" style="max-width:240px">${esc(reqLabel(ev))}</td><td>${httpBadge(ev.status)}</td>
      <td class="mono ${ev.latencyMs > 3000 ? 'warn' : 'dim'}">${ev.latencyMs != null ? ev.latencyMs + ' ms' : '—'}</td>
      <td class="trunc ${f ? f.sev : ''}">${f && f.sev !== 'ok' ? esc(f.title) : '<span class="dim">—</span>'}</td></tr>`;
  }

  // ----- diagnostics -----
  function renderDiagnostics(v) {
    const s = st.data.stats;
    const groups = ['crit', 'err', 'warn'].map((sev) => [sev, s.topFindings.filter((f) => f.sev === sev)]).filter((g) => g[1].length);
    const example = (code) => {
      for (const ev of st.data.events) { const f = ev.findings.find((x) => x.code === code); if (f) return f; }
      for (const fl of st.data.flows) { const f = fl.findings.find((x) => x.code === code); if (f) return f; }
      return {};
    };
    v.innerHTML = `
      <div class="grid g-3">
        ${['crit', 'err', 'warn'].map((sev) => { const n = s.topFindings.filter((f) => f.sev === sev).reduce((a, f) => a + f.count, 0); return `<div class="card kpi" style="--glow:${SEV_COLOR[sev]}33"><div class="l">${SEV_NAME[sev]}</div><div class="v ${sev}" data-count="${n}">0</div><div class="s">${s.topFindings.filter((f) => f.sev === sev).length} tipo(s) distinto(s)</div></div>`; }).join('')}
      </div>
      ${groups.map(([sev, list]) => `<div class="section-t">${SEV_NAME[sev]}</div>${list.map((f) => {
        const ex = example(f.code);
        const devs = new Set(f.events.map((id) => st.byId.get(id) && st.byId.get(id).device));
        return `<div class="finding" id="diag-${esc(f.code)}" style="--c:${SEV_COLOR[sev]}">
          <span class="ref">${esc(ex.spec || '')}</span><h5><span class="dot ${sev}"></span>${esc(f.title)} <span class="b n">${f.count}×</span><span class="b n">${devs.size} disp.</span></h5>
          ${ex.detail ? `<p>${esc(ex.detail)}</p>` : ''}${ex.fix ? `<p class="fix">${esc(ex.fix)}</p>` : ''}
          <div class="row" style="flex-wrap:wrap;margin-top:8px">${f.events.slice(0, 12).map((id) => { const e = st.byId.get(id); return e ? `<button class="btn sm ghost" data-ev="${id}">${esc(time(e.ts))} · ${esc(dev(e.device)).slice(0, 22)}</button>` : ''; }).join('')}
          ${f.events.length > 12 ? `<button class="btn sm" data-search="${esc(f.code)}">+${f.events.length - 12} en explorador →</button>` : ''}</div></div>`;
      }).join('')}`).join('') || '<div class="card mt"><div class="empty-mini">✔ No se han detectado problemas</div></div>'}`;
    countUp(v);
  }

  // ----- drawer (event detail) -----
  let drawerEv = null, drawerTab = 'sum';
  function openEvent(id) {
    const ev = st.byId.get(+id);
    if (!ev) return;
    drawerEv = ev; drawerTab = 'sum';
    showDrawer();
  }
  function showDrawer(evOverride) {
    const ev = evOverride || drawerEv;
    $('#drawer-title').innerHTML = `<div class="row">${httpBadge(ev.status)}<b>${esc(reqLabel(ev))}</b>${sevBadge(ev.sev)}</div>
      <div class="mono dim" style="font-size:11.5px;margin-top:4px">${esc(time(ev.ts, true))} · ${esc(dev(ev.device))}${ev.requestId ? ' · rid ' + esc(ev.requestId) : ''} · ${esc(ev.src)}</div>`;
    const tabs = [['sum', 'Resumen'], ['req', 'Petición'], ['resp', 'Respuesta'], ...(ev.eapReq || ev.eapResp ? [['eap', 'EAP-AKA']] : []), ['raw', 'Log original']];
    $('#drawer-tabs').innerHTML = tabs.map(([k, l]) => `<button data-tab="${k}" class="${k === drawerTab ? 'on' : ''}">${l}</button>`).join('');
    $('#drawer-body').innerHTML = eventDetail(ev, drawerTab);
    $('#drawer').classList.add('open'); $('#scrim').classList.add('open');
    $('#drawer').setAttribute('aria-hidden', 'false');
  }
  function closeDrawer() { $('#drawer').classList.remove('open'); $('#scrim').classList.remove('open'); $('#drawer').setAttribute('aria-hidden', 'true'); }

  function findingHtml(f) {
    return `<div class="finding" style="--c:${SEV_COLOR[f.sev]}"><span class="ref">${esc(f.spec || '')}</span><h5><span class="dot ${f.sev}"></span>${esc(f.title)}</h5>
      ${f.detail ? `<p>${esc(maskText(f.detail))}</p>` : ''}${f.fix ? `<p class="fix">${esc(maskText(f.fix))}</p>` : ''}
      ${f.eventId && st.byId.has(f.eventId) ? `<p><a class="info" style="cursor:pointer" data-ev="${f.eventId}">→ ver evento</a></p>` : ''}</div>`;
  }

  function paramValue(k, v) {
    const vals = [].concat(v);
    return vals.map((x) => {
      let note = '';
      if (k === 'app') note = S.app(x).name;
      else if (k === 'operation_type') note = S.OPERATION_TYPE[x] || '';
      else if (k === 'vers' && x === '0') note = 'sin configuración previa';
      const shown = S.SENSITIVE.includes(k) ? mask(x) : x;
      return `${esc(shown)}${note ? ` <span class="b n">${esc(note)}</span>` : ''}`;
    }).join('<br>');
  }

  function eventDetail(ev, tab) {
    if (tab === 'sum') {
      const ordered = ev.findings.slice().sort((a, b) => A.SEV_RANK[b.sev] - A.SEV_RANK[a.sev]);
      const flow = st.data && st.data.flows.find((f) => f.id === ev.flowId);
      return `${ordered.map(findingHtml).join('') || '<div class="empty-mini">Sin hallazgos para este evento</div>'}
        <div class="section-t">Contexto</div><table class="kv"><tbody>
        ${[['Servicio', ev.apps.map((a) => `${appChip(a)} ${esc(S.app(a).name)}`).join('<br>') || '—', 1], ['Tipo', ev.kind], ['Operación', reqLabel(ev)], ['HTTP', ev.status != null ? `${ev.status} ${(S.HTTP[ev.status] || [''])[0]}` : '—'], ['Latencia', ev.latencyMs != null ? ev.latencyMs + ' ms' : '—'],
          ['Cliente', ev.clientIp || '—'], ['User-Agent', ev.ua || '—'], ['IMEI', mask(ev.imei) || '—'], ['IMSI', mask(ev.imsi) || '—'], ['PLMN', ev.plmn || '—']]
          .map(([k, x, raw]) => `<tr><td>${k}</td><td colspan="2">${raw ? x : esc(x)}</td></tr>`).join('')}</tbody></table>
        ${flow ? `<p><button class="btn sm" data-goflow="${flow.id}">Ver flujo completo (${flow.events.length} eventos) →</button></p>` : ''}`;
    }
    if (tab === 'req') {
      const q = Object.entries(ev.query);
      return `<table class="kv"><tbody><tr><td>Método</td><td>${esc(ev.method || '—')}</td><td></td></tr><tr><td>Ruta</td><td>${esc(ev.path || '—')}</td><td></td></tr></tbody></table>
        <div class="section-t">Parámetros (${q.length})</div>
        ${q.length ? `<table class="kv"><tbody>${q.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${paramValue(k, v)}</td><td>${esc(S.REQUEST_PARAMS[k] || '')}</td></tr>`).join('')}</tbody></table>` : '<div class="empty-mini">Sin parámetros</div>'}
        ${ev.reqBody ? `<div class="section-t">Cuerpo</div><pre class="raw">${esc(maskText(pretty(ev.reqBody)))}</pre>` : ''}`;
    }
    if (tab === 'resp') {
      let h = `<table class="kv"><tbody><tr><td>HTTP</td><td>${httpBadge(ev.status)} ${esc((S.HTTP[ev.status] || [''])[0])}</td><td></td></tr>
        ${ev.retryAfter ? `<tr><td>Retry-After</td><td>${ev.retryAfter}s</td><td></td></tr>` : ''}
        ${ev.apple && ev.apple.status != null ? `<tr><td>Apple status</td><td>${ev.apple.status}</td><td>${ev.apple.status === 6000 ? 'Success' : 'Error Apple ES'}</td></tr>` : ''}</tbody></table>`;
      const c = ev.config;
      if (c) {
        h += `<div class="section-t">Configuración</div><table class="kv"><tbody>
          ${c.vers !== undefined ? `<tr><td>version</td><td>${esc(c.vers)}</td><td>${esc((S.VERS_MEANING[String(c.vers)] || ['Versión de configuración'])[0])}</td></tr>` : ''}
          ${c.validity !== undefined ? `<tr><td>validity</td><td>${esc(c.validity)} s</td><td>${dur(+c.validity * 1000)}</td></tr>` : ''}
          ${c.token ? `<tr><td>token</td><td>${esc(mask(c.token))}</td><td>validez ${esc(c.tokenValidity ?? '?')} s</td></tr>` : ''}</tbody></table>`;
        for (const a of c.applications) {
          h += `<div class="section-t">${appChip(a.AppID)} ${esc(S.app(a.AppID).name)}</div><table class="kv"><tbody>${Object.entries(a.params).map(([k, v]) => {
            const m = S.STATUS_MAPS[k] && S.STATUS_MAPS[k][v];
            const shown = S.SENSITIVE.includes(k) ? mask(v) : v;
            return `<tr><td>${esc(k)}</td><td>${esc(shown)}${m ? ` <span class="b ${m[1]}">${m[0]}</span>` : ''}</td><td>${esc(S.RESPONSE_PARAMS[k] || '')}</td></tr>`;
          }).join('')}</tbody></table>`;
        }
        if (c.tree) h += `<div class="section-t">Árbol de characteristics</div><div class="tree">${treeHtml(c.tree)}</div>`;
      }
      if (ev.respBody) h += `<div class="section-t">Cuerpo</div><pre class="raw">${esc(maskText(pretty(ev.respBody)))}</pre>`;
      return h;
    }
    if (tab === 'eap') {
      return [['Dispositivo → ES', ev.eapReq], ['ES → Dispositivo', ev.eapResp]].filter((x) => x[1]).map(([t, d]) => eapHtml(t, d)).join('');
    }
    return `<pre class="raw">${esc(maskText(typeof ev.raw === 'string' ? ev.raw : JSON.stringify(ev.raw, null, 2)))}</pre>`;
  }

  function eapHtml(title, d) {
    if (d.error) return `<div class="section-t">${esc(title)}</div><div class="finding" style="--c:var(--err)">${esc(d.error)}</div>`;
    const bytes = d.raw.match(/../g) || [];
    const hdrLen = d.type === 23 || d.type === 50 ? 8 : 4;
    return `<div class="section-t">${esc(title)}</div>
      <div class="row" style="flex-wrap:wrap"><span class="b info">${esc(d.codeName)}</span>${d.typeName ? `<span class="b n">${esc(d.typeName)}</span>` : ''}${d.subtypeName ? `<span class="b ${/Reject|Synchronization|Client-Error/.test(d.subtypeName) ? 'err' : 'ok'}">${esc(d.subtypeName)}</span>` : ''}<span class="dim mono">id=${d.id} · len=${d.length}${d.lengthMismatch ? ' ⚠' : ''}</span></div>
      <div class="bytes">${bytes.slice(0, 160).map((b, i) => `<span class="${i < 4 ? 'h' : i < hdrLen ? 's' : 'a'}">${b}</span>`).join('')}${bytes.length > 160 ? '<span>…</span>' : ''}</div>
      ${d.identity ? `<table class="kv"><tbody><tr><td>Identity</td><td>${esc(maskText(d.identity))}</td><td></td></tr></tbody></table>` : ''}
      ${d.attrs.length ? `<table class="kv"><tbody>${d.attrs.map((a) => `<tr><td>${esc(a.name)}</td><td>${esc(a.text ? maskText(a.text) : (a.value != null ? a.value : (a.hex || '').slice(0, 64) + ((a.hex || '').length > 64 ? '…' : '')))}</td><td>${esc(attrNote(a))}</td></tr>`).join('')}</tbody></table>` : ''}`;
  }
  function attrNote(a) {
    return ({ 1: 'RAND — reto aleatorio del vector AKA', 2: 'AUTN — token de autenticación de red (SQN⊕AK‖AMF‖MAC)', 3: 'RES — respuesta calculada por la USIM', 4: 'AUTS — resincronización de SQN', 11: 'MAC — integridad del mensaje EAP', 12: a.text || '', 22: 'Código de error del cliente', 23: 'Nombre de red (AKA\')', 24: 'KDF (AKA\')', 130: 'Datos cifrados (pseudónimos / reauth id)', 135: 'Indicación de resultado' })[a.type] || '';
  }
  function treeHtml(n) {
    const parms = Object.entries(n.parms).map(([k, v]) => `<div class="p"><span class="k">${esc(k)}</span>=<span class="v">${esc(S.SENSITIVE.includes(k) ? mask(v) : v)}</span></div>`).join('');
    const kids = n.children.map((c) => `<div class="ct">▸ ${esc(c.type)}</div><div class="node">${treeHtml(c)}</div>`).join('');
    return parms + kids;
  }
  function pretty(s) {
    const t = String(s).trim();
    if (t.startsWith('{')) { try { return JSON.stringify(JSON.parse(t), null, 2); } catch { /* keep */ } }
    return t;
  }

  // ----- decoder -----
  const EXAMPLES = {
    url: 'GET /?terminal_id=356938035643809&terminal_vendor=GO&terminal_model=Pixel%209&terminal_sw_version=AP4A&app=ap2006&vers=1&entitlement_version=11.0&operation=ManageSubscription&operation_type=0&companion_terminal_id=359876543210987&companion_terminal_service=SharedNumber&token=a1b2c3d4e5f6 HTTP/1.1',
    xml: '<?xml version="1.0"?>\n<wap-provisioningdoc version="1.1">\n <characteristic type="VERS"><parm name="version" value="1"/><parm name="validity" value="172800"/></characteristic>\n <characteristic type="APPLICATION">\n  <parm name="AppID" value="ap2004"/>\n  <parm name="EntitlementStatus" value="0"/>\n  <parm name="AddrStatus" value="2"/>\n  <parm name="TC_Status" value="1"/>\n  <parm name="ProvStatus" value="1"/>\n  <parm name="ServiceFlow_URL" value="https://es.operador.es/vowifi/e911"/>\n </characteristic>\n</wap-provisioningdoc>',
    eap: 'AgcAGBcEAAAEBKGio6SlpqeoqaqrrK2u',
    apple: '{"message-id":4,"action-name":"transferPlan","device-id":"A1B2C3D4-0000-1111","status":6004}'
  };
  function renderDecoder(v) {
    v.innerHTML = `<div class="grid g-11">
      <div class="card"><h3>Entrada <span class="sub">URL · XML/JSON TS.43 · eap-relay-packet (Base64) · Apple ES · fragmento de log</span></h3>
        <textarea id="dec-in" spellcheck="false" placeholder="Pega aquí una petición, respuesta, paquete EAP o trozo de log…">${esc(st.decoderText)}</textarea>
        <div class="row mt" style="flex-wrap:wrap"><button class="btn primary" data-act="decode">⌬ Decodificar</button><span class="dim">Ejemplos:</span>
          <button class="btn sm ghost" data-ex="url">Petición ODSA</button><button class="btn sm ghost" data-ex="xml">VoWiFi XML</button>
          <button class="btn sm ghost" data-ex="eap">EAP Sync-Failure</button><button class="btn sm ghost" data-ex="apple">Apple ES</button></div></div>
      <div class="card" id="dec-out"><h3>Resultado</h3><div class="empty-mini">El análisis se ejecuta localmente en tu navegador</div></div></div>`;
    if (st.decoderText) decode();
  }
  function decode() {
    const raw = $('#dec-in').value.trim();
    st.decoderText = raw;
    const out = $('#dec-out');
    if (!raw) return;
    if (/^[A-Za-z0-9+/_-]{6,}={0,2}$/.test(raw) && !/^(GET|POST)/.test(raw)) {
      const d = P.decodeEap(raw);
      out.innerHTML = `<h3>Paquete EAP</h3>${eapHtml('Decodificado', d)}`;
      return;
    }
    let text = raw;
    if (/^(https?:\/\/|\/|\?)/.test(text)) text = 'GET ' + (text.startsWith('?') ? '/' + text : text);
    const multi = P.parse(text, 'pegado');
    if (multi.events.length > 1) {
      const res = A.analyze(multi.events);
      out.innerHTML = `<h3>${res.events.length} eventos reconocidos</h3>${res.events.slice(0, 100).map((e) => { const f = topFinding(e); return `<div class="issue" data-local="${e.id}"><span class="dot ${e.sev}" style="margin-top:5px"></span><div class="t"><b>${esc(reqLabel(e))}</b><small>${esc(respLabel(e))}${f && f.sev !== 'ok' ? ' — ' + esc(f.title) : ''}</small></div>${httpBadge(e.status)}</div>`; }).join('')}`;
      decode.local = new Map(res.events.map((e) => [e.id, e]));
      return;
    }
    const ev = multi.events[0] || P.finalize(P.parseTextRecord(text, 'pegado'));
    A.analyzeEvent(ev);
    out.innerHTML = `<h3>Análisis</h3>
      <div class="row" style="margin-bottom:12px">${httpBadge(ev.status)}<b>${esc(reqLabel(ev))}</b>${ev.apps.map(appChip).join(' ')}</div>
      ${eventDetail(ev, 'sum').replace(/<p><button[^]*?<\/p>/, '')}
      ${Object.keys(ev.query).length ? `<div class="section-t">Petición</div>${eventDetail(ev, 'req')}` : ''}
      ${ev.config || ev.status != null || ev.apple ? `<div class="section-t">Respuesta</div>${eventDetail(ev, 'resp')}` : ''}
      ${ev.eapReq || ev.eapResp ? eventDetail(ev, 'eap') : ''}`;
  }

  // ----- reference -----
  function renderReference(v) {
    const q = st.refQ.toLowerCase();
    const rows = (pairs) => pairs.filter((r) => !q || r.join(' ').toLowerCase().includes(q));
    const table = (title, head, data, fmtRow) => { const d = rows(data); return d.length ? `<div class="card mt"><h3>${title} <span class="sub">${d.length}</span></h3><table class="kv"><thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${d.map(fmtRow || ((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`)).join('')}</tbody></table></div>` : ''; };
    const statusRows = Object.entries(S.STATUS_MAPS).flatMap(([k, m]) => Object.entries(m).map(([val, [lbl, sev]]) => [k, val, lbl, sev]));
    v.innerHTML = `<input class="f" id="ref-q" placeholder="Filtrar referencia… (p.ej. AddrStatus, ap2009, AT_AUTS, 511)" value="${esc(st.refQ)}" style="width:100%;max-width:520px">
      ${table('Application IDs', ['AppID', 'Servicio', 'Especificación'], Object.entries(S.APPS).map(([k, a]) => [k, a.name, a.spec || '']), (r) => `<tr><td>${appChip(r[0])}</td><td>${esc(r[1])}</td><td>${esc(r[2])}</td></tr>`)}
      ${table('Operaciones ODSA', ['Operación', 'Descripción'], Object.entries(S.ODSA_OPERATIONS))}
      ${table('operation_type', ['Valor', 'Significado'], Object.entries(S.OPERATION_TYPE))}
      ${table('Parámetros de petición', ['Parámetro', 'Descripción'], Object.entries(S.REQUEST_PARAMS))}
      ${table('Parámetros de respuesta', ['Parámetro', 'Descripción'], Object.entries(S.RESPONSE_PARAMS))}
      ${table('Valores de estado', ['Parámetro', 'Valor', 'Significado'], statusRows, (r) => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td><span class="b ${r[3]}">${esc(r[2])}</span></td></tr>`)}
      ${table('VERS version especiales', ['Valor', 'Significado'], Object.entries(S.VERS_MEANING).map(([k, x]) => [k, x[0]]))}
      ${table('Códigos HTTP', ['Código', 'Significado'], Object.entries(S.HTTP).map(([k, x]) => [k, x[0]]))}
      ${table('EAP-AKA subtipos', ['Subtipo', 'Nombre'], Object.entries(S.EAP.subtypes))}
      ${table('EAP-AKA atributos', ['Tipo', 'Atributo'], Object.entries(S.EAP.attributes))}
      ${table('Apple ES — acciones', ['action-name', 'Descripción'], Object.entries(S.APPLE.actions))}
      <p class="dim mt">Referencias: GSMA TS.43 Service Entitlement Configuration · GSMA RCC.14 / RCC.07 · RFC 4187 (EAP-AKA) · RFC 5448 (EAP-AKA') · 3GPP TS 33.102 · Apple Entitlement Server (spec de operador; amplía <code>app/js/spec.js</code> con los códigos de tu versión).</p>`;
    const inp = $('#ref-q');
    inp.focus(); inp.setSelectionRange(inp.value.length, inp.value.length);
  }

  // ---------- export ----------
  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  function csv(events) {
    const q = (x) => `"${String(x ?? '').replace(/"/g, '""')}"`;
    const head = ['timestamp', 'device', 'imei', 'imsi', 'apps', 'operation', 'method', 'path', 'http_status', 'latency_ms', 'severity', 'findings', 'source'];
    return [head.join(',')].concat(events.map((e) => [e.ts ? new Date(e.ts).toISOString() : '', dev(e.device), mask(e.imei), mask(e.imsi), e.apps.join(' '), reqLabel(e), e.method, e.path, e.status, e.latencyMs, e.sev,
      e.findings.filter((f) => f.sev !== 'ok').map((f) => f.code).join(' '), e.src].map(q).join(','))).join('\n');
  }
  function exportReport() {
    const d = st.data;
    const rep = {
      generatedAt: new Date().toISOString(), generatedBy: 'ES Lens', piiMasked: st.mask, files: d.meta,
      summary: Object.assign({}, d.stats, { buckets: undefined, topFindings: d.stats.topFindings.map((f) => ({ code: f.code, title: f.title, sev: f.sev, count: f.count })) }),
      flows: d.flows.map((f) => ({ id: f.id, device: dev(f.device), imei: mask(f.imei), imsi: mask(f.imsi), vendor: f.vendor, model: f.model, apps: f.apps, start: f.start && new Date(f.start).toISOString(), durationMs: f.durationMs, outcome: f.outcome, stages: f.stages, rootCause: f.rootCause && { code: f.rootCause.code, title: f.rootCause.title, fix: f.rootCause.fix }, events: f.events.length }))
    };
    download(`eslens-report-${new Date().toISOString().slice(0, 19).replace(/:/g, '')}.json`, JSON.stringify(rep, null, 2), 'application/json');
    download(`eslens-events-${new Date().toISOString().slice(0, 19).replace(/:/g, '')}.csv`, csv(d.events), 'text/csv');
    toast('Informe JSON y CSV exportados' + (st.mask ? ' (PII enmascarada)' : ''));
  }

  // ---------- wiring ----------
  function go(view) { st.view = view; closeDrawer(); render(); $('.main').scrollTop = 0; }

  function bind() {
    $('#nav').addEventListener('click', (e) => { const a = e.target.closest('a[data-view]'); if (a) go(a.dataset.view); });
    for (const id of ['#file', '#file2']) $(id).addEventListener('change', (e) => { loadFiles(e.target.files); e.target.value = ''; });
    const demo = () => analyze([{ name: 'demo-es.log', text: window.ESDemo.generate() }]);
    $('#btn-demo').addEventListener('click', demo); $('#btn-demo2').addEventListener('click', demo);
    $('#btn-export').addEventListener('click', exportReport);
    $('#logout').addEventListener('click', async () => { await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }); location.href = '/login'; });
    const mk = $('#mask'); mk.checked = st.mask;
    mk.addEventListener('change', () => { st.mask = mk.checked; localStorage.setItem('eslens.mask', st.mask ? '1' : '0'); render(); if ($('#drawer').classList.contains('open') && drawerEv) showDrawer(); });

    let deb;
    $('#q').addEventListener('input', (e) => { clearTimeout(deb); deb = setTimeout(() => { st.q = e.target.value.trim(); st.evLimit = 300; if (st.data && !['flows', 'events'].includes(st.view) && st.q) st.view = 'events'; render(); }, 220); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeDrawer();
      if (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); $('#q').focus(); }
    });
    $('#scrim').addEventListener('click', closeDrawer);
    $('#toast').addEventListener('click', () => ($('#toast').hidden = true));
    $('#drawer-close').addEventListener('click', closeDrawer);
    $('#drawer-tabs').addEventListener('click', (e) => { const b = e.target.closest('[data-tab]'); if (b) { drawerTab = b.dataset.tab; showDrawer(); } });

    // drag & drop anywhere
    const drop = $('#drop');
    ['dragenter', 'dragover'].forEach((t) => document.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((t) => document.addEventListener(t, (e) => { e.preventDefault(); if (t === 'drop' || e.target === document.documentElement) drop.classList.remove('over'); }));
    document.addEventListener('drop', (e) => { if (e.dataTransfer && e.dataTransfer.files.length) loadFiles(e.dataTransfer.files); });

    // delegated clicks
    document.addEventListener('click', (e) => {
      const t = e.target;
      const evEl = t.closest('[data-ev]');
      if (evEl) { openEvent(evEl.dataset.ev); return; }
      const loc = t.closest('[data-local]');
      if (loc && decode.local) { drawerEv = decode.local.get(+loc.dataset.local); drawerTab = 'sum'; showDrawer(); return; }
      const fl = t.closest('[data-flow]');
      if (fl) { st.selFlow = +fl.dataset.flow; $$('.fcard').forEach((c) => c.classList.toggle('sel', c === fl)); renderFlowDetail(); return; }
      const gf = t.closest('[data-goflow]');
      if (gf) { st.selFlow = +gf.dataset.goflow; st.fFlow = { out: 'all', fam: 'all' }; st.q = ''; $('#q').value = ''; go('flows'); setTimeout(() => { const c = $(`.fcard[data-flow="${st.selFlow}"]`); c && c.scrollIntoView({ block: 'center' }); }, 50); return; }
      const sg = t.closest('.seg button');
      if (sg) {
        const k = sg.parentElement.dataset.seg, val = sg.dataset.v;
        if (k === 'out') st.fFlow.out = val; else if (k === 'ffam') st.fFlow.fam = val; else st.fEv[k] = val;
        st.evLimit = 300; render(); return;
      }
      const g = t.closest('[data-go]'); if (g) { go(g.dataset.go); return; }
      const dg = t.closest('[data-diag]');
      if (dg) { go('diagnostics'); setTimeout(() => { const el = document.getElementById('diag-' + dg.dataset.diag); if (el) { el.scrollIntoView({ block: 'center', behavior: 'smooth' }); el.animate([{ boxShadow: '0 0 0 3px #7c5cff' }, { boxShadow: '0 0 0 0 transparent' }], { duration: 1500 }); } }, 60); return; }
      const sr = t.closest('[data-search]'); if (sr) { st.q = sr.dataset.search; $('#q').value = st.q; go('events'); return; }
      const fd = t.closest('[data-filter-dev]'); if (fd) { st.q = fd.dataset.filterDev.split(':').pop(); $('#q').value = st.q; go('events'); return; }
      const act = t.closest('[data-act]');
      if (act) {
        const a = act.dataset.act;
        if (a === 'more') { st.evLimit += 500; render(); }
        else if (a === 'csv') download('eslens-events-filtrados.csv', csv(filteredEvents()), 'text/csv');
        else if (a === 'decode') decode();
        return;
      }
      const ex = t.closest('[data-ex]'); if (ex) { $('#dec-in').value = EXAMPLES[ex.dataset.ex]; decode(); }
    });
    document.addEventListener('input', (e) => {
      if (e.target.id === 'ref-q') { st.refQ = e.target.value; clearTimeout(bind.rq); bind.rq = setTimeout(render, 200); }
    });

    // tooltips
    const tip = $('#tip');
    document.addEventListener('mousemove', (e) => {
      const el = e.target.closest && e.target.closest('[data-tip]');
      if (!el) { tip.hidden = true; return; }
      const txt = el.getAttribute('data-tip');
      if (el.dataset.html) tip.innerHTML = txt; else tip.textContent = txt;
      tip.hidden = false;
      const x = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8);
      tip.style.left = x + 'px'; tip.style.top = (e.clientY + 14) + 'px';
    });
  }

  async function init() {
    try {
      const r = await fetch('/api/me', { credentials: 'same-origin' });
      if (r.status === 401) { location.href = '/login'; return; }
      const { user } = await r.json();
      $('#me').textContent = user; $('#avatar').textContent = (user || '?')[0];
    } catch { /* offline/static preview */ }
    bind();
    render();
  }
  init();
})();
