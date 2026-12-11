/* ES Lens — UI. Data lives in the db worker (js/worker.js); the page only asks for what it renders. */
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
  const PAGE = 300;

  const st = {
    summary: null, view: 'dashboard', q: '', mask: localStorage.getItem('eslens.mask') !== '0',
    selFlow: null, evLimit: PAGE, busy: false, gen: 0,
    fEv: { fam: 'all', res: 'all', sev: 'all' }, fFlow: { out: 'all', fam: 'all' }, refQ: '', decoderText: ''
  };
  const hasData = () => !!(st.summary && st.summary.events);
  // Measured ~420 B per compact event and ~120 B per flow in the db worker (Chromium).
  const memEstimate = (s) => (s ? s.events * 420 + s.flows * 120 : 0);
  const MEM_WARN = 2.5e9;

  // ---------- db worker RPC ----------
  const db = new Worker('js/worker.js');
  const pending = new Map();
  let rpcSeq = 0;
  function ask(type, args) {
    return new Promise((resolve, reject) => {
      const id = ++rpcSeq;
      pending.set(id, { resolve, reject });
      db.postMessage(Object.assign({}, args || {}, { _rid: id, type }));
    });
  }
  db.onmessage = (e) => {
    const d = e.data;
    if (d.type === 'progress') { showProgress(d); return; }
    const p = pending.get(d._rid);
    if (!p) return;
    pending.delete(d._rid);
    if (d.error) p.reject(new Error(d.error)); else p.resolve(d.result);
  };
  db.onerror = (e) => toast('Error en el motor de análisis: ' + (e.message || 'desconocido'), true);

  // ---------- formatting & masking ----------
  const mask = (v) => A.mask(v, st.mask);
  function maskText(t) {
    if (!st.mask || !t) return t || '';
    return String(t)
      .replace(/(name="(?:token|TemporaryToken|ProfileActivationCode|MSISDN|ProfileIccid)"\s+value=")([^"]+)/gi, (_, a, b) => a + mask(b))
      .replace(/(["']?(?:token|temporary_token|notif_token|device-id|unique-id|phone-number|eid|imsi|imei|iccid|msisdn)["']?\s*[:=]\s*["']?)([A-Za-z0-9+/_.\-]{6,})/gi, (_, a, b) => a + mask(b))
      .replace(/\+\d{9,15}\b/g, (m) => mask(m))
      .replace(/\b\d{14,32}\b/g, (m) => mask(m));
  }
  const dev = (k) => { if (!k) return '—'; const i = k.indexOf(':'); return i < 0 ? k : `${k.slice(0, i)}:${mask(k.slice(i + 1))}`; };
  const bytes = (n) => n >= 1e9 ? (n / 1e9).toFixed(2) + ' GB' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n >= 1e3 ? Math.round(n / 1e3) + ' KB' : n + ' B';
  const appChip = (a) => `<span class="app" style="--c:${esc(S.app(a).color)}" title="${esc(S.app(a).name)}">${esc(a)}</span>`;
  const sevBadge = (s) => `<span class="b ${s}">${SEV_NAME[s]}</span>`;
  const httpBadge = (s) => s == null ? '<span class="b n">—</span>' : `<span class="b ${s < 300 ? 'ok' : s < 400 ? 'info' : s === 429 ? 'warn' : 'err'}" title="${esc((S.HTTP[s] || [''])[0])}">${s}</span>`;
  const time = (t, full) => t ? new Date(t).toLocaleString([], full ? undefined : { hour: '2-digit', minute: '2-digit', second: '2-digit', day: '2-digit', month: '2-digit' }) : '—';
  const dur = (ms) => ms == null ? '—' : ms < 1000 ? ms + ' ms' : ms < 60000 ? (ms / 1000).toFixed(1) + ' s' : Math.round(ms / 60000) + ' min';
  const topFinding = (ev) => ev.findings.slice().sort((a, b) => A.SEV_RANK[b.sev] - A.SEV_RANK[a.sev])[0];

  function toast(msg, isError) {
    const t = $('#toast');
    t.textContent = msg; t.hidden = false;
    t.classList.toggle('error', !!isError);
    t.title = isError ? 'Clic para cerrar' : '';
    clearTimeout(toast.h);
    if (!isError) toast.h = setTimeout(() => (t.hidden = true), 3500);
  }

  // ---------- loading ----------
  async function loadFiles(fileList) {
    const list = [...fileList];
    if (!list.length) return;
    if (st.busy) { toast('Espera a que termine la carga en curso'); return; }
    st.busy = true;
    updateChrome();
    showProgress({ phase: 'parse', bytesDone: 0, bytesTotal: list.reduce((n, f) => n + f.size, 0), filesDone: 0, filesTotal: list.length, events: 0, ms: 0, current: [] });
    try {
      const r = await ask('add', { files: list });
      setSummary(r.summary);
      if (r.cancelled) { toast('Carga cancelada'); return; }
      const added = r.added.reduce((n, a) => n + a.events, 0);
      const empty = r.added.filter((a) => !a.events);
      const notes = [];
      if (r.skipped.length) notes.push(`${r.skipped.length} ya cargado(s): ${r.skipped.join(', ')}`);
      if (r.errors.length) notes.push('Errores: ' + r.errors.map((x) => `${x.name} (${x.error})`).join('; '));
      if (empty.length) notes.push(`Sin peticiones/respuestas de Entitlement Server reconocibles: ${empty.map((x) => `${x.name} (${x.lines} líneas)`).join(', ')}. Prueba el Decodificador con unas líneas o envía un fragmento anonimizado para adaptar el parser.`);
      if (memEstimate(r.summary) > MEM_WARN) notes.push(`Memoria estimada ~${bytes(memEstimate(r.summary))}: te acercas al límite del navegador (~4 GB). Quita ficheros que no necesites desde 🗂`);
      const head = `+${fmt(added)} eventos de ${r.added.length} fichero(s) en ${dur(r.ms)}`;
      toast(notes.length ? `${head}. ${notes.join(' · ')}` : head, notes.length > 0 && (r.errors.length > 0 || empty.length > 0 || !added || memEstimate(r.summary) > MEM_WARN));
    } catch (err) {
      toast('Error cargando: ' + err.message, true);
    } finally {
      st.busy = false;
      $('#progress').hidden = true;
      updateChrome();
    }
  }

  function showProgress(d) {
    const box = $('#progress');
    box.hidden = false;
    if (d.phase === 'analyze') {
      $('#pg-title').textContent = 'Correlacionando dispositivos y flujos…';
      $('#pg-bar').style.width = '100%';
      $('#pg-bar').classList.add('indet');
      $('#pg-detail').textContent = `${fmt(d.events)} eventos`;
      $('#pg-cancel').hidden = true;
      return;
    }
    const pctDone = d.bytesTotal ? Math.min(100, (d.bytesDone / d.bytesTotal) * 100) : 0;
    const speed = d.ms ? d.bytesDone / (d.ms / 1000) : 0;
    const eta = speed ? (d.bytesTotal - d.bytesDone) / speed : 0;
    $('#pg-title').textContent = `Procesando ${d.filesDone}/${d.filesTotal} fichero(s) · ${pctDone.toFixed(0)}%`;
    $('#pg-bar').classList.remove('indet');
    $('#pg-bar').style.width = pctDone + '%';
    $('#pg-detail').textContent = `${bytes(d.bytesDone)} / ${bytes(d.bytesTotal)} · ${speed ? bytes(speed) + '/s' : '…'} · ${fmt(d.events)} eventos${eta > 2 ? ` · ~${dur(Math.round(eta * 1000))} restantes` : ''}`;
    $('#pg-current').textContent = d.current && d.current.length ? d.current.join(', ') : '';
    $('#pg-cancel').hidden = false;
  }

  function setSummary(s) {
    st.summary = s;
    st.evLimit = PAGE;
    st.selFlow = null;
    closeDrawer();
    if (!hasData() && ['dashboard', 'flows', 'events', 'diagnostics'].includes(st.view)) st.view = 'dashboard';
    if (hasData() && ['decoder', 'reference'].includes(st.view)) st.view = 'dashboard';
    updateChrome();
    render();
  }

  function updateChrome() {
    const s = st.summary;
    const files = s ? s.files.filter((f) => f.status === 'ready' || f.status === 'error') : [];
    const chip = $('#files-chip');
    chip.hidden = !files.length;
    chip.textContent = `🗂 ${files.length} fichero(s) · ${bytes(files.reduce((n, f) => n + f.size, 0))}`;
    $('#btn-export').disabled = !hasData() || st.busy;
    $('#nb-flows').textContent = hasData() ? fmt(s.flows) : '';
    $('#nb-events').textContent = hasData() ? fmt(s.events) : '';
    const nErr = hasData() ? s.stats.topFindings.filter((f) => A.SEV_RANK[f.sev] >= 3).length : 0;
    $('#nb-diag').textContent = nErr || '';
  }

  // ---------- views ----------
  function seg(name, opts, cur) {
    return `<div class="seg" data-seg="${name}">${opts.map(([v, l]) => `<button data-v="${v}" class="${v === cur ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  }
  const famOpts = [['all', 'Todas'], ['esim', 'eSIM'], ['voice', 'Voz/SMS'], ['rcs', 'RCS'], ['apple', 'Apple'], ['other', 'Otros']];

  function render() {
    const gen = ++st.gen;
    $('#title').textContent = TITLES[st.view];
    $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === st.view));
    const v = $('#view');
    if (!hasData() && !['decoder', 'reference'].includes(st.view)) { $('#empty').hidden = false; v.hidden = true; return; }
    $('#empty').hidden = true; v.hidden = false;
    v.style.animation = 'none'; void v.offsetWidth; v.style.animation = '';
    const fn = { dashboard: renderDashboard, flows: renderFlows, events: renderEvents, diagnostics: renderDiagnostics, decoder: renderDecoder, reference: renderReference }[st.view];
    Promise.resolve(fn(v, gen)).catch((err) => { if (gen === st.gen) toast('Error: ' + err.message, true); console.error(err); });
  }
  const stale = (gen) => gen !== st.gen;
  const loading = (v) => { v.innerHTML = '<div class="empty-mini"><div class="ring sm"></div>Consultando…</div>'; };

  function renderDashboard(v) {
    const s = st.summary.stats;
    const fam = Object.entries(s.byFamily).sort((a, b) => b[1].total - a[1].total);
    const apps = Object.entries(s.byApp).sort((a, b) => b[1] - a[1]);
    const statuses = Object.entries(s.byStatus).sort((a, b) => a[0].localeCompare(b[0]));
    const ops = Object.entries(s.byOp).sort((a, b) => b[1].total - a[1].total).slice(0, 8);
    const range = s.t0 ? `${time(s.t0, true)} → ${time(s.t1, true)}` : '';
    const ft = s.funnel.total;

    v.innerHTML = `
      <div class="grid g-kpi">
        <div class="card kpi" style="--glow:#7c5cff44"><div class="l">Eventos</div><div class="v" data-count="${s.total}">0</div><div class="s">${esc(range)}</div></div>
        <div class="card kpi" style="--glow:#36e2b433"><div class="l">Tasa de éxito</div><div class="v ${s.successRate >= .95 ? 'ok' : s.successRate >= .85 ? 'warn' : 'err'}">${(s.successRate * 100).toFixed(1)}%</div><div class="s">${fmt(s.total - s.ok)} con error</div>${C.gauge(s.successRate)}</div>
        <div class="card kpi" style="--glow:#00d4ff33"><div class="l">Dispositivos</div><div class="v" data-count="${s.devices}">0</div><div class="s">${fmt(s.flows)} flujos</div></div>
        <div class="card kpi" style="--glow:#ff5d7a33"><div class="l">Flujos</div><div class="v"><span class="ok">${fmt(s.outcomes.success)}</span><span class="dim"> / </span><span class="err">${fmt(s.outcomes.failed)}</span></div><div class="s">completados / fallidos · ${fmt(s.outcomes.pending)} pendientes</div></div>
        <div class="card kpi" style="--glow:#ffc35c33"><div class="l">Latencia p95</div><div class="v">${s.p95 != null ? fmt(s.p95) + '<small class="mut" style="font-size:14px"> ms</small>' : '—'}</div><div class="s">p50 ${s.p50 ?? '—'} ms · p99 ${s.p99 ?? '—'} ms</div></div>
        <div class="card kpi" style="--glow:#b18cff33"><div class="l">EAP-AKA</div><div class="v" data-count="${s.eap.challenges}">0</div><div class="s">challenges · <span class="err">${fmt(s.eap.syncFail)} sync-fail</span> · <span class="crit">${fmt(s.eap.reject)} reject</span></div></div>
      </div>

      <div class="card mt"><h3>Actividad en el tiempo <span class="sub"><span class="legend" style="margin:0;display:inline-flex"><span><i style="--c:linear-gradient(#00d4ff,#7c5cff)"></i>OK</span><span><i style="--c:#ff5d7a"></i>Error</span></span></span></h3>${C.timeline(s.buckets)}</div>

      <div class="grid g-3 mt">
        <div class="card"><h3>Servicios</h3><div class="donut-wrap">${C.donut(fam.map(([k, x]) => ({ label: S.FAMILIES[k].name, value: x.total, color: S.FAMILIES[k].color })), { center: fmt(s.total), sub: 'eventos' })}
          <div class="legend">${fam.map(([k, x]) => `<span><i style="--c:${S.FAMILIES[k].color}"></i>${esc(S.FAMILIES[k].name)} <b>${fmt(x.total)}</b> <small class="${x.ok / x.total >= .95 ? 'ok' : 'err'}">${((x.ok / x.total) * 100).toFixed(0)}%</small></span>`).join('')}</div></div></div>
        <div class="card"><h3>Códigos HTTP</h3>${C.vbars(statuses.map(([k, n]) => ({ label: k, value: n, color: k === '—' ? '#5d6590' : +k < 300 ? '#36e2b4' : +k < 400 ? '#5ca8ff' : +k === 429 ? '#ffc35c' : '#ff5d7a', tip: `${k}: ${n} · ${(S.HTTP[k] || ['Sin código'])[0]}` })))}</div>
        <div class="card"><h3>Latencia</h3>${C.vbars(s.histo.map((h, i) => ({ label: '<' + (h.lim === Infinity || h.lim === null ? '∞' : h.lim >= 1000 ? h.lim / 1000 + 's' : h.lim), value: h.n, color: i < 4 ? '#00d4ff' : i < 6 ? '#ffc35c' : '#ff5d7a' })))}</div>
      </div>

      <div class="grid g-2 mt">
        <div class="card"><h3>Embudo eSIM (ODSA) <span class="sub">${fmt(ft)} flujos eSIM</span></h3>
          <div class="funnel">${s.funnel.steps.map(([l, n]) => `<div class="st"><b>${fmt(n)}</b><small>${l}</small><div class="pc">${ft ? Math.round((n / ft) * 100) : 0}%</div></div>`).join('')}</div>
          <h3 class="mt">Operaciones</h3>
          ${ops.length ? C.hbars(ops.map(([op, x]) => ({ label: op, value: x.total, right: `${fmt(x.total)} · ${Math.round((x.ok / x.total) * 100)}% OK`, color: x.ok / x.total >= .95 ? undefined : 'linear-gradient(90deg,#ff5d7a,#ffc35c)' }))) : '<div class="empty-mini">Sin operaciones ODSA / Apple</div>'}
        </div>
        <div class="card"><h3>Top problemas <span class="sub"><a class="mut" data-go="diagnostics" style="cursor:pointer">ver todo →</a></span></h3>
          ${s.topFindings.slice(0, 8).map((f) => `<div class="issue" data-diag="${esc(f.code)}"><span class="dot ${f.sev}" style="margin-top:5px"></span><div class="t"><b>${esc(f.title)}</b><small>${esc(f.code)}</small></div><span class="n ${f.sev}">${fmt(f.count)}</span></div>`).join('') || '<div class="empty-mini">✔ Sin problemas detectados</div>'}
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
  async function renderFlows(v, gen) {
    loading(v);
    const r = await ask('flows', { out: st.fFlow.out, fam: st.fFlow.fam, q: st.q, limit: 400 });
    if (stale(gen)) return;
    if (!st.selFlow || !r.cards.some((f) => f.id === st.selFlow)) st.selFlow = r.cards[0] && r.cards[0].id;
    v.innerHTML = `
      <div class="filters">${seg('out', [['all', 'Todos'], ['failed', '✖ Fallidos'], ['pending', '◷ Pendientes'], ['success', '✔ OK']], st.fFlow.out)}
        ${seg('ffam', famOpts, st.fFlow.fam)}<span class="chip">${fmt(r.total)} flujos${r.total > r.cards.length ? ` · mostrando ${r.cards.length}` : ''}</span></div>
      <div class="flows">
        <div class="flow-list">${r.cards.map(flowCard).join('') || '<div class="empty-mini">Sin flujos</div>'}</div>
        <div class="flow-detail card" id="flow-detail"></div>
      </div>`;
    renderFlowDetail(gen);
  }

  function flowCard(f) {
    const [lbl, cls] = OUTCOME[f.outcome];
    return `<div class="fcard ${f.id === st.selFlow ? 'sel' : ''}" data-flow="${f.id}" style="--c:${SEV_COLOR[cls]}">
      <div class="h"><b>${esc(f.model || f.vendor || 'Dispositivo')}</b><span class="b ${cls}" style="margin-left:auto">${lbl}</span></div>
      <div class="mono dim" style="font-size:11.5px">${esc(dev(f.device))} · ${fmt(f.n)} ev · ${dur(f.durationMs)} · ${esc(time(f.start))}</div>
      <div class="apps">${f.apps.map(appChip).join('')}</div>
      ${f.why ? `<div class="why">⚠ ${esc(f.why)}</div>` : ''}</div>`;
  }

  async function renderFlowDetail(gen) {
    const box = $('#flow-detail');
    if (!box) return;
    if (!st.selFlow) { box.innerHTML = '<div class="empty-mini">Selecciona un flujo</div>'; return; }
    box.innerHTML = '<div class="empty-mini">Cargando…</div>';
    const f = await ask('flow', { id: st.selFlow });
    if (gen !== undefined && stale(gen)) return;
    if (!f || !$('#flow-detail')) return;
    const [lbl, cls] = OUTCOME[f.outcome];
    const steps = f.family === 'esim' || f.family === 'apple'
      ? [['auth', 'Autenticación'], ['eligibility', 'Elegibilidad'], ['subscription', 'Suscripción'], ['download', 'Descarga']]
      : [['auth', 'Autenticación'], ['config', 'Configuración']];
    const icon = { ok: '✓', fail: '✕', run: '…', idle: '·' };
    const rc = f.rootCause;
    const ids = [['IMEI', f.imei], ['IMSI', f.imsi], ['PLMN', f.plmn], ['Fabricante', f.vendor], ['Modelo', f.model], ['Inicio', time(f.start, true)], ['Duración', dur(f.durationMs)]].filter((x) => x[1]);
    $('#flow-detail').innerHTML = `
      <div class="row" style="flex-wrap:wrap"><h2 style="margin:0;font-size:18px">${esc(f.model || f.vendor || 'Dispositivo')}</h2><span class="b ${cls}">${lbl}</span>${f.apps.map(appChip).join(' ')}
        <button class="btn sm ghost" style="margin-left:auto" data-filter-dev="${esc(f.device)}">Ver eventos</button></div>
      <div class="ids">${ids.map(([k, x]) => `<div><small>${k}</small><span class="mono">${esc(['IMEI', 'IMSI'].includes(k) ? mask(x) : x)}</span></div>`).join('')}</div>
      <div class="section-t">Progreso del flujo</div>
      <div class="stepper">${steps.map(([k, l], i) => `${i ? `<div class="step-line ${f.stages[steps[i - 1][0]] === 'ok' ? 'ok' : ''}"></div>` : ''}<div class="step ${f.stages[k]}"><div class="c">${icon[f.stages[k]]}</div>${l}</div>`).join('')}</div>
      ${f.outcome === 'failed' && rc ? `<div class="rootcause"><h4 class="err">Causa raíz: ${esc(rc.title)}</h4><div class="mut">${esc(maskText(rc.detail || ''))}</div>${rc.fix ? `<div class="fix">${esc(maskText(rc.fix))}</div>` : ''}${rc.spec ? `<div class="dim mono" style="margin-top:6px;font-size:11px">${esc(rc.spec)}</div>` : ''}</div>`
        : f.outcome === 'pending' ? `<div class="rootcause pending"><h4 class="warn">Flujo pendiente de acción del usuario o del operador</h4><div class="mut">${esc(f.pendingWhy || 'Paso intermedio sin completar')}</div></div>`
          : `<div class="rootcause ok"><h4 class="ok">Flujo completado correctamente</h4><div class="mut">${fmt(f.n)} intercambios con el Entitlement Server en ${dur(f.durationMs)}</div></div>`}
      ${f.findings.length ? `<div class="section-t">Hallazgos del flujo</div>${f.findings.map(findingHtml).join('')}` : ''}
      <div class="section-t">Diagrama de secuencia <span class="dim" style="text-transform:none;letter-spacing:0">· clic en un mensaje para ver el detalle</span></div>
      ${seqDiagram(f)}`;
  }

  function seqDiagram(f) {
    const evs = f.events;
    const W = 900, xD = 110, xE = 470, xB = 800, rowH = 58, top = 56;
    const H = top + evs.length * rowH + 20;
    const showBackend = evs.some((e) => e.eap || e.sd || e.st >= 500);
    let s = `<svg class="seq" viewBox="0 0 ${W} ${H}" width="100%" style="min-width:640px">
      <defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke"/></marker></defs>`;
    const lane = (x, t, sub) => `<rect x="${x - 80}" y="6" width="160" height="38" rx="10" fill="#151b40" stroke="#2d3466"/><text x="${x}" y="23" text-anchor="middle" style="fill:#e8ecff;font-weight:700;font-size:12.5px">${t}</text><text x="${x}" y="37" text-anchor="middle" style="font-size:10px">${sub}</text><line x1="${x}" x2="${x}" y1="44" y2="${H}" stroke="#2d3466" stroke-dasharray="4 5"/>`;
    s += lane(xD, f.vendor === 'Apple' ? 'Dispositivo Apple' : 'Dispositivo', esc(f.model || 'UE'));
    s += lane(xE, 'Entitlement Server', f.family === 'apple' ? 'Apple ES API' : 'TS.43');
    if (showBackend) s += lane(xB, 'Core / Backend', 'HSS·UDM · BSS · SM-DP+');
    const side = (y, color, label) => `<path d="M${xE} ${y + 6} L${xB - 4} ${y + 6}" stroke="${color}" stroke-dasharray="3 3" marker-end="url(#ar)"/><text x="${(xE + xB) / 2}" y="${y + 2}" text-anchor="middle" class="sub"${color === '#ff5d7a' ? ' style="fill:#ff8aa0"' : ''}>${label}</text>`;
    evs.forEach((ev, i) => {
      const y = top + i * rowH + 14;
      const cResp = SEV_COLOR[ev.sev] || '#8b93b8';
      s += `<g class="msg" data-ev="${ev.id}">
        <rect class="hl" x="0" y="${y - 14}" width="${W}" height="${rowH - 4}" fill="#7c5cff12" opacity="0" rx="8"/>
        <text x="4" y="${y + 4}" class="sub">${esc(ev.ts ? new Date(ev.ts).toLocaleTimeString() : '')}</text>
        <line x1="${xD}" x2="${xE - 4}" y1="${y}" y2="${y}" stroke="#7c9cff" stroke-width="1.6" marker-end="url(#ar)"/>
        <text x="${(xD + xE) / 2}" y="${y - 5}" text-anchor="middle" class="lbl">${esc(ev.rl)}</text>
        <text x="${(xD + xE) / 2}" y="${y + 12}" text-anchor="middle" class="sub">${esc(maskText(ev.rs))}</text>`;
      if (showBackend && ev.ch) s += side(y, '#5d6590', 'MAR / vector AKA');
      if (showBackend && ev.sd) s += side(y, '#5d6590', 'ES2+ DownloadOrder');
      if (showBackend && ev.st >= 500) s += side(y, '#ff5d7a', 'backend ✕');
      s += `<line x1="${xE}" x2="${xD + 4}" y1="${y + 22}" y2="${y + 22}" stroke="${cResp}" stroke-width="1.6" stroke-dasharray="${ev.st == null ? '4 4' : ''}" marker-end="url(#ar)"/>
        <text x="${(xD + xE) / 2}" y="${y + 36}" text-anchor="middle" class="lbl" style="fill:${cResp}">${esc(ev.pl)}</text>
        ${ev.lat != null ? `<text x="${xE + 10}" y="${y + 26}" class="sub">${ev.lat} ms</text>` : ''}</g>`;
    });
    if (f.n > evs.length) s += `<text x="${W / 2}" y="${H - 4}" text-anchor="middle">… ${fmt(f.n - evs.length)} eventos más (ver explorador)</text>`;
    return s + '</svg>';
  }

  // ----- events -----
  async function renderEvents(v, gen) {
    loading(v);
    const r = await ask('events', { f: st.fEv, q: st.q, limit: st.evLimit });
    if (stale(gen)) return;
    v.innerHTML = `
      <div class="filters">${seg('fam', famOpts, st.fEv.fam)}${seg('res', [['all', 'Todos'], ['ok', '✔ OK'], ['err', '✖ Error']], st.fEv.res)}
        ${seg('sev', [['all', 'Cualquier sev.'], ['warn', '≥ Aviso'], ['err', '≥ Error'], ['crit', 'Crítico']], st.fEv.sev)}
        <span class="chip">${fmt(r.total)} eventos</span><button class="btn sm ghost" data-act="csv">⇩ CSV filtrado</button></div>
      <div class="tbl-wrap"><table><thead><tr><th></th><th>Hora</th><th>Dispositivo</th><th>Servicio</th><th>Operación</th><th>HTTP</th><th>Latencia</th><th>Hallazgo principal</th></tr></thead>
      <tbody>${r.rows.map(evRow).join('')}</tbody></table>
      ${r.total > r.rows.length ? `<button class="btn more" data-act="more">Mostrar más (${fmt(r.total - r.rows.length)} restantes)</button>` : ''}
      ${!r.total ? '<div class="empty-mini">Ningún evento coincide con los filtros</div>' : ''}</div>`;
  }
  function evRow(e) {
    return `<tr data-ev="${e.id}"><td><span class="dot ${e.sev}"></span></td><td class="mono dim">${esc(time(e.ts))}</td>
      <td class="mono trunc" style="max-width:190px">${esc(dev(e.dev))}</td><td>${e.apps.slice(0, 3).map(appChip).join(' ')}</td>
      <td class="trunc" style="max-width:240px">${esc(e.rl)}</td><td>${httpBadge(e.st)}</td>
      <td class="mono ${e.lat > 3000 ? 'warn' : 'dim'}">${e.lat != null ? e.lat + ' ms' : '—'}</td>
      <td class="trunc ${e.top ? e.top.sev : ''}">${e.top ? esc(e.top.title) : '<span class="dim">—</span>'}</td></tr>`;
  }

  // ----- diagnostics -----
  async function renderDiagnostics(v, gen) {
    loading(v);
    const { groups } = await ask('diagnostics');
    if (stale(gen)) return;
    const bySev = (sev) => groups.filter((g) => g.sev === sev);
    v.innerHTML = `
      <div class="grid g-3">
        ${['crit', 'err', 'warn'].map((sev) => { const l = bySev(sev); return `<div class="card kpi" style="--glow:${SEV_COLOR[sev]}33"><div class="l">${SEV_NAME[sev]}</div><div class="v ${sev}" data-count="${l.reduce((a, f) => a + f.count, 0)}">0</div><div class="s">${l.length} tipo(s) distinto(s)</div></div>`; }).join('')}
      </div>
      ${['crit', 'err', 'warn'].filter((sev) => bySev(sev).length).map((sev) => `<div class="section-t">${SEV_NAME[sev]}</div>${bySev(sev).map((g) => `
        <div class="finding" id="diag-${esc(g.code)}" style="--c:${SEV_COLOR[sev]}">
          <span class="ref">${esc(g.ex.spec || '')}</span><h5><span class="dot ${sev}"></span>${esc(g.title)} <span class="b n">${fmt(g.count)}×</span><span class="b n">${g.capped ? '≥' : ''}${fmt(g.devices)} disp.</span></h5>
          ${g.ex.detail ? `<p>${esc(maskText(g.ex.detail))}</p>` : ''}${g.ex.fix ? `<p class="fix">${esc(maskText(g.ex.fix))}</p>` : ''}
          <div class="row" style="flex-wrap:wrap;margin-top:8px">${g.samples.map((x) => `<button class="btn sm ghost" data-ev="${x.id}">${esc(time(x.ts))} · ${esc(dev(x.dev)).slice(0, 22)}</button>`).join('')}
          ${g.count > g.samples.length ? `<button class="btn sm" data-search="${esc(g.code)}">+${fmt(g.count - g.samples.length)} en explorador →</button>` : ''}</div></div>`).join('')}`).join('') || '<div class="card mt"><div class="empty-mini">✔ No se han detectado problemas</div></div>'}`;
    countUp(v);
  }

  // ----- drawer -----
  let drawerEv = null, drawerTab = 'sum';
  async function openEvent(id) {
    try {
      const ev = await ask('event', { id: +id });
      if (!ev) { toast('Evento no disponible (¿fichero eliminado?)'); return; }
      drawerEv = ev; drawerTab = 'sum';
      showDrawer();
    } catch (err) {
      toast('No se pudo leer el evento del fichero original: ' + err.message, true);
    }
  }
  function showDrawer() {
    const ev = drawerEv;
    $('#drawer-title').innerHTML = `<div class="row">${httpBadge(ev.status)}<b>${esc(A.reqLabel(ev))}</b>${sevBadge(ev.sev)}</div>
      <div class="mono dim" style="font-size:11.5px;margin-top:4px">${esc(time(ev.ts, true))} · ${esc(dev(ev.device))}${ev.requestId ? ' · rid ' + esc(ev.requestId) : ''} · ${esc(ev.src)}</div>`;
    const tabs = [['sum', 'Resumen'], ['req', 'Petición'], ['resp', 'Respuesta'], ...(ev.eapReq || ev.eapResp ? [['eap', 'EAP-AKA']] : []), ['raw', 'Log original']];
    $('#drawer-tabs').hidden = false;
    $('#drawer-tabs').innerHTML = tabs.map(([k, l]) => `<button data-tab="${k}" class="${k === drawerTab ? 'on' : ''}">${l}</button>`).join('');
    $('#drawer-body').innerHTML = eventDetail(ev, drawerTab);
    openDrawer();
  }
  function openDrawer() { $('#drawer').classList.add('open'); $('#scrim').classList.add('open'); $('#drawer').setAttribute('aria-hidden', 'false'); }
  function closeDrawer() { $('#drawer').classList.remove('open'); $('#scrim').classList.remove('open'); $('#drawer').setAttribute('aria-hidden', 'true'); }

  function findingHtml(f) {
    return `<div class="finding" style="--c:${SEV_COLOR[f.sev]}"><span class="ref">${esc(f.spec || '')}</span><h5><span class="dot ${f.sev}"></span>${esc(f.title)}</h5>
      ${f.detail ? `<p>${esc(maskText(f.detail))}</p>` : ''}${f.fix ? `<p class="fix">${esc(maskText(f.fix))}</p>` : ''}
      ${f.eventId != null ? `<p><a class="info" style="cursor:pointer" data-ev="${f.eventId}">→ ver evento</a></p>` : ''}</div>`;
  }

  function paramValue(k, v) {
    return [].concat(v).map((x) => {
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
      return `${ordered.map(findingHtml).join('') || '<div class="empty-mini">Sin hallazgos para este evento</div>'}
        <div class="section-t">Contexto</div><table class="kv"><tbody>
        ${[['Servicio', ev.apps.map((a) => `${appChip(a)} ${esc(S.app(a).name)}`).join('<br>') || '—', 1], ['Tipo', ev.kind], ['Operación', A.reqLabel(ev)], ['HTTP', ev.status != null ? `${ev.status} ${(S.HTTP[ev.status] || [''])[0]}` : '—'], ['Latencia', ev.latencyMs != null ? ev.latencyMs + ' ms' : '—'],
          ['Cliente', ev.clientIp || '—'], ['User-Agent', ev.ua || '—'], ['IMEI', mask(ev.imei) || '—'], ['IMSI', mask(ev.imsi) || '—'], ['PLMN', ev.plmn || '—']]
          .map(([k, x, raw]) => `<tr><td>${k}</td><td colspan="2">${raw ? x : esc(x)}</td></tr>`).join('')}</tbody></table>
        ${ev.flowId ? `<p><button class="btn sm" data-goflow="${ev.flowId}">Ver flujo completo (${fmt(ev.flowSize)} eventos) →</button></p>` : ''}`;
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
    if (tab === 'eap') return [['Dispositivo → ES', ev.eapReq], ['ES → Dispositivo', ev.eapResp]].filter((x) => x[1]).map(([t, d]) => eapHtml(t, d)).join('');
    return `${ev.truncated ? '<p class="warn">Registro muy grande: se muestran los primeros 2 MB.</p>' : ''}<pre class="raw">${esc(maskText(typeof ev.raw === 'string' ? ev.raw : JSON.stringify(ev.raw, null, 2)))}</pre>`;
  }

  function eapHtml(title, d) {
    if (d.error) return `<div class="section-t">${esc(title)}</div><div class="finding" style="--c:var(--err)">${esc(d.error)}</div>`;
    const bytesArr = d.raw.match(/../g) || [];
    const hdrLen = d.type === 23 || d.type === 50 ? 8 : 4;
    return `<div class="section-t">${esc(title)}</div>
      <div class="row" style="flex-wrap:wrap"><span class="b info">${esc(d.codeName)}</span>${d.typeName ? `<span class="b n">${esc(d.typeName)}</span>` : ''}${d.subtypeName ? `<span class="b ${/Reject|Synchronization|Client-Error/.test(d.subtypeName) ? 'err' : 'ok'}">${esc(d.subtypeName)}</span>` : ''}<span class="dim mono">id=${d.id} · len=${d.length}${d.lengthMismatch ? ' ⚠' : ''}</span></div>
      <div class="bytes">${bytesArr.slice(0, 160).map((b, i) => `<span class="${i < 4 ? 'h' : i < hdrLen ? 's' : 'a'}">${b}</span>`).join('')}${bytesArr.length > 160 ? '<span>…</span>' : ''}</div>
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

  // ----- files panel -----
  function openFiles() {
    const s = st.summary;
    const list = s ? s.files.filter((f) => f.status !== 'removed' && f.status !== 'cancelled') : [];
    const total = list.reduce((n, f) => n + f.size, 0);
    const mem = memEstimate(s);
    $('#drawer-title').innerHTML = `<div class="row" style="flex-wrap:wrap"><b>Ficheros cargados</b><span class="b n">${list.length}</span><span class="b n">${bytes(total)}</span><span class="b n">${fmt(s ? s.events : 0)} eventos</span><span class="b ${mem > MEM_WARN ? 'warn' : 'n'}" title="Memoria aproximada usada por el análisis en el navegador (límite práctico ~4 GB)">RAM ~${bytes(mem)}</span></div>
      <div class="dim" style="font-size:12px;margin-top:4px">Se procesan en tu navegador. Al recargar la página hay que volver a añadirlos.</div>`;
    $('#drawer-tabs').hidden = true;
    $('#drawer-body').innerHTML = `
      <div class="row" style="margin-bottom:14px"><label class="btn primary sm">＋ Añadir ficheros<input type="file" class="file-in" multiple hidden></label>
        ${list.length ? '<button class="btn sm ghost" data-act="clear" style="margin-left:auto">🗑 Vaciar todo</button>' : ''}</div>
      ${list.length ? `<table class="kv files"><thead><tr><th>Fichero</th><th>Tamaño</th><th>Formato</th><th>Líneas</th><th>Eventos</th><th>Tiempo</th><th></th></tr></thead><tbody>
        ${list.map((f) => `<tr><td title="${esc(f.name)}">${f.status === 'error' ? '<span class="dot err"></span> ' : ''}${esc(f.name)}${f.error ? `<div class="err" style="font-size:11.5px">${esc(f.error)}</div>` : ''}</td>
          <td>${bytes(f.size)}</td><td>${esc(f.format || '—')}${f.gz ? ' <span class="b n">gz</span>' : ''}</td><td>${f.lines != null ? fmt(f.lines) : '—'}</td>
          <td class="${f.events ? '' : 'warn'}">${fmt(f.events || 0)}</td><td>${f.ms != null ? dur(f.ms) : '—'}</td>
          <td><button class="btn sm ghost" data-remove="${f.fi}" title="Quitar">✕</button></td></tr>`).join('')}</tbody></table>`
        : '<div class="empty-mini">No hay ficheros cargados</div>'}`;
    openDrawer();
  }

  // ----- decoder -----
  const EXAMPLES = {
    url: 'GET /?terminal_id=356938035643809&terminal_vendor=GO&terminal_model=Pixel%209&terminal_sw_version=AP4A&app=ap2006&vers=1&entitlement_version=11.0&operation=ManageSubscription&operation_type=0&companion_terminal_id=359876543210987&companion_terminal_service=SharedNumber&token=a1b2c3d4e5f6 HTTP/1.1',
    xml: '<?xml version="1.0"?>\n<wap-provisioningdoc version="1.1">\n <characteristic type="VERS"><parm name="version" value="1"/><parm name="validity" value="172800"/></characteristic>\n <characteristic type="APPLICATION">\n  <parm name="AppID" value="ap2004"/>\n  <parm name="EntitlementStatus" value="0"/>\n  <parm name="AddrStatus" value="2"/>\n  <parm name="TC_Status" value="1"/>\n  <parm name="ProvStatus" value="1"/>\n  <parm name="ServiceFlow_URL" value="https://es.operador.es/vowifi/e911"/>\n </characteristic>\n</wap-provisioningdoc>',
    eap: 'AgcAGBcEAAAEBKGio6SlpqeoqaqrrK2u',
    apple: '{"message-id":4,"action-name":"transferPlan","device-id":"A1B2C3D4-0000-1111","status":6004}'
  };
  let localEvents = new Map();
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
      out.innerHTML = `<h3>Paquete EAP</h3>${eapHtml('Decodificado', P.decodeEap(raw))}`;
      return;
    }
    let text = raw;
    if (/^(https?:\/\/|\/|\?)/.test(text)) text = 'GET ' + (text.startsWith('?') ? '/' + text : text);
    const res = P.parse(text, 'pegado');
    res.events.forEach((e, i) => { A.analyzeEvent(e); e.id = 'local' + i; });
    localEvents = new Map(res.events.map((e) => [e.id, e]));
    if (res.events.length > 1) {
      out.innerHTML = `<h3>${res.events.length} eventos reconocidos</h3>${res.events.slice(0, 100).map((e) => { const f = topFinding(e); return `<div class="issue" data-local="${e.id}"><span class="dot ${e.sev}" style="margin-top:5px"></span><div class="t"><b>${esc(A.reqLabel(e))}</b><small>${esc(A.respLabel(e))}${f && f.sev !== 'ok' ? ' — ' + esc(f.title) : ''}</small></div>${httpBadge(e.status)}</div>`; }).join('')}`;
      return;
    }
    let ev = res.events[0];
    if (!ev) { ev = P.finalize(P.parseTextRecord(text, 'pegado')); A.analyzeEvent(ev); }
    out.innerHTML = `<h3>Análisis</h3>
      <div class="row" style="margin-bottom:12px">${httpBadge(ev.status)}<b>${esc(A.reqLabel(ev))}</b>${ev.apps.map(appChip).join(' ')}</div>
      ${eventDetail(ev, 'sum')}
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
  function download(name, blob) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }
  const stamp = () => new Date().toISOString().slice(0, 19).replace(/:/g, '');
  async function exportReport() {
    toast('Generando exportación…');
    const r = await ask('export', { mask: st.mask });
    download(`eslens-report-${stamp()}.json`, r.json);
    download(`eslens-events-${stamp()}.csv`, r.csv);
    toast('Informe JSON y CSV exportados' + (st.mask ? ' (PII enmascarada)' : ''));
  }

  // ---------- wiring ----------
  function go(view) { st.view = view; closeDrawer(); render(); $('.main').scrollTop = 0; }

  function bind() {
    $('#nav').addEventListener('click', (e) => { const a = e.target.closest('a[data-view]'); if (a) go(a.dataset.view); });
    document.addEventListener('change', (e) => {
      if (e.target.matches('#file, #file2, .file-in')) { loadFiles(e.target.files); e.target.value = ''; }
    });
    const demo = () => loadFiles([new File([window.ESDemo.generate()], 'demo-es.log', { type: 'text/plain' })]);
    $('#btn-demo').addEventListener('click', demo); $('#btn-demo2').addEventListener('click', demo);
    $('#btn-export').addEventListener('click', () => exportReport().catch((err) => toast('Error exportando: ' + err.message, true)));
    $('#files-chip').addEventListener('click', openFiles);
    $('#pg-cancel').addEventListener('click', () => { db.postMessage({ type: 'cancel' }); $('#pg-title').textContent = 'Cancelando…'; });
    $('#logout').addEventListener('click', async () => { await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }); location.href = '/login'; });
    const mk = $('#mask'); mk.checked = st.mask;
    mk.addEventListener('change', () => { st.mask = mk.checked; localStorage.setItem('eslens.mask', st.mask ? '1' : '0'); render(); if ($('#drawer').classList.contains('open') && drawerEv && !$('#drawer-tabs').hidden) showDrawer(); });

    let deb;
    $('#q').addEventListener('input', (e) => {
      clearTimeout(deb);
      deb = setTimeout(() => {
        st.q = e.target.value.trim(); st.evLimit = PAGE;
        if (hasData() && !['flows', 'events'].includes(st.view) && st.q) st.view = 'events';
        render();
      }, 300);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') closeDrawer();
      if (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); $('#q').focus(); }
    });
    $('#scrim').addEventListener('click', closeDrawer);
    $('#drawer-close').addEventListener('click', closeDrawer);
    $('#toast').addEventListener('click', () => ($('#toast').hidden = true));
    $('#drawer-tabs').addEventListener('click', (e) => { const b = e.target.closest('[data-tab]'); if (b) { drawerTab = b.dataset.tab; showDrawer(); } });

    const drop = $('#drop');
    ['dragenter', 'dragover'].forEach((t) => document.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); document.body.classList.add('dragging'); }));
    ['dragleave', 'drop'].forEach((t) => document.addEventListener(t, (e) => {
      e.preventDefault();
      if (t === 'drop' || e.target === document.documentElement || !e.relatedTarget) { drop.classList.remove('over'); document.body.classList.remove('dragging'); }
    }));
    document.addEventListener('drop', (e) => { if (e.dataTransfer && e.dataTransfer.files.length) loadFiles(e.dataTransfer.files); });

    document.addEventListener('click', async (e) => {
      const t = e.target;
      const evEl = t.closest('[data-ev]');
      if (evEl) { openEvent(evEl.dataset.ev); return; }
      const loc = t.closest('[data-local]');
      if (loc) { drawerEv = localEvents.get(loc.dataset.local); drawerTab = 'sum'; if (drawerEv) showDrawer(); return; }
      const fl = t.closest('[data-flow]');
      if (fl) { st.selFlow = +fl.dataset.flow; $$('.fcard').forEach((c) => c.classList.toggle('sel', c === fl)); renderFlowDetail().catch((err) => toast('Error: ' + err.message, true)); return; }
      const gf = t.closest('[data-goflow]');
      if (gf) {
        st.selFlow = +gf.dataset.goflow; st.fFlow = { out: 'all', fam: 'all' };
        const dv = drawerEv && drawerEv.device;
        st.q = dv ? dv.split(':').pop() : ''; $('#q').value = st.q;
        go('flows');
        return;
      }
      const rm = t.closest('[data-remove]');
      if (rm) {
        try { setSummary(await ask('remove', { fi: +rm.dataset.remove })); openFiles(); } catch (err) { toast(err.message, true); }
        return;
      }
      const sg = t.closest('.seg button');
      if (sg) {
        const k = sg.parentElement.dataset.seg, val = sg.dataset.v;
        if (k === 'out') st.fFlow.out = val; else if (k === 'ffam') st.fFlow.fam = val; else st.fEv[k] = val;
        st.evLimit = PAGE; render(); return;
      }
      const g = t.closest('[data-go]'); if (g) { go(g.dataset.go); return; }
      const dg = t.closest('[data-diag]');
      if (dg) {
        go('diagnostics');
        const code = dg.dataset.diag;
        const tryScroll = (n) => { const el = document.getElementById('diag-' + code); if (el) { el.scrollIntoView({ block: 'center', behavior: 'smooth' }); el.animate([{ boxShadow: '0 0 0 3px #7c5cff' }, { boxShadow: '0 0 0 0 transparent' }], { duration: 1500 }); } else if (n) setTimeout(() => tryScroll(n - 1), 100); };
        tryScroll(30);
        return;
      }
      const sr = t.closest('[data-search]'); if (sr) { st.q = sr.dataset.search; $('#q').value = st.q; go('events'); return; }
      const fd = t.closest('[data-filter-dev]'); if (fd) { st.q = fd.dataset.filterDev.split(':').pop(); $('#q').value = st.q; go('events'); return; }
      const act = t.closest('[data-act]');
      if (act) {
        const a = act.dataset.act;
        if (a === 'more') { st.evLimit += 1000; render(); }
        else if (a === 'csv') { const r = await ask('export', { mask: st.mask, f: st.fEv, q: st.q, csvOnly: true }); download(`eslens-events-filtrados-${stamp()}.csv`, r.csv); }
        else if (a === 'decode') decode();
        else if (a === 'clear') {
          if (confirm('¿Quitar todos los ficheros cargados?')) { try { setSummary(await ask('clear')); } catch (err) { toast(err.message, true); } }
        }
        return;
      }
      const ex = t.closest('[data-ex]'); if (ex) { $('#dec-in').value = EXAMPLES[ex.dataset.ex]; decode(); }
    });
    document.addEventListener('input', (e) => {
      if (e.target.id === 'ref-q') { st.refQ = e.target.value; clearTimeout(bind.rq); bind.rq = setTimeout(render, 200); }
    });

    const tip = $('#tip');
    document.addEventListener('mousemove', (e) => {
      const el = e.target.closest && e.target.closest('[data-tip]');
      if (!el) { tip.hidden = true; return; }
      const txt = el.getAttribute('data-tip');
      if (el.dataset.html) tip.innerHTML = txt; else tip.textContent = txt;
      tip.hidden = false;
      tip.style.left = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8) + 'px';
      tip.style.top = (e.clientY + 14) + 'px';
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
