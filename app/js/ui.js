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
  const TITLES = { dashboard: 'Dashboard', flows: 'Flujos por dispositivo', events: 'Explorador de eventos', incidents: 'Incidencias', diagnostics: 'Diagnóstico', counters: 'Contadores (grep)', sources: 'Servidores SSH', decoder: 'Decodificador', reference: 'Referencia TS.43 · RCS · Apple' };
  const NO_DATA_VIEWS = ['decoder', 'reference', 'sources', 'counters'];
  const PALETTE = ['#ff5d7a', '#ffc35c', '#7c5cff', '#00d4ff', '#36e2b4', '#ff9f43', '#b18cff', '#5ca8ff', '#8b93b8'];
  const PAGE = 300;

  const st = {
    summary: null, view: 'dashboard', q: '', mask: localStorage.getItem('eslens.mask') !== '0',
    selFlow: null, evLimit: PAGE, busy: false, gen: 0,
    fEv: { fam: 'all', res: 'all', sev: 'all' }, fFlow: { out: 'all', fam: 'all' }, refQ: '', decoderText: '',
    inc: { from: null, to: null, minSev: 3, code: null, stack: [] },
    rules: JSON.parse(localStorage.getItem('eslens.rules') || 'null') || [],
    selSource: null, srcStatus: {}, autoMs: +(localStorage.getItem('eslens.autoMs') || 0), autoNew: localStorage.getItem('eslens.autoNew') !== '0',
    lastRefresh: null, refreshing: false, editRule: null, logPreview: null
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
    $('#pg-title').textContent = `${d.label || 'Procesando'} ${d.filesDone}/${d.filesTotal} fichero(s) · ${pctDone.toFixed(0)}%`;
    $('#pg-bar').classList.remove('indet');
    $('#pg-bar').style.width = pctDone + '%';
    $('#pg-detail').textContent = `${bytes(d.bytesDone)} / ${bytes(d.bytesTotal)} · ${speed ? bytes(speed) + '/s' : '…'}${d.events ? ` · ${fmt(d.events)} eventos` : ''}${eta > 2 ? ` · ~${dur(Math.round(eta * 1000))} restantes` : ''}`;
    $('#pg-current').textContent = d.current && d.current.length ? d.current.join(', ') : '';
    $('#pg-cancel').hidden = !!d.noCancel;
  }

  function setSummary(s, soft) {
    st.summary = s;
    if (!soft) {
      st.evLimit = PAGE;
      st.selFlow = null;
      closeDrawer();
      if (hasData() && ['decoder', 'reference'].includes(st.view)) st.view = 'dashboard';
    }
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
    $('#btn-demo').hidden = hasData();
    $('#nb-flows').textContent = hasData() ? fmt(s.flows) : '';
    $('#nb-events').textContent = hasData() ? fmt(s.events) : '';
    const nErr = hasData() ? s.stats.topFindings.filter((f) => A.SEV_RANK[f.sev] >= 3).length : 0;
    $('#nb-diag').textContent = nErr || '';
    $('#nb-rules').textContent = st.rules.length || '';
    const live = files.filter((f) => f.remote && f.status === 'ready');
    $('#nb-live').textContent = live.length ? '●' : '';
    $('#live').hidden = !live.length;
    updateLiveText();
  }
  function updateLiveText() {
    const el = $('#live');
    if (el.hidden) return;
    const ago = st.lastRefresh ? Math.round((Date.now() - st.lastRefresh) / 1000) : null;
    $('#live-txt').textContent = st.refreshing ? 'Actualizando…'
      : ago == null ? 'En vivo' : `hace ${ago < 60 ? ago + ' s' : Math.round(ago / 60) + ' min'}`;
    el.classList.toggle('off', !st.autoMs);
    el.classList.toggle('stale', !!st.autoMs && ago != null && ago * 1000 > st.autoMs * 3);
  }

  // ---------- views ----------
  function seg(name, opts, cur) {
    return `<div class="seg" data-seg="${name}">${opts.map(([v, l]) => `<button data-v="${v}" class="${v === cur ? 'on' : ''}">${l}</button>`).join('')}</div>`;
  }
  const famOpts = [['all', 'Todas'], ['esim_android', 'eSIM · Android'], ['esim_apple', 'eSIM · Apple'], ['esim_unknown', 'eSIM · sin determinar'],
    ['rcs_android', 'RCS · Android'], ['rcs_apple', 'RCS · Apple'], ['rcs_unknown', 'RCS · sin determinar'],
    ['transfer', 'Transferencia · Android / Apple'], ['other', 'Otros']];
  const serviceChips = (groups) => (groups || []).filter((g) => g !== 'other').map((g) =>
    `<span class="b n">${esc(S.FAMILIES[g].name)}</span>`).join(' ');

  function render() {
    const gen = ++st.gen;
    $('#title').textContent = TITLES[st.view];
    $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === st.view));
    const v = $('#view');
    if (!hasData() && !NO_DATA_VIEWS.includes(st.view)) { $('#empty').hidden = false; v.hidden = true; return; }
    $('#empty').hidden = true; v.hidden = false;
    v.style.animation = 'none'; void v.offsetWidth; v.style.animation = '';
    const fn = { dashboard: renderDashboard, flows: renderFlows, events: renderEvents, incidents: renderIncidents, diagnostics: renderDiagnostics, counters: renderCounters, sources: renderSources, decoder: renderDecoder, reference: renderReference }[st.view];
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
      <div class="mono dim" style="font-size:11.5px">${f.tel ? `📞 ${esc(mask(f.tel))} · ` : ''}${esc(dev(f.device))} · ${fmt(f.n)} ev · ${dur(f.durationMs)} · ${esc(time(f.start))}</div>
      <div class="apps">${serviceChips(f.groups)} ${f.apps.map(appChip).join('')}</div>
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
    const steps = f.groups.some((g) => g.startsWith('esim_') || g === 'transfer')
      ? [['auth', 'Autenticación'], ['eligibility', 'Elegibilidad'], ['subscription', 'Suscripción'], ['download', 'Descarga']]
      : [['auth', 'Autenticación'], ['config', 'Configuración']];
    const icon = { ok: '✓', fail: '✕', run: '…', idle: '·' };
    const rc = f.rootCause;
    const ids = [['Teléfono', f.tel], ['IMEI', f.imei], ['IMSI', f.imsi], ['PLMN', f.plmn], ['Fabricante', f.vendor], ['Modelo', f.model], ['Inicio', time(f.start, true)], ['Duración', dur(f.durationMs)]].filter((x) => x[1]);
    $('#flow-detail').innerHTML = `
      <div class="row" style="flex-wrap:wrap"><h2 style="margin:0;font-size:18px">${esc(f.model || f.vendor || 'Dispositivo')}</h2><span class="b ${cls}">${lbl}</span>${f.apps.map(appChip).join(' ')}
        <button class="btn sm ghost" style="margin-left:auto" data-filter-dev="${esc(f.device)}">Ver eventos</button></div>
      <div class="mt"><b>Servicios observados en estos logs:</b> ${serviceChips(f.groups) || '<span class="dim">Sin determinar</span>'}</div>
      ${f.groups.includes('transfer') ? '<p class="hint">Se incluyen transferencias detectadas entre dispositivos; comprueba en el log si realmente son entre Android y Apple.</p>' : ''}
      <div class="ids">${ids.map(([k, x]) => `<div><small>${k}</small><span class="mono">${esc(['IMEI', 'IMSI', 'Teléfono'].includes(k) ? mask(x) : x)}</span></div>`).join('')}</div>
      <div class="section-t">Progreso del flujo</div>
      <div class="stepper">${steps.map(([k, l], i) => `${i ? `<div class="step-line ${f.stages[steps[i - 1][0]] === 'ok' ? 'ok' : ''}"></div>` : ''}<div class="step ${f.stages[k]}"><div class="c">${icon[f.stages[k]]}</div>${l}</div>`).join('')}</div>
      ${f.outcome === 'failed' && rc ? `<div class="rootcause"><h4 class="err">Causa raíz: ${esc(rc.title)}</h4><div class="mut">${esc(maskText(rc.detail || ''))}</div>${rc.fix ? `<div class="fix">${esc(maskText(rc.fix))}</div>` : ''}${rc.spec ? `<div class="dim mono" style="margin-top:6px;font-size:11px">${esc(rc.spec)}</div>` : ''}</div>`
        : f.outcome === 'pending' ? `<div class="rootcause pending"><h4 class="warn">Flujo pendiente o sin confirmación en los logs</h4><div class="mut">${esc(f.pendingWhy || 'No se ha observado un paso final concluyente')}</div></div>`
          : `<div class="rootcause ok"><h4 class="ok">Flujo completado correctamente</h4><div class="mut">${fmt(f.n)} intercambios con el Entitlement Server en ${dur(f.durationMs)}</div></div>`}
      ${f.findings.length ? `<div class="section-t">Hallazgos del flujo</div>${f.findings.map(findingHtml).join('')}` : ''}
      <div class="section-t">Diagrama de secuencia <span class="dim" style="text-transform:none;letter-spacing:0">· clic en un mensaje para ver el detalle</span></div>
      ${seqDiagram(f)}
      <div class="section-t">Registros del flujo <span class="dim" style="text-transform:none;letter-spacing:0">· selecciona uno para abrir el log original</span></div>
      <div class="tbl-wrap"><table><thead><tr><th>Hora</th><th>Servidor / fichero</th><th>Registro</th><th></th></tr></thead><tbody>${f.events.map((e) =>
        `<tr data-ev="${e.id}"><td class="mono dim">${esc(time(e.ts))}</td><td class="mono">${esc(e.src)}</td><td>${esc(e.rl)}</td><td><button class="btn sm ghost" data-ev="${e.id}">Ver log</button></td></tr>`).join('')}</tbody></table></div>`;
  }

  function seqDiagram(f) {
    const evs = f.events;
    const W = 900, xD = 110, xE = 470, xB = 800, rowH = 72, top = 56;
    const H = top + evs.length * rowH + 20;
    const showBackend = evs.some((e) => e.eap || e.sd || e.st >= 500);
    let s = `<svg class="seq" viewBox="0 0 ${W} ${H}" width="100%" style="min-width:640px">
      <defs><marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke"/></marker></defs>`;
    const lane = (x, t, sub) => `<rect x="${x - 80}" y="6" width="160" height="38" rx="10" fill="#151b40" stroke="#2d3466"/><text x="${x}" y="23" text-anchor="middle" style="fill:#e8ecff;font-weight:700;font-size:12.5px">${t}</text><text x="${x}" y="37" text-anchor="middle" style="font-size:10px">${sub}</text><line x1="${x}" x2="${x}" y1="44" y2="${H}" stroke="#2d3466" stroke-dasharray="4 5"/>`;
    s += lane(xD, f.vendor === 'Apple' ? 'Dispositivo Apple' : 'Dispositivo', esc(f.model || 'UE'));
    s += lane(xE, 'Entitlement Server', 'TS.43 / Apple ES');
    if (showBackend) s += lane(xB, 'Core / Backend', 'HSS·UDM · BSS · SM-DP+');
    const side = (y, color, label) => `<path d="M${xE} ${y + 6} L${xB - 4} ${y + 6}" stroke="${color}" stroke-dasharray="3 3" marker-end="url(#ar)"/><text x="${(xE + xB) / 2}" y="${y + 2}" text-anchor="middle" class="sub"${color === '#ff5d7a' ? ' style="fill:#ff8aa0"' : ''}>${label}</text>`;
    evs.forEach((ev, i) => {
      const y = top + i * rowH + 14;
      const cResp = SEV_COLOR[ev.sev] || '#8b93b8';
      if (!ev.method) {
        s += `<g class="msg" data-ev="${ev.id}"><rect class="hl" x="0" y="${y - 14}" width="${W}" height="${rowH - 4}" fill="#7c5cff12" opacity="0" rx="8"/>
          <text x="4" y="${y + 4}" class="sub">${esc(ev.ts ? new Date(ev.ts).toLocaleTimeString() : '')}</text>
          <circle cx="${xE}" cy="${y}" r="4" fill="${cResp}"/>
          <text x="${xE + 10}" y="${y + 4}" class="lbl">${esc(ev.rl)} · ${esc(ev.pl)}</text>
          <text x="${xE + 10}" y="${y + 20}" class="sub">${esc(ev.src)}</text></g>`;
        return;
      }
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
        ${ev.lat != null ? `<text x="${xE + 10}" y="${y + 26}" class="sub">${ev.lat} ms</text>` : ''}
        <text x="${(xD + xE) / 2}" y="${y + 49}" text-anchor="middle" class="sub">${esc(ev.src)}</text></g>`;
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
      <div class="tbl-wrap"><table><thead><tr><th></th><th>Hora</th><th>Dispositivo</th><th>Servicio</th><th>Servidor / fichero</th><th>Operación</th><th>HTTP</th><th>Latencia</th><th>Hallazgo principal</th></tr></thead>
      <tbody>${r.rows.map(evRow).join('')}</tbody></table>
      ${r.total > r.rows.length ? `<button class="btn more" data-act="more">Mostrar más (${fmt(r.total - r.rows.length)} restantes)</button>` : ''}
      ${!r.total ? '<div class="empty-mini">Ningún evento coincide con los filtros</div>' : ''}</div>`;
  }
  function evRow(e) {
    return `<tr data-ev="${e.id}"><td><span class="dot ${e.sev}"></span></td><td class="mono dim">${esc(time(e.ts))}</td>
      <td class="mono trunc" style="max-width:190px">${esc(dev(e.dev))}${e.tel ? `<div class="dim" style="font-size:11px">📞 ${esc(mask(e.tel))}</div>` : ''}</td><td>${serviceChips(e.groups)} ${e.apps.slice(0, 3).map(appChip).join(' ')}</td><td class="mono trunc" style="max-width:200px" title="${esc(e.src)}">${esc(e.src)}</td>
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

  // ----- server API (SSH sources) -----
  async function api(path, body) {
    const r = await fetch(path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin' } : { credentials: 'same-origin' });
    if (r.status === 401) { location.href = '/login'; throw new Error('Sesión caducada'); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }
  const STATE = {
    synced: ['Al día', 'ok'], behind: ['Hay datos nuevos', 'warn'], new: ['Nuevo', 'info'], rotated: ['Nuevo (rotación)', 'info'], changed: ['Cambiado', 'warn']
  };
  const loadedKey = (sid, cache) => `${sid}|${cache}`;
  const loadedRemote = () => new Map((st.summary ? st.summary.files : []).filter((f) => f.remote && f.status === 'ready').map((f) => [f.key, f]));
  const directRecord = (live, sid, file) => [...live.values()].reverse().find((f) =>
    f.sid === sid && f.desc && f.desc.direct && f.desc.device === file.device && f.desc.inode === file.inode);

  // ----- sources view -----
  async function renderSources(v, gen) {
    loading(v);
    const { sources } = await api('/api/sources');
    if (stale(gen)) return;
    if (!sources.some((x) => x.id === st.selSource)) st.selSource = sources[0] ? sources[0].id : null;
    const sel = sources.find((x) => x.id === st.selSource);
    const live = loadedRemote();
    v.innerHTML = `
      <div class="src-grid">
        <div>
          <button class="btn primary" data-src-act="new" style="width:100%;margin-bottom:12px">＋ Nuevo servidor</button>
          ${sources.length ? `<button class="btn sm" data-src-act="connect-available" style="width:100%;margin-bottom:8px">Conectar servidores disponibles</button>
          <button class="btn sm" data-src-act="stream-connected" style="width:100%;margin-bottom:12px">Analizar logs de todos los conectados</button>` : ''}
          ${sources.map((x) => `<div class="scard ${x.id === st.selSource ? 'sel' : ''}" data-src-sel="${x.id}">
            <div class="row"><span class="dot ${x.connected ? 'ok' : ''}" style="${x.connected ? '' : 'background:var(--dim)'}"></span><b>${esc(x.name)}</b>
              <span class="b n" style="margin-left:auto">${x.auth === 'password' ? '🔑 contraseña' : '🗝 clave'}</span></div>
            <div class="mono dim" style="font-size:12px;margin-top:4px">${esc(x.user)}@${esc(x.host)}:${x.port}${x.jump ? ` · vía ${esc(x.jump)}` : ''}</div>
            <div class="paths">${x.paths.map(esc).join('<br>')}</div>
            <div class="dim" style="font-size:11.5px;margin-top:6px">${[...live.values()].filter((f) => f.sid === x.id).length} fichero(s) en análisis</div>
          </div>`).join('') || `<div class="card"><div class="empty-mini">Añade los servidores donde están los logs del Entitlement Server.<br><br>Usa tus claves SSH / <code>~/.ssh/config</code> o una contraseña, con guardado opcional en macOS.</div></div>`}
        </div>
        <div class="card" id="src-panel">${sel ? sourcePanel(sel, live) : '<div class="empty-mini">Selecciona o crea un servidor</div>'}</div>
      </div>`;
    if (sel && sel.connected && !st.srcStatus[sel.id]) loadStatus(sel.id).catch((err) => toast(err.message, true));
  }

  function sourcePanel(x, live) {
    const status = st.srcStatus[x.id];
    const head = `<div class="row" style="flex-wrap:wrap">
        <h2 style="margin:0;font-size:18px">${esc(x.name)}</h2>
        <span class="b ${x.connected ? 'ok' : 'n'}">${x.connected ? 'Conectado' : 'Desconectado'}</span>
        <span style="margin-left:auto"></span>
        ${x.connected ? `<button class="btn sm" data-src-act="status" data-id="${x.id}">⇆ Comparar con el servidor</button>
          <button class="btn sm ghost" data-src-act="disconnect" data-id="${x.id}">Desconectar</button>`
        : `<button class="btn sm primary" data-src-act="connect" data-id="${x.id}">Conectar</button>`}
        ${(x.saved_passwords && (x.saved_passwords.target || x.saved_passwords.jump)) ? `<button class="btn sm ghost" data-src-act="forget-credentials" data-id="${x.id}">Olvidar contraseñas</button>` : ''}
        <button class="btn sm ghost" data-src-act="edit" data-id="${x.id}">Editar</button>
        <button class="btn sm ghost" data-src-act="delete" data-id="${x.id}">🗑</button></div>`;
    if (!x.connected) return head + `<div class="empty-mini">Conecta para ver los logs disponibles en el servidor.</div>`;
    if (!status) return head + '<div class="empty-mini"><div class="ring sm"></div>Listando ficheros remotos…</div>';
    const rows = status.files.map((f) => {
      const direct = directRecord(live, x.id, f);
      const inA = direct || live.get(loadedKey(x.id, f.cache));
      const state = direct ? (f.generation !== direct.desc.generation ? 'changed' :
        f.size === direct.size ? 'synced' : f.size > direct.size ? 'behind' : 'changed') : f.state;
      const [lbl, cls] = STATE[state] || [state, 'n'];
      const preselect = state !== 'synced' && !f.gz && (inA || f === status.files.find((y) => !y.gz));
      return `<tr><td><input type="checkbox" class="src-pick" value="${esc(f.path)}" ${preselect ? 'checked' : ''}></td>
        <td class="mono" title="${esc(f.path)}">${esc(f.path.split('/').pop())}${f.renamedFrom ? `<div class="dim" style="font-size:11px">antes ${esc(f.renamedFrom.split('/').pop())}</div>` : ''}</td>
        <td>${bytes(f.size)}</td><td class="dim">${esc(time(f.mtime * 1000))}</td>
        <td><span class="b ${cls}">${lbl}</span>${state === 'behind' ? ` <span class="dim">+${bytes(direct ? f.size - direct.size : f.pending)}</span>` : ''}</td>
        <td>${inA ? `<span class="ok">✓ ${fmt(inA.events)} ev</span>` : '<span class="dim">—</span>'}${f.gz ? ' <span class="b n">gz</span>' : ''}</td>
        <td>${f.gz ? '<span class="dim">—</span>' : `<button class="btn sm ghost" data-src-act="preview" data-id="${x.id}" data-path="${esc(f.path)}">Ver log</button>`}</td></tr>`;
    }).join('');
    const preview = st.logPreview && st.logPreview.sid === x.id ? st.logPreview : null;
    return head + `
      <div class="row mt" style="flex-wrap:wrap"><span class="dim">Comprobado ${esc(time(status.checkedAt * 1000))}</span>
        <span style="margin-left:auto"></span>
        <button class="btn sm ghost" data-src-act="pick-active">Seleccionar activos</button>
        <button class="btn sm ghost" data-src-act="pick-all">Todos</button>
        <button class="btn sm primary" data-src-act="stream" data-id="${x.id}">▶ Analizar sin copia local</button>
        <button class="btn sm" data-src-act="sync" data-id="${x.id}">⇩ Descargar y analizar seleccionados</button></div>
      <div class="tbl-wrap mt" style="max-height:none"><table><thead><tr><th></th><th>Fichero</th><th>Tamaño</th><th>Modificado</th><th>Estado</th><th>En análisis</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="7" class="empty-mini">Ningún fichero coincide con las rutas</td></tr>'}</tbody></table></div>
      ${preview ? `<div class="mt"><div class="row" style="flex-wrap:wrap"><b>Log: ${esc(preview.path)}</b><span class="dim">Bytes ${fmt(preview.start)}–${fmt(preview.end)} de ${fmt(preview.size)}</span>
        <button class="btn sm ghost" data-src-act="preview-prev" ${preview.start === 0 ? 'disabled' : ''}>← Anterior</button>
        <button class="btn sm ghost" data-src-act="preview-next" ${preview.end >= preview.size ? 'disabled' : ''}>Siguiente →</button>
        <button class="btn sm" data-src-act="preview-refresh">⟳ Últimos</button>
        <button class="btn sm ghost" data-src-act="preview-close">Cerrar</button></div>
        <pre class="raw">${esc(maskText(preview.text))}</pre></div>` : ''}
      <p class="hint mt">El análisis sin copia local lee por SSH y procesa en el navegador; los datos se transfieren, pero no se guardan en la caché del servidor. Si un fichero cambia o desaparece, sus detalles pueden dejar de estar disponibles.
        La descarga opcional usa una caché local e incluye únicamente los bytes nuevos.
        Los <code>.gz</code> rotados suelen ser copias de lo que ya tienes: añádelos solo si necesitas histórico.</p>
      <div class="row mt"><label class="switch"><input type="checkbox" id="auto-new" ${st.autoNew ? 'checked' : ''}><span></span>Al actualizar, añadir automáticamente ficheros nuevos (rotación)</label>
        <button class="btn sm ghost" data-src-act="clear-cache" data-id="${x.id}" style="margin-left:auto">Vaciar caché local</button></div>`;
  }

  async function loadStatus(sid) {
    st.srcStatus[sid] = await api(`/api/sources/files?id=${encodeURIComponent(sid)}`);
    if (st.view === 'sources') render();
    return st.srcStatus[sid];
  }

  async function previewLog(sid, selected, page = 'last') {
    const status = await api(`/api/sources/files?id=${encodeURIComponent(sid)}`);
    st.srcStatus[sid] = status;
    const file = status.files.find((f) => f.device === selected.device && f.inode === selected.inode);
    if (!file) throw new Error('El fichero ya no está disponible en las rutas configuradas');
    if (page !== 'last' && file.generation !== selected.generation) {
      throw new Error('El fichero ha cambiado; pulsa «Últimos» para volver a abrirlo');
    }
    const chunk = 65536, old = st.logPreview;
    let start = page === 'prev' && old ? Math.max(0, old.start - chunk) :
      page === 'next' && old ? old.end : Math.max(0, file.size - chunk);
    start = Math.min(start, Math.max(0, file.size - 1));
    const end = Math.min(file.size, start + chunk);
    let text = '';
    if (end > start) {
      const url = `/api/live/${encodeURIComponent(sid)}/${encodeURIComponent(file.device)}/${encodeURIComponent(file.inode)}?size=${file.size}&generation=${encodeURIComponent(file.generation)}`;
      const r = await fetch(url, { credentials: 'same-origin', cache: 'no-store', headers: { Range: `bytes=${start}-${end - 1}` } });
      if (r.status !== 206) {
        const detail = (r.headers.get('Content-Type') || '').includes('application/json') ? (await r.json()).error : `HTTP ${r.status}`;
        throw new Error(detail || `HTTP ${r.status}`);
      }
      const data = await r.arrayBuffer();
      if (data.byteLength !== end - start) throw new Error('Lectura incompleta del fichero');
      text = new TextDecoder().decode(data);
    }
    st.logPreview = { sid, device: file.device, inode: file.inode, generation: file.generation, path: file.path, size: file.size, start, end, text };
    if (st.view === 'sources' && st.selSource === sid) render();
  }

  function sourceForm(x) {
    x = x || { port: 22, auth: 'key', paths: [] };
    $('#drawer-title').innerHTML = `<b>${x.id ? 'Editar servidor' : 'Nuevo servidor'}</b><div class="dim" style="font-size:12px;margin-top:4px">Igual que tu sesión de MobaXterm: host, usuario y rutas de los logs.</div>`;
    $('#drawer-tabs').hidden = true;
    $('#drawer-body').innerHTML = `<form class="form" id="src-form" autocomplete="off">
      <input type="hidden" name="id" value="${esc(x.id || '')}">
      <label>Nombre<input name="name" value="${esc(x.name || '')}" placeholder="ES producción nodo 1"></label>
      <div class="two"><label>Host<input name="host" value="${esc(x.host || '')}" placeholder="es-node1.operador.local" required></label>
        <label>Puerto<input name="port" type="number" value="${esc(x.port || 22)}"></label></div>
      <div class="two"><label>Usuario del servidor final<input name="user" value="${esc(x.user || '')}" required></label>
        <label>Autenticación del servidor final<select name="auth"><option value="key" ${x.auth !== 'password' ? 'selected' : ''}>Clave / agente SSH</option><option value="password" ${x.auth === 'password' ? 'selected' : ''}>Contraseña</option></select></label></div>
      <label>Clave privada del servidor final (opcional)<input name="identity" value="${esc(x.identity || '')}" placeholder="~/.ssh/id_ed25519 (vacío = agente / ~/.ssh/config)"></label>
      <label>Jump host / bastión (opcional)<input name="jump" value="${esc(x.jump || '')}" placeholder="usuario@bastion:22"></label>
      <label>Autenticación del bastión (si se usa)<select name="jump_auth"><option value="key" ${x.jump_auth !== 'password' ? 'selected' : ''}>Clave / agente SSH</option><option value="password" ${x.jump_auth === 'password' ? 'selected' : ''}>Contraseña</option></select></label>
      <label>Rutas de logs (una por línea, admite * ? [ ])<textarea name="paths" placeholder="/var/log/entitlement/es.log*&#10;/opt/es/logs/access-*.log">${esc((x.paths || []).join('\n'))}</textarea></label>
      <div class="hint">Las contraseñas pueden guardarse opcionalmente en el llavero de macOS al conectar. Las conexiones SSH pueden permanecer abiertas hasta 8 h.</div>
      <div class="row"><button class="btn primary" type="submit">Guardar</button></div></form>`;
    openDrawer();
  }

  function connectForm(x) {
    const saved = x.saved_passwords || {};
    $('#drawer-title').innerHTML = `<b>Conectar a ${esc(x.name)}</b><div class="mono dim" style="font-size:12px;margin-top:4px">${esc(x.user)}@${esc(x.host)}:${x.port}</div>`;
    $('#drawer-tabs').hidden = true;
    $('#drawer-body').innerHTML = `<form class="form" id="connect-form"><input type="hidden" name="id" value="${esc(x.id)}">
      ${x.jump && x.jump_auth === 'password' ? `<label>Contraseña del bastión (${esc(x.jump)})<input name="jump_password" type="password" autocomplete="off" ${saved.jump ? 'placeholder="Guardada en el llavero; déjala vacía para usarla"' : 'required'}></label>` : ''}
      ${x.auth === 'password' ? `<label>Contraseña del servidor final (${esc(x.user)}@${esc(x.host)})<input name="password" type="password" autocomplete="off" ${saved.target ? 'placeholder="Guardada en el llavero; déjala vacía para usarla"' : 'required'}></label>` : ''}
      ${x.credential_store_available ? `<label><span><input name="remember" type="checkbox"> Guardar contraseñas en el llavero de macOS</span></label>` : '<div class="hint">El guardado seguro de contraseñas solo está disponible en macOS.</div>'}
      <div class="hint">Cualquier usuario con acceso a esta instalación puede usar las contraseñas guardadas para conectar. No se guardan en la configuración.</div>
      <div class="row"><button class="btn primary" type="submit">Conectar</button></div></form>`;
    openDrawer();
    setTimeout(() => { const i = $('#connect-form input[type=password]'); if (i) i.focus(); }, 50);
  }

  async function pollJob(id, label) {
    const t0 = Date.now();
    for (;;) {
      const j = await api(`/api/jobs?id=${encodeURIComponent(id)}`);
      showProgress({ phase: 'parse', label, bytesDone: j.bytes, bytesTotal: Math.max(j.total, 1), filesDone: j.files.length, filesTotal: j.files.length + (j.status === 'running' ? 1 : 0), events: 0, ms: Date.now() - t0, current: [], noCancel: true });
      if (j.status !== 'running') { if (j.status === 'error') throw new Error(j.error); return j; }
      await new Promise((r) => setTimeout(r, 400));
    }
  }

  /** Analyse selected remote files, either directly or through the local cache. */
  async function syncAndLoad(plan, { quiet = false } = {}) {
    if (st.busy) { if (!quiet) toast('Espera a que termine la carga en curso'); return; }
    st.busy = true;
    updateChrome();
    try {
      const remotes = [];
      for (const { sid, paths, finals, direct } of plan) {
        if (!paths.length) continue;
        if (direct) {
          const status = st.srcStatus[sid] || await api(`/api/sources/files?id=${encodeURIComponent(sid)}`);
          const live = loadedRemote();
          for (const path of paths) {
            const f = status.files.find((item) => item.path === path);
            if (!f) throw new Error(`El fichero ya no está disponible: ${path}`);
            const rec = directRecord(live, sid, f);
            const cache = rec && rec.desc.generation === f.generation && f.size >= rec.size ? rec.cache : `live-${f.device}-${f.inode}-${f.generation}`;
            remotes.push({ key: loadedKey(sid, cache), url: `/api/live/${encodeURIComponent(sid)}/${encodeURIComponent(f.device)}/${encodeURIComponent(f.inode)}?size=${f.size}&generation=${encodeURIComponent(f.generation)}`,
              name: `${status.source.name}:${f.path}`, size: f.size, gz: f.gz, sid, cache, direct: true, device: f.device, inode: f.inode, generation: f.generation, path: f.path,
              final: !!(finals && finals.has(f.path)) });
          }
        } else {
          const { job } = await api('/api/sources/sync', { id: sid, paths });
          const j = await pollJob(job, 'Descargando');
          const errors = j.files.filter((f) => f.error).map((f) => `${f.path}: ${f.error}`);
          if (errors.length) throw new Error(errors.join(' · '));
          for (const f of j.files) if (f.cache) remotes.push({ key: loadedKey(sid, f.cache), url: f.url, name: f.name, size: f.size, gz: f.gz, sid, cache: f.cache, final: !!(finals && finals.has(f.path)) });
        }
      }
      if (!remotes.length) return;
      const r = await ask('add', { remotes });
      st.lastRefresh = Date.now();
      setSummary(r.summary, true);
      const errs = r.errors.map((x) => `${x.name}: ${x.error}`);
      if (errs.length) toast('Errores: ' + errs.join(' · '), true);
      else if (!quiet || r.newEvents) toast(`+${fmt(r.newEvents)} eventos nuevos${r.added.length ? ` de ${r.added.length} fichero(s)` : ''}`);
    } finally {
      st.busy = false;
      $('#progress').hidden = true;
      updateChrome();
    }
  }

  /** "Actualizar": check every source with files under analysis and bring what is new. */
  async function refreshAll({ quiet = false } = {}) {
    if (st.refreshing || st.busy) return;
    const live = loadedRemote();
    const sids = [...new Set([...live.values()].map((f) => f.sid))];
    if (!sids.length) { if (!quiet) toast('No hay ficheros de servidores SSH en análisis'); return; }
    st.refreshing = true; updateLiveText();
    try {
      const plan = [];
      for (const sid of sids) {
        const status = await api(`/api/sources/files?id=${encodeURIComponent(sid)}`);
        st.srcStatus[sid] = status;
        const finals = new Set();
        const paths = status.files.filter((f) => {
          const rec = live.get(loadedKey(sid, f.cache));
          // rotated away, or idle for 10 min: nothing more will come, flush what was held back
          if (rec && !rec.closed && (f.renamedFrom || (f.state === 'synced' && Date.now() / 1000 - f.mtime > 600))) { finals.add(f.path); return true; }
          if (f.state === 'synced') return false;
          if (rec) return true;
          return [...live.values()].some((v) => v.sid === sid && !(v.desc && v.desc.direct)) &&
            st.autoNew && !f.gz && (f.state === 'new' || f.state === 'rotated');
        }).map((f) => f.path);
        plan.push({ sid, paths, finals });
        const directFinals = new Set();
        const hasDirect = [...live.values()].some((v) => v.sid === sid && v.desc && v.desc.direct);
        const directPaths = status.files.filter((f) => {
          const rec = directRecord(live, sid, f);
          if (rec && (f.generation !== rec.desc.generation || f.size < rec.size)) return true;
          if (rec && !rec.closed && (rec.desc.path !== f.path || (f.size === rec.size && Date.now() / 1000 - f.mtime > 600))) {
            directFinals.add(f.path); return true;
          }
          if (rec) return f.size > rec.size;
          return hasDirect && st.autoNew && !f.gz;
        }).map((f) => f.path);
        plan.push({ sid, paths: directPaths, finals: directFinals, direct: true });
      }
      if (plan.some((p) => p.paths.length)) { await syncAndLoad(plan, { quiet }); for (const sid of sids) delete st.srcStatus[sid]; }
      else { st.lastRefresh = Date.now(); if (!quiet) toast('Todo al día: no hay datos nuevos en los servidores'); }
    } catch (err) {
      toast('Actualización: ' + err.message, true);
    } finally {
      st.refreshing = false;
      updateLiveText();
      if (st.view === 'sources') render();
    }
  }
  let autoTimer = null;
  function scheduleAuto() {
    clearInterval(autoTimer);
    if (st.autoMs) autoTimer = setInterval(() => refreshAll({ quiet: true }), st.autoMs);
  }

  // ----- incidents view -----
  async function renderIncidents(v, gen) {
    loading(v);
    const f = st.inc;
    const r = await ask('incidents', { from: f.from, to: f.to, minSev: f.minSev, code: f.code, q: st.q, limit: 300 });
    if (stale(gen)) return;
    const series = r.top.map((code, i) => ({ label: (r.codes.find((c) => c.code === code) || {}).title || code, color: PALETTE[i % PALETTE.length] }))
      .concat([{ label: 'Otros', color: '#5d6590' }]);
    const devs = new Set(r.rows.map((x) => x.dev)).size;
    v.innerHTML = `
      <div class="filters">
        ${seg('incsev', [['3', 'Errores y críticos'], ['2', 'Incluir avisos'], ['4', 'Solo críticos']], String(f.minSev))}
        <span class="chip">${fmt(r.total)} incidencias</span>
        ${r.range ? `<span class="chip">${esc(time(r.range.from, true))} → ${esc(time(r.range.to, true))}</span>` : ''}
        ${f.stack.length ? '<button class="btn sm" data-act="inc-back">⤺ Reducir zoom</button><button class="btn sm ghost" data-act="inc-reset">Ver todo</button>' : ''}
        ${st.q ? `<span class="chip">filtro: ${esc(st.q)}</span>` : ''}
      </div>
      <div class="card"><h3>Incidencias en el tiempo <span class="sub">clic en una barra para ampliar ese periodo</span></h3>
        ${C.stacked(r.buckets, series)}
        <div class="legend">${r.codes.slice(0, 12).map((c) => { const i = r.top.indexOf(c.code); return `<span class="b n chip-tog ${f.code === c.code ? 'on' : ''}" data-inc-code="${esc(c.code)}"><i style="--c:${i < 0 ? '#5d6590' : PALETTE[i % PALETTE.length]}"></i>${esc(c.title)} <b>${fmt(c.count)}</b></span>`; }).join('')}</div>
      </div>
      <div class="card mt"><h3>Detalle ${f.code ? `· ${esc(f.code)} <a class="info" style="cursor:pointer;text-transform:none" data-inc-code="${esc(f.code)}">quitar filtro</a>` : ''} <span class="sub">${r.rows.length < r.total ? `últimas ${r.rows.length} · ` : ''}${devs} dispositivo(s)</span></h3>
        <div class="tbl-wrap" style="max-height:60vh"><table><thead><tr><th></th><th>Hora</th><th>Teléfono</th><th>Dispositivo</th><th>Servicio</th><th>Incidencia</th><th>Falló en</th><th>HTTP</th><th></th></tr></thead>
        <tbody>${r.rows.map((x) => `<tr data-ev="${x.id}"><td><span class="dot ${x.sev}"></span></td><td class="mono dim">${esc(time(x.ts))}</td>
          <td class="mono">${x.tel ? esc(mask(x.tel)) : '<span class="dim">—</span>'}</td><td class="mono trunc" style="max-width:170px">${esc(dev(x.dev))}</td>
          <td>${x.apps.slice(0, 3).map(appChip).join(' ')}</td><td class="trunc ${x.sev}" style="max-width:260px" title="${esc(x.title)}">${esc(x.title)}</td>
          <td><span class="b warn">${esc(x.failAt)}</span></td><td>${httpBadge(x.st)}</td>
          <td><button class="btn sm ghost" data-flowdev="${x.flowId}|${esc(x.dev)}">Flujo →</button></td></tr>`).join('')}</tbody></table>
        ${!r.rows.length ? '<div class="empty-mini">✔ Sin incidencias</div>' : ''}</div></div>`;
  }

  // ----- counters (grep rules) view -----
  const PRESETS = [
    { name: 'HTTP 5xx', pattern: 'HTTP/1\\.[01]" ?5\\d\\d|HTTP/1\\.[01] 5\\d\\d|status[=:]"?5\\d\\d', flags: '' },
    { name: 'Token caducado (511)', pattern: '\\b511\\b', flags: '' },
    { name: 'Líneas ERROR', pattern: '\\bERROR\\b', flags: '' },
    { name: 'Timeouts', pattern: 'time[ -]?out', flags: 'i' },
    { name: 'Peticiones por AppID', pattern: 'app=(ap\\d{4})', flags: '', group: 1 },
    { name: 'Operaciones ODSA', pattern: 'operation=(\\w+)', flags: '', group: 1 },
    { name: 'EntitlementStatus ≠ 1', pattern: 'EntitlementStatus"? value="([02-9])"', flags: '', group: 1 },
    { name: 'Por fabricante', pattern: 'terminal_vendor=([^&\\s]+)', flags: '', group: 1 }
  ];
  async function pushRules() {
    localStorage.setItem('eslens.rules', JSON.stringify(st.rules));
    updateChrome();
    st.busy = true;
    try { await ask('rules', { rules: st.rules }); } finally { st.busy = false; $('#progress').hidden = true; }
    render();
  }
  async function renderCounters(v, gen) {
    loading(v);
    const r = await ask('counters', {});
    if (stale(gen)) return;
    const series = r.rules.map((x, i) => ({ label: x.name, color: x.color || PALETTE[i % PALETTE.length], values: r.series[x.id] || [] }));
    const ed = st.editRule || {};
    v.innerHTML = `
      <div class="grid g-2">
        <div class="card"><h3>Evolución <span class="sub">${r.range ? `${esc(time(r.range.from, true))} → ${esc(time(r.range.to, true))} · intervalo ${dur(r.range.bucketMs)}` : ''}</span></h3>
          ${r.rules.length ? C.lines(r.buckets, series) : '<div class="empty-mini">Define un contador para ver su evolución</div>'}
          <div class="legend">${series.map((x) => `<span><i style="--c:${esc(x.color)}"></i>${esc(x.label)}</span>`).join('')}</div>
          ${r.rules.length ? '<div class="row mt"><button class="btn sm ghost" data-act="counters-csv">⇩ CSV de la serie</button></div>' : ''}
        </div>
        <div class="card"><h3>${ed.id ? 'Editar contador' : 'Nuevo contador'} <span class="sub">como un grep, pero con gráfica</span></h3>
          <form class="form" id="rule-form">
            <input type="hidden" name="id" value="${esc(ed.id || '')}">
            <label>Nombre<input name="name" value="${esc(ed.name || '')}" placeholder="p.ej. 503 del ES" required></label>
            <label>Expresión regular (sobre cada línea)<input name="pattern" class="mono" value="${esc(ed.pattern || '')}" placeholder="HTTP/1\\.1 503|Service Unavailable" required></label>
            <div class="two eq"><label>Agrupar por ( ) nº<input name="group" type="number" min="0" max="9" value="${esc(ed.group || 0)}" title="Número de grupo de captura de la regex; 0 = no agrupar"></label>
              <label>Opciones<select name="flags"><option value="">Distingue mayúsculas</option><option value="i" ${ed.flags === 'i' ? 'selected' : ''}>Ignorar mayúsculas</option></select></label></div>
            <div class="row"><button class="btn primary" type="submit">${ed.id ? 'Guardar' : 'Añadir'}</button>${ed.id ? '<button class="btn ghost" type="button" data-act="rule-cancel">Cancelar</button>' : ''}</div>
          </form>
          <div class="section-t">Plantillas</div>
          <div class="row" style="flex-wrap:wrap">${PRESETS.map((p, i) => `<button class="btn sm ghost" data-preset="${i}">${esc(p.name)}</button>`).join('')}</div>
        </div>
      </div>
      <div class="card mt"><h3>Contadores <span class="sub">se recalculan sobre todos los ficheros al añadirlos o editarlos, y se actualizan en vivo</span></h3>
        ${r.rules.map((x, i) => `<div class="rule"><span class="dot" style="background:${esc(series[i].color)}"></span>
          <div><b>${esc(x.name)}</b> <span class="b n">${fmt(x.n)}</span>${x.nots ? ` <span class="dim" title="Coincidencias sin marca temporal">(${fmt(x.nots)} sin hora)</span>` : ''}<div><code>${esc(x.pattern)}</code>${x.flags ? ' <span class="dim">/i</span>' : ''}${x.group ? ` <span class="dim">· agrupa por $${x.group}</span>` : ''}</div>
            ${x.groups.length ? `<div class="mt">${C.hbars(x.groups.slice(0, 8).map(([k, n]) => ({ label: k, value: n, color: series[i].color })))}</div>` : ''}</div>
          <button class="btn sm ghost" data-rule-edit="${esc(x.id)}">Editar</button><button class="btn sm ghost" data-rule-del="${esc(x.id)}">🗑</button></div>`).join('') || '<div class="empty-mini">Aún no hay contadores. Usa una plantilla o escribe tus greps habituales.</div>'}
      </div>`;
    st.countersData = r;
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
        if (hasData() && !['flows', 'events'].includes(st.view) && st.q) st.view = /^\d{14,16}$/.test(st.q) ? 'flows' : 'events';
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
      try { if (await clickExtra(t)) return; } catch (err) { toast(err.message, true); return; }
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
        if (k === 'out') st.fFlow.out = val; else if (k === 'ffam') st.fFlow.fam = val;
        else if (k === 'incsev') { st.inc.minSev = +val; st.inc.code = null; }
        else st.fEv[k] = val;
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

  // ----- handlers for incidents / counters / sources -----
  async function clickExtra(t) {
    const fd = t.closest('[data-flowdev]');
    if (fd) {
      const [fid, dv] = fd.dataset.flowdev.split('|');
      st.selFlow = +fid; st.fFlow = { out: 'all', fam: 'all' };
      st.q = dv.split(':').pop(); $('#q').value = st.q;
      go('flows');
      return true;
    }
    const z = t.closest('[data-zoom]');
    if (z && st.view === 'incidents') {
      const [a, b] = z.dataset.zoom.split(',').map(Number);
      st.inc.stack.push({ from: st.inc.from, to: st.inc.to });
      st.inc.from = a; st.inc.to = b;
      render();
      return true;
    }
    const ic = t.closest('[data-inc-code]');
    if (ic) { st.inc.code = st.inc.code === ic.dataset.incCode ? null : ic.dataset.incCode; render(); return true; }
    const act = t.closest('[data-act]');
    if (act) {
      const a = act.dataset.act;
      if (a === 'inc-back') { const p = st.inc.stack.pop(); st.inc.from = p.from; st.inc.to = p.to; render(); return true; }
      if (a === 'inc-reset') { st.inc.stack = []; st.inc.from = st.inc.to = null; render(); return true; }
      if (a === 'rule-cancel') { st.editRule = null; render(); return true; }
      if (a === 'counters-csv' && st.countersData) {
        const r = st.countersData;
        const lines = [['timestamp', ...r.rules.map((x) => x.name)].map((x) => `"${String(x).replace(/"/g, '""')}"`).join(',')];
        r.buckets.forEach((ts, i) => lines.push([new Date(ts).toISOString(), ...r.rules.map((x) => (r.series[x.id] || [])[i] || 0)].join(',')));
        download(`eslens-contadores-${stamp()}.csv`, new Blob([lines.join('\n') + '\n'], { type: 'text/csv' }));
        return true;
      }
    }
    const pr = t.closest('[data-preset]');
    if (pr) { const p = PRESETS[+pr.dataset.preset]; st.editRule = Object.assign({ group: 0 }, p, { id: '' }); render(); return true; }
    const re = t.closest('[data-rule-edit]');
    if (re) { st.editRule = st.rules.find((x) => x.id === re.dataset.ruleEdit) || null; render(); return true; }
    const rd = t.closest('[data-rule-del]');
    if (rd) { st.rules = st.rules.filter((x) => x.id !== rd.dataset.ruleDel); await pushRules(); return true; }
    const ss = t.closest('[data-src-sel]');
    if (ss && !t.closest('button')) { st.selSource = ss.dataset.srcSel; render(); return true; }
    const sa = t.closest('[data-src-act]');
    if (sa) {
      const a = sa.dataset.srcAct, id = sa.dataset.id;
      const getSrc = async () => (await api('/api/sources')).sources.find((x) => x.id === id);
      if (a === 'new') sourceForm(null);
      else if (a === 'connect-available') {
        const { sources } = await api('/api/sources');
        const failed = [], pending = sources.filter((s) => !s.connected);
        sa.disabled = true;
        try {
          for (const source of pending) {
            try { await api('/api/sources/connect', { id: source.id }); delete st.srcStatus[source.id]; }
            catch (err) { failed.push(`${source.name}: ${err.message}`); }
          }
        } finally { sa.disabled = false; render(); }
        if (failed.length) toast('Conecta manualmente los que necesitan atención: ' + failed.join(' · '), true);
        else toast(pending.length ? `${pending.length} servidor(es) conectado(s)` : 'Los servidores ya están conectados');
      } else if (a === 'stream-connected') {
        const connected = (await api('/api/sources')).sources.filter((s) => s.connected);
        if (!connected.length) { toast('Conecta primero al menos un servidor', true); return true; }
        const plan = [];
        for (const source of connected) {
          const status = await api(`/api/sources/files?id=${encodeURIComponent(source.id)}`);
          st.srcStatus[source.id] = status;
          plan.push({ sid: source.id, paths: status.files.filter((f) => !f.gz).map((f) => f.path), direct: true });
        }
        const count = plan.reduce((n, p) => n + p.paths.length, 0);
        if (!count) { toast('No hay ficheros sin comprimir en las rutas configuradas', true); return true; }
        if (confirm(`Se analizarán ${count} fichero(s) sin comprimir de ${connected.length} servidor(es). Los datos se transferirán al navegador. ¿Continuar?`)) {
          await syncAndLoad(plan);
          for (const source of connected) delete st.srcStatus[source.id];
          if (st.view === 'sources') render();
        }
      }
      else if (a === 'edit') sourceForm(await getSrc());
      else if (a === 'delete') {
        if (confirm('¿Eliminar este servidor? (los ficheros ya analizados se mantienen hasta que los quites)')) { await api('/api/sources/delete', { id }); delete st.srcStatus[id]; render(); }
      } else if (a === 'connect') {
        const x = await getSrc();
        if (x.auth === 'password' || (x.jump && x.jump_auth === 'password')) connectForm(x);
        else { toast('Conectando…'); await api('/api/sources/connect', { id }); delete st.srcStatus[id]; render(); }
      } else if (a === 'disconnect') { await api('/api/sources/disconnect', { id }); delete st.srcStatus[id]; render(); }
      else if (a === 'preview') {
        const file = (st.srcStatus[id] || { files: [] }).files.find((f) => f.path === sa.dataset.path);
        if (!file) throw new Error('El fichero ya no está disponible');
        await previewLog(id, file);
      } else if (a === 'preview-prev' || a === 'preview-next' || a === 'preview-refresh') {
        if (st.logPreview) await previewLog(st.logPreview.sid, st.logPreview, a === 'preview-prev' ? 'prev' : a === 'preview-next' ? 'next' : 'last');
      } else if (a === 'preview-close') { st.logPreview = null; render(); }
      else if (a === 'forget-credentials') {
        if (confirm('¿Eliminar las contraseñas guardadas de este servidor del llavero?')) {
          await api('/api/sources/forget-credentials', { id }); render(); toast('Contraseñas eliminadas del llavero');
        }
      }
      else if (a === 'status') { delete st.srcStatus[id]; render(); }
      else if (a === 'pick-active' || a === 'pick-all') $$('.src-pick').forEach((c) => { c.checked = a === 'pick-all' || !c.value.endsWith('.gz'); });
      else if (a === 'sync' || a === 'stream') {
        const paths = $$('.src-pick').filter((c) => c.checked).map((c) => c.value);
        if (!paths.length) { toast('Selecciona al menos un fichero'); return true; }
        await syncAndLoad([{ sid: id, paths, direct: a === 'stream' }]);
        delete st.srcStatus[id];
        if (st.view === 'sources') render();
      } else if (a === 'clear-cache') {
        if (confirm('¿Borrar la copia local de los logs de este servidor? Se volverán a descargar enteros la próxima vez.')) { await api('/api/sources/clear-cache', { id }); delete st.srcStatus[id]; render(); }
      }
      return true;
    }
    return false;
  }

  function bindExtra() {
    document.addEventListener('submit', async (e) => {
      const f = e.target;
      const fid = f.getAttribute('id');  // not f.id: an <input name="id"> shadows it
      if (!['src-form', 'connect-form', 'rule-form'].includes(fid)) return;
      e.preventDefault();
      const data = Object.fromEntries(new FormData(f).entries());
      try {
        if (fid === 'src-form') {
          data.paths = data.paths.split('\n').map((x) => x.trim()).filter(Boolean);
          if (!data.id) delete data.id;
          const { source } = await api('/api/sources/save', data);
          st.selSource = source.id; delete st.srcStatus[source.id];
          closeDrawer(); render();
          toast('Servidor guardado. Pulsa Conectar.');
        } else if (fid === 'connect-form') {
          f.querySelector('button').disabled = true;
          await api('/api/sources/connect', { id: data.id, password: data.password, jump_password: data.jump_password, remember: data.remember === 'on' });
          f.reset();
          closeDrawer(); delete st.srcStatus[data.id]; render();
          toast('Conectado');
        } else {
          try { new RegExp(data.pattern, data.flags); } catch (err) { toast('Expresión regular no válida: ' + err.message, true); return; }
          const rule = { id: data.id || 'r' + Date.now().toString(36), name: data.name.trim(), pattern: data.pattern, flags: data.flags, group: +data.group || 0 };
          const i = st.rules.findIndex((x) => x.id === rule.id);
          if (i >= 0) { rule.color = st.rules[i].color; st.rules[i] = rule; } else { rule.color = PALETTE[st.rules.length % PALETTE.length]; st.rules.push(rule); }
          st.editRule = null;
          await pushRules();
        }
      } catch (err) {
        toast(err.message, true);
        const b = f.querySelector('button[disabled]'); if (b) b.disabled = false;
      }
    });
    document.addEventListener('change', (e) => {
      if (e.target.id === 'auto-new') { st.autoNew = e.target.checked; localStorage.setItem('eslens.autoNew', st.autoNew ? '1' : '0'); }
      if (e.target.id === 'live-auto') { st.autoMs = +e.target.value; localStorage.setItem('eslens.autoMs', String(st.autoMs)); scheduleAuto(); updateLiveText(); }
    });
    $('#live-auto').value = String(st.autoMs);
    $('#live-refresh').addEventListener('click', () => refreshAll());
    setInterval(updateLiveText, 5000);
    scheduleAuto();
    if (st.rules.length) ask('rules', { rules: st.rules }).catch(() => {});
  }

  async function init() {
    try {
      const r = await fetch('/api/me', { credentials: 'same-origin' });
      if (r.status === 401) { location.href = '/login'; return; }
      const { user } = await r.json();
      $('#me').textContent = user; $('#avatar').textContent = (user || '?')[0];
    } catch { /* offline/static preview */ }
    bind();
    bindExtra();
    updateChrome();
    render();
  }
  init();
})();
