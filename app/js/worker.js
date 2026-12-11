/* ES Lens — in-browser "database" worker.
 * Owns the loaded files and compact events, coordinates a pool of parse workers and answers
 * paged queries from the UI, so the page never holds more than what it renders. */
importScripts('spec.js', 'parser.js', 'analyzer.js', 'ingest.js');

const S = self.ESSpec, P = self.ESParser, A = self.ESAnalyzer, I = self.ESIngest;
const MAX_DETAIL_BYTES = 2 << 20;

const files = [];          // { fi, file, name, size, lastModified, status, error, gz, mode, format, lines, events, ms }
let events = [];           // compact events sorted by time; id === index
let F = [];                // interned finding definitions
const defIndex = new Map();
let flows = [];
let order = null;          // Int32Array: event indices grouped by flow (flow.off .. flow.off + flow.n)
let stats = null;
let busy = false;
let cancelRequested = false;
let activeWorkers = [];

// ---------- interning (shared strings/arrays keep memory flat with millions of events) ----------
const strings = new Map();
const intern = (s) => {
  if (s == null) return null;
  let v = strings.get(s);
  if (v === undefined) { strings.set(s, s); v = s; }
  return v;
};
const EMPTY = Object.freeze([]);
const appSets = new Map();
const internApps = (apps) => {
  if (!apps.length) return EMPTY;
  const k = apps.join(',');
  let v = appSets.get(k);
  if (!v) { v = Object.freeze(apps.slice()); appSets.set(k, v); }
  return v;
};
const fSets = new Map();
const internF = (ids) => {
  if (!ids.length) return EMPTY;
  const k = ids.join(',');
  let v = fSets.get(k);
  if (!v) { v = Object.freeze(ids); fSets.set(k, v); }
  return v;
};
const INTERNED = ['op', 'm', 'path', 'ip', 'imei', 'imsi', 'plmn', 'ven', 'mdl', 'adev', 'xid', 'aa', 'rl', 'rs', 'pl'];

function internDef(f) {
  const k = [f.sev, f.code, f.title, f.detail, f.fix, f.spec].join('\u0001');
  let i = defIndex.get(k);
  if (i === undefined) {
    i = F.length;
    F.push({ sev: f.sev, code: f.code, title: f.title, detail: f.detail, fix: f.fix, spec: f.spec, lc: (f.code + ' ' + f.title).toLowerCase() });
    defIndex.set(k, i);
  }
  return i;
}

// ---------- ingestion ----------
function filesMeta() {
  return files.filter((f) => f.status !== 'removed').map(({ file, ...m }) => m);
}

function summary() {
  return { stats, files: filesMeta(), events: events.length, flows: flows.length, busy };
}

function poolSize(n) {
  const hw = (self.navigator && self.navigator.hardwareConcurrency) || 4;
  return Math.max(1, Math.min(n, hw - 1, 8));
}

async function addFiles(list, post) {
  if (busy) throw new Error('Ya hay una carga en curso');
  busy = true; cancelRequested = false;
  const known = new Set(files.filter((f) => f.status !== 'removed').map((f) => `${f.name}|${f.size}`));
  const jobs = [];
  const skipped = [];
  for (const file of list) {
    const key = `${file.name}|${file.size}`;
    if (known.has(key)) { skipped.push(file.name); continue; }
    known.add(key);
    const rec = { fi: files.length, file, name: file.name, size: file.size, lastModified: file.lastModified, status: 'queued', events: 0, bytes: 0 };
    files.push(rec);
    jobs.push(rec);
  }
  const staged = new Map(jobs.map((r) => [r.fi, []]));
  const localDefs = new Map(jobs.map((r) => [r.fi, []]));
  const totalBytes = jobs.reduce((n, r) => n + r.size, 0);
  const t0 = Date.now();
  let lastPost = 0;
  const progress = (force) => {
    const now = Date.now();
    if (!force && now - lastPost < 250) return;
    lastPost = now;
    const done = jobs.reduce((n, r) => n + Math.min(r.bytes, r.size), 0);
    post({
      type: 'progress', phase: 'parse', bytesDone: done, bytesTotal: totalBytes, ms: now - t0,
      filesDone: jobs.filter((r) => r.status === 'ready' || r.status === 'error').length, filesTotal: jobs.length,
      events: jobs.reduce((n, r) => n + r.events, 0), current: jobs.filter((r) => r.status === 'parsing').map((r) => r.name)
    });
  };

  const receive = (fi, evs, defs) => {
    const map = localDefs.get(fi);
    for (const [li, def] of defs) map[li] = internDef(def);
    const out = staged.get(fi);
    for (const e of evs) {
      e.fi = fi;
      for (let i = 0; i < e.f.length; i++) e.f[i] = map[e.f[i]];
      e.f = internF(e.f);
      e.apps = internApps(e.apps);
      for (const k of INTERNED) e[k] = intern(e[k]);
      out.push(e);
    }
  };
  const finish = (rec, info, error) => {
    if (error) { rec.status = 'error'; rec.error = error; staged.set(rec.fi, []); return; }
    if (!info) { rec.status = 'cancelled'; return; }
    Object.assign(rec, { status: 'ready', gz: info.gz, mode: info.mode, format: info.format, lines: info.lines, events: info.events, ms: info.ms, bytes: rec.size });
  };

  const queue = jobs.slice().sort((a, b) => b.size - a.size);
  const nested = typeof Worker !== 'undefined';
  progress(true);

  if (nested) {
    await Promise.all(Array.from({ length: poolSize(queue.length) }, () => new Promise((resolve) => {
      const w = new Worker('parse-worker.js');
      activeWorkers.push(w);
      const next = () => {
        const rec = queue.shift();
        if (!rec || cancelRequested) { w.terminate(); resolve(); return; }
        rec.status = 'parsing';
        w.onmessage = (e) => {
          const d = e.data;
          if (d.type === 'batch') receive(d.fi, d.events, d.defs);
          else if (d.type === 'progress') { rec.bytes = d.bytes; rec.events = d.events; progress(); }
          else if (d.type === 'done') { finish(rec, d.info); progress(true); next(); }
          else if (d.type === 'error') { finish(rec, null, d.error); progress(true); next(); }
        };
        w.onerror = (err) => { err.preventDefault(); finish(rec, null, err.message || 'Error en el parser'); next(); };
        w.postMessage({ type: 'ingest', fi: rec.fi, file: rec.file });
      };
      next();
    })));
    activeWorkers = [];
  } else {
    for (const rec of queue) {
      if (cancelRequested) break;
      rec.status = 'parsing';
      try {
        const info = await I.ingestFile(rec.file, {
          onBatch: (evs, defs) => receive(rec.fi, evs, defs),
          onProgress: (b, n) => { rec.bytes = b; rec.events = n; progress(); },
          shouldStop: () => cancelRequested
        });
        if (info) finish(rec, info);
      } catch (err) { finish(rec, null, String(err.message || err)); }
    }
  }

  if (cancelRequested) {
    for (const r of jobs) r.status = 'removed';
    busy = false;
    return { cancelled: true, summary: summary() };
  }

  post({ type: 'progress', phase: 'analyze', events: jobs.reduce((n, r) => n + r.events, 0) });
  const fresh = [];
  for (const arr of staged.values()) for (const e of arr) fresh.push(e);
  staged.clear();
  const cmp = (a, b) => (a.ts || 0) - (b.ts || 0) || a.fi - b.fi || a.ln - b.ln;
  fresh.sort(cmp);
  events = mergeSorted(events, fresh, cmp);
  reanalyze();
  busy = false;
  return {
    added: jobs.filter((r) => r.status === 'ready').map((r) => ({ name: r.name, events: r.events, lines: r.lines })),
    errors: jobs.filter((r) => r.status === 'error').map((r) => ({ name: r.name, error: r.error })),
    skipped, ms: Date.now() - t0, summary: summary()
  };
}

function mergeSorted(a, b, cmp) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Array(a.length + b.length);
  let i = 0, j = 0, k = 0;
  while (i < a.length && j < b.length) out[k++] = cmp(a[i], b[j]) <= 0 ? a[i++] : b[j++];
  while (i < a.length) out[k++] = a[i++];
  while (j < b.length) out[k++] = b[j++];
  return out;
}

function reanalyze() {
  for (let i = 0; i < events.length; i++) events[i].id = i;
  flows = []; order = null; stats = null;
  if (!events.length) return;
  const r = A.analyzeCompact(events, F);
  flows = r.flows;
  order = r.order;
  stats = r.stats;
}

// ---------- queries ----------
const famOf = (e) => A.familyOf(e.apps);
const lcCache = new Map();
const lc = (s) => {
  if (s == null) return '';
  let v = lcCache.get(s);
  if (v === undefined) { v = s.toLowerCase(); if (lcCache.size < 500000) lcCache.set(s, v); }
  return v;
};
const appsHay = new Map();
function appsText(apps) {
  let v = appsHay.get(apps);
  if (v === undefined) { v = apps.map((a) => a + ' ' + S.app(a).name).join(' ').toLowerCase(); appsHay.set(apps, v); }
  return v;
}
function tokens(q) { return q ? q.toLowerCase().split(/\s+/).filter(Boolean) : []; }
function evMatches(e, toks) {
  if (!toks.length) return true;
  for (const t of toks) {
    if ((e.imei && e.imei.includes(t)) || (e.imsi && e.imsi.includes(t)) || lc(e.dev).includes(t) || (e.rid && e.rid.toLowerCase().includes(t)) ||
      lc(e.op).includes(t) || lc(e.path).includes(t) || (e.ip && e.ip.includes(t)) || lc(e.ven).includes(t) || lc(e.mdl).includes(t) ||
      (e.st != null && String(e.st) === t) || (e.plmn && e.plmn.includes(t)) || lc(e.adev).includes(t) || lc(e.xid).includes(t) ||
      appsText(e.apps).includes(t)) continue;
    let hit = false;
    for (const i of e.f) if (F[i].lc.includes(t)) { hit = true; break; }
    if (!hit) return false;
  }
  return true;
}
function evFilter(f, q) {
  const toks = tokens(q);
  const minSev = f && f.sev !== 'all' ? A.SEV_RANK[f.sev] : 0;
  return (e) => (!f || f.fam === 'all' || famOf(e) === f.fam) &&
    (!f || f.res === 'all' || (f.res === 'ok' ? e.ok : !e.ok)) &&
    e.sev >= minSev && evMatches(e, toks);
}
function topFinding(e) {
  let best = null;
  for (const i of e.f) if (!best || A.SEV_RANK[F[i].sev] > A.SEV_RANK[best.sev]) best = F[i];
  return best && best.sev !== 'ok' ? { sev: best.sev, title: best.title } : null;
}
const row = (e) => ({ id: e.id, ts: e.ts, sev: A.SEVS[e.sev], dev: e.dev, apps: e.apps, rl: e.rl, st: e.st, lat: e.lat, top: topFinding(e) });

function queryEvents({ f, q, limit }) {
  const pred = evFilter(f, q);
  const rows = [];
  let total = 0;
  for (const e of events) if (pred(e)) { total++; if (rows.length < limit) rows.push(row(e)); }
  return { total, rows };
}

const OUT_ORDER = { failed: 0, pending: 1, success: 2 };
function queryFlows({ out, fam, q, limit }) {
  let ids = null;
  const toks = tokens(q);
  if (toks.length) { ids = new Set(); for (const e of events) if (evMatches(e, toks)) ids.add(e.fl); }
  const list = flows.filter((fl) => (out === 'all' || fl.outcome === out) && (fam === 'all' || fl.family === fam) && (!ids || ids.has(fl.id)));
  list.sort((a, b) => OUT_ORDER[a.outcome] - OUT_ORDER[b.outcome] || (b.start || 0) - (a.start || 0));
  return {
    total: list.length,
    cards: list.slice(0, limit).map((fl) => ({
      id: fl.id, outcome: fl.outcome, model: fl.model, vendor: fl.vendor, device: fl.device, n: fl.n,
      durationMs: fl.durationMs, start: fl.start, apps: fl.apps.slice(0, 5), why: fl.rootCause ? fl.rootCause.title : null
    }))
  };
}

function queryFlow({ id }) {
  const fl = flows[id - 1];
  if (!fl) return null;
  return Object.assign({}, fl, {
    events: A.flowEvents({ events, order }, fl, 80).map((e) => ({ id: e.id, ts: e.ts, sev: A.SEVS[e.sev], rl: e.rl, rs: e.rs, pl: e.pl, st: e.st, lat: e.lat, ch: e.er === 1, eap: e.erc !== -1, sd: e.sd }))
  });
}

function queryDiagnostics() {
  if (!stats) return { groups: [] };
  return {
    groups: stats.topFindings.map((g) => ({
      code: g.code, title: g.title, sev: g.sev, count: g.count, ex: g.ex,
      devices: new Set(g.events.map((id) => events[id] && events[id].dev)).size, capped: g.events.length < g.count,
      samples: g.events.slice(0, 12).map((id) => events[id] && { id, ts: events[id].ts, dev: events[id].dev }).filter(Boolean)
    }))
  };
}

async function queryEvent({ id }) {
  const c = events[id];
  if (!c) return null;
  const rec = files[c.fi];
  const pairs = [[c.s0, c.e0]];
  if (c.s1 >= 0) pairs.push([c.s1, c.e1]);
  if (c.rx) for (const p of c.rx) pairs.push(p);
  const parts = await I.readRanges(rec.file, rec.gz, pairs, MAX_DETAIL_BYTES);
  const year = new Date().getUTCFullYear();
  const src = `${rec.name}:${c.ln}`;
  const evs = parts.map((p) => P.parseRecord(p.text.replace(/\r\n/g, '\n'), rec.mode, src, year));
  const ev = evs[0];
  for (let i = 1; i < evs.length; i++) P.mergeInto(ev, evs[i]);
  P.finalize(ev);
  ev.apps = c.apps.slice();
  A.analyzeEvent(ev);
  const fl = flows[c.fl - 1];
  return Object.assign(ev, {
    id: c.id, device: c.dev, flowId: c.fl, flowSize: fl ? fl.n : 0, src,
    truncated: parts.some((p) => p.cut), raw: parts.map((p) => p.text).join('\n')
  });
}

function exportBlobs({ mask, f, q, csvOnly }) {
  const m = (v) => A.mask(v, mask);
  const dev = (k) => { if (!k) return ''; const i = k.indexOf(':'); return i < 0 ? k : `${k.slice(0, i)}:${m(k.slice(i + 1))}`; };
  const qt = (x) => `"${String(x ?? '').replace(/"/g, '""')}"`;
  const pred = f || q ? evFilter(f, q) : null;
  const parts = ['timestamp,device,imei,imsi,apps,operation,method,path,http_status,latency_ms,severity,findings,source\n'];
  let chunk = [];
  for (const e of events) {
    if (pred && !pred(e)) continue;
    chunk.push([e.ts ? new Date(e.ts).toISOString() : '', dev(e.dev), m(e.imei), m(e.imsi), e.apps.join(' '), e.rl, e.m, e.path, e.st, e.lat, A.SEVS[e.sev],
      e.f.filter((i) => F[i].sev !== 'ok').map((i) => F[i].code).join(' '), `${files[e.fi].name}:${e.ln}`].map(qt).join(','));
    if (chunk.length >= 50000) { parts.push(chunk.join('\n') + '\n'); chunk = []; }
  }
  if (chunk.length) parts.push(chunk.join('\n') + '\n');
  const csv = new Blob(parts, { type: 'text/csv' });
  if (csvOnly) return { csv };

  const head = {
    generatedAt: new Date().toISOString(), generatedBy: 'ES Lens', piiMasked: mask, files: filesMeta(),
    summary: Object.assign({}, stats, { buckets: undefined, topFindings: stats.topFindings.map((g) => ({ code: g.code, title: g.title, sev: g.sev, count: g.count })) })
  };
  const jparts = [JSON.stringify(head, null, 2).replace(/\n}$/, ',\n  "flows": [\n')];
  let buf = [];
  flows.forEach((fl, i) => {
    buf.push('    ' + JSON.stringify({
      id: fl.id, device: dev(fl.device), imei: m(fl.imei), imsi: m(fl.imsi), vendor: fl.vendor, model: fl.model, apps: fl.apps,
      start: fl.start && new Date(fl.start).toISOString(), durationMs: fl.durationMs, outcome: fl.outcome, stages: fl.stages,
      rootCause: fl.rootCause && { code: fl.rootCause.code, title: fl.rootCause.title, fix: fl.rootCause.fix }, events: fl.n
    }) + (i < flows.length - 1 ? ',' : ''));
    if (buf.length >= 20000) { jparts.push(buf.join('\n') + '\n'); buf = []; }
  });
  if (buf.length) jparts.push(buf.join('\n') + '\n');
  jparts.push('  ]\n}\n');
  return { csv, json: new Blob(jparts, { type: 'application/json' }) };
}

function removeFile({ fi }) {
  if (busy) throw new Error('Espera a que termine la carga en curso');
  const rec = files[fi];
  if (!rec) return summary();
  rec.status = 'removed';
  rec.file = null;
  events = events.filter((e) => e.fi !== fi);
  reanalyze();
  return summary();
}

function clearAll() {
  if (busy) throw new Error('Espera a que termine la carga en curso');
  for (const f of files) { f.status = 'removed'; f.file = null; }
  events = []; flows = []; order = null; stats = null;
  F = []; defIndex.clear(); strings.clear(); appSets.clear(); fSets.clear(); lcCache.clear(); appsHay.clear();
  return summary();
}

// ---------- RPC ----------
const handlers = {
  add: (d, post) => addFiles(d.files, post),
  summary: () => summary(),
  events: queryEvents,
  flows: queryFlows,
  flow: queryFlow,
  event: queryEvent,
  diagnostics: queryDiagnostics,
  export: exportBlobs,
  remove: removeFile,
  clear: clearAll
};

self.onmessage = async (e) => {
  const d = e.data;
  if (d.type === 'cancel') {
    cancelRequested = true;
    for (const w of activeWorkers) w.postMessage({ type: 'stop' });
    return;
  }
  const post = (m) => self.postMessage(m);
  try {
    const result = await handlers[d.type](d, post);
    post({ _rid: d._rid, result });
  } catch (err) {
    post({ _rid: d._rid, error: String((err && err.message) || err) });
  }
};
