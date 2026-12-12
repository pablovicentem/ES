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
const INTERNED = ['tel', 'op', 'm', 'path', 'ip', 'imei', 'imsi', 'plmn', 'ven', 'mdl', 'adev', 'xid', 'aa', 'rl', 'rs', 'pl'];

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
// File records: local File objects or remote cache descriptors { remote, key, url, name, size, sid, cache }.
// Remote (live) files keep a resume state so each refresh only parses the appended bytes.
const counts = new Map();  // ruleId -> { n, nots, t: Map(minute -> n), g: Map(value -> n) }
let rules = [];

function filesMeta() {
  return files.filter((f) => f.status !== 'removed').map(({ file, tail, ...m }) => m);
}

function summary() {
  return { stats, files: filesMeta(), events: events.length, flows: flows.length, busy, rules: rules.length };
}

function poolSize(n) {
  const hw = (self.navigator && self.navigator.hardwareConcurrency) || 4;
  return Math.max(1, Math.min(n, hw - 1, 8));
}

function mergeCounters(obj) {
  if (!obj) return;
  for (const [id, r] of Object.entries(obj)) {
    if (!rules.some((x) => x.id === id)) continue;
    let c = counts.get(id);
    if (!c) counts.set(id, (c = { n: 0, nots: 0, t: new Map(), g: new Map() }));
    c.n += r.n; c.nots += r.nots;
    for (const [k, v] of r.t) c.t.set(k, (c.t.get(k) || 0) + v);
    for (const [k, v] of r.g) if (c.g.has(k) || c.g.size < 5000) c.g.set(k, (c.g.get(k) || 0) + v);
  }
}

/** Run jobs [{ rec, total, msg }] on a pool of parse workers (or inline when nested workers are unavailable). */
async function runPool(jobs, post, onMessage, phaseLabel) {
  const t0 = Date.now();
  const totalBytes = jobs.reduce((n, j) => n + j.total, 0);
  let lastPost = 0;
  const progress = (force) => {
    const now = Date.now();
    if (!force && now - lastPost < 250) return;
    lastPost = now;
    post({
      type: 'progress', phase: 'parse', label: phaseLabel, ms: now - t0, bytesTotal: totalBytes,
      bytesDone: jobs.reduce((n, j) => n + Math.min(j.bytes || 0, j.total), 0),
      filesDone: jobs.filter((j) => j.done).length, filesTotal: jobs.length,
      events: jobs.reduce((n, j) => n + (j.events || 0), 0), current: jobs.filter((j) => j.running).map((j) => j.rec.name)
    });
  };
  const handle = (job, d) => {
    if (d.type === 'progress') { job.bytes = d.bytes; job.events = d.events; progress(); return false; }
    onMessage(job, d);
    if (d.type === 'done' || d.type === 'error') { job.running = false; job.done = true; progress(true); return true; }
    return false;
  };
  const queue = jobs.slice().sort((a, b) => b.total - a.total);
  progress(true);
  if (typeof Worker !== 'undefined') {
    await Promise.all(Array.from({ length: poolSize(queue.length) }, () => new Promise((resolve) => {
      const w = new Worker('parse-worker.js');
      activeWorkers.push(w);
      const next = () => {
        const job = queue.shift();
        if (!job || cancelRequested) { w.terminate(); resolve(); return; }
        job.running = true;
        w.onmessage = (e) => { if (handle(job, e.data)) next(); };
        w.onerror = (err) => { err.preventDefault(); handle(job, { type: 'error', error: err.message || 'Error en el parser' }); next(); };
        w.postMessage(job.msg);
      };
      next();
    })));
    activeWorkers = [];
  } else {
    for (const job of queue) {
      if (cancelRequested) break;
      job.running = true;
      const m = job.msg;
      try {
        if (m.type === 'grep') {
          const counters = await I.grepFile(m.file, m.rules, m.upTo, { onProgress: (b) => handle(job, { type: 'progress', bytes: b, events: 0 }), shouldStop: () => cancelRequested });
          handle(job, { type: 'done', info: counters ? { counters } : null });
        } else {
          const info = await I.ingestFile(m.file, Object.assign({}, m.opts, {
            onBatch: (evs, defs) => handle(job, { type: 'batch', events: evs, defs }),
            onProgress: (b, n) => handle(job, { type: 'progress', bytes: b, events: n }),
            shouldStop: () => cancelRequested
          }));
          handle(job, { type: 'done', info });
        }
      } catch (err) { handle(job, { type: 'error', error: String(err.message || err) }); }
    }
  }
}

const srcOf = (rec) => (rec.remote ? rec.desc : rec.file);

async function addFiles({ files: list = [], remotes = [] }, post) {
  if (busy) throw new Error('Ya hay una carga en curso');
  busy = true; cancelRequested = false;
  try {
    const live = files.filter((f) => f.status !== 'removed');
    const known = new Set(live.map((f) => f.key));
    const jobs = [], skipped = [], unchanged = [];
    const newJob = (rec, opts, total, incremental = false) => {
      const job = { rec, total, staged: [], defs: [], incremental, msg: { type: 'ingest', fi: rec.fi, file: srcOf(rec), opts: Object.assign(opts, { rules }) } };
      jobs.push(job);
    };
    for (const file of list) {
      const key = `${file.name}|${file.size}`;
      if (known.has(key)) { skipped.push(file.name); continue; }
      known.add(key);
      const rec = { fi: files.length, key, file, remote: false, name: file.name, size: file.size, status: 'queued', events: 0 };
      files.push(rec);
      newJob(rec, { hold: false }, file.size);
    }
    for (const desc of remotes) {
      const d = Object.assign({ remote: true }, desc);
      const existing = live.find((f) => f.key === d.key);
      if (existing) {
        // `final`: the file was rotated away, nothing more will be appended -> flush what was held back
        const close = d.final && !existing.closed;
        if (existing.status !== 'ready' || existing.gz || (d.size <= existing.size && !close)) { unchanged.push(d.name); continue; }
        existing.pendingDesc = d;
        const t = existing.tail;
        newJob(existing, { from: t.resumeAt, mode: existing.mode, startLine: t.resumeLine, skip: t.emitted, hold: !close, countFrom: t.countedTo }, Math.max(1, d.size - t.resumeAt), true);
        if (close) existing.closing = true;
        // the worker must read the grown file
        jobs[jobs.length - 1].msg.file = d;
        continue;
      }
      known.add(d.key);
      const rec = { fi: files.length, key: d.key, desc: d, remote: true, sid: d.sid, cache: d.cache, name: d.name, size: d.size, status: 'queued', events: 0 };
      files.push(rec);
      newJob(rec, { hold: !d.gz }, d.size);
    }

    await runPool(jobs, post, (job, d) => {
      if (d.type === 'batch') {
        const map = job.defs;
        for (const [li, def] of d.defs) map[li] = internDef(def);
        for (const e of d.events) {
          e.fi = job.rec.fi;
          for (let i = 0; i < e.f.length; i++) e.f[i] = map[e.f[i]];
          e.f = internF(e.f);
          e.apps = internApps(e.apps);
          for (const k of INTERNED) e[k] = intern(e[k]);
          job.staged.push(e);
        }
      } else if (d.type === 'done') {
        job.info = d.info;
      } else if (d.type === 'error') {
        job.error = d.error;
      }
    }, 'Procesando');

    if (cancelRequested) {
      for (const j of jobs) if (!j.incremental) j.rec.status = 'removed';
      return { cancelled: true, summary: summary() };
    }

    post({ type: 'progress', phase: 'analyze', events: events.length + jobs.reduce((n, j) => n + j.staged.length, 0) });
    const fresh = [];
    for (const j of jobs) {
      const rec = j.rec, info = j.info;
      if (j.error || !info) {
        if (!j.incremental) { rec.status = j.error ? 'error' : 'cancelled'; rec.error = j.error; }
        else rec.error = j.error;
        continue;
      }
      for (const e of j.staged) fresh.push(e);
      mergeCounters(info.counters);
      if (j.incremental) {
        const grew = rec.pendingDesc.size > rec.size;
        rec.desc = rec.pendingDesc; rec.size = rec.desc.size; rec.name = rec.desc.name;
        rec.events += info.events; rec.lines = Math.max(rec.lines || 0, info.resumeLine || info.lines || 0); rec.updated = Date.now();
        if (rec.closing) { rec.closed = true; delete rec.closing; }
        else if (grew) delete rec.closed;
      } else {
        Object.assign(rec, { status: 'ready', gz: info.gz, mode: info.mode, format: info.format, lines: info.resumeLine || info.lines, events: info.events, ms: info.ms, updated: Date.now() });
      }
      delete rec.pendingDesc; delete rec.error;
      rec.tail = info.resumeAt != null
        ? { resumeAt: info.resumeAt, resumeLine: info.resumeLine, emitted: info.emitted, countedTo: info.countedTo }
        : { resumeAt: info.end, resumeLine: info.lines, emitted: [], countedTo: info.end };
    }
    if (fresh.length) {
      const cmp = (a, b) => (a.ts || 0) - (b.ts || 0) || a.fi - b.fi || a.ln - b.ln;
      fresh.sort(cmp);
      events = mergeSorted(events, fresh, cmp);
      reanalyze();
    }
    return {
      added: jobs.filter((j) => j.info && !j.error).map((j) => ({ name: j.rec.name, events: j.info.events, lines: j.rec.lines, incremental: j.incremental })),
      errors: jobs.filter((j) => j.error).map((j) => ({ name: j.rec.name, error: j.error })),
      skipped, unchanged, newEvents: fresh.length, summary: summary()
    };
  } finally {
    busy = false;
  }
}

// ---------- grep-like counters ----------
async function setRules({ rules: next }, post) {
  if (busy) throw new Error('Espera a que termine la carga en curso');
  const sig = (r) => `${r.pattern}\u0001${r.flags || ''}\u0001${r.group | 0}`;
  const prev = new Map(rules.map((r) => [r.id, sig(r)]));
  const changed = next.filter((r) => prev.get(r.id) !== sig(r));
  for (const id of [...counts.keys()]) if (!next.some((r) => r.id === id) || changed.some((r) => r.id === id)) counts.delete(id);
  rules = next.map((r) => ({ id: r.id, name: r.name, pattern: r.pattern, flags: r.flags || '', group: r.group | 0, color: r.color }));
  await rescan(changed, post);
  return queryCounters({});
}

async function rescan(list, post) {
  const ready = files.filter((f) => f.status === 'ready');
  if (!list.length || !ready.length) return;
  busy = true; cancelRequested = false;
  try {
    const jobs = ready.map((rec) => {
      const upTo = rec.tail ? rec.tail.countedTo : rec.size;
      return { rec, total: rec.gz ? rec.size : upTo, msg: { type: 'grep', fi: rec.fi, file: srcOf(rec), rules: list, upTo } };
    });
    await runPool(jobs, post, (job, d) => { if (d.type === 'done' && d.info) mergeCounters(d.info.counters); }, 'Contando');
  } finally {
    busy = false;
  }
}

function queryCounters({ from, to }) {
  let lo = Infinity, hi = -Infinity;
  for (const c of counts.values()) for (const k of c.t.keys()) { if (k < lo) lo = k; if (k > hi) hi = k; }
  if (from) lo = Math.max(lo, Math.floor(from / 60000));
  if (to) hi = Math.min(hi, Math.floor(to / 60000));
  const out = { rules: [], buckets: [], series: {}, range: null };
  const nb = lo <= hi ? Math.min(120, hi - lo + 1) : 0;
  const size = nb ? Math.ceil((hi - lo + 1) / nb) : 1;
  for (let i = 0; i < nb; i++) out.buckets.push((lo + i * size) * 60000);
  if (nb) out.range = { from: lo * 60000, to: (hi + 1) * 60000, bucketMs: size * 60000 };
  for (const r of rules) {
    const c = counts.get(r.id) || { n: 0, nots: 0, t: new Map(), g: new Map() };
    const s = new Array(nb).fill(0);
    let inRange = 0;
    for (const [k, v] of c.t) if (k >= lo && k <= hi) { s[Math.min(nb - 1, Math.floor((k - lo) / size))] += v; inRange += v; }
    out.series[r.id] = s;
    out.rules.push(Object.assign({}, r, { n: c.n, nots: c.nots, inRange, groups: [...c.g].sort((a, b) => b[1] - a[1]).slice(0, 15) }));
  }
  return out;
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

let devTel = new Map();     // device key -> phone number seen for that device
function reanalyze() {
  for (let i = 0; i < events.length; i++) events[i].id = i;
  flows = []; order = null; stats = null;
  if (!events.length) return;
  const r = A.analyzeCompact(events, F);
  flows = r.flows;
  order = r.order;
  stats = r.stats;
  devTel = new Map();
  for (const e of events) if (e.tel && !devTel.has(e.dev)) devTel.set(e.dev, e.tel);
}

// ---------- queries ----------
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
// Digit groups separated by spaces/dots/dashes are joined, so "+34 600 11 22 33" is one token
function tokens(q) { return q ? q.toLowerCase().replace(/(?<=[\d+])[\s.()-]+(?=[\d(])/g, '').split(/\s+/).filter(Boolean) : []; }
const digitsCache = new Map();
function digits(s) {
  let v = digitsCache.get(s);
  if (v === undefined) { v = s.replace(/\D/g, ''); if (digitsCache.size < 500000) digitsCache.set(s, v); }
  return v;
}
/** Phone match tolerant to formats: +34 600 11 22 33, 0034600112233, 600112233 */
function telMatches(tel, t) {
  if (!tel) return false;
  if (tel.toLowerCase().includes(t)) return true;
  const td = t.replace(/\D/g, '');
  return td.length >= 6 && td.length >= t.replace(/[\s+().-]/g, '').length && digits(tel).includes(td.replace(/^00/, ''));
}
function evMatches(e, toks) {
  if (!toks.length) return true;
  for (const t of toks) {
    if (telMatches(e.tel || devTel.get(e.dev), t) || (e.imei && e.imei.includes(t)) || (e.imsi && e.imsi.includes(t)) || lc(e.dev).includes(t) || (e.rid && e.rid.toLowerCase().includes(t)) ||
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
  return (e) => (!f || f.fam === 'all' || e.groups.includes(f.fam) || (f.fam === 'other' && !e.groups.length)) &&
    (!f || f.res === 'all' || (f.res === 'ok' ? e.ok : !e.ok)) &&
    e.sev >= minSev && evMatches(e, toks);
}
function topFinding(e) {
  let best = null;
  for (const i of e.f) if (!best || A.SEV_RANK[F[i].sev] > A.SEV_RANK[best.sev]) best = F[i];
  return best && best.sev !== 'ok' ? { sev: best.sev, title: best.title } : null;
}
const row = (e) => ({ id: e.id, ts: e.ts, sev: A.SEVS[e.sev], dev: e.dev, tel: e.tel || devTel.get(e.dev) || null, apps: e.apps, groups: e.groups, src: files[e.fi].name, rl: e.rl, st: e.st, lat: e.lat, top: topFinding(e) });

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
  const list = flows.filter((fl) => (out === 'all' || fl.outcome === out) && (fam === 'all' || fl.groups.includes(fam)) && (!ids || ids.has(fl.id)));
  list.sort((a, b) => OUT_ORDER[a.outcome] - OUT_ORDER[b.outcome] || (b.start || 0) - (a.start || 0));
  return {
    total: list.length,
    cards: list.slice(0, limit).map((fl) => ({
      id: fl.id, outcome: fl.outcome, model: fl.model, vendor: fl.vendor, device: fl.device, tel: fl.tel || devTel.get(fl.device) || null, n: fl.n,
      durationMs: fl.durationMs, start: fl.start, apps: fl.apps.slice(0, 5), groups: fl.groups, why: fl.rootCause ? fl.rootCause.title : null
    }))
  };
}

function queryFlow({ id }) {
  const fl = flows[id - 1];
  if (!fl) return null;
  return Object.assign({}, fl, {
    tel: fl.tel || devTel.get(fl.device) || null,
    events: A.flowEvents({ events, order }, fl, 80).map((e) => ({ id: e.id, ts: e.ts, src: files[e.fi].name, method: e.m, sev: A.SEVS[e.sev], rl: e.rl, rs: e.rs, pl: e.pl, st: e.st, lat: e.lat, ch: e.er === 1, eap: e.erc !== -1, sd: e.sd }))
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
  const parts = await I.readRanges(srcOf(rec), rec.gz, pairs, MAX_DETAIL_BYTES);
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

async function removeFile({ fi }, post) {
  if (busy) throw new Error('Espera a que termine la carga en curso');
  const rec = files[fi];
  if (!rec) return summary();
  rec.status = 'removed';
  rec.file = null; rec.desc = null; rec.tail = null;
  events = events.filter((e) => e.fi !== fi);
  reanalyze();
  if (rules.length) { counts.clear(); await rescan(rules, post); }
  return summary();
}

function clearAll() {
  if (busy) throw new Error('Espera a que termine la carga en curso');
  for (const f of files) { f.status = 'removed'; f.file = null; }
  events = []; flows = []; order = null; stats = null; counts.clear(); devTel = new Map();
  F = []; defIndex.clear(); strings.clear(); appSets.clear(); fSets.clear(); lcCache.clear(); appsHay.clear();
  return summary();
}

// ---------- incidents ----------
const STAGE_LABEL = { auth: 'Autenticación', config: 'Configuración', eligibility: 'Elegibilidad', subscription: 'Suscripción', download: 'Descarga' };
function primaryFinding(e, minSev) {
  let best = null, br = -1, bs = -1;
  for (const i of e.f) {
    const d = F[i], r = A.SEV_RANK[d.sev];
    if (r < minSev) continue;
    const sp = /^(HTTP-|LAT-)/.test(d.code) ? 0 : 1;
    if (r > br || (r === br && sp > bs)) { best = d; br = r; bs = sp; }
  }
  return best;
}
const CODE_STAGE = [[/^(EAP-|FLOW-RESYNC|FLOW-EAP|HTTP-511|HTTP-403|APPLE-.*auth)/i, 'auth'], [/Eligibility|^ENT-|^VERS-|^REQ-/, 'eligibility'],
  [/^OP-|^SUB-|^SVC-/, 'subscription'], [/AddrStatus|TC_Status|ProvStatus/, 'config']];
function failPoint(e, d) {
  const fl = flows[e.fl - 1];
  if (fl) for (const k of ['auth', 'config', 'eligibility', 'subscription', 'download']) if (fl.stages[k] === 'fail') return STAGE_LABEL[k];
  if (d) for (const [re, k] of CODE_STAGE) if (re.test(d.code)) return STAGE_LABEL[k] + ' · ' + e.rl;
  return e.rl;
}
function queryIncidents({ from, to, minSev = 3, code = null, q = '', limit = 300 }) {
  const toks = tokens(q);
  const idx = [];
  const byCode = new Map();
  for (const e of events) {
    if (e.sev < minSev || (from && (!e.ts || e.ts < from)) || (to && (!e.ts || e.ts >= to))) continue;
    if (toks.length && !evMatches(e, toks)) continue;
    const d = primaryFinding(e, minSev);
    if (!d) continue;
    idx.push(e.id);
    const g = byCode.get(d.code) || { code: d.code, title: d.title.replace(/\d+ ms|\(\d+s\)/g, '…'), sev: d.sev, count: 0 };
    g.count++;
    byCode.set(d.code, g);
  }
  const codes = [...byCode.values()].sort((a, b) => b.count - a.count);
  const top = codes.slice(0, 8).map((c) => c.code);
  let lo = from || null, hi = to || null;
  for (const id of idx) { const t = events[id].ts; if (!t) continue; if (!from && (lo === null || t < lo)) lo = t; if (!to && (hi === null || t > hi)) hi = t; }
  const buckets = [];
  if (lo !== null && hi !== null) {
    const span = Math.max(hi - lo, 60000), nb = 60, size = Math.ceil(span / nb);
    for (let i = 0; i < nb; i++) buckets.push({ t: lo + i * size, size, values: new Array(top.length + 1).fill(0) });
    for (const id of idx) {
      const e = events[id];
      if (!e.ts) continue;
      const b = buckets[Math.min(nb - 1, Math.floor((e.ts - lo) / size))];
      const k = top.indexOf(primaryFinding(e, minSev).code);
      b.values[k < 0 ? top.length : k]++;
    }
  }
  const rows = [];
  for (let i = idx.length - 1; i >= 0 && rows.length < limit; i--) {
    const e = events[idx[i]];
    const d = primaryFinding(e, minSev);
    if (code && d.code !== code) continue;
    rows.push({ id: e.id, ts: e.ts, sev: d.sev, code: d.code, title: d.title, dev: e.dev, tel: e.tel || devTel.get(e.dev) || null, imei: e.imei,
      apps: e.apps, rl: e.rl, st: e.st, failAt: failPoint(e, d), flowId: e.fl });
  }
  return { total: idx.length, codes, top, buckets, rows, range: lo !== null ? { from: lo, to: hi } : null };
}

// ---------- RPC ----------
const handlers = {
  add: (d, post) => addFiles(d, post),
  refresh: (d, post) => addFiles({ remotes: d.remotes }, post),
  rules: (d, post) => setRules(d, post),
  counters: queryCounters,
  incidents: queryIncidents,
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
