/* ES Lens — streaming ingestion of a log (local File or remote file served with HTTP Range).
 * Never materialises the whole file: reads chunks, splits lines on byte boundaries and keeps byte
 * offsets so the original record can be re-read on demand. Supports resuming a growing file
 * (live tailing) and grep-like counters evaluated on every line. */
(function (root) {
  'use strict';
  const P = root.ESParser, A = root.ESAnalyzer;
  const BATCH = 5000;
  const PROGRESS_MS = 200;

  // ---------- remote cache file (same surface as Blob: size, slice, stream, text, arrayBuffer) ----------
  class RemoteBlob {
    constructor(url, start, end, name) {
      this.url = url; this.start = start; this.end = end; this.name = name;
      this.size = Math.max(0, end - start);
    }
    slice(s = 0, e = this.size) {
      return new RemoteBlob(this.url, this.start + Math.min(s, this.size), this.start + Math.min(e, this.size), this.name);
    }
    async _fetch() {
      const r = await fetch(this.url, { credentials: 'same-origin', headers: { Range: `bytes=${this.start}-${this.end - 1}` } });
      if (r.status !== 206 && !(r.status === 200 && this.start === 0)) {
        const detail = (r.headers.get('Content-Type') || '').includes('application/json') ? (await r.json()).error : `HTTP ${r.status}`;
        throw new Error(`${detail || `HTTP ${r.status}`} leyendo ${this.name}`);
      }
      if (Number(r.headers.get('Content-Length')) !== this.size) throw new Error(`Tamaño inesperado leyendo ${this.name}`);
      return r;
    }
    async arrayBuffer() {
      if (!this.size) return new ArrayBuffer(0);
      const data = await (await this._fetch()).arrayBuffer();
      if (data.byteLength !== this.size) throw new Error(`Lectura incompleta de ${this.name}`);
      return data;
    }
    async text() { return new TextDecoder().decode(await this.arrayBuffer()); }
    stream() {
      if (!this.size) return new ReadableStream({ start(c) { c.close(); } });
      const pending = this._fetch();
      let reader = null, received = 0;
      const expected = this.size, name = this.name;
      return new ReadableStream({
        async pull(ctl) {
          if (!reader) reader = (await pending).body.getReader();
          const { done, value } = await reader.read();
          if (done) {
            if (received !== expected) throw new Error(`Lectura incompleta de ${name}`);
            ctl.close();
          } else { received += value.byteLength; ctl.enqueue(value); }
        },
        cancel() { if (reader) reader.cancel(); }
      });
    }
  }
  /** Workers receive plain descriptors for remote files; turn them back into blobs. */
  const asBlob = (f) => (f && f.remote ? new RemoteBlob(f.url, 0, f.size, f.name) : f);

  async function isGzip(file) {
    const b = new Uint8Array(await file.slice(0, 2).arrayBuffer());
    return b[0] === 0x1f && b[1] === 0x8b;
  }

  function byteStream(blob, gz, onCompressed) {
    const src = blob.stream();
    if (!gz) return src;
    if (typeof DecompressionStream === 'undefined') throw new Error('Este navegador no soporta descomprimir .gz');
    let seen = 0;
    const counter = new TransformStream({ transform(chunk, ctl) { seen += chunk.byteLength; if (onCompressed) onCompressed(seen); ctl.enqueue(chunk); } });
    return src.pipeThrough(counter).pipeThrough(new DecompressionStream('gzip'));
  }

  const decoder = new TextDecoder();

  // Emit every line contained in `bytes` (which ends with \n unless it is the file tail).
  function emitLines(bytes, base, onLine) {
    const str = decoder.decode(bytes);
    if (str.length === bytes.length) {
      let pos = 0;
      while (pos < str.length) {
        let nl = str.indexOf('\n', pos);
        if (nl < 0) nl = str.length;
        let line = str.slice(pos, nl);
        if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
        onLine(line, base + pos, base + nl);
        pos = nl + 1;
      }
      return;
    }
    // Multi-byte or invalid UTF-8: locate newlines on the bytes and decode line by line
    let pos = 0;
    while (pos < bytes.length) {
      let nl = bytes.indexOf(10, pos);
      if (nl < 0) nl = bytes.length;
      let line = decoder.decode(bytes.subarray(pos, nl));
      if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
      onLine(line, base + pos, base + nl);
      pos = nl + 1;
    }
  }

  /** Returns { finished, end, tailStart }. With holdTail, an unterminated last line is not emitted. */
  async function eachLine(stream, onLine, onBytes, shouldStop, base0 = 0, holdTail = false) {
    const reader = stream.getReader();
    let carry = null, base = base0, first = base0 === 0;
    for (;;) {
      if (shouldStop()) { await reader.cancel(); return { finished: false }; }
      const { done, value } = await reader.read();
      if (done) break;
      let buf = value;
      if (carry) { buf = new Uint8Array(carry.length + value.length); buf.set(carry); buf.set(value, carry.length); }
      if (first && buf.length >= 3) {
        first = false;
        if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) { buf = buf.subarray(3); base += 3; }
      }
      const last = buf.lastIndexOf(10);
      if (last < 0) { carry = buf.slice(); continue; }
      emitLines(buf.subarray(0, last + 1), base, onLine);
      base += last + 1;
      carry = last + 1 < buf.length ? buf.slice(last + 1) : null;
      onBytes(base - base0);
    }
    const tail = carry ? carry.length : 0;
    if (tail && !holdTail) emitLines(carry, base, onLine);
    return { finished: true, end: base + tail, tailStart: holdTail && tail ? base : base + tail };
  }

  // ---------- grep-like counters ----------
  function compileRules(rules) {
    return (rules || []).map((r) => {
      try { return { id: r.id, re: new RegExp(r.pattern, r.flags || ''), group: r.group | 0 }; } catch { return null; }
    }).filter(Boolean);
  }
  function createCounter(rules) {
    const compiled = compileRules(rules);
    const C = new Map(compiled.map((r) => [r.id, { n: 0, nots: 0, t: new Map(), g: new Map() }]));
    const year = new Date().getUTCFullYear();
    let headCand = null, headFor = null, headTs = null;
    return {
      active: compiled.length > 0,
      line(l) {
        const c0 = l.charCodeAt(0);
        if (c0 === 91 || (c0 >= 48 && c0 <= 57)) headCand = l;  // '[' or digit: possible timestamped line
        for (const r of compiled) {
          const m = r.re.exec(l);
          if (!m) continue;
          const c = C.get(r.id);
          c.n++;
          if (headCand !== headFor) { headFor = headCand; headTs = headCand ? P.parseTs(headCand.slice(0, 64), year) : null; }
          if (headTs) { const k = Math.floor(headTs / 60000); c.t.set(k, (c.t.get(k) || 0) + 1); } else c.nots++;
          if (r.group && m[r.group] !== undefined && (c.g.has(m[r.group]) || c.g.size < 5000)) c.g.set(m[r.group], (c.g.get(m[r.group]) || 0) + 1);
        }
      },
      result() {
        const out = {};
        for (const [id, c] of C) out[id] = { n: c.n, nots: c.nots, t: [...c.t], g: [...c.g] };
        return out;
      }
    };
  }

  /**
   * Parse a file (or the part of it from `from`). Calls onBatch(compactEvents, newFindingDefs).
   * Options for live files: hold (keep unfinished requests/records/last line for next time),
   * mode/startLine/skip (resume state), countFrom (only count lines starting at/after it), rules.
   */
  async function ingestFile(src, { onBatch, onProgress, shouldStop = () => false, from = 0, mode, startLine = 0, skip, hold = false, countFrom = 0, rules } = {}) {
    const file = asBlob(src);
    const t0 = Date.now();
    const gz = await isGzip(file);
    if (gz) { from = 0; hold = false; mode = undefined; startLine = 0; skip = null; countFrom = 0; }
    const defs = new Map();
    let newDefs = [], batch = [], count = 0, lastProgress = 0;
    const fid = (f) => {
      const k = [f.sev, f.code, f.title, f.detail, f.fix, f.spec].join('\u0001');
      let i = defs.get(k);
      if (i === undefined) { i = defs.size; defs.set(k, i); newDefs.push([i, f]); }
      return i;
    };
    const flush = () => {
      if (!batch.length && !newDefs.length) return;
      onBatch(batch, newDefs);
      batch = []; newDefs = [];
    };
    const progress = (b) => {
      const now = Date.now();
      if (now - lastProgress >= PROGRESS_MS) { lastProgress = now; onProgress(b, count); }
    };
    const parser = P.createStream(src.name || file.name, (ev) => {
      A.analyzeEvent(ev);
      batch.push(A.compact(ev, fid));
      count++;
      if (batch.length >= BATCH) flush();
    }, { mode, startLine, skip });
    const counter = createCounter(rules);
    const onLine = counter.active
      ? (l, s, e) => { parser.push(l, s, e); if (s >= countFrom) counter.line(l); }
      : (l, s, e) => parser.push(l, s, e);
    const stream = byteStream(from ? file.slice(from) : file, gz, gz ? progress : null);
    const r = await eachLine(stream, onLine, gz ? () => {} : progress, shouldStop, from, hold);
    if (!r.finished) return null;
    const info = parser.end({ hold, tailAt: r.tailStart });
    flush();
    onProgress(file.size - from, count);
    return Object.assign(info, {
      events: count, gz, ms: Date.now() - t0, end: r.end, countedTo: r.tailStart, counters: counter.result()
    });
  }

  /** Re-evaluate counters over a whole file without parsing events (rule added/edited). */
  async function grepFile(src, rules, upTo, { onProgress = () => {}, shouldStop = () => false } = {}) {
    const file = asBlob(src);
    const gz = await isGzip(file);
    const counter = createCounter(rules);
    const limit = gz ? Infinity : upTo;
    let last = 0;
    const r = await eachLine(byteStream(gz ? file : file.slice(0, limit), gz), (l, s) => { if (s < limit) counter.line(l); },
      (b) => { const now = Date.now(); if (now - last > PROGRESS_MS) { last = now; onProgress(b); } }, shouldStop, 0, !gz);
    return r.finished ? counter.result() : null;
  }

  /** Read byte ranges [[s,e],...] (offsets of the decompressed content for .gz). */
  async function readRanges(src, gz, ranges, maxBytes) {
    const file = asBlob(src);
    const lim = ranges.map(([s, e]) => [s, Math.min(e, s + maxBytes), e > s + maxBytes]);
    if (!gz) return Promise.all(lim.map(async ([s, e, cut]) => ({ text: await file.slice(s, e).text(), cut })));
    const out = lim.map(() => []);
    const end = Math.max(...lim.map((r) => r[1]));
    const reader = byteStream(file, true).getReader();
    let pos = 0;
    while (pos < end) {
      const { done, value } = await reader.read();
      if (done) break;
      const cStart = pos, cEnd = pos + value.length;
      lim.forEach(([s, e], i) => {
        const a = Math.max(s, cStart), b = Math.min(e, cEnd);
        if (a < b) out[i].push(value.slice(a - cStart, b - cStart));
      });
      pos = cEnd;
    }
    await reader.cancel();
    return out.map((parts, i) => {
      const len = parts.reduce((n, p) => n + p.length, 0);
      const buf = new Uint8Array(len);
      let o = 0;
      for (const p of parts) { buf.set(p, o); o += p.length; }
      return { text: decoder.decode(buf), cut: lim[i][2] };
    });
  }

  root.ESIngest = { ingestFile, grepFile, readRanges, isGzip, RemoteBlob, asBlob };
})(typeof self !== 'undefined' ? self : this);
