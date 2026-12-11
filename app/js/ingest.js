/* ES Lens — streaming ingestion of a log File (plain or gzip) into compact events.
 * Never materialises the whole file: reads chunks, splits lines on byte boundaries and keeps
 * byte offsets so the original record can be re-read from disk on demand. */
(function (root) {
  'use strict';
  const P = root.ESParser, A = root.ESAnalyzer;
  const BATCH = 5000;
  const PROGRESS_MS = 200;

  async function isGzip(file) {
    const b = new Uint8Array(await file.slice(0, 2).arrayBuffer());
    return b[0] === 0x1f && b[1] === 0x8b;
  }

  function byteStream(file, gz, onCompressed) {
    const src = file.stream();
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
      // Pure ASCII: character offsets == byte offsets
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

  async function eachLine(stream, onLine, onBytes, shouldStop) {
    const reader = stream.getReader();
    let carry = null, base = 0, first = true;
    for (;;) {
      if (shouldStop()) { await reader.cancel(); return false; }
      const { done, value } = await reader.read();
      if (done) break;
      let buf = value;
      if (carry) { buf = new Uint8Array(carry.length + value.length); buf.set(carry); buf.set(value, carry.length); }
      if (first && buf.length >= 3) {
        first = false;
        if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) { buf = buf.subarray(3); base = 3; }
      }
      const last = buf.lastIndexOf(10);
      if (last < 0) { carry = buf.slice(); continue; }
      emitLines(buf.subarray(0, last + 1), base, onLine);
      base += last + 1;
      carry = last + 1 < buf.length ? buf.slice(last + 1) : null;
      onBytes(base);
    }
    if (carry && carry.length) emitLines(carry, base, onLine);
    return true;
  }

  /**
   * Parse one file. Calls onBatch(compactEvents, newFindingDefs) every BATCH events.
   * Finding ids in compact events are local to this file and resolved through the defs.
   */
  async function ingestFile(file, { onBatch, onProgress, shouldStop = () => false }) {
    const t0 = Date.now();
    const gz = await isGzip(file);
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
    const parser = P.createStream(file.name, (ev) => {
      A.analyzeEvent(ev);
      batch.push(A.compact(ev, fid));
      count++;
      if (batch.length >= BATCH) flush();
    });
    const stream = byteStream(file, gz, gz ? progress : null);
    const finished = await eachLine(stream, (l, s, e) => parser.push(l, s, e), gz ? () => {} : progress, shouldStop);
    if (!finished) return null;
    const info = parser.end();
    flush();
    onProgress(file.size, count);
    return Object.assign(info, { events: count, gz, ms: Date.now() - t0 });
  }

  /** Read byte ranges [[s,e],...] (offsets of the decompressed content for .gz). */
  async function readRanges(file, gz, ranges, maxBytes) {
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

  root.ESIngest = { ingestFile, readRanges, isGzip };
})(typeof self !== 'undefined' ? self : this);
