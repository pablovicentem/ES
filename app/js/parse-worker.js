importScripts('spec.js', 'parser.js', 'analyzer.js', 'ingest.js');

let stop = false;
self.onmessage = async (e) => {
  const d = e.data;
  if (d.type === 'stop') { stop = true; return; }
  try {
    if (d.type === 'ingest') {
      const info = await self.ESIngest.ingestFile(d.file, Object.assign({}, d.opts, {
        onBatch: (events, defs) => self.postMessage({ type: 'batch', fi: d.fi, events, defs }),
        onProgress: (bytes, events) => self.postMessage({ type: 'progress', fi: d.fi, bytes, events }),
        shouldStop: () => stop
      }));
      self.postMessage({ type: 'done', fi: d.fi, info });
    } else if (d.type === 'grep') {
      const counters = await self.ESIngest.grepFile(d.file, d.rules, d.upTo, {
        onProgress: (bytes) => self.postMessage({ type: 'progress', fi: d.fi, bytes, events: 0 }),
        shouldStop: () => stop
      });
      self.postMessage({ type: 'done', fi: d.fi, info: counters ? { counters } : null });
    }
  } catch (err) {
    self.postMessage({ type: 'error', fi: d.fi, error: String((err && err.message) || err) });
  }
};
