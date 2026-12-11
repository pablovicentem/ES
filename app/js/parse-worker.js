importScripts('spec.js', 'parser.js', 'analyzer.js', 'ingest.js');

let stop = false;
self.onmessage = async (e) => {
  const d = e.data;
  if (d.type === 'stop') { stop = true; return; }
  if (d.type !== 'ingest') return;
  try {
    const info = await self.ESIngest.ingestFile(d.file, {
      onBatch: (events, defs) => self.postMessage({ type: 'batch', fi: d.fi, events, defs }),
      onProgress: (bytes, events) => self.postMessage({ type: 'progress', fi: d.fi, bytes, events }),
      shouldStop: () => stop
    });
    self.postMessage({ type: 'done', fi: d.fi, info });
  } catch (err) {
    self.postMessage({ type: 'error', fi: d.fi, error: String((err && err.message) || err) });
  }
};
