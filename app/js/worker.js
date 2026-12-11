importScripts('spec.js', 'parser.js', 'analyzer.js');

self.onmessage = (e) => {
  try {
    const events = [];
    const meta = [];
    for (const f of e.data.files) {
      self.postMessage({ progress: `Parseando ${f.name}…` });
      const r = self.ESParser.parse(f.text, f.name);
      for (const ev of r.events) events.push(ev);
      meta.push({ name: f.name, size: f.text.length, format: r.format, lines: r.lines, events: r.events.length, ms: r.ms });
    }
    self.postMessage({ progress: `Analizando ${events.length} eventos…` });
    const res = self.ESAnalyzer.analyze(events);
    self.postMessage({ done: true, meta, ...res });
  } catch (err) {
    self.postMessage({ error: String(err && err.stack || err) });
  }
};
