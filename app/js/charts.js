/* ES Lens — lightweight SVG charts. All labels must be passed through esc() by callers or here. */
(function (root) {
  'use strict';
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => (n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e4 ? (n / 1e3).toFixed(1) + 'k' : String(n));

  function donut(items, { size = 150, thick = 20, center = '', sub = '' } = {}) {
    const total = items.reduce((s, i) => s + i.value, 0) || 1;
    const r = size / 2 - thick / 2 - 2, c = 2 * Math.PI * r;
    let off = 0;
    const segs = items.map((i, idx) => {
      const len = (i.value / total) * c;
      const s = `<circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="${esc(i.color)}" stroke-width="${thick}"
        stroke-dasharray="${Math.max(len - 2, 0.01)} ${c}" stroke-dashoffset="${-off}" transform="rotate(-90 ${size / 2} ${size / 2})"
        data-tip="${esc(i.label)}: ${i.value} (${((i.value / total) * 100).toFixed(1)}%)" style="transition:stroke-dasharray 1s ${idx * 60}ms"/>`;
      off += len;
      return s;
    }).join('');
    return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
      <circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="#1a1f45" stroke-width="${thick}"/>${segs}
      <text x="50%" y="48%" text-anchor="middle" style="font-size:22px;font-weight:800;fill:#e8ecff">${esc(center)}</text>
      <text x="50%" y="62%" text-anchor="middle">${esc(sub)}</text></svg>`;
  }

  function gauge(pct, { size = 58, color } = {}) {
    const r = size / 2 - 5, c = 2 * Math.PI * r;
    const col = color || (pct >= 0.95 ? '#36e2b4' : pct >= 0.85 ? '#ffc35c' : '#ff5d7a');
    return `<svg class="gauge" width="${size}" height="${size}"><circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="#1a1f45" stroke-width="6"/>
      <circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="${col}" stroke-width="6" stroke-linecap="round"
      stroke-dasharray="${c * pct} ${c}" transform="rotate(-90 ${size / 2} ${size / 2})"/></svg>`;
  }

  function timeline(buckets, { h = 190 } = {}) {
    if (!buckets.length) return '<div class="empty-mini">Sin marcas temporales</div>';
    const W = 1000, pad = { l: 36, r: 8, t: 10, b: 24 };
    const max = Math.max(1, ...buckets.map((b) => b.ok + b.err));
    const bw = (W - pad.l - pad.r) / buckets.length;
    const y = (v) => pad.t + (h - pad.t - pad.b) * (1 - v / max);
    let s = '';
    for (let i = 0; i <= 4; i++) {
      const v = Math.round((max * i) / 4), yy = y(v);
      s += `<line x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}" stroke="#1a1f45"/><text x="${pad.l - 6}" y="${yy + 4}" text-anchor="end">${fmt(v)}</text>`;
    }
    const t0 = buckets[0].t, t1 = buckets[buckets.length - 1].t;
    const span = t1 - t0;
    buckets.forEach((b, i) => {
      const x = pad.l + i * bw + 1.5, w = Math.max(bw - 3, 1);
      const tip = `${new Date(b.t).toLocaleString()}<br>✔ ${b.ok} correctos · ✖ ${b.err} con error`;
      const yOk = y(b.ok), yAll = y(b.ok + b.err);
      s += `<g data-tip="${esc(tip)}" data-html="1" class="bar-anim" style="animation-delay:${i * 8}ms">
        <rect x="${x}" y="${pad.t}" width="${w}" height="${h - pad.t - pad.b}" fill="transparent"/>
        <rect x="${x}" y="${yOk}" width="${w}" height="${h - pad.b - yOk}" rx="2" fill="url(#gok)"/>
        ${b.err ? `<rect x="${x}" y="${yAll}" width="${w}" height="${yOk - yAll}" rx="2" fill="#ff5d7a"/>` : ''}</g>`;
      if (i % 10 === 0) {
        const d = new Date(b.t);
        const lbl = span > 2 * 86400000 ? d.toLocaleDateString() : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        s += `<text x="${x}" y="${h - 6}">${esc(lbl)}</text>`;
      }
    });
    return `<svg viewBox="0 0 ${W} ${h}" width="100%" height="${h}" preserveAspectRatio="none">
      <defs><linearGradient id="gok" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#00d4ff"/><stop offset="1" stop-color="#7c5cff"/></linearGradient></defs>${s}</svg>`;
  }

  function vbars(items, { h = 170 } = {}) {
    if (!items.length) return '<div class="empty-mini">Sin datos</div>';
    const W = 420, pad = { l: 8, r: 8, t: 18, b: 22 };
    const max = Math.max(1, ...items.map((i) => i.value));
    const bw = (W - pad.l - pad.r) / items.length;
    return `<svg viewBox="0 0 ${W} ${h}" width="100%" height="${h}">${items.map((it, i) => {
      const bh = ((h - pad.t - pad.b) * it.value) / max;
      const x = pad.l + i * bw + bw * 0.18, w = bw * 0.64, yy = h - pad.b - bh;
      return `<g data-tip="${esc(it.tip || it.label + ': ' + it.value)}"><rect class="bar-anim" style="animation-delay:${i * 50}ms" x="${x}" y="${yy}" width="${w}" height="${bh}" rx="5" fill="${esc(it.color)}"/>
        <text x="${x + w / 2}" y="${yy - 5}" text-anchor="middle" style="fill:#d6dcff;font-weight:700">${fmt(it.value)}</text>
        <text x="${x + w / 2}" y="${h - 6}" text-anchor="middle">${esc(it.label)}</text></g>`;
    }).join('')}</svg>`;
  }

  function hbars(items) {
    const max = Math.max(1, ...items.map((i) => i.value));
    return `<div class="hbar">${items.map((i) => `<span class="trunc" title="${esc(i.label)}">${i.html || esc(i.label)}</span>
      <div class="track"><div class="fill" style="width:${(i.value / max) * 100}%;${i.color ? `background:${esc(i.color)}` : ''}"></div></div>
      <b>${esc(i.right ?? fmt(i.value))}</b>`).join('')}</div>`;
  }

  function spark(values, { w = 120, h = 30, color = '#7c5cff' } = {}) {
    if (values.length < 2) return '';
    let max = 1;
    for (const v of values) if (v > max) max = v;
    const pts = values.map((v, i) => `${(i / (values.length - 1)) * w},${h - (v / max) * (h - 2) - 1}`).join(' ');
    return `<svg width="${w}" height="${h}"><polyline points="${pts}" fill="none" stroke="${esc(color)}" stroke-width="1.6"/></svg>`;
  }

  const tlabel = (t, span) => {
    const d = new Date(t);
    return span > 2 * 86400000 ? d.toLocaleDateString([], { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  };

  /** Stacked bars. buckets: [{ t, size, values: [] }], series: [{ label, color }]. Bars carry data-zoom="from,to". */
  function stacked(buckets, series, { h = 240 } = {}) {
    if (!buckets.length) return '<div class="empty-mini">Sin incidencias en el periodo</div>';
    const W = 1000, pad = { l: 40, r: 8, t: 10, b: 24 };
    let max = 1;
    for (const b of buckets) { const s = b.values.reduce((a, v) => a + v, 0); if (s > max) max = s; }
    const bw = (W - pad.l - pad.r) / buckets.length;
    const y = (v) => pad.t + (h - pad.t - pad.b) * (1 - v / max);
    const span = buckets[buckets.length - 1].t - buckets[0].t;
    let s = '';
    for (let i = 0; i <= 4; i++) {
      const v = Math.round((max * i) / 4), yy = y(v);
      s += `<line x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}" stroke="#1a1f45"/><text x="${pad.l - 6}" y="${yy + 4}" text-anchor="end">${fmt(v)}</text>`;
    }
    buckets.forEach((b, i) => {
      const x = pad.l + i * bw + 1.5, w = Math.max(bw - 3, 1);
      let acc = 0, rects = '';
      const tipRows = [];
      b.values.forEach((v, k) => {
        if (!v) return;
        const y1 = y(acc + v), y0 = y(acc);
        rects += `<rect x="${x}" y="${y1}" width="${w}" height="${Math.max(y0 - y1, 0.5)}" fill="${esc(series[k].color)}"/>`;
        tipRows.push(`<i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${esc(series[k].color)}"></i> ${esc(series[k].label)}: <b>${v}</b>`);
        acc += v;
      });
      const tip = `${esc(new Date(b.t).toLocaleString())} → ${esc(new Date(b.t + b.size).toLocaleTimeString())}<br>${tipRows.join('<br>') || 'Sin incidencias'}${acc ? '<br><span style="opacity:.7">clic para ampliar</span>' : ''}`;
      s += `<g class="bar-anim zoomable" style="animation-delay:${i * 8}ms" data-tip="${esc(tip)}" data-html="1" data-zoom="${b.t},${b.t + b.size}">
        <rect x="${x}" y="${pad.t}" width="${w}" height="${h - pad.t - pad.b}" fill="transparent"/>${rects}</g>`;
      if (i % 10 === 0) s += `<text x="${x}" y="${h - 6}">${esc(tlabel(b.t, span))}</text>`;
    });
    return `<svg viewBox="0 0 ${W} ${h}" width="100%" height="${h}" preserveAspectRatio="none">${s}</svg>`;
  }

  /** Multi-line time series. times: [t], series: [{ label, color, values }]. */
  function lines(times, series, { h = 240 } = {}) {
    if (!times.length || !series.length) return '<div class="empty-mini">Sin datos en el periodo</div>';
    const W = 1000, pad = { l: 40, r: 8, t: 10, b: 24 };
    let max = 1;
    for (const sr of series) for (const v of sr.values) if (v > max) max = v;
    const n = times.length;
    const x = (i) => pad.l + (n === 1 ? 0 : (i / (n - 1)) * (W - pad.l - pad.r));
    const y = (v) => pad.t + (h - pad.t - pad.b) * (1 - v / max);
    const span = times[n - 1] - times[0];
    let s = '';
    for (let i = 0; i <= 4; i++) {
      const v = Math.round((max * i) / 4), yy = y(v);
      s += `<line x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}" stroke="#1a1f45"/><text x="${pad.l - 6}" y="${yy + 4}" text-anchor="end">${fmt(v)}</text>`;
    }
    for (let i = 0; i < n; i += Math.max(1, Math.round(n / 8))) s += `<text x="${x(i)}" y="${h - 6}" text-anchor="middle">${esc(tlabel(times[i], span))}</text>`;
    for (const sr of series) {
      const pts = sr.values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ');
      s += `<polyline points="${x(0)},${y(0)} ${pts} ${x(n - 1)},${y(0)}" fill="${esc(sr.color)}" opacity=".08"/>`;
      s += `<polyline class="line-anim" points="${pts}" fill="none" stroke="${esc(sr.color)}" stroke-width="2" stroke-linejoin="round"/>`;
    }
    const step = (W - pad.l - pad.r) / Math.max(1, n - 1);
    for (let i = 0; i < n; i++) {
      const tip = `${esc(new Date(times[i]).toLocaleString())}<br>` + series.map((sr) => `<i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:${esc(sr.color)}"></i> ${esc(sr.label)}: <b>${sr.values[i]}</b>`).join('<br>');
      s += `<rect x="${x(i) - step / 2}" y="${pad.t}" width="${step}" height="${h - pad.t - pad.b}" fill="transparent" data-tip="${esc(tip)}" data-html="1"/>`;
    }
    return `<svg viewBox="0 0 ${W} ${h}" width="100%" height="${h}" preserveAspectRatio="none">${s}</svg>`;
  }

  root.ESCharts = { donut, gauge, timeline, vbars, hbars, spark, stacked, lines, esc, fmt };
})(this);
