// Dependency-free SVG charts (CSP-friendly: everything is served from 'self').
(function () {
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const fmt = new Intl.NumberFormat('es-ES', { notation: 'compact', maximumFractionDigits: 1 });
  const fmtFull = new Intl.NumberFormat('es-ES');
  const compact = (n) => (Number.isFinite(n) ? fmt.format(n) : '—');
  const full = (n) => (Number.isFinite(n) ? fmtFull.format(n) : '—');
  function bytes(n) {
    if (!Number.isFinite(n)) return '—';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0; let value = n;
    while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
    return `${value.toFixed(value >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
  }
  function niceMax(v) {
    if (v <= 0) return 1;
    const p = 10 ** Math.floor(Math.log10(v));
    return [1, 2, 2.5, 5, 10].map((m) => m * p).find((m) => m >= v);
  }

  /**
   * Multi-series area/line chart with crosshair tooltip.
   * series: [{ name, color, values:number[], fill?:boolean }]  labels: string[]
   */
  function timeSeries(container, { labels, series, height = 220, formatLabel = (l) => l, stacked = false, yFormat = compact }) {
    if (!container) return;
    if (!labels.length) { container.innerHTML = '<div class="empty">Sin datos en el intervalo.</div>'; return; }
    const width = Math.max(320, container.clientWidth || 600);
    const pad = { l: 44, r: 12, t: 12, b: 26 };
    const w = width - pad.l - pad.r;
    const h = height - pad.t - pad.b;
    const stackedValues = series.map((s, si) => s.values.map((v, i) => (stacked ? series.slice(0, si + 1).reduce((acc, x) => acc + (x.values[i] || 0), 0) : v || 0)));
    const max = niceMax(Math.max(1, ...stackedValues.flat()));
    const x = (i) => pad.l + (labels.length === 1 ? w / 2 : (i / (labels.length - 1)) * w);
    const y = (v) => pad.t + h - (v / max) * h;
    const grid = [0, 0.25, 0.5, 0.75, 1].map((f) => `<line x1="${pad.l}" x2="${pad.l + w}" y1="${y(max * f)}" y2="${y(max * f)}" class="ch-grid"/><text x="${pad.l - 6}" y="${y(max * f) + 3}" class="ch-axis" text-anchor="end">${esc(yFormat(max * f))}</text>`).join('');
    const tickEvery = Math.max(1, Math.ceil(labels.length / 7));
    const ticks = labels.map((l, i) => (i % tickEvery === 0 ? `<text x="${x(i)}" y="${height - 7}" class="ch-axis" text-anchor="middle">${esc(formatLabel(l, true))}</text>` : '')).join('');
    const paths = series.map((s, si) => {
      const vals = stackedValues[si];
      const prev = stacked && si > 0 ? stackedValues[si - 1] : null;
      const line = vals.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('');
      const base = prev ? prev.map((v, i) => `L${x(i).toFixed(1)},${y(v).toFixed(1)}`).reverse().join('') : `L${x(vals.length - 1)},${y(0)}L${x(0)},${y(0)}`;
      const area = s.fill !== false ? `<path d="${line}${base}Z" fill="${s.color}" opacity="${stacked ? 0.55 : 0.16}"/>` : '';
      return `${area}<path d="${line}" fill="none" stroke="${s.color}" stroke-width="1.6" stroke-linejoin="round"/>`;
    }).join('');
    const legend = series.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join('');
    container.innerHTML = `<div class="ch-legend">${legend}</div><div class="ch-wrap"><svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" role="img">${grid}${paths}${ticks}<line class="ch-cross" y1="${pad.t}" y2="${pad.t + h}" x1="-10" x2="-10"/></svg><div class="ch-tip"></div></div>`;
    const svg = container.querySelector('svg');
    const tip = container.querySelector('.ch-tip');
    const cross = container.querySelector('.ch-cross');
    svg.addEventListener('mousemove', (event) => {
      const rect = svg.getBoundingClientRect();
      const px = ((event.clientX - rect.left) / rect.width) * width;
      const i = Math.max(0, Math.min(labels.length - 1, Math.round(((px - pad.l) / w) * (labels.length - 1))));
      cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i));
      tip.innerHTML = `<b>${esc(formatLabel(labels[i], false))}</b>${series.map((s) => `<div><i style="background:${s.color}"></i>${esc(s.name)}<span>${esc(full(s.values[i] || 0))}</span></div>`).join('')}`;
      tip.style.display = 'block';
      const left = (x(i) / width) * rect.width;
      tip.style.left = `${Math.min(rect.width - tip.offsetWidth - 4, Math.max(4, left + 12))}px`;
    });
    svg.addEventListener('mouseleave', () => { tip.style.display = 'none'; cross.setAttribute('x1', -10); cross.setAttribute('x2', -10); });
  }

  /** Horizontal ranked bar list. items: [{ key, count, label?, attrs? }] */
  function barList(items, { color = 'var(--cyan)', format = full, empty = 'Sin datos', attrs } = {}) {
    if (!items?.length) return `<div class="empty">${esc(empty)}</div>`;
    const max = Math.max(...items.map((i) => i.count), 1);
    return `<ol class="bar-list">${items.map((item) => {
      const extra = attrs ? attrs(item) : '';
      return `<li ${extra}><div class="bar-row"><span class="bar-key" title="${esc(item.key)}">${item.label ?? esc(item.key === '' ? '(vacío)' : item.key)}</span><b>${esc(format(item.count))}</b></div><div class="bar-track"><div class="bar-fill" style="width:${(item.count / max) * 100}%;background:${color}"></div></div></li>`;
    }).join('')}</ol>`;
  }

  /** Donut chart. items: [{ key, value, color }] */
  function donut(items, { size = 150, label = '' } = {}) {
    const total = items.reduce((a, i) => a + i.value, 0);
    if (!total) return '<div class="empty">Sin datos</div>';
    const r = size / 2 - 12; const c = 2 * Math.PI * r; let offset = 0;
    const arcs = items.map((item) => {
      const len = (item.value / total) * c;
      const el = `<circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="${item.color}" stroke-width="16" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${size / 2} ${size / 2})"><title>${esc(item.key)}: ${full(item.value)}</title></circle>`;
      offset += len; return el;
    }).join('');
    const legend = items.map((i) => `<li><i style="background:${i.color}"></i>${esc(i.key)}<b>${((i.value / total) * 100).toFixed(1)}%</b></li>`).join('');
    return `<div class="donut"><svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}"><circle r="${r}" cx="${size / 2}" cy="${size / 2}" fill="none" stroke="#e6e1dc" stroke-width="16"/>${arcs}<text x="50%" y="48%" text-anchor="middle" class="donut-total">${esc(compact(total))}</text><text x="50%" y="62%" text-anchor="middle" class="donut-label">${esc(label)}</text></svg><ul>${legend}</ul></div>`;
  }

  /** Semi-circular score gauge. */
  function gauge(score, grade) {
    const value = Number.isFinite(score) ? score : 0;
    const color = value >= 80 ? 'var(--green)' : value >= 60 ? 'var(--amber)' : 'var(--red)';
    const r = 70; const c = Math.PI * r;
    return `<svg class="gauge" viewBox="0 0 180 110" width="220"><path d="M20,95 A70,70 0 0 1 160,95" fill="none" stroke="#e6e1dc" stroke-width="14" stroke-linecap="round"/><path d="M20,95 A70,70 0 0 1 160,95" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round" stroke-dasharray="${(value / 100) * c} ${c}"/><text x="90" y="78" text-anchor="middle" class="gauge-score">${Number.isFinite(score) ? score : '—'}</text><text x="90" y="100" text-anchor="middle" class="gauge-grade">GRADO ${esc(grade || '—')}</text></svg>`;
  }

  /** Tiny inline sparkline. */
  function sparkline(values, color = 'var(--cyan)', w = 120, h = 30) {
    if (!values?.length) return '';
    const max = Math.max(1, ...values);
    const pts = values.map((v, i) => `${((i / Math.max(1, values.length - 1)) * w).toFixed(1)},${(h - (v / max) * (h - 2) - 1).toFixed(1)}`).join(' ');
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" preserveAspectRatio="none"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.4"/></svg>`;
  }

  window.Charts = { timeSeries, barList, donut, gauge, sparkline, compact, full, bytes, esc };
})();
