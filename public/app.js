/* Cloudflare · Secure Wall — front-end controller.
   Every number on screen comes from a backend endpoint that cites its source. */
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const { esc: escapeHtml, compact, full, bytes } = window.Charts;

const state = {
  waf: [], ratelimit: [], events: [], ipBlocks: [], audit: [], cfAudit: [],
  analytics: null, daily: null, posture: null, reference: null, hunting: null,
  analyticsHours: 720, analyticsScope: 'all', auditSource: 'local', eventsPage: 0, liveCount: 0,
};
let currentView = 'overview';
let toastTimer;
let refreshing = false;
let activeModalIp = null;
const ipIntelCache = new Map();

const ACTION_LABELS = { block: 'Bloquear', managed_challenge: 'Desafío administrado', js_challenge: 'Desafío JS', jschallenge: 'Desafío JS', log: 'Registrar', challenge: 'Desafío', execute: 'Ejecutar', skip: 'Omitir', allow: 'Permitir', unknown: 'Sin acción', connection_close: 'Cerrar conexión', force_connection_close: 'Forzar cierre' };
const ACTION_COLORS = { block: '#dc2626', managed_challenge: '#d97706', challenge: '#d97706', js_challenge: '#d97706', jschallenge: '#d97706', log: '#7c3aed', skip: '#059669', allow: '#059669', unknown: '#1d4ed8' };
const actionLabel = (a) => ACTION_LABELS[a] || a || '—';
const actionClass = (a) => (a === 'block' ? 'danger' : ['challenge', 'managed_challenge', 'js_challenge', 'jschallenge'].includes(a) ? 'warn' : 'action');
const fmtDate = (v) => (v ? new Date(v).toLocaleString() : '—');
const debounce = (fn, ms = 300) => { let t; return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); }; };
const flag = (cc) => (/^[A-Z]{2}$/.test(cc || '') ? String.fromCodePoint(...[...cc].map((c) => 127397 + c.charCodeAt(0))) : '');
const countryName = (cc) => state.reference?.countries?.[cc]?.name || cc || '—';

function showToast(message, isError = false) {
  const toast = $('#toast');
  toast.textContent = message;
  toast.classList.toggle('error', isError);
  toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 4500);
}
const showAlert = (m) => { $('#global-alert').textContent = m; $('#global-alert').classList.remove('hidden'); };
const hideAlert = () => $('#global-alert').classList.add('hidden');

async function api(path, options = {}) {
  const response = await fetch(`/api${path}`, { ...options, headers: { 'Content-Type': 'application/json', ...(options.headers || {}) } });
  let body = {};
  try { body = await response.json(); } catch { /* empty */ }
  if (response.status === 401) throw new Error('Autenticación requerida. Revisa DASHBOARD_USER / DASHBOARD_PASSWORD.');
  if (!response.ok) throw new Error(body.error || `Error HTTP ${response.status}`);
  return body;
}
const errorBox = (error, hint = '') => `<div class="empty">${escapeHtml(error.message || error)}${hint ? `<br><small>${escapeHtml(hint)}</small>` : ''}</div>`;

// ---------------------------------------------------------------- navigation
const VIEW_LABELS = { overview: 'Resumen', analytics: 'Análisis de tráfico', hunting: 'Búsqueda de amenazas', events: 'Eventos de seguridad', posture: 'Postura de seguridad', engine: 'Motor de reglas', waf: 'Reglas WAF', ratelimit: 'Límite de solicitudes', intel: 'Inteligencia de amenazas', audit: 'Registro de auditoría' };
function switchView(view) {
  if (!VIEW_LABELS[view]) return;
  currentView = view;
  $$('.view').forEach((el) => el.classList.toggle('active', el.id === `view-${view}`));
  $$('.nav-item').forEach((el) => el.classList.toggle('active', el.dataset.view === view));
  $('#breadcrumb').textContent = VIEW_LABELS[view];
  history.replaceState(null, '', `#${view}`);
  if (view === 'overview') requestAnimationFrame(() => { globe?.resume(); applyOverviewFilters(); });
  else globe?.suspend();
  loadView(view, false);
}
document.addEventListener('click', (e) => {
  const nav = e.target.closest('[data-view]');
  if (nav && !nav.closest('.segmented')) switchView(nav.dataset.view);
});

async function loadView(view, quiet = true) {
  const jobs = {
    overview: () => Promise.all([loadOverview(), loadOverviewAnalytics(), loadRadar()]),
    analytics: () => loadAnalytics(quiet),
    hunting: () => loadHunting(quiet),
    events: () => Promise.all([loadEvents(quiet), loadIpBlocks(quiet)]),
    posture: () => loadPosture(quiet),
    engine: () => refreshEnginePreview(),
    waf: () => loadRules('waf', quiet),
    ratelimit: () => loadRules('ratelimit', quiet),
    intel: () => Promise.all([loadFeeds(), loadRadar()]),
    audit: () => loadAudit(quiet),
  };
  try { await jobs[view]?.(); } catch (error) { console.error(error); }
}

// ---------------------------------------------------------------- overview
async function loadOverview() {
  try {
    const data = await api('/overview');
    $('#globe-domain').textContent = data.domain;
    $('#globe-zone-status').textContent = data.zone.status === 'active' ? 'ZONE ONLINE' : `ZONE ${String(data.zone.status).toUpperCase()}`;
    $('#stat-waf').textContent = `${data.counts.wafEnabled ?? '—'} activas / ${data.counts.waf ?? '—'}`;
    $('#stat-rate').textContent = `${data.counts.ratelimitEnabled ?? '—'} activas / ${data.counts.ratelimit ?? '—'}`;
    $('#stat-blocked-ips').textContent = data.counts.blockedIps ?? '—';
    $('#zone-name').textContent = data.zone.name;
    $('#zone-id').textContent = data.zone.id;
    $('#zone-plan').textContent = data.zone.plan;
    $('#zone-status').textContent = data.zone.paused ? 'Pausada' : data.zone.status;
    $('#zone-status-tag').textContent = data.zone.paused ? 'PAUSED' : String(data.zone.status).toUpperCase();
    $('#nameservers').textContent = (data.zone.nameServers || []).join(' · ');
    const errors = [data.moduleErrors.waf, data.moduleErrors.ratelimit].filter(Boolean);
    if (errors.length) showAlert(`Cloudflare: ${errors.join(' | ')}`); else hideAlert();
  } catch (error) {
    showAlert(error.message);
    $('#globe-zone-status').textContent = 'ERROR DE CONEXIÓN';
  }
}

async function loadOverviewAnalytics() {
  const [traffic, daily, posture] = await Promise.allSettled([api('/analytics/traffic?hours=720'), api('/analytics/daily?days=30'), state.posture ? Promise.resolve(state.posture) : api('/posture')]);
  if (traffic.status === 'fulfilled') {
    const t = traffic.value;
    $('#kpi-requests').textContent = compact(t.totals.requests);
    $('#kpi-requests-sub').textContent = `${bytes(t.totals.bytes)} servidos · ${compact(t.totals.visits)} visitas`;
    $('#kpi-mitigated').textContent = compact(t.totals.mitigated);
    $('#kpi-mitigated-sub').textContent = `${(t.totals.mitigationRate * 100).toFixed(2)} % del tráfico`;
    $('#kpi-spark-req').innerHTML = Charts.sparkline(t.timeline.map((b) => b.total));
    $('#kpi-spark-mit').innerHTML = Charts.sparkline(t.timeline.map((b) => b.mitigated), 'var(--red)');
    Charts.timeSeries($('#overview-traffic-chart'), {
      labels: t.timeline.map((b) => b.ts), height: 210, formatLabel: (l, short) => (short ? new Date(l).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : fmtDate(l)),
      series: [{ name: 'Total', color: '#418df7', values: t.timeline.map((b) => b.total) }, { name: 'Mitigadas', color: '#ff6880', values: t.timeline.map((b) => b.mitigated) }],
    });
    $('#overview-traffic-sub').textContent = `${full(t.totals.requests)} solicitudes · muestreo medio ×${t.totals.avgSampleInterval.toFixed(2)}`;
  } else $('#overview-traffic-chart').innerHTML = errorBox(traffic.reason, 'Requiere el permiso «Analytics: Read» del token.');
  if (daily.status === 'fulfilled') {
    const d = daily.value;
    state.daily = d;
    $('#kpi-threats').textContent = compact(d.totals.threats);
    $('#kpi-threats-sub').textContent = `${compact(d.totals.requests)} solicitudes en ${d.days} días`;
    const uniques = d.series.reduce((a, r) => a + r.uniques, 0);
    $('#kpi-uniques').textContent = compact(uniques);
    $('#kpi-uniques-sub').textContent = `Suma diaria · caché ${d.totals.requests ? ((d.totals.cached / d.totals.requests) * 100).toFixed(1) : 0} %`;
  }
  if (posture.status === 'fulfilled') {
    state.posture = posture.value;
    $('#kpi-posture').textContent = `${posture.value.score ?? '—'} · ${posture.value.grade}`;
    $('#kpi-posture').className = `grade-${posture.value.grade}`;
    $('#kpi-posture-sub').textContent = `${posture.value.checks.filter((c) => c.pass === false).length} controles por corregir`;
  }
}

async function loadRadar() {
  try {
    const r = await api('/radar/context');
    const products = Object.entries(r.mitigationProduct?.summary_0 || {}).map(([key, v]) => ({ key, count: Number(v) })).filter((i) => i.count > 0).sort((a, b) => b.count - a.count);
    const origins = (r.topOrigins?.top_0 || []).map((o) => ({ key: o.originCountryAlpha2, label: `${flag(o.originCountryAlpha2)} ${escapeHtml(o.originCountryName)}`, count: Number(o.value) }));
    const bot = r.botClass?.summary_0 || {};
    const html = `<div class="radar-grid">
      <div><div class="micro-label">PRODUCTO DE MITIGACIÓN (%)</div>${Charts.barList(products, { format: (v) => `${v.toFixed(1)} %`, color: 'var(--blue)' })}</div>
      <div><div class="micro-label">ORIGEN DE ATAQUES L7 (%)</div>${Charts.barList(origins, { format: (v) => `${v.toFixed(1)} %`, color: 'var(--red)' })}</div>
    </div><div class="radar-bot">Tráfico HTTP global: <b>${Number(bot.human || 0).toFixed(1)} %</b> humano · <b>${Number(bot.bot || 0).toFixed(1)} %</b> bots <span>Fuente: Cloudflare Radar</span></div>`;
    $('#overview-radar').innerHTML = html;
    $('#intel-radar').innerHTML = html;
  } catch (error) {
    $('#overview-radar').innerHTML = errorBox(error, 'Radar requiere un token con acceso a la API de Radar.');
    $('#intel-radar').innerHTML = errorBox(error);
  }
}

// ---------------------------------------------------------------- analytics
const TOP_TITLES = {
  countries: 'Países', ips: 'IPs cliente', paths: 'Rutas', hosts: 'Hosts', userAgents: 'User-Agents', colos: 'Data centers Cloudflare',
  statuses: 'Códigos de estado', methods: 'Métodos HTTP', devices: 'Dispositivos', tls: 'Protocolo TLS', protocols: 'Protocolo HTTP', cache: 'Estado de caché', sources: 'Producto de seguridad', actions: 'Acción de seguridad',
};
async function loadAnalytics(quiet = false) {
  if (!quiet) $('#analytics-timeline').innerHTML = '<div class="loading">Consultando Cloudflare GraphQL…</div>';
  try {
    const [t, d] = await Promise.all([api(`/analytics/traffic?hours=${state.analyticsHours}&scope=${state.analyticsScope}`), state.daily ? Promise.resolve(state.daily) : api('/analytics/daily?days=30')]);
    state.analytics = t; state.daily = d;
    $('#analytics-kpis').innerHTML = [
      ['Solicitudes', full(t.totals.requests)], ['Mitigadas', full(t.totals.mitigated)], ['Tasa de mitigación', `${(t.totals.mitigationRate * 100).toFixed(2)} %`],
      ['Datos servidos', bytes(t.totals.bytes)], ['Visitas', full(t.totals.visits)], ['Muestreo medio', `×${t.totals.avgSampleInterval.toFixed(2)}`],
    ].map(([k, v]) => `<article class="kpi"><span class="stat-label">${escapeHtml(k.toUpperCase())}</span><strong>${escapeHtml(v)}</strong></article>`).join('');
    const actions = [...new Set(t.timeline.flatMap((b) => Object.keys(b.byAction)))].sort((a, b) => (a === 'unknown') - (b === 'unknown'));
    Charts.timeSeries($('#analytics-timeline'), {
      labels: t.timeline.map((b) => b.ts), height: 260, stacked: true,
      formatLabel: (l, short) => (short ? (t.range.hours > 48 ? new Date(l).toLocaleDateString([], { day: '2-digit', month: 'short' }) : new Date(l).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })) : fmtDate(l)),
      series: actions.map((a) => ({ name: a === 'unknown' ? 'Sin acción (permitido)' : actionLabel(a), color: ACTION_COLORS[a] || '#7db3ff', values: t.timeline.map((b) => b.byAction[a] || 0) })),
    });
    $('#analytics-timeline-sub').textContent = `${fmtDate(t.range.from)} → ${fmtDate(t.range.to)} · intervalos ${t.range.bucket === 'datetimeHour' ? 'horarios' : 'de 15 min'} · máx. ${t.range.maxHours} h disponibles`;
    Charts.timeSeries($('#analytics-daily'), {
      labels: d.series.map((r) => r.date), height: 200, formatLabel: (l) => new Date(`${l}T00:00:00`).toLocaleDateString([], { day: '2-digit', month: 'short' }),
      series: [{ name: 'Solicitudes', color: '#418df7', values: d.series.map((r) => r.requests) }, { name: 'En caché', color: '#42e3ac', values: d.series.map((r) => r.cached), fill: false }, { name: 'Amenazas', color: '#ff6880', values: d.series.map((r) => r.threats) }],
    });
    const tlsColors = ['#42e3ac', '#418df7', '#6aa5f7', '#ff6880', '#7db3ff'];
    $('#daily-tls').innerHTML = Charts.donut(Object.entries(d.sslProtocols).sort((a, b) => b[1] - a[1]).map(([key, value], i) => ({ key: key === 'none' ? 'Sin TLS (HTTP)' : key, value, color: tlsColors[i % 5] })), { size: 110, label: 'TLS' });
    $('#analytics-tops').innerHTML = Object.entries(TOP_TITLES).map(([key, title]) => {
      const items = (t.top[key] || []).map((i) => ({
        ...i, key: String(i.key ?? ''),
        label: key === 'countries' ? `${flag(i.key)} ${escapeHtml(countryName(i.key))}` : key === 'actions' ? escapeHtml(actionLabel(i.key)) : key === 'colos' ? `${escapeHtml(i.key)} <small>${escapeHtml(state.reference?.colos?.[i.key]?.name || '')}</small>` : undefined,
      }));
      const attrs = key === 'ips' ? (i) => `class="clickable" data-open-ip-details data-ip="${escapeHtml(i.key)}"` : null;
      const color = key === 'actions' || key === 'sources' ? 'var(--amber)' : t.scope === 'mitigated' ? 'var(--red)' : 'var(--cyan)';
      return `<article class="panel top-card"><div class="panel-head"><div><h2>${escapeHtml(title)}</h2><p>${t.scope === 'mitigated' && !['actions', 'sources'].includes(key) ? 'Solo solicitudes mitigadas' : 'Todas las solicitudes'}</p></div></div>${Charts.barList(items, { color, attrs })}</article>`;
    }).join('');
    $('#analytics-footnote').textContent = `${t.source}. Los conteos son estimaciones ponderadas por muestreo. El histórico diario procede de ${d.source}.`;
  } catch (error) { $('#analytics-timeline').innerHTML = errorBox(error, 'Requiere el permiso «Analytics: Read» del token.'); }
}
function bindSegmented(id, onChange) {
  $(id).addEventListener('click', (e) => {
    const b = e.target.closest('button'); if (!b) return;
    $$('button', $(id)).forEach((x) => x.classList.toggle('active', x === b));
    onChange(b.dataset);
  });
}
bindSegmented('#analytics-range', ({ hours }) => { state.analyticsHours = Number(hours); loadAnalytics(); });
bindSegmented('#analytics-scope', ({ scope }) => { state.analyticsScope = scope; loadAnalytics(); });

// ---------------------------------------------------------------- threat hunting
const riskBadge = (risk) => `<span class="risk risk-${risk.level}" title="${escapeHtml(risk.factors.map((f) => `+${f.points} ${f.label} [${f.source}]`).join('\n'))}">${risk.score}</span>`;
async function loadHunting(quiet = false) {
  if (!quiet) $('#hunting-table').innerHTML = '<div class="loading">Cruzando analytics, Spamhaus DROP y Tor…</div>';
  try {
    const data = await api(`/analytics/threats?hours=${$('#hunting-hours').value}`);
    state.hunting = data;
    $('#hunting-sub').textContent = `${data.ips.length} IPs · ${fmtDate(data.range.from)} → ${fmtDate(data.range.to)} · listas actualizadas ${fmtDate(data.feeds.updatedAt)}`;
    if (!data.ips.length) { $('#hunting-table').innerHTML = '<div class="empty">No hay solicitudes mitigadas en el periodo.</div>'; return; }
    $('#hunting-table').innerHTML = `<table class="data-table"><thead><tr><th>Riesgo</th><th>IP</th><th>Mitigadas</th><th>Red / país</th><th>Indicadores</th><th>Rutas observadas</th><th>Último visto</th><th></th></tr></thead><tbody>${data.ips.map((row) => `<tr>
      <td>${riskBadge(row.risk)}</td>
      <td><button class="event-ip-btn" data-open-ip-details data-ip="${escapeHtml(row.ip)}">${escapeHtml(row.ip)}</button></td>
      <td><b>${full(row.mitigatedRequests)}</b><div class="cell-sub">${row.archivedEvents} eventos de firewall</div></td>
      <td>${row.asn ? `AS${escapeHtml(row.asn)}` : '—'} <div class="cell-sub">${escapeHtml(row.asnName || '')} ${row.country ? `${flag(row.country)} ${escapeHtml(row.country)}` : ''}</div></td>
      <td>${row.feeds.spamhausDrop ? '<span class="pill danger">Spamhaus DROP</span> ' : ''}${row.feeds.torExit ? '<span class="pill warn">Tor exit</span> ' : ''}${row.risk.factors.filter((f) => !/Spamhaus|Tor/.test(f.source)).slice(0, 2).map((f) => `<div class="cell-sub">+${f.points} ${escapeHtml(f.label)}</div>`).join('')}</td>
      <td class="cell-sub">${escapeHtml(row.topPaths.join(' · ') || '—')}</td>
      <td>${fmtDate(row.lastSeen)}</td>
      <td>${row.blockedByPanel ? `<button class="mini-btn" data-ip-action="unblock" data-ip="${escapeHtml(row.ip)}">Desbloquear</button>` : `<button class="mini-btn danger" data-ip-action="block" data-ip="${escapeHtml(row.ip)}">Bloquear</button>`}</td>
    </tr>`).join('')}</tbody></table>`;
  } catch (error) { $('#hunting-table').innerHTML = errorBox(error); }
}
$('#refresh-hunting').addEventListener('click', () => loadHunting());
$('#hunting-hours').addEventListener('change', () => loadHunting());

// ---------------------------------------------------------------- rules
function ruleRows(rules, type) {
  const rate = type === 'ratelimit';
  return `<table class="data-table"><thead><tr><th>#</th><th>Regla</th><th>Acción</th>${rate ? '<th>Límite</th>' : ''}<th>Estado</th><th>Actualizada</th><th>Administrar</th></tr></thead><tbody>${rules.map((rule) => {
    const enabled = rule.enabled !== false;
    const limit = rule.ratelimit || {};
    const manageable = rate ? rule.action === 'block' : ['block', 'challenge', 'managed_challenge', 'js_challenge', 'log', 'skip'].includes(rule.action);
    const position = (state[type] || []).indexOf(rule) + 1;
    return `<tr>
      <td class="mono">${position}</td>
      <td><div class="cell-title">${escapeHtml(rule.description || 'Sin descripción')}</div><code class="cell-sub expr-inline">${escapeHtml(rule.expression || '')}</code><div class="cell-sub">${escapeHtml(rule.id)}</div></td>
      <td><span class="pill ${actionClass(rule.action)}">${escapeHtml(actionLabel(rule.action))}</span></td>
      ${rate ? `<td>${escapeHtml(limit.requests_per_period ?? '—')} / ${escapeHtml(limit.period ?? '—')} s<div class="cell-sub">Bloqueo ${escapeHtml(limit.mitigation_timeout ?? '—')} s · ${escapeHtml((limit.characteristics || []).join(', '))}</div></td>` : ''}
      <td><span class="pill ${enabled ? 'enabled' : 'disabled'}">${enabled ? 'Activa' : 'Desactivada'}</span></td>
      <td class="cell-sub">${fmtDate(rule.last_updated)}</td>
      <td><div class="actions">${manageable ? `<button class="mini-btn" data-action="toggle" data-type="${type}" data-id="${escapeHtml(rule.id)}" data-enabled="${enabled}">${enabled ? 'Desactivar' : 'Activar'}</button><button class="mini-btn danger" data-action="delete-rule" data-type="${type}" data-id="${escapeHtml(rule.id)}">Eliminar</button>` : '<span class="cell-sub">Solo lectura</span>'}</div></td>
    </tr>`;
  }).join('')}</tbody></table>`;
}
function filteredRules(type) {
  const rules = state[type] || [];
  const v = (id) => ($(id)?.value || '').trim().toLowerCase();
  if (type === 'waf') {
    return rules.filter((rule) => {
      const text = `${rule.description || ''} ${rule.expression || ''}`.toLowerCase();
      const enabled = rule.enabled !== false; const status = v('#waf-filter-status');
      return (!v('#waf-filter-text') || text.includes(v('#waf-filter-text'))) && (!v('#waf-filter-id') || String(rule.id).toLowerCase().includes(v('#waf-filter-id')))
        && (!v('#waf-filter-action') || rule.action === v('#waf-filter-action')) && (!status || (status === 'enabled' ? enabled : !enabled));
    });
  }
  const num = (id) => ($(id).value === '' ? null : Number($(id).value));
  return rules.filter((rule) => {
    const text = `${rule.description || ''} ${rule.expression || ''}`.toLowerCase();
    const enabled = rule.enabled !== false; const count = Number(rule.ratelimit?.requests_per_period ?? 0); const status = v('#rate-filter-status');
    return (!v('#rate-filter-text') || text.includes(v('#rate-filter-text'))) && (!v('#rate-filter-id') || String(rule.id).toLowerCase().includes(v('#rate-filter-id')))
      && (!status || (status === 'enabled' ? enabled : !enabled)) && (num('#rate-filter-min') === null || count >= num('#rate-filter-min'))
      && (num('#rate-filter-max') === null || count <= num('#rate-filter-max')) && (num('#rate-filter-period') === null || Number(rule.ratelimit?.period) === num('#rate-filter-period'));
  });
}
function renderRules(type) {
  const target = type === 'waf' ? '#waf-table' : '#rate-table';
  const rows = filteredRules(type);
  $(target).innerHTML = rows.length ? ruleRows(rows, type) : `<div class="empty">${state[type].length ? 'Ninguna regla coincide con los filtros.' : 'No hay reglas en esta fase. Créalas desde Rule Engine.'}</div>`;
}
async function loadRules(type, quiet = false) {
  const target = type === 'waf' ? '#waf-table' : '#rate-table';
  if (!quiet) $(target).innerHTML = '<div class="loading">Consultando Cloudflare…</div>';
  try { state[type] = (await api(`/${type}/rules`)).rules || []; renderRules(type); }
  catch (error) { $(target).innerHTML = errorBox(error); }
}

// ---------------------------------------------------------------- events
const EVENTS_PER_PAGE = 100;
function filteredEvents() {
  const v = (id) => ($(id)?.value || '').trim();
  const f = {
    ip: v('#event-filter-ip').toLowerCase(), asn: v('#event-filter-asn').toLowerCase().replace(/^as/, ''), action: v('#event-filter-action'),
    country: v('#event-filter-country').toUpperCase(), source: v('#event-filter-source').toLowerCase(), path: v('#event-filter-path').toLowerCase(),
    colo: v('#event-filter-colo').toUpperCase(), search: v('#event-filter-search').toLowerCase(), blocked: $('#event-filter-blocked').checked,
  };
  return state.events.filter((e) => {
    const hay = [e.clientIP, e.clientAsn, e.clientASNDescription, e.clientCountryName, e.source, e.clientRequestHTTPHost, e.clientRequestPath, e.clientRequestQuery, e.userAgent, e.description, e.rayName, e.ruleId, e.edgeColoName].join(' ').toLowerCase();
    return (!f.ip || String(e.clientIP).toLowerCase() === f.ip) && (!f.asn || String(e.clientAsn) === f.asn) && (!f.action || e.action === f.action)
      && (!f.country || String(e.clientCountryName).toUpperCase() === f.country) && (!f.source || String(e.source).toLowerCase().includes(f.source))
      && (!f.path || String(e.clientRequestPath).toLowerCase().includes(f.path)) && (!f.colo || e.edgeColoName === f.colo)
      && (!f.search || hay.includes(f.search)) && (!f.blocked || e.blockedByPanel);
  });
}
function renderEvents() {
  const events = filteredEvents();
  const pages = Math.max(1, Math.ceil(events.length / EVENTS_PER_PAGE));
  state.eventsPage = Math.min(state.eventsPage, pages - 1);
  const slice = events.slice(state.eventsPage * EVENTS_PER_PAGE, (state.eventsPage + 1) * EVENTS_PER_PAGE);
  $('#events-table').innerHTML = slice.length ? `<table class="data-table"><thead><tr><th>Fecha</th><th>Acción</th><th>IP de origen</th><th>Red</th><th>País</th><th>Producto / regla</th><th>Solicitud</th><th>Edge</th><th>Control</th></tr></thead><tbody>${slice.map((e) => {
    const ip = e.clientIP || '';
    return `<tr>
      <td>${fmtDate(e.datetime)}<div class="cell-sub">${escapeHtml(e.rayName || '')}</div></td>
      <td><span class="pill ${actionClass(e.action)}">${escapeHtml(actionLabel(e.action))}</span></td>
      <td>${ip ? `<button class="event-ip-btn" data-open-ip-details data-ip="${escapeHtml(ip)}">${escapeHtml(ip)}</button>` : '—'}</td>
      <td class="mono">${e.clientAsn ? `AS${escapeHtml(e.clientAsn)}` : '—'}<div class="cell-sub">${escapeHtml(e.clientASNDescription || '')}</div></td>
      <td>${flag(e.clientCountryName)} ${escapeHtml(e.clientCountryName || '—')}</td>
      <td>${escapeHtml(e.source || '—')}<div class="cell-sub">${escapeHtml(e.ruleId || e.description || '')}</div></td>
      <td><span class="method">${escapeHtml(e.clientRequestHTTPMethodName || '')}</span> <span class="cell-sub">${escapeHtml([e.clientRequestHTTPHost, e.clientRequestPath].filter(Boolean).join(''))}${e.clientRequestQuery ? escapeHtml(e.clientRequestQuery) : ''}</span></td>
      <td>${escapeHtml(e.edgeColoName || '—')}<div class="cell-sub">${e.edgeResponseStatus ? `HTTP ${escapeHtml(e.edgeResponseStatus)}` : ''}</div></td>
      <td>${ip ? (e.blockedByPanel ? `<button class="mini-btn" data-ip-action="unblock" data-ip="${escapeHtml(ip)}">Desbloquear</button>` : `<button class="mini-btn danger" data-ip-action="block" data-ip="${escapeHtml(ip)}">Bloquear</button>`) : '—'}</td>
    </tr>`;
  }).join('')}</tbody></table>` : '<div class="empty">No hay eventos que coincidan con los filtros.</div>';
  $('#events-pager').innerHTML = events.length > EVENTS_PER_PAGE ? `<span>${state.eventsPage * EVENTS_PER_PAGE + 1}–${Math.min(events.length, (state.eventsPage + 1) * EVENTS_PER_PAGE)} de ${full(events.length)}</span><div><button class="mini-btn" data-events-page="-1" ${state.eventsPage === 0 ? 'disabled' : ''}>Anterior</button><span>${state.eventsPage + 1}/${pages}</span><button class="mini-btn" data-events-page="1" ${state.eventsPage >= pages - 1 ? 'disabled' : ''}>Siguiente</button></div>` : '';
  return events;
}
function applyEventFilters() {
  state.eventsPage = 0;
  const visible = renderEvents();
  $('#events-summary').textContent = `${full(visible.length)} visibles de ${full(state.events.length)} eventos recibidos`;
}
async function loadEvents(quiet = false) {
  if (!quiet) $('#events-table').innerHTML = '<div class="loading">Consultando Security Events…</div>';
  try {
    const hours = Number($('#event-hours').value || 720);
    const from = $('#event-filter-from').value; const to = $('#event-filter-to').value;
    if (Boolean(from) !== Boolean(to)) throw new Error('Para un rango personalizado completa Desde y Hasta.');
    let query = `?hours=${hours}&limit=10000`;
    if (from && to) query += `&from=${encodeURIComponent(new Date(from).toISOString())}&to=${encodeURIComponent(new Date(to).toISOString())}`;
    const data = await api(`/events${query}`);
    state.events = data.events || [];
    renderEvents();
    applyOverviewFilters();
    const coverage = data.range?.from ? `${fmtDate(data.range.from)} — ${fmtDate(data.range.to)}` : `últimas ${hours} h`;
    $('#events-summary').textContent = `${full(data.count)} eventos · ${coverage} · sujeto a retención y muestreo`;
  } catch (error) { $('#events-table').innerHTML = errorBox(error, 'Comprueba Analytics Read y el rango de fechas.'); }
}
function exportEvents(format) {
  const a = document.createElement('a');
  a.href = `/api/events/export?format=${format}&hours=${$('#event-hours').value}`;
  a.download = '';
  document.body.append(a); a.click(); a.remove();
}
$('#export-csv').addEventListener('click', () => exportEvents('csv'));
$('#export-json').addEventListener('click', () => exportEvents('json'));
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-events-page]'); if (!b) return;
  state.eventsPage += Number(b.dataset.eventsPage); renderEvents();
});

function renderIpBlocks() {
  const q = ($('#ipblock-filter-text').value || '').trim().toLowerCase();
  const id = ($('#ipblock-filter-id').value || '').trim().toLowerCase();
  const status = $('#ipblock-filter-status').value;
  const blocks = state.ipBlocks.filter((b) => (!q || `${b.ip} ${b.description}`.toLowerCase().includes(q)) && (!id || String(b.id).toLowerCase().includes(id)) && (!status || (status === 'enabled' ? b.enabled : !b.enabled)));
  $('#ip-blocks-table').innerHTML = blocks.length ? `<table class="data-table"><thead><tr><th>Dirección IP</th><th>Estado</th><th>Regla</th><th>Acción</th></tr></thead><tbody>${blocks.map((b) => `<tr><td><button class="event-ip-btn" data-open-ip-details data-ip="${escapeHtml(b.ip)}">${escapeHtml(b.ip)}</button></td><td><span class="pill ${b.enabled ? 'enabled' : 'disabled'}">${b.enabled ? 'Bloqueada' : 'Desactivada'}</span></td><td class="cell-sub">${escapeHtml(b.description)}<br>${escapeHtml(b.id)}</td><td><button class="mini-btn" data-ip-action="unblock" data-ip="${escapeHtml(b.ip)}">Desbloquear</button></td></tr>`).join('')}</tbody></table>` : '<div class="empty">No hay bloqueos que coincidan.</div>';
}
async function loadIpBlocks(quiet = false) {
  if (!quiet) $('#ip-blocks-table').innerHTML = '<div class="loading">Consultando reglas de bloqueo…</div>';
  try { state.ipBlocks = (await api('/ip-blocks')).blocks || []; renderIpBlocks(); }
  catch (error) { $('#ip-blocks-table').innerHTML = errorBox(error); }
}

// ---------------------------------------------------------------- posture
const LEVELS = [['essentially_off', 'Apagado'], ['low', 'Bajo'], ['medium', 'Medio'], ['high', 'Alto'], ['under_attack', 'Bajo ataque']];
async function loadPosture(quiet = false) {
  if (!quiet) $('#posture-checks').innerHTML = '<div class="loading">Auditando configuración…</div>';
  try {
    const p = await api('/posture');
    state.posture = p;
    $('#posture-gauge').innerHTML = Charts.gauge(p.score, p.grade);
    const failing = p.checks.filter((c) => c.pass === false);
    $('#posture-summary').innerHTML = `<b>${p.checks.filter((c) => c.pass).length}</b> superados · <b class="bad">${failing.length}</b> por corregir · ${p.checks.filter((c) => c.pass === null).length} sin datos<br><small>${escapeHtml(p.source)} · ${fmtDate(p.evaluatedAt)}</small>`;
    $('#posture-level-tag').textContent = String(p.securityLevel || '—').toUpperCase();
    $('#security-level-switch').innerHTML = LEVELS.map(([value, label]) => `<button type="button" class="${p.securityLevel === value ? 'active' : ''} ${value === 'under_attack' ? 'uam' : ''}" data-setting="security_level" data-value="${value}">${label}</button>`).join('');
    const uam = $('#under-attack-btn');
    uam.textContent = p.underAttack ? 'Desactivar modo "Bajo ataque" (volver a Medio)' : 'Activar modo "Bajo ataque"';
    uam.dataset.setting = 'security_level'; uam.dataset.value = p.underAttack ? 'medium' : 'under_attack';
    const bot = p.botManagement || {};
    $('#posture-extra').innerHTML = `<dl class="details-grid">
      <div><dt>DNSSEC</dt><dd>${escapeHtml(p.dnssec?.status || 'n/d')}</dd></div><div><dt>ALGORITMO</dt><dd>${escapeHtml(p.dnssec?.algorithm || '—')} · key tag ${escapeHtml(p.dnssec?.keyTag || '—')}</dd></div>
      <div><dt>MODO ANTIBOTS</dt><dd>${bot.fight_mode ? 'Activo' : 'Inactivo'}</dd></div><div><dt>DETECCIONES JS</dt><dd>${bot.enable_js ? 'Sí' : 'No'}</dd></div>
      <div><dt>BOTS DE IA</dt><dd>${escapeHtml(bot.ai_bots_protection || '—')}</dd></div><div><dt>PROTECCIÓN CONTRA RASTREADORES</dt><dd>${escapeHtml(bot.crawler_protection || '—')}</dd></div>
    </dl>${p.dnssec?.ds ? `<code class="ds-record">${escapeHtml(p.dnssec.ds)}</code>` : ''}`;
    const sev = { high: 0, medium: 1, low: 2 };
    const sorted = [...p.checks].sort((a, b) => (a.pass === false ? 0 : a.pass === null ? 1 : 2) - (b.pass === false ? 0 : b.pass === null ? 1 : 2) || sev[a.severity] - sev[b.severity]);
    $('#posture-checks-sub').textContent = `${p.checks.length} controles ponderados${Object.keys(p.errors).length ? ` · errores: ${Object.entries(p.errors).map(([k, v]) => `${k}: ${v}`).join(' | ')}` : ''}`;
    $('#posture-checks').innerHTML = `<ul class="check-list">${sorted.map((c) => `<li class="check ${c.pass === true ? 'ok' : c.pass === false ? 'fail' : 'unknown'}">
      <span class="check-icon">${c.pass === true ? '✓' : c.pass === false ? '✕' : '?'}</span>
      <div><b>${escapeHtml(c.title)}</b> <span class="sev sev-${c.severity}">${c.severity}</span><p>${escapeHtml(c.detail)}</p></div>
      <div class="check-actions">${c.pass === false && c.fix ? `<button class="mini-btn" data-setting="${escapeHtml(c.fix.setting)}" data-value="${escapeHtml(c.fix.value)}">Corregir → ${escapeHtml(c.fix.value)}</button>` : ''}${c.docs ? `<a class="mini-btn" href="${escapeHtml(c.docs)}" target="_blank" rel="noopener noreferrer">Docs ↗</a>` : ''}<span class="weight">${c.weight} pts</span></div>
    </li>`).join('')}</ul>`;
    $('#kpi-posture').textContent = `${p.score ?? '—'} · ${p.grade}`;
  } catch (error) { $('#posture-checks').innerHTML = errorBox(error); }
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-setting]'); if (!b) return;
  const { setting, value } = b.dataset;
  if (!confirm(`¿Cambiar ${setting} a "${value}" en Cloudflare?`)) return;
  b.disabled = true;
  try {
    await api(`/posture/settings/${encodeURIComponent(setting)}`, { method: 'PATCH', body: JSON.stringify({ value, confirm: true }) });
    showToast(`${setting} → ${value} aplicado.`);
    state.posture = null;
    await loadPosture(true);
  } catch (error) { showToast(`${error.message} (el token necesita Zone Settings: Edit)`, true); }
  finally { b.disabled = false; }
});
$('#refresh-posture').addEventListener('click', () => loadPosture());

// ---------------------------------------------------------------- rule engine
const splitList = (v) => String(v || '').split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
function engineBody() {
  const kind = $('#engine-kind').value;
  const body = {
    kind, description: $('#engine-description').value.trim() || undefined, action: $('#engine-action').value,
    conditions: { host: $('#engine-host').value.trim(), method: $('#engine-method').value, asn: $('#engine-asn').value.trim(), country: $('#engine-country').value.trim().toUpperCase(), excludeVerifiedBots: $('#engine-exclude-bots').checked },
  };
  if (kind === 'path') body.paths = splitList($('#engine-path').value);
  if (kind === 'countries') body.countries = splitList($('#engine-countries').value).map((c) => c.toUpperCase());
  if (kind === 'asn') body.asns = splitList($('#engine-asns').value);
  if (kind === 'ip') body.ips = splitList($('#engine-ips').value);
  if (kind === 'useragent') body.userAgent = $('#engine-ua').value.trim();
  if (kind === 'rate') Object.assign(body, { path: $('#engine-rate-path').value.trim(), requests: Number($('#engine-rate-count').value), period: Number($('#engine-rate-period').value), timeout: Number($('#engine-rate-timeout').value) });
  return body;
}
function updateEngineForm() {
  const kind = $('#engine-kind').value;
  $$('[data-kinds]').forEach((el) => el.classList.toggle('hidden', !el.dataset.kinds.split(' ').includes(kind)));
  $('#engine-action-fields').classList.toggle('hidden', kind === 'rate');
  refreshEnginePreview();
}
const refreshEnginePreview = debounce(async () => {
  try {
    const p = await api('/engine/preview', { method: 'POST', body: JSON.stringify(engineBody()) });
    $('#engine-preview-title').textContent = `${actionLabel(p.rule.action)} · ${p.label}`;
    $('#engine-preview-expr').textContent = p.rule.expression;
    $('#engine-preview-phase').textContent = p.phase === 'ratelimit' ? 'LÍMITE DE SOLICITUDES' : 'WAF PERSONALIZADO';
    const i = p.impact;
    $('#engine-impact').innerHTML = `<div class="impact-head"><b>${full(i.matched)}</b> de ${full(i.sampleSize)} eventos archivados coincidirían · <b>${full(i.uniqueIps)}</b> IPs</div>${i.examples.map((x) => `<div class="cell-sub">${fmtDate(x.datetime)} · ${escapeHtml(x.ip)} · ${escapeHtml(x.path || '')}</div>`).join('')}<small>${escapeHtml(p.note)}</small>`;
    $('#engine-status').innerHTML = '<i class="status-dot"></i> LISTO';
  } catch (error) {
    $('#engine-preview-expr').textContent = '—';
    $('#engine-impact').innerHTML = '';
    $('#engine-status').innerHTML = `<i class="status-dot bad"></i> ${escapeHtml(error.message)}`;
  }
}, 350);
$('#engine-kind').addEventListener('change', updateEngineForm);
$('#engine-form').addEventListener('input', refreshEnginePreview);
$('#engine-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const button = $('#engine-submit');
  button.disabled = true; button.textContent = 'Creando…';
  try {
    const result = await api('/engine/rules', { method: 'POST', body: JSON.stringify(engineBody()) });
    showToast(`Regla creada desactivada (${result.phase}). Revísala y actívala.`);
    switchView(result.phase === 'ratelimit' ? 'ratelimit' : 'waf');
  } catch (error) { showToast(error.message, true); }
  finally { button.disabled = false; button.textContent = 'Crear regla en Cloudflare'; }
});

// ---------------------------------------------------------------- intel
async function loadFeeds() {
  try {
    const f = await api('/threat-feeds');
    $('#feeds-status').innerHTML = `<dl class="details-grid">
      <div><dt>TOR EXIT NODES</dt><dd>${full(f.counts.tor)}</dd></div><div><dt>SPAMHAUS DROP v4</dt><dd>${full(f.counts.dropV4)} rangos</dd></div>
      <div><dt>SPAMHAUS DROP v6</dt><dd>${full(f.counts.dropV6)} rangos</dd></div><div><dt>ABUSEIPDB</dt><dd>${f.abuseIpDb ? 'Configurado' : 'Opcional · ABUSEIPDB_API_KEY'}</dd></div>
      <div><dt>ACTUALIZADO</dt><dd>${fmtDate(f.updatedAt)}</dd></div><div><dt>ERRORES</dt><dd>${escapeHtml(Object.entries(f.errors || {}).map(([k, v]) => `${k}: ${v}`).join(' · ') || 'Ninguno')}</dd></div>
    </dl><div class="cell-sub feed-sources">${Object.values(f.sources).map((s) => `<a href="${escapeHtml(s)}" target="_blank" rel="noopener noreferrer">${escapeHtml(new URL(s).host + new URL(s).pathname)}</a>`).join(' · ')}</div>`;
  } catch (error) { $('#feeds-status').innerHTML = errorBox(error); }
}
$('#refresh-feeds').addEventListener('click', async () => { try { await api('/threat-feeds/refresh', { method: 'POST' }); showToast('Listas actualizadas.'); loadFeeds(); } catch (error) { showToast(error.message, true); } });
$('#intel-search-form').addEventListener('submit', (e) => { e.preventDefault(); const ip = $('#intel-search-ip').value.trim(); if (ip) openIpDetails(ip); });

// ---------------------------------------------------------------- audit
function renderAudit() {
  const text = ($('#audit-filter-text').value || '').trim().toLowerCase();
  const action = ($('#audit-filter-action').value || '').trim().toLowerCase();
  const from = $('#audit-filter-from').value ? new Date(`${$('#audit-filter-from').value}T00:00:00`).getTime() : null;
  const to = $('#audit-filter-to').value ? new Date(`${$('#audit-filter-to').value}T23:59:59`).getTime() : null;
  const local = state.auditSource === 'local';
  const rows = (local ? state.audit : state.cfAudit).filter((e) => {
    const ts = new Date(local ? e.timestamp : e.when).getTime();
    const hay = JSON.stringify(e).toLowerCase();
    return (!text || hay.includes(text)) && (!action || String(e.action || '').toLowerCase().includes(action)) && (from === null || ts >= from) && (to === null || ts <= to);
  });
  if (!rows.length) { $('#audit-table').innerHTML = '<div class="empty">No hay operaciones que coincidan.</div>'; return; }
  $('#audit-table').innerHTML = local
    ? `<table class="data-table"><thead><tr><th>Fecha</th><th>Acción</th><th>Objetivo</th><th>Detalle</th></tr></thead><tbody>${rows.map((e) => `<tr><td>${fmtDate(e.timestamp)}</td><td><span class="pill action">${escapeHtml(e.action)}</span></td><td class="mono">${escapeHtml(e.target || '—')}</td><td>${escapeHtml(e.details || '—')}</td></tr>`).join('')}</tbody></table>`
    : `<table class="data-table"><thead><tr><th>Fecha</th><th>Acción</th><th>Actor</th><th>Recurso</th><th>Interfaz</th><th>Detalle</th></tr></thead><tbody>${rows.map((e) => `<tr><td>${fmtDate(e.when)}</td><td><span class="pill ${e.result === false ? 'danger' : 'action'}">${escapeHtml(e.action)}</span></td><td>${escapeHtml(e.actor || '—')}<div class="cell-sub">${escapeHtml(e.actorIp || '')}</div></td><td>${escapeHtml(e.resourceType || '—')}<div class="cell-sub">${escapeHtml(e.zone || e.resourceId || '')}</div></td><td>${escapeHtml(e.interface || '—')}</td><td><details class="event-more"><summary>Ver</summary><div>${escapeHtml(JSON.stringify(e.metadata || {}))}</div></details></td></tr>`).join('')}</tbody></table>`;
}
async function loadAudit(quiet = false) {
  if (!quiet) $('#audit-table').innerHTML = '<div class="loading">Cargando…</div>';
  try {
    if (state.auditSource === 'local') state.audit = (await api('/audit?limit=10000')).entries || [];
    else state.cfAudit = (await api('/cf-audit?days=90')).entries || [];
    $('#audit-title').textContent = state.auditSource === 'local' ? 'Historial de Secure Wall' : 'Audit Log de la cuenta Cloudflare';
    $('#audit-sub').textContent = state.auditSource === 'local' ? 'data/audit.log · acciones ejecutadas desde este panel' : 'Cloudflare Account Audit Logs API · últimos 90 días';
    renderAudit();
  } catch (error) { $('#audit-table').innerHTML = errorBox(error, state.auditSource === 'cloudflare' ? 'Requiere permiso Account · Audit Logs: Read.' : ''); }
}
bindSegmented('#audit-source', ({ source }) => { state.auditSource = source; loadAudit(); });

// ---------------------------------------------------------------- filters wiring
function bindFilterInputs(selectors, cb) { for (const s of selectors) { $(s)?.addEventListener('input', cb); $(s)?.addEventListener('change', cb); } }
function clearInputs(selectors) { for (const s of selectors) { const el = $(s); if (el.type === 'checkbox') el.checked = false; else el.value = ''; } }
bindFilterInputs(['#waf-filter-text', '#waf-filter-id', '#waf-filter-action', '#waf-filter-status'], () => renderRules('waf'));
bindFilterInputs(['#rate-filter-text', '#rate-filter-id', '#rate-filter-period', '#rate-filter-status', '#rate-filter-min', '#rate-filter-max'], () => renderRules('ratelimit'));
bindFilterInputs(['#ipblock-filter-text', '#ipblock-filter-id', '#ipblock-filter-status'], renderIpBlocks);
bindFilterInputs(['#audit-filter-text', '#audit-filter-action', '#audit-filter-from', '#audit-filter-to'], renderAudit);
bindFilterInputs(['#event-filter-ip', '#event-filter-asn', '#event-filter-action', '#event-filter-country', '#event-filter-source', '#event-filter-path', '#event-filter-colo', '#event-filter-search', '#event-filter-blocked'], applyEventFilters);
bindFilterInputs(['#overview-filter-action', '#overview-filter-country', '#overview-filter-asn', '#overview-filter-query'], () => applyOverviewFilters());
$('#event-filter-apply').addEventListener('click', () => loadEvents());
$('#event-filter-reset').addEventListener('click', () => { clearInputs(['#event-filter-from', '#event-filter-to', '#event-filter-ip', '#event-filter-asn', '#event-filter-country', '#event-filter-path', '#event-filter-colo', '#event-filter-search', '#event-filter-action', '#event-filter-source', '#event-filter-blocked']); $('#event-hours').value = '720'; loadEvents(); });
$('#event-hours').addEventListener('change', () => loadEvents());
$('#overview-filter-apply').addEventListener('click', () => { $('#event-hours').value = $('#overview-filter-window').value; loadEvents(true); });
$('#overview-filter-reset').addEventListener('click', () => { clearInputs(['#overview-filter-asn', '#overview-filter-action', '#overview-filter-country', '#overview-filter-query']); $('#overview-filter-window').value = '720'; $('#event-hours').value = '720'; loadEvents(true); });
$('#waf-filter-reset').addEventListener('click', () => { clearInputs(['#waf-filter-text', '#waf-filter-id', '#waf-filter-action', '#waf-filter-status']); renderRules('waf'); });
$('#rate-filter-reset').addEventListener('click', () => { clearInputs(['#rate-filter-text', '#rate-filter-id', '#rate-filter-period', '#rate-filter-status', '#rate-filter-min', '#rate-filter-max']); renderRules('ratelimit'); });
$('#ipblock-filter-reset').addEventListener('click', () => { clearInputs(['#ipblock-filter-text', '#ipblock-filter-id', '#ipblock-filter-status']); renderIpBlocks(); });
$('#audit-filter-reset').addEventListener('click', () => { clearInputs(['#audit-filter-text', '#audit-filter-action', '#audit-filter-from', '#audit-filter-to']); renderAudit(); });

// ---------------------------------------------------------------- globe
let globe = null;
function describeGlobeItem(item, geo) {
  if (item.type === 'colo') {
    const c = item.colo;
    return `<strong>${escapeHtml(c.code)} · Cloudflare</strong><div class="tip-line"><span>Data center</span><b>${escapeHtml(c.name)}</b></div><div class="tip-line"><span>Estado</span><b>${escapeHtml(c.status || 'n/d')}</b></div><div class="tip-line"><span>Eventos servidos</span><b>${full(c.count)}</b></div><div class="tip-action">FUENTE: CLOUDFLARESTATUS.COM · OURAIRPORTS</div>`;
  }
  const m = item.marker; const e = m.event;
  const where = geo ? [geo.city, geo.region, geo.country].filter(Boolean).join(', ') : `${countryName(m.country)} (centro aproximado del país)`;
  return `<strong>${escapeHtml(m.ip)}</strong>
    <div class="tip-line"><span>Eventos</span><b>${full(m.count)} · ${escapeHtml(Object.entries(m.actions).map(([a, n]) => `${actionLabel(a)} ${n}`).join(', '))}</b></div>
    <div class="tip-line"><span>Red</span><b>${escapeHtml(e.clientASNDescription || geo?.asnName || (e.clientAsn ? `AS${e.clientAsn}` : '—'))}</b></div>
    <div class="tip-line"><span>Ubicación</span><b>${escapeHtml(where)}</b></div>
    <div class="tip-line"><span>Edge</span><b>${escapeHtml(Object.keys(m.colos).join(', ') || '—')}</b></div>
    <div class="tip-line"><span>Última ruta</span><b>${escapeHtml([e.clientRequestHTTPMethodName, e.clientRequestPath].filter(Boolean).join(' ') || '—')}</b></div>
    <div class="tip-action">CLIC PARA ABRIR EL PERFIL COMPLETO</div>`;
}
function applyOverviewFilters() {
  if (!globe) return;
  const action = $('#overview-filter-action').value;
  const country = ($('#overview-filter-country').value || '').trim().toUpperCase();
  const q = ($('#overview-filter-query').value || '').trim().toLowerCase();
  const asn = ($('#overview-filter-asn').value || '').trim().toLowerCase().replace(/^as/, '');
  const cutoff = Date.now() - Number($('#overview-filter-window').value || 720) * 3600_000;
  const filtered = state.events.filter((e) => {
    const t = new Date(e.datetime || 0).getTime();
    const hay = [e.clientIP, e.clientAsn, e.clientASNDescription, e.clientCountryName, e.source, e.clientRequestPath, e.edgeColoName, e.userAgent].join(' ').toLowerCase();
    return (!t || t >= cutoff) && (!action || e.action === action) && (!country || e.clientCountryName === country) && (!asn || String(e.clientAsn) === asn) && (!q || hay.includes(q));
  });
  globe.setEvents(filtered);
  enrichGlobeGeo();
  updateGlobeStats();
}
function updateGlobeStats() {
  const s = globe?.stats(); if (!s) return;
  $('#globe-stats').textContent = `${s.markers} IPS · ${s.precise} GEOLOCALIZADAS · ${s.colos} COLOS · ${s.arcs} RUTAS`;
}
let geoBusy = false;
async function enrichGlobeGeo() {
  if (!globe || geoBusy) return;
  const ips = globe.missingGeoIps();
  if (!ips.length) return;
  geoBusy = true;
  try {
    globe.markGeoTried(ips);
    const { geo } = await api('/ip-intel/geo-batch', { method: 'POST', body: JSON.stringify({ ips }) });
    globe.setGeo(geo);
    updateGlobeStats();
  } catch { /* globe falls back to country label points */ }
  finally { geoBusy = false; }
}
async function loadReference() {
  try {
    state.reference = await api('/geo/reference');
    globe?.setReference(state.reference);
    updateGlobeStats();
  } catch (error) { showToast(`Referencia geográfica no disponible: ${error.message}`, true); }
}

// ---------------------------------------------------------------- IP profile
async function getIpIntel(ip) {
  if (!ipIntelCache.has(ip)) ipIntelCache.set(ip, api(`/ip-intel/${encodeURIComponent(ip)}`).catch((error) => ({ available: false, ip, reason: error.message })));
  return ipIntelCache.get(ip);
}
function detailPair(label, value) {
  let d = value;
  // Fields the sources did not return are simply omitted.
  if (d === null || d === undefined || d === '' || d === '—' || (typeof d === 'string' && !d.trim())) return '';
  if (typeof d === 'boolean') d = d ? 'Sí' : 'No';
  else if (typeof d === 'object') d = JSON.stringify(d);
  return `<div class="ip-detail-pair"><span>${escapeHtml(label)}</span><b>${escapeHtml(d)}</b></div>`;
}
const detailCard = (title, pairs, extra = '') => {
  const rows = pairs.filter(Boolean);
  return rows.length ? `<section class="ip-detail-card"><h3>${escapeHtml(title)}</h3>${rows.join('')}${extra}</section>` : '';
};
function renderMapCard(location) {
  let lat = location?.latitude == null ? NaN : Number(location.latitude);
  let lon = location?.longitude == null ? NaN : Number(location.longitude);
  let byCountry = false;
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
    const c = state.reference?.countries?.[String(location?.countryCode || '').toUpperCase()];
    if (c) { lat = c.lat; lon = c.lon; byCountry = true; }
  }
  const place = [location?.city, location?.region, location?.country].filter(Boolean).join(', ');
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return '';
  const pLat = byCountry ? 18 : 0.45; const pLon = byCountry ? 22 : 0.65;
  const bbox = [lon - pLon, lat - pLat, lon + pLon, lat + pLat].map((v) => v.toFixed(5)).join('%2C');
  const src = `https://www.openstreetmap.org/export/embed.html?bbox=${bbox}&layer=mapnik&marker=${lat.toFixed(5)}%2C${lon.toFixed(5)}`;
  const note = byCountry ? 'Punto de etiqueta del país (Natural Earth); no es la posición real.' : (location.accuracyRadius ? `Radio de precisión del proveedor: ${location.accuracyRadius} km` : 'Punto estimado por la base de datos de geolocalización IP');
  return `<section class="ip-map-card"><div class="ip-map-head"><div><h3>Ubicación geográfica aproximada</h3><p>${escapeHtml(place || countryName(location?.countryCode))}</p></div><a href="https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=${byCountry ? 4 : 10}/${lat}/${lon}" target="_blank" rel="noopener noreferrer">Abrir mapa ↗</a></div><iframe class="ip-location-map" title="Mapa aproximado" src="${src}" loading="lazy" referrerpolicy="no-referrer"></iframe><div class="ip-map-foot">${escapeHtml(note)} · OpenStreetMap</div></section>`;
}
let ipHistory = null; let ipEventsPage = 0;
let ipHistoryFilters = { search: '', action: '', source: '' };
function renderIpHistory() {
  const all = ipHistory?.events || [];
  const s = ipHistoryFilters.search.toLowerCase();
  const events = all.filter((e) => (!s || JSON.stringify(e).toLowerCase().includes(s)) && (!ipHistoryFilters.action || e.action === ipHistoryFilters.action) && (!ipHistoryFilters.source || String(e.source).toLowerCase().includes(ipHistoryFilters.source.toLowerCase())));
  const per = 40; const pages = Math.max(1, Math.ceil(events.length / per));
  ipEventsPage = Math.min(ipEventsPage, pages - 1);
  const hist = {}; for (const e of all) { const d = String(e.datetime).slice(0, 10); hist[d] = (hist[d] || 0) + 1; }
  const days = Object.keys(hist).sort();
  return `<section class="ip-history-card"><div class="ip-history-head"><div><h3>Historial de eventos de esta IP</h3><p>${full(ipHistory?.cloudflareCount ?? 0)} de Cloudflare (${escapeHtml(ipHistory?.history?.retentionDays ?? '?')} días de retención) · ${full(ipHistory?.localArchiveCount ?? 0)} solo en archivo local${ipHistory?.truncated ? ' · resultado truncado' : ''}</p></div><span class="tag">${full(events.length)} / ${full(all.length)}</span></div>
    ${days.length > 1 ? `<div class="ip-hist-spark">${Charts.sparkline(days.map((d) => hist[d]), 'var(--red)', 600, 40)}<span>${escapeHtml(days[0])} → ${escapeHtml(days.at(-1))}</span></div>` : ''}
    <div class="filter-grid inline-filters"><input data-ip-history-filter="search" value="${escapeHtml(ipHistoryFilters.search)}" placeholder="Buscar ruta, Ray ID, UA…"><select data-ip-history-filter="action"><option value="">Todas las acciones</option>${['block', 'managed_challenge', 'challenge', 'js_challenge', 'log'].map((a) => `<option value="${a}" ${ipHistoryFilters.action === a ? 'selected' : ''}>${actionLabel(a)}</option>`).join('')}</select><input data-ip-history-filter="source" value="${escapeHtml(ipHistoryFilters.source)}" placeholder="Producto"></div>
    ${events.length ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Fecha</th><th>Acción</th><th>Producto</th><th>Solicitud</th><th>Edge</th><th>Más</th></tr></thead><tbody>${events.slice(ipEventsPage * per, (ipEventsPage + 1) * per).map((e) => `<tr><td>${fmtDate(e.datetime)}</td><td><span class="pill ${actionClass(e.action)}">${escapeHtml(actionLabel(e.action))}</span></td><td>${escapeHtml(e.source || '—')}</td><td class="cell-sub">${escapeHtml(e.clientRequestHTTPMethodName || '')} ${escapeHtml(e.clientRequestHTTPHost || '')}${escapeHtml(e.clientRequestPath || '')}${escapeHtml(e.clientRequestQuery || '')}</td><td>${escapeHtml(e.edgeColoName || '—')} ${e.edgeResponseStatus ? `· ${escapeHtml(e.edgeResponseStatus)}` : ''}</td><td><details class="event-more"><summary>Detalles</summary><div><b>Ray:</b> ${escapeHtml(e.rayName || '—')}<br><b>Regla:</b> ${escapeHtml(e.ruleId || '—')} ${escapeHtml(e.description || '')}<br><b>UA:</b> ${escapeHtml(e.userAgent || '—')}<br><b>Referer:</b> ${escapeHtml(e.clientRefererHost || '—')}</div></details></td></tr>`).join('')}</tbody></table></div>` : `<div class="empty">${escapeHtml(ipHistory?.error || 'Sin eventos.')}</div>`}
    <div class="pager"><span>Página ${ipEventsPage + 1}/${pages}</span><div><button class="mini-btn" data-ip-history-page="-1" ${ipEventsPage <= 0 ? 'disabled' : ''}>Anterior</button><button class="mini-btn" data-ip-history-page="1" ${ipEventsPage >= pages - 1 ? 'disabled' : ''}>Siguiente</button></div></div></section>`;
}
function renderRiskCard(risk, threat) {
  if (!risk) return '';
  const abuse = threat?.abuseIpDb;
  return `<section class="ip-detail-card risk-card"><h3>Evaluación de riesgo</h3><div class="risk-head">${riskBadge(risk)}<span class="risk-level">${escapeHtml(risk.level.toUpperCase())}</span></div>
    <ul class="factor-list">${risk.factors.length ? risk.factors.map((f) => `<li><b>+${f.points}</b> ${escapeHtml(f.label)}<small>${escapeHtml(f.source)}</small></li>`).join('') : '<li>Sin factores de riesgo en las fuentes consultadas.</li>'}</ul>
    ${detailPair('Spamhaus DROP', threat?.spamhausDrop === null ? null : threat?.spamhausDrop ? `Sí · ${threat.spamhausEntry?.cidr} (${threat.spamhausEntry?.sblid})` : 'No')}
    ${detailPair('Nodo de salida Tor', threat?.torExit)}
    ${detailPair('AbuseIPDB', abuse && !abuse.error ? `${abuse.abuseConfidenceScore}% · ${abuse.totalReports} reportes${abuse.usageType ? ` · ${abuse.usageType}` : ''}` : null)}
    <small class="cell-sub">${escapeHtml(risk.note)}</small></section>`;
}
function renderIpIntel(ip, intel, risk, eventRecord) {
  const n = intel.network || {}; const l = intel.location || {}; const c = intel.company || {}; const p = intel.privacy || {}; const md = intel.metadata || {}; const r = intel.radar;
  const cards = [
    renderRiskCard(risk, intel.threat),
    detailCard('Identificación', [detailPair('Dirección IP', ip), detailPair('Hostname / PTR', intel.hostname), detailPair('Fuentes', (intel.source || []).join(', ')), detailPair('Resultado', intel.available ? 'Información disponible' : intel.reason), detailPair('Consultado', fmtDate(md.lastUpdated))]),
    detailCard('Red / ASN', [detailPair('ASN', n.asn), detailPair('Proveedor / ISP', n.isp || n.name || c.name), detailPair('Organización', c.name || n.name), detailPair('Dominio', n.domain || c.domain), detailPair('Tipo de red', n.type || c.type), detailPair('Uso de red', n.userType), detailPair('Prefijo / CIDR', n.route || n.cidr), detailPair('Rango', n.rangeStart ? `${n.rangeStart} – ${n.rangeEnd}` : null), detailPair('Registro', n.registry), detailPair('Alta', n.registrationDate), detailPair('Abuse e-mail', c.abuseEmail), detailPair('Abuse teléfono', c.abusePhone)]),
    r ? detailCard('Cloudflare Radar', [detailPair('ASN', r.asn ? `AS${r.asn} · ${r.asnName}` : null), detailPair('Organización', r.asnOrgName), detailPair('País del ASN', r.asnCountry), detailPair('Web', r.website), detailPair('Usuarios estimados', r.estimatedUsers != null ? full(r.estimatedUsers) : null), detailPair('ASN relacionados', r.related.map((x) => `AS${x.asn} ${x.name}`).join(' · '))], r.url ? `<a class="mini-btn card-link" href="${escapeHtml(r.url)}" target="_blank" rel="noopener noreferrer">Ver en Radar ↗</a>` : '') : '',
    detailCard('Geolocalización aproximada', [detailPair('País', l.country ? `${flag(l.countryCode)} ${l.country}` : null), detailPair('Región', l.region), detailPair('Ciudad', l.city), detailPair('Código postal', l.postalCode), detailPair('Coordenadas', l.latitude != null ? `${l.latitude}, ${l.longitude}` : null), detailPair('Precisión (km)', l.accuracyRadius), detailPair('Zona horaria', l.timezone), detailPair('Continente', l.continent), detailPair('UE', l.isInEu), detailPair('Moneda', l.currency)]),
    detailCard('Privacidad y conexión', [detailPair('Anónima', p.anonymous), detailPair('VPN', p.vpn), detailPair('Proxy', p.proxy), detailPair('Proxy residencial', p.residentialProxy), detailPair('Tor', p.tor), detailPair('Relay', p.relay), detailPair('Hosting', p.hosting), detailPair('Móvil', p.mobile), detailPair('Anycast', p.anycast), detailPair('Categoría', p.connectionCategory)]),
    detailCard('RDAP', [detailPair('Handle', intel.rdap?.handle), detailPair('Nombre', intel.rdap?.name), detailPair('Tipo', intel.rdap?.type), detailPair('Estado', intel.rdap?.status?.join(', ')), detailPair('Entidades', intel.rdap?.entities?.map((x) => `${x.name || x.handle} (${(x.roles || []).join(', ')})`).join(' · '))]),
    eventRecord ? detailCard('Evento de referencia', [detailPair('Fecha', fmtDate(eventRecord.datetime)), detailPair('Acción', actionLabel(eventRecord.action)), detailPair('Producto / regla', [eventRecord.source, eventRecord.ruleId].filter(Boolean).join(' · ')), detailPair('Ray ID', eventRecord.rayName), detailPair('Solicitud', [eventRecord.clientRequestHTTPMethodName, eventRecord.clientRequestHTTPHost, eventRecord.clientRequestPath].filter(Boolean).join(' ')), detailPair('Edge / estado', [eventRecord.edgeColoName, eventRecord.edgeResponseStatus].filter(Boolean).join(' · ')), detailPair('User-Agent', eventRecord.userAgent)]) : '',
  ];
  return `<div class="ip-profile-layout">${renderMapCard(l)}<div class="ip-detail-grid">${cards.join('')}</div><div id="ip-history-slot">${renderIpHistory()}</div></div>`;
}
function syncModalBlockButton(ip) {
  const blocked = state.ipBlocks.some((b) => b.ip === ip && b.enabled);
  const btn = $('#ip-modal-block');
  btn.textContent = blocked ? 'Desbloquear IP' : 'Bloquear IP';
  btn.className = blocked ? 'secondary-btn' : 'mini-btn danger';
  btn.dataset.ipAction = blocked ? 'unblock' : 'block';
  btn.dataset.ip = ip;
}
async function openIpDetails(ip, eventRecord = state.events.find((e) => e.clientIP === ip)) {
  activeModalIp = ip; ipHistory = null; ipEventsPage = 0; ipHistoryFilters = { search: '', action: '', source: '' };
  $('#ip-modal-title').textContent = ip;
  $('#ip-modal-subtitle').textContent = eventRecord?.clientCountryName ? `${flag(eventRecord.clientCountryName)} ${countryName(eventRecord.clientCountryName)} · ${eventRecord.clientASNDescription || ''}` : 'Perfil de red, riesgo e historial';
  $('#ip-modal-body').innerHTML = '<div class="loading">Consultando IPinfo, Radar, RDAP, Spamhaus, Tor y el histórico de Cloudflare…</div>';
  syncModalBlockButton(ip);
  if (!$('#ip-details-modal').open) $('#ip-details-modal').showModal();
  const [intelR, historyR, riskR] = await Promise.allSettled([getIpIntel(ip), api(`/ip-intel/${encodeURIComponent(ip)}/events`), api(`/ip-intel/${encodeURIComponent(ip)}/risk`)]);
  if (activeModalIp !== ip) return;
  const intel = intelR.status === 'fulfilled' ? intelR.value : { available: false, reason: intelR.reason?.message };
  ipHistory = historyR.status === 'fulfilled' ? historyR.value : { events: [], error: historyR.reason?.message };
  $('#ip-modal-body').innerHTML = renderIpIntel(ip, intel, riskR.status === 'fulfilled' ? riskR.value : null, eventRecord || ipHistory.events?.[0]);
}
document.addEventListener('input', debounce((e) => {
  const f = e.target.closest('[data-ip-history-filter]'); if (!f || !ipHistory) return;
  ipHistoryFilters[f.dataset.ipHistoryFilter] = f.value; ipEventsPage = 0;
  const pos = f.selectionStart; const key = f.dataset.ipHistoryFilter;
  $('#ip-history-slot').innerHTML = renderIpHistory();
  const again = $(`[data-ip-history-filter="${key}"]`); again?.focus(); if (pos != null && again?.setSelectionRange) again.setSelectionRange(pos, pos);
}, 250));
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-ip-history-page]'); if (!b || !ipHistory) return;
  ipEventsPage += Number(b.dataset.ipHistoryPage); $('#ip-history-slot').innerHTML = renderIpHistory();
});
$('#ip-modal-close').addEventListener('click', () => $('#ip-details-modal').close());
$('#ip-modal-close-secondary').addEventListener('click', () => $('#ip-details-modal').close());
$('#ip-modal-copy').addEventListener('click', async () => { try { await navigator.clipboard.writeText(activeModalIp); showToast('IP copiada.'); } catch { showToast('No se pudo copiar.', true); } });
$('#ip-details-modal').addEventListener('click', (e) => { if (e.target === $('#ip-details-modal')) $('#ip-details-modal').close(); });

// Shared actions: open IP profile, rule toggle/delete, IP block/unblock.
document.addEventListener('click', async (e) => {
  const detail = e.target.closest('[data-open-ip-details]');
  if (detail) { openIpDetails(detail.dataset.ip); return; }
  const ruleButton = e.target.closest('[data-action]');
  if (ruleButton) {
    const { action, type, id } = ruleButton.dataset;
    const rule = state[type]?.find((r) => r.id === id); if (!rule) return;
    if (action === 'delete-rule' && !confirm(`¿Eliminar definitivamente la regla “${rule.description || id}”?`)) return;
    ruleButton.disabled = true;
    try {
      if (action === 'toggle') {
        const enabled = ruleButton.dataset.enabled !== 'true';
        await api(`/${type}/rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) });
        showToast(enabled ? 'Regla activada.' : 'Regla desactivada.');
      } else {
        await api(`/${type}/rules/${encodeURIComponent(id)}`, { method: 'DELETE', body: JSON.stringify({ confirm: true }) });
        showToast('Regla eliminada.');
      }
      await Promise.all([loadRules(type, true), loadOverview()]);
    } catch (error) { showToast(error.message, true); }
    finally { ruleButton.disabled = false; }
    return;
  }
  const ipButton = e.target.closest('[data-ip-action]');
  if (ipButton) {
    const { ip, ipAction } = ipButton.dataset;
    if (!confirm(`¿Confirmas ${ipAction === 'block' ? 'BLOQUEAR' : 'desbloquear'} ${ip} en Cloudflare? ${ipAction === 'block' ? 'La regla se activa de inmediato.' : ''}`)) return;
    ipButton.disabled = true;
    try {
      await api(ipAction === 'block' ? '/ip-blocks/block' : '/ip-blocks/unblock', { method: 'POST', body: JSON.stringify({ ip }) });
      showToast(ipAction === 'block' ? `IP ${ip} bloqueada.` : `IP ${ip} desbloqueada.`);
      await loadIpBlocks(true);
      await Promise.all([loadEvents(true), loadOverview(), currentView === 'hunting' ? loadHunting(true) : null]);
      if (activeModalIp === ip) syncModalBlockButton(ip);
    } catch (error) { showToast(error.message, true); }
    finally { ipButton.disabled = false; }
  }
});

// ---------------------------------------------------------------- live stream (SSE)
function connectStream() {
  const source = new EventSource('/api/stream');
  source.addEventListener('hello', () => $('#live-chip').classList.remove('offline'));
  source.addEventListener('security', (msg) => {
    let events = [];
    try { events = JSON.parse(msg.data); } catch { return; }
    state.liveCount += events.length;
    $('#live-count').textContent = `${state.liveCount} NUEVOS`;
    const feed = $('#live-feed');
    feed.querySelector('.empty')?.remove();
    for (const e of events.slice(0, 30).reverse()) {
      const li = document.createElement('li');
      li.className = 'live-item fresh';
      li.innerHTML = `<span class="pill ${actionClass(e.action)}">${escapeHtml(actionLabel(e.action))}</span><button class="event-ip-btn" data-open-ip-details data-ip="${escapeHtml(e.clientIP)}">${escapeHtml(e.clientIP)}</button><span class="cell-sub">${flag(e.clientCountryName)} ${escapeHtml(e.clientCountryName || '')} · ${escapeHtml(e.source || '')} · ${escapeHtml(e.clientRequestPath || '')}</span><time>${new Date(e.datetime).toLocaleTimeString()}</time>`;
      feed.prepend(li);
      setTimeout(() => li.classList.remove('fresh'), 2500);
    }
    while (feed.children.length > 60) feed.lastElementChild.remove();
    const known = new Set(state.events.map((x) => `${x.rayName}|${x.datetime}|${x.clientIP}`));
    const fresh = events.filter((x) => !known.has(`${x.rayName}|${x.datetime}|${x.clientIP}`));
    if (fresh.length) { state.events = [...fresh, ...state.events]; applyOverviewFilters(); if (currentView === 'events') renderEvents(); }
    if (events.some((x) => x.action === 'block')) showToast(`${events.length} eventos nuevos de seguridad recibidos.`);
  });
  source.onerror = () => $('#live-chip').classList.add('offline');
}

// ---------------------------------------------------------------- command palette
const COMMANDS = [
  ...Object.entries(VIEW_LABELS).map(([view, label]) => ({ label: `Ir a ${label}`, run: () => switchView(view) })),
  { label: 'Sincronizar todo con Cloudflare', run: () => refreshAll(true) },
  { label: 'Exportar eventos (CSV)', run: () => exportEvents('csv') },
  { label: 'Activar / desactivar modo "Bajo ataque"', run: () => { switchView('posture'); setTimeout(() => $('#under-attack-btn').click(), 600); } },
  { label: 'Actualizar listas Tor / Spamhaus', run: () => $('#refresh-feeds').click() },
];
function renderCommands(q) {
  const query = q.trim().toLowerCase();
  const ipLike = /^[0-9a-f:.]{3,}$/i.test(query) && /[.:]/.test(query);
  const items = [
    ...(ipLike ? [{ label: `Investigar IP ${q.trim()}`, run: () => openIpDetails(q.trim()) }] : []),
    ...COMMANDS.filter((c) => !query || c.label.toLowerCase().includes(query)),
  ].slice(0, 10);
  $('#cmd-results').innerHTML = items.map((c, i) => `<li class="${i === 0 ? 'active' : ''}" data-cmd="${i}">${escapeHtml(c.label)}</li>`).join('') || '<li class="empty">Sin resultados</li>';
  return items;
}
let paletteItems = [];
function openPalette() { $('#cmd-input').value = ''; paletteItems = renderCommands(''); $('#cmd-palette').showModal(); $('#cmd-input').focus(); }
function runPalette(index) { const c = paletteItems[index]; $('#cmd-palette').close(); c?.run(); }
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
});
$('#cmd-open').addEventListener('click', openPalette);
$('#cmd-input').addEventListener('input', (e) => { paletteItems = renderCommands(e.target.value); });
$('#cmd-input').addEventListener('keydown', (e) => {
  const lis = $$('#cmd-results li[data-cmd]'); let i = lis.findIndex((li) => li.classList.contains('active'));
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); i = (i + (e.key === 'ArrowDown' ? 1 : -1) + lis.length) % lis.length; lis.forEach((li, k) => li.classList.toggle('active', k === i)); }
  if (e.key === 'Enter') { e.preventDefault(); runPalette(Math.max(0, i)); }
});
$('#cmd-results').addEventListener('click', (e) => { const li = e.target.closest('[data-cmd]'); if (li) runPalette(Number(li.dataset.cmd)); });
$('#cmd-palette').addEventListener('click', (e) => { if (e.target === $('#cmd-palette')) $('#cmd-palette').close(); });

// ---------------------------------------------------------------- refresh & boot
async function refreshAll(showMessage = false) {
  if (refreshing) return;
  refreshing = true;
  try {
    await Promise.all([loadOverview(), loadEvents(true), loadIpBlocks(true), loadView(currentView, true)]);
    $('#last-updated').textContent = `Última sincronización ${new Date().toLocaleTimeString()}`;
    if (showMessage) showToast('Datos sincronizados con Cloudflare.');
  } finally { refreshing = false; }
}
$('#refresh-waf').addEventListener('click', () => loadRules('waf'));
$('#refresh-rate').addEventListener('click', () => loadRules('ratelimit'));
$('#refresh-events').addEventListener('click', () => Promise.all([loadEvents(), loadIpBlocks()]));
$('#refresh-ip-blocks').addEventListener('click', () => loadIpBlocks());
$('#refresh-audit').addEventListener('click', () => loadAudit());

globe = window.createGlobe({
  canvas: $('#globe-canvas'), panel: $('.globe-panel'), tooltip: $('#globe-tooltip'),
  stateLabel: $('#globe-rotation-state'),
  onOpenIp: (ip, event) => openIpDetails(ip, event), describe: describeGlobeItem,
});
updateEngineForm();
const initialView = location.hash.replace('#', '');
if (VIEW_LABELS[initialView] && initialView !== 'overview') switchView(initialView);
else globe.resume();
loadReference();
refreshAll(false);
connectStream();
// Everything (including posture and 30-day history) refreshes every 30 s.
setInterval(() => { state.posture = null; state.daily = null; refreshAll(false); }, 30_000);
