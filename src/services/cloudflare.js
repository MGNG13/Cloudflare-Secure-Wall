const config = require('../config');

const API_BASE = 'https://api.cloudflare.com/client/v4';
const ALLOWED_PHASES = Object.freeze({
  waf: 'http_request_firewall_custom',
  ratelimit: 'http_ratelimit',
});

class CloudflareError extends Error {
  constructor(message, status = 502, details = []) {
    super(message);
    this.name = 'CloudflareError';
    this.status = status;
    this.details = details;
  }
}

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    signal: AbortSignal.timeout(20_000),
    headers: {
      Authorization: `Bearer ${config.token}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
      ...options.headers,
    },
  });

  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new CloudflareError(`Cloudflare devolvió una respuesta no JSON (HTTP ${response.status}).`, response.status);
  }

  if (!response.ok || payload.success === false) {
    const details = Array.isArray(payload.errors) ? payload.errors : [];
    const message = details.map((item) => item.message).filter(Boolean).join('; ')
      || `La API de Cloudflare respondió HTTP ${response.status}.`;
    throw new CloudflareError(message, response.status, details);
  }

  return payload.result;
}

let zoneCache = null;
let zoneCacheAt = 0;

async function getZone(force = false) {
  if (!force && zoneCache && Date.now() - zoneCacheAt < 60_000) return zoneCache;
  const result = await request(`/zones?name=${encodeURIComponent(config.domain)}&per_page=50`);
  const zone = (result || []).find((item) => item.name?.toLowerCase() === config.domain);
  if (!zone) {
    throw new CloudflareError(
      `No encontré ${config.domain} en esta cuenta. Verifica el dominio y que el token tenga Zone Read.`,
      404,
    );
  }
  zoneCache = zone;
  zoneCacheAt = Date.now();
  return zone;
}

async function getEntryPoint(zoneId, phase) {
  const phaseName = ALLOWED_PHASES[phase];
  if (!phaseName) throw new Error('Fase no permitida.');
  try {
    return await request(`/zones/${zoneId}/rulesets/phases/${phaseName}/entrypoint`);
  } catch (error) {
    if (error instanceof CloudflareError && error.status === 404) return null;
    throw error;
  }
}

async function listRules(phase) {
  const zone = await getZone();
  const entrypoint = await getEntryPoint(zone.id, phase);
  return {
    phase,
    phaseName: ALLOWED_PHASES[phase],
    rulesetId: entrypoint?.id || null,
    version: entrypoint?.version || null,
    rules: entrypoint?.rules || [],
    configured: Boolean(entrypoint),
  };
}

async function createRule(phase, rule) {
  const zone = await getZone();
  const phaseName = ALLOWED_PHASES[phase];
  if (!phaseName) throw new Error('Fase no permitida.');
  const entrypoint = await getEntryPoint(zone.id, phase);

  if (entrypoint?.id) {
    return request(`/zones/${zone.id}/rulesets/${entrypoint.id}/rules`, {
      method: 'POST',
      body: JSON.stringify(rule),
    });
  }

  // Si la fase todavía no tiene entrypoint, Cloudflare permite crearlo
  // directamente con la primera regla. No se reemplaza ningún ruleset existente.
  return request(`/zones/${zone.id}/rulesets`, {
    method: 'POST',
    body: JSON.stringify({
      name: 'zone',
      description: `Zone-level ${phaseName} entry point`,
      kind: 'zone',
      phase: phaseName,
      rules: [rule],
    }),
  });
}

async function mutateRule(phase, ruleId, method, body) {
  const zone = await getZone();
  const entrypoint = await getEntryPoint(zone.id, phase);
  if (!entrypoint?.id) throw new CloudflareError('No existe un ruleset para esta fase.', 404);

  const ownedRule = (entrypoint.rules || []).some((rule) => rule.id === ruleId);
  if (!ownedRule) throw new CloudflareError('La regla no pertenece al ruleset activo de este dominio.', 404);

  return request(`/zones/${zone.id}/rulesets/${entrypoint.id}/rules/${encodeURIComponent(ruleId)}`, {
    method,
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
}

async function graphqlRequest(body) {
  const response = await fetch(`${API_BASE}/graphql`, {
    method: 'POST',
    signal: AbortSignal.timeout(20_000),
    headers: {
      Authorization: `Bearer ${config.token}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });
  let payload;
  try { payload = await response.json(); }
  catch { throw new CloudflareError(`Cloudflare GraphQL devolvió una respuesta no JSON (HTTP ${response.status}).`, response.status); }
  if (!response.ok || payload.errors?.length) {
    const details = payload.errors || [];
    const message = details.map((item) => item.message).filter(Boolean).join('; ')
      || `Cloudflare GraphQL respondió HTTP ${response.status}.`;
    throw new CloudflareError(message, response.status || 502, details);
  }
  return payload.data;
}

const BASE_EVENT_FIELDS = `
  action
  clientAsn
  clientCountryName
  clientIP
  clientRequestHTTPHost
  clientRequestPath
  clientRequestQuery
  datetime
  source
  userAgent
  description
`;
// Extra forensic fields of firewallEventsAdaptive (verified on Free plan). If a plan rejects
// any of them, the panel transparently falls back to the base field set.
const EXTENDED_EVENT_FIELDS = `${BASE_EVENT_FIELDS}
  clientASNDescription
  rayName
  edgeColoName
  clientRequestHTTPMethodName
  clientRequestHTTPProtocol
  clientRequestScheme
  edgeResponseStatus
  originResponseStatus
  ruleId
  rulesetId
  kind
  clientIPClass
  sampleInterval
  clientRefererHost
`;
let FIREWALL_EVENT_FIELDS = EXTENDED_EVENT_FIELDS;

async function getFirewallAnalyticsSettings(zoneId) {
  const query = `query FirewallAnalyticsSettings($zoneTag: string) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        settings {
          firewallEventsAdaptive {
            enabled
            maxDuration
            maxPageSize
            notOlderThan
          }
        }
      }
    }
  }`;
  const data = await graphqlRequest({ query, variables: { zoneTag: zoneId } });
  const settings = data?.viewer?.zones?.[0]?.settings?.firewallEventsAdaptive;
  if (!settings?.enabled) throw new CloudflareError('El dataset firewallEventsAdaptive no está habilitado para este token o zona.', 403);
  return {
    enabled: Boolean(settings.enabled),
    maxDuration: Math.max(60, Number(settings.maxDuration) || 86400),
    maxPageSize: Math.max(1, Math.min(10000, Number(settings.maxPageSize) || 1000)),
    notOlderThan: Math.max(3600, Number(settings.notOlderThan) || 86400),
  };
}

async function queryFirewallEventWindow(zoneId, filter, limit) {
  const query = `query ListFirewallEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
    viewer {
      zones(filter: { zoneTag: $zoneTag }) {
        firewallEventsAdaptive(
          filter: $filter
          limit: ${Math.max(1, Math.min(10000, limit))}
          orderBy: [datetime_DESC]
        ) { ${FIREWALL_EVENT_FIELDS} }
      }
    }
  }`;
  try {
    const data = await graphqlRequest({ query, variables: { zoneTag: zoneId, filter } });
    return data?.viewer?.zones?.[0]?.firewallEventsAdaptive || [];
  } catch (error) {
    if (FIREWALL_EVENT_FIELDS !== BASE_EVENT_FIELDS && /field|access/i.test(error.message)) {
      console.warn(`[cloudflare] Campos extendidos no disponibles (${error.message}); usando campos base.`);
      FIREWALL_EVENT_FIELDS = BASE_EVENT_FIELDS;
      return queryFirewallEventWindow(zoneId, filter, limit);
    }
    throw error;
  }
}

function eventIdentity(event) {
  return [event.clientIP, event.datetime, event.action, event.source, event.clientRequestHTTPHost,
    event.clientRequestPath, event.clientRequestQuery, event.userAgent, event.description].join('|');
}

async function getSecurityEvents(hours = 24, limit = 1000, range = {}) {
  const zone = await getZone();
  const settings = await getFirewallAnalyticsSettings(zone.id);
  const now = Date.now();
  const requestedTo = range.to ? Date.parse(range.to) : now;
  const requestedFrom = range.from ? Date.parse(range.from) : now - Math.max(0.01, Math.min(Number(hours) || 24, 24 * 31)) * 60 * 60 * 1000;
  if (!Number.isFinite(requestedFrom) || !Number.isFinite(requestedTo)) {
    throw new CloudflareError('Rango de fechas inválido para Security Events.', 400);
  }
  const toMs = Math.min(now, requestedTo);
  const retentionStart = now - settings.notOlderThan * 1000 + 300_000; // 5 min margin: the limit is checked on Cloudflare's clock
  const fromMs = Math.max(retentionStart, Math.min(requestedFrom, toMs - 1000));
  if (toMs <= fromMs) throw new CloudflareError('El rango debe tener al menos un segundo y terminar en el pasado o presente.', 400);

  const requestedLimit = Math.max(1, Math.min(Number(limit) || 1000, 10000));
  const pageLimit = Math.min(settings.maxPageSize, Math.max(100, requestedLimit));
  const maxTotalEvents = requestedLimit;
  const maxWindowMs = Math.max(60_000, (settings.maxDuration - 1) * 1000);
  const collected = new Map();
  let truncated = false;
  let queryCount = 0;

  async function collectWindow(windowFrom, windowTo, depth = 0) {
    if (collected.size >= maxTotalEvents) { truncated = true; return; }
    queryCount += 1;
    const events = await queryFirewallEventWindow(zone.id, {
      datetime_geq: new Date(windowFrom).toISOString(),
      datetime_leq: new Date(windowTo).toISOString(),
    }, pageLimit);
    for (const event of events) {
      collected.set(eventIdentity(event), event);
      if (collected.size >= maxTotalEvents) { truncated = true; break; }
    }
    if (events.length >= pageLimit && collected.size < maxTotalEvents) {
      const duration = windowTo - windowFrom;
      if (duration > 1000 && depth < 18) {
        const mid = Math.floor((windowFrom + windowTo) / 2);
        await collectWindow(windowFrom, mid, depth + 1);
        await collectWindow(mid + 1, windowTo, depth + 1);
      } else truncated = true;
    }
  }

  for (let cursor = fromMs; cursor < toMs && !truncated; cursor += maxWindowMs) {
    await collectWindow(cursor, Math.min(toMs, cursor + maxWindowMs));
  }
  return [...collected.values()]
    .sort((a, b) => String(b.datetime).localeCompare(String(a.datetime)))
    .slice(0, requestedLimit)
    .map((event) => ({ ...event, collectedByPanel: false, historicalSource: 'cloudflare' }));
}

async function getRecentSecurityEvents(minutes = 10, limit = 1000) {
  const safeMinutes = Math.max(1, Math.min(Number(minutes) || 10, 60));
  return getSecurityEvents(safeMinutes / 60, limit);
}

async function getIpSecurityEvents(ip) {
  const zone = await getZone();
  const settings = await getFirewallAnalyticsSettings(zone.id);
  const now = Date.now();
  const oldest = now - settings.notOlderThan * 1000 + 300_000; // 5 min margin: the limit is checked on Cloudflare's clock
  const startAt = new Date(oldest);
  const endAt = new Date(now);
  const windowMs = Math.max(60_000, (settings.maxDuration - 1) * 1000);
  const maxTotalEvents = 50_000;
  const collected = new Map();
  let truncated = false;
  let queryCount = 0;

  async function collectWindow(fromMs, toMs, depth = 0) {
    if (collected.size >= maxTotalEvents) { truncated = true; return; }
    queryCount += 1;
    const filter = {
      clientIP: ip,
      datetime_geq: new Date(fromMs).toISOString(),
      datetime_leq: new Date(toMs).toISOString(),
    };
    const limit = settings.maxPageSize;
    const events = await queryFirewallEventWindow(zone.id, filter, limit);
    for (const event of events) {
      const key = eventIdentity(event);
      if (!collected.has(key)) collected.set(key, event);
      if (collected.size >= maxTotalEvents) { truncated = true; break; }
    }

    // A full result page may be truncated by the Analytics page-size ceiling.
    // Split the time interval recursively to recover more records where possible.
    const duration = toMs - fromMs;
    if (events.length >= limit) {
      if (duration > 1000 && depth < 18 && collected.size < maxTotalEvents) {
        const mid = Math.floor((fromMs + toMs) / 2);
        await collectWindow(fromMs, mid, depth + 1);
        await collectWindow(mid + 1, toMs, depth + 1);
      } else {
        truncated = true;
      }
    }
  }

  for (let cursor = oldest; cursor < now && !truncated; cursor += windowMs) {
    const next = Math.min(now, cursor + windowMs);
    await collectWindow(cursor, next);
  }

  const events = [...collected.values()].sort((a, b) => String(b.datetime).localeCompare(String(a.datetime)));
  return {
    events,
    count: events.length,
    range: { from: startAt.toISOString(), to: endAt.toISOString(), retentionSeconds: settings.notOlderThan, retentionDays: Math.round(settings.notOlderThan / 86400 * 10) / 10 },
    limits: { maxDurationSeconds: settings.maxDuration, maxPageSize: settings.maxPageSize, queries: queryCount },
    truncated,
    samplingNotice: 'Cloudflare Security Events puede usar muestreo adaptativo. Para registros completos y de retención prolongada se recomienda Logpush a un destino de almacenamiento.',
  };
}

// ---------------------------------------------------------------------------
// Traffic & threat analytics (httpRequestsAdaptiveGroups: exact-ish aggregates, 31 days on Free)
// ---------------------------------------------------------------------------
const datasetSettingsCache = new Map();
async function getDatasetSettings(dataset) {
  const zone = await getZone();
  const cached = datasetSettingsCache.get(dataset);
  if (cached && Date.now() - cached.at < 3600_000) return cached.value;
  if (!/^[A-Za-z0-9]+$/.test(dataset)) throw new CloudflareError('Dataset no válido.', 400);
  const data = await graphqlRequest({
    query: `query($zoneTag: string) { viewer { zones(filter: { zoneTag: $zoneTag }) { settings { ${dataset} { enabled maxDuration notOlderThan } } } } }`,
    variables: { zoneTag: zone.id },
  });
  const value = data?.viewer?.zones?.[0]?.settings?.[dataset] || { enabled: false };
  datasetSettingsCache.set(dataset, { at: Date.now(), value });
  return value;
}

const MITIGATION_EXCLUDE = ['unknown', 'allow', 'skip', 'log', 'none', ''];
const TOP_DIMENSIONS = {
  countries: 'clientCountryName',
  ips: 'clientIP',
  paths: 'clientRequestPath',
  hosts: 'clientRequestHTTPHost',
  userAgents: 'userAgent',
  colos: 'coloCode',
  statuses: 'edgeResponseStatus',
  methods: 'clientRequestHTTPMethodName',
  devices: 'clientDeviceType',
  tls: 'clientSSLProtocol',
  protocols: 'clientRequestHTTPProtocol',
  cache: 'cacheStatus',
  sources: 'securitySource',
  actions: 'securityAction',
};

async function getTrafficAnalytics(hours = 24, { mitigatedOnly = false, topLimit = 10 } = {}) {
  const zone = await getZone();
  const settings = await getDatasetSettings('httpRequestsAdaptiveGroups');
  if (!settings.enabled) throw new CloudflareError('httpRequestsAdaptiveGroups no está disponible para esta zona.', 403);
  const maxHours = Math.floor(Math.min(settings.notOlderThan || 86400, settings.maxDuration || 86400) / 3600) - 1;
  const safeHours = Math.max(1, Math.min(Number(hours) || 24, maxHours));
  const to = new Date();
  const from = new Date(to.getTime() - safeHours * 3600_000);
  const baseFilter = { datetime_geq: from.toISOString(), datetime_leq: to.toISOString() };
  const mitigatedFilter = { ...baseFilter, securityAction_notin: MITIGATION_EXCLUDE };
  const bucket = safeHours <= 6 ? 'datetimeFifteenMinutes' : 'datetimeHour';
  const topFilterName = mitigatedOnly ? '$m' : '$f';
  const tops = Object.entries(TOP_DIMENSIONS).map(([alias, dim]) =>
    `${alias}: httpRequestsAdaptiveGroups(filter: ${['sources', 'actions'].includes(alias) ? '$f' : topFilterName}, limit: ${Math.max(3, Math.min(50, topLimit))}, orderBy: [count_DESC]) { count dimensions { ${dim} } }`).join('\n');
  const query = `query Traffic($zoneTag: string, $f: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject, $m: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) {
    viewer { zones(filter: { zoneTag: $zoneTag }) {
      totals: httpRequestsAdaptiveGroups(filter: $f, limit: 1) { count avg { sampleInterval } sum { edgeResponseBytes visits } }
      mitigatedTotals: httpRequestsAdaptiveGroups(filter: $m, limit: 1) { count }
      timeline: httpRequestsAdaptiveGroups(filter: $f, limit: 10000, orderBy: [${bucket}_ASC]) { count dimensions { ts: ${bucket} securityAction } }
      ${tops}
    } }
  }`;
  const data = await graphqlRequest({ query, variables: { zoneTag: zone.id, f: baseFilter, m: mitigatedFilter } });
  const z = data?.viewer?.zones?.[0] || {};
  const buckets = new Map();
  for (const row of z.timeline || []) {
    const key = row.dimensions.ts;
    const entry = buckets.get(key) || { ts: key, total: 0, mitigated: 0, byAction: {} };
    const action = row.dimensions.securityAction || 'unknown';
    entry.total += row.count;
    if (!MITIGATION_EXCLUDE.includes(action)) entry.mitigated += row.count;
    entry.byAction[action] = (entry.byAction[action] || 0) + row.count;
    buckets.set(key, entry);
  }
  const top = {};
  for (const [alias, dim] of Object.entries(TOP_DIMENSIONS)) {
    top[alias] = (z[alias] || []).map((row) => ({ key: row.dimensions[dim], count: row.count }));
  }
  const total = z.totals?.[0]?.count || 0;
  const mitigated = z.mitigatedTotals?.[0]?.count || 0;
  return {
    range: { from: from.toISOString(), to: to.toISOString(), hours: safeHours, maxHours, bucket },
    totals: {
      requests: total,
      mitigated,
      mitigationRate: total ? mitigated / total : 0,
      bytes: z.totals?.[0]?.sum?.edgeResponseBytes || 0,
      visits: z.totals?.[0]?.sum?.visits || 0,
      avgSampleInterval: z.totals?.[0]?.avg?.sampleInterval || 1,
    },
    timeline: [...buckets.values()],
    top,
    scope: mitigatedOnly ? 'mitigated' : 'all',
    source: 'Cloudflare GraphQL Analytics · httpRequestsAdaptiveGroups (muestreo adaptativo)',
  };
}

async function getDailyTraffic(days = 30) {
  const zone = await getZone();
  const safeDays = Math.max(1, Math.min(Number(days) || 30, 365));
  const until = new Date();
  const since = new Date(until.getTime() - safeDays * 86400_000);
  const data = await graphqlRequest({
    query: `query Daily($zoneTag: string, $f: ZoneHttpRequests1dGroupsFilter_InputObject) {
      viewer { zones(filter: { zoneTag: $zoneTag }) {
        httpRequests1dGroups(filter: $f, limit: 400, orderBy: [date_ASC]) {
          dimensions { date }
          sum { requests cachedRequests bytes cachedBytes threats pageViews encryptedRequests
                threatPathingMap { threatPathingName requests }
                clientSSLMap { clientSSLProtocol requests } }
          uniq { uniques }
        }
      } }
    }`,
    variables: { zoneTag: zone.id, f: { date_geq: since.toISOString().slice(0, 10), date_leq: until.toISOString().slice(0, 10) } },
  });
  const rows = data?.viewer?.zones?.[0]?.httpRequests1dGroups || [];
  const sum = (field) => rows.reduce((acc, row) => acc + (row.sum?.[field] || 0), 0);
  const ssl = {};
  const pathing = {};
  for (const row of rows) {
    for (const item of row.sum?.clientSSLMap || []) ssl[item.clientSSLProtocol] = (ssl[item.clientSSLProtocol] || 0) + item.requests;
    for (const item of row.sum?.threatPathingMap || []) pathing[item.threatPathingName] = (pathing[item.threatPathingName] || 0) + item.requests;
  }
  return {
    days: safeDays,
    series: rows.map((row) => ({ date: row.dimensions.date, requests: row.sum.requests, threats: row.sum.threats, cached: row.sum.cachedRequests, bytes: row.sum.bytes, uniques: row.uniq?.uniques || 0, pageViews: row.sum.pageViews, encrypted: row.sum.encryptedRequests })),
    totals: { requests: sum('requests'), threats: sum('threats'), cached: sum('cachedRequests'), bytes: sum('bytes'), cachedBytes: sum('cachedBytes'), pageViews: sum('pageViews'), encrypted: sum('encryptedRequests') },
    sslProtocols: ssl,
    threatPathing: pathing,
    source: 'Cloudflare GraphQL Analytics · httpRequests1dGroups',
  };
}

// ---------------------------------------------------------------------------
// Zone security configuration
// ---------------------------------------------------------------------------
async function getZoneSettings() {
  const zone = await getZone();
  const list = await request(`/zones/${zone.id}/settings`);
  return Object.fromEntries((list || []).map((item) => [item.id, { value: item.value, editable: item.editable !== false, modifiedOn: item.modified_on || null }]));
}
async function patchZoneSetting(settingId, value) {
  const zone = await getZone();
  return request(`/zones/${zone.id}/settings/${encodeURIComponent(settingId)}`, { method: 'PATCH', body: JSON.stringify({ value }) });
}
async function getDnssec() {
  const zone = await getZone();
  return request(`/zones/${zone.id}/dnssec`);
}
async function getBotManagement() {
  const zone = await getZone();
  return request(`/zones/${zone.id}/bot_management`);
}
async function getAccountAuditLogs({ since, before, page = 1, perPage = 100 } = {}) {
  const zone = await getZone();
  const accountId = zone.account?.id;
  if (!accountId) throw new CloudflareError('La zona no expone account.id.', 404);
  const params = new URLSearchParams({ per_page: String(Math.min(1000, perPage)), page: String(page), direction: 'desc' });
  if (since) params.set('since', since);
  if (before) params.set('before', before);
  return request(`/accounts/${accountId}/audit_logs?${params}`);
}

// ---------------------------------------------------------------------------
// Cloudflare Radar (public Internet intelligence)
// ---------------------------------------------------------------------------
const radarCache = new Map();
async function radar(pathAndQuery, ttlMs = 3600_000) {
  const cached = radarCache.get(pathAndQuery);
  if (cached && Date.now() - cached.at < ttlMs) return cached.value;
  const value = await request(`/radar${pathAndQuery}`);
  radarCache.set(pathAndQuery, { at: Date.now(), value });
  return value;
}
async function getRadarIp(ip) { return (await radar(`/entities/ip?ip=${encodeURIComponent(ip)}`, 12 * 3600_000))?.ip || null; }
async function getRadarAsn(asn) { return (await radar(`/entities/asns/${encodeURIComponent(asn)}`, 24 * 3600_000))?.asn || null; }
async function getRadarContext() {
  const jobs = {
    mitigationProduct: '/attacks/layer7/summary/mitigation_product?dateRange=7d',
    topOrigins: '/attacks/layer7/top/locations/origin?dateRange=7d&limit=8',
    botClass: '/http/summary/bot_class?dateRange=7d',
    httpMethod: '/attacks/layer7/summary/http_method?dateRange=7d',
  };
  const entries = await Promise.allSettled(Object.values(jobs).map((p) => radar(p)));
  const out = { source: 'Cloudflare Radar API', errors: {} };
  Object.keys(jobs).forEach((key, i) => {
    if (entries[i].status === 'fulfilled') out[key] = entries[i].value;
    else out.errors[key] = entries[i].reason.message;
  });
  return out;
}

module.exports = {
  CloudflareError,
  getZone,
  getDatasetSettings,
  getTrafficAnalytics,
  getDailyTraffic,
  getZoneSettings,
  patchZoneSetting,
  getDnssec,
  getBotManagement,
  getAccountAuditLogs,
  getRadarIp,
  getRadarAsn,
  getRadarContext,
  listRules,
  createRule,
  mutateRule,
  getSecurityEvents,
  getRecentSecurityEvents,
  getIpSecurityEvents,
  getFirewallAnalyticsSettings,
};
