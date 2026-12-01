const express = require('express');
const net = require('node:net');
const router = express.Router();
const cf = require('../services/cloudflare');
const ipIntel = require('../services/ipIntel');
const eventArchive = require('../services/eventArchive');
const { recordAudit, readAudit } = require('../services/audit');
const posture = require('../services/posture');
const geodata = require('../services/geodata');
const threatFeeds = require('../services/threatFeeds');
const riskEngine = require('../services/riskEngine');
const liveBus = require('../services/liveBus');
const { mapLimit } = require('../services/http');

const ACTIONS = new Set(['block', 'challenge', 'managed_challenge', 'js_challenge', 'log']);
const IP_RULE_PREFIX = 'CFSP:IP:';

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}
function httpError(message, status = 400) {
  return Object.assign(new Error(message), { status });
}
function cleanString(value, name, max = 180) {
  if (typeof value !== 'string') throw httpError(`${name} debe ser texto.`);
  const result = value.trim();
  if (!result || result.length > max) throw httpError(`${name} es obligatorio y debe tener hasta ${max} caracteres.`);
  return result;
}
function validateRuleBody(body, phase, isUpdate = false) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw httpError('Cuerpo de solicitud inválido.');
  const output = {};
  if ('description' in body) output.description = cleanString(body.description, 'description', 120);
  else if (!isUpdate) throw httpError('description es obligatorio.');
  if ('expression' in body) output.expression = cleanString(body.expression, 'expression', 4096);
  else if (!isUpdate) throw httpError('expression es obligatorio.');
  if ('action' in body) {
    if (!ACTIONS.has(body.action)) throw httpError('Acción no permitida.');
    if (phase === 'ratelimit' && body.action !== 'block') throw httpError('Rate Limiting solo admite la acción block en este panel.');
    output.action = body.action;
  } else if (!isUpdate) output.action = phase === 'ratelimit' ? 'block' : 'managed_challenge';
  if ('enabled' in body) {
    if (typeof body.enabled !== 'boolean') throw httpError('enabled debe ser booleano.');
    output.enabled = body.enabled;
  }
  if (phase === 'ratelimit' && ('ratelimit' in body || !isUpdate)) {
    const rate = body.ratelimit || {};
    const period = Number(rate.period);
    const requestsPerPeriod = Number(rate.requests_per_period);
    const mitigationTimeout = Number(rate.mitigation_timeout);
    if (!Number.isInteger(period) || period < 10 || period > 3600) throw httpError('period debe ser un entero entre 10 y 3600 segundos.');
    if (!Number.isInteger(requestsPerPeriod) || requestsPerPeriod < 1 || requestsPerPeriod > 1000000) throw httpError('requests_per_period debe ser un entero entre 1 y 1.000.000.');
    if (!Number.isInteger(mitigationTimeout) || mitigationTimeout < 10 || mitigationTimeout > 86400) throw httpError('mitigation_timeout debe ser un entero entre 10 y 86400 segundos.');
    const characteristics = rate.characteristics === undefined ? ['ip.src'] : rate.characteristics;
    if (!Array.isArray(characteristics) || characteristics.length < 1 || characteristics.length > 10 || characteristics.some((item) => typeof item !== 'string' || !item.trim() || item.length > 120)) {
      throw httpError('ratelimit.characteristics debe ser una lista válida.');
    }
    output.ratelimit = { characteristics, period, requests_per_period: requestsPerPeriod, mitigation_timeout: mitigationTimeout, requests_to_origin: Boolean(rate.requests_to_origin) };
  }
  return output;
}
function validIp(value) {
  return typeof value === 'string' && net.isIP(value.trim()) !== 0 ? value.trim() : null;
}
// IP literals must NOT be quoted in Cloudflare Rules language (ip.src eq 203.0.113.1).
function ipRuleExpression(ip) { return `ip.src eq ${ip}`; }
function isIpExpression(expression, ip) { return String(expression || "").replace(/["\s]/g, '') === `ip.srceq${ip}`; }
function panelIpRule(rule) {
  return typeof rule.description === 'string' && rule.description.startsWith(IP_RULE_PREFIX);
}
function ipFromPanelRule(rule) {
  return panelIpRule(rule) ? rule.description.slice(IP_RULE_PREFIX.length) : null;
}

router.get('/health', (req, res) => res.json({ ok: true, service: 'cloudflare-security-panel' }));

router.get('/overview', asyncRoute(async (req, res) => {
  const zone = await cf.getZone();
  const [waf, ratelimit] = await Promise.allSettled([cf.listRules('waf'), cf.listRules('ratelimit')]);
  const wafResult = waf.status === 'fulfilled' ? waf.value : null;
  const rateResult = ratelimit.status === 'fulfilled' ? ratelimit.value : null;
  const managedIpRules = (wafResult?.rules || []).filter((rule) => panelIpRule(rule));
  res.json({
    domain: zone.name,
    zone: { id: zone.id, name: zone.name, status: zone.status, paused: zone.paused, type: zone.type, plan: zone.plan?.name || 'Plan no disponible', nameServers: zone.name_servers || [] },
    counts: {
      waf: wafResult?.rules?.length ?? null,
      wafEnabled: wafResult?.rules?.filter((rule) => rule.enabled !== false).length ?? null,
      ratelimit: rateResult?.rules?.length ?? null,
      ratelimitEnabled: rateResult?.rules?.filter((rule) => rule.enabled !== false).length ?? null,
      blockedIps: managedIpRules.filter((rule) => rule.enabled !== false).length,
    },
    moduleErrors: { waf: waf.status === 'rejected' ? waf.reason.message : null, ratelimit: ratelimit.status === 'rejected' ? ratelimit.reason.message : null },
  });
}));

for (const phase of ['waf', 'ratelimit']) {
  router.get(`/${phase}/rules`, asyncRoute(async (req, res) => res.json(await cf.listRules(phase))));
  router.post(`/${phase}/rules`, asyncRoute(async (req, res) => {
    const rule = validateRuleBody(req.body, phase, false);
    rule.enabled = false;
    if (phase === 'ratelimit') rule.action_parameters = { response: { status_code: 429, content_type: 'text/plain', content: 'Too many requests. Please try again later.' } };
    const result = await cf.createRule(phase, rule);
    const createdRuleId = result?.id || result?.rules?.at?.(-1)?.id || 'created';
    await recordAudit({ action: `create_${phase}_rule`, target: createdRuleId, details: rule.description });
    res.status(201).json(result);
  }));
  router.patch(`/${phase}/rules/:ruleId`, asyncRoute(async (req, res) => {
    const updates = validateRuleBody(req.body, phase, true);
    if (!Object.keys(updates).length) throw httpError('No hay campos que actualizar.');
    const result = await cf.mutateRule(phase, req.params.ruleId, 'PATCH', updates);
    await recordAudit({ action: `update_${phase}_rule`, target: req.params.ruleId, details: Object.keys(updates).join(', ') });
    res.json(result);
  }));
  router.delete(`/${phase}/rules/:ruleId`, asyncRoute(async (req, res) => {
    if (req.body?.confirm !== true) throw httpError('Se requiere confirm=true.');
    await cf.mutateRule(phase, req.params.ruleId, 'DELETE');
    await recordAudit({ action: `delete_${phase}_rule`, target: req.params.ruleId });
    res.json({ success: true });
  }));
}

// Rule Engine: the browser sends structured choices, never raw Cloudflare expressions.
const ENGINE_ACTIONS = ['block', 'challenge', 'managed_challenge', 'js_challenge', 'log'];
const SCANNER_PATH_PRESET = ['/wp-login.php', '/wp-admin', '/xmlrpc.php', '/.env', '/.git', '/phpmyadmin', '/vendor/phpunit', '/cgi-bin', '/actuator', '/server-status'];
function validPath(value, name = 'path') {
  const path = cleanString(value, name, 180);
  if (!path.startsWith('/') || /[\r\n"\\]/.test(path)) throw httpError('La ruta debe empezar por / y no contener comillas ni saltos de línea.');
  return path;
}
function validCidr(value) {
  const [base, length] = String(value || '').trim().split('/');
  const version = net.isIP(base);
  if (!version) return null;
  if (length === undefined) return base;
  const bits = Number(length);
  if (!Number.isInteger(bits) || bits < (version === 4 ? 8 : 16) || bits > (version === 4 ? 32 : 128)) return null;
  return `${base}/${bits}`;
}
function buildEngineRule(body = {}) {
  const kind = body.kind;
  const description = cleanString(body.description || 'Regla creada por el Motor de reglas', 'description', 90);
  const action = body.action || 'managed_challenge';
  if (!ENGINE_ACTIONS.includes(action)) throw httpError('Acción no válida.');
  let expression;
  let label;
  if (kind === 'path' || kind === 'rate') {
    const paths = (Array.isArray(body.paths) ? body.paths : [body.path]).filter(Boolean).slice(0, 10).map((p) => validPath(p));
    if (!paths.length) throw httpError('Indica al menos una ruta.');
    expression = paths.map((p) => `starts_with(http.request.uri.path, ${JSON.stringify(p)})`).join(' or ');
    label = `${kind === 'rate' ? 'Límite de solicitudes' : 'Ruta'} ${paths.join(', ')}`;
  } else if (kind === 'countries') {
    const countries = body.countries;
    if (!Array.isArray(countries) || !countries.length || countries.length > 50 || countries.some((code) => typeof code !== 'string' || !/^[A-Z0-9]{2}$/.test(code))) {
      throw httpError('Selecciona entre 1 y 50 códigos de país ISO de dos letras (T1 = Tor).');
    }
    const unique = [...new Set(countries)];
    expression = `ip.src.country in {${unique.map((code) => JSON.stringify(code)).join(' ')}}`;
    label = `Países ${unique.join(', ')}`;
  } else if (kind === 'ip') {
    const items = (Array.isArray(body.ips) ? body.ips : [body.ip]).filter(Boolean).slice(0, 100).map(validCidr);
    if (!items.length || items.some((item) => !item)) throw httpError('Alguna IP/CIDR no es válida (IPv4 /8–/32, IPv6 /16–/128).');
    expression = items.length === 1 && !items[0].includes('/') ? ipRuleExpression(items[0]) : `ip.src in {${[...new Set(items)].join(' ')}}`;
    label = `IP ${items.slice(0, 3).join(', ')}${items.length > 3 ? ` (+${items.length - 3})` : ''}`;
  } else if (kind === 'asn') {
    const asns = (Array.isArray(body.asns) ? body.asns : [body.asn]).map((a) => Number(String(a).replace(/^AS/i, ''))).filter(Boolean);
    if (!asns.length || asns.length > 50 || asns.some((a) => !Number.isInteger(a) || a < 1 || a > 4294967295)) throw httpError('Indica entre 1 y 50 ASN válidos.');
    expression = `ip.src.asnum in {${[...new Set(asns)].join(' ')}}`;
    label = `ASN ${asns.map((a) => `AS${a}`).join(', ')}`;
  } else if (kind === 'useragent') {
    const ua = cleanString(body.userAgent, 'User-Agent', 120);
    if (/[\r\n"\\]/.test(ua)) throw httpError('El fragmento de User-Agent no puede contener comillas ni saltos de línea.');
    expression = `lower(http.user_agent) contains ${JSON.stringify(ua.toLowerCase())}`;
    label = `User-Agent contiene "${ua}"`;
  } else if (kind === 'emptyua') {
    expression = 'http.user_agent eq ""';
    label = 'Solicitudes sin User-Agent';
  } else if (kind === 'tor') {
    expression = 'ip.src.country eq "T1"';
    label = 'Tráfico de la red Tor';
  } else if (kind === 'scanners') {
    expression = SCANNER_PATH_PRESET.map((p) => `starts_with(lower(http.request.uri.path), ${JSON.stringify(p)})`).join(' or ');
    label = 'Rutas de escáneres conocidos';
  } else {
    throw httpError('Tipo de regla desconocido.');
  }
  const conditions = body.conditions && typeof body.conditions === 'object' ? body.conditions : {};
  const extras = [];
  if (conditions.host) {
    const host = cleanString(conditions.host, 'hostname', 253).toLowerCase();
    if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) throw httpError('El hostname debe ser un dominio válido sin protocolo ni ruta.');
    extras.push(`http.host eq ${JSON.stringify(host)}`);
  }
  if (conditions.method) {
    const method = cleanString(conditions.method, 'método HTTP', 10).toUpperCase();
    if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(method)) throw httpError('Método HTTP no permitido.');
    extras.push(`http.request.method eq ${JSON.stringify(method)}`);
  }
  if (conditions.asn !== undefined && conditions.asn !== '') {
    const asn = Number(String(conditions.asn).replace(/^AS/i, ''));
    if (!Number.isInteger(asn) || asn < 1 || asn > 4294967295) throw httpError('ASN no válido.');
    extras.push(`ip.src.asnum eq ${asn}`);
  }
  if (conditions.country) {
    const country = cleanString(conditions.country, 'país', 2).toUpperCase();
    if (!/^[A-Z0-9]{2}$/.test(country)) throw httpError('El país debe ser un código ISO de dos letras.');
    extras.push(`ip.src.country eq ${JSON.stringify(country)}`);
  }
  if (conditions.excludeVerifiedBots) extras.push('not cf.client.bot');
  const finalExpression = [expression, ...extras].map((part) => `(${part})`).join(' and ');
  const isRate = kind === 'rate';
  const rule = { description: `Engine: ${description} · ${label}`.slice(0, 120), expression: finalExpression, action: isRate ? 'block' : action, enabled: false };
  if (isRate) {
    const period = Number(body.period);
    const requestsPerPeriod = Number(body.requests);
    const mitigationTimeout = Number(body.timeout);
    if (!Number.isInteger(period) || period < 10 || period > 3600) throw httpError('El período debe estar entre 10 y 3600 segundos.');
    if (!Number.isInteger(requestsPerPeriod) || requestsPerPeriod < 1 || requestsPerPeriod > 100000) throw httpError('Las solicitudes permitidas deben estar entre 1 y 100.000.');
    if (!Number.isInteger(mitigationTimeout) || mitigationTimeout < 10 || mitigationTimeout > 86400) throw httpError('La duración del bloqueo debe estar entre 10 y 86400 segundos.');
    rule.ratelimit = { characteristics: ['cf.colo.id', 'ip.src'], period, requests_per_period: requestsPerPeriod, mitigation_timeout: mitigationTimeout, requests_to_origin: false };
    rule.action_parameters = { response: { status_code: 429, content_type: 'text/plain', content: 'Too many requests. Please try again later.' } };
  }
  return { phase: isRate ? 'ratelimit' : 'waf', rule, label, extras };
}

// Matches a generated expression against locally archived events (subset of what Cloudflare saw).
function estimateImpact(body, events) {
  const kind = body.kind;
  const paths = (Array.isArray(body.paths) ? body.paths : [body.path]).filter(Boolean);
  const countries = new Set(Array.isArray(body.countries) ? body.countries : []);
  const ips = new Set((Array.isArray(body.ips) ? body.ips : [body.ip]).filter(Boolean));
  const asns = new Set((Array.isArray(body.asns) ? body.asns : [body.asn]).filter(Boolean).map((a) => String(a).replace(/^AS/i, '')));
  const c = body.conditions || {};
  const match = (e) => {
    const path = e.clientRequestPath || '';
    let base = false;
    if (kind === 'path' || kind === 'rate') base = paths.some((p) => path.startsWith(p));
    else if (kind === 'countries') base = countries.has(e.clientCountryName);
    else if (kind === 'ip') base = ips.has(e.clientIP);
    else if (kind === 'asn') base = asns.has(String(e.clientAsn));
    else if (kind === 'useragent') base = String(e.userAgent || '').toLowerCase().includes(String(body.userAgent || '').toLowerCase());
    else if (kind === 'emptyua') base = !e.userAgent;
    else if (kind === 'tor') base = e.clientCountryName === 'T1';
    else if (kind === 'scanners') base = SCANNER_PATH_PRESET.some((p) => path.toLowerCase().startsWith(p));
    if (!base) return false;
    if (c.host && e.clientRequestHTTPHost !== String(c.host).toLowerCase()) return false;
    if (c.method && e.clientRequestHTTPMethodName && e.clientRequestHTTPMethodName !== String(c.method).toUpperCase()) return false;
    if (c.asn && String(e.clientAsn) !== String(c.asn).replace(/^AS/i, '')) return false;
    if (c.country && e.clientCountryName !== String(c.country).toUpperCase()) return false;
    return true;
  };
  const matched = events.filter(match);
  return {
    sampleSize: events.length,
    matched: matched.length,
    uniqueIps: new Set(matched.map((e) => e.clientIP)).size,
    examples: matched.slice(0, 5).map((e) => ({ datetime: e.datetime, ip: e.clientIP, path: e.clientRequestPath, action: e.action })),
  };
}

router.post('/engine/preview', asyncRoute(async (req, res) => {
  const built = buildEngineRule(req.body);
  const impact = estimateImpact(req.body || {}, await eventArchive.recent(5000));
  res.json({ ...built, impact, note: 'Expresión generada por el servidor. El impacto se estima sobre los eventos de seguridad archivados localmente (no sobre todo el tráfico).' });
}));

router.post('/engine/rules', asyncRoute(async (req, res) => {
  const { phase, rule, label, extras } = buildEngineRule(req.body);
  const result = await cf.createRule(phase, rule);
  const id = result?.id || result?.rules?.at?.(-1)?.id || 'created';
  await recordAudit({ action: 'engine_create_rule', target: id, details: `${rule.description} | ${rule.action} | ${rule.expression}` });
  res.status(201).json({ success: true, phase, rule, result, explanation: label, conditions: extras });
}));

// IP blocks created here are clearly tagged, so unblock only removes rules owned by this panel.
router.get('/ip-blocks', asyncRoute(async (req, res) => {
  const result = await cf.listRules('waf');
  const blocks = (result.rules || []).filter((rule) => panelIpRule(rule)).map((rule) => ({
    id: rule.id,
    ip: ipFromPanelRule(rule),
    enabled: rule.enabled !== false,
    description: rule.description,
  }));
  res.json({ blocks });
}));

router.post('/ip-blocks/block', asyncRoute(async (req, res) => {
  const ip = validIp(req.body?.ip);
  if (!ip) throw httpError('La dirección IP no es válida.');
  const current = await cf.listRules('waf');
  const description = `${IP_RULE_PREFIX}${ip}`;
  const expression = ipRuleExpression(ip);
  const existing = (current.rules || []).find((rule) => rule.description === description && isIpExpression(rule.expression, ip));
  if (existing) {
    if (existing.enabled === false) await cf.mutateRule('waf', existing.id, 'PATCH', { enabled: true });
    await recordAudit({ action: 'block_ip', target: ip, details: 'Bloqueo IP habilitado o ya existente.' });
    return res.json({ success: true, ip, alreadyExists: true });
  }
  const conflicting = (current.rules || []).find((rule) => isIpExpression(rule.expression, ip) && rule.enabled !== false);
  if (conflicting) throw httpError('Ya existe una regla activa para esta IP que no fue creada por este panel. No se modificó.', 409);
  await cf.createRule('waf', { description, expression, action: 'block', enabled: true });
  await recordAudit({ action: 'block_ip', target: ip, details: 'Regla WAF de bloqueo creada y activada.' });
  res.status(201).json({ success: true, ip, blocked: true });
}));

router.post('/ip-blocks/unblock', asyncRoute(async (req, res) => {
  const ip = validIp(req.body?.ip);
  if (!ip) throw httpError('La dirección IP no es válida.');
  const current = await cf.listRules('waf');
  const owned = (current.rules || []).filter((rule) => rule.description === `${IP_RULE_PREFIX}${ip}` && isIpExpression(rule.expression, ip));
  if (!owned.length) throw httpError('No encontré un bloqueo de esta IP creado por este panel. No se modificaron reglas externas.', 404);
  for (const rule of owned) await cf.mutateRule('waf', rule.id, 'DELETE');
  await recordAudit({ action: 'unblock_ip', target: ip, details: `Se retiraron ${owned.length} reglas de bloqueo administradas por el panel.` });
  res.json({ success: true, ip, removed: owned.length });
}));

router.get('/events', asyncRoute(async (req, res) => {
  const hours = Number.parseInt(req.query.hours || '24', 10);
  const limit = Number.parseInt(req.query.limit || '1000', 10);
  if (!Number.isInteger(hours) || hours < 1 || hours > 720) throw httpError('hours debe estar entre 1 y 720.');
  if (!Number.isInteger(limit) || limit < 1 || limit > 10000) throw httpError('limit debe estar entre 1 y 10000.');
  const from = req.query.from ? new Date(String(req.query.from)) : null;
  const to = req.query.to ? new Date(String(req.query.to)) : null;
  if ((from && Number.isNaN(from.getTime())) || (to && Number.isNaN(to.getTime()))) throw httpError('Las fechas from/to no son válidas.');
  if (Boolean(from) !== Boolean(to)) throw httpError('Debes indicar ambas fechas: from y to.');
  if (from && to && to <= from) throw httpError('La fecha final debe ser posterior a la inicial.');
  if (from && to && (to.getTime() - from.getTime()) > 31 * 86400_000) throw httpError('El rango máximo de consulta es de 31 días; la retención real puede ser menor según tu plan.');
  const range = from && to ? { from: from.toISOString(), to: to.toISOString() } : {};
  const [events, ipBlocks] = await Promise.all([cf.getSecurityEvents(hours, limit, range), cf.listRules('waf')]);
  const blocked = new Set((ipBlocks.rules || []).filter((rule) => panelIpRule(rule) && rule.enabled !== false).map(ipFromPanelRule));
  const withStatus = events.map((event) => ({ ...event, blockedByPanel: blocked.has(event.clientIP) }));
  res.json({ events: withStatus, count: withStatus.length, hours, range, limit, note: 'Los eventos de Cloudflare Analytics pueden estar sujetos a retención por plan y muestreo adaptativo.' });
}));

router.get('/ip-intel/:ip', asyncRoute(async (req, res) => {
  const ip = validIp(req.params.ip);
  if (!ip) throw httpError('La dirección IP no es válida.');
  const details = await ipIntel.lookupIp(ip);
  res.json(details);
}));

// Full IP history combines the entire currently available Cloudflare retention window
// with the persistent local archive collected while this panel is running.
router.get('/ip-intel/:ip/events', asyncRoute(async (req, res) => {
  const ip = validIp(req.params.ip);
  if (!ip) throw httpError('La dirección IP no es válida.');
  const cloudflareHistory = await cf.getIpSecurityEvents(ip);
  await eventArchive.append(cloudflareHistory.events);
  const [localEvents, archiveStats] = await Promise.all([
    eventArchive.getByIp(ip),
    eventArchive.getStats(),
  ]);
  const cloudflareKeys = new Set(cloudflareHistory.events.map(eventArchive.eventKey));
  const localOnlyCount = localEvents.filter((event) => !cloudflareKeys.has(eventArchive.eventKey(event))).length;
  const merged = new Map();
  for (const event of [...cloudflareHistory.events, ...localEvents]) {
    merged.set(eventArchive.eventKey(event), event);
  }
  const events = [...merged.values()].sort((a, b) => String(b.datetime).localeCompare(String(a.datetime)));
  res.json({
    ip,
    events,
    count: events.length,
    cloudflareCount: cloudflareHistory.count,
    localArchiveCount: localOnlyCount,
    history: cloudflareHistory.range,
    limits: cloudflareHistory.limits,
    truncated: cloudflareHistory.truncated,
    archive: archiveStats,
    coverage: {
      cloudflare: `Desde ${cloudflareHistory.range.from}`,
      localArchiveSince: archiveStats.startedAt,
      localArchiveFile: archiveStats.file,
    },
    samplingNotice: cloudflareHistory.samplingNotice,
  });
}));


// ---------------------------------------------------------------------------
// Analytics, posture, intelligence and live stream
// ---------------------------------------------------------------------------
router.get('/analytics/traffic', asyncRoute(async (req, res) => {
  const hours = Number.parseInt(req.query.hours || '24', 10);
  if (!Number.isInteger(hours) || hours < 1 || hours > 744) throw httpError('hours debe estar entre 1 y 744.');
  res.json(await cf.getTrafficAnalytics(hours, { mitigatedOnly: req.query.scope === 'mitigated', topLimit: 15 }));
}));

router.get('/analytics/daily', asyncRoute(async (req, res) => {
  const days = Number.parseInt(req.query.days || '30', 10);
  if (!Number.isInteger(days) || days < 1 || days > 365) throw httpError('days debe estar entre 1 y 365.');
  res.json(await cf.getDailyTraffic(days));
}));

// Threat hunting: most active mitigated IPs, scored with feeds + archived behaviour.
router.get('/analytics/threats', asyncRoute(async (req, res) => {
  const hours = Math.max(1, Math.min(Number.parseInt(req.query.hours || '168', 10) || 168, 744));
  const analytics = await cf.getTrafficAnalytics(hours, { mitigatedOnly: true, topLimit: 25 });
  await threatFeeds.ensureFresh().catch(() => {});
  const [blocks, archived, recentCf] = await Promise.all([
    cf.listRules('waf').catch(() => ({ rules: [] })),
    eventArchive.recent(5000),
    cf.getSecurityEvents(Math.min(hours, 720), 10000).catch(() => []),
  ]);
  await eventArchive.append(recentCf);
  const blocked = new Set((blocks.rules || []).filter((rule) => panelIpRule(rule) && rule.enabled !== false).map(ipFromPanelRule));
  const merged = new Map();
  for (const event of [...recentCf, ...archived]) merged.set(eventArchive.eventKey(event), event);
  const byIp = new Map();
  for (const event of [...merged.values()].sort((a, b) => String(b.datetime).localeCompare(String(a.datetime)))) {
    (byIp.get(event.clientIP) || byIp.set(event.clientIP, []).get(event.clientIP)).push(event);
  }
  const ips = analytics.top.ips.map(({ key: ip, count }) => {
    const events = byIp.get(ip) || [];
    const feeds = threatFeeds.check(ip);
    const risk = riskEngine.scoreIp({ feeds, events });
    const last = events[0] || {};
    return {
      ip, mitigatedRequests: count, archivedEvents: events.length, risk, feeds,
      country: last.clientCountryName || null, asn: last.clientAsn || null, asnName: last.clientASNDescription || null,
      lastSeen: last.datetime || null, blockedByPanel: blocked.has(ip),
      topPaths: [...new Set(events.map((e) => e.clientRequestPath).filter(Boolean))].slice(0, 5),
    };
  }).sort((a, b) => b.risk.score - a.risk.score || b.mitigatedRequests - a.mitigatedRequests);
  res.json({ range: analytics.range, ips, feeds: threatFeeds.status() });
}));

router.get('/posture', asyncRoute(async (req, res) => res.json(await posture.evaluate())));

router.patch('/posture/settings/:settingId', asyncRoute(async (req, res) => {
  const { settingId } = req.params;
  const value = req.body?.value;
  const problem = posture.validateSetting(settingId, value);
  if (problem) throw httpError(problem);
  if (req.body?.confirm !== true) throw httpError('Se requiere confirm=true.');
  const result = await cf.patchZoneSetting(settingId, value);
  await recordAudit({ action: 'update_zone_setting', target: settingId, details: `→ ${value}` });
  res.json({ success: true, setting: settingId, value: result?.value ?? value });
}));

router.get('/cf-audit', asyncRoute(async (req, res) => {
  const days = Math.max(1, Math.min(Number.parseInt(req.query.days || '30', 10) || 30, 180));
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const logs = await cf.getAccountAuditLogs({ since, perPage: 500 });
  res.json({
    days,
    entries: (logs || []).map((item) => ({
      id: item.id, when: item.when, action: item.action?.type, result: item.action?.result,
      actor: item.actor?.email || item.actor?.type || null, actorIp: item.actor?.ip || null, actorType: item.actor?.type || null,
      resourceType: item.resource?.type || null, resourceId: item.resource?.id || null, zone: item.metadata?.zone_name || null,
      interface: item.interface || null, metadata: item.metadata || null,
    })),
    source: 'Auditoría de la cuenta de Cloudflare',
  });
}));

router.get('/radar/context', asyncRoute(async (req, res) => res.json(await cf.getRadarContext())));

router.get('/threat-feeds', asyncRoute(async (req, res) => {
  await threatFeeds.ensureFresh().catch(() => {});
  res.json(threatFeeds.status());
}));
router.post('/threat-feeds/refresh', asyncRoute(async (req, res) => {
  res.json(await threatFeeds.refresh());
}));

router.get('/geo/reference', asyncRoute(async (req, res) => {
  const [reference, status] = await Promise.all([geodata.getReference(), geodata.getColoStatus()]);
  res.set('Cache-Control', 'private, max-age=600');
  res.json({ ...reference, coloStatus: status.byCode, coloStatusError: status.error });
}));

router.post('/ip-intel/geo-batch', asyncRoute(async (req, res) => {
  const ips = [...new Set((Array.isArray(req.body?.ips) ? req.body.ips : []).map(validIp).filter(Boolean))].slice(0, 80);
  const results = await mapLimit(ips, 4, (ip) => ipIntel.lookupGeo(ip));
  res.json({ geo: Object.fromEntries(ips.map((ip, i) => [ip, results[i].status === 'fulfilled' ? results[i].value : null])) });
}));

router.get('/ip-intel/:ip/risk', asyncRoute(async (req, res) => {
  const ip = validIp(req.params.ip);
  if (!ip) throw httpError('La dirección IP no es válida.');
  const [intel, events] = await Promise.all([ipIntel.lookupIp(ip), eventArchive.getByIp(ip)]);
  res.json(riskEngine.scoreIp({ intel, feeds: intel.threat || threatFeeds.check(ip), abuse: intel.threat?.abuseIpDb?.error ? null : intel.threat?.abuseIpDb, events }));
}));

function csvCell(value) {
  const text = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text; // neutralise spreadsheet formulas
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}
router.get('/events/export', asyncRoute(async (req, res) => {
  const format = req.query.format === 'csv' ? 'csv' : 'json';
  const hours = Math.max(1, Math.min(Number.parseInt(req.query.hours || '24', 10) || 24, 720));
  const source = req.query.source === 'archive' ? 'archive' : 'cloudflare';
  const events = source === 'archive' ? await eventArchive.recent(5000) : await cf.getSecurityEvents(hours, 10000);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  res.set('Content-Disposition', `attachment; filename="secure-wall-events-${stamp}.${format}"`);
  if (format === 'json') return res.json({ exportedAt: new Date().toISOString(), source, hours, count: events.length, events });
  const columns = ['datetime', 'action', 'source', 'clientIP', 'clientAsn', 'clientASNDescription', 'clientCountryName', 'clientRequestHTTPMethodName', 'clientRequestHTTPHost', 'clientRequestPath', 'clientRequestQuery', 'edgeResponseStatus', 'edgeColoName', 'rayName', 'ruleId', 'userAgent', 'description'];
  res.type('text/csv; charset=utf-8').send(`﻿${columns.join(',')}\n${events.map((e) => columns.map((c) => csvCell(e[c])).join(',')).join('\n')}\n`);
}));

// Server-Sent Events: pushes events archived by the 30 s collector as soon as they arrive.
router.get('/stream', (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  res.write(`event: hello\ndata: ${JSON.stringify({ at: new Date().toISOString() })}\n\n`);
  const onEvents = (events) => res.write(`event: security\ndata: ${JSON.stringify(events.slice(0, 200))}\n\n`);
  const heartbeat = setInterval(() => res.write(`: ping ${Date.now()}\n\n`), 25_000);
  liveBus.on('events', onEvents);
  req.on('close', () => { clearInterval(heartbeat); liveBus.off('events', onEvents); });
});

router.get('/audit', asyncRoute(async (req, res) => {
  const limit = Math.max(1, Math.min(Number.parseInt(req.query.limit, 10) || 1000, 10000));
  res.json({ entries: await readAudit(limit), limit });
}));

module.exports = router;
