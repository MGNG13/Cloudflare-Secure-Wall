// Security posture audit computed exclusively from live Cloudflare zone configuration.
// Each check cites the Cloudflare setting it reads and, when safe, the value the panel can apply.
const cf = require('./cloudflare');

// Only these settings can be changed from the panel; values are validated against this allow-list.
const EDITABLE = {
  security_level: ['essentially_off', 'low', 'medium', 'high', 'under_attack'],
  always_use_https: ['on', 'off'],
  automatic_https_rewrites: ['on', 'off'],
  min_tls_version: ['1.0', '1.1', '1.2', '1.3'],
  tls_1_3: ['on', 'off', 'zrt'],
  browser_check: ['on', 'off'],
  opportunistic_encryption: ['on', 'off'],
  email_obfuscation: ['on', 'off'],
  hotlink_protection: ['on', 'off'],
  server_side_exclude: ['on', 'off'],
};

function check(id, title, weight, pass, detail, fix = null, docs = null, severity = 'medium') {
  return { id, title, weight, pass: pass === null ? null : Boolean(pass), detail, fix, docs, severity };
}
const DOCS = 'https://developers.cloudflare.com';

async function evaluate() {
  const [settingsResult, dnssecResult, botResult, wafResult, rateResult] = await Promise.allSettled([
    cf.getZoneSettings(), cf.getDnssec(), cf.getBotManagement(), cf.listRules('waf'), cf.listRules('ratelimit'),
  ]);
  const s = settingsResult.status === 'fulfilled' ? settingsResult.value : {};
  const v = (id) => s[id]?.value;
  const errors = {};
  for (const [name, result] of Object.entries({ settings: settingsResult, dnssec: dnssecResult, botManagement: botResult, waf: wafResult, ratelimit: rateResult })) {
    if (result.status === 'rejected') errors[name] = result.reason.message;
  }
  const hsts = v('security_header')?.strict_transport_security || {};
  const dnssec = dnssecResult.status === 'fulfilled' ? dnssecResult.value : null;
  const bot = botResult.status === 'fulfilled' ? botResult.value : null;
  const wafRules = wafResult.status === 'fulfilled' ? wafResult.value.rules : null;
  const rateRules = rateResult.status === 'fulfilled' ? rateResult.value.rules : null;
  const known = (id) => id in s;

  const checks = [
    check('ssl_mode', 'Cifrado hasta el origen (SSL Full strict)', 12,
      known('ssl') ? v('ssl') === 'strict' : null,
      `Modo actual: ${v('ssl') ?? 'desconocido'}. "full" no valida el certificado del origen; "strict" sí.`,
      null, `${DOCS}/ssl/origin-configuration/ssl-modes/full-strict/`, 'high'),
    check('always_use_https', 'Redirigir siempre a HTTPS', 10,
      known('always_use_https') ? v('always_use_https') === 'on' : null,
      `Always Use HTTPS: ${v('always_use_https') ?? 'desconocido'}.`,
      { setting: 'always_use_https', value: 'on' }, `${DOCS}/ssl/edge-certificates/additional-options/always-use-https/`, 'high'),
    check('min_tls', 'Versión mínima de TLS ≥ 1.2', 10,
      known('min_tls_version') ? Number(v('min_tls_version')) >= 1.2 : null,
      `Mínimo actual: TLS ${v('min_tls_version') ?? '?'}. TLS 1.0/1.1 están obsoletos (RFC 8996).`,
      { setting: 'min_tls_version', value: '1.2' }, `${DOCS}/ssl/edge-certificates/additional-options/minimum-tls/`, 'high'),
    check('tls13', 'TLS 1.3 habilitado', 5,
      known('tls_1_3') ? v('tls_1_3') !== 'off' : null,
      `TLS 1.3: ${v('tls_1_3') ?? 'desconocido'}.`, { setting: 'tls_1_3', value: 'on' }, `${DOCS}/ssl/edge-certificates/additional-options/tls-13/`, 'low'),
    check('hsts', 'HSTS activo (max-age ≥ 6 meses)', 8,
      known('security_header') ? Boolean(hsts.enabled && hsts.max_age >= 15552000) : null,
      `HSTS ${hsts.enabled ? 'activo' : 'inactivo'} · max-age ${hsts.max_age ?? 0}s · subdominios ${hsts.include_subdomains ? 'sí' : 'no'} · preload ${hsts.preload ? 'sí' : 'no'}.`,
      null, `${DOCS}/ssl/edge-certificates/additional-options/http-strict-transport-security/`, 'medium'),
    check('https_rewrites', 'Reescritura automática a HTTPS', 3,
      known('automatic_https_rewrites') ? v('automatic_https_rewrites') === 'on' : null,
      `Automatic HTTPS Rewrites: ${v('automatic_https_rewrites') ?? 'desconocido'}.`, { setting: 'automatic_https_rewrites', value: 'on' }, `${DOCS}/ssl/edge-certificates/additional-options/automatic-https-rewrites/`, 'low'),
    check('security_level', 'Security Level al menos "medium"', 8,
      known('security_level') ? ['medium', 'high', 'under_attack'].includes(v('security_level')) : null,
      `Nivel actual: ${v('security_level') ?? 'desconocido'}. Controla cuándo se desafía a IPs con mala reputación.`,
      { setting: 'security_level', value: 'medium' }, `${DOCS}/waf/tools/security-level/`, 'medium'),
    check('browser_check', 'Verificación de integridad del navegador', 5,
      known('browser_check') ? v('browser_check') === 'on' : null,
      `Browser Integrity Check: ${v('browser_check') ?? 'desconocido'}.`, { setting: 'browser_check', value: 'on' }, `${DOCS}/waf/tools/browser-integrity-check/`, 'low'),
    check('dnssec', 'DNSSEC activo', 8,
      dnssec ? dnssec.status === 'active' : null,
      dnssec ? `Estado DNSSEC: ${dnssec.status}${dnssec.status === 'pending' ? ' (falta publicar el registro DS en el registrador)' : ''}.` : 'No se pudo leer DNSSEC (requiere permiso DNS Read).',
      null, `${DOCS}/dns/dnssec/`, 'medium'),
    check('bot_fight', 'Modo antibots', 6,
      bot ? Boolean(bot.fight_mode) : null,
      bot ? `Bot Fight Mode ${bot.fight_mode ? 'activo' : 'inactivo'} · JS detections ${bot.enable_js ? 'sí' : 'no'} · bloqueo de AI bots: ${bot.ai_bots_protection ?? 'n/d'}.` : 'No se pudo leer Bot Management (requiere Bot Management Read).',
      null, `${DOCS}/bots/get-started/bot-fight-mode/`, 'medium'),
    check('ai_bots', 'Bloqueo de rastreadores de IA', 3,
      bot ? bot.ai_bots_protection === 'block' : null,
      bot ? `ai_bots_protection: ${bot.ai_bots_protection ?? 'n/d'}.` : 'Sin datos de Bot Management.',
      null, `${DOCS}/bots/additional-configurations/block-ai-bots/`, 'low'),
    check('custom_rules', 'Al menos una regla WAF personalizada activa', 8,
      wafRules ? wafRules.some((rule) => rule.enabled !== false) : null,
      wafRules ? `${wafRules.filter((rule) => rule.enabled !== false).length} de ${wafRules.length} reglas activas.` : 'No se pudo leer la fase http_request_firewall_custom.',
      null, `${DOCS}/waf/custom-rules/`, 'medium'),
    check('rate_limit', 'Límite de solicitudes configurado', 7,
      rateRules ? rateRules.some((rule) => rule.enabled !== false) : null,
      rateRules ? `${rateRules.filter((rule) => rule.enabled !== false).length} reglas de rate limiting activas.` : 'No se pudo leer la fase http_ratelimit.',
      null, `${DOCS}/waf/rate-limiting-rules/`, 'medium'),
    check('email_obfuscation', 'Ofuscación de e-mails', 2,
      known('email_obfuscation') ? v('email_obfuscation') === 'on' : null,
      `Email Obfuscation: ${v('email_obfuscation') ?? 'desconocido'}.`, { setting: 'email_obfuscation', value: 'on' }, `${DOCS}/waf/tools/scrape-shield/email-address-obfuscation/`, 'low'),
    check('hotlink', 'Protección contra hotlinking', 2,
      known('hotlink_protection') ? v('hotlink_protection') === 'on' : null,
      `Hotlink Protection: ${v('hotlink_protection') ?? 'desconocido'}.`, { setting: 'hotlink_protection', value: 'on' }, `${DOCS}/waf/tools/scrape-shield/hotlink-protection/`, 'low'),
    check('dev_mode', 'Modo de desarrollo desactivado', 3,
      known('development_mode') ? v('development_mode') === 'off' : null,
      `Development Mode: ${v('development_mode') ?? 'desconocido'} (desactiva la caché).`, null, `${DOCS}/cache/reference/development-mode/`, 'low'),
  ];
  const evaluated = checks.filter((item) => item.pass !== null);
  const max = evaluated.reduce((acc, item) => acc + item.weight, 0);
  const got = evaluated.filter((item) => item.pass).reduce((acc, item) => acc + item.weight, 0);
  const score = max ? Math.round((got / max) * 100) : null;
  const grade = score === null ? '—' : score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  return {
    score, grade, checks, errors,
    securityLevel: v('security_level') ?? null,
    underAttack: v('security_level') === 'under_attack',
    dnssec: dnssec ? { status: dnssec.status, algorithm: dnssec.algorithm, ds: dnssec.ds, keyTag: dnssec.key_tag } : null,
    botManagement: bot,
    settings: Object.fromEntries(Object.keys(EDITABLE).filter((key) => key in s).map((key) => [key, s[key]])),
    editable: EDITABLE,
    evaluatedAt: new Date().toISOString(),
    source: 'Cloudflare API · /zones/:id/settings, /dnssec, /bot_management, rulesets',
  };
}

function validateSetting(settingId, value) {
  const allowed = EDITABLE[settingId];
  if (!allowed) return 'Este ajuste no se puede modificar desde el panel.';
  if (!allowed.includes(value)) return `Valor no permitido para ${settingId}.`;
  return null;
}

module.exports = { evaluate, validateSetting, EDITABLE };
