// Explainable IP risk score. Every factor states which source produced it; nothing is invented.
// The score is a heuristic for triage, not a verdict.
const SCANNER_PATTERNS = [
  /wp-(admin|login|content|includes)|xmlrpc\.php/i, /\.env(\.|$)|\.git\/|\.svn\/|\.ds_store/i,
  /phpmyadmin|pma|adminer|\/mysql/i, /\/(cgi-bin|boaform|HNAP1|actuator|solr|jenkins|manager\/html)/i,
  /\.(php|asp|aspx|jsp|cgi)$/i, /etc\/passwd|\.\.\/|%2e%2e|union\s+select|<script|\$\{jndi/i,
  /\/(vendor\/phpunit|server-status|config\.json|backup|\.aws|\.ssh)/i,
];

function scoreIp({ intel = {}, feeds = {}, abuse = null, events = [] }) {
  const factors = [];
  const add = (points, label, source) => { if (points) factors.push({ points, label, source }); };

  if (feeds.spamhausDrop) add(45, `Incluida en Spamhaus DROP (${feeds.spamhausEntry?.cidr || ''})`, 'Spamhaus DROP');
  if (feeds.torExit) add(20, 'Nodo de salida Tor', 'Lista de salidas de Tor Project');
  if (abuse?.abuseConfidenceScore != null) add(Math.round(abuse.abuseConfidenceScore * 0.4), `AbuseIPDB confianza ${abuse.abuseConfidenceScore}% (${abuse.totalReports ?? 0} reportes)`, 'AbuseIPDB');
  const p = intel.privacy || {};
  if (p.vpn === true) add(10, 'VPN detectada', (intel.source || []).join(', '));
  if (p.proxy === true) add(12, 'Proxy detectado', (intel.source || []).join(', '));
  if (p.hosting === true || /hosting|datacenter|data center|cloud/i.test(`${intel.network?.type || ''} ${intel.network?.userType || ''} ${intel.company?.type || ''}`)) {
    add(8, 'Red de hosting / datacenter (tráfico no residencial)', (intel.source || []).join(', '));
  }

  const blocked = events.filter((e) => ['block', 'challenge', 'managed_challenge', 'js_challenge', 'jschallenge'].includes(e.action));
  const paths = new Set(events.map((e) => e.clientRequestPath).filter(Boolean));
  const scannerHits = [...paths].filter((path) => SCANNER_PATTERNS.some((re) => re.test(path)));
  const sources = new Set(events.map((e) => e.source).filter(Boolean));
  const uas = new Set(events.map((e) => e.userAgent).filter(Boolean));
  if (blocked.length) add(Math.min(20, 4 + Math.round(Math.log2(blocked.length + 1) * 3)), `${blocked.length} eventos mitigados por Cloudflare`, 'Eventos de seguridad de Cloudflare');
  if (scannerHits.length) add(Math.min(25, 8 + scannerHits.length * 3), `Sondeo de rutas típicas de escáneres (${scannerHits.slice(0, 4).join(', ')}${scannerHits.length > 4 ? '…' : ''})`, 'Cloudflare Security Events · patrones de rutas');
  if (paths.size >= 15) add(8, `${paths.size} rutas distintas solicitadas`, 'Eventos de seguridad de Cloudflare');
  if (sources.size >= 3) add(5, `Activó ${sources.size} productos de seguridad distintos`, 'Eventos de seguridad de Cloudflare');
  if (uas.size >= 5) add(5, `${uas.size} User-Agents distintos (rotación)`, 'Eventos de seguridad de Cloudflare');
  if (events.some((e) => !e.userAgent)) add(4, 'Solicitudes sin User-Agent', 'Eventos de seguridad de Cloudflare');

  const score = Math.min(100, factors.reduce((sum, f) => sum + f.points, 0));
  const level = score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : 'low';
  return { score, level, factors, note: 'Puntuación heurística y explicable basada solo en las fuentes listadas. Úsala para priorizar, no como prueba.' };
}

module.exports = { scoreIp, SCANNER_PATTERNS };
