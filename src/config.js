const path = require('node:path');
require('dotenv').config({ path: path.resolve(process.cwd(), '.env') });

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Falta la variable ${name} en el archivo .env`);
  return value;
}

function normalizeDomain(value) {
  let domain = value.trim().toLowerCase();
  domain = domain.replace(/^https?:\/\//, '').replace(/\/$/, '');
  if (domain.includes('/') || domain.includes(':') || domain.includes(' ')) {
    throw new Error('CLOUDFLARE_DOMAIN debe ser un dominio, sin protocolo, puerto ni ruta.');
  }
  if (!/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)) {
    throw new Error('CLOUDFLARE_DOMAIN no parece ser un nombre de dominio válido.');
  }
  return domain;
}

const token = required('CLOUDFLARE_API_TOKEN');
if (token === 'PEGA_AQUI_TU_CLOUDFLARE_API_TOKEN') {
  throw new Error('Abre .env y pega tu Cloudflare API Token en CLOUDFLARE_API_TOKEN.');
}

const domain = normalizeDomain(required('CLOUDFLARE_DOMAIN'));
const dashboardUser = required('DASHBOARD_USER');
const dashboardPassword = required('DASHBOARD_PASSWORD');
if (dashboardPassword.length < 14) {
  throw new Error('DASHBOARD_PASSWORD debe tener al menos 14 caracteres.');
}

// HTTPS: SSL_CERT and SSL_KEY are file paths (absolute, or relative to the project folder).
// SSL_CA (optional) adds the intermediate chain; SSL_PASSPHRASE (optional) unlocks an encrypted key.
function sslPath(name) {
  const value = process.env[name]?.trim();
  return value ? path.resolve(path.resolve(__dirname, '..'), value) : '';
}
const ssl = { cert: sslPath('SSL_CERT'), key: sslPath('SSL_KEY'), ca: sslPath('SSL_CA'), passphrase: process.env.SSL_PASSPHRASE || '' };
if (Boolean(ssl.cert) !== Boolean(ssl.key)) {
  throw new Error('Para HTTPS debes indicar SSL_CERT y SSL_KEY en .env (o dejar ambos vacíos para HTTP).');
}
ssl.enabled = Boolean(ssl.cert && ssl.key);

module.exports = {
  ssl,
  token,
  domain,
  dashboardUser,
  dashboardPassword,
  ipInfoToken: process.env.IPINFO_TOKEN?.trim() || '',
  ipWhoApiKey: process.env.IPWHO_API_KEY?.trim() || '',
  abuseIpDbKey: process.env.ABUSEIPDB_API_KEY?.trim() || '',
  ipPublicLookupEnabled: process.env.IP_PUBLIC_LOOKUP_ENABLED?.trim().toLowerCase() !== 'false',
  host: process.env.HOST?.trim() || '127.0.0.1',
  port: Number.parseInt(process.env.PORT || '3000', 10),
  projectRoot: path.resolve(__dirname, '..'),
};
