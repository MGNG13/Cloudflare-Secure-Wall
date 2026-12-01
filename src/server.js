const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const tls = require('node:tls');
const path = require('node:path');
const config = require('./config');
const apiRouter = require('./routes/api');
const cloudflare = require('./services/cloudflare');
const eventArchive = require('./services/eventArchive');
const threatFeeds = require('./services/threatFeeds');
const geodata = require('./services/geodata');

const app = express();

function constantTimeEqual(left, right) {
  const a = Buffer.from(String(left));
  const b = Buffer.from(String(right));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      // Data-driven chart widths/colours use style attributes; scripts remain 'self'-only.
      styleSrcAttr: ["'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      // Se muestra en un iframe del panel SystemsAdmin (plataforma.aplik.com.mx, cualquier puerto)
      frameAncestors: ["'self'", 'https://aplik.com.mx:*', 'https://*.aplik.com.mx:*'],
      frameSrc: ["'self'", 'https://www.openstreetmap.org'],
    },
  },
  // X-Frame-Options solo admite SAMEORIGIN/DENY y bloquearía el iframe (otro puerto = otro origen); frame-ancestors lo reemplaza
  frameguard: false,
}));
app.use(express.json({ limit: '32kb' }));
/* ── Autenticación ───────────────────────────────────────────────────
   - SystemsAdmin inyecta usuario y contraseña con un POST a /__sw/login (formulario oculto dirigido al iframe);
     si son correctos se crea una cookie de sesión firmada y se redirige al panel.
   - Fuera de SystemsAdmin se sigue pidiendo usuario y contraseña (Basic Auth del navegador).
   - 3 intentos fallidos (en cualquiera de los dos caminos) bloquean la IP durante 20 minutos. */
const SESSION_COOKIE = 'securewall_session';           // nombre único: las cookies no se separan por puerto
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const SESSION_SECRET = crypto.randomBytes(32);          // al reiniciar se invalidan las sesiones
const MAX_FAILED_ATTEMPTS = 3;
const BLOCK_MS = 20 * 60 * 1000;
const failedByIp = new Map();                            // ip → { count, blockedUntil }

const clientIp = (req) => String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
const credentialsOk = (user, pass) => constantTimeEqual(user ?? '', config.dashboardUser) & constantTimeEqual(pass ?? '', config.dashboardPassword);

function signSession(expiresAt) {
  const payload = String(expiresAt);
  return `${payload}.${crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url')}`;
}
function validSession(req) {
  const raw = (req.headers.cookie || '').split(';').map((c) => c.trim()).find((c) => c.startsWith(`${SESSION_COOKIE}=`));
  if (!raw) return false;
  const token = decodeURIComponent(raw.slice(SESSION_COOKIE.length + 1));
  const [expiresAt] = token.split('.');
  return Number(expiresAt) > Date.now() && constantTimeEqual(token, signSession(expiresAt));
}
function setSessionCookie(res) {
  const expiresAt = Date.now() + SESSION_TTL_MS;
  // SameSite=None: el panel vive en un iframe de SystemsAdmin (mismo sitio, otro puerto); Secure es obligatorio con HTTPS
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=${encodeURIComponent(signSession(expiresAt))}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${SESSION_TTL_MS / 1000}`);
}
function blockedFor(ip) {
  const entry = failedByIp.get(ip);
  if (!entry?.blockedUntil) return 0;
  if (entry.blockedUntil > Date.now()) return entry.blockedUntil - Date.now();
  failedByIp.delete(ip);
  return 0;
}
function registerFailure(ip, via) {
  const entry = failedByIp.get(ip) || { count: 0, blockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= MAX_FAILED_ATTEMPTS) {
    entry.blockedUntil = Date.now() + BLOCK_MS;
    console.warn(`[auth] IP ${ip} bloqueada ${BLOCK_MS / 60000} min tras ${entry.count} intentos fallidos (${via}).`);
  } else {
    console.warn(`[auth] Intento fallido ${entry.count}/${MAX_FAILED_ATTEMPTS} desde ${ip} (${via}).`);
  }
  failedByIp.set(ip, entry);
}
function sendBlocked(res, ms) {
  const minutes = Math.ceil(ms / 60000);
  res.setHeader('Retry-After', String(Math.ceil(ms / 1000)));
  res.status(429).type('html').send(`<!doctype html><meta charset="utf-8"><title>Acceso bloqueado</title><body style="font-family:system-ui;padding:40px;color:#111"><h2>Acceso bloqueado temporalmente</h2><p>Demasiados intentos con usuario o contraseña incorrectos. Intenta de nuevo en ${minutes} minuto(s).</p></body>`);
}
setInterval(() => { for (const ip of failedByIp.keys()) blockedFor(ip); }, 5 * 60 * 1000).unref();

// Inyección desde SystemsAdmin (formulario POST oculto). Admite urlencoded y JSON.
app.post('/__sw/login', express.urlencoded({ extended: false, limit: '4kb' }), (req, res) => {
  const ip = clientIp(req);
  const wait = blockedFor(ip);
  if (wait) return sendBlocked(res, wait);
  if (!credentialsOk(req.body?.user, req.body?.password)) {
    registerFailure(ip, 'inyección SystemsAdmin');
    const left = blockedFor(ip);
    return left ? sendBlocked(res, left) : res.status(401).type('text').send('Usuario o contraseña incorrectos.');
  }
  failedByIp.delete(ip);
  setSessionCookie(res);
  res.redirect(303, '/');
});

app.use((req, res, next) => {
  const ip = clientIp(req);
  const wait = blockedFor(ip);
  if (wait) return sendBlocked(res, wait);
  if (validSession(req)) return next();
  const header = req.headers.authorization || '';
  if (header.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep >= 0 && credentialsOk(decoded.slice(0, sep), decoded.slice(sep + 1))) {
      failedByIp.delete(ip);
      setSessionCookie(res);   // ya no vuelve a pedir credenciales en cada recurso
      return next();
    }
    registerFailure(ip, 'acceso directo');
    const left = blockedFor(ip);
    if (left) return sendBlocked(res, left);
  }
  // Sin credenciales (o incorrectas): el navegador muestra su diálogo de usuario y contraseña
  res.setHeader('WWW-Authenticate', 'Basic realm="Cloudflare Secure Wall", charset="UTF-8"');
  res.status(401).type('text').send('Se requiere usuario y contraseña.');
});
app.use('/api', rateLimit({
  windowMs: 60 * 1000,
  limit: 240,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Demasiadas solicitudes al panel. Espera un minuto.' },
}));
app.use('/api', apiRouter);
app.use(express.static(path.join(config.projectRoot, 'public'), {
  index: 'index.html',
  etag: true,
  maxAge: 0, // always revalidate (ETag) so updates are picked up immediately
}));

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  const status = Number.isInteger(error.status) ? error.status : 502;
  const message = error.name === 'CloudflareError' || status < 500
    ? error.message
    : 'Error interno del panel. Revisa la consola del servidor.';
  console.error(`[${new Date().toISOString()}]`, error.message);
  res.status(status).json({ error: message, details: error.details || undefined });
});

let archivePollBusy = false;
async function archiveRecentSecurityEvents() {
  if (archivePollBusy) return;
  archivePollBusy = true;
  try {
    const recentEvents = await cloudflare.getRecentSecurityEvents(10, 1000);
    const added = await eventArchive.append(recentEvents);
    if (added) console.log(`[event-archive] ${added} eventos nuevos archivados.`);
  } catch (error) {
    console.warn(`[event-archive] No se pudieron recoger eventos: ${error.message}`);
  } finally {
    archivePollBusy = false;
  }
}

function loadTlsOptions() {
  const read = (file, label) => {
    try { return fs.readFileSync(file); }
    catch (error) { throw new Error(`No se pudo leer ${label} (${file}): ${error.code || error.message}`); }
  };
  const options = {
    cert: read(config.ssl.cert, 'SSL_CERT'),
    key: read(config.ssl.key, 'SSL_KEY'),
    minVersion: 'TLSv1.2',
  };
  if (config.ssl.ca) options.ca = read(config.ssl.ca, 'SSL_CA');
  if (config.ssl.passphrase) options.passphrase = config.ssl.passphrase;
  // Validate the pair now so a wrong cert/key fails with a clear message instead of on first request.
  try { tls.createSecureContext(options); }
  catch (error) { throw new Error(`El certificado y la clave no son válidos o no coinciden: ${error.message}`); }
  return options;
}

async function start() {
  try {
    await eventArchive.init();
    console.log('[event-archive] Archivo local cargado.');
  } catch (error) {
    console.warn(`[event-archive] No se pudo inicializar el archivo local: ${error.message}`);
  }
  threatFeeds.start();
  geodata.getReference()
    .then((ref) => console.log(`[geodata] ${ref.land.length} puntos de tierra · ${Object.keys(ref.countries).length} países · ${Object.keys(ref.colos).length} data centers Cloudflare.`))
    .catch((error) => console.warn(`[geodata] No se pudo construir la referencia geográfica: ${error.message}`));
  const server = config.ssl.enabled ? https.createServer(loadTlsOptions(), app) : http.createServer(app);
  server.on('error', (error) => {
    console.error(`No se pudo abrir ${config.host}:${config.port}: ${error.message}`);
    process.exitCode = 1;
  });
  server.listen(config.port, config.host, () => {
    const scheme = config.ssl.enabled ? 'https' : 'http';
    console.log(`Cloudflare · Secure Wall: ${scheme}://${config.host}:${config.port}`);
    console.log(config.ssl.enabled ? `TLS activo · certificado ${config.ssl.cert}` : 'TLS desactivado (define SSL_CERT y SSL_KEY en .env para HTTPS).');
    console.log(`Dominio configurado: ${config.domain}`);
    console.log('La API Token permanece en el backend; el panel exige autenticación.');
    console.log('Archivo de eventos IP: recogida local cada 30 segundos.');
  });
  archiveRecentSecurityEvents();
  setInterval(archiveRecentSecurityEvents, 30_000).unref();
}

start().catch((error) => {
  console.error('No se pudo iniciar el panel:', error);
  process.exitCode = 1;
});
