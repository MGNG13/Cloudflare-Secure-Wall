<div align="center">

# 🛡️ Cloudflare · Secure Wall

**Panel local de seguridad avanzado para administrar y monitorear un dominio de Cloudflare.**

![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-5-000000?logo=express&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Cloudflare-API-F38020?logo=cloudflare&logoColor=white)
![Version](https://img.shields.io/badge/version-3.0.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

</div>

---

## 📖 Descripción

**Secure Wall** es un panel web que corre en tu propia máquina y se conecta a la API de Cloudflare para darte, en un solo lugar, la vista completa de la seguridad de tu dominio: tráfico, amenazas, eventos del firewall, reglas WAF, límites de solicitudes, postura de seguridad e inteligencia de IPs. Todo protegido con usuario y contraseña.

## ✨ Características

| Módulo | Qué hace |
|---|---|
| 📊 **Resumen de seguridad** | Tráfico vs. mitigación de 30 días, eventos en vivo, inteligencia de la zona y contexto global de Cloudflare Radar. |
| 📈 **Análisis de tráfico** | Solicitudes por acción de seguridad e histórico diario. |
| 🎯 **Búsqueda de amenazas** | IPs priorizadas por un motor de riesgo propio. |
| 🚨 **Eventos de seguridad** | Actividad del firewall en tiempo real (SSE), archivo de eventos y exportación. |
| 🚫 **Bloqueo de IPs** | Bloquear / desbloquear IPs directamente desde el panel. |
| 🔍 **Inteligencia de IP** | Geolocalización, reputación (AbuseIPDB, ipinfo, ipwho) y puntaje de riesgo por IP. |
| 🧭 **Postura de seguridad** | Evaluación de controles, modo de defensa, DNSSEC y bots; ajustes editables. |
| ⚙️ **Motor de reglas** | Construye reglas con vista previa antes de publicarlas. |
| 🧱 **Reglas WAF y Rate Limiting** | CRUD de reglas personalizadas y de límite de solicitudes. |
| 🌐 **Inteligencia de amenazas** | Fuentes externas de threat feeds + Cloudflare Radar capa 7. |
| 🗺️ **Globo interactivo** | Visualización geográfica del origen del tráfico y ataques. |
| 📝 **Registro de auditoría** | Historial de acciones de Secure Wall y del audit log de Cloudflare. |

## 📸 Capturas de pantalla

### 📊 Resumen de seguridad
![Resumen de seguridad](docs/screenshots/01-resumen.png)

### 📈 Análisis de tráfico
![Análisis de tráfico](docs/screenshots/02-analisis-trafico.png)

### 🎯 Búsqueda de amenazas
![Búsqueda de amenazas](docs/screenshots/03-busqueda-amenazas.png)

### 🚨 Eventos de seguridad
![Eventos de seguridad](docs/screenshots/04-eventos.png)

### 🧭 Postura de seguridad
![Postura de seguridad](docs/screenshots/05-postura.png)

### ⚙️ Motor de reglas
![Motor de reglas](docs/screenshots/06-motor-reglas.png)

### 🧱 Reglas WAF
![Reglas WAF](docs/screenshots/07-reglas-waf.png)

### 🌐 Inteligencia de amenazas
![Inteligencia de amenazas](docs/screenshots/08-inteligencia.png)

## 🔐 Seguridad del panel

- **Inicio de sesión obligatorio:** al abrir el panel por primera vez el navegador pide **usuario y contraseña** (definidos en `.env`).
- **Anti fuerza bruta:** 3 intentos fallidos bloquean la IP durante **20 minutos**.
- Sesiones firmadas con HMAC (12 h) que se invalidan al reiniciar el servidor.
- Cabeceras seguras con **Helmet** (CSP estricta) y **rate limiting** en `/api`.
- Soporte opcional de **HTTPS** con tu propio certificado.

## 🧰 Tecnologías

- **Backend:** Node.js 20+, Express 5, dotenv, helmet, express-rate-limit
- **Frontend:** HTML, CSS y JavaScript puro (gráficas y globo propios)
- **APIs:** Cloudflare (GraphQL Analytics, Rulesets, Radar, Audit Logs), AbuseIPDB, ipinfo, ipwho

## 📁 Estructura del proyecto

```
Cloudflare/
├── docs/screenshots/    # Capturas usadas en este README
├── data/                 # Archivo de eventos, referencia geográfica y threat feeds
├── public/               # Frontend (index.html, app.js, styles.css, js/charts.js, js/globe.js)
├── scripts/launch.js     # Lanzador multiplataforma
├── src/
│   ├── config.js         # Carga y validación del .env
│   ├── server.js         # Servidor Express + autenticación
│   ├── routes/api.js     # Endpoints REST
│   └── services/         # cloudflare, riskEngine, ipIntel, posture, threatFeeds, liveBus, audit…
├── .env.example        # Plantilla de configuración
└── package.json
```

## 🚀 Instalación

```bash
# 1. Clonar el repositorio
git clone https://github.com/MGNG13/Cloudflare-Secure-Wall.git
cd Cloudflare-Secure-Wall

# 2. Instalar dependencias
npm install

# 3. Crear tu archivo de configuración y editarlo
cp .env.example .env
```

## ⚙️ Configuración (`.env`)

```env
# Cloudflare
CLOUDFLARE_API_TOKEN=tu_token_de_cloudflare
CLOUDFLARE_DOMAIN=tudominio.com

# Acceso al panel (contraseña mínimo 14 caracteres)
DASHBOARD_USER=admin
DASHBOARD_PASSWORD=una_contraseña_muy_segura

# Servidor
HOST=127.0.0.1
PORT=4780

# Inteligencia de IP (opcional)
ABUSEIPDB_API_KEY=
IPINFO_TOKEN=
IPWHO_API_KEY=
IP_PUBLIC_LOOKUP_ENABLED=true

# HTTPS (opcional)
#SSL_CERT=certs/cert.pem
#SSL_KEY=certs/key.pem
#SSL_CA=
#SSL_PASSPHRASE=
```

> ⚠️ Nunca subas tu archivo `.env` al repositorio.

## ▶️ Uso

```bash
npm start                         # usa el PORT del .env
npm run dev                       # modo desarrollo con recarga automática
node scripts/launch.js 4780       # lanza en un puerto específico (instala dependencias si faltan)
npm run check                     # verifica la sintaxis de todos los archivos
```

Abre en tu navegador:

```
http://localhost:4780
```

🔑 En el primer inicio se te pedirá **usuario y contraseña** — usa los valores de `DASHBOARD_USER` y `DASHBOARD_PASSWORD`.

## 🔌 API principal

Todos los endpoints viven bajo `/api` y requieren autenticación.

| Método | Endpoint | Descripción |
|---|---|---|
| GET | `/health` | Estado del servicio |
| GET | `/overview` | Resumen de la zona |
| GET/POST/PATCH/DELETE | `/:phase/rules` | Reglas WAF y de límite de solicitudes |
| POST | `/engine/preview` · `/engine/rules` | Vista previa y publicación de reglas |
| GET · POST | `/ip-blocks` · `/ip-blocks/block` · `/ip-blocks/unblock` | Gestión de IPs bloqueadas |
| GET | `/events` · `/events/export` | Eventos de seguridad y exportación |
| GET | `/ip-intel/:ip` · `/ip-intel/:ip/risk` | Inteligencia y riesgo de una IP |
| GET | `/analytics/traffic` · `/daily` · `/threats` | Analítica de tráfico |
| GET · PATCH | `/posture` · `/posture/settings/:id` | Postura de seguridad |
| GET · POST | `/threat-feeds` · `/threat-feeds/refresh` | Fuentes de amenazas |
| GET | `/radar/context` | Contexto de Cloudflare Radar |
| GET | `/stream` | Eventos en vivo (Server-Sent Events) |
| GET | `/audit` · `/cf-audit` | Auditoría |

## 🔑 Permisos del API Token de Cloudflare

Crea el token en **Cloudflare → My Profile → API Tokens** con acceso a la zona de tu dominio, incluyendo lectura de Analytics/Logs y edición de Firewall/WAF y Zone Settings (según las funciones que quieras usar).

## 👤 Autor

**Magnus Olaf Nørgaard Barrera** — [@MGNG13](https://github.com/MGNG13)

---

<div align="center">Hecho con ☕ y 🛡️ para mantener tu dominio seguro.</div>
