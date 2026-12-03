<div align="center">

# 🛡️ Cloudflare · Secure Wall

**Advanced local security dashboard to manage and monitor a Cloudflare domain.**

![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-5-000000?logo=express&logoColor=white)
![Cloudflare](https://img.shields.io/badge/Cloudflare-API-F38020?logo=cloudflare&logoColor=white)
![Version](https://img.shields.io/badge/version-3.0.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

</div>

---

## 📖 Description

**Secure Wall** is a web dashboard that runs on your own machine and connects to the Cloudflare API to give you, in one place, a complete view of your domain's security: traffic, threats, firewall events, WAF rules, rate limits, security posture and IP intelligence. Everything is protected with a username and password.

## ✨ Features

| Module | What it does |
|---|---|
| 📊 **Security overview** | 30-day traffic vs. mitigation, live events, zone intelligence and global Cloudflare Radar context. |
| 📈 **Traffic analytics** | Requests by security action and daily history. |
| 🎯 **Threat hunting** | IPs prioritized by a custom risk engine. |
| 🚨 **Security events** | Real-time firewall activity (SSE), event archive and export. |
| 🚫 **IP blocking** | Block / unblock IPs directly from the dashboard. |
| 🔍 **IP intelligence** | Geolocation, reputation (AbuseIPDB, ipinfo, ipwho) and a risk score per IP. |
| 🧭 **Security posture** | Assessment of controls, defense mode, DNSSEC and bots; editable settings. |
| ⚙️ **Rules engine** | Build rules with a preview before publishing them. |
| 🧱 **WAF & Rate Limiting rules** | CRUD for custom rules and rate limiting rules. |
| 🌐 **Threat intelligence** | External threat feeds + Cloudflare Radar layer 7. |
| 🗺️ **Interactive globe** | Geographic visualization of traffic and attack origins. |
| 📝 **Audit log** | History of Secure Wall actions and the Cloudflare audit log. |

## 📸 Screenshots

### 📊 Security overview
![Security overview](docs/screenshots/01-resumen.png)

### 📈 Traffic analytics
![Traffic analytics](docs/screenshots/02-analisis-trafico.png)

### 🎯 Threat hunting
![Threat hunting](docs/screenshots/03-busqueda-amenazas.png)

### 🚨 Security events
![Security events](docs/screenshots/04-eventos.png)

### 🧭 Security posture
![Security posture](docs/screenshots/05-postura.png)

### ⚙️ Rules engine
![Rules engine](docs/screenshots/06-motor-reglas.png)

### 🧱 WAF rules
![WAF rules](docs/screenshots/07-reglas-waf.png)

### 🌐 Threat intelligence
![Threat intelligence](docs/screenshots/08-inteligencia.png)

## 🔐 Dashboard security

- **Mandatory login:** the first time you open the dashboard, the browser asks for a **username and password** (defined in `.env`).
- **Brute-force protection:** 3 failed attempts block the IP for **20 minutes**.
- HMAC-signed sessions (12 h) that are invalidated when the server restarts.
- Secure headers with **Helmet** (strict CSP) and **rate limiting** on `/api`.
- Optional **HTTPS** support with your own certificate.

## 🧰 Tech stack

- **Backend:** Node.js 20+, Express 5, dotenv, helmet, express-rate-limit
- **Frontend:** Plain HTML, CSS and JavaScript (custom charts and globe)
- **APIs:** Cloudflare (GraphQL Analytics, Rulesets, Radar, Audit Logs), AbuseIPDB, ipinfo, ipwho

## 📁 Project structure

```
Cloudflare/
├── docs/screenshots/    # Screenshots used in this README
├── data/                 # Event archive, geographic reference data and threat feeds
├── public/               # Frontend (index.html, app.js, styles.css, js/charts.js, js/globe.js)
├── scripts/launch.js     # Cross-platform launcher
├── src/
│   ├── config.js         # Loads and validates .env
│   ├── server.js         # Express server + authentication
│   ├── routes/api.js     # REST endpoints
│   └── services/         # cloudflare, riskEngine, ipIntel, posture, threatFeeds, liveBus, audit…
├── .env.example        # Configuration template
└── package.json
```

## 🚀 Installation

```bash
# 1. Clone the repository
git clone https://github.com/MGNG13/Cloudflare-Secure-Wall.git
cd Cloudflare-Secure-Wall

# 2. Install dependencies
npm install

# 3. Create your configuration file and edit it
cp .env.example .env
```

## ⚙️ Configuration (`.env`)

```env
# Cloudflare
CLOUDFLARE_API_TOKEN=your_cloudflare_token
CLOUDFLARE_DOMAIN=yourdomain.com

# Dashboard access (password at least 14 characters)
DASHBOARD_USER=admin
DASHBOARD_PASSWORD=a_very_strong_password

# Server
HOST=127.0.0.1
PORT=4780

# IP intelligence (optional)
ABUSEIPDB_API_KEY=
IPINFO_TOKEN=
IPWHO_API_KEY=
IP_PUBLIC_LOOKUP_ENABLED=true

# HTTPS (optional)
#SSL_CERT=certs/cert.pem
#SSL_KEY=certs/key.pem
#SSL_CA=
#SSL_PASSPHRASE=
```

> ⚠️ Never commit your `.env` file to the repository.

## ▶️ Usage

```bash
npm start                         # uses the PORT from .env
npm run dev                       # development mode with auto-reload
node scripts/launch.js 4780       # launches on a specific port (installs missing dependencies)
npm run check                     # checks the syntax of every file
```

Open in your browser:

```
http://localhost:4780
```

🔑 On first launch you'll be asked for a **username and password** — use the values of `DASHBOARD_USER` and `DASHBOARD_PASSWORD`.

## 🔌 Main API

All endpoints live under `/api` and require authentication.

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Service status |
| GET | `/overview` | Zone overview |
| GET/POST/PATCH/DELETE | `/:phase/rules` | WAF and rate limiting rules |
| POST | `/engine/preview` · `/engine/rules` | Rule preview and publishing |
| GET · POST | `/ip-blocks` · `/ip-blocks/block` · `/ip-blocks/unblock` | Blocked IP management |
| GET | `/events` · `/events/export` | Security events and export |
| GET | `/ip-intel/:ip` · `/ip-intel/:ip/risk` | Intelligence and risk for an IP |
| GET | `/analytics/traffic` · `/daily` · `/threats` | Traffic analytics |
| GET · PATCH | `/posture` · `/posture/settings/:id` | Security posture |
| GET · POST | `/threat-feeds` · `/threat-feeds/refresh` | Threat feeds |
| GET | `/radar/context` | Cloudflare Radar context |
| GET | `/stream` | Live events (Server-Sent Events) |
| GET | `/audit` · `/cf-audit` | Auditing |

## 🔑 Cloudflare API Token permissions

Create the token in **Cloudflare → My Profile → API Tokens** with access to your domain's zone, including read access to Analytics/Logs and edit access to Firewall/WAF and Zone Settings (depending on the features you want to use).

## 👤 Author

**Magnus Olaf Nørgaard Barrera** — [@MGNG13](https://github.com/MGNG13)

---

<div align="center">Made with ☕ and 🛡️ to keep your domain safe.</div>
