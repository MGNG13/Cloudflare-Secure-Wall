// Geographic reference data built from public, citable datasets (no hand-drawn shapes):
//  - Natural Earth 1:110m land polygons            -> point cloud of the globe
//  - Natural Earth 1:110m Admin-0 countries        -> country label points (fallback marker position)
//  - OurAirports (public domain)                   -> IATA coordinates for Cloudflare edge colos and
//                                                     approximate centroids of countries missing at 1:110m
//  - Cloudflare Status API (components)            -> list of Cloudflare data centers + live status
const fs = require('node:fs/promises');
const path = require('node:path');
const config = require('../config');
const { fetchJson, fetchText } = require('./http');

const SOURCES = {
  land: 'https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_land.geojson',
  countries: 'https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson',
  airports: 'https://davidmegginson.github.io/ourairports-data/airports.csv',
  cfStatus: 'https://www.cloudflarestatus.com/api/v2/components.json',
};
const CACHE_FILE = path.join(config.projectRoot, 'data', 'geo-reference.json');
const REBUILD_AFTER_MS = 30 * 86400_000;
const STATUS_TTL_MS = 10 * 60_000;

let reference = null;
let buildPromise = null;
let coloStatus = { at: 0, byCode: {}, error: null };

function pointInRing(lon, lat, ring) {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i];
    const [xj, yj] = ring[j];
    if (((yi > lat) !== (yj > lat)) && (lon < ((xj - xi) * (lat - yi)) / ((yj - yi) || 1e-12) + xi)) inside = !inside;
  }
  return inside;
}
function polygonsOf(geometry) {
  if (!geometry) return [];
  if (geometry.type === 'Polygon') return [geometry.coordinates];
  if (geometry.type === 'MultiPolygon') return geometry.coordinates;
  return [];
}
function bboxOf(rings) {
  let minX = 180, minY = 90, maxX = -180, maxY = -90;
  for (const [x, y] of rings[0]) { minX = Math.min(minX, x); maxX = Math.max(maxX, x); minY = Math.min(minY, y); maxY = Math.max(maxY, y); }
  return [minX, minY, maxX, maxY];
}

function sampleLand(geojson, spacingDeg = 1.9) {
  const polygons = geojson.features.flatMap((feature) => polygonsOf(feature.geometry)).map((rings) => ({ rings, bbox: bboxOf(rings) }));
  const points = [];
  for (let lat = -58; lat <= 83; lat += spacingDeg) {
    const lonStep = spacingDeg / Math.max(0.2, Math.cos((lat * Math.PI) / 180));
    for (let lon = -180; lon < 180; lon += lonStep) {
      for (const { rings, bbox } of polygons) {
        if (lon < bbox[0] || lon > bbox[2] || lat < bbox[1] || lat > bbox[3]) continue;
        if (pointInRing(lon, lat, rings[0]) && !rings.slice(1).some((hole) => pointInRing(lon, lat, hole))) {
          points.push([Math.round(lat * 100) / 100, Math.round(lon * 100) / 100]);
          break;
        }
      }
    }
  }
  return points;
}

function parseCsvLine(line) {
  const out = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    if (quoted) {
      if (char === '"' && line[i + 1] === '"') { field += '"'; i++; }
      else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"') quoted = true;
    else if (char === ',') { out.push(field); field = ''; }
    else field += char;
  }
  out.push(field);
  return out;
}

function parseAirports(csv) {
  const lines = csv.split(/\r?\n/);
  const header = parseCsvLine(lines[0]);
  const idx = Object.fromEntries(header.map((name, i) => [name, i]));
  const byIata = {};
  const byCountry = {};
  for (let i = 1; i < lines.length; i++) {
    if (!lines[i]) continue;
    const row = parseCsvLine(lines[i]);
    const type = row[idx.type];
    if (type !== 'large_airport' && type !== 'medium_airport') continue;
    const lat = Number(row[idx.latitude_deg]);
    const lon = Number(row[idx.longitude_deg]);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;
    const iata = row[idx.iata_code];
    const country = row[idx.iso_country];
    if (iata && (!byIata[iata] || type === 'large_airport')) byIata[iata] = { lat, lon, city: row[idx.municipality] || null, country };
    if (country) (byCountry[country] ||= []).push([lat, lon]);
  }
  return { byIata, byCountry };
}

function parseColos(components) {
  const colos = {};
  for (const component of components?.components || []) {
    const match = /^(.*?)\s*-\s*\(([A-Z]{3})\)\s*$/.exec(component.name || '');
    if (!match) continue;
    colos[match[2]] = { code: match[2], name: match[1], status: component.status || 'unknown' };
  }
  return colos;
}

async function build() {
  const [land, countries, airportsCsv, status] = await Promise.all([
    fetchJson(SOURCES.land, { timeoutMs: 30_000 }),
    fetchJson(SOURCES.countries, { timeoutMs: 30_000 }),
    fetchText(SOURCES.airports, { timeoutMs: 60_000 }),
    fetchJson(SOURCES.cfStatus, { timeoutMs: 20_000 }),
  ]);
  const airports = parseAirports(airportsCsv);
  const countryMap = {};
  for (const feature of countries.features || []) {
    const p = feature.properties || {};
    const code = [p.ISO_A2_EH, p.ISO_A2, p.WB_A2].find((value) => /^[A-Z]{2}$/.test(String(value || '')));
    if (!code || !Number.isFinite(Number(p.LABEL_Y))) continue;
    countryMap[code] = { name: p.NAME_ES || p.NAME || p.ADMIN || code, lat: Number(p.LABEL_Y), lon: Number(p.LABEL_X), source: 'Natural Earth' };
  }
  // Countries too small for 1:110m (SG, HK, MT, ...) get the mean position of their airports.
  for (const [code, coords] of Object.entries(airports.byCountry)) {
    if (countryMap[code] || !coords.length) continue;
    const lat = coords.reduce((sum, c) => sum + c[0], 0) / coords.length;
    const lon = coords.reduce((sum, c) => sum + c[1], 0) / coords.length;
    countryMap[code] = { name: code, lat: Math.round(lat * 100) / 100, lon: Math.round(lon * 100) / 100, source: 'OurAirports (media de aeropuertos)' };
  }
  const colos = {};
  for (const [code, colo] of Object.entries(parseColos(status))) {
    const airport = airports.byIata[code];
    colos[code] = { ...colo, lat: airport?.lat ?? null, lon: airport?.lon ?? null, country: airport?.country ?? null };
  }
  const result = {
    builtAt: new Date().toISOString(),
    sources: SOURCES,
    land: sampleLand(land),
    countries: countryMap,
    colos,
  };
  await fs.mkdir(path.dirname(CACHE_FILE), { recursive: true });
  await fs.writeFile(CACHE_FILE, JSON.stringify(result), 'utf8');
  return result;
}

async function getReference() {
  if (reference && Date.now() - Date.parse(reference.builtAt) < REBUILD_AFTER_MS) return reference;
  if (!reference) {
    try { reference = JSON.parse(await fs.readFile(CACHE_FILE, 'utf8')); } catch { reference = null; }
    if (reference && Date.now() - Date.parse(reference.builtAt) < REBUILD_AFTER_MS) return reference;
  }
  buildPromise ||= build().then((value) => { reference = value; return value; }).finally(() => { buildPromise = null; });
  if (reference) { buildPromise.catch(() => {}); return reference; } // stale-while-revalidate
  return buildPromise;
}

async function getColoStatus() {
  if (Date.now() - coloStatus.at < STATUS_TTL_MS) return coloStatus;
  try {
    const components = await fetchJson(SOURCES.cfStatus, { timeoutMs: 15_000 });
    const byCode = Object.fromEntries(Object.entries(parseColos(components)).map(([code, colo]) => [code, colo.status]));
    coloStatus = { at: Date.now(), byCode, error: null };
  } catch (error) {
    coloStatus = { ...coloStatus, at: Date.now(), error: error.message };
  }
  return coloStatus;
}

function countryPosition(code) {
  return reference?.countries?.[String(code || '').toUpperCase()] || null;
}

module.exports = { getReference, getColoStatus, countryPosition, SOURCES };
