// Public threat-intelligence feeds, refreshed periodically and matched locally (no per-IP leak):
//  - Tor Project bulk exit list      https://check.torproject.org/torbulkexitlist
//  - Spamhaus DROP (IPv4 + IPv6)     https://www.spamhaus.org/drop/
// Optional per-IP reputation:
//  - AbuseIPDB v2 /check (requires ABUSEIPDB_API_KEY)
const fs = require('node:fs/promises');
const path = require('node:path');
const net = require('node:net');
const config = require('../config');
const { fetchText, fetchJson } = require('./http');

const FEEDS = {
  tor: 'https://check.torproject.org/torbulkexitlist',
  dropV4: 'https://www.spamhaus.org/drop/drop_v4.json',
  dropV6: 'https://www.spamhaus.org/drop/drop_v6.json',
};
const CACHE_FILE = path.join(config.projectRoot, 'data', 'threat-feeds.json');
const REFRESH_MS = 6 * 3600_000;
const ABUSE_TTL_MS = 12 * 3600_000;

const state = {
  tor: new Set(),
  drop: [], // { version, start: bigint, end: bigint, cidr, sblid, rir }
  updatedAt: null,
  counts: { tor: 0, dropV4: 0, dropV6: 0 },
  errors: {},
};
const abuseCache = new Map();
let refreshPromise = null;

function ipToBigInt(ip) {
  const version = net.isIP(ip);
  if (version === 4) return { version, value: ip.split('.').reduce((acc, octet) => (acc << 8n) + BigInt(Number(octet)), 0n) };
  if (version === 6) {
    let [head, tail = ''] = ip.toLowerCase().split('::');
    if (ip.includes('.')) return null; // IPv4-embedded IPv6 is not used by the feeds
    const h = head ? head.split(':') : [];
    const t = ip.includes('::') ? (tail ? tail.split(':') : []) : [];
    const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
    if (groups.length !== 8) return null;
    return { version, value: groups.reduce((acc, group) => (acc << 16n) + BigInt(parseInt(group || '0', 16)), 0n) };
  }
  return null;
}
function cidrRange(cidr) {
  const [base, lengthRaw] = String(cidr).split('/');
  const parsed = ipToBigInt(base);
  const length = Number(lengthRaw);
  if (!parsed || !Number.isInteger(length)) return null;
  const bits = parsed.version === 4 ? 32n : 128n;
  const hostBits = bits - BigInt(length);
  const start = (parsed.value >> hostBits) << hostBits;
  return { version: parsed.version, start, end: start + (1n << hostBits) - 1n };
}
function parseNdjson(text) {
  return text.split(/\r?\n/).map((line) => { try { return JSON.parse(line); } catch { return null; } }).filter((row) => row?.cidr);
}

function load(data) {
  state.tor = new Set(data.tor || []);
  state.drop = (data.drop || []).map((row) => ({ ...row, ...cidrRange(row.cidr) })).filter((row) => row.start !== undefined);
  state.updatedAt = data.updatedAt || null;
  state.counts = data.counts || state.counts;
}

async function refresh() {
  const [tor, v4, v6] = await Promise.allSettled([
    fetchText(FEEDS.tor, { timeoutMs: 20_000 }),
    fetchText(FEEDS.dropV4, { timeoutMs: 20_000 }),
    fetchText(FEEDS.dropV6, { timeoutMs: 20_000 }),
  ]);
  const previous = { tor: [...state.tor], drop: state.drop.map(({ cidr, sblid, rir }) => ({ cidr, sblid, rir })) };
  const torList = tor.status === 'fulfilled' ? tor.value.split(/\r?\n/).map((line) => line.trim()).filter((line) => net.isIP(line)) : previous.tor;
  const dropV4 = v4.status === 'fulfilled' ? parseNdjson(v4.value) : previous.drop.filter((row) => !row.cidr.includes(':'));
  const dropV6 = v6.status === 'fulfilled' ? parseNdjson(v6.value) : previous.drop.filter((row) => row.cidr.includes(':'));
  state.errors = Object.fromEntries([['tor', tor], ['dropV4', v4], ['dropV6', v6]].filter(([, r]) => r.status === 'rejected').map(([k, r]) => [k, r.reason.message]));
  const data = {
    updatedAt: new Date().toISOString(),
    tor: torList,
    drop: [...dropV4, ...dropV6].map(({ cidr, sblid, rir }) => ({ cidr, sblid, rir })),
    counts: { tor: torList.length, dropV4: dropV4.length, dropV6: dropV6.length },
  };
  load(data);
  await fs.mkdir(path.dirname(CACHE_FILE), { recursive: true });
  await fs.writeFile(CACHE_FILE, JSON.stringify(data), 'utf8');
  return status();
}

async function ensureFresh() {
  if (!state.updatedAt) {
    try { load(JSON.parse(await fs.readFile(CACHE_FILE, 'utf8'))); } catch { /* first run */ }
  }
  const stale = !state.updatedAt || Date.now() - Date.parse(state.updatedAt) > REFRESH_MS;
  if (stale && !refreshPromise) refreshPromise = refresh().finally(() => { refreshPromise = null; });
  if (!state.updatedAt && refreshPromise) await refreshPromise.catch(() => {});
}

function check(ip) {
  const parsed = ipToBigInt(ip);
  const drop = parsed ? state.drop.find((row) => row.version === parsed.version && parsed.value >= row.start && parsed.value <= row.end) : null;
  return {
    torExit: state.updatedAt ? state.tor.has(ip) : null,
    spamhausDrop: state.updatedAt ? Boolean(drop) : null,
    spamhausEntry: drop ? { cidr: drop.cidr, sblid: drop.sblid, rir: drop.rir, url: `https://check.spamhaus.org/sbl/query/${drop.sblid}` } : null,
    feedsUpdatedAt: state.updatedAt,
  };
}

async function abuseIpDb(ip) {
  if (!config.abuseIpDbKey) return null;
  const cached = abuseCache.get(ip);
  if (cached && Date.now() - cached.at < ABUSE_TTL_MS) return cached.value;
  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
  const payload = await fetchJson(url, { timeoutMs: 10_000, headers: { Key: config.abuseIpDbKey } });
  const d = payload.data || {};
  const value = {
    abuseConfidenceScore: d.abuseConfidenceScore ?? null,
    totalReports: d.totalReports ?? null,
    distinctUsers: d.numDistinctUsers ?? null,
    lastReportedAt: d.lastReportedAt ?? null,
    usageType: d.usageType ?? null,
    isWhitelisted: d.isWhitelisted ?? null,
    domain: d.domain ?? null,
    isp: d.isp ?? null,
  };
  abuseCache.set(ip, { at: Date.now(), value });
  return value;
}

function status() {
  return {
    updatedAt: state.updatedAt,
    counts: state.counts,
    errors: state.errors,
    sources: FEEDS,
    abuseIpDb: Boolean(config.abuseIpDbKey),
    refreshing: Boolean(refreshPromise),
  };
}

function start() {
  ensureFresh().catch((error) => console.warn(`[threat-feeds] ${error.message}`));
  setInterval(() => ensureFresh().catch(() => {}), 30 * 60_000).unref();
}

module.exports = { start, ensureFresh, check, abuseIpDb, status, refresh: () => (refreshPromise ||= refresh().finally(() => { refreshPromise = null; })) };
