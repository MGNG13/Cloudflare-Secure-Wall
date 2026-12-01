const fs = require('node:fs/promises');
const path = require('node:path');
const config = require('../config');
const bus = require('./liveBus');

const DATA_DIR = path.join(config.projectRoot, 'data');
const ARCHIVE_FILE = path.join(DATA_DIR, 'security-events.jsonl');
const META_FILE = path.join(DATA_DIR, 'archive-meta.json');
const eventsByKey = new Map();
let readyPromise;
let writeQueue = Promise.resolve();
let firstSeenAt = null;
let archiveStartedAt = null;

function eventKey(event) {
  return [
    event.clientIP || '', event.datetime || '', event.action || '', event.source || '',
    event.clientRequestHTTPHost || '', event.clientRequestPath || '',
    event.clientRequestQuery || '', event.userAgent || '', event.clientAsn || '',
  ].join('|');
}

async function init() {
  if (readyPromise) return readyPromise;
  readyPromise = (async () => {
    await fs.mkdir(DATA_DIR, { recursive: true });
    try {
      const meta = JSON.parse(await fs.readFile(META_FILE, 'utf8'));
      archiveStartedAt = meta.startedAt || null;
    } catch { /* metadata is created below for older archives */ }
    if (!archiveStartedAt) {
      archiveStartedAt = new Date().toISOString();
      await fs.writeFile(META_FILE, JSON.stringify({ startedAt: archiveStartedAt }, null, 2), 'utf8');
    }
    try {
      const content = await fs.readFile(ARCHIVE_FILE, 'utf8');
      for (const line of content.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const event = JSON.parse(line);
          if (!event?.clientIP || !event?.datetime) continue;
          eventsByKey.set(eventKey(event), event);
          if (!firstSeenAt || event.datetime < firstSeenAt) firstSeenAt = event.datetime;
        } catch { /* ignore a partially written/corrupt JSONL line */ }
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  })();
  return readyPromise;
}

async function append(events) {
  await init();
  const fresh = [];
  for (const event of (Array.isArray(events) ? events : [])) {
    if (!event?.clientIP || !event?.datetime) continue;
    const key = eventKey(event);
    if (eventsByKey.has(key)) continue;
    eventsByKey.set(key, event);
    if (!firstSeenAt || event.datetime < firstSeenAt) firstSeenAt = event.datetime;
    fresh.push(event);
  }
  if (!fresh.length) return 0;
  const payload = fresh.map((event) => JSON.stringify(event)).join('\n') + '\n';
  writeQueue = writeQueue.then(() => fs.appendFile(ARCHIVE_FILE, payload, 'utf8'));
  await writeQueue;
  bus.emit('events', fresh);
  return fresh.length;
}

async function recent(limit = 200) {
  await init();
  return [...eventsByKey.values()]
    .sort((a, b) => String(b.datetime).localeCompare(String(a.datetime)))
    .slice(0, Math.max(1, Math.min(limit, 5000)));
}

async function getByIp(ip) {
  await init();
  return [...eventsByKey.values()]
    .filter((event) => event.clientIP === ip)
    .sort((a, b) => String(b.datetime).localeCompare(String(a.datetime)));
}

async function getStats() {
  await init();
  return {
    eventCount: eventsByKey.size,
    firstEventAt: firstSeenAt,
    startedAt: archiveStartedAt,
    file: path.relative(config.projectRoot, ARCHIVE_FILE),
  };
}

module.exports = { init, append, getByIp, getStats, eventKey, recent };
