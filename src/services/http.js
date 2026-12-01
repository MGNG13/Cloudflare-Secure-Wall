// Small fetch helpers shared by every external data source.
const USER_AGENT = 'cloudflare-secure-wall-SecureWall/3.0 (+local security panel)';

async function fetchText(url, { timeoutMs = 15_000, headers = {} } = {}) {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: { 'User-Agent': USER_AGENT, Accept: '*/*', ...headers },
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`${new URL(url).host} respondió HTTP ${response.status}`);
  return text;
}

async function fetchJson(url, options = {}) {
  const text = await fetchText(url, { ...options, headers: { Accept: 'application/json', ...(options.headers || {}) } });
  try { return JSON.parse(text); } catch { throw new Error(`${new URL(url).host} devolvió JSON inválido`); }
}

/** Runs async jobs with a fixed concurrency. */
async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  async function run() {
    while (cursor < items.length) {
      const index = cursor++;
      try { results[index] = { status: 'fulfilled', value: await worker(items[index], index) }; }
      catch (reason) { results[index] = { status: 'rejected', reason }; }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return results;
}

module.exports = { fetchText, fetchJson, mapLimit, USER_AGENT };
