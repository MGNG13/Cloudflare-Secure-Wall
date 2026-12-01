const fs = require('node:fs/promises');
const path = require('node:path');
const { projectRoot, domain } = require('../config');

const auditFile = path.join(projectRoot, 'data', 'audit.log');

async function recordAudit({ action, target = '', details = '' }) {
  const entry = {
    timestamp: new Date().toISOString(),
    domain,
    action,
    target,
    details: String(details).slice(0, 300),
  };
  await fs.mkdir(path.dirname(auditFile), { recursive: true });
  await fs.appendFile(auditFile, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
}

async function readAudit(limit = 100) {
  try {
    const content = await fs.readFile(auditFile, 'utf8');
    return content.split(/\r?\n/).filter(Boolean).slice(-limit).reverse().map((line) => {
      try { return JSON.parse(line); } catch { return null; }
    }).filter(Boolean);
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
}

module.exports = { recordAudit, readAudit };
