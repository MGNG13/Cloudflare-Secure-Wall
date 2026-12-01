#!/usr/bin/env node
// Lanzador multiplataforma (Windows, Linux y macOS).
// Uso: node scripts/launch.js <puerto>
'use strict';
const { spawnSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
process.chdir(root);

const major = Number(process.versions.node.split('.')[0]);
if (major < 20) {
  console.error(`Node.js 20 o superior es necesario (tienes ${process.versions.node}).`);
  process.exit(1);
}

const port = process.argv[2] || '';
if (!/^\d+$/.test(port)) {
  console.error('Uso: node scripts/launch.js <puerto>');
  process.exit(1);
}

if (!fs.existsSync(path.join(root, 'node_modules'))) {
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const r = spawnSync(npm, ['install'], { stdio: 'inherit', shell: process.platform === 'win32' });
  if (r.status !== 0) process.exit(r.status || 1);
}

// dotenv no sobreescribe variables ya definidas, así que este PORT tiene prioridad
const child = spawn(process.execPath, [path.join(root, 'src', 'server.js')], {
  stdio: 'inherit',
  env: { ...process.env, PORT: port },
});
const forward = (sig) => { if (!child.killed) child.kill(sig); };
['SIGINT', 'SIGTERM', 'SIGBREAK'].forEach((sig) => { try { process.on(sig, () => forward(sig)); } catch {} });
child.on('exit', (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
