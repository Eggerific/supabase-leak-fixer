#!/usr/bin/env node
// supabase-leak-fixer: find secrets that would ship to the browser.
// Scans source and build output for keys that must stay server-side. Read-only, no dependencies.
//
// Usage: node scan_secrets.mjs [projectDir] [--json]

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, extname, basename } from 'node:path';

const root = process.argv.slice(2).find(a => !a.startsWith('--')) || '.';
const asJson = process.argv.includes('--json');

const SKIP_DIRS = new Set(['node_modules', '.git', '.next/cache', '.turbo', '.vercel', 'coverage', 'supabase/.temp']);
const EXTS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte', '.astro', '.html', '.json', '.map', '.env', '.local', '.production', '.development']);
const MAX_BYTES = 2_000_000;

// Names that bundlers expose to the browser
const PUBLIC_ENV_PREFIX = /^(VITE_|NEXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_)/;

const PATTERNS = [
  ['supabase_secret_key', /\bsb_secret_[A-Za-z0-9_-]{10,}/g, 'critical'],
  ['stripe_secret_key', /\b(?:sk|rk)_live_[A-Za-z0-9]{10,}/g, 'critical'],
  ['stripe_test_secret_key', /\b(?:sk|rk)_test_[A-Za-z0-9_]{10,}/g, 'high'],
  ['openai_key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/g, 'critical'],
  ['anthropic_key', /\bsk-ant-[A-Za-z0-9_-]{20,}/g, 'critical'],
  ['aws_access_key', /\bAKIA[0-9A-Z]{16}\b/g, 'critical'],
  ['github_token', /\bgh[pousr]_[A-Za-z0-9]{30,}/g, 'critical'],
  ['private_key_block', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g, 'critical'],
];

function jwtRole(tok) {
  try { return JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString()).role; } catch { return null; }
}
const mask = s => (s.length <= 12 ? '***' : s.slice(0, 8) + '…' + s.slice(-4));

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const rel = relative(root, p);
    if ([...SKIP_DIRS].some(d => rel === d || rel.startsWith(d + '/'))) continue;
    let st; try { st = statSync(p); } catch { continue; }
    if (st.isDirectory()) yield* walk(p);
    else if (st.size <= MAX_BYTES && (EXTS.has(extname(name)) || basename(name).startsWith('.env'))) yield p;
  }
}

const findings = [];
for (const file of walk(root)) {
  const rel = relative(root, file);
  const isEnv = basename(file).startsWith('.env');
  const isClient = /(^|\/)(src|app|pages|components|public|dist|build|out|\.next\/static|lib)\//.test(rel) || extname(file) === '.html';
  const lines = readFileSync(file, 'utf8').split('\n');
  lines.forEach((line, i) => {
    const where = `${rel}:${i + 1}`;
    for (const [name, re, sev] of PATTERNS) {
      for (const m of line.matchAll(re)) {
        let severity = sev, note = isClient ? 'in client-side code: ships to every visitor' : 'in repo';
        if (isEnv) {
          const varName = line.split('=')[0].trim();
          if (PUBLIC_ENV_PREFIX.test(varName)) note = `${varName} has a public prefix: the bundler puts it in the browser`;
          else { severity = 'info'; note = 'server-only env var: fine if .env is gitignored'; }
        }
        findings.push({ severity, type: name, where, value: mask(m[0]), note });
      }
    }
    for (const m of line.matchAll(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g)) {
      if (jwtRole(m[0]) === 'service_role') {
        const varName = isEnv ? line.split('=')[0].trim() : '';
        const publicVar = isEnv && PUBLIC_ENV_PREFIX.test(varName);
        findings.push({
          severity: isEnv && !publicVar ? 'info' : 'critical',
          type: 'supabase_service_role_jwt', where, value: mask(m[0]),
          note: publicVar ? `${varName} exposes the service_role key to the browser` : isEnv ? 'server-only env var: fine if .env is gitignored' : 'service_role key bypasses ALL RLS',
        });
      }
    }
  });
}

const order = { critical: 0, high: 1, info: 2 };
findings.sort((a, b) => order[a.severity] - order[b.severity]);
if (asJson) console.log(JSON.stringify(findings, null, 2));
else {
  console.log(`Secret scan: ${root}\n`);
  if (!findings.length) console.log('No secrets found in scanned files.');
  for (const f of findings) console.log(`${f.severity.toUpperCase().padEnd(8)} ${f.type.padEnd(26)} ${f.where}  ${f.value}  (${f.note})`);
}
process.exit(findings.some(f => f.severity !== 'info') ? 1 : 0);
