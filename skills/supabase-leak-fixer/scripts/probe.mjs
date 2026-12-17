#!/usr/bin/env node
// supabase-leak-fixer: anonymous read probe.
// Tries to read each table exactly like a stranger with your public anon/publishable key would.
// Read-only: it only sends GET requests with limit=3. No dependencies (Node 18+).
//
// Usage:
//   node probe.mjs --url https://<ref>.supabase.co --key <anon-or-publishable-key> --tables profiles,orders
//   (or set SUPABASE_URL and SUPABASE_ANON_KEY) add --json for machine-readable output.

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, arr) => {
    if (a.startsWith('--')) acc.push([a.slice(2), arr[i + 1] && !arr[i + 1].startsWith('--') ? arr[i + 1] : true]);
    return acc;
  }, [])
);
const url = (args.url || process.env.SUPABASE_URL || '').replace(/\/$/, '');
const key = args.key || process.env.SUPABASE_ANON_KEY || process.env.SUPABASE_PUBLISHABLE_KEY;
const tables = String(args.tables || '').split(',').map(s => s.trim()).filter(Boolean);
const schema = args.schema || 'public';

if (!url || !key || !tables.length) {
  console.error('Need --url, --key and --tables (comma separated).');
  process.exit(2);
}

// Refuse privileged keys: they bypass RLS, so the test would be meaningless (and they must never be shared).
function jwtRole(k) {
  try { return JSON.parse(Buffer.from(k.split('.')[1], 'base64url').toString()).role; } catch { return null; }
}
if (key.startsWith('sb_secret_') || jwtRole(key) === 'service_role') {
  console.error('That is a SECRET / service_role key. Use the public anon or publishable key; the secret key skips RLS.');
  process.exit(2);
}

const SECRET_PATTERNS = [
  ['stripe_secret', /\b(sk|rk)_(live|test)_[A-Za-z0-9_]{10,}/],
  ['openai_key', /\bsk-(proj-)?[A-Za-z0-9_-]{20,}/],
  ['anthropic_key', /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ['supabase_secret', /\bsb_secret_[A-Za-z0-9_-]{10,}/],
  ['aws_access_key', /\bAKIA[0-9A-Z]{16}\b/],
  ['github_token', /\bgh[pousr]_[A-Za-z0-9]{30,}/],
  ['private_key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
];
const PII = [['email', /[^\s@"]+@[^\s@"]+\.[a-z]{2,}/i], ['phone', /\b\d{3}[-. ]\d{3,4}(?:[-. ]\d{4})?\b/]];

function scanValues(rows) {
  const hits = new Set();
  const text = JSON.stringify(rows);
  for (const [name, re] of SECRET_PATTERNS) if (re.test(text)) hits.add('SECRET:' + name);
  for (const [name, re] of PII) if (re.test(text)) hits.add('PII:' + name);
  for (const m of text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g) || [])
    if (jwtRole(m) === 'service_role') hits.add('SECRET:service_role_jwt');
  return [...hits];
}

const results = [];
for (const t of tables) {
  const res = await fetch(`${url}/rest/v1/${encodeURIComponent(t)}?select=*&limit=3`, {
    headers: {
      apikey: key,
      ...(key.startsWith('eyJ') ? { Authorization: `Bearer ${key}` } : {}), // legacy anon JWT
      'Accept-Profile': schema,
      Prefer: 'count=exact',
    },
  }).catch(e => ({ ok: false, status: 0, _err: e.message }));
  let body = null;
  try { body = res.json ? await res.json() : null; } catch {}
  const range = res.headers?.get?.('content-range'); // e.g. 0-2/3
  const total = range && range.includes('/') ? range.split('/')[1] : '?';
  let verdict, detail = '';
  if (res.status === 200 && Array.isArray(body) && body.length) {
    verdict = 'OPEN';
    detail = `anon can read ${total} row(s)`;
  } else if (res.status === 200) {
    verdict = 'NO_ROWS_VISIBLE';
    detail = 'reachable, but no rows visible to anon (RLS working, or table empty)';
  } else if (res.status === 0) {
    verdict = 'ERROR';
    detail = `request failed: ${res._err} (network/proxy? the result is unknown, not safe)`;
  } else {
    verdict = 'BLOCKED';
    detail = `HTTP ${res.status}${body?.message ? ': ' + body.message : res._err ? ': ' + res._err : ''}`;
  }
  const flags = verdict === 'OPEN' ? scanValues(body) : [];
  results.push({ table: `${schema}.${t}`, verdict, rows_visible: verdict === 'OPEN' ? total : 0, flags, detail });
}

if (args.json) {
  console.log(JSON.stringify(results, null, 2));
} else {
  const icon = { OPEN: 'OPEN   ', NO_ROWS_VISIBLE: 'ok     ', BLOCKED: 'blocked', ERROR: 'ERROR  ' };
  console.log(`Anonymous read probe: ${url}\n`);
  for (const r of results)
    console.log(`${icon[r.verdict]}  ${r.table.padEnd(28)} ${r.detail}${r.flags.length ? '  [' + r.flags.join(', ') + ']' : ''}`);
  const open = results.filter(r => r.verdict === 'OPEN').length;
  console.log(`\n${open} of ${results.length} table(s) readable by anyone with your public key.`);
}
process.exit(results.some(r => r.verdict === 'OPEN') ? 1 : results.some(r => r.verdict === 'ERROR') ? 3 : 0);
