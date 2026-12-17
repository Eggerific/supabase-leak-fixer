---
name: supabase-leak-fixer
description: Find and fix data leaks in Supabase apps, especially AI-built ones (Lovable, Bolt, Cursor, v0). Use when the user asks to check, audit, secure or "lock down" a Supabase app, mentions RLS, exposed tables, leaked keys or the anon key, or is about to launch an app with a Supabase backend.
---

# Supabase leak fixer

Goal: prove what a stranger can see with the app's public key, fix it with a reviewed migration, then prove the fix worked. Every run ends with a before/after table.

Ground rules:
- **Only test projects the user owns.** Probing someone else's Supabase is unauthorized access, even read-only. If the URL is not the user's, stop.
- Never ask for, print or use the `service_role` / `sb_secret_` key for testing. The probe uses the public anon or publishable key, which is what attackers have.
- Nothing is applied to the database without the user's yes. Prefer a Supabase branch or local stack when one exists.
- Never drop tables or delete data. Fixes only enable RLS, add/drop policies and revoke grants.

## Step 1: Gather

Find, in this order:
1. Project URL and public key: from `.env*` (`*SUPABASE_URL`, `*ANON_KEY`, `*PUBLISHABLE_KEY`), the client file (`createClient(`), or the Supabase MCP (`get_project_url`, `get_publishable_keys`).
2. Table list: Supabase MCP `list_tables` (schemas `["public"]`), or `supabase/migrations/*.sql`, or grep the code for `.from('...')`. (The anon key can no longer list tables on its own.)
3. How to run SQL: Supabase MCP `execute_sql`, else `supabase db query` / `psql` with the user's connection string.

## Step 2: Audit the database (read-only)

Run [references/audit.sql](references/audit.sql). It flags: RLS off, `using(true)` policies, policies trusting `user_metadata`, views that skip RLS, SECURITY DEFINER functions open to anon, secret-looking columns.
If the Supabase MCP is available, also run `get_advisors` with type `security` and merge results. The advisor misses permissive `using(true)` policies, so the audit query is still needed.

## Step 3: Probe like a stranger (read-only)

```bash
node scripts/probe.mjs --url <SUPABASE_URL> --key <anon-or-publishable-key> --tables t1,t2,t3
```
`OPEN` = anyone can read rows. It also flags emails, phones and API keys inside the leaked rows. `ERROR` means the test did not run; never report it as safe.
Behind a corporate proxy, prefix with `NODE_USE_ENV_PROXY=1`.

## Step 4: Scan for leaked keys in code

```bash
node scripts/scan_secrets.mjs <project root>
```
Flags service_role keys, `sb_secret_`, OpenAI/Anthropic/Stripe/AWS/GitHub keys in client code and in `VITE_`/`NEXT_PUBLIC_`-style env vars.

## Step 5: Report

Show one table: issue, severity, object, what a stranger can do, proposed fix. Lead with what's critical in plain words ("Anyone can read all 3 rows of `profiles`, including emails and phone numbers").

## Step 6: Write the fix

Use [references/fix-patterns.md](references/fix-patterns.md). For each table, decide the pattern from its columns and how the frontend uses it (grep `.from('<t>')`). If ownership is unclear, use pattern E and ask.
Write ONE migration: `supabase/migrations/<YYYYMMDDHHMMSS>_leak_fixer.sql`, with a comment per fix saying what it closes. For leaked keys, list the exact rotation steps; rotation cannot be done by this skill.

Ask the user before applying. Apply with MCP `apply_migration` (to a branch if they have one) or `supabase db push`.

## Step 7: Prove it

Re-run Step 2 and Step 3. Show before/after:

| Table | Before | After |
|---|---|---|
| profiles | OPEN, 3 rows, PII | ok |

Then smoke-test the app as a signed-in user (the owner can still read their own rows). If a page breaks, a policy is missing: add it, don't loosen to `using(true)`.

End with: what was fixed, which keys must be rotated by hand, and anything still open.
