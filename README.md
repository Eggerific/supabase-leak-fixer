# supabase-leak-fixer

**Find the data leaks in your AI-built Supabase app, fix them, and prove they're fixed.** A free Claude Code skill.

[![supabase-leak-fixer: 3 of 4 tables readable by anyone, before the fix](media/hero.png)](media/promo.mp4)

▶ [Watch the 30-second before/after](media/promo.mp4)

Apps built with Lovable, Bolt, Cursor, v0 or Claude Code often ship with tables anyone can read using the public key in the page source. Supabase's built-in security advisor catches RLS that's switched off, but not RLS that's switched on with a policy like `using (true)`. In the demo it flagged 2 of 3 holes. This skill found and fixed all 3.

## What it does

1. **Audits the database** (read-only SQL): RLS off, `using (true)` policies, policies that trust `user_metadata`, views that skip RLS, `SECURITY DEFINER` functions open to anon, secret-looking columns. Merges in Supabase's own advisors when the Supabase MCP is connected.
2. **Reads your tables like a stranger would**, using only your public anon/publishable key, and flags emails, phone numbers and API keys in what leaks.
3. **Scans your code for secret keys** that ship to the browser: `service_role` / `sb_secret_` keys, OpenAI, Anthropic, Stripe, AWS, GitHub keys, and secrets in `VITE_` / `NEXT_PUBLIC_` env vars.
4. **Writes one reviewed migration** (owner-only policies, drops `allow all` rules, locks secret tables) and asks before applying it.
5. **Re-runs the stranger test** and shows a before/after table.

## Install

As a plugin:
```
/plugin marketplace add Eggerific/supabase-leak-fixer
/plugin install supabase-leak-fixer@supabase-leak-fixer
```
Or copy `skills/supabase-leak-fixer/` into `~/.claude/skills/` (all projects) or `.claude/skills/` (one project).

Then, in your project, ask Claude Code: **"check my Supabase app for leaks"**.

Needs Node 18+. Works best with the [Supabase MCP server](https://supabase.com/docs/guides/getting-started/mcp) connected; without it, it uses your migrations and a SQL connection.

## Run the scripts by hand

```bash
node skills/supabase-leak-fixer/scripts/probe.mjs --url https://<ref>.supabase.co --key <anon-or-publishable-key> --tables profiles,orders
node skills/supabase-leak-fixer/scripts/scan_secrets.mjs ./my-app
```

## Safety

- **Only test projects you own.** Probing someone else's database is unauthorized access, even read-only.
- The probe refuses `service_role` / secret keys and only sends `GET` requests.
- Nothing touches your database without your yes. Fixes add RLS and policies; they never drop tables or data.
- If a key was exposed, the fix is not complete until you **rotate** it. The skill tells you which ones.
- This is a helper, not a guarantee or a pentest. Review the migration before you apply it.

## Try it on the demo

[`examples/leaky-demo`](examples/leaky-demo) has a deliberately leaky app (all fake data and keys) and the SQL to recreate its holes on a throwaway Supabase project.

## Want a second pair of eyes?

<!-- STRIPE_LINK: TEST-mode link below. Swap for the live Payment Link before the repo goes public. -->
I'll review your skill's findings and fix migration and reply within 48 hours: **$19**, [book a review](https://buy.stripe.com/test_00w8wRctr3N04gbeYb4Ja00).

MIT licensed. Issues and PRs welcome.
