# Fix patterns

Pick the pattern from what the table is for. Never guess ownership: if no owner column is obvious, use the "lock it, then ask" pattern.
All fixes go into ONE new migration file. Wrap nothing destructive: these patterns only add RLS, add/drop policies and revoke grants. They never drop tables or data.

Use `(select auth.uid())` (wrapped in select) in policies: Supabase evaluates it once per query instead of once per row.

## A. RLS off, table has an owner column (`user_id`, `owner_id`, `profile_id`, `created_by`, or `id` that references `auth.users`)

```sql
alter table public.<t> enable row level security;
create policy "<t>: owner can read"   on public.<t> for select to authenticated using ((select auth.uid()) = <owner_col>);
create policy "<t>: owner can insert" on public.<t> for insert to authenticated with check ((select auth.uid()) = <owner_col>);
create policy "<t>: owner can update" on public.<t> for update to authenticated using ((select auth.uid()) = <owner_col>) with check ((select auth.uid()) = <owner_col>);
create policy "<t>: owner can delete" on public.<t> for delete to authenticated using ((select auth.uid()) = <owner_col>);
```
Only add the write policies the app actually uses (grep the frontend for `.from('<t>').insert/update/delete`).

## B. Intentionally public, read-only data (blog posts, product catalog, leaderboard)

Confirm with the user first. Then:
```sql
alter table public.<t> enable row level security;
create policy "<t>: public read" on public.<t> for select to anon, authenticated using (true);
-- no insert/update/delete policies: writes go through the dashboard, service role or an Edge Function
```
A `using (true)` SELECT policy is fine ONLY for data meant to be public. It is never fine for INSERT/UPDATE/DELETE.

## C. Permissive policy (`using (true)` / `with check (true)`) on private data

```sql
drop policy "<policy name>" on public.<t>;
-- then add pattern A policies
```

## D. Secrets or config in a table (api keys, tokens, `app_config`, `settings`, `secrets`)

The values are already leaked. Locking the table is not enough.
```sql
alter table public.<t> enable row level security;   -- no policies = nobody but service_role
revoke all on public.<t> from anon, authenticated;
```
Then tell the user, in this order:
1. **Rotate every key that was in the table** (Stripe, OpenAI, etc. dashboards). Anyone could have copied them.
2. Move them to Edge Function secrets (`supabase secrets set NAME=value`) or Supabase Vault, and call the third-party API from an Edge Function, not the browser.

## E. Lock it, then ask (ownership unclear)

```sql
alter table public.<t> enable row level security;   -- deny all for anon/authenticated until policies are added
```
Warn: this will make the app stop reading that table until a policy is added. Ask the user who should see the rows.

## F. View that bypasses RLS

```sql
alter view public.<v> set (security_invoker = true);
```

## G. SECURITY DEFINER function callable by anon

```sql
revoke execute on function public.<fn>(<args>) from anon, public;
-- or, if it does not need elevated rights:
alter function public.<fn>(<args>) security invoker;
```

## H. Policy trusts `user_metadata`

Users can write their own `raw_user_meta_data`. Move roles to `app_metadata` (only the server can set it) or a `user_roles` table, and rewrite the policy to read from there.

## Secrets in frontend code

| Found | Fix |
|---|---|
| `service_role` / `sb_secret_` key in client code or a `VITE_`/`NEXT_PUBLIC_` var | Delete it from the client, rotate it in the Supabase dashboard (API Keys), move admin work into an Edge Function. |
| OpenAI/Anthropic/Stripe secret key in client code | Rotate it. Move the call into an Edge Function; keep the key in `supabase secrets`. |
| Secret in a server-only `.env` | Fine, but check `.env` is in `.gitignore` and not committed (`git log --all -- .env`). |
| anon / `sb_publishable_` key in client code | Expected. Safe only when RLS is right, which is what this skill checks. |
