-- supabase-leak-fixer: read-only security audit.
-- Run with the Supabase MCP `execute_sql` tool or `supabase db query` / psql.
-- It changes nothing. Edit the `exposed` list if the project exposes more schemas via the Data API.
with exposed as (select unnest(array['public']) as s)

-- 1. Tables anyone with the anon key can reach because RLS is off
select 'rls_disabled' as issue, 'critical' as severity,
       n.nspname || '.' || c.relname as object, 'RLS is off: anon key can read/write every row' as detail
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r','p') and n.nspname in (select s from exposed) and not c.relrowsecurity
  and (has_table_privilege('anon', c.oid, 'SELECT') or has_table_privilege('authenticated', c.oid, 'SELECT'))

union all
-- 2. RLS is on, but a policy lets everyone through (using(true) / with check(true))
select 'permissive_policy',
       case when p.roles && array['anon','public']::name[] then 'critical' else 'high' end,
       p.schemaname || '.' || p.tablename,
       format('policy "%s" [%s] to %s using(%s) check(%s)', p.policyname, p.cmd,
              array_to_string(p.roles, ','), coalesce(p.qual, '-'), coalesce(p.with_check, '-'))
from pg_policies p
where p.schemaname in (select s from exposed)
  and p.roles && array['anon','public','authenticated']::name[]
  and (trim(coalesce(p.qual, '')) in ('true', '(true)') or trim(coalesce(p.with_check, '')) in ('true', '(true)'))

union all
-- 3. Policies that trust user_metadata (users can edit it themselves)
select 'user_metadata_in_policy', 'high', p.schemaname || '.' || p.tablename,
       format('policy "%s" uses user_metadata, which the user can change', p.policyname)
from pg_policies p
where p.schemaname in (select s from exposed)
  and (coalesce(p.qual, '') || coalesce(p.with_check, '')) ilike '%user_metadata%'

union all
-- 4. Views that run with the owner's rights and skip RLS
select 'view_bypasses_rls', 'high', n.nspname || '.' || c.relname, 'view without security_invoker=true'
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('v','m') and n.nspname in (select s from exposed)
  and not coalesce(c.reloptions::text[] && array['security_invoker=true','security_invoker=on'], false)
  and has_table_privilege('anon', c.oid, 'SELECT')

union all
-- 5. SECURITY DEFINER functions callable by anon through /rpc
select 'definer_function_anon', 'medium', n.nspname || '.' || p.proname, 'SECURITY DEFINER and executable by anon'
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where p.prosecdef and n.nspname in (select s from exposed) and has_function_privilege('anon', p.oid, 'EXECUTE')

union all
-- 6. Columns whose names suggest secrets, in exposed schemas
select 'secret_like_column', 'medium', c.table_schema || '.' || c.table_name, 'column ' || c.column_name
from information_schema.columns c
where c.table_schema in (select s from exposed)
  and c.column_name ~* '(secret|api_?key|access_?token|refresh_?token|password|private_?key|service_?role)'

order by 2, 1, 3;
