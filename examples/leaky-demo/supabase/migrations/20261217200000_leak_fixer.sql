-- supabase-leak-fixer: generated fix for leaky-demo

-- profiles: RLS was off (anyone could read emails/phones). Pattern A, owner = user_id.
alter table public.profiles enable row level security;
create policy "profiles: owner can read" on public.profiles for select to authenticated using ((select auth.uid()) = user_id);
create policy "profiles: owner can update" on public.profiles for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- orders: policy "allow all" let anon read and write everything. Pattern C then A.
drop policy "allow all" on public.orders;
create policy "orders: owner can read" on public.orders for select to authenticated using ((select auth.uid()) = user_id);
create policy "orders: owner can insert" on public.orders for insert to authenticated with check ((select auth.uid()) = user_id);

-- app_config: API keys readable by anyone. Pattern D. ROTATE these keys; move them to Edge Function secrets.
alter table public.app_config enable row level security;
revoke all on public.app_config from anon, authenticated;
