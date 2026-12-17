-- Restores leaky-demo's deliberate holes (for re-recording the demo). DEMO ONLY.
drop policy if exists "profiles: owner can read" on public.profiles;
drop policy if exists "profiles: owner can update" on public.profiles;
alter table public.profiles disable row level security;
drop policy if exists "orders: owner can read" on public.orders;
drop policy if exists "orders: owner can insert" on public.orders;
drop policy if exists "allow all" on public.orders;
create policy "allow all" on public.orders for all to anon, authenticated using (true) with check (true);
alter table public.app_config disable row level security;
grant select, insert, update, delete on public.app_config to anon, authenticated;
