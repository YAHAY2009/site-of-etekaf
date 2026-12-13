-- تنظیم کامل و قابل اجرای مجدد بخش خادمان اعتکاف
create table if not exists public.servants (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  role text not null,
  bio text not null default '',
  photo_path text not null,
  sort_order integer not null default 0,
  created_at timestamptz not null default now()
);

alter table public.servants add column if not exists name text;
alter table public.servants add column if not exists role text;
alter table public.servants add column if not exists bio text not null default '';
alter table public.servants add column if not exists photo_path text;
alter table public.servants add column if not exists sort_order integer not null default 0;
alter table public.servants add column if not exists created_at timestamptz not null default now();

alter table public.servants enable row level security;
grant usage on schema public to anon, authenticated;
grant select on public.servants to anon, authenticated;
grant insert, update, delete on public.servants to authenticated;

-- تابع تشخیص مدیر بر اساس جدول مدیران موجود در پروژه
create or replace function public.is_etekaf_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.admins where user_id = auth.uid()
  );
$$;

revoke all on function public.is_etekaf_admin() from public;
grant execute on function public.is_etekaf_admin() to authenticated;

drop policy if exists "public can view servants" on public.servants;
create policy "public can view servants"
on public.servants for select to anon, authenticated
using (true);

drop policy if exists "admins can insert servants" on public.servants;
create policy "admins can insert servants"
on public.servants for insert to authenticated
with check (public.is_etekaf_admin());

drop policy if exists "admins can update servants" on public.servants;
create policy "admins can update servants"
on public.servants for update to authenticated
using (public.is_etekaf_admin())
with check (public.is_etekaf_admin());

drop policy if exists "admins can delete servants" on public.servants;
create policy "admins can delete servants"
on public.servants for delete to authenticated
using (public.is_etekaf_admin());

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'servant-photos',
  'servant-photos',
  true,
  5242880,
  array['image/jpeg','image/png','image/webp']
)
on conflict (id) do update
set public = true,
    file_size_limit = 5242880,
    allowed_mime_types = array['image/jpeg','image/png','image/webp'];

drop policy if exists "public can view servant photos" on storage.objects;
create policy "public can view servant photos"
on storage.objects for select to anon, authenticated
using (bucket_id = 'servant-photos');

drop policy if exists "admins can upload servant photos" on storage.objects;
create policy "admins can upload servant photos"
on storage.objects for insert to authenticated
with check (bucket_id = 'servant-photos' and public.is_etekaf_admin());

drop policy if exists "admins can delete servant photos" on storage.objects;
create policy "admins can delete servant photos"
on storage.objects for delete to authenticated
using (bucket_id = 'servant-photos' and public.is_etekaf_admin());
