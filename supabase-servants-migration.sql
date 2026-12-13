-- خادمان اعتکاف: اطلاعات عمومی با مدیریت اختصاصی مدیران مجاز
create table if not exists public.servants (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 2 and 90),
  role text not null check (char_length(role) between 2 and 100),
  bio text not null default '' check (char_length(bio) <= 500),
  photo_path text not null,
  sort_order integer not null default 0,
  created_at timestamptz not null default now()
);

alter table public.servants enable row level security;
grant select on public.servants to anon, authenticated;
grant insert, update, delete on public.servants to authenticated;

drop policy if exists "public can view servants" on public.servants;
create policy "public can view servants"
on public.servants for select to anon, authenticated using (true);

drop policy if exists "admins can insert servants" on public.servants;
create policy "admins can insert servants"
on public.servants for insert to authenticated
with check (public.is_etekaf_admin());

drop policy if exists "admins can update servants" on public.servants;
create policy "admins can update servants"
on public.servants for update to authenticated
using (public.is_etekaf_admin()) with check (public.is_etekaf_admin());

drop policy if exists "admins can delete servants" on public.servants;
create policy "admins can delete servants"
on public.servants for delete to authenticated
using (public.is_etekaf_admin());

insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values ('servant-photos','servant-photos',true,5242880,array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public=true,file_size_limit=5242880,allowed_mime_types=array['image/jpeg','image/png','image/webp'];

drop policy if exists "public can view servant photos" on storage.objects;
create policy "public can view servant photos"
on storage.objects for select to anon, authenticated
using (bucket_id='servant-photos');

drop policy if exists "admins can upload servant photos" on storage.objects;
create policy "admins can upload servant photos"
on storage.objects for insert to authenticated
with check (bucket_id='servant-photos' and public.is_etekaf_admin());

drop policy if exists "admins can delete servant photos" on storage.objects;
create policy "admins can delete servant photos"
on storage.objects for delete to authenticated
using (bucket_id='servant-photos' and public.is_etekaf_admin());
