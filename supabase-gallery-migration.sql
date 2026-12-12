-- گالری عمومی سایت؛ فقط مدیران مجاز امکان بارگذاری و حذف دارند.
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values ('site-gallery','site-gallery',true,8388608,array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public=true,file_size_limit=8388608,allowed_mime_types=array['image/jpeg','image/png','image/webp'];

drop policy if exists "public can view site gallery" on storage.objects;
create policy "public can view site gallery" on storage.objects for select to anon, authenticated using (bucket_id='site-gallery');

drop policy if exists "admins can upload site gallery" on storage.objects;
create policy "admins can upload site gallery" on storage.objects for insert to authenticated with check (bucket_id='site-gallery' and public.is_etekaf_admin());

drop policy if exists "admins can delete site gallery" on storage.objects;
create policy "admins can delete site gallery" on storage.objects for delete to authenticated using (bucket_id='site-gallery' and public.is_etekaf_admin());
