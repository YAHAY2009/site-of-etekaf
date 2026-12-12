-- پرداخت اعتکاف دانش‌آموزی؛ توسط مدیر بزرگسال پروژه در Supabase SQL Editor اجرا شود.
create table if not exists public.payment_submissions (
 id uuid primary key default gen_random_uuid(),
 payer_name text not null check (char_length(payer_name) between 2 and 70),
 guardian_phone text not null check (guardian_phone ~ '^09[0-9]{9}$'),
 receipt_path text not null unique,
 amount_toman integer not null default 2000000 check (amount_toman = 2000000),
 status text not null default 'pending' check (status in ('pending','approved','rejected')),
 created_at timestamptz not null default now()
);
alter table public.payment_submissions enable row level security;
grant insert on public.payment_submissions to anon, authenticated;
grant select, update on public.payment_submissions to authenticated;
drop policy if exists "public can submit payment receipt" on public.payment_submissions;
create policy "public can submit payment receipt" on public.payment_submissions for insert to anon, authenticated
 with check (status='pending' and amount_toman=2000000 and char_length(payer_name) between 2 and 70 and guardian_phone ~ '^09[0-9]{9}$' and receipt_path ~ '^[0-9a-fA-F-]{36}/receipt\.(jpg|png|webp)$');
drop policy if exists "admins can read payment submissions" on public.payment_submissions;
create policy "admins can read payment submissions" on public.payment_submissions for select to authenticated using (public.is_etekaf_admin());
drop policy if exists "admins can update payment submissions" on public.payment_submissions;
create policy "admins can update payment submissions" on public.payment_submissions for update to authenticated using (public.is_etekaf_admin()) with check (public.is_etekaf_admin());
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types) values ('payment-receipts','payment-receipts',false,5242880,array['image/jpeg','image/png','image/webp']) on conflict (id) do update set public=false,file_size_limit=5242880,allowed_mime_types=array['image/jpeg','image/png','image/webp'];
drop policy if exists "public can upload payment receipts" on storage.objects;
create policy "public can upload payment receipts" on storage.objects for insert to anon, authenticated with check (bucket_id='payment-receipts' and (storage.foldername(name))[1] is not null);
drop policy if exists "admins can view payment receipts" on storage.objects;
create policy "admins can view payment receipts" on storage.objects for select to authenticated using (bucket_id='payment-receipts' and public.is_etekaf_admin());
