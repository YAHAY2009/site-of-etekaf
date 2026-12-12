-- اعتکاف دانش‌آموزی مسجد ثامن‌الائمه آبادان
-- این اسکریپت را در Supabase SQL Editor و توسط مالک بزرگسال پروژه اجرا کنید.
create extension if not exists pgcrypto;

create table if not exists public.registrations (
  id uuid primary key default gen_random_uuid(),
  student_name text not null check (char_length(student_name) between 2 and 70),
  grade text not null check (grade in ('هفتم','هشتم','نهم','دهم')),
  school text not null check (char_length(school) between 2 and 100),
  city text not null default 'آبادان' check (char_length(city) between 2 and 60),
  guardian_name text not null check (char_length(guardian_name) between 2 and 70),
  guardian_phone text not null check (guardian_phone ~ '^09[0-9]{9}$'),
  student_phone text check (student_phone is null or student_phone ~ '^09[0-9]{9}$'),
  experience text check (experience is null or experience in ('اولین بار','یک بار','بیش از یک بار')),
  notes text check (notes is null or char_length(notes) <= 500),
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.registrations enable row level security;
alter table public.admins enable row level security;

-- سطح دسترسی SQL؛ سیاست‌های RLS پایین‌تر مشخص می‌کنند هر کاربر چه ردیفی را می‌بیند.
grant usage on schema public to anon, authenticated;
grant insert on public.registrations to anon, authenticated;
grant select, update on public.registrations to authenticated;
grant select on public.admins to authenticated;

create or replace function public.is_etekaf_admin()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (select 1 from public.admins where user_id = auth.uid());
$$;

revoke all on function public.is_etekaf_admin() from public;
grant execute on function public.is_etekaf_admin() to authenticated;

drop policy if exists "public can submit registration" on public.registrations;
create policy "public can submit registration"
on public.registrations for insert to anon, authenticated
with check (
  status = 'pending'
  and char_length(student_name) between 2 and 70
  and grade in ('هفتم','هشتم','نهم','دهم')
  and guardian_phone ~ '^09[0-9]{9}$'
);

drop policy if exists "admins can read registrations" on public.registrations;
create policy "admins can read registrations"
on public.registrations for select to authenticated
using (public.is_etekaf_admin());

drop policy if exists "admins can update registrations" on public.registrations;
create policy "admins can update registrations"
on public.registrations for update to authenticated
using (public.is_etekaf_admin())
with check (public.is_etekaf_admin());

drop policy if exists "admins can read own admin row" on public.admins;
create policy "admins can read own admin row"
on public.admins for select to authenticated
using (user_id = auth.uid());

-- هیچ سیاست عمومی برای خواندن، ویرایش یا حذف اطلاعات ثبت‌نام وجود ندارد.
-- پس از ساخت حساب مدیر در Authentication > Users، شناسه UUID او را اینجا وارد کنید:
-- insert into public.admins (user_id) values ('UUID-OF-APPROVED-ADMIN');
-- سپس ثبت‌نام عمومی کاربران (Signups) را در Authentication > Settings غیرفعال کنید.
