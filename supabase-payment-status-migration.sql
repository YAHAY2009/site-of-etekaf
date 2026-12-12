-- فعال‌سازی پیگیری عمومی و امن وضعیت رسید پرداخت
-- این فایل را پس از supabase-payment-migration.sql در SQL Editor اجرا کنید.

alter table public.payment_submissions
  add column if not exists tracking_code text;

create unique index if not exists payment_submissions_tracking_code_uidx
  on public.payment_submissions (tracking_code)
  where tracking_code is not null;

create or replace function public.get_payment_status(p_tracking_code text)
returns table(status text, created_at timestamptz)
language sql
stable
security definer
set search_path = public
as $$
  select p.status, p.created_at
  from public.payment_submissions p
  where p.tracking_code = p_tracking_code
  limit 1;
$$;

revoke all on function public.get_payment_status(text) from public;
grant execute on function public.get_payment_status(text) to anon, authenticated;
