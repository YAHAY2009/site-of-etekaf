-- دسترسی حذف امن از پنل مدیر اعتکاف
-- این فایل را یک‌بار در Supabase SQL Editor اجرا کنید.

grant delete on public.registrations to authenticated;
grant delete on public.payment_submissions to authenticated;

drop policy if exists "admins can delete registrations" on public.registrations;
create policy "admins can delete registrations"
on public.registrations for delete to authenticated
using (public.is_etekaf_admin());

drop policy if exists "admins can delete payment submissions" on public.payment_submissions;
create policy "admins can delete payment submissions"
on public.payment_submissions for delete to authenticated
using (public.is_etekaf_admin());

drop policy if exists "admins can delete payment receipts" on storage.objects;
create policy "admins can delete payment receipts"
on storage.objects for delete to authenticated
using (bucket_id = 'payment-receipts' and public.is_etekaf_admin());
