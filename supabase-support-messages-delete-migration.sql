-- اجازه حذف پیام‌های پشتیبانی فقط برای مدیران مجاز
drop policy if exists "support admins delete" on public.support_messages;
create policy "support admins delete"
on public.support_messages
for delete
to authenticated
using (exists(select 1 from public.admins a where a.user_id=auth.uid()));

grant delete on public.support_messages to authenticated;
