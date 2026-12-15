-- پشتیبانی پیامکی/درون‌سایتی: پیام بازدیدکننده + پاسخ مدیر
create table if not exists public.support_messages (
 id uuid primary key default gen_random_uuid(),
 access_code text not null unique,
 sender_name text not null check (char_length(sender_name) between 2 and 70),
 contact text,
 message text not null check (char_length(message) between 3 and 2000),
 reply text,
 status text not null default 'pending' check (status in ('pending','replied')),
 created_at timestamptz not null default now(),
 replied_at timestamptz
);
alter table public.support_messages enable row level security;
drop policy if exists "support admins read" on public.support_messages;
create policy "support admins read" on public.support_messages for select to authenticated
 using (exists(select 1 from public.admins a where a.user_id=auth.uid()));
drop policy if exists "support admins update" on public.support_messages;
create policy "support admins update" on public.support_messages for update to authenticated
 using (exists(select 1 from public.admins a where a.user_id=auth.uid()))
 with check (exists(select 1 from public.admins a where a.user_id=auth.uid()));
revoke all on public.support_messages from anon, authenticated;
grant select,update on public.support_messages to authenticated;
create or replace function public.create_support_message(p_name text,p_contact text,p_message text)
returns text language plpgsql security definer set search_path=public,extensions as $$
declare v_code text;
begin
 if length(trim(coalesce(p_name,'')))<2 or length(trim(coalesce(p_message,'')))<3 then
  raise exception 'نام یا متن پیام معتبر نیست';
 end if;
 if length(p_name)>70 or length(coalesce(p_contact,''))>80 or length(p_message)>2000 then
  raise exception 'طول یکی از فیلدها بیش از حد مجاز است';
 end if;
 v_code:=encode(gen_random_bytes(18),'hex');
 insert into public.support_messages(access_code,sender_name,contact,message)
 values(v_code,trim(p_name),nullif(trim(coalesce(p_contact,'')),''),trim(p_message));
 return v_code;
end; $$;
create or replace function public.get_support_replies(p_access_code text)
returns table(message text,reply text,created_at timestamptz,replied_at timestamptz)
language sql security definer set search_path=public as $$
 select s.message,s.reply,s.created_at,s.replied_at
 from public.support_messages s where s.access_code=p_access_code limit 1;
$$;
revoke all on function public.create_support_message(text,text,text) from public;
revoke all on function public.get_support_replies(text) from public;
grant execute on function public.create_support_message(text,text,text) to anon,authenticated;
grant execute on function public.get_support_replies(text) to anon,authenticated;
