-- کدهای یک‌بارمصرف برای بازکردن بخش پرداخت اعتکاف
-- این فایل را مالک پروژه در Supabase SQL Editor اجرا کند.
create extension if not exists pgcrypto;

create table if not exists public.payment_access_codes (
  id uuid primary key default gen_random_uuid(),
  code_hash text not null unique,
  code_hint text not null,
  is_used boolean not null default false,
  created_at timestamptz not null default now(),
  used_at timestamptz,
  created_by uuid references auth.users(id)
);
alter table public.payment_access_codes enable row level security;
revoke all on public.payment_access_codes from anon, authenticated;
grant usage on schema public to anon, authenticated;

alter table public.payment_submissions
  add column if not exists access_code_id uuid references public.payment_access_codes(id);
create unique index if not exists payment_submissions_access_code_uidx
  on public.payment_submissions(access_code_id)
  where access_code_id is not null;

drop policy if exists "public can submit payment receipt" on public.payment_submissions;
create policy "public can submit payment receipt"
on public.payment_submissions for insert to anon, authenticated
with check (
  status='pending'
  and amount_toman=2000000
  and char_length(payer_name) between 2 and 70
  and guardian_phone ~ '^09[0-9]{9}$'
  and receipt_path ~ '^[0-9a-fA-F-]{36}/receipt\\.(jpg|png|webp)$'
  and access_code_id is not null
  and exists (
    select 1 from public.payment_access_codes c
    where c.id=access_code_id and c.is_used=true
  )
);

create or replace function public.verify_payment_access_code(p_code text)
returns boolean
language sql stable security definer
set search_path=public, extensions
as $$
  select exists (
    select 1 from public.payment_access_codes
    where code_hash=encode(digest(upper(regexp_replace(coalesce(p_code,''),'[^A-Za-z0-9]','','g')),'sha256'::text),'hex')
      and is_used=false
  );
$$;

create or replace function public.consume_payment_access_code(p_code text)
returns uuid
language plpgsql security definer
set search_path=public, extensions
as $$
declare v_id uuid;
begin
  update public.payment_access_codes
  set is_used=true, used_at=now()
  where code_hash=encode(digest(upper(regexp_replace(coalesce(p_code,''),'[^A-Za-z0-9]','','g')),'sha256'::text),'hex')
    and is_used=false
  returning id into v_id;
  return v_id;
end;
$$;

create or replace function public.generate_payment_access_codes(p_count integer default 100)
returns table(code text)
language plpgsql security definer
set search_path=public, extensions
as $$
declare v_code text; v_hash text; i integer;
begin
  if not public.is_etekaf_admin() then
    raise exception 'admin access required';
  end if;
  if p_count is null or p_count < 1 or p_count > 100 then
    raise exception 'count must be between 1 and 100';
  end if;
  for i in 1..p_count loop
    loop
      v_code := upper(encode(gen_random_bytes(8),'hex'));
      v_hash := encode(digest(v_code,'sha256'::text),'hex');
      exit when not exists(select 1 from public.payment_access_codes where code_hash=v_hash);
    end loop;
    insert into public.payment_access_codes(code_hash,code_hint,created_by)
    values(v_hash,right(v_code,4),auth.uid());
    code := v_code;
    return next;
  end loop;
end;
$$;

create or replace function public.admin_list_payment_access_codes()
returns table(code_hint text,is_used boolean,created_at timestamptz,used_at timestamptz)
language sql stable security definer
set search_path=public, extensions
as $$
  select c.code_hint,c.is_used,c.created_at,c.used_at
  from public.payment_access_codes c
  where public.is_etekaf_admin()
  order by c.created_at desc;
$$;

revoke all on function public.verify_payment_access_code(text) from public;
revoke all on function public.consume_payment_access_code(text) from public;
revoke all on function public.generate_payment_access_codes(integer) from public;
revoke all on function public.admin_list_payment_access_codes() from public;
grant execute on function public.verify_payment_access_code(text) to anon,authenticated;
grant execute on function public.consume_payment_access_code(text) to anon,authenticated;
grant execute on function public.generate_payment_access_codes(integer) to authenticated;
grant execute on function public.admin_list_payment_access_codes() to authenticated;
