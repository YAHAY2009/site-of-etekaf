-- کدهای یک‌بارمصرف پرداخت؛ اجرای مجدد این فایل امن است.
-- pgcrypto ممکن است در public یا extensions نصب شده باشد؛ هر دو در search_path هستند.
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

alter table public.payment_submissions add column if not exists access_code_id uuid references public.payment_access_codes(id);
alter table public.payment_submissions add column if not exists tracking_code text;
-- مبلغ جدید فرم ۱٬۲۰۰٬۰۰۰ تومان است؛ رکوردهای قدیمی ۲٬۰۰۰٬۰۰۰ تومانی نیز معتبر باقی می‌مانند.
alter table public.payment_submissions alter column amount_toman set default 1200000;
alter table public.payment_submissions drop constraint if exists payment_submissions_amount_toman_check;
alter table public.payment_submissions add constraint payment_submissions_amount_toman_check check (amount_toman in (1200000,2000000));
create unique index if not exists payment_submissions_access_code_uidx on public.payment_submissions(access_code_id) where access_code_id is not null;
create unique index if not exists payment_submissions_tracking_code_uidx on public.payment_submissions(tracking_code) where tracking_code is not null;

-- بستن مسیر درج مستقیم؛ درج فقط از RPC اتمیک انجام می‌شود.
drop policy if exists "public can submit payment receipt" on public.payment_submissions;
revoke insert on public.payment_submissions from anon, authenticated;

create or replace function public.verify_payment_access_code(p_code text)
returns boolean language sql stable security definer
set search_path=public, extensions
as $$
 select exists(
  select 1 from public.payment_access_codes
  where code_hash=encode(digest(convert_to(upper(regexp_replace(coalesce(p_code,''),'[^A-Za-z0-9]','','g')),'UTF8'),'sha256'),'hex')
    and is_used=false
 );
$$;

-- مصرف کد و ثبت رسید در یک تراکنش انجام می‌شود؛ در صورت شکست درج، کد هم مصرف نمی‌شود.
create or replace function public.submit_payment_with_access_code(
 p_code text,p_payer_name text,p_guardian_phone text,p_receipt_path text,p_tracking_code text
) returns boolean
language plpgsql security definer
set search_path=public, extensions
as $$
declare v_id uuid; v_hash text;
begin
 if char_length(coalesce(p_payer_name,'')) not between 2 and 70 then raise exception 'invalid payer name'; end if;
 if coalesce(p_guardian_phone,'') !~ '^09[0-9]{9}$' then raise exception 'invalid guardian phone'; end if;
 if coalesce(p_receipt_path,'') !~ '^[0-9a-fA-F-]{36}/receipt\.(jpg|png|webp)$' then raise exception 'invalid receipt path'; end if;
 if coalesce(p_tracking_code,'') !~ '^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$' then raise exception 'invalid tracking code'; end if;
 v_hash:=encode(digest(convert_to(upper(regexp_replace(coalesce(p_code,''),'[^A-Za-z0-9]','','g')),'UTF8'),'sha256'),'hex');
 update public.payment_access_codes set is_used=true,used_at=now()
 where code_hash=v_hash and is_used=false returning id into v_id;
 if v_id is null then raise exception 'invalid or already used access code'; end if;
 insert into public.payment_submissions(payer_name,guardian_phone,receipt_path,tracking_code,amount_toman,status,access_code_id)
 values(trim(p_payer_name),p_guardian_phone,p_receipt_path,p_tracking_code,1200000,'pending',v_id);
 return true;
end;
$$;

create or replace function public.generate_payment_access_codes(p_count integer default 100)
returns table(code text)
language plpgsql security definer
set search_path=public, extensions
as $$
declare v_code text; v_hash text; i integer;
begin
 if not public.is_etekaf_admin() then raise exception 'admin access required'; end if;
 if p_count is null or p_count<1 or p_count>100 then raise exception 'count must be between 1 and 100'; end if;
 for i in 1..p_count loop
  loop
   v_code:=upper(encode(gen_random_bytes(8),'hex'));
   v_hash:=encode(digest(convert_to(v_code,'UTF8'),'sha256'),'hex');
   exit when not exists(select 1 from public.payment_access_codes c where c.code_hash=v_hash);
  end loop;
  insert into public.payment_access_codes(code_hash,code_hint,created_by) values(v_hash,right(v_code,4),auth.uid());
  code:=v_code;return next;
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

-- اگر نسخه قبلی تابع مصرف جداگانه نصب شده باشد، آن را از دسترس عمومی خارج کن.
do $$
begin
 if to_regprocedure('public.consume_payment_access_code(text)') is not null then
  execute 'revoke all on function public.consume_payment_access_code(text) from public, anon, authenticated';
 end if;
end;
$$;

revoke all on function public.verify_payment_access_code(text) from public;
revoke all on function public.submit_payment_with_access_code(text,text,text,text,text) from public;
revoke all on function public.generate_payment_access_codes(integer) from public;
revoke all on function public.admin_list_payment_access_codes() from public;
grant execute on function public.verify_payment_access_code(text) to anon,authenticated;
grant execute on function public.submit_payment_with_access_code(text,text,text,text,text) to anon,authenticated;
grant execute on function public.generate_payment_access_codes(integer) to authenticated;
grant execute on function public.admin_list_payment_access_codes() to authenticated;
