-- کد مشترک پرداخت با سقف ۲۰۰ رسید؛ پس از migrationهای قبلی اجرا شود.
-- اجرای این فایل دوباره، شمارنده را صفر نمی‌کند و مصرف‌های قبلی را حفظ می‌کند.
alter table public.payment_access_codes
 add column if not exists uses_count integer not null default 0,
 add column if not exists max_uses integer not null default 1,
 add column if not exists code_plain text;

update public.payment_access_codes
 set uses_count=1
 where is_used=true and uses_count=0;

-- هر کد می‌تواند به چند رسید متصل شود.
drop index if exists public.payment_submissions_access_code_uidx;

-- کدهای قدیمی یک‌بارمصرف می‌مانند؛ فقط این کد جدید ۲۰۰ بار اعتبار دارد.
insert into public.payment_access_codes(code_hash,code_hint,code_plain,is_used,uses_count,max_uses)
values ('cde2895150e5da9865ff2ce875c3631ed74802f5d71d2eec5e1deee80b563fd6','FBAB',null,false,0,200)
on conflict (code_hash) do update
set code_hint=excluded.code_hint,
    code_plain=null,
    max_uses=200,
    uses_count=least(public.payment_access_codes.uses_count,200),
    is_used=(least(public.payment_access_codes.uses_count,200)>=200),
    used_at=case
      when least(public.payment_access_codes.uses_count,200)>=200
      then coalesce(public.payment_access_codes.used_at,now())
      else null
    end;

create or replace function public.verify_payment_access_code(p_code text)
returns boolean
language sql stable security definer
set search_path=public, extensions
as $$
 select exists(
  select 1 from public.payment_access_codes
  where code_hash=encode(digest(convert_to(upper(regexp_replace(coalesce(p_code,''),'[^A-Za-z0-9]','','g')),'UTF8'),'sha256'),'hex')
    and uses_count < max_uses
    and is_used=false
 );
$$;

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
 update public.payment_access_codes
 set uses_count=uses_count+1,
     is_used=(uses_count+1>=max_uses),
     used_at=case when uses_count+1>=max_uses then now() else used_at end
 where code_hash=v_hash and uses_count<max_uses and is_used=false
 returning id into v_id;
 if v_id is null then raise exception 'invalid or exhausted access code'; end if;
 insert into public.payment_submissions(payer_name,guardian_phone,receipt_path,tracking_code,amount_toman,status,access_code_id)
 values(trim(p_payer_name),p_guardian_phone,p_receipt_path,p_tracking_code,1200000,'pending',v_id);
 return true;
end;
$$;

revoke all on function public.verify_payment_access_code(text) from public;
revoke all on function public.submit_payment_with_access_code(text,text,text,text,text) from public;
grant execute on function public.verify_payment_access_code(text) to anon,authenticated;
grant execute on function public.submit_payment_with_access_code(text,text,text,text,text) to anon,authenticated;
