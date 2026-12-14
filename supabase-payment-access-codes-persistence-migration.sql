-- مهاجرت نگهداری دائمی کدهای پرداخت و حذف تکی
-- این فایل را پس از migration قبلی در Supabase SQL Editor اجرا کنید.
alter table public.payment_access_codes add column if not exists code_plain text;

-- حذف کد باید رسید پرداخت قبلی را حفظ کند؛ فقط پیوند کد حذف‌شده NULL می‌شود.
alter table public.payment_submissions drop constraint if exists payment_submissions_access_code_id_fkey;
alter table public.payment_submissions
 add constraint payment_submissions_access_code_id_fkey
 foreign key (access_code_id) references public.payment_access_codes(id) on delete set null;

-- برای تغییر ساختار خروجی توابع، نسخه‌های قبلی حذف و دوباره ساخته می‌شوند.
drop function if exists public.generate_payment_access_codes(integer);
drop function if exists public.admin_list_payment_access_codes();

create function public.generate_payment_access_codes(p_count integer default 100)
returns table(id uuid, code text, code_hint text, is_used boolean, created_at timestamptz)
language plpgsql security definer
set search_path=public, extensions
as $$
declare v_code text; v_hash text; v_id uuid; i integer;
begin
 if not public.is_etekaf_admin() then raise exception 'admin access required'; end if;
 if p_count is null or p_count<1 or p_count>100 then raise exception 'count must be between 1 and 100'; end if;
 for i in 1..p_count loop
  loop
   v_code:=upper(encode(gen_random_bytes(8),'hex'));
   v_hash:=encode(digest(convert_to(v_code,'UTF8'),'sha256'),'hex');
   exit when not exists(select 1 from public.payment_access_codes c where c.code_hash=v_hash);
  end loop;
  insert into public.payment_access_codes(code_hash,code_hint,code_plain,created_by)
  values(v_hash,right(v_code,4),v_code,auth.uid())
  returning payment_access_codes.id,payment_access_codes.code_hint,payment_access_codes.is_used,payment_access_codes.created_at
  into v_id,code_hint,is_used,created_at;
  id:=v_id;code:=v_code;return next;
 end loop;
end;
$$;

create function public.admin_list_payment_access_codes()
returns table(id uuid,code text,code_hint text,is_used boolean,created_at timestamptz,used_at timestamptz)
language plpgsql stable security definer
set search_path=public, extensions
as $$
begin
 if not public.is_etekaf_admin() then raise exception 'admin access required'; end if;
 return query
 select c.id,c.code_plain,c.code_hint,c.is_used,c.created_at,c.used_at
 from public.payment_access_codes c
 order by c.created_at desc;
end;
$$;

create or replace function public.admin_delete_payment_access_code(p_id uuid)
returns boolean
language plpgsql security definer
set search_path=public, extensions
as $$
begin
 if not public.is_etekaf_admin() then raise exception 'admin access required'; end if;
 delete from public.payment_access_codes where id=p_id;
 return found;
end;
$$;

revoke all on function public.generate_payment_access_codes(integer) from public;
revoke all on function public.admin_list_payment_access_codes() from public;
revoke all on function public.admin_delete_payment_access_code(uuid) from public;
grant execute on function public.generate_payment_access_codes(integer) to authenticated;
grant execute on function public.admin_list_payment_access_codes() to authenticated;
grant execute on function public.admin_delete_payment_access_code(uuid) to authenticated;
