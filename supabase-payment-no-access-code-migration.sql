-- ثبت رسید پرداخت بدون نیاز به کد دسترسی
-- اطلاعات پرداخت و فرم رسید در سایت برای همه باز می‌ماند.
-- دسترسی RPC عمومی است؛ اعتبارسنجی ورودی‌ها و مسیر رسید در سمت سرور انجام می‌شود.

create or replace function public.submit_payment_without_access_code(
 p_payer_name text,
 p_guardian_phone text,
 p_receipt_path text,
 p_tracking_code text
) returns boolean
language plpgsql
security definer
set search_path=public, extensions
as $$
begin
 if char_length(coalesce(p_payer_name,'')) not between 2 and 70 then
   raise exception 'invalid payer name';
 end if;
 if coalesce(p_guardian_phone,'') !~ '^09[0-9]{9}$' then
   raise exception 'invalid guardian phone';
 end if;
 if coalesce(p_receipt_path,'') !~ '^[0-9a-fA-F-]{36}/receipt\\.(jpg|png|webp)$' then
   raise exception 'invalid receipt path';
 end if;
 if coalesce(p_tracking_code,'') !~ '^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$' then
   raise exception 'invalid tracking code';
 end if;

 insert into public.payment_submissions(
   payer_name,guardian_phone,receipt_path,tracking_code,amount_toman,status,access_code_id
 )
 values (
   trim(p_payer_name),p_guardian_phone,p_receipt_path,p_tracking_code,1200000,'pending',null
 );
 return true;
end;
$$;

revoke all on function public.submit_payment_without_access_code(text,text,text,text) from public;
grant execute on function public.submit_payment_without_access_code(text,text,text,text) to anon,authenticated;
