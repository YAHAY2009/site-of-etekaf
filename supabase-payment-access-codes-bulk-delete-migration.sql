-- افزودن حذف گروهی کدهای دسترسی پرداخت
-- این migration را پس از migrationهای قبلی کد پرداخت در Supabase اجرا کنید.
create or replace function public.admin_delete_payment_access_codes(p_ids uuid[])
returns integer
language plpgsql
security definer
set search_path=public, extensions
as $$
declare v_deleted integer;
begin
 if not public.is_etekaf_admin() then
  raise exception 'admin access required';
 end if;
 if p_ids is null or cardinality(p_ids)=0 then
  return 0;
 end if;
 delete from public.payment_access_codes
 where id = any(p_ids);
 get diagnostics v_deleted = row_count;
 return v_deleted;
end;
$$;

revoke all on function public.admin_delete_payment_access_codes(uuid[]) from public;
grant execute on function public.admin_delete_payment_access_codes(uuid[]) to authenticated;
