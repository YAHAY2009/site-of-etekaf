-- ذخیره مستقل سه بخش ثبت‌نام در یک پرونده مشترک
-- این فایل را یک‌بار در Supabase > SQL Editor اجرا کنید.
create table if not exists public.registration_records (
  id uuid primary key default gen_random_uuid(),
  access_token uuid not null,
  student_name text not null,
  grade text not null,
  school text not null,
  section1_data jsonb not null default '{}'::jsonb,
  section2_data jsonb not null default '{}'::jsonb,
  section3_data jsonb not null default '{}'::jsonb,
  section1_saved_at timestamptz,
  section2_saved_at timestamptz,
  section3_saved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.registration_records enable row level security;
revoke all on public.registration_records from anon, authenticated;
grant select, delete on public.registration_records to authenticated;

drop policy if exists "admins can read registration records" on public.registration_records;
create policy "admins can read registration records"
on public.registration_records for select to authenticated
using (public.is_etekaf_admin());

drop policy if exists "admins can delete registration records" on public.registration_records;
create policy "admins can delete registration records"
on public.registration_records for delete to authenticated
using (public.is_etekaf_admin());

create or replace function public.create_registration_record(p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id uuid := gen_random_uuid();
  v_token uuid := gen_random_uuid();
  v_name text := btrim(coalesce(p_payload->>'studentFullName',''));
  v_grade text := btrim(coalesce(p_payload->>'studentGrade',''));
  v_school text := coalesce(nullif(btrim(p_payload->>'studentSchoolCustom'),''), nullif(btrim(p_payload->>'studentSchool'),''), '');
begin
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' then
    raise exception 'اطلاعات بخش اول معتبر نیست';
  end if;
  if char_length(v_name) < 2 or char_length(v_name) > 100 then
    raise exception 'نام و نام خانوادگی دانش‌آموز را کامل وارد کنید';
  end if;
  if v_grade not in ('هفتم','هشتم','نهم','دهم') then
    raise exception 'پایه تحصیلی را انتخاب کنید';
  end if;
  if char_length(v_school) < 2 or char_length(v_school) > 120 then
    raise exception 'نام مدرسه را انتخاب یا وارد کنید';
  end if;
  if octet_length(p_payload::text) > 20000 then
    raise exception 'حجم اطلاعات بخش اول بیش از حد مجاز است';
  end if;
  insert into public.registration_records
    (id, access_token, student_name, grade, school, section1_data, section1_saved_at)
  values
    (v_id, v_token, v_name, v_grade, v_school, p_payload, now());
  return jsonb_build_object('id',v_id,'token',v_token);
end;
$$;

create or replace function public.save_registration_section(
  p_id uuid,
  p_token uuid,
  p_section integer,
  p_payload jsonb
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_rows integer;
begin
  if p_section is null or p_section not between 1 and 3 then
    raise exception 'شماره بخش ثبت‌نام معتبر نیست';
  end if;
  if p_payload is null or jsonb_typeof(p_payload) <> 'object' or octet_length(p_payload::text) > 20000 then
    raise exception 'اطلاعات ارسالی معتبر نیست یا حجم آن زیاد است';
  end if;
  if p_section = 1 then
    update public.registration_records
       set section1_data = p_payload,
           student_name = btrim(coalesce(p_payload->>'studentFullName', student_name)),
           grade = coalesce(nullif(btrim(p_payload->>'studentGrade'),''), grade),
           school = coalesce(nullif(btrim(p_payload->>'studentSchoolCustom'),''), nullif(btrim(p_payload->>'studentSchool'),''), school),
           section1_saved_at = now(), updated_at = now()
     where id = p_id and access_token = p_token;
  elsif p_section = 2 then
    update public.registration_records
       set section2_data = p_payload, section2_saved_at = now(), updated_at = now()
     where id = p_id and access_token = p_token;
  else
    update public.registration_records
       set section3_data = p_payload, section3_saved_at = now(), updated_at = now()
     where id = p_id and access_token = p_token;
  end if;
  get diagnostics v_rows = row_count;
  if v_rows = 0 then
    raise exception 'پرونده پیدا نشد یا کلید ادامه ثبت‌نام معتبر نیست؛ ابتدا بخش اول را ذخیره کنید';
  end if;
  return true;
end;
$$;

revoke all on function public.create_registration_record(jsonb) from public;
revoke all on function public.save_registration_section(uuid,uuid,integer,jsonb) from public;
grant execute on function public.create_registration_record(jsonb) to anon, authenticated;
grant execute on function public.save_registration_section(uuid,uuid,integer,jsonb) to anon, authenticated;
