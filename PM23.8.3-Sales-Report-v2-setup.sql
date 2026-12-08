begin;
create or replace function business_private.validate_public_policy(p_policy jsonb,p_allow_sensitive boolean)
returns jsonb language plpgsql immutable set search_path=''
as $function$
declare
 allowed_fields constant text[]:=array['name','id','location','available','unitCost','landingCost','minSellPrice','supportUSD','supportRM','afterSupport','msdp','msrp'];
 sensitive_fields constant text[]:=array['unitCost','landingCost','minSellPrice','supportUSD','supportRM','afterSupport'];
begin
 if p_policy is null or jsonb_typeof(p_policy)<>'object' or octet_length(p_policy::text)>8192
    or not (p_policy ?& array['pages','fields','features'])
    or (select count(*) from jsonb_object_keys(p_policy))<>3 then
  raise exception using errcode='22023',message='BUSINESS_INVALID_PUBLIC_POLICY';
 end if;
 if jsonb_typeof(p_policy->'pages')<>'object' or not (p_policy->'pages' ?& array['inventory','calculator'])
    or (select count(*) from jsonb_object_keys(p_policy->'pages')) not between 2 and 3 or exists(select 1 from jsonb_object_keys(p_policy->'pages') k where k not in ('inventory','calculator','sales'))
    or exists(select 1 from jsonb_each(p_policy->'pages') e where jsonb_typeof(e.value)<>'boolean') then
  raise exception using errcode='22023',message='BUSINESS_INVALID_PUBLIC_PAGES';
 end if;
 if jsonb_typeof(p_policy->'features')<>'object' or not (p_policy->'features' ?& array['search','filter','sort','publicExport'])
    or (select count(*) from jsonb_object_keys(p_policy->'features'))<>4
    or exists(select 1 from jsonb_each(p_policy->'features') e where jsonb_typeof(e.value)<>'boolean') then
  raise exception using errcode='22023',message='BUSINESS_INVALID_PUBLIC_FEATURES';
 end if;
 if jsonb_typeof(p_policy->'fields')<>'array' then
  raise exception using errcode='22023',message='BUSINESS_INVALID_PUBLIC_FIELDS';
 end if;
 if jsonb_array_length(p_policy->'fields') not between 1 and 12
    or exists(select 1 from jsonb_array_elements(p_policy->'fields') e where jsonb_typeof(e.value)<>'string' or not ((e.value #>> '{}')=any(allowed_fields)))
    or (select count(*) from jsonb_array_elements(p_policy->'fields'))<>(select count(distinct e.value) from jsonb_array_elements(p_policy->'fields') e) then
  raise exception using errcode='22023',message='BUSINESS_INVALID_PUBLIC_FIELDS';
 end if;
 if exists(select 1 from jsonb_array_elements_text(p_policy->'fields') f(value) where f.value=any(sensitive_fields))
    and p_allow_sensitive is distinct from true then
  raise exception using errcode='42501',message='BUSINESS_SENSITIVE_PUBLICATION_REQUIRES_CONFIRMATION';
 end if;
 return p_policy;
end
$function$;
revoke all on function business_private.validate_public_policy(jsonb,boolean) from public,anon,authenticated,service_role;

-- PM23.7.3: explicitly authorized, read-only Sales report. No role/Auth changes.
create table if not exists business_private.shared_sales_report(
 singleton boolean primary key default true check(singleton),revision bigint not null default 0,
 published_at timestamptz,published_by uuid,report jsonb
);
alter table business_private.shared_sales_report enable row level security;
revoke all on business_private.shared_sales_report from public,anon,authenticated,service_role;
insert into business_private.shared_sales_report(singleton) values(true) on conflict(singleton) do nothing;

create or replace function public.master_get_sales_report()
returns jsonb language plpgsql stable security definer set search_path='' as $$
begin
 perform public.business_assert_session_active();
 if public.business_is_master() is not true then raise exception 'BUSINESS_MASTER_REQUIRED' using errcode='42501';end if;
 return (select jsonb_build_object('version',1,'revision',revision,'publishedAt',published_at,'report',report) from business_private.shared_sales_report where singleton);
end $$;

create or replace function public.master_publish_sales_report(p_report jsonb,p_expected_revision bigint)
returns jsonb language plpgsql security definer set search_path='' set lock_timeout='5s' set statement_timeout='15s' as $$
declare current_revision bigint; e jsonb; k text;
begin
 perform public.business_assert_session_active();
 if public.business_is_master() is not true then raise exception 'BUSINESS_MASTER_REQUIRED' using errcode='42501';end if;
 if jsonb_typeof(p_report) is distinct from 'object' or pg_column_size(p_report)>2000000
  or not(p_report ?& array['asOf','months','agents','dealers','target','workingDays'])
  or not(((select count(*) from jsonb_object_keys(p_report))=6 and not(p_report ? 'agentDetails' or p_report ? 'dealerAnalysis'))
    or ((select count(*) from jsonb_object_keys(p_report))=8 and p_report ?& array['agentDetails','dealerAnalysis'])) then raise exception 'BUSINESS_INVALID_SALES_REPORT' using errcode='22023';end if;
 if jsonb_typeof(p_report->'asOf') is distinct from 'string' or p_report->>'asOf' !~ '^\d{4}-\d\d-\d\dT' or length(p_report->>'asOf')>40 then raise exception 'BUSINESS_INVALID_SALES_DATE' using errcode='22023';end if;
 if jsonb_typeof(p_report->'target') is distinct from 'number' or (p_report->>'target')::numeric not between 0 and 1000000000000
  or jsonb_typeof(p_report->'workingDays') is distinct from 'number' or (p_report->>'workingDays')::numeric not between 0 and 366 or (p_report->>'workingDays')::numeric<>trunc((p_report->>'workingDays')::numeric) then raise exception 'BUSINESS_INVALID_SALES_TARGET' using errcode='22023';end if;
 foreach k in array array['months','agents','dealers'] loop
  if jsonb_typeof(p_report->k) is distinct from 'array' or jsonb_array_length(p_report->k)>5000 then raise exception 'BUSINESS_INVALID_SALES_GROUP' using errcode='22023';end if;
  for e in select * from jsonb_array_elements(p_report->k) loop
   if jsonb_typeof(e) is distinct from 'object' or jsonb_typeof(e->'name') is distinct from 'string' or length(e->>'name') not between 1 and 300
    or jsonb_typeof(e->'revenue') is distinct from 'number' or abs((e->>'revenue')::numeric)>1000000000000
    or (select count(*) from jsonb_object_keys(e))<>2 then raise exception 'BUSINESS_INVALID_SALES_ROW' using errcode='22023';end if;
  end loop;
 end loop;
 if p_report ? 'agentDetails' then
  if jsonb_typeof(p_report->'agentDetails') is distinct from 'array' or jsonb_array_length(p_report->'agentDetails')>5000 then raise exception 'BUSINESS_INVALID_SALES_AGENTS' using errcode='22023';end if;
  for e in select * from jsonb_array_elements(p_report->'agentDetails') loop
   if jsonb_typeof(e) is distinct from 'object' or jsonb_typeof(e->'code') is distinct from 'string' or length(e->>'code') not between 1 and 300
    or jsonb_typeof(e->'name') is distinct from 'string' or length(e->>'name') not between 1 and 300
    or jsonb_typeof(e->'revenue') is distinct from 'number' or abs((e->>'revenue')::numeric)>1000000000000
    or jsonb_typeof(e->'target') is distinct from 'number' or (e->>'target')::numeric not between 0 and 1000000000000
    or jsonb_typeof(e->'hitRate') is distinct from 'number' or abs((e->>'hitRate')::numeric)>1000000000000
    or jsonb_typeof(e->'balanceToGo') is distinct from 'number' or abs((e->>'balanceToGo')::numeric)>1000000000000
    or jsonb_typeof(e->'balancePct') is distinct from 'number' or abs((e->>'balancePct')::numeric)>1000000000000
    or (select count(*) from jsonb_object_keys(e))<>7 then raise exception 'BUSINESS_INVALID_SALES_AGENT' using errcode='22023';end if;
  end loop;
  if jsonb_typeof(p_report->'dealerAnalysis') is distinct from 'array' or jsonb_array_length(p_report->'dealerAnalysis')>5000 then raise exception 'BUSINESS_INVALID_SALES_DEALERS' using errcode='22023';end if;
  for e in select * from jsonb_array_elements(p_report->'dealerAnalysis') loop
   if jsonb_typeof(e) is distinct from 'object' or jsonb_typeof(e->'dealer') is distinct from 'string' or length(e->>'dealer') not between 1 and 300
    or jsonb_typeof(e->'agentCode') is distinct from 'string' or length(e->>'agentCode')>300
    or jsonb_typeof(e->'thisMonth') is distinct from 'number' or abs((e->>'thisMonth')::numeric)>1000000000000
    or jsonb_typeof(e->'lastMonth') is distinct from 'number' or abs((e->>'lastMonth')::numeric)>1000000000000
    or jsonb_typeof(e->'twoMonthsAgo') is distinct from 'number' or abs((e->>'twoMonthsAgo')::numeric)>1000000000000
    or jsonb_typeof(e->'qtd') is distinct from 'number' or abs((e->>'qtd')::numeric)>1000000000000
    or jsonb_typeof(e->'mom') is distinct from 'number' or abs((e->>'mom')::numeric)>1000000000000
    or (select count(*) from jsonb_object_keys(e))<>7 then raise exception 'BUSINESS_INVALID_SALES_DEALER' using errcode='22023';end if;
  end loop;
 end if;
 select revision into current_revision from business_private.shared_sales_report where singleton for update;
 if p_expected_revision is distinct from current_revision then raise exception 'BUSINESS_SALES_REPORT_CONFLICT' using errcode='40001';end if;
 update business_private.shared_sales_report set revision=revision+1,published_at=now(),published_by=auth.uid(),report=p_report where singleton;
 return public.master_get_sales_report();
end $$;

create or replace function public.user_get_sales_report()
returns jsonb language plpgsql stable security definer set search_path='' as $$
declare policy jsonb;
begin
 perform public.business_assert_session_active();
 select coalesce(a.policy,business_private.default_account_policy(c.policy)) into policy
 from business_private.public_catalog c left join business_private.account_access a on a.user_id=auth.uid() where c.singleton;
 if coalesce((policy->'pages'->>'sales')::boolean,false) is not true and public.business_is_master() is not true then raise exception 'BUSINESS_SALES_REPORT_FORBIDDEN' using errcode='42501';end if;
 return (select jsonb_build_object('version',1,'revision',revision,'publishedAt',published_at,'report',report) from business_private.shared_sales_report where singleton);
end $$;
revoke all on function public.master_get_sales_report(),public.master_publish_sales_report(jsonb,bigint),public.user_get_sales_report() from public,anon,authenticated,service_role;
grant execute on function public.master_get_sales_report(),public.master_publish_sales_report(jsonb,bigint),public.user_get_sales_report() to authenticated;
notify pgrst,'reload schema';
commit;
