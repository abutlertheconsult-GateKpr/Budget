-- ClearPath secure household setup. Re-run safe; this script never deletes data.
-- Run in Supabase SQL Editor after enabling Google and/or email auth.

create extension if not exists pgcrypto;

create table if not exists public.households (
  id uuid primary key default gen_random_uuid(),
  name text not null default 'Household',
  code_salt text,
  code_hash text,
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now()
);

create table if not exists public.household_members (
  household_id uuid not null references public.households(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner','member')),
  status text not null default 'approved' check (status in ('pending','approved','removed')),
  display_name text,
  joined_at timestamptz not null default now(),
  primary key (household_id,user_id)
);

create table if not exists public.household_devices (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null references public.households(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  name text,
  public_key text,
  status text not null default 'pending' check (status in ('pending','approved','removed')),
  created_at timestamptz not null default now(),
  approved_at timestamptz
);

create table if not exists public.household_wrapped_keys (
  household_id uuid not null references public.households(id) on delete cascade,
  device_id uuid not null references public.household_devices(id) on delete cascade,
  key_version integer not null,
  iv text not null,
  ciphertext text not null,
  created_at timestamptz not null default now(),
  primary key (household_id,device_id,key_version)
);

create table if not exists public.household_invites (
  id uuid primary key default gen_random_uuid(),
  household_id uuid not null references public.households(id) on delete cascade,
  email text,
  token_hash text not null,
  expires_at timestamptz not null,
  redeemed_at timestamptz,
  redeemed_by uuid references auth.users(id) on delete set null,
  failed_attempts integer not null default 0,
  locked boolean not null default false,
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.app_data_records (
  household_id uuid not null references public.households(id) on delete cascade,
  app_id text not null,
  iv text,
  ciphertext text,
  key_version integer not null default 1,
  version bigint not null default 1,
  updated_by uuid references auth.users(id),
  updated_at timestamptz not null default now(),
  primary key (household_id,app_id)
);

create table if not exists public.household_recovery (
  household_id uuid primary key references public.households(id) on delete cascade,
  recovery_key_hash text not null,
  recovery_key_salt text not null,
  iv text,
  ciphertext text,
  created_at timestamptz not null default now()
);

alter table public.households add column if not exists name text not null default 'Household';
alter table public.households add column if not exists code_salt text;
alter table public.households add column if not exists code_hash text;
alter table public.household_devices add column if not exists public_key text;

create or replace function public.is_household_member(p_household_id uuid)
returns boolean language sql stable security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ select auth.uid() is not null and exists (
  select 1 from public.household_members m
  where m.household_id=p_household_id and m.user_id=auth.uid() and m.status='approved'
) $$;

create or replace function public.create_household(p_name text default 'Household', p_code text default null)
returns uuid language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_uid uuid:=auth.uid(); v_id uuid; v_salt text; begin
  if v_uid is null then raise exception 'Sign in is required.'; end if;
  if p_code is null or char_length(trim(p_code)) < 10 then raise exception 'Household code must be at least 10 characters.'; end if;
  v_salt:=encode(gen_random_bytes(16),'hex');
  insert into public.households(name,code_salt,code_hash,created_by)
  values(coalesce(nullif(trim(p_name),''),'Household'),v_salt,encode(digest(v_salt||'|'||lower(regexp_replace(trim(p_code),'\s','','g')),'sha256'),'hex'))
  returning id into v_id;
  insert into public.household_members(household_id,user_id,role,status,display_name)
  values(v_id,v_uid,'owner','approved',coalesce(auth.jwt()->>'email','Owner'));
  return v_id;
end $$;

create or replace function public.create_household_invite(p_household_id uuid,p_email text)
returns text language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_uid uuid:=auth.uid(); v_token text; begin
  if v_uid is null or not exists(select 1 from public.household_members m where m.household_id=p_household_id and m.user_id=v_uid and m.role='owner' and m.status='approved')
  then raise exception 'Only a household owner can create invites.'; end if;
  v_token:=encode(gen_random_bytes(24),'hex');
  insert into public.household_invites(household_id,email,token_hash,expires_at,created_by)
  values(p_household_id,lower(trim(p_email)),encode(digest(v_token,'sha256'),'hex'),now()+interval '24 hours',v_uid);
  return v_token;
end $$;

create or replace function public.consume_household_invite(p_household_id uuid,p_token text,p_code text,p_device_name text,p_public_key text)
returns uuid language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_uid uuid:=auth.uid(); v_hash text; v_invite record; v_device uuid; begin
  if v_uid is null then raise exception 'Sign in is required.'; end if;
  v_hash:=encode(digest(trim(p_token),'sha256'),'hex');
  select i.* into v_invite from public.household_invites i
    where i.household_id=p_household_id and i.token_hash=v_hash and i.redeemed_at is null and i.expires_at>now()
    and (i.email is null or lower(i.email)=lower(auth.jwt()->>'email')) for update;
  if not found then raise exception 'Invite is invalid or expired.'; end if;
  if v_invite.locked then raise exception 'Invite is locked after failed attempts.'; end if;
  if not exists(select 1 from public.households h
    where h.id=p_household_id and h.code_hash=encode(digest(h.code_salt||'|'||lower(regexp_replace(trim(p_code),'\s','','g')),'sha256'),'hex'))
  then
    update public.household_invites set failed_attempts=failed_attempts+1,locked=(failed_attempts+1>=5)
      where id=v_invite.id;
    raise exception 'Household code is incorrect.';
  end if;
  update public.household_invites set failed_attempts=0,redeemed_at=now(),redeemed_by=v_uid where id=v_invite.id;
  insert into public.household_members(household_id,user_id,role,status,display_name)
    values(p_household_id,v_uid,'member','pending',coalesce(auth.jwt()->>'email','Member'))
    on conflict(household_id,user_id) do update set status='pending';
  insert into public.household_devices(household_id,user_id,name,public_key,status)
    values(p_household_id,v_uid,coalesce(p_device_name,'Device'),p_public_key,'pending')
    returning id into v_device;
  return v_device;
end $$;

create or replace function public.approve_household_device(p_device_id uuid)
returns void language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_device record; begin
  select d.* into v_device from public.household_devices d where d.id=p_device_id;
  if not found or not public.is_household_member(v_device.household_id) or not exists(
    select 1 from public.household_members m where m.household_id=v_device.household_id and m.user_id=auth.uid() and m.role='owner')
  then raise exception 'Only a household owner can approve devices.'; end if;
  update public.household_devices set status='approved',approved_at=now() where id=p_device_id;
  update public.household_members set status='approved' where household_id=v_device.household_id and user_id=v_device.user_id;
end $$;

create or replace function public.deny_household_device(p_device_id uuid)
returns void language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ begin
  if not exists(select 1 from public.household_devices d join public.household_members m on m.household_id=d.household_id
    where d.id=p_device_id and m.user_id=auth.uid() and m.role='owner' and m.status='approved')
  then raise exception 'Only a household owner can deny devices.'; end if;
  delete from public.household_devices where id=p_device_id and status='pending';
end $$;

create or replace function public.remove_household_device(p_device_id uuid)
returns void language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_device record; begin
  select d.* into v_device from public.household_devices d where d.id=p_device_id;
  if not found or (v_device.user_id<>auth.uid() and not exists(select 1 from public.household_members m
    where m.household_id=v_device.household_id and m.user_id=auth.uid() and m.role='owner'))
  then raise exception 'Not authorized to remove this device.'; end if;
  update public.household_devices set status='removed' where id=p_device_id;
  delete from public.household_wrapped_keys where device_id=p_device_id;
end $$;

create or replace function public.leave_household(p_household_id uuid)
returns void language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ begin
  if auth.uid() is null then raise exception 'Sign in is required.'; end if;
  if exists(select 1 from public.household_members where household_id=p_household_id and user_id=auth.uid() and role='owner')
  then raise exception 'The owner cannot leave without transferring or deleting the household.'; end if;
  update public.household_devices set status='removed' where household_id=p_household_id and user_id=auth.uid();
  delete from public.household_wrapped_keys where household_id=p_household_id and device_id in
    (select id from public.household_devices where household_id=p_household_id and user_id=auth.uid());
  delete from public.household_members where household_id=p_household_id and user_id=auth.uid();
end $$;

create or replace function public.store_household_recovery(p_household_id uuid,p_salt text,p_hash text,p_iv text default null,p_ciphertext text default null)
returns void language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ begin
  if not exists(select 1 from public.household_members where household_id=p_household_id and user_id=auth.uid() and role='owner')
  then raise exception 'Only the owner can store a recovery key.'; end if;
  insert into public.household_recovery(household_id,recovery_key_salt,recovery_key_hash,iv,ciphertext)
  values(p_household_id,p_salt,p_hash,p_iv,p_ciphertext)
  on conflict(household_id) do update set recovery_key_salt=excluded.recovery_key_salt,recovery_key_hash=excluded.recovery_key_hash,
    iv=excluded.iv,ciphertext=excluded.ciphertext;
end $$;

create or replace function public.get_household_recovery(p_household_id uuid,p_hash text)
returns table(salt text,iv text,ciphertext text) language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ begin
  if auth.uid() is null then raise exception 'Sign in is required.'; end if;
  return query
    select r.recovery_key_salt,r.iv,r.ciphertext
    from public.household_recovery r
    where r.household_id=p_household_id and r.recovery_key_hash=p_hash;
end $$;

create or replace function public.get_household_recovery_salt(p_household_id uuid)
returns text language sql stable security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ select recovery_key_salt from public.household_recovery where household_id=p_household_id $$;

create or replace function public.regenerate_household_code(p_household_id uuid,p_code text)
returns void language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_salt text; begin
  if p_code is null or char_length(trim(p_code))<10 then raise exception 'Household code must be at least 10 characters.'; end if;
  if not exists(select 1 from public.household_members m where m.household_id=p_household_id and m.user_id=auth.uid() and m.role='owner' and m.status='approved')
  then raise exception 'Only an owner can regenerate the household code.'; end if;
  v_salt:=encode(gen_random_bytes(16),'hex');
  update public.households set code_salt=v_salt,code_hash=encode(digest(v_salt||'|'||lower(regexp_replace(trim(p_code),'\s','','g')),'sha256'),'hex')
    where id=p_household_id;
  update public.household_invites set locked=false,failed_attempts=0 where household_id=p_household_id and redeemed_at is null;
end $$;

create or replace function public.write_app_data_record(
  p_household_id uuid,p_app_id text,p_iv text,p_ciphertext text,p_key_version integer,p_expected_version bigint
) returns bigint language plpgsql security definer
set search_path=pg_catalog,extensions,public,pg_temp
as $$ declare v_next bigint; begin
  if not public.is_household_member(p_household_id) then raise exception 'Not a household member.'; end if;
  select version into v_next from public.app_data_records
    where household_id=p_household_id and app_id=p_app_id for update;
  if v_next is null then v_next:=1;
  elsif v_next<>p_expected_version then raise exception 'CONFLICT:%',v_next;
  else v_next:=v_next+1; end if;
  insert into public.app_data_records(household_id,app_id,iv,ciphertext,key_version,version,updated_by,updated_at)
    values(p_household_id,p_app_id,p_iv,p_ciphertext,p_key_version,v_next,auth.uid(),now())
    on conflict(household_id,app_id) do update set iv=excluded.iv,ciphertext=excluded.ciphertext,
      key_version=excluded.key_version,version=excluded.version,updated_by=excluded.updated_by,updated_at=excluded.updated_at;
  return v_next;
end $$;

alter table public.households enable row level security;
alter table public.household_members enable row level security;
alter table public.household_devices enable row level security;
alter table public.household_wrapped_keys enable row level security;
alter table public.household_invites enable row level security;
alter table public.app_data_records enable row level security;
alter table public.household_recovery enable row level security;

drop policy if exists households_member on public.households;
create policy households_member on public.households for select to authenticated using(public.is_household_member(id));
drop policy if exists members_household on public.household_members;
create policy members_household on public.household_members for select to authenticated using(public.is_household_member(household_id));
drop policy if exists devices_household on public.household_devices;
create policy devices_household on public.household_devices for select to authenticated using(public.is_household_member(household_id));
drop policy if exists devices_owner_insert on public.household_devices;
create policy devices_owner_insert on public.household_devices for insert to authenticated with check(
  user_id=auth.uid() and status='approved' and exists(
    select 1 from public.household_members m
    where m.household_id=household_devices.household_id and m.user_id=auth.uid()
      and m.role='owner' and m.status='approved'
  )
);
drop policy if exists wrapped_household on public.household_wrapped_keys;
create policy wrapped_household on public.household_wrapped_keys for select to authenticated using(public.is_household_member(household_id));
drop policy if exists wrapped_owner_insert on public.household_wrapped_keys;
create policy wrapped_owner_insert on public.household_wrapped_keys for insert to authenticated with check(
  exists(
    select 1 from public.household_members m
    where m.household_id=household_wrapped_keys.household_id and m.user_id=auth.uid()
      and m.role='owner' and m.status='approved'
  )
  and exists(
    select 1 from public.household_devices d
    where d.id=household_wrapped_keys.device_id
      and d.household_id=household_wrapped_keys.household_id and d.status='approved'
  )
);
drop policy if exists wrapped_owner_update on public.household_wrapped_keys;
create policy wrapped_owner_update on public.household_wrapped_keys for update to authenticated
  using(exists(
    select 1 from public.household_members m
    where m.household_id=household_wrapped_keys.household_id and m.user_id=auth.uid()
      and m.role='owner' and m.status='approved'
  ))
  with check(
    exists(
      select 1 from public.household_members m
      where m.household_id=household_wrapped_keys.household_id and m.user_id=auth.uid()
        and m.role='owner' and m.status='approved'
    )
    and exists(
      select 1 from public.household_devices d
      where d.id=household_wrapped_keys.device_id
        and d.household_id=household_wrapped_keys.household_id and d.status='approved'
    )
  );
drop policy if exists appdata_household on public.app_data_records;
create policy appdata_household on public.app_data_records for all to authenticated
  using(public.is_household_member(household_id)) with check(public.is_household_member(household_id));

revoke all on all tables in schema public from anon,public;
grant select on public.households,public.household_members,public.household_devices,public.household_wrapped_keys,public.app_data_records to authenticated;
grant select,insert,update on public.household_devices,public.household_wrapped_keys,public.app_data_records to authenticated;
grant execute on function public.is_household_member(uuid),public.create_household(text,text),public.create_household_invite(uuid,text),public.consume_household_invite(uuid,text,text,text,text),public.approve_household_device(uuid),public.deny_household_device(uuid),public.remove_household_device(uuid),public.regenerate_household_code(uuid,text) to authenticated;
grant execute on function public.write_app_data_record(uuid,text,text,text,integer,bigint) to authenticated;
grant execute on function public.leave_household(uuid) to authenticated;
grant execute on function public.store_household_recovery(uuid,text,text,text,text) to authenticated;
grant execute on function public.get_household_recovery(uuid,text) to authenticated;
grant execute on function public.get_household_recovery_salt(uuid) to authenticated;

-- Optional legacy migration (run only after confirming a household):
-- insert into public.app_data_records(household_id,app_id,iv,ciphertext,key_version,version)
-- select ...; legacy cleartext must be encrypted client-side, never here.
