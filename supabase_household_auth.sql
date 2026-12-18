-- Run in the Supabase SQL Editor after enabling Google in Authentication.
-- Legacy clearpath_data rows are kept, but only authenticated household members
-- can access rows whose household IDs have been migrated into membership tables.

create extension if not exists pgcrypto;

create table if not exists public.clearpath_households (
  id uuid primary key default gen_random_uuid(),
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now()
);

create table if not exists public.clearpath_household_members (
  household_id uuid not null references public.clearpath_households(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner', 'member')),
  joined_at timestamptz not null default now(),
  primary key (household_id, user_id)
);

create table if not exists public.clearpath_household_invites (
  token_hash text primary key,
  household_id uuid not null references public.clearpath_households(id) on delete cascade,
  created_by uuid not null references auth.users(id) on delete cascade,
  expires_at timestamptz not null,
  redeemed_at timestamptz,
  redeemed_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.clearpath_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  avatar_url text,
  created_at timestamptz not null default now()
);

insert into public.clearpath_profiles (id, display_name, avatar_url)
select
  u.id,
  coalesce(u.raw_user_meta_data->>'full_name', u.raw_user_meta_data->>'name'),
  u.raw_user_meta_data->>'avatar_url'
from auth.users u
on conflict (id) do nothing;

create or replace function public.is_clearpath_household_member(p_household_id text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
  select auth.uid() is not null and exists (
    select 1
    from public.clearpath_household_members m
    where m.household_id::text = p_household_id
      and m.user_id = auth.uid()
  );
$$;

create or replace function public.create_clearpath_household()
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_household_id uuid;
begin
  if v_user_id is null then
    raise exception 'Sign in is required to create a household.';
  end if;

  insert into public.clearpath_households (created_by)
  values (v_user_id)
  returning id into v_household_id;

  insert into public.clearpath_household_members (household_id, user_id, role)
  values (v_household_id, v_user_id, 'owner');

  return v_household_id;
end;
$$;

create or replace function public.create_clearpath_household_invite(p_household_id uuid)
returns text
language plpgsql
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_code text;
begin
  if v_user_id is null or not exists (
    select 1
    from public.clearpath_household_members m
    where m.household_id = p_household_id
      and m.user_id = v_user_id
      and m.role = 'owner'
  ) then
    raise exception 'Only a signed-in household owner can create invites.';
  end if;

  v_code := encode(gen_random_bytes(16), 'hex');
  insert into public.clearpath_household_invites (
    token_hash, household_id, created_by, expires_at
  )
  values (
    encode(digest(v_code, 'sha256'), 'hex'),
    p_household_id,
    v_user_id,
    now() + interval '24 hours'
  );

  return v_code;
end;
$$;

create or replace function public.redeem_clearpath_household_invite(p_invite_code text)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_hash text;
  v_household_id uuid;
begin
  if v_user_id is null then
    raise exception 'Sign in is required to use an invite.';
  end if;
  if p_invite_code is null or length(trim(p_invite_code)) <> 32 then
    raise exception 'Invite code is invalid, expired, or already used.';
  end if;

  v_hash := encode(digest(lower(trim(p_invite_code)), 'sha256'), 'hex');

  select i.household_id
    into v_household_id
  from public.clearpath_household_invites i
  where i.token_hash = v_hash
    and i.redeemed_at is null
    and i.expires_at > now()
  for update;

  if not found then
    raise exception 'Invite code is invalid, expired, or already used.';
  end if;

  insert into public.clearpath_household_members (household_id, user_id, role)
  values (v_household_id, v_user_id, 'member')
  on conflict (household_id, user_id) do nothing;

  update public.clearpath_household_invites
  set redeemed_at = now(), redeemed_by = v_user_id
  where token_hash = v_hash;

  return v_household_id;
end;
$$;

create or replace function public.list_clearpath_household_members(p_household_id uuid)
returns table (user_id uuid, role text, display_name text, avatar_url text)
language sql
stable
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
  select m.user_id, m.role, p.display_name, p.avatar_url
  from public.clearpath_household_members m
  left join public.clearpath_profiles p on p.id = m.user_id
  where m.household_id = p_household_id
    and public.is_clearpath_household_member(p_household_id::text);
$$;

create or replace function public.leave_clearpath_household(p_household_id uuid)
returns void
language plpgsql
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
declare
  v_role text;
begin
  if auth.uid() is null then
    raise exception 'Sign in is required to leave a household.';
  end if;

  select m.role into v_role
  from public.clearpath_household_members m
  where m.household_id = p_household_id
    and m.user_id = auth.uid();

  if not found then
    raise exception 'You are not a member of this household.';
  end if;
  if v_role = 'owner' then
    raise exception 'The household owner cannot leave. Transfer ownership or delete the household first.';
  end if;

  delete from public.clearpath_household_members
  where household_id = p_household_id
    and user_id = auth.uid();
end;
$$;

create or replace function public.create_clearpath_profile_for_auth_user()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, extensions, public, pg_temp
as $$
begin
  insert into public.clearpath_profiles (id, display_name, avatar_url)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'full_name', new.raw_user_meta_data->>'name'),
    new.raw_user_meta_data->>'avatar_url'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists clearpath_profile_after_signup on auth.users;
create trigger clearpath_profile_after_signup
  after insert on auth.users
  for each row execute procedure public.create_clearpath_profile_for_auth_user();

alter table public.clearpath_households enable row level security;
alter table public.clearpath_household_members enable row level security;
alter table public.clearpath_household_invites enable row level security;
alter table public.clearpath_profiles enable row level security;

drop policy if exists clearpath_households_member_select on public.clearpath_households;
create policy clearpath_households_member_select
  on public.clearpath_households for select to authenticated
  using (public.is_clearpath_household_member(id::text));

drop policy if exists clearpath_members_household_select on public.clearpath_household_members;
create policy clearpath_members_household_select
  on public.clearpath_household_members for select to authenticated
  using (public.is_clearpath_household_member(household_id::text));

drop policy if exists clearpath_profiles_household_select on public.clearpath_profiles;
create policy clearpath_profiles_household_select
  on public.clearpath_profiles for select to authenticated
  using (
    id = auth.uid()
    or exists (
      select 1
      from public.clearpath_household_members mine
      join public.clearpath_household_members theirs
        on theirs.household_id = mine.household_id
      where mine.user_id = auth.uid()
        and theirs.user_id = clearpath_profiles.id
    )
  );

drop policy if exists clearpath_profiles_self_update on public.clearpath_profiles;
create policy clearpath_profiles_self_update
  on public.clearpath_profiles for update to authenticated
  using (id = auth.uid())
  with check (id = auth.uid());

revoke all on public.clearpath_households from anon, public;
revoke all on public.clearpath_household_members from anon, public;
revoke all on public.clearpath_household_invites from anon, public;
revoke all on public.clearpath_profiles from anon, public;
grant select on public.clearpath_households to authenticated;
grant select on public.clearpath_household_members to authenticated;
grant select, update on public.clearpath_profiles to authenticated;

revoke all on function public.is_clearpath_household_member(text) from public, anon;
revoke all on function public.create_clearpath_household() from public, anon;
revoke all on function public.create_clearpath_household_invite(uuid) from public, anon;
revoke all on function public.redeem_clearpath_household_invite(text) from public, anon;
revoke all on function public.list_clearpath_household_members(uuid) from public, anon;
revoke all on function public.leave_clearpath_household(uuid) from public, anon;
grant execute on function public.is_clearpath_household_member(text) to authenticated;
grant execute on function public.create_clearpath_household() to authenticated;
grant execute on function public.create_clearpath_household_invite(uuid) to authenticated;
grant execute on function public.redeem_clearpath_household_invite(text) to authenticated;
grant execute on function public.list_clearpath_household_members(uuid) to authenticated;
grant execute on function public.leave_clearpath_household(uuid) to authenticated;

do $$
declare
  v_policy record;
begin
  if to_regclass('public.clearpath_data') is null then
    raise exception 'Expected existing table public.clearpath_data was not found.';
  end if;
  if not exists (
    select 1 from information_schema.columns
    where table_schema = 'public'
      and table_name = 'clearpath_data'
      and column_name = 'household_id'
  ) then
    raise exception 'Expected column public.clearpath_data.household_id was not found.';
  end if;

  for v_policy in
    select policyname
    from pg_policies
    where schemaname = 'public' and tablename = 'clearpath_data'
  loop
    execute format('drop policy %I on public.clearpath_data', v_policy.policyname);
  end loop;
end;
$$;

alter table public.clearpath_data enable row level security;
revoke all on public.clearpath_data from anon, public;
grant select, insert, update on public.clearpath_data to authenticated;

create policy clearpath_data_household_member_access
  on public.clearpath_data for all to authenticated
  using (public.is_clearpath_household_member(household_id::text))
  with check (public.is_clearpath_household_member(household_id::text));

-- Existing household-code rows are deliberately not deleted or auto-claimed.
-- Restore an authorized backup into a newly created household after setup.
