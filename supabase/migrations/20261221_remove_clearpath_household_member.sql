-- Owner-initiated removal of a ClearPath household member.
-- Run once in the Supabase SQL Editor after the ClearPath baseline migration is deployed.

create or replace function public.remove_clearpath_household_member(
  p_household_id uuid,
  p_member_user_id uuid
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if auth.uid() is null then
    raise exception 'Sign in is required.';
  end if;

  if not exists (
    select 1
    from public.clearpath_household_members
    where household_id = p_household_id
      and user_id = auth.uid()
      and role = 'owner'
      and status = 'approved'
  ) then
    raise exception 'Only a household owner can remove members.';
  end if;

  if p_member_user_id = auth.uid() then
    raise exception 'The owner cannot remove themselves.';
  end if;

  delete from public.clearpath_household_members
  where household_id = p_household_id
    and user_id = p_member_user_id
    and role <> 'owner';
end;
$$;

revoke all on function public.remove_clearpath_household_member(uuid, uuid)
  from public, anon;
grant execute on function public.remove_clearpath_household_member(uuid, uuid)
  to authenticated;
