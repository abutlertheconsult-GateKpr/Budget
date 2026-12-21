# Budget
capture finances and credit cards
https://abutlertheconsult-gatekpr.github.io/Budget/
VS Code Git practice exercise.

ClearPath supports light and dark appearance modes. The selection is saved per
browser/device from the Settings panel.

## Google sign-in and household invites

Household sync uses Supabase Auth and one-time invite codes. Each family member
signs in with their own Google account; Supabase creates the Auth user on the
first successful sign-in. No user accounts need to be manually created.

### Supabase setup

1. In Supabase, enable **Google** under **Authentication → Providers** and
   configure the OAuth client in Google Cloud.
2. Set the Google OAuth callback URL in Google Cloud to the callback URL shown
   by Supabase under **Authentication → Providers → Google**.
3. Add the deployed app URL
`https://abutlertheconsult-gatekpr.github.io/Budget/` to Supabase's
**Authentication → URL Configuration → Redirect URLs**. For local preview,
also allow `http://127.0.0.1:4173/` (and `http://localhost:4173/` if used).
4. Run [`supabase_household_auth.sql`](./supabase_household_auth.sql) in the
   Supabase SQL Editor. It creates household membership, profiles, and
   single-use invite support, and restricts `clearpath_data` to authenticated
   household members. It replaces that table's existing access policies.
5. In the app, sign in with Google and create a household. The owner can create
   an invite in the Household Sync panel. Each invite is randomly generated,
   stored as a hash, expires after 24 hours, and can be redeemed once.
6. Family members sign in with Google and redeem the invite code in the app.

The SQL setup does not delete legacy `clearpath_data` rows, but existing rows
that use the previous free-text household codes are not automatically assigned
to anyone and will no longer be accessible under the new policies. Restore the
backed-up data into a newly created household after setup.
Do not share Supabase service-role credentials with the client or with anyone
joining a household.

## Incremental Supabase migrations

The baseline `supabase_household_auth.sql` file has already been executed and
should not be edited for later changes. Store new SQL migrations in
`supabase/migrations/` instead.

Before deploying owner removal, run
[`supabase/migrations/20261221_remove_clearpath_household_member.sql`](./supabase/migrations/20261221_remove_clearpath_household_member.sql)
in the Supabase SQL Editor. It creates the
`remove_clearpath_household_member` RPC and grants execution only to authenticated
users.