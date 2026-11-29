-- NyayaSME baseline IAM schema. Review and test in a non-production Supabase project first.
create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text,
  phone text unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name)) between 2 and 160),
  slug text unique,
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now()
);

create table if not exists public.organization_memberships (
  organization_id uuid not null references public.organizations(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner','admin','legal_advisor','employee','auditor')),
  created_at timestamptz not null default now(),
  primary key (organization_id, user_id)
);
create index if not exists organization_memberships_user_idx on public.organization_memberships(user_id);

create or replace function public.is_org_member(target_org uuid)
returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.organization_memberships m where m.organization_id = target_org and m.user_id = auth.uid()); $$;

create or replace function public.has_org_role(target_org uuid, allowed_roles text[])
returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.organization_memberships m where m.organization_id = target_org and m.user_id = auth.uid() and m.role = any(allowed_roles)); $$;

revoke all on function public.is_org_member(uuid) from public;
revoke all on function public.has_org_role(uuid, text[]) from public;
grant execute on function public.is_org_member(uuid) to authenticated;
grant execute on function public.has_org_role(uuid, text[]) to authenticated;

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles(id, phone) values (new.id, new.phone)
  on conflict (id) do update set phone = excluded.phone, updated_at = now();
  return new;
end;
$$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert or update of phone on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.create_organization_and_owner(org_name text)
returns uuid language plpgsql security definer set search_path = public
as $$
declare new_org_id uuid;
begin
  if auth.uid() is null then raise exception 'Authentication required'; end if;
  if length(trim(coalesce(org_name,''))) < 2 or length(trim(org_name)) > 160 then
    raise exception 'Organization name must be between 2 and 160 characters';
  end if;
  insert into public.organizations(name, created_by) values (trim(org_name), auth.uid())
  returning id into new_org_id;
  insert into public.organization_memberships(organization_id,user_id,role)
  values (new_org_id, auth.uid(), 'owner');
  return new_org_id;
end;
$$;
revoke all on function public.create_organization_and_owner(text) from public;
grant execute on function public.create_organization_and_owner(text) to authenticated;

alter table public.profiles enable row level security;
alter table public.organizations enable row level security;
alter table public.organization_memberships enable row level security;

drop policy if exists "Users can read own profile" on public.profiles;
create policy "Users can read own profile" on public.profiles for select to authenticated using (id = auth.uid());
drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists "Members can read their organizations" on public.organizations;
create policy "Members can read their organizations" on public.organizations for select to authenticated using (public.is_org_member(id));
drop policy if exists "Owners and admins can update organization" on public.organizations;
create policy "Owners and admins can update organization" on public.organizations for update to authenticated
using (public.has_org_role(id, array['owner','admin'])) with check (public.has_org_role(id, array['owner','admin']));

drop policy if exists "Members can read organization memberships" on public.organization_memberships;
create policy "Members can read organization memberships" on public.organization_memberships for select to authenticated using (public.is_org_member(organization_id));
-- Membership reads are tenant-scoped. Writes go through guarded RPCs below,
-- preventing an administrator from granting themselves or others owner privileges.
drop policy if exists "Owners and admins can manage memberships" on public.organization_memberships;

create or replace function public.set_org_member(target_org uuid, target_user uuid, target_role text)
returns void language plpgsql security definer set search_path = public
as $
declare caller_role text;
begin
  select role into caller_role from public.organization_memberships
  where organization_id = target_org and user_id = auth.uid();
  if caller_role is null or caller_role not in ('owner','admin') then
    raise exception 'Insufficient organization permissions';
  end if;
  if target_role not in ('admin','legal_advisor','employee','auditor') then
    raise exception 'Invalid assignable role';
  end if;
  if caller_role = 'admin' and target_role = 'admin' then
    raise exception 'Only an owner can grant administrator access';
  end if;
  insert into public.organization_memberships(organization_id,user_id,role)
  values (target_org,target_user,target_role)
  on conflict (organization_id,user_id) do update set role = excluded.role;
end;
$;
revoke all on function public.set_org_member(uuid,uuid,text) from public;
grant execute on function public.set_org_member(uuid,uuid,text) to authenticated;

create or replace function public.remove_org_member(target_org uuid, target_user uuid)
returns void language plpgsql security definer set search_path = public
as $
declare caller_role text;
declare target_role text;
begin
  select role into caller_role from public.organization_memberships
  where organization_id = target_org and user_id = auth.uid();
  select role into target_role from public.organization_memberships
  where organization_id = target_org and user_id = target_user;
  if caller_role is null or caller_role not in ('owner','admin') then
    raise exception 'Insufficient organization permissions';
  end if;
  if target_role = 'owner' then raise exception 'Owner membership cannot be removed through this operation'; end if;
  if caller_role = 'admin' and target_role = 'admin' then
    raise exception 'Only an owner can remove an administrator';
  end if;
  delete from public.organization_memberships
  where organization_id = target_org and user_id = target_user;
end;
$;
revoke all on function public.remove_org_member(uuid,uuid) from public;
grant execute on function public.remove_org_member(uuid,uuid) to authenticated;

-- Create a private bucket named legal-documents in Supabase Storage.
-- Object path convention: <organization_uuid>/<user_uuid>/<file_name>.
drop policy if exists "Org members can read legal documents" on storage.objects;
create policy "Org members can read legal documents" on storage.objects for select to authenticated
using (bucket_id = 'legal-documents' and public.is_org_member((storage.foldername(name))[1]::uuid));

drop policy if exists "Org members can upload legal documents" on storage.objects;
create policy "Org members can upload legal documents" on storage.objects for insert to authenticated
with check (bucket_id = 'legal-documents'
  and public.is_org_member((storage.foldername(name))[1]::uuid)
  and (storage.foldername(name))[2] = auth.uid()::text);

drop policy if exists "Org admins can delete legal documents" on storage.objects;
create policy "Org admins can delete legal documents" on storage.objects for delete to authenticated
using (bucket_id = 'legal-documents'
  and public.has_org_role((storage.foldername(name))[1]::uuid, array['owner','admin']));
