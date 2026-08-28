-- Product-neutral control-plane core.
--
-- This is the canonical initial migration shared byte-for-byte by every
-- deployment profile. It owns only identities and relationships read by more
-- than one product. Product enablement and product state live in the product
-- modules, never as optional columns on these tables. Later core revisions are
-- appended as new globally ordered migrations rather than editing this file.

create table control_plane_modules (
  name text primary key check (name in ('core', 'naru', 'haein', 'platform')),
  schema_version integer not null check (schema_version > 0),
  installed_at timestamptz not null default now()
);

insert into control_plane_modules(name, schema_version) values ('core', 1);

-- ---------------------------------------------------------------------------
-- Sites and the hosts bound to them
-- ---------------------------------------------------------------------------

create table sites (
  id uuid primary key default gen_random_uuid(),
  name text not null check (btrim(name) <> ''),
  created_at timestamptz not null default now()
);

create table domains (
  id uuid primary key default gen_random_uuid(),
  site_id uuid not null references sites(id) on delete cascade,
  host text not null unique
    check (host = lower(host)
      and length(host) between 1 and 253
      and host !~ '[[:space:]/:]'
      and position(chr(92) in host) = 0),
  created_at timestamptz not null default now()
);
create index domains_site_idx on domains(site_id);

-- One Auth project and one global operator directory. Each product still owns
-- its authorization predicate and can demand a different assurance level.
create table admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table control_plane_modules enable row level security;
alter table sites                 enable row level security;
alter table domains               enable row level security;
alter table admin_users           enable row level security;

grant usage on schema public to anon, authenticated;

-- PostgreSQL grants EXECUTE on new routines to PUBLIC. Close everything that
-- exists before product modules install their explicitly granted APIs.
revoke all on control_plane_modules from public, anon, authenticated;
revoke execute on all functions in schema public from public, anon, authenticated;
