#!/usr/bin/env bash
# Apply the standalone schema to an empty PostgreSQL database, exercise its
# authorization boundary, and recapture every response shape naru consumes.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PSQL_BIN=${PSQL_BIN:-psql}
DB="naru_control_plane_test_$$"
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/naru-control-plane.XXXXXX")

run_psql() {
  if [ -n "${NARU_POSTGRES_CONTAINER:-}" ]; then
    docker exec -i -u postgres "$NARU_POSTGRES_CONTAINER" psql "$@"
  else
    "$PSQL_BIN" "$@"
  fi
}

cleanup() {
  run_psql -X -q -d postgres -c "drop database if exists $DB" >/dev/null 2>&1 || true
  rm -rf "$SCRATCH"
}
trap cleanup EXIT INT TERM

run_psql -X -q -d postgres -c "create database $DB"

# A bare PostgreSQL does not carry Supabase's Auth schema or gateway roles.
# Model only the surface the migrations and local seed use.
run_psql -X -q -v ON_ERROR_STOP=1 -d "$DB" <<'SQL'
create schema extensions;
create extension pgcrypto schema extensions;
create schema auth;
create table auth.users (
  id uuid primary key default gen_random_uuid(),
  instance_id uuid, aud text, role text, email text, encrypted_password text,
  email_confirmed_at timestamptz, created_at timestamptz default now(),
  updated_at timestamptz default now(), raw_app_meta_data jsonb,
  raw_user_meta_data jsonb, confirmation_token text, recovery_token text,
  email_change text, email_change_token_new text, email_change_token_current text,
  phone_change text, phone_change_token text, reauthentication_token text
);
create table auth.identities (
  id uuid primary key default gen_random_uuid(),
  provider_id text not null, user_id uuid not null references auth.users(id),
  identity_data jsonb, provider text not null,
  created_at timestamptz default now(), updated_at timestamptz default now(),
  unique (provider_id, provider)
);
create function auth.uid() returns uuid language sql stable as $f$
  select nullif(current_setting('request.jwt.claims', true)::json->>'sub', '')::uuid
$f$;
create function auth.jwt() returns jsonb language sql stable as $f$
  select coalesce(current_setting('request.jwt.claims', true)::jsonb, '{}'::jsonb)
$f$;
create function auth.role() returns text language sql stable as $f$
  select nullif(current_setting('request.jwt.claims', true)::json->>'role', '')::text
$f$;
do $$ begin
  if not exists (select from pg_roles where rolname = 'anon') then create role anon; end if;
  if not exists (select from pg_roles where rolname = 'authenticated') then create role authenticated; end if;
  if not exists (select from pg_roles where rolname = 'authenticator') then create role authenticator; end if;
  if not exists (select from pg_roles where rolname = 'service_role') then create role service_role; end if;
  if not exists (select from pg_roles where rolname = 'supabase_auth_admin') then create role supabase_auth_admin; end if;
end $$;
grant usage on schema auth to anon, authenticated;
grant select on auth.users to anon, authenticated;
grant execute on function auth.uid(), auth.jwt(), auth.role() to anon, authenticated;
SQL

for sql in "$ROOT"/supabase/migrations/[0-9]*_*.sql "$ROOT/supabase/seed.sql"
do
  run_psql -X -q -v ON_ERROR_STOP=1 -d "$DB" < "$sql"
done

# Managed Supabase's `postgres` role is not a superuser. This throwaway database
# still needs to impersonate the gateway's machine role to exercise contracts.
run_psql -X -q -v ON_ERROR_STOP=1 -d "$DB" <<'SQL'
do $$
begin
  if not pg_has_role(current_user, 'naru_edge', 'member') then
    execute format('grant naru_edge to %I', current_user);
  end if;
end $$;
SQL

EXPECTED_TABLES='acme_accounts,acme_challenges,acme_orders,admin_users,control_plane_modules,domains,edges,leases,naru_site_settings,site_edges,sites,upstreams'
ACTUAL_TABLES=$(run_psql -X -tAq -d "$DB" -c \
  "select string_agg(tablename, ',' order by tablename) from pg_tables where schemaname = 'public'")
if [ "$ACTUAL_TABLES" != "$EXPECTED_TABLES" ]; then
  echo "standalone schema has unexpected tables: $ACTUAL_TABLES" >&2
  exit 1
fi

PRIVILEGES=$(run_psql -X -tAq -d "$DB" <<'SQL'
select
  has_function_privilege('naru_edge', 'naru_edge_routes()', 'execute'),
  not has_function_privilege('anon', 'naru_edge_routes()', 'execute'),
  not has_function_privilege('authenticated', 'naru_edge_routes()', 'execute'),
  not has_table_privilege('naru_edge', 'edges', 'select'),
  has_function_privilege('supabase_auth_admin', 'custom_access_token_hook(jsonb)', 'execute'),
  not has_function_privilege('authenticated', 'custom_access_token_hook(jsonb)', 'execute');
SQL
)
if [ "$PRIVILEGES" != 't|t|t|t|t|t' ]; then
  echo "control-plane privilege boundary failed: $PRIVILEGES" >&2
  exit 1
fi

HOOK=$(run_psql -X -tAq -d "$DB" <<'SQL'
select custom_access_token_hook(
  '{"user_id":"10000000-0000-4000-8000-000000000002","claims":{"role":"authenticated"}}'
)::jsonb #>> '{claims,role}';
SQL
)
if [ "$HOOK" != 'naru_edge' ]; then
  echo "the local edge identity did not receive the naru_edge role: $HOOK" >&2
  exit 1
fi

ADMIN_STEP_UP=$(run_psql -X -tAq -v ON_ERROR_STOP=1 -d "$DB" <<'SQL'
begin;
set local role authenticated;
do $$ begin perform set_config('request.jwt.claims',
  '{"sub":"10000000-0000-4000-8000-000000000001","role":"authenticated","aal":"aal1"}', true); end $$;
select not naru_is_admin();
do $$ begin perform set_config('request.jwt.claims',
  '{"sub":"10000000-0000-4000-8000-000000000001","role":"authenticated","aal":"aal2"}', true); end $$;
select naru_is_admin();
commit;
SQL
)
if [ "$ADMIN_STEP_UP" != $'t\nt' ]; then
  echo "administrator AAL2 boundary failed: $ADMIN_STEP_UP" >&2
  exit 1
fi

# Build the same non-default world used by the checked-in contract captures.
run_psql -X -q -v ON_ERROR_STOP=1 -d "$DB" <<'SQL'
delete from edges;
delete from sites;
delete from admin_users;
delete from auth.identities where user_id in (
  '10000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000002'
);
delete from auth.users where id in (
  '10000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000002'
);

insert into auth.users (id, email)
  values ('11111111-1111-4111-8111-111111111111', 'edge-a@example.test');
insert into sites (id, name)
  values ('22222222-2222-4222-8222-222222222222', 'contract');
insert into naru_site_settings (site_id, response_headers)
  values ('22222222-2222-4222-8222-222222222222',
          '{"referrer-policy":"no-referrer","strict-transport-security":"max-age=31536000","x-remove-from-origin":null}'::jsonb);
insert into domains (site_id, host)
  values ('22222222-2222-4222-8222-222222222222', 'contract.example');
insert into upstreams (site_id, priority, pattern, url, strip_prefix, preserve_host,
                       timeout_ms, max_concurrent, request_headers)
  values ('22222222-2222-4222-8222-222222222222', 0, '/api/*',
          'https://origin.example/v1', true, false, 12345, 7,
          '{"x-origin-key":"contract","x-remove-client":null}'::jsonb);
insert into edges (id, public_key, auth_user_id)
  values ('edge-a', decode(repeat('ab', 32), 'hex'),
          '11111111-1111-4111-8111-111111111111');
insert into site_edges (site_id, edge_id)
  values ('22222222-2222-4222-8222-222222222222', 'edge-a');
insert into acme_challenges (kind, host, token, response, status, expires_at)
  values ('http-01', 'contract.example', 'tok', 'tok.key-authorization', 'ACTIVE',
          extract(epoch from now())::bigint + 3600);
SQL

# The lease elects the single issuer, so the clock that decides its expiry
# decides who talks to the CA. It is the database's, and the caller cannot reach
# it: there is no timestamp parameter to send, the TTL is bounded here, and the
# only arbitrated resource is named here.
LEASE=$(run_psql -X -tAq -v ON_ERROR_STOP=1 -d "$DB" <<'SQL'
begin;
set local role naru_edge;
do $$ begin perform set_config('request.jwt.claims',
  '{"sub":"11111111-1111-4111-8111-111111111111","role":"naru_edge"}', true); end $$;
-- An hour-long lease is a leader that cannot be replaced; the ceiling holds.
select (naru_edge_acquire_lease('acme', 'edge-a', 999999) ->> 'expires_at')::bigint
       - extract(epoch from now())::bigint <= 300;
select naru_edge_acquire_lease('acme', 'edge-a', 60) is not null;
commit;
SQL
)
if [ "$LEASE" != $'t\nt' ]; then
  echo "lease timing is not the database's: $LEASE" >&2
  exit 1
fi

LEASE_BOUNDS=$(run_psql -X -tAq -d "$DB" <<'SQL'
begin;
set local role naru_edge;
do $$ begin perform set_config('request.jwt.claims',
  '{"sub":"11111111-1111-4111-8111-111111111111","role":"naru_edge"}', true); end $$;
select naru_edge_acquire_lease('anything-else', 'edge-a', 60);
commit;
SQL
)
if [ -n "$LEASE_BOUNDS" ]; then
  echo "an unarbitrated lease resource was accepted: $LEASE_BOUNDS" >&2
  exit 1
fi
capture() {
  local name=$1
  local sql=$2
  run_psql -X -tAq -v ON_ERROR_STOP=1 -d "$DB" <<SQL > "$SCRATCH/$name.json"
begin;
set local role naru_edge;
do \$\$ begin perform set_config('request.jwt.claims',
  '{"sub":"11111111-1111-4111-8111-111111111111","role":"naru_edge"}', true); end \$\$;
select coalesce(json_agg(t), '[]'::json) from ($sql) t;
commit;
SQL
  python3 -c "import json,pathlib;p=pathlib.Path('$SCRATCH/$name.json');p.write_text(json.dumps(json.loads(p.read_text()),indent=2)+chr(10))"
  if [ "${NARU_UPDATE_CONTRACT:-0}" = 1 ]; then
    install -m 0644 "$SCRATCH/$name.json" "$ROOT/contract/$name.json"
  else
    cmp "$SCRATCH/$name.json" "$ROOT/contract/$name.json"
  fi
}

capture naru_edge_routes            'select * from naru_edge_routes()'
capture naru_edge_public_keys       'select * from naru_edge_public_keys()'
capture naru_edge_active_challenges 'select * from naru_edge_active_challenges()'
capture naru_edge_acme_hosts        'select naru_edge_acme_hosts() as host'

if [ "${NARU_UPDATE_CONTRACT:-0}" = 1 ]; then
  echo 'updated contract captures; review them and update CONTRACT_SHA256 in src/contract.rs'
  cat "$ROOT"/contract/*.json | shasum -a 256 | cut -d' ' -f1
fi

echo 'standalone control plane: schema, seed, authorization, and RPC contracts are valid'
