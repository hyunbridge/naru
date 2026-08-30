# Supabase control plane

This repository contains the complete control plane Naru needs. A standalone
checkout does not require the private parent workspace or a sibling repository:

```text
supabase/config.toml                 portable Auth and access-token-hook settings
supabase/migrations/0001_core.sql   sites, domains, and administrators
supabase/migrations/0002_naru.sql   routes, edges, ACME state, RLS, and RPCs
supabase/seed.sql                    local-only users, edge, site, and route
supabase/test.sh                     PostgreSQL and wire-contract verification
```

The serving path never calls Supabase. Naru polls the RPCs on a tick, validates
the results, and atomically replaces its in-memory routes and challenge answers.
A control-plane outage stalls changes but leaves the last valid table serving.

## Local project

Install the Supabase CLI and a Docker-compatible runtime, then run from the
repository root:

```sh
supabase start
supabase db reset
supabase status -o env
```

The local API listens on 56321 and PostgreSQL on 56322. These are deliberately
outside Supabase's default range so Naru can run beside a sibling control-plane
checkout on the same development host.

The reset applies every migration and the explicitly local-only seed. It creates:

- `operator@example.com`, password `naru-local-dev`;
- `edge-1@example.com`, password `naru-local-dev`, bound to edge `edge-1`;
- site `local example`, host `local.example`, and an HTTPS example route.

Use the publishable key printed by `supabase status` (`PUBLISHABLE_KEY`, or
`ANON_KEY` on an older local stack) to start the edge without ACME/TLS:

```sh
NARU_DEV_MODE=true \
NARU_SUPABASE_URL=http://127.0.0.1:56321 \
NARU_SUPABASE_PUBLISHABLE_KEY='<local publishable key>' \
NARU_AUTH_EMAIL=edge-1@example.com \
NARU_AUTH_PASSWORD=naru-local-dev \
NARU_HTTP_ADDR=127.0.0.1:8080 \
NARU_MGMT_ADDR=127.0.0.1:9090 \
cargo run
```

After the initial route sync, `/readyz` returns 200. A plaintext request for the
seeded host returns the production HTTP-to-HTTPS redirect:

```sh
curl --fail http://127.0.0.1:9090/readyz
curl -i -H 'Host: local.example' http://127.0.0.1:8080/
```

The second command returns 308. Forwarding itself is served only on the TLS
listener; a production-shaped end-to-end run therefore needs a public test
hostname and a real ACME staging directory. A local test CA is useful for
transport development but does not prove that a public CA will issue.

## Hosted project

Create an empty Supabase project, install the CLI, and apply the checked-in
database and Auth configuration:

```sh
supabase login
supabase link --project-ref '<project ref>'
supabase db push
supabase config push
```

Do not pass `--include-seed`: the seed contains public development credentials.
Confirm in Authentication > Hooks that the custom access-token hook is enabled
and points to `public.custom_access_token_hook`. That hook gives an active edge
the `naru_edge` database role; without it sign-in succeeds but every edge RPC is
correctly refused.

Set the production Site URL, redirect allowlist, SMTP, rate limits, and token
lifetime in the Managed project; they are intentionally not stored in the
environment-neutral repository configuration.

Create the edge's Auth user in the dashboard with public sign-up disabled. Copy
its UUID, then create the binding before the machine signs in for the first time:

```sql
insert into public.edges (id, auth_user_id)
values ('edge-1', '<edge Auth user UUID>');
```

Operator and edge Auth users must be distinct; triggers enforce that boundary.
To record an operator for database/API administration, create a separate Auth
user and add it explicitly:

```sql
insert into public.admin_users (user_id)
values ('<operator Auth user UUID>');
```

Operator table access and administrator RPCs require an `aal2` JWT. Enrol and
verify a TOTP factor before using the browser/API session; merely being present
in `admin_users` is intentionally insufficient.

Provision a site, domain, route, and assignment in one transaction. This example
uses a fixed UUID so every statement refers to exactly the same site:

```sql
begin;

insert into public.sites (id, name)
values
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'example');

insert into public.naru_site_settings
  (site_id, response_headers)
values
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
   '{"strict-transport-security":"max-age=31536000; includeSubDomains"}');

insert into public.domains (site_id, host)
values ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'www.example.com');

insert into public.upstreams
  (site_id, priority, pattern, url, strip_prefix, preserve_host,
   timeout_ms, max_concurrent, request_headers)
values
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 0, '/*',
   'https://origin.example.com', false, false, 30000, 64,
   '{"x-origin-key":"route-token"}');

insert into public.site_edges (site_id, edge_id)
values ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'edge-1');

commit;
```

Every host is unique and maps to one certificate. Retain generated site UUIDs
in production automation instead of selecting a site by its non-unique name.

Configure and start Naru with the hosted project URL, its publishable key, the
edge user's credentials, public listeners, and a real ACME directory. The
complete environment table is in [README.md](README.md); the packaged example
is [deploy/naru.env.example](deploy/naru.env.example).

## Private origins and Haein

The database may name an HTTP or private origin, but an edge refuses it unless
the operator independently allows the exact origin. For a Haein worker on the
same container network, the two settings move together:

```sql
update public.upstreams
set url = 'http://haein:8080'
where site_id = '<site UUID>';
```

```text
NARU_INTERNAL_UPSTREAMS=http://haein:8080
```

This keeps a compromised control plane from granting itself access to the
edge's private network. The allow list does not prevent DNS rebinding, so list
only names whose resolution the operator controls.

These files are the complete public Naru control plane. The private integrated
deployment pins the same core and Naru module bytes and adds Haein plus its own
private platform module. 

The forwarding path contract is separate from the database contract.
`canonical-vectors.json` remains byte-identical in Naru and Haein so Haein's
decode pass resolves the same canonical path Naru selected.

## Edge lifecycle

To add an edge, create its Auth user, insert the `edges` binding, assign it in
`site_edges`, then start it with a persistent `NARU_WORKDIR`. It creates an
X25519 identity and enrolls its public key. The issuance leader re-seals or
reissues each assigned host's certificate, and the new edge installs its own
copy without waiting for peers.

To remove an edge:

1. Set `edges.active = false`; subsequent RPCs and future recipient sets refuse it.
2. Stop the process and erase its session and identity key from that machine.
3. Delete the edge row, then delete the Auth user.

Deleting an edge cannot revoke keys it already held. If compromise is possible,
force new keys and certificates for every affected host after the remaining
recipient set is correct.

## Runtime RPC contract

An edge session can execute only these functions; it has no direct table read:

```text
naru_edge_routes
naru_edge_enroll
naru_edge_heartbeat
naru_edge_public_keys
naru_edge_cert_recipients
naru_edge_acme_hosts
naru_edge_acquire_lease
naru_edge_renew_lease
naru_edge_load_account
naru_edge_save_account
naru_edge_create_order
naru_edge_load_order
naru_edge_update_order
naru_edge_upsert_challenge
naru_edge_active_challenges
```

The four set-returning response shapes under `contract/` are captured from a
real PostgreSQL database under the `naru_edge` role and deserialized by Rust
tests. Run the full database check against PostgreSQL 15 or newer:

```sh
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGPASSWORD=postgres \
  ./supabase/test.sh
```

When an RPC response intentionally changes, recapture rather than hand-editing:

```sh
NARU_UPDATE_CONTRACT=1 \
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGPASSWORD=postgres \
  ./supabase/test.sh
```

Review the files, update `CONTRACT_SHA256` in `src/contract.rs`, then rerun the
database check and `cargo test`.
