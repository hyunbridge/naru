-- naru control plane.
--
-- Edges authenticate as ordinary Supabase Auth users and reach the database
-- only through the `naru_edge_*` functions below. Those functions are security
-- definer, so they can read exactly what an edge needs and nothing else; the
-- tables themselves stay unreadable to the edge role. An edge that is
-- compromised cannot enumerate other tenants, and cannot read a private key it
-- was not sealed a copy of, because no plaintext key is stored at all.
--
-- Times the edge exchanges are stored as epoch seconds (bigint) rather than
-- timestamptz: it is the representation the wire already uses, and one
-- representation is one fewer conversion to get wrong.

-- ---------------------------------------------------------------------------
-- Tenancy and routing
-- ---------------------------------------------------------------------------

create table sites (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  -- Headers applied to every TLS response for this site's hosts, including
  -- edge-generated errors and challenge answers.
  response_headers jsonb not null default '{}'::jsonb
    check (jsonb_typeof(response_headers) = 'object'),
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

-- Where a matched request is sent. `priority` fixes match order: first match
-- wins, and which rule is first is a policy decision that belongs here rather
-- than in whatever order the database happens to return rows.
create table upstreams (
  id uuid primary key default gen_random_uuid(),
  site_id uuid not null references sites(id) on delete cascade,
  priority integer not null default 0,
  pattern text not null check (pattern = '/*' or pattern ~ '^/[^[:space:]]*$'),
  url text not null check (url ~ '^https://'),
  strip_prefix boolean not null default false,
  preserve_host boolean not null default false,
  timeout_ms integer not null default 30000 check (timeout_ms between 100 and 300000),
  max_concurrent integer not null default 64 check (max_concurrent between 1 and 10000),
  -- Strings set or replace an upstream request header; null removes a client
  -- header. The edge owns the protected-name policy.
  request_headers jsonb not null default '{}'::jsonb
    check (jsonb_typeof(request_headers) = 'object'),
  created_at timestamptz not null default now()
);
create index upstreams_site_idx on upstreams(site_id, priority);

-- ---------------------------------------------------------------------------
-- Edges
-- ---------------------------------------------------------------------------

create table edges (
  id text primary key,
  -- X25519 identity public key, all-zero until the edge enrolls its own.
  --
  -- The default is what lets the console create an edge without holding INSERT
  -- on this column, and it holds none. An operator who could write a key here
  -- could name a key they hold as a sealing recipient and have the issuance
  -- leader hand them every private key it re-seals; `naru_edge_enroll`, which
  -- an edge may call only for itself, is the sole way a real key arrives.
  public_key bytea not null
    default '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea
    check (octet_length(public_key) = 32),
  auth_user_id uuid unique references auth.users(id) on delete restrict,
  active boolean not null default true,
  -- Liveness, which `active` is not. `active` is an operator's statement that
  -- this edge belongs in the fleet; `last_seen_at` is the edge's own statement
  -- that it is still running. Unanimous activation waits for edges that are
  -- both, because an edge that is not there cannot serve the certificate it is
  -- being waited on to agree about.
  last_seen_at timestamptz not null default now(),
  enrolled_at timestamptz not null default now()
);

-- Which edges serve which site. Coordinated activation waits for exactly this
-- set, so a site served by one edge activates immediately while a site served
-- by two waits for both.
create table site_edges (
  site_id uuid not null references sites(id) on delete cascade,
  edge_id text not null references edges(id) on delete cascade,
  primary key (site_id, edge_id)
);

create table admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

-- People and workers authenticate the same way, so the only thing keeping them
-- apart is that no account is both. Without this an administrator can bind an
-- edge row to their own user, enroll a key they hold, and read what the leader
-- re-seals to it — every certificate key in the fleet, from a browser login.
-- Signup is off and creating an auth user needs the dashboard, so refusing the
-- overlap is what closes it.
create function naru_identities_are_disjoint() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if tg_table_name = 'edges' then
    if new.auth_user_id is not null
       and exists (select 1 from admin_users a where a.user_id = new.auth_user_id) then
      raise exception 'an administrator may not also be an edge' using errcode = '42501';
    end if;
  elsif exists (select 1 from edges e where e.auth_user_id = new.user_id) then
    raise exception 'an edge may not also be an administrator' using errcode = '42501';
  end if;
  return new;
end $$;

create trigger edges_are_not_admins before insert on edges
  for each row execute function naru_identities_are_disjoint();
-- Every heartbeat is an update. Only the ones that write a binding need asking.
create trigger edges_are_not_admins_on_binding before update on edges
  for each row when (new.auth_user_id is distinct from old.auth_user_id)
  execute function naru_identities_are_disjoint();
create trigger admins_are_not_edges before insert or update on admin_users
  for each row execute function naru_identities_are_disjoint();

-- Retiring an edge is deleting its row, which is visible. Quietly repointing a
-- live edge at another user is the same escalation as above wearing a different
-- hat, and it also hands the new owner whatever was already sealed to that id.
create function naru_edge_binding_is_immutable() returns trigger
language plpgsql set search_path = public, pg_temp as $$
begin
  if old.auth_user_id is not null and new.auth_user_id is distinct from old.auth_user_id then
    raise exception 'an edge''s auth binding cannot be changed' using errcode = '42501';
  end if;
  return new;
end $$;

create trigger edges_binding_immutable before update on edges
  for each row execute function naru_edge_binding_is_immutable();

-- ---------------------------------------------------------------------------
-- Coordination
-- ---------------------------------------------------------------------------

create table leases (
  resource text primary key,
  holder text not null,
  generation bigint not null,
  expires_at bigint not null,
  updated_at timestamptz not null default now()
);

-- `encrypted_keys` is a JSON array of {edge_id, ciphertext} where ciphertext is
-- base64 HPKE output. There is deliberately no column for a plaintext key.
create table acme_accounts (
  directory text primary key,
  account_url text,
  encrypted_keys jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now()
);

create table acme_orders (
  id uuid primary key default gen_random_uuid(),
  directory text not null,
  host text not null,
  order_url text,
  status text not null default 'PENDING'
    check (status in ('PENDING', 'FINALIZING', 'VALID', 'FAILED')),
  encrypted_keys jsonb not null default '[]'::jsonb,
  certificate text,
  not_after bigint,
  error text,
  retry_count integer not null default 0,
  retry_at bigint,
  certificate_generation bigint not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index acme_orders_host_idx on acme_orders(directory, host, certificate_generation desc);

-- Answers to challenges, published so that *any* edge can serve them: the CA
-- reaches whichever edge the balancer picks, rarely the one that ordered.
create table acme_challenges (
  host text not null,
  token text not null,
  kind text not null check (kind in ('http-01', 'tls-alpn-01')),
  order_id uuid references acme_orders(id) on delete cascade,
  -- The key authorization for http-01; the base64url digest for tls-alpn-01.
  response text not null,
  status text not null default 'ACTIVE' check (status in ('ACTIVE', 'VALID', 'EXPIRED')),
  expires_at bigint not null,
  primary key (host, token)
);
create index acme_challenges_alpn_idx on acme_challenges(kind, status, expires_at);

create table cert_validations (
  order_id uuid not null references acme_orders(id) on delete cascade,
  edge_id text not null references edges(id) on delete cascade,
  validated_at timestamptz not null default now(),
  primary key (order_id, edge_id)
);

-- Each order for a host gets the next generation, so "the newest order" is
-- well defined even when two are created in the same instant.
create function naru_assign_certificate_generation() returns trigger
language plpgsql security definer set search_path = public, pg_temp as $$
begin
  perform pg_advisory_xact_lock(hashtextextended(new.directory || ':' || new.host, 0));
  select coalesce(max(certificate_generation), 0) + 1 into new.certificate_generation
  from acme_orders where directory = new.directory and host = new.host;
  return new;
end $$;

create trigger acme_order_generation before insert on acme_orders
  for each row execute function naru_assign_certificate_generation();

-- ---------------------------------------------------------------------------
-- Caller identity
-- ---------------------------------------------------------------------------

create function naru_current_edge() returns text
language sql stable security definer set search_path = public, auth, pg_temp as $$
  select id from public.edges where auth_user_id = auth.uid() and active
$$;

create function naru_require_edge() returns text
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
declare edge text;
begin
  edge := naru_current_edge();
  if edge is null then
    raise exception 'caller is not an active edge' using errcode = '42501';
  end if;
  return edge;
end $$;

-- Whether this edge currently leads issuance. `naru_require_issuance_lease`
-- answers the same question by raising, which is right for a write and wrong
-- for a read that must widen rather than fail.
create function naru_edge_leads_issuance(p_edge text) returns boolean
language sql stable security definer set search_path = public, pg_temp as $$
  select exists (
    select 1 from public.leases
    where resource = 'acme' and holder = p_edge
      and expires_at > extract(epoch from now())
  )
$$;

create function naru_is_admin() returns boolean
language sql stable security definer set search_path = public, auth, pg_temp as $$
  select exists (select 1 from public.admin_users where user_id = auth.uid())
$$;

-- ---------------------------------------------------------------------------
-- Two audiences, two database roles
-- ---------------------------------------------------------------------------

-- People and workers authenticate through the same GoTrue, and until here they
-- also arrived as the same database role, so what kept them apart was a check
-- inside each function. Those checks are still there and still authoritative;
-- this decides what a session can reach at all, so a function added later
-- without one is not immediately reachable by everybody.
--
-- Roles are cluster-wide while `db reset` drops only the database, so creating
-- this unconditionally makes the second reset fail.
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'naru_edge') then
    create role naru_edge nologin noinherit;
  end if;
end $$;
grant naru_edge to authenticator;
grant usage on schema public to naru_edge;

-- Stamped onto the access token at issue and at every refresh. PostgREST reads
-- `role` and switches to it, so this is the whole of the separation.
--
-- Deliberately not also stamping the edge id: `naru_current_edge` reads it from
-- the table on every call, which is what makes `edges.active = false` a kill
-- switch that bites now rather than at the next refresh. A claim would be a
-- second copy of that fact with an hour of lag.
create function custom_access_token_hook(event jsonb) returns jsonb
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare is_edge boolean;
begin
  select exists (
    select 1 from edges
    where auth_user_id = (event->>'user_id')::uuid and active
  ) into is_edge;
  if not is_edge then
    return event;
  end if;
  return jsonb_set(event, '{claims,role}', to_jsonb('naru_edge'::text));
end $$;

-- ---------------------------------------------------------------------------
-- Routing
-- ---------------------------------------------------------------------------

-- The routing table for the calling edge: only the sites it is assigned to.
-- Rows come back in match order.
create function naru_edge_routes()
returns table (
  host text, pattern text, upstream text,
  strip_prefix boolean, preserve_host boolean,
  timeout_ms bigint, max_concurrent integer,
  request_headers jsonb, response_headers jsonb
)
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
declare edge text;
begin
  edge := naru_require_edge();
  return query
  select d.host, u.pattern, u.url, u.strip_prefix, u.preserve_host,
         u.timeout_ms::bigint, u.max_concurrent,
         u.request_headers, s.response_headers
  from domains d
  join sites s on s.id = d.site_id
  join upstreams u on u.site_id = d.site_id
  join site_edges se on se.site_id = d.site_id and se.edge_id = edge
  order by d.host, u.priority, u.created_at;
end $$;

-- ---------------------------------------------------------------------------
-- Edge identity
-- ---------------------------------------------------------------------------

-- An edge may replace only its own key, and only for the row bound to its auth
-- user. Re-enrolling is how a rebuilt edge takes over its slot.
create function naru_edge_enroll(p_edge_id text, p_public_key text) returns void
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare edge text;
begin
  edge := naru_require_edge();
  if edge <> p_edge_id then
    raise exception 'an edge may only enroll its own identity' using errcode = '42501';
  end if;
  update edges set public_key = decode(p_public_key, 'base64'),
                   enrolled_at = now(), last_seen_at = now()
  where id = edge;
end $$;

-- How long an edge may go without checking in before the fleet stops waiting on
-- it. Deliberately generous: one issuance pass can run for a while against a
-- slow CA, and this is stamped once per tick, so a tight window would call a
-- busy edge dead. Waiting too long costs only a later activation, against the
-- thirty days of slack the renewal window leaves.
create function naru_edge_liveness_window() returns interval
language sql immutable set search_path = pg_temp as $$ select interval '5 minutes' $$;

create function naru_edge_heartbeat() returns void
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare edge text;
begin
  edge := naru_require_edge();
  update edges set last_seen_at = now() where id = edge;
end $$;

create function naru_edge_public_keys()
returns table (edge_id text, public_key text)
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_edge();
  return query
  -- Every active edge, live or not, and deliberately not the set activation
  -- counts. The two want opposite things. Sealing to an edge that turns out to
  -- be down costs one ciphertext nobody opens; leaving one out locks it out of
  -- a secret it cannot ask to be given again, because re-sealing requires
  -- already being able to decrypt. An edge that is briefly slow to check in
  -- must not lose its copy over it.
  select e.id, encode(e.public_key, 'base64') from edges e
  where e.active
  order by e.id;
end $$;

-- The edges serving the site that owns `p_host`. Activation waits for these.
create function naru_edge_public_keys_for_host(p_host text)
returns table (edge_id text, public_key text)
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_edge();
  return query
  select distinct e.id, encode(e.public_key, 'base64')
  from edges e
  join site_edges se on se.edge_id = e.id
  join domains d on d.site_id = se.site_id
  where e.active and e.last_seen_at > now() - naru_edge_liveness_window()
    and d.host = p_host
  order by e.id;
end $$;

-- Who a *certificate* key is sealed to: the edges assigned to the host and
-- active, without the liveness filter.
--
-- This is the third set, and all three differ on purpose. `public_keys` is the
-- whole fleet, which is right for the ACME account key because every edge needs
-- it to lead issuance. `public_keys_for_host` adds liveness, which is right for
-- activation because a node that is not running cannot serve what it is being
-- waited on to agree about. Neither is right here: sealing a tenant's key to
-- edges that do not serve that tenant means one compromised edge holds every
-- tenant's key, and applying liveness would drop a briefly quiet edge from the
-- recipient list, which cannot be undone — re-sealing requires already being
-- able to decrypt.
create function naru_edge_cert_recipients(p_host text)
returns table (edge_id text, public_key text)
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_edge();
  return query
  select distinct e.id, encode(e.public_key, 'base64')
  from edges e
  join site_edges se on se.edge_id = e.id
  join domains d on d.site_id = se.site_id
  where e.active and d.host = p_host
  order by e.id;
end $$;

-- Every host this caller has business with: the ones it serves, or all of them
-- while it leads issuance, because the leader orders for the whole fleet. An
-- edge that is not leading has no use for another tenant's host list.
create function naru_edge_acme_hosts() returns setof text
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
declare edge text; leads boolean;
begin
  edge := naru_require_edge();
  leads := naru_edge_leads_issuance(edge);
  return query
  select distinct d.host from domains d
  join site_edges se on se.site_id = d.site_id
  where leads or se.edge_id = edge
  order by d.host;
end $$;

-- ---------------------------------------------------------------------------
-- Leases
-- ---------------------------------------------------------------------------

create function naru_edge_acquire_lease(
  p_resource text, p_holder text, p_ttl_secs bigint, p_now bigint
) returns jsonb
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare edge text; result leases;
begin
  edge := naru_require_edge();
  if edge <> p_holder then
    raise exception 'an edge may only hold a lease in its own name' using errcode = '42501';
  end if;
  -- Serialize contenders so two edges cannot both believe they acquired it.
  perform pg_advisory_xact_lock(hashtextextended('naru:lease:' || p_resource, 0));

  select * into result from leases where resource = p_resource;
  if found and result.expires_at > p_now and result.holder <> p_holder then
    return null;
  end if;

  insert into leases (resource, holder, generation, expires_at)
  values (p_resource, p_holder, coalesce(result.generation, 0) + 1, p_now + p_ttl_secs)
  on conflict (resource) do update
    set holder = excluded.holder,
        generation = leases.generation + 1,
        expires_at = excluded.expires_at,
        updated_at = now()
  returning * into result;

  return jsonb_build_object('resource', result.resource, 'holder', result.holder,
    'generation', result.generation, 'expires_at', result.expires_at);
end $$;

-- Fenced: a renewal naming a generation that is no longer current is refused,
-- which is what stops a stalled holder from acting after being replaced.
create function naru_edge_renew_lease(
  p_resource text, p_holder text, p_generation bigint, p_ttl_secs bigint, p_now bigint
) returns jsonb
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare edge text; result leases;
begin
  edge := naru_require_edge();
  if edge <> p_holder then
    raise exception 'an edge may only renew its own lease' using errcode = '42501';
  end if;
  update leases set expires_at = p_now + p_ttl_secs, updated_at = now()
  where resource = p_resource and holder = p_holder and generation = p_generation
  returning * into result;
  if not found then
    return null;
  end if;
  return jsonb_build_object('resource', result.resource, 'holder', result.holder,
    'generation', result.generation, 'expires_at', result.expires_at);
end $$;

-- The ACME writes below belong to the issuance leader alone. Checking the lease
-- at the moment of the write is what the lease cannot do for itself: an edge
-- whose pass outlived its lease — a CA answers on its own schedule — finds out
-- here, instead of overwriting the state of the edge that replaced it.
--
-- The holder and its liveness are the whole check. A fencing generation would
-- only add protection against a write from an older term of the same holder,
-- and an edge runs one issuance pass at a time, so it never has an older term
-- in flight.
--
-- Liveness is judged against the database clock, while the lease is taken and
-- renewed against a timestamp the edge supplies. That disagreement is
-- deliberate here: the arbiter of who may write should not be the clock of the
-- process asking to. An edge running behind is refused and retries on its next
-- tick, which is the direction this should fail in.
create function naru_require_issuance_lease() returns text
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
declare edge text;
begin
  edge := naru_require_edge();
  if not exists (
    select 1 from leases
    where resource = 'acme' and holder = edge
      and expires_at > extract(epoch from now())
  ) then
    raise exception 'caller does not hold the issuance lease' using errcode = '42501';
  end if;
  return edge;
end $$;

-- ---------------------------------------------------------------------------
-- ACME state
-- ---------------------------------------------------------------------------

create function naru_edge_load_account(p_directory text) returns jsonb
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
declare result jsonb;
begin
  perform naru_require_edge();
  select jsonb_build_object('directory', a.directory, 'account_url', a.account_url,
    'encrypted_keys', a.encrypted_keys)
  into result from acme_accounts a where a.directory = p_directory;
  return result;
end $$;

create function naru_edge_save_account(
  p_directory text, p_account_url text, p_encrypted_keys jsonb
) returns void
language plpgsql security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_issuance_lease();
  insert into acme_accounts (directory, account_url, encrypted_keys)
  values (p_directory, p_account_url, coalesce(p_encrypted_keys, '[]'::jsonb))
  on conflict (directory) do update
    set account_url = excluded.account_url,
        encrypted_keys = excluded.encrypted_keys,
        updated_at = now();
end $$;

create function naru_edge_create_order(
  p_directory text, p_host text, p_order_url text, p_status text
) returns text
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare new_id uuid;
begin
  perform naru_require_issuance_lease();
  insert into acme_orders (directory, host, order_url, status)
  values (p_directory, p_host, p_order_url, coalesce(p_status, 'PENDING'))
  returning id into new_id;
  return new_id::text;
end $$;

-- The newest order for a host: what a resumption or a renewal picks up.
--
-- Scoped the same way as the host list, and for the same reason: the row
-- carries the sealed certificate key. An edge cannot open a copy that is not
-- addressed to it, but there is no reason to hand it the ciphertext either.
create function naru_edge_load_order(p_directory text, p_host text) returns jsonb
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
declare result jsonb; edge text;
begin
  edge := naru_require_edge();
  if not naru_edge_leads_issuance(edge) and not exists (
    select 1 from site_edges se
    join domains d on d.site_id = se.site_id
    where se.edge_id = edge and d.host = p_host
  ) then
    raise exception 'this edge does not serve %', p_host using errcode = '42501';
  end if;
  select jsonb_build_object(
    'order_id', o.id::text, 'directory', o.directory, 'host', o.host,
    'order_url', o.order_url, 'status', o.status, 'encrypted_keys', o.encrypted_keys,
    'certificate', o.certificate, 'not_after', o.not_after, 'error', o.error,
    'retry_count', o.retry_count, 'retry_at', o.retry_at,
    'certificate_generation', o.certificate_generation)
  into result from acme_orders o
  where o.directory = p_directory and o.host = p_host
  order by o.certificate_generation desc limit 1;
  return result;
end $$;

create function naru_edge_update_order(
  p_order_id text, p_order_url text, p_status text, p_encrypted_keys jsonb,
  p_certificate text, p_not_after bigint, p_error text,
  p_retry_count integer, p_retry_at bigint
) returns void
language plpgsql security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_issuance_lease();
  update acme_orders set
    order_url = p_order_url,
    status = p_status,
    encrypted_keys = coalesce(p_encrypted_keys, '[]'::jsonb),
    certificate = p_certificate,
    not_after = p_not_after,
    error = p_error,
    retry_count = coalesce(p_retry_count, 0),
    retry_at = p_retry_at,
    updated_at = now()
  where id = p_order_id::uuid;
end $$;

create function naru_edge_upsert_challenge(
  p_order_id text, p_kind text, p_host text, p_token text,
  p_response text, p_status text, p_expires_at bigint
) returns void
language plpgsql security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_issuance_lease();
  -- Every renewal mints a new token, so every renewal is a new row and nothing
  -- else would ever remove the old one. Cleaning up here means it happens
  -- exactly when the table grows, with no scheduled job to own and no window
  -- where a live answer is in reach: only rows already past their expiry go,
  -- and an expired answer is one the serving path refuses to return anyway.
  delete from acme_challenges where expires_at < extract(epoch from now());

  insert into acme_challenges (host, token, kind, order_id, response, status, expires_at)
  values (p_host, p_token, p_kind, nullif(p_order_id, '')::uuid, p_response,
    coalesce(p_status, 'ACTIVE'), p_expires_at)
  on conflict (host, token) do update
    set kind = excluded.kind,
        order_id = excluded.order_id,
        response = excluded.response,
        status = excluded.status,
        expires_at = excluded.expires_at;
end $$;

-- Every active answer, both kinds, in one call. Fetched once per tick by each
-- edge and served from memory afterwards.
--
-- There used to be a per-token lookup here, called while answering the request.
-- That put a database round trip on a path any unauthenticated client can reach
-- with any host and any token: one request, one query, against the control plane
-- every edge shares. Answers are few and change rarely, so holding them in
-- memory costs nothing and removes the amplification entirely.
create function naru_edge_active_challenges()
returns table (kind text, host text, token text, response text)
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_edge();
  return query
  select c.kind, c.host, c.token, c.response from acme_challenges c
  where c.status = 'ACTIVE'
    and c.expires_at > extract(epoch from now())
  order by c.host, c.token;
end $$;

-- An edge votes only for itself: it is asserting that it holds and validated
-- the certificate, and the other edges act on that.
create function naru_edge_record_cert_validated(p_order_id text, p_edge_id text) returns void
language plpgsql security definer set search_path = public, auth, pg_temp as $$
declare edge text;
begin
  edge := naru_require_edge();
  if edge <> p_edge_id then
    raise exception 'an edge may only record its own validation' using errcode = '42501';
  end if;
  insert into cert_validations (order_id, edge_id) values (p_order_id::uuid, edge)
  on conflict do nothing;
end $$;

create function naru_edge_cert_validations(p_order_id text) returns setof text
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
begin
  perform naru_require_edge();
  return query
  select v.edge_id from cert_validations v where v.order_id = p_order_id::uuid order by v.edge_id;
end $$;

-- ---------------------------------------------------------------------------
-- Administration
-- ---------------------------------------------------------------------------

-- Issuance state for every domain, for the console.
--
-- The ACME tables still have no policy, and this deliberately selects neither
-- `certificate` nor `encrypted_keys`: what an operator needs is whether a host
-- has a working certificate, when it expires, and why it stopped renewing —
-- none of which requires reading the thing itself. Without this the only place
-- that answer existed was the management listener, on a private port, which is
-- to say nowhere a person could look.
--
-- `expected` counts the edges activation is actually waiting for: assigned,
-- active, and recently seen. A `validated` short of it is a renewal in progress
-- or an edge that has gone quiet.
create function naru_admin_certificates()
returns table (
  host text, status text, not_after bigint, error text, retry_at bigint,
  certificate_generation bigint, validated integer, expected integer
)
language plpgsql stable security definer set search_path = public, auth, pg_temp as $$
begin
  if not naru_is_admin() then
    raise exception 'caller is not an administrator' using errcode = '42501';
  end if;
  return query
  select d.host, o.status, o.not_after, o.error, o.retry_at, o.certificate_generation,
         (select count(*) from cert_validations v where v.order_id = o.id)::int,
         (select count(*) from site_edges se join edges e on e.id = se.edge_id
           where se.site_id = d.site_id and e.active
             and e.last_seen_at > now() - naru_edge_liveness_window())::int
  from domains d
  left join lateral (
    select ao.id, ao.status, ao.not_after, ao.error, ao.retry_at, ao.certificate_generation
    from acme_orders ao where ao.host = d.host
    order by ao.certificate_generation desc limit 1
  ) o on true
  order by d.host;
end $$;

-- ---------------------------------------------------------------------------
-- Row level security
-- ---------------------------------------------------------------------------

-- Every table is closed. Edges reach data only through the definer functions
-- above; administrators get direct access for management.
alter table sites             enable row level security;
alter table domains           enable row level security;
alter table upstreams         enable row level security;
alter table edges             enable row level security;
alter table site_edges        enable row level security;
alter table admin_users       enable row level security;
alter table leases            enable row level security;
alter table acme_accounts     enable row level security;
alter table acme_orders       enable row level security;
alter table acme_challenges   enable row level security;
alter table cert_validations  enable row level security;

create policy admin_all on sites      for all to authenticated using (naru_is_admin()) with check (naru_is_admin());
create policy admin_all on domains    for all to authenticated using (naru_is_admin()) with check (naru_is_admin());
create policy admin_all on upstreams  for all to authenticated using (naru_is_admin()) with check (naru_is_admin());
create policy admin_all on edges      for all to authenticated using (naru_is_admin()) with check (naru_is_admin());
create policy admin_all on site_edges for all to authenticated using (naru_is_admin()) with check (naru_is_admin());
create policy admin_read on admin_users for select to authenticated using (naru_is_admin());

-- Coordination and ACME tables have no policy at all: not even an administrator
-- reads them through the API. Certificates are managed by the edges, and the
-- less that is reachable over HTTP the better.

-- `revoke ... from anon, authenticated` is not enough on its own. PostgreSQL
-- grants EXECUTE on a new function to PUBLIC, and both roles inherit PUBLIC, so
-- revoking their own grants leaves every function in this schema callable by an
-- unauthenticated request. Supabase does the mirror image for tables: new tables
-- in `public` are granted to both roles by default, which is why the blanket
-- revoke below has to run after every table above it — and why anything added
-- to this file belongs above this block, never below.
revoke all on all tables in schema public from public, anon, authenticated, naru_edge;
revoke all on all routines in schema public from public, anon, authenticated, naru_edge;
alter default privileges for role postgres in schema public
  revoke all on tables from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on routines from public, anon, authenticated;

-- An administrator manages the fleet, and that is all this reaches. `public_key`
-- is absent from both column lists: an edge enrolls its own identity, and no
-- console session may nominate a sealing recipient. `auth_user_id` can be set
-- once, at creation, and the trigger above refuses to move it afterwards.
grant select, insert, update, delete on sites, domains, upstreams to authenticated;
grant select, insert, update, delete on site_edges to authenticated;
grant select, delete on edges to authenticated;
grant insert (id, auth_user_id) on edges to authenticated;
grant update (active) on edges to authenticated;
grant select on admin_users to authenticated;

-- What a worker session may call. Nothing else in this schema is reachable from
-- one, and the administrator's tables are not granted to it at all.
grant execute on function
  naru_edge_routes(),
  naru_edge_enroll(text, text),
  naru_edge_heartbeat(),
  naru_edge_public_keys(),
  naru_edge_public_keys_for_host(text),
  naru_edge_cert_recipients(text),
  naru_edge_acme_hosts(),
  naru_edge_acquire_lease(text, text, bigint, bigint),
  naru_edge_renew_lease(text, text, bigint, bigint, bigint),
  naru_edge_load_account(text),
  naru_edge_save_account(text, text, jsonb),
  naru_edge_create_order(text, text, text, text),
  naru_edge_load_order(text, text),
  naru_edge_update_order(text, text, text, jsonb, text, bigint, text, integer, bigint),
  naru_edge_upsert_challenge(text, text, text, text, text, text, bigint),
  naru_edge_active_challenges(),
  naru_edge_record_cert_validated(text, text),
  naru_edge_cert_validations(text)
to naru_edge;

-- What a person's session may call. `naru_is_admin` is granted because the
-- policies above evaluate it as the caller.
grant execute on function naru_is_admin(), naru_admin_certificates() to authenticated;

-- The hook runs inside GoTrue's own connection, and nowhere else should be able
-- to ask a question about another user's identity.
grant usage on schema public to supabase_auth_admin;
grant execute on function custom_access_token_hook(jsonb) to supabase_auth_admin;
