-- Local development only. `supabase db reset` applies this after migrations.
-- Both users use the password `naru-local-dev`; never apply this file to a
-- hosted or production project.

insert into auth.users(id, instance_id, aud, role, email, encrypted_password,
  email_confirmed_at, created_at, updated_at, raw_app_meta_data, raw_user_meta_data,
  confirmation_token, recovery_token, email_change, email_change_token_new,
  email_change_token_current, phone_change, phone_change_token, reauthentication_token)
values
  ('10000000-0000-4000-8000-000000000001', '00000000-0000-0000-0000-000000000000',
    'authenticated', 'authenticated', 'operator@example.com',
    extensions.crypt('naru-local-dev', extensions.gen_salt('bf')),
    now(), now(), now(), '{"provider":"email","providers":["email"]}', '{}',
    '', '', '', '', '', '', '', ''),
  ('10000000-0000-4000-8000-000000000002', '00000000-0000-0000-0000-000000000000',
    'authenticated', 'authenticated', 'edge-1@example.com',
    extensions.crypt('naru-local-dev', extensions.gen_salt('bf')),
    now(), now(), now(), '{"provider":"email","providers":["email"]}', '{}',
    '', '', '', '', '', '', '', '')
on conflict (id) do nothing;

insert into auth.identities(provider_id, user_id, identity_data, provider, created_at, updated_at)
select u.id::text, u.id,
  jsonb_build_object('sub', u.id::text, 'email', u.email, 'email_verified', true),
  'email', now(), now()
from auth.users u
where u.id in (
  '10000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000002'
)
on conflict (provider_id, provider) do nothing;

insert into public.admin_users(user_id)
values ('10000000-0000-4000-8000-000000000001')
on conflict (user_id) do nothing;

insert into public.sites(id, name)
values ('10000000-0000-4000-8000-000000000010', 'local example')
on conflict (id) do nothing;

insert into public.naru_site_settings(site_id)
values ('10000000-0000-4000-8000-000000000010')
on conflict (site_id) do nothing;

insert into public.domains(site_id, host)
values ('10000000-0000-4000-8000-000000000010', 'local.example')
on conflict (host) do nothing;

insert into public.upstreams(site_id, priority, pattern, url)
select '10000000-0000-4000-8000-000000000010', 0, '/*', 'https://example.com'
where not exists (
  select 1 from public.upstreams
  where site_id = '10000000-0000-4000-8000-000000000010' and priority = 0
);

-- The edge row must exist before its first login. The access-token hook uses
-- this binding to put the session in the naru_edge database role.
insert into public.edges(id, auth_user_id)
values ('edge-1', '10000000-0000-4000-8000-000000000002')
on conflict (id) do nothing;

insert into public.site_edges(site_id, edge_id)
values ('10000000-0000-4000-8000-000000000010', 'edge-1')
on conflict (site_id, edge_id) do nothing;
