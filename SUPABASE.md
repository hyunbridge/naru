# Supabase interface

naru reads routing and ACME coordination state through the Supabase backend RPC interface.
Configure it with all four variables below:

```text
NARU_SUPABASE_URL=https://example.supabase.co
NARU_SUPABASE_PUBLISHABLE_KEY=...
NARU_AUTH_EMAIL=...
NARU_AUTH_PASSWORD=...
```

The variables are all-or-nothing. Naru polls `naru_edge_routes`
and uses the remaining `naru_edge_*` RPCs for enrollment, leases, ACME orders,
challenges, and encrypted key recipients.

Responses are bounded and validated before use. The request-serving path only
reads the current in-memory table; it never performs an RPC.

The JSON files under `contract/` capture the accepted response shapes. Their
digest is pinned by the test suite so an accidental fixture change is visible.
