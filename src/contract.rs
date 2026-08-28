//! Accepted Supabase response shapes and whether production types still fit them.
//!
//! The files under `contract/` are captured RPC results rather than hand-written
//! examples, and their combined digest is pinned here. That makes a field that
//! stopped arriving, changed type, or changed name fail before deployment.
//!
//! What this cannot catch is a column Supabase adds that these types
//! ignore; serde is happy to skip it. What it does catch is the direction that
//! breaks an edge: a field that stopped arriving, changed type, or changed name.

use crate::control::RouteRow;

const ROUTES: &str = include_str!("../contract/naru_edge_routes.json");
const PUBLIC_KEYS: &str = include_str!("../contract/naru_edge_public_keys.json");
const CHALLENGES: &str = include_str!("../contract/naru_edge_active_challenges.json");
const ACME_HOSTS: &str = include_str!("../contract/naru_edge_acme_hosts.json");

/// Concatenated in the order the capture script writes them.
const CONTRACT_SHA256: &str = "8771fbae9a40f2e35a8fc5c5a200deb966cd0465ea5e9f5769599d9294559a86";

#[test]
fn the_contract_files_have_the_reviewed_digest() {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // `cat contract/*.json` — shell glob order, which is lexical.
    for file in [ACME_HOSTS, CHALLENGES, PUBLIC_KEYS, ROUTES] {
        hasher.update(file.as_bytes());
    }
    assert_eq!(
        hex::encode(hasher.finalize()),
        CONTRACT_SHA256,
        "contract/ changed; review the captured responses and update the digest"
    );
}

#[test]
fn the_routing_table_still_deserializes() {
    let rows: Vec<RouteRow> = serde_json::from_str(ROUTES).expect("naru_edge_routes");
    let row = rows.first().expect("the capture seeds one route");

    assert_eq!(row.host, "contract.example");
    assert_eq!(row.pattern, "/api/*");
    assert_eq!(row.upstream, "https://origin.example/v1");
    assert!(row.strip_prefix);
    assert!(!row.preserve_host);
    // Deliberately non-default in the capture: a column that stopped arriving
    // would otherwise land on a plausible-looking default and say nothing.
    assert_eq!(row.timeout_ms, 12_345);
    assert_eq!(row.max_concurrent, 7);
    assert_eq!(
        row.request_headers
            .get("x-origin-key")
            .and_then(Option::as_deref),
        Some("contract")
    );
    assert_eq!(row.request_headers.get("x-remove-client"), Some(&None));
    assert_eq!(
        row.response_headers
            .get("referrer-policy")
            .and_then(Option::as_deref),
        Some("no-referrer")
    );
    assert_eq!(
        row.response_headers
            .get("strict-transport-security")
            .and_then(Option::as_deref),
        Some("max-age=31536000")
    );
    assert_eq!(
        row.response_headers.get("x-remove-from-origin"),
        Some(&None)
    );
}

/// The three ACME reads, in the shapes `acme/` expects to find them.
#[test]
fn the_acme_reads_still_deserialize() {
    let keys: Vec<crate::acme::store::EdgeKey> =
        serde_json::from_str(PUBLIC_KEYS).expect("naru_edge_public_keys");
    let key = keys.first().expect("the capture seeds one edge");
    assert_eq!(key.edge_id, "edge-a");
    // Base64 on the wire, bytes here — the transformation is part of the
    // contract and is exactly the kind of thing a schema change silently breaks.
    assert_eq!(key.public_key, vec![0xab; 32]);

    #[derive(serde::Deserialize)]
    struct Challenge {
        kind: String,
        host: String,
        token: String,
        response: String,
    }
    let challenges: Vec<Challenge> =
        serde_json::from_str(CHALLENGES).expect("naru_edge_active_challenges");
    let challenge = challenges.first().expect("the capture seeds one challenge");
    assert_eq!(challenge.kind, "http-01");
    assert_eq!(challenge.host, "contract.example");
    assert_eq!(challenge.token, "tok");
    assert_eq!(challenge.response, "tok.key-authorization");

    #[derive(serde::Deserialize)]
    struct Host {
        host: String,
    }
    let hosts: Vec<Host> = serde_json::from_str(ACME_HOSTS).expect("naru_edge_acme_hosts");
    assert_eq!(
        hosts.first().map(|h| h.host.as_str()),
        Some("contract.example")
    );
}
