//! Certificate issuance, shared across an active-active edge fleet.
//!
//! Every edge terminates TLS for every host, so every edge needs every private
//! key — while the control plane that coordinates them must never hold one in
//! the clear. That shapes the whole subsystem:
//!
//! * [`identity`] — each edge's X25519 keypair. The private half never leaves.
//! * [`hpke`] / [`secrets`] — keys are sealed once per edge, so the database
//!   stores only ciphertext that no single party can open.
//! * [`lease`] — a fenced lease elects one issuer, so N edges do not order N
//!   certificates for the same host.
//! * [`store`] — every remote transition is persisted before the next begins,
//!   so an interrupted issuance is resumed rather than restarted.
//! * [`ca`] — the CA itself. RFC 8555 is `instant-acme`'s job; what is here is
//!   the seam naru's coordination drives it through, and the challenge answers
//!   it must be able to serve.
//! * [`cert`] — CSRs and chain validation, which stay naru's because every edge
//!   re-validates before it will activate anything.
//! * [`issue`] — the resumable issuance state machine.
//! * [`control`] — the loop every edge runs: renew the lease, issue if it holds
//!   it, and take part in activation either way.
//! * [`activate`] — a certificate goes live only once every edge serving that
//!   host holds and has validated it.

pub mod activate;
pub mod ca;
pub mod cert;
pub mod control;
pub mod hpke;
pub mod identity;
pub mod issue;
pub mod lease;
pub mod secrets;
pub mod store;
