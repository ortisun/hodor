//! The ping and push modes of backchannel authentication: the outbox
//! handler that makes a notification when the person answers a request,
//! and the worker's use case that sends it.
//!
//! See `docs/architecture/contexts/oauth.md`, "Ping and push", and
//! Decision 0101.

pub(crate) mod fan_out;
pub(crate) mod ports;
pub(crate) mod sender;
