//! Shared kernel of Hodor.
//!
//! A type belongs here only if at least three bounded contexts need it and it
//! carries no business rule owned by a single context. See
//! `docs/decisions/0002-crate-consolidation.md`.

pub mod clock;
pub mod encryption;
pub mod error;
pub mod event;
pub mod http;
pub mod id;
pub mod list;
pub mod origin;
pub mod page;
pub mod random;
pub mod sealing;
pub mod secret;
pub mod signature;
pub mod tenant;
pub mod uow;

pub use clock::{Clock, SystemClock, Timestamp, to_the_microsecond};
pub use encryption::{
    ContentEncryption, EncryptedObject, JsonWebEncryption, KeyManagement, RecipientKey,
};
pub use error::{DomainError, ErrorKind};
pub use event::{Actor, Caller, DomainEvent, EventEnvelope, EventHandler, EventMetadata};
pub use http::{DestinationCheck, HttpClient, HttpMethod, HttpRequest, HttpResponse};
pub use id::{
    ClientActorId, CorrelationId, EventId, GroupId, OrganizationId, ParseIdError, TenantId, UserId,
};
pub use page::{Cursor, Page, PageRequest};
pub use random::{Digest, RandomSource};
pub use sealing::{SealedSecret, SecretBox};
pub use secret::Secret;
pub use signature::{PublicKey, SignatureAlgorithm, SignatureVerifier};
pub use tenant::TenantContext;
pub use uow::{UnitOfWork, UnitOfWorkFactory};

/// Re-exports used by this crate's macros. Not part of the public API.
#[doc(hidden)]
pub mod __private {
    pub use serde;
    pub use uuid;
}
