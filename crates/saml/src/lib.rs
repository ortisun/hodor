//! SAML as computation on text.
//!
//! As a service provider, Hodor writes an [`AuthenticationRequest`] and
//! checks the signed response with [`check_response`]. As an identity
//! provider, it checks a [`login_request`] and signs a [`LoginResponse`]
//! using a caller-supplied signing function. Neither role performs I/O.
//!
//! It is the only crate of the workspace allowed to depend on an XML library
//! (Decision 0019). Responses are read once, by `xml-sec` with both of its
//! parsers, behind a narrow profile of Hodor's own: everything that real
//! identity providers do not send is refused before the signature is looked
//! at. The checks, in order, are in `docs/architecture/contexts/federation.md`;
//! what each must refuse is the attack corpus in
//! `docs/security/saml-attack-corpus.md`, whose cases are the tests of this
//! crate.

mod binding;
mod encryption;
mod idp;
mod key;
mod logout;
mod metadata;
mod names;
mod refusal;
mod request;
mod response;
mod text;

#[cfg(feature = "testing")]
pub mod testing;

pub use binding::BrowserRequest;
pub use encryption::{EncryptedElement, EncryptionKey};
pub use idp::{
    LoginRequest, LoginResponse, NameIdFormat, RsaKey, identity_provider_metadata, login_request,
};
pub use key::{CertificateError, IdentityProviderKey};
pub use logout::{LogoutRedirect, LogoutRequest};
pub use metadata::{
    metadata, metadata_naming, metadata_naming_with_logout, metadata_with_encryption,
    read_service_provider, read_service_provider_with_pins,
};
pub use refusal::{Reason, Refusal};
pub use request::{AuthenticationRequest, request_id};
pub use response::{
    Assertion, Attribute, Expected, MAX_POSTED_BYTES, MAX_RESPONSE_BYTES, ServiceProvider,
    check_response, check_response_during_rollover, check_response_with_decryption,
};
