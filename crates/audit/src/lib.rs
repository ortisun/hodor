//! The audit context.
//!
//! Keeps the record of what happened: every event any context announces
//! becomes one audit record, written once and never changed. The records
//! of a tenant are chained, so that changing or removing one of them can
//! be noticed. They are searched, cut from the start of the chain by the
//! tenant's retention, exported, and their latest hashes written outside
//! the database.
//!
//! The specification is `docs/architecture/contexts/audit.md`; this crate
//! follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::ports::AuditLog;
    pub use crate::application::service::{
        AuditExport, AuditHandler, AuditService, CHAIN_CUT, EXPORTED,
    };
    pub use crate::domain::about::{
        MOST_RECORDS_ABOUT_A_PERSON, RecordAboutPerson, RecordsAbout, about_person,
    };
    pub use crate::domain::export::{
        EXPORT_FORMAT, EXPORT_LIMIT, ExportStart, ExportVerification, KeptHash, end_line,
        export_unreadable, hash_from_hex, hex, kept_hashes_unreadable, record_line, start_line,
        verify_export,
    };
    pub use crate::domain::query::{ActionFilter, AuditQuery, FILTERS, Network, parse_actor};
    pub use crate::domain::record::{
        AuditRecord, ChainAnchor, ChainBreak, ChainHead, Verification, Verifier,
    };
    pub use crate::domain::signal::{
        SELF_SERVICE_ACTIONS, SELF_SERVICE_CONTEXTS, Signal, SignalCount, hour_of,
        is_administrative, is_self_service, self_service_actions,
    };
}
