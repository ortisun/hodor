//! The purge of a deleted tenant: its record, kept by the system tenant,
//! and the report it ends with, signed as a JSON Web Signature.
//!
//! See `docs/architecture/contexts/tenant.md`, "Deletion and the purge",
//! and `docs/decisions/0110-deleting-a-tenant.md`.

use crate::domain::tenant::{Tenant, TenantStatus};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{
    Actor, DomainError, PublicKey, SignatureAlgorithm, SignatureVerifier, TenantId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The `typ` of a signed report's header.
pub const REPORT_TYPE: &str = "hodor-tenant-purge-report";

/// The algorithm every report is signed with.
pub const REPORT_ALGORITHM: &str = "ES256";

/// The end of a tenant's audit chain: its last record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditChainEnd {
    /// The last record's sequence, which is also how many records there
    /// were.
    pub sequence: u64,
    /// The last record's hash.
    pub hash: [u8; 32],
}

/// The record of a purge, one per purged tenant, kept by the system tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPurge {
    /// The purged tenant.
    pub tenant_id: TenantId,
    /// Its slug.
    pub slug: String,
    /// Who scheduled the deletion.
    pub deletion_requested_by: Actor,
    /// When the tenant was marked deleted.
    pub deleted_at: Timestamp,
    /// When the purge began.
    pub started_at: Timestamp,
    /// When it finished; `None` while it runs.
    pub finished_at: Option<Timestamp>,
    /// The rows removed so far, by table.
    pub removed: BTreeMap<String, u64>,
    /// The end of the tenant's audit chain when the purge began.
    pub audit_chain: Option<AuditChainEnd>,
    /// The names of the tenant's keys held where Hodor cannot delete them.
    pub keys_held_elsewhere: Vec<String>,
    /// The signed report, once finished.
    pub report: Option<String>,
    /// Incremented on every stored change.
    pub version: u32,
}

impl TenantPurge {
    /// Opens the record of a tenant's purge, once the tenant is deleted.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error unless the tenant is deleted, and for the
    /// system tenant.
    pub fn start(
        tenant: &Tenant,
        audit_chain: Option<AuditChainEnd>,
        mut keys_held_elsewhere: Vec<String>,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if tenant.is_system() {
            return Err(crate::domain::tenant::system_tenant_protected());
        }
        if tenant.status() != TenantStatus::Deleted {
            return Err(not_deleted());
        }
        let state = tenant.snapshot();
        keys_held_elsewhere.sort();
        keys_held_elsewhere.dedup();
        Ok(Self {
            tenant_id: state.id,
            slug: state.slug.as_str().to_owned(),
            deletion_requested_by: state.deletion_requested_by.unwrap_or(Actor::System),
            deleted_at: state.updated_at,
            started_at: now,
            finished_at: None,
            removed: BTreeMap::new(),
            audit_chain,
            keys_held_elsewhere,
            report: None,
            version: 0,
        })
    }

    /// Whether the purge has finished.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished_at.is_some()
    }

    /// Adds rows removed from a table.
    pub fn add(&mut self, table: &str, rows: u64) {
        *self.removed.entry(table.to_owned()).or_insert(0) += rows;
    }

    /// The rows removed so far, in every table.
    #[must_use]
    pub fn rows(&self) -> u64 {
        self.removed.values().sum()
    }

    /// The report of the purge, finishing at `now`: every table of
    /// `tables`, in that order, with the rows removed from it, and any
    /// other table rows were removed from after them.
    #[must_use]
    pub fn report(&self, tables: &[String], now: Timestamp) -> PurgeReport {
        let mut listed: Vec<TableRows> = tables
            .iter()
            .map(|table| TableRows {
                table: table.clone(),
                rows: self.removed.get(table).copied().unwrap_or(0),
            })
            .collect();
        for (table, rows) in &self.removed {
            if !tables.contains(table) {
                listed.push(TableRows {
                    table: table.clone(),
                    rows: *rows,
                });
            }
        }
        PurgeReport {
            tenant_id: self.tenant_id,
            slug: self.slug.clone(),
            deletion_requested_by: self.deletion_requested_by,
            deleted_at: self.deleted_at,
            purge_started_at: self.started_at,
            purge_finished_at: now,
            tables: listed,
            rows: self.rows(),
            audit_chain: self.audit_chain.map(|end| AuditChain {
                records: end.sequence,
                last_hash: hex(&end.hash),
            }),
            keys_held_elsewhere: self.keys_held_elsewhere.clone(),
        }
    }

    /// Finishes the purge with its signed report.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error if it has finished already.
    pub fn finish(&mut self, signed_report: String, now: Timestamp) -> Result<(), DomainError> {
        if self.is_finished() {
            return Err(DomainError::conflict(
                "tenant.purge_finished",
                "the purge of this tenant has finished already",
            ));
        }
        self.finished_at = Some(now);
        self.report = Some(signed_report);
        Ok(())
    }
}

/// The refusal to purge a tenant that is not deleted.
pub(crate) fn not_deleted() -> DomainError {
    DomainError::conflict(
        "tenant.not_deleted",
        "only a tenant past its deletion date is purged",
    )
}

/// The rows removed from one table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRows {
    /// The table, as `schema.table`.
    pub table: String,
    /// The rows of the tenant removed from it.
    pub rows: u64,
}

/// The end of the tenant's audit chain, as the report writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChain {
    /// The sequence of the last record.
    pub records: u64,
    /// Its hash, SHA-256 in lowercase hexadecimal.
    pub last_hash: String,
}

/// What a purge removed: the payload of the signed report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeReport {
    /// The purged tenant.
    pub tenant_id: TenantId,
    /// Its slug.
    pub slug: String,
    /// Who scheduled the deletion.
    pub deletion_requested_by: Actor,
    /// When the tenant was marked deleted.
    #[serde(with = "time::serde::rfc3339")]
    pub deleted_at: Timestamp,
    /// When the purge began.
    #[serde(with = "time::serde::rfc3339")]
    pub purge_started_at: Timestamp,
    /// When it finished.
    #[serde(with = "time::serde::rfc3339")]
    pub purge_finished_at: Timestamp,
    /// Every tenant table, with the rows removed from it.
    pub tables: Vec<TableRows>,
    /// The total.
    pub rows: u64,
    /// The end of the audit chain, or `None` for a tenant that had none.
    pub audit_chain: Option<AuditChain>,
    /// The names of the tenant's keys in OpenBao.
    pub keys_held_elsewhere: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
}

/// What is signed: the header naming `key_id` and the report's `payload`,
/// each in base64url without padding, joined by a dot (RFC 7515).
#[must_use]
pub fn signing_input(key_id: &str, payload: &[u8]) -> String {
    let header = Header {
        alg: REPORT_ALGORITHM.to_owned(),
        kid: key_id.to_owned(),
        typ: REPORT_TYPE.to_owned(),
    };
    let header = serde_json::to_vec(&header).unwrap_or_default();
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    )
}

/// The compact form of a signed report: the signing input and the
/// signature in base64url without padding.
#[must_use]
pub fn compact(signing_input: &str, signature: &[u8]) -> String {
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// A signed report, read but not yet checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReport {
    /// The key version that signed it, as its `kid` names it.
    pub key_id: String,
    /// The report.
    pub report: PurgeReport,
    signing_input: String,
    signature: Vec<u8>,
}

impl SignedReport {
    /// Reads a signed report in compact form.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error, `tenant.purge_report_unreadable`, for
    /// anything that is not a report of this form, signed with ES256.
    pub fn parse(compact: &str) -> Result<Self, DomainError> {
        let unreadable = || {
            DomainError::invalid(
                "tenant.purge_report_unreadable",
                "the report is not a signed report of a purge",
            )
        };
        let mut parts = compact.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(unreadable());
        };
        let decoded_header: Header = URL_SAFE_NO_PAD
            .decode(header)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(unreadable)?;
        if decoded_header.alg != REPORT_ALGORITHM || decoded_header.typ != REPORT_TYPE {
            return Err(unreadable());
        }
        let report: PurgeReport = URL_SAFE_NO_PAD
            .decode(payload)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .ok_or_else(unreadable)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| unreadable())?;
        Ok(Self {
            key_id: decoded_header.kid,
            report,
            signing_input: format!("{header}.{payload}"),
            signature,
        })
    }

    /// Whether the report was signed by the holder of `key`.
    #[must_use]
    pub fn verify(&self, key: &PublicKey, verifier: &dyn SignatureVerifier) -> bool {
        verifier.verify(
            SignatureAlgorithm::Es256,
            key,
            self.signing_input.as_bytes(),
            &self.signature,
        )
    }
}

/// Bytes in lowercase hexadecimal.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::slug::Slug;
    use time::Duration;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn deleted() -> Tenant {
        let mut tenant = Tenant::create(Slug::parse("acme").expect("slug"), "Acme", NOW)
            .expect("create")
            .0;
        tenant.activate(NOW).expect("activate");
        tenant
            .schedule_deletion(Some(Duration::days(1)), Actor::System, NOW)
            .expect("schedule");
        tenant
            .mark_deleted(NOW + Duration::days(1))
            .expect("delete");
        tenant
    }

    /// Checks signatures by comparing them with the signing input
    /// reversed: enough to see which bytes are signed.
    struct Reversed;

    impl SignatureVerifier for Reversed {
        fn verify(
            &self,
            algorithm: SignatureAlgorithm,
            _key: &PublicKey,
            message: &[u8],
            signature: &[u8],
        ) -> bool {
            algorithm == SignatureAlgorithm::Es256
                && message.iter().rev().copied().collect::<Vec<u8>>() == signature
        }
    }

    fn key() -> PublicKey {
        PublicKey::P256 {
            x: vec![1; 32],
            y: vec![2; 32],
        }
    }

    #[test]
    fn only_a_deleted_tenant_that_is_not_the_system_tenant_is_purged() {
        let mut active = Tenant::create(Slug::parse("acme").expect("slug"), "Acme", NOW)
            .expect("create")
            .0;
        active.activate(NOW).expect("activate");
        let error = TenantPurge::start(&active, None, Vec::new(), NOW).expect_err("not deleted");
        assert_eq!(error.code(), "tenant.not_deleted");

        let system = Tenant::create(Slug::system(), "System", NOW)
            .expect("create")
            .0;
        let error = TenantPurge::start(&system, None, Vec::new(), NOW).expect_err("system");
        assert_eq!(error.code(), "tenant.system_tenant_protected");

        let purge = TenantPurge::start(&deleted(), None, Vec::new(), NOW).expect("start");
        assert_eq!(purge.slug, "acme");
        assert_eq!(purge.deleted_at, NOW + Duration::days(1));
        assert!(!purge.is_finished());
    }

    #[test]
    fn the_report_lists_every_table_in_order_with_its_rows() {
        let mut purge = TenantPurge::start(
            &deleted(),
            Some(AuditChainEnd {
                sequence: 3,
                hash: [0xab; 32],
            }),
            vec!["tenant-b".to_owned(), "tenant-a".to_owned()],
            NOW,
        )
        .expect("start");
        purge.add("identity.user", 2);
        purge.add("audit.record", 3);
        purge.add("identity.user", 1);
        let tables = [
            "identity.user".to_owned(),
            "keys.key_version".to_owned(),
            "audit.record".to_owned(),
        ];
        let report = purge.report(&tables, NOW + Duration::days(2));
        assert_eq!(
            report.tables,
            vec![
                TableRows {
                    table: "identity.user".to_owned(),
                    rows: 3
                },
                TableRows {
                    table: "keys.key_version".to_owned(),
                    rows: 0
                },
                TableRows {
                    table: "audit.record".to_owned(),
                    rows: 3
                },
            ]
        );
        assert_eq!(report.rows, 6);
        assert_eq!(
            report.audit_chain,
            Some(AuditChain {
                records: 3,
                last_hash: "ab".repeat(32)
            })
        );
        assert_eq!(report.keys_held_elsewhere, ["tenant-a", "tenant-b"]);
        assert_eq!(report.purge_finished_at, NOW + Duration::days(2));
    }

    #[test]
    fn a_signed_report_reads_back_and_verifies_and_a_changed_one_does_not() {
        let purge = TenantPurge::start(&deleted(), None, Vec::new(), NOW).expect("start");
        let report = purge.report(&["identity.user".to_owned()], NOW);
        let payload = serde_json::to_vec(&report).expect("payload");
        let input = signing_input("key-1", &payload);
        let signature: Vec<u8> = input.as_bytes().iter().rev().copied().collect();
        let signed = compact(&input, &signature);

        let read = SignedReport::parse(&signed).expect("parse");
        assert_eq!(read.key_id, "key-1");
        assert_eq!(read.report, report);
        assert!(read.verify(&key(), &Reversed));

        let mut changed = report.clone();
        changed.rows = 1_000;
        let forged = compact(
            &signing_input("key-1", &serde_json::to_vec(&changed).expect("payload")),
            &signature,
        );
        assert!(
            !SignedReport::parse(&forged)
                .expect("parse")
                .verify(&key(), &Reversed)
        );
    }

    #[test]
    fn anything_else_is_not_a_signed_report() {
        let payload = URL_SAFE_NO_PAD.encode(b"{}");
        let other_type = format!(
            "{}.{payload}.c2ln",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"k","typ":"JWT"}"#)
        );
        let none = format!(
            "{}.{payload}.",
            URL_SAFE_NO_PAD
                .encode(br#"{"alg":"none","kid":"k","typ":"hodor-tenant-purge-report"}"#)
        );
        for text in ["", "a.b", "a.b.c.d", other_type.as_str(), none.as_str()] {
            let error = SignedReport::parse(text).expect_err("not a report");
            assert_eq!(error.code(), "tenant.purge_report_unreadable");
        }
    }

    #[test]
    fn a_purge_finishes_once() {
        let mut purge = TenantPurge::start(&deleted(), None, Vec::new(), NOW).expect("start");
        purge.finish("signed".to_owned(), NOW).expect("finish");
        assert!(purge.is_finished());
        assert_eq!(
            purge
                .finish("again".to_owned(), NOW)
                .expect_err("finished")
                .code(),
            "tenant.purge_finished"
        );
    }
}
