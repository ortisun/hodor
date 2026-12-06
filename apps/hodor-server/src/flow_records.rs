//! The bound on each record of report-only, which the authentication
//! context leaves to the server: it has no clock of its own to time work
//! with, nor metrics to count what it drops.
//!
//! See `docs/architecture/contexts/authentication.md`, "Report-only".

use hodor_authentication::api::{RecordBudget, RecordWork};
use hodor_kernel::DomainError;
use opentelemetry::KeyValue;
use opentelemetry::metrics::Counter;
use std::sync::OnceLock;

/// Each record within its time, on the server's runtime; a record not made
/// is counted in `hodor.authentication.flow_report.skipped` and logged
/// with its reason alone, nothing about the person.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ServerRecordBudget;

fn skipped_records() -> &'static Counter<u64> {
    static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        opentelemetry::global::meter("hodor.server")
            .u64_counter("hodor.authentication.flow_report.skipped")
            .with_description(
                "Sign-ins of a tenant's flow in report-only left unrecorded, because recording \
                 failed or took longer than its budget, by reason",
            )
            .build()
    })
}

#[async_trait::async_trait]
impl RecordBudget for ServerRecordBudget {
    async fn within(
        &self,
        budget: std::time::Duration,
        work: RecordWork<'_>,
    ) -> Option<Result<(), DomainError>> {
        tokio::time::timeout(budget, work).await.ok()
    }

    fn skipped(&self, reason: &str) {
        skipped_records().add(1, &[KeyValue::new("reason", reason.to_owned())]);
        tracing::warn!(
            reason,
            "a sign-in of the flow in report-only was not recorded"
        );
    }
}
