//! The worker's jobs of a provider's lifecycle: `provider_policies`, every
//! ten seconds, applies the disable policies being run, a batch of 100
//! people of each provider at a time; `mapped_groups`, every minute, takes
//! away the memberships a provider gave that none of its mappings backs any
//! more. Each finds its work across tenants through the platform
//! connection, then does it in the tenant, as the application role. See
//! `docs/architecture/contexts/federation.md`, "Disabling a provider" and
//! "Groups from a provider".

use hodor_adapters_postgres::ProviderLifecycleWork;
use hodor_federation::api::FederationService;
use hodor_kernel::DomainError;
use opentelemetry::KeyValue;
use opentelemetry::metrics::Counter;
use std::time::Duration;
use tokio::sync::watch;

/// How often `provider_policies` looks for runs.
pub(crate) const POLICIES_EVERY: Duration = Duration::from_secs(10);
/// How often `mapped_groups` looks for memberships no mapping backs.
pub(crate) const MAPPED_GROUPS_EVERY: Duration = Duration::from_secs(60);

/// The two jobs, over the federation context's use cases.
#[derive(Clone)]
pub(crate) struct ProviderLifecycle {
    pub(crate) work: ProviderLifecycleWork,
    pub(crate) federation: FederationService,
}

/// What one pass of a job did.
#[derive(Debug, Default)]
struct Pass {
    /// The people it reached.
    people: u64,
    /// The tenants where it failed, with why.
    failures: Vec<DomainError>,
}

impl ProviderLifecycle {
    /// One batch of each run of a disable policy.
    async fn apply_policies(&self) -> Result<Pass, DomainError> {
        let mut pass = Pass::default();
        for (tenant, provider) in self.work.policy_runs().await? {
            match self.federation.apply_policy(&tenant, provider).await {
                Ok(Some(progress)) => pass.people += u64::from(progress.people),
                // Another worker holds it, or it finished meanwhile.
                Ok(None) => {}
                Err(error) => pass.failures.push(error),
            }
        }
        Ok(pass)
    }

    /// One batch of the memberships no mapping backs, in each tenant that
    /// has some.
    async fn take_away_unbacked(&self) -> Result<Pass, DomainError> {
        let mut pass = Pass::default();
        for tenant in self.work.tenants_with_unbacked().await? {
            match self.federation.take_away_unbacked(&tenant).await {
                Ok(people) => pass.people += u64::from(people),
                Err(error) => pass.failures.push(error),
            }
        }
        Ok(pass)
    }
}

/// Runs both jobs until asked to stop: each now, then after its pause; a
/// run of a policy goes a batch further at each pass. Without root keys
/// there are no providers, so nothing to do.
pub(crate) async fn lifecycle_loop(
    lifecycle: Option<&ProviderLifecycle>,
    mut stopped: watch::Receiver<bool>,
) {
    let Some(lifecycle) = lifecycle else {
        return;
    };
    let meter = opentelemetry::global::meter("hodor.worker");
    let passes: Counter<u64> = meter
        .u64_counter("hodor.providers.lifecycle.passes")
        .with_description("Passes of the jobs of providers' lifecycle, by job and outcome")
        .build();
    let reached: Counter<u64> = meter
        .u64_counter("hodor.providers.lifecycle.people")
        .with_description("People reached by the jobs of providers' lifecycle, by job")
        .build();
    let ticks_per_mapped_pass =
        u32::try_from(MAPPED_GROUPS_EVERY.as_secs() / POLICIES_EVERY.as_secs()).unwrap_or(1);
    let mut tick: u32 = 0;

    while !*stopped.borrow() {
        let mut jobs: Vec<&'static str> = vec!["provider_policies"];
        if tick.is_multiple_of(ticks_per_mapped_pass) {
            jobs.push("mapped_groups");
        }
        for job in jobs {
            let outcome = match job {
                "provider_policies" => lifecycle.apply_policies().await,
                _ => lifecycle.take_away_unbacked().await,
            };
            let name = KeyValue::new("job", job);
            match outcome {
                Ok(pass) => {
                    let failed = !pass.failures.is_empty();
                    passes.add(
                        1,
                        &[
                            name.clone(),
                            KeyValue::new("outcome", if failed { "error" } else { "ok" }),
                        ],
                    );
                    reached.add(pass.people, std::slice::from_ref(&name));
                    if pass.people > 0 {
                        tracing::info!(job, people = pass.people, "provider lifecycle pass");
                    }
                    for error in &pass.failures {
                        tracing::warn!(
                            job,
                            code = error.code(),
                            detail = ?error.detail(),
                            "provider lifecycle failed in a tenant"
                        );
                    }
                }
                Err(error) => {
                    passes.add(1, &[name, KeyValue::new("outcome", "error")]);
                    tracing::warn!(
                        job,
                        code = error.code(),
                        detail = ?error.detail(),
                        "provider lifecycle pass failed"
                    );
                }
            }
        }
        tick = tick.wrapping_add(1);
        tokio::select! {
            () = tokio::time::sleep(POLICIES_EVERY) => {}
            _ = stopped.changed() => {}
        }
    }
}
