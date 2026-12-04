//! What a person reads and does on their own account pages: the
//! applications signed in with each of their sessions, signing one out of
//! a session, and the history of their consents. See
//! `docs/architecture/contexts/oauth.md`, "Signing an application out of a
//! session" and "The history a person reads".

use super::{ConsentService, shown_name};
use crate::domain::client::ClientId;
use crate::domain::consent::ConsentHistoryEntry;
use crate::domain::event::OauthEvent;
use crate::domain::openid::OPENID_SCOPE;
use hodor_kernel::{Caller, DomainError, TenantContext, UnitOfWork, UserId};
use hodor_session::api::SessionId;
use std::collections::BTreeMap;

/// How many entries of the history a person reads, the latest.
pub const HISTORY_READ: usize = 100;

/// The reason the grants of an application signed out are revoked with.
pub const SIGNED_OUT: &str = "signed_out";

/// An application signed in with a session, as the sessions page names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInApplication {
    /// The client.
    pub client_id: ClientId,
    /// Its application's name, or a registered client's own name.
    pub application: String,
}

/// An entry of the history of a person's consents, with the client named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadHistoryEntry {
    /// The entry.
    pub entry: ConsentHistoryEntry,
    /// The client's name as the list of consents names it; empty for a
    /// client removed since.
    pub application: String,
}

fn not_signed_in() -> DomainError {
    DomainError::not_found(
        "oauth.application_not_signed_in",
        "this application is not signed in with this session",
    )
}

impl ConsentService {
    async fn named(
        &self,
        uow: &mut dyn UnitOfWork,
        client_id: ClientId,
    ) -> Result<Option<String>, DomainError> {
        let Some(client) = self.ports.clients.get(uow, client_id).await? else {
            return Ok(None);
        };
        Ok(Some(
            self.ports
                .applications
                .get(uow, client.application_id())
                .await?
                .map(|application| shown_name(&client, application.name()))
                .unwrap_or_default(),
        ))
    }

    /// The applications signed in with each of `sessions`, the person's:
    /// the clients with an active grant of theirs made in the session whose
    /// scopes hold `openid`, each once, ordered by name. A session with
    /// none has an empty list.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn applications_of_sessions(
        &self,
        tenant: &TenantContext,
        user: UserId,
        sessions: &[SessionId],
    ) -> Result<BTreeMap<SessionId, Vec<SignedInApplication>>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut clients: BTreeMap<SessionId, Vec<ClientId>> = sessions
            .iter()
            .map(|session| (*session, Vec::new()))
            .collect();
        for grant in self.ports.grants.list_active_of(uow.as_mut(), user).await? {
            if !grant.scopes.iter().any(|scope| scope == OPENID_SCOPE) {
                continue;
            }
            if let Some(of_session) = clients.get_mut(&grant.session_id)
                && !of_session.contains(&grant.client_id)
            {
                of_session.push(grant.client_id);
            }
        }
        let mut names: BTreeMap<ClientId, Option<String>> = BTreeMap::new();
        let mut answered = BTreeMap::new();
        for (session, of_session) in clients {
            let mut applications = Vec::with_capacity(of_session.len());
            for client_id in of_session {
                let name = match names.get(&client_id) {
                    Some(name) => name.clone(),
                    None => {
                        let name = self.named(uow.as_mut(), client_id).await?;
                        names.insert(client_id, name.clone());
                        name
                    }
                };
                if let Some(application) = name {
                    applications.push(SignedInApplication {
                        client_id,
                        application,
                    });
                }
            }
            applications.sort_by(|a, b| {
                a.application
                    .cmp(&b.application)
                    .then(a.client_id.cmp(&b.client_id))
            });
            answered.insert(session, applications);
        }
        Ok(answered)
    }

    /// Signs `client` out of `session`, the person's: revokes every active
    /// grant of the person for the client made in that session, with the
    /// reason `signed_out`, and records `oauth.application_signed_out`. The
    /// caller has checked that the session is the person's and active.
    ///
    /// # Errors
    ///
    /// Returns `oauth.application_not_signed_in` when the client has no
    /// active grant of the person in the session that holds `openid`, and
    /// an error if storage fails.
    pub async fn sign_out_application(
        &self,
        tenant: &TenantContext,
        user: UserId,
        session: SessionId,
        client: ClientId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let grants: Vec<_> = self
            .ports
            .grants
            .list_active_for(uow.as_mut(), user, client)
            .await?
            .into_iter()
            .filter(|grant| grant.session_id == session)
            .collect();
        if !grants
            .iter()
            .any(|grant| grant.scopes.iter().any(|scope| scope == OPENID_SCOPE))
        {
            return Err(not_signed_in());
        }
        let mut events = vec![OauthEvent::ApplicationSignedOut {
            client_id: client,
            user_id: user,
            session_id: session,
        }];
        for mut grant in grants {
            if let Some(event) = grant.revoke(SIGNED_OUT, now) {
                self.ports.grants.update(uow.as_mut(), &grant).await?;
                events.push(event);
            }
        }
        self.record(uow.as_mut(), caller, &events)?;
        uow.commit().await
    }

    /// The person's latest [`HISTORY_READ`] entries of the history of their
    /// consents, newest first, each with its client named.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn history(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Vec<ReadHistoryEntry>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let entries = self
            .ports
            .consents
            .history_of(uow.as_mut(), user, HISTORY_READ)
            .await?;
        let mut names: BTreeMap<ClientId, String> = BTreeMap::new();
        let mut read = Vec::with_capacity(entries.len());
        for entry in entries {
            let application = match names.get(&entry.client_id) {
                Some(name) => name.clone(),
                None => {
                    let name = self
                        .named(uow.as_mut(), entry.client_id)
                        .await?
                        .unwrap_or_default();
                    names.insert(entry.client_id, name.clone());
                    name
                }
            };
            read.push(ReadHistoryEntry { entry, application });
        }
        Ok(read)
    }
}
