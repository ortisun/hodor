//! A relay of the operator's.

use crate::settings::RelaySettings;
use crate::{not_accepted, refused, unreachable};
use hodor_kernel::{DomainError, HttpClient, HttpRequest, Secret};
use hodor_notification::api::{TextMessage, TextMessageSender};
use std::sync::Arc;

/// [`TextMessageSender`] through a relay of the operator's: `POST {url}`
/// with a bearer token and a JSON body, `{"message_id", "to", "from",
/// "body"}`, `from` only when a sender is set. The relay speaks to
/// whichever provider the operator has a contract with.
pub struct RelaySender {
    http: Arc<dyn HttpClient>,
    url: String,
    authorization: Secret<String>,
    from: Option<String>,
}

impl std::fmt::Debug for RelaySender {
    /// The authorization is left out: it holds the relay's token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelaySender")
            .field("url", &self.url)
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

impl RelaySender {
    /// The sender for the relay of `settings`, speaking through `http`.
    #[must_use]
    pub fn new(settings: &RelaySettings, http: Arc<dyn HttpClient>) -> Self {
        Self {
            http,
            url: settings.url.clone(),
            authorization: Secret::new(format!("Bearer {}", settings.token.expose())),
            from: settings.from.clone(),
        }
    }
}

#[async_trait::async_trait]
impl TextMessageSender for RelaySender {
    fn provider(&self) -> &'static str {
        "http"
    }

    async fn send(&self, text: &TextMessage) -> Result<(), DomainError> {
        let mut body = serde_json::json!({
            "message_id": text.message_id.to_string(),
            "to": text.to,
            "body": text.body,
        });
        if let Some(from) = &self.from {
            body["from"] = serde_json::Value::String(from.clone());
        }
        let request = HttpRequest::post(
            self.url.clone(),
            "application/json",
            body.to_string().into_bytes(),
        )
        .header("authorization", self.authorization.expose().clone());
        let response = self
            .http
            .send(request)
            .await
            .map_err(|error| unreachable(&error))?;
        match response.status {
            200..=299 => Ok(()),
            422 => Err(refused("relay 422".to_owned())),
            status => Err(not_accepted(format!("relay answered {status}"))),
        }
    }
}
