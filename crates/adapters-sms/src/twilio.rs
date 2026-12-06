//! Twilio's Programmable Messaging.

use crate::settings::{TwilioOrigin, TwilioSettings};
use crate::{not_accepted, refused, unreachable};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_kernel::{DomainError, HttpClient, HttpRequest, Secret};
use hodor_notification::api::{TextMessage, TextMessageSender};
use std::sync::Arc;

/// Twilio's errors that say the number can never receive the text: not a
/// valid number, a region the account may not send to, a person who
/// replied STOP, not a mobile number.
const REFUSED_FOR_GOOD: [u64; 4] = [21_211, 21_408, 21_610, 21_614];

/// [`TextMessageSender`] through Twilio's Programmable Messaging: `POST
/// {url}/2010-04-01/Accounts/{account}/Messages.json`, a form with `To`,
/// `Body`, and `From` or `MessagingServiceSid`, authenticated with an API
/// key of the account and its secret.
pub struct TwilioSender {
    http: Arc<dyn HttpClient>,
    messages_url: String,
    authorization: Secret<String>,
    origin: TwilioOrigin,
}

impl std::fmt::Debug for TwilioSender {
    /// The authorization is left out: it holds the key's secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwilioSender")
            .field("messages_url", &self.messages_url)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl TwilioSender {
    /// The sender for the account and key of `settings`, speaking through
    /// `http`.
    #[must_use]
    pub fn new(settings: &TwilioSettings, http: Arc<dyn HttpClient>) -> Self {
        let credentials = format!("{}:{}", settings.key, settings.secret.expose());
        Self {
            http,
            messages_url: format!(
                "{}/2010-04-01/Accounts/{}/Messages.json",
                settings.url.trim_end_matches('/'),
                settings.account
            ),
            authorization: Secret::new(format!("Basic {}", STANDARD.encode(credentials))),
            origin: settings.origin.clone(),
        }
    }
}

#[async_trait::async_trait]
impl TextMessageSender for TwilioSender {
    fn provider(&self) -> &'static str {
        "twilio"
    }

    async fn send(&self, text: &TextMessage) -> Result<(), DomainError> {
        let form = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.append_pair("To", &text.to);
            form.append_pair("Body", &text.body);
            match &self.origin {
                TwilioOrigin::From(from) => form.append_pair("From", from),
                TwilioOrigin::MessagingService(service) => {
                    form.append_pair("MessagingServiceSid", service)
                }
            };
            form.finish()
        };
        let request = HttpRequest::post(
            self.messages_url.clone(),
            "application/x-www-form-urlencoded",
            form.into_bytes(),
        )
        .header("authorization", self.authorization.expose().clone())
        .header("accept", "application/json");
        let response = self
            .http
            .send(request)
            .await
            .map_err(|error| unreachable(&error))?;
        if response.is_success() {
            return Ok(());
        }
        // Twilio's own code of the error, a number; never its message,
        // which may repeat the number texted.
        let code = serde_json::from_slice::<serde_json::Value>(&response.body)
            .ok()
            .and_then(|body| body.get("code").and_then(serde_json::Value::as_u64));
        match code {
            Some(code) if response.status == 400 && REFUSED_FOR_GOOD.contains(&code) => {
                Err(refused(format!("twilio {code}")))
            }
            Some(code) => Err(not_accepted(format!(
                "twilio answered {} with {code}",
                response.status
            ))),
            None => Err(not_accepted(format!("twilio answered {}", response.status))),
        }
    }
}
