//! The built-in templates and how they become a message.
//!
//! A template is a subject and a body in plain text with named
//! placeholders, written as `{name}`.

use hodor_kernel::DomainError;
use std::collections::BTreeMap;

/// Which message is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Template {
    /// A person must prove control of an email address.
    EmailVerification,
    /// Someone tried to register with an address that already has an account.
    AlreadyRegistered,
    /// A person asked to choose a new password.
    PasswordRecovery,
    /// A password was changed.
    PasswordChanged,
    /// A person is invited to join an organization.
    OrganizationInvitation,
    /// A person asked for a code to sign in with.
    SignInCode,
    /// A person asked for a link to sign in with.
    SignInLink,
    /// An application asked, through the backchannel, for the person's
    /// approval of a sign-in. Never carries the hint, the binding message
    /// or a credential.
    BackchannelAuthenticationRequest,
    /// A person, or an administrator for them, asked to make this address
    /// the account's.
    EmailChangeVerification,
    /// A person asked to move their account to this address, which another
    /// account has. Carries no link.
    EmailInUse,
    /// The account's address was replaced; sent to the previous one.
    EmailChanged,
    /// A second factor was put in use for the account. Names nothing of
    /// the factor.
    SecondFactorAdded,
    /// The person asked for their account's deletion: when it is carried
    /// out, and that signing in before then keeps the account.
    AccountDeletionRequested,
    /// An alert of the webhooks context was raised; sent to each of the
    /// tenant's security contacts. Names the alert, never what its event
    /// carries.
    SecurityAlert,
}

impl Template {
    /// Every template.
    pub const ALL: [Self; 14] = [
        Self::EmailVerification,
        Self::AlreadyRegistered,
        Self::PasswordRecovery,
        Self::PasswordChanged,
        Self::OrganizationInvitation,
        Self::SignInCode,
        Self::SignInLink,
        Self::BackchannelAuthenticationRequest,
        Self::EmailChangeVerification,
        Self::EmailInUse,
        Self::EmailChanged,
        Self::SecondFactorAdded,
        Self::AccountDeletionRequested,
        Self::SecurityAlert,
    ];

    /// The name the template is stored and reported under.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::EmailVerification => "email_verification",
            Self::AlreadyRegistered => "already_registered",
            Self::PasswordRecovery => "password_recovery",
            Self::PasswordChanged => "password_changed",
            Self::OrganizationInvitation => "organization_invitation",
            Self::SignInCode => "sign_in_code",
            Self::SignInLink => "sign_in_link",
            Self::BackchannelAuthenticationRequest => "backchannel_authentication_request",
            Self::EmailChangeVerification => "email_change_verification",
            Self::EmailInUse => "email_in_use",
            Self::EmailChanged => "email_changed",
            Self::SecondFactorAdded => "second_factor_added",
            Self::AccountDeletionRequested => "account_deletion_requested",
            Self::SecurityAlert => "security_alert",
        }
    }

    /// Reads a stored template name.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if there is no such template.
    pub fn from_key(key: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|template| template.key() == key)
            .ok_or_else(|| {
                DomainError::invalid(
                    "notification.unknown_template",
                    "there is no such message template",
                )
            })
    }

    /// The variables the template needs. All must be given, and no others.
    #[must_use]
    pub const fn variables(self) -> &'static [&'static str] {
        match self {
            Self::EmailVerification
            | Self::PasswordRecovery
            | Self::SignInLink
            | Self::EmailChangeVerification => &["link", "tenant_name", "expires_at"],
            Self::SignInCode => &["code", "tenant_name", "expires_at"],
            Self::AlreadyRegistered
            | Self::PasswordChanged
            | Self::EmailInUse
            | Self::EmailChanged
            | Self::SecondFactorAdded => &["tenant_name"],
            Self::OrganizationInvitation => {
                &["link", "tenant_name", "organization_name", "expires_at"]
            }
            Self::BackchannelAuthenticationRequest => {
                &["link", "tenant_name", "application_name", "expires_at"]
            }
            Self::AccountDeletionRequested => &["tenant_name", "due_at"],
            Self::SecurityAlert => &[
                "tenant_name",
                "alert",
                "severity",
                "occurred_at",
                "alert_id",
            ],
        }
    }

    const fn text(self, language: Language) -> (&'static str, &'static str) {
        match (self, language) {
            (Self::EmailVerification, Language::English) => (
                "Confirm your email address for {tenant_name}",
                "Hello,\n\n\
                 Someone, hopefully you, used this address to create an account at {tenant_name}.\n\n\
                 To confirm that the address is yours, open this link:\n\n\
                 {link}\n\n\
                 The link works once and stops working on {expires_at}.\n\n\
                 If it was not you, ignore this message and nothing will happen.\n",
            ),
            (Self::EmailVerification, Language::Portuguese) => (
                "Confirme seu endereço de email em {tenant_name}",
                "Olá,\n\n\
                 Alguém, esperamos que você, usou este endereço para criar uma conta em {tenant_name}.\n\n\
                 Para confirmar que o endereço é seu, abra este link:\n\n\
                 {link}\n\n\
                 O link funciona uma única vez e deixa de funcionar em {expires_at}.\n\n\
                 Se não foi você, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::AlreadyRegistered, Language::English) => (
                "You already have an account at {tenant_name}",
                "Hello,\n\n\
                 Someone, hopefully you, tried to create an account at {tenant_name} with this address, \
                 but the address already has one.\n\n\
                 If it was you, sign in as usual. If you do not remember your password, \
                 ask for a new one on the sign-in page.\n\n\
                 If it was not you, ignore this message. Your account was not changed.\n",
            ),
            (Self::AlreadyRegistered, Language::Portuguese) => (
                "Você já tem uma conta em {tenant_name}",
                "Olá,\n\n\
                 Alguém, esperamos que você, tentou criar uma conta em {tenant_name} com este endereço, \
                 mas o endereço já tem uma.\n\n\
                 Se foi você, entre como de costume. Se não lembra da senha, \
                 peça uma nova na página de entrada.\n\n\
                 Se não foi você, ignore esta mensagem. Sua conta não foi alterada.\n",
            ),
            (Self::PasswordRecovery, Language::English) => (
                "Choose a new password for {tenant_name}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to choose a new password for your account at {tenant_name}.\n\n\
                 To choose it, open this link:\n\n\
                 {link}\n\n\
                 The link works once and stops working on {expires_at}.\n\n\
                 If it was not you, ignore this message. Your password stays as it is.\n",
            ),
            (Self::PasswordRecovery, Language::Portuguese) => (
                "Escolha uma nova senha para {tenant_name}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para escolher uma nova senha para a sua conta em {tenant_name}.\n\n\
                 Para escolher, abra este link:\n\n\
                 {link}\n\n\
                 O link funciona uma única vez e deixa de funcionar em {expires_at}.\n\n\
                 Se não foi você, ignore esta mensagem. Sua senha continua a mesma.\n",
            ),
            (Self::PasswordChanged, Language::English) => (
                "Your password for {tenant_name} was changed",
                "Hello,\n\n\
                 The password of your account at {tenant_name} was just changed.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, choose a new password now on the sign-in page \
                 and tell the people who run {tenant_name}.\n",
            ),
            (Self::PasswordChanged, Language::Portuguese) => (
                "Sua senha em {tenant_name} foi alterada",
                "Olá,\n\n\
                 A senha da sua conta em {tenant_name} acaba de ser alterada.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, escolha uma nova senha agora na página de entrada \
                 e avise as pessoas responsáveis por {tenant_name}.\n",
            ),
            (Self::SecondFactorAdded, Language::English) => (
                "A second factor was added to your account at {tenant_name}",
                "Hello,\n\n\
                 A second factor, an authenticator application, a security key or a passkey, \
                 was just added to your account at {tenant_name}.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, someone holds your account: sign in, end your other sessions, \
                 change your password and remove the factor on your security page, \
                 and tell the people who run {tenant_name}.\n",
            ),
            (Self::SecondFactorAdded, Language::Portuguese) => (
                "Um segundo fator foi adicionado à sua conta em {tenant_name}",
                "Olá,\n\n\
                 Um segundo fator, um aplicativo autenticador, uma chave de segurança ou uma chave de acesso, \
                 acaba de ser adicionado à sua conta em {tenant_name}.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, alguém tem acesso à sua conta: entre, encerre suas outras sessões, \
                 troque sua senha e remova o fator na sua página de segurança, \
                 e avise as pessoas responsáveis por {tenant_name}.\n",
            ),
            (Self::AccountDeletionRequested, Language::English) => (
                "Your account at {tenant_name} will be deleted",
                "Hello,\n\n\
                 You asked for your account at {tenant_name} to be deleted. \
                 It will be deleted on {due_at}, with everything kept about you, \
                 and you were signed out everywhere.\n\n\
                 If you change your mind, sign in before then: signing in keeps your account.\n\n\
                 If it was not you, someone holds your account: sign in now, \
                 change your password and tell the people who run {tenant_name}.\n",
            ),
            (Self::AccountDeletionRequested, Language::Portuguese) => (
                "Sua conta em {tenant_name} será excluída",
                "Olá,\n\n\
                 Você pediu a exclusão da sua conta em {tenant_name}. \
                 Ela será excluída em {due_at}, com tudo o que guardamos sobre você, \
                 e você saiu de todas as sessões.\n\n\
                 Se mudar de ideia, entre antes disso: entrar mantém a sua conta.\n\n\
                 Se não foi você, alguém tem acesso à sua conta: entre agora, \
                 troque sua senha e avise as pessoas responsáveis por {tenant_name}.\n",
            ),
            (Self::EmailChangeVerification, Language::English) => (
                "Confirm your new email address for {tenant_name}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to make this the email address of an account at {tenant_name}.\n\n\
                 To confirm that the address is yours, open this link:\n\n\
                 {link}\n\n\
                 The account keeps its current address until then. \
                 The link works once and stops working on {expires_at}.\n\n\
                 If it was not you, ignore this message and nothing will happen.\n",
            ),
            (Self::EmailChangeVerification, Language::Portuguese) => (
                "Confirme seu novo endereço de email em {tenant_name}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para tornar este o endereço de email de uma conta em {tenant_name}.\n\n\
                 Para confirmar que o endereço é seu, abra este link:\n\n\
                 {link}\n\n\
                 Até lá, a conta mantém o endereço atual. \
                 O link funciona uma única vez e deixa de funcionar em {expires_at}.\n\n\
                 Se não foi você, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::EmailInUse, Language::English) => (
                "This address already has an account at {tenant_name}",
                "Hello,\n\n\
                 Someone asked to move an account at {tenant_name} to this address, \
                 but the address already belongs to an account there, so nothing was changed.\n\n\
                 If it was you, sign in with this address as usual, or choose another address.\n\n\
                 If it was not you, ignore this message. Your account was not changed.\n",
            ),
            (Self::EmailInUse, Language::Portuguese) => (
                "Este endereço já tem uma conta em {tenant_name}",
                "Olá,\n\n\
                 Alguém pediu para mudar uma conta em {tenant_name} para este endereço, \
                 mas o endereço já pertence a uma conta lá, então nada foi alterado.\n\n\
                 Se foi você, entre com este endereço como de costume, ou escolha outro endereço.\n\n\
                 Se não foi você, ignore esta mensagem. Sua conta não foi alterada.\n",
            ),
            (Self::EmailChanged, Language::English) => (
                "The email address of your account at {tenant_name} was changed",
                "Hello,\n\n\
                 The email address of your account at {tenant_name} was just changed, \
                 and this address is no longer the account's.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, tell the people who run {tenant_name} at once.\n",
            ),
            (Self::EmailChanged, Language::Portuguese) => (
                "O endereço de email da sua conta em {tenant_name} foi alterado",
                "Olá,\n\n\
                 O endereço de email da sua conta em {tenant_name} acaba de ser alterado, \
                 e este endereço não é mais o da conta.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, avise imediatamente as pessoas responsáveis por {tenant_name}.\n",
            ),
            (Self::OrganizationInvitation, Language::English) => (
                "You are invited to join {organization_name} at {tenant_name}",
                "Hello,\n\n\
                 You are invited to join {organization_name} at {tenant_name}.\n\n\
                 To accept, open this link:\n\n\
                 {link}\n\n\
                 If you have no account yet, you will choose a password there. \
                 The link works once and stops working on {expires_at}.\n\n\
                 If you do not know why you were invited, ignore this message and nothing will happen.\n",
            ),
            (Self::OrganizationInvitation, Language::Portuguese) => (
                "Você foi convidado para {organization_name} em {tenant_name}",
                "Olá,\n\n\
                 Você foi convidado para fazer parte de {organization_name} em {tenant_name}.\n\n\
                 Para aceitar, abra este link:\n\n\
                 {link}\n\n\
                 Se ainda não tiver uma conta, você escolherá uma senha lá. \
                 O link funciona uma única vez e deixa de funcionar em {expires_at}.\n\n\
                 Se não souber por que foi convidado, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::SignInCode, Language::English) => (
                "Your code to sign in to {tenant_name}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to sign in to {tenant_name} with this address.\n\n\
                 Type this code on the sign-in page, in the browser where you asked for it:\n\n\
                 {code}\n\n\
                 The code works once and stops working on {expires_at}. Nobody from {tenant_name} \
                 will ever ask you for it.\n\n\
                 If it was not you, ignore this message. Nobody can sign in with it without the browser that asked.\n",
            ),
            (Self::SignInCode, Language::Portuguese) => (
                "Seu código para entrar em {tenant_name}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para entrar em {tenant_name} com este endereço.\n\n\
                 Digite este código na página de entrada, no navegador em que o pediu:\n\n\
                 {code}\n\n\
                 O código funciona uma única vez e deixa de funcionar em {expires_at}. Ninguém de \
                 {tenant_name} vai pedi-lo a você.\n\n\
                 Se não foi você, ignore esta mensagem. Ninguém entra com ele sem o navegador que o pediu.\n",
            ),
            (Self::SignInLink, Language::English) => (
                "Your link to sign in to {tenant_name}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to sign in to {tenant_name} with this address.\n\n\
                 To sign in, open this link in the browser where you asked for it:\n\n\
                 {link}\n\n\
                 The link works once and stops working on {expires_at}. Opened in another browser, \
                 it signs nobody in.\n\n\
                 If it was not you, ignore this message and nothing will happen.\n",
            ),
            (Self::SignInLink, Language::Portuguese) => (
                "Seu link para entrar em {tenant_name}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para entrar em {tenant_name} com este endereço.\n\n\
                 Para entrar, abra este link no navegador em que o pediu:\n\n\
                 {link}\n\n\
                 O link funciona uma única vez e deixa de funcionar em {expires_at}. Aberto em outro \
                 navegador, não faz ninguém entrar.\n\n\
                 Se não foi você, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::BackchannelAuthenticationRequest, Language::English) => (
                "{application_name} asks you to approve a sign-in at {tenant_name}",
                "Hello,\n\n\
                 {application_name} asked for your approval of a sign-in with your account at \
                 {tenant_name}.\n\n\
                 To see what it asks and approve or deny it, sign in to your account page as you \
                 always do:\n\n\
                 {link}\n\n\
                 The request stops waiting on {expires_at}.\n\n\
                 If you did not expect it, deny it there or ignore this message: \
                 nothing is approved unless you approve it.\n",
            ),
            (Self::SecurityAlert, Language::English) => (
                "Security alert for {tenant_name}: {alert}",
                "Hello,\n\n\
                 Hodor raised a security alert in {tenant_name}: {alert}.\n\n\
                 Severity: {severity}\n\
                 When: {occurred_at}\n\
                 Alert: {alert_id}\n\n\
                 Open the audit log of the console to see who and how. \
                 You receive this message because this address is a security contact of \
                 {tenant_name}.\n",
            ),
            (Self::SecurityAlert, Language::Portuguese) => (
                "Alerta de segurança em {tenant_name}: {alert}",
                "Olá,\n\n\
                 O Hodor emitiu um alerta de segurança em {tenant_name}: {alert}.\n\n\
                 Gravidade: {severity}\n\
                 Quando: {occurred_at}\n\
                 Alerta: {alert_id}\n\n\
                 Abra o registro de auditoria do console para ver quem e como. \
                 Você recebe esta mensagem porque este endereço é um contato de segurança de \
                 {tenant_name}.\n",
            ),
            (Self::BackchannelAuthenticationRequest, Language::Portuguese) => (
                "{application_name} pede que você aprove uma entrada em {tenant_name}",
                "Olá,\n\n\
                 {application_name} pediu sua aprovação para uma entrada com a sua conta em \
                 {tenant_name}.\n\n\
                 Para ver o que ele pede e aprovar ou recusar, entre na página da sua conta como \
                 sempre faz:\n\n\
                 {link}\n\n\
                 O pedido deixa de esperar em {expires_at}.\n\n\
                 Se você não esperava por ele, recuse-o lá ou ignore esta mensagem: \
                 nada é aprovado sem que você aprove.\n",
            ),
        }
    }

    /// Writes the message in the language that best fits `locale`.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if a variable the template needs is missing.
    pub fn render(
        self,
        recipient: &str,
        locale: &str,
        variables: &BTreeMap<String, String>,
    ) -> Result<Email, DomainError> {
        let (subject, body) = self.text(Language::for_locale(locale));
        Ok(Email {
            recipient: recipient.to_owned(),
            subject: fill(subject, variables)?,
            body: fill(body, variables)?,
        })
    }
}

/// The languages templates are written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Language {
    English,
    Portuguese,
}

impl Language {
    /// The requested locale if there is a template for it, otherwise the
    /// same language without the region, otherwise English.
    fn for_locale(locale: &str) -> Self {
        let language = locale.split(['-', '_']).next().unwrap_or_default();
        if language.eq_ignore_ascii_case("pt") {
            Self::Portuguese
        } else {
            Self::English
        }
    }
}

/// Replaces each `{name}` once, reading the text a single time, so that a
/// value which itself contains `{other}` is inserted as it is.
fn fill(text: &str, variables: &BTreeMap<String, String>) -> Result<String, DomainError> {
    let mut filled = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        filled.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            filled.push_str(&rest[open..]);
            rest = "";
            break;
        };
        let name = &after[..close];
        let value = variables.get(name).ok_or_else(|| {
            DomainError::invalid(
                "notification.missing_variable",
                "the message is missing a value it needs",
            )
            .with_detail(format!("variable `{name}` was not given"))
        })?;
        filled.push_str(value);
        rest = &after[close + 1..];
    }
    filled.push_str(rest);
    Ok(filled)
}

/// A message ready to hand to a mail server.
#[derive(Clone, PartialEq, Eq)]
pub struct Email {
    /// The address to send to.
    pub recipient: String,
    /// The subject line.
    pub subject: String,
    /// The body, in plain text.
    pub body: String,
}

impl std::fmt::Debug for Email {
    /// The body is left out: it may contain a link that is as good as a
    /// token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Email")
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variables(template: Template) -> BTreeMap<String, String> {
        template
            .variables()
            .iter()
            .map(|name| ((*name).to_owned(), format!("<{name}>")))
            .collect()
    }

    #[test]
    fn every_template_renders_in_every_language_with_exactly_its_variables() {
        for template in Template::ALL {
            for locale in ["en", "pt-BR"] {
                let email = template
                    .render("person@example.com", locale, &variables(template))
                    .expect("renders");
                let text = format!("{}\n{}", email.subject, email.body);
                assert!(!text.contains('{') && !text.contains('}'), "{text}");
                for name in template.variables() {
                    assert!(
                        text.contains(&format!("<{name}>")),
                        "{} in {locale} does not use `{name}`",
                        template.key()
                    );
                }
            }
        }
    }

    #[test]
    fn subjects_never_contain_the_link() {
        for template in Template::ALL {
            for locale in ["en", "pt-BR"] {
                let email = template
                    .render("person@example.com", locale, &variables(template))
                    .expect("renders");
                assert!(!email.subject.contains("<link>"));
                assert!(!email.subject.contains("<code>"));
                assert!(!email.subject.contains('\n'));
            }
        }
    }

    #[test]
    fn the_language_falls_back_to_the_same_language_and_then_to_english() {
        let template = Template::PasswordChanged;
        let subject = |locale: &str| {
            template
                .render("person@example.com", locale, &variables(template))
                .expect("renders")
                .subject
        };
        assert_eq!(subject("pt-BR"), subject("pt-PT"));
        assert_eq!(subject("pt"), subject("PT_br"));
        assert_ne!(subject("pt-BR"), subject("en"));
        assert_eq!(subject("fr-FR"), subject("en"));
        assert_eq!(subject(""), subject("en-GB"));
    }

    #[test]
    fn a_missing_variable_is_an_error() {
        let error = Template::EmailVerification
            .render("person@example.com", "en", &BTreeMap::new())
            .expect_err("missing");
        assert_eq!(error.code(), "notification.missing_variable");
    }

    #[test]
    fn a_value_that_looks_like_a_placeholder_is_inserted_as_it_is() {
        let mut given = variables(Template::EmailVerification);
        given.insert("tenant_name".to_owned(), "{link}".to_owned());
        let email = Template::EmailVerification
            .render("person@example.com", "en", &given)
            .expect("renders");
        assert_eq!(email.subject, "Confirm your email address for {link}");
    }

    #[test]
    fn stored_names_round_trip() {
        for template in Template::ALL {
            assert_eq!(Template::from_key(template.key()).ok(), Some(template));
        }
        assert!(Template::from_key("nope").is_err());
    }

    #[test]
    fn debug_output_leaves_the_body_out() {
        let email = Template::EmailVerification
            .render(
                "person@example.com",
                "en",
                &variables(Template::EmailVerification),
            )
            .expect("renders");
        let shown = format!("{email:?}");
        assert!(!shown.contains("<link>"));
        assert!(!shown.contains("person@example.com"));
    }
}
