//! The templates, the variables each may and must use, and Hodor's own
//! versions of them.
//!
//! Hodor's own emails are written in the template language, as a tenant's
//! are, in English and Brazilian Portuguese; a tenant writes its own
//! version of any of the sixteen of email. A text message keeps Hodor's
//! own words, with `{name}` placeholders. See
//! `docs/architecture/contexts/notification.md`, "Templates", "What each
//! template sees" and "Templates of text messages".

use crate::domain::language::LanguageTag;
use crate::domain::template_language::{CODE, LINK, ParsedTemplate, variable_required};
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
    /// A phone number was verified and added to the account; sent by
    /// email. Names nothing of the number.
    PhoneNumberAdded,
    /// The account's phone number was taken by another account that
    /// verified it; sent by email.
    PhoneNumberRemoved,
    /// A code by text message, to sign in or as a second factor.
    SignInCodeText,
    /// A code by text message that adds the number to an account.
    PhoneVerificationText,
}

/// How a message reaches its recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    /// An email, to an address.
    Email,
    /// A text message, to a phone number in E.164.
    TextMessage,
}

impl Channel {
    /// The name the channel is stored and reported under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::TextMessage => "text_message",
        }
    }

    /// Reads a stored channel.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if there is no such channel.
    pub fn from_stored(value: &str) -> Result<Self, DomainError> {
        [Self::Email, Self::TextMessage]
            .into_iter()
            .find(|channel| channel.as_str() == value)
            .ok_or_else(|| {
                DomainError::invalid("notification.unknown_channel", "there is no such channel")
            })
    }
}

/// The longest tenant name a text message carries, so that the text fits
/// one message.
const LONGEST_TENANT_NAME_IN_A_TEXT: usize = 30;

impl Template {
    /// Every template.
    pub const ALL: [Self; 18] = [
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
        Self::PhoneNumberAdded,
        Self::PhoneNumberRemoved,
        Self::SignInCodeText,
        Self::PhoneVerificationText,
    ];

    /// How the message is sent.
    #[must_use]
    pub const fn channel(self) -> Channel {
        match self {
            Self::SignInCodeText | Self::PhoneVerificationText => Channel::TextMessage,
            _ => Channel::Email,
        }
    }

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
            Self::PhoneNumberAdded => "phone_number_added",
            Self::PhoneNumberRemoved => "phone_number_removed",
            Self::SignInCodeText => "sign_in_code_text",
            Self::PhoneVerificationText => "phone_verification_text",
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

    /// The templates a tenant writes its own versions of: every template
    /// of email.
    pub fn written_by_tenants() -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .filter(|template| template.channel() == Channel::Email)
    }

    /// Finds a template an administrator names. A template of text
    /// messages is not one: a text keeps Hodor's own words.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `notification.unknown_template` if there is
    /// no such template of email.
    pub fn named(key: &str) -> Result<Self, DomainError> {
        Self::from_key(key)
            .ok()
            .filter(|template| template.channel() == Channel::Email)
            .ok_or_else(|| {
                DomainError::not_found(
                    "notification.unknown_template",
                    "there is no such message template",
                )
            })
    }

    /// The variable a version of the template must use: the one its
    /// message exists for, or none.
    #[must_use]
    pub const fn required(self) -> Option<&'static str> {
        match self {
            Self::EmailVerification
            | Self::PasswordRecovery
            | Self::EmailChangeVerification
            | Self::SignInLink
            | Self::OrganizationInvitation
            | Self::BackchannelAuthenticationRequest => Some(LINK),
            Self::SignInCode => Some(CODE),
            Self::AccountDeletionRequested => Some("due_at"),
            Self::SecurityAlert => Some("alert"),
            Self::AlreadyRegistered
            | Self::PasswordChanged
            | Self::SecondFactorAdded
            | Self::EmailInUse
            | Self::EmailChanged
            | Self::PhoneNumberAdded
            | Self::PhoneNumberRemoved => None,
            // Not written by tenants: a text keeps Hodor's own words.
            Self::SignInCodeText | Self::PhoneVerificationText => Some(CODE),
        }
    }

    /// Checks that a template read names only this template's variables,
    /// and the one it must use.
    ///
    /// # Errors
    ///
    /// Returns `notification.template_variable_unknown` naming a variable
    /// the template does not have, and
    /// `notification.template_variable_required` naming the one it leaves
    /// out.
    pub fn check(self, parsed: &ParsedTemplate) -> Result<(), DomainError> {
        let named = parsed.placeholders();
        if let Some(unknown) = named.iter().find(|name| !self.variables().contains(name)) {
            return Err(DomainError::invalid(
                "notification.template_variable_unknown",
                format!(
                    "{{{{{unknown}}}}} is not a variable of {}, which has {}",
                    self.key(),
                    self.variables().join(", ")
                ),
            ));
        }
        if let Some(required) = self.required()
            && !named.contains(&required)
        {
            let how = if required == LINK {
                "a link to it, such as [Confirm]({{link}})"
            } else {
                "it"
            };
            return Err(variable_required(format!(
                "{} must use {{{{{required}}}}}: write {how}",
                self.key()
            )));
        }
        Ok(())
    }

    /// The languages Hodor writes every template in.
    #[must_use]
    pub fn built_in_languages() -> Vec<LanguageTag> {
        BUILT_IN_LANGUAGES
            .iter()
            .filter_map(|tag| LanguageTag::parse(tag).ok())
            .collect()
    }

    /// Hodor's own subject and body in exactly this language, if Hodor
    /// writes it.
    #[must_use]
    pub fn built_in(self, language: &LanguageTag) -> Option<(&'static str, &'static str)> {
        match language.as_str() {
            "en" => Some(self.text(Language::English)),
            "pt-BR" => Some(self.text(Language::Portuguese)),
            _ => None,
        }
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
            | Self::SecondFactorAdded
            | Self::PhoneNumberAdded
            | Self::PhoneNumberRemoved => &["tenant_name"],
            Self::SignInCodeText | Self::PhoneVerificationText => &["code", "tenant_name", "host"],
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
                "Confirm your email address for {{tenant_name}}",
                "Hello,\n\n\
                 Someone, hopefully you, used this address to create an account at {{tenant_name}}.\n\n\
                 To confirm that the address is yours, open this link:\n\n\
                 [Confirm your address]({{link}})\n\n\
                 The link works once and stops working on {{expires_at}}.\n\n\
                 If it was not you, ignore this message and nothing will happen.\n",
            ),
            (Self::EmailVerification, Language::Portuguese) => (
                "Confirme seu endereço de email em {{tenant_name}}",
                "Olá,\n\n\
                 Alguém, esperamos que você, usou este endereço para criar uma conta em {{tenant_name}}.\n\n\
                 Para confirmar que o endereço é seu, abra este link:\n\n\
                 [Confirmar o endereço]({{link}})\n\n\
                 O link funciona uma única vez e deixa de funcionar em {{expires_at}}.\n\n\
                 Se não foi você, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::AlreadyRegistered, Language::English) => (
                "You already have an account at {{tenant_name}}",
                "Hello,\n\n\
                 Someone, hopefully you, tried to create an account at {{tenant_name}} with this address, \
                 but the address already has one.\n\n\
                 If it was you, sign in as usual. If you do not remember your password, \
                 ask for a new one on the sign-in page.\n\n\
                 If it was not you, ignore this message. Your account was not changed.\n",
            ),
            (Self::AlreadyRegistered, Language::Portuguese) => (
                "Você já tem uma conta em {{tenant_name}}",
                "Olá,\n\n\
                 Alguém, esperamos que você, tentou criar uma conta em {{tenant_name}} com este endereço, \
                 mas o endereço já tem uma.\n\n\
                 Se foi você, entre como de costume. Se não lembra da senha, \
                 peça uma nova na página de entrada.\n\n\
                 Se não foi você, ignore esta mensagem. Sua conta não foi alterada.\n",
            ),
            (Self::PasswordRecovery, Language::English) => (
                "Choose a new password for {{tenant_name}}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to choose a new password for your account at {{tenant_name}}.\n\n\
                 To choose it, open this link:\n\n\
                 [Choose a new password]({{link}})\n\n\
                 The link works once and stops working on {{expires_at}}.\n\n\
                 If it was not you, ignore this message. Your password stays as it is.\n",
            ),
            (Self::PasswordRecovery, Language::Portuguese) => (
                "Escolha uma nova senha para {{tenant_name}}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para escolher uma nova senha para a sua conta em {{tenant_name}}.\n\n\
                 Para escolher, abra este link:\n\n\
                 [Escolher uma nova senha]({{link}})\n\n\
                 O link funciona uma única vez e deixa de funcionar em {{expires_at}}.\n\n\
                 Se não foi você, ignore esta mensagem. Sua senha continua a mesma.\n",
            ),
            (Self::PasswordChanged, Language::English) => (
                "Your password for {{tenant_name}} was changed",
                "Hello,\n\n\
                 The password of your account at {{tenant_name}} was just changed.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, choose a new password now on the sign-in page \
                 and tell the people who run {{tenant_name}}.\n",
            ),
            (Self::PasswordChanged, Language::Portuguese) => (
                "Sua senha em {{tenant_name}} foi alterada",
                "Olá,\n\n\
                 A senha da sua conta em {{tenant_name}} acaba de ser alterada.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, escolha uma nova senha agora na página de entrada \
                 e avise as pessoas responsáveis por {{tenant_name}}.\n",
            ),
            (Self::SecondFactorAdded, Language::English) => (
                "A second factor was added to your account at {{tenant_name}}",
                "Hello,\n\n\
                 A second factor, an authenticator application, a security key or a passkey, \
                 was just added to your account at {{tenant_name}}.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, someone holds your account: sign in, end your other sessions, \
                 change your password and remove the factor on your security page, \
                 and tell the people who run {{tenant_name}}.\n",
            ),
            (Self::SecondFactorAdded, Language::Portuguese) => (
                "Um segundo fator foi adicionado à sua conta em {{tenant_name}}",
                "Olá,\n\n\
                 Um segundo fator, um aplicativo autenticador, uma chave de segurança ou uma chave de acesso, \
                 acaba de ser adicionado à sua conta em {{tenant_name}}.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, alguém tem acesso à sua conta: entre, encerre suas outras sessões, \
                 troque sua senha e remova o fator na sua página de segurança, \
                 e avise as pessoas responsáveis por {{tenant_name}}.\n",
            ),
            (Self::PhoneNumberAdded, Language::English) => (
                "A phone number was added to your account at {{tenant_name}}",
                "Hello,\n\n\
                 A phone number was just verified and added to your account at {{tenant_name}}. \
                 Codes sent to it by text message may now sign you in.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, someone holds your account: sign in, end your other sessions, \
                 change your password and remove the number on your security page, \
                 and tell the people who run {{tenant_name}}.\n",
            ),
            (Self::PhoneNumberAdded, Language::Portuguese) => (
                "Um número de telefone foi adicionado à sua conta em {{tenant_name}}",
                "Olá,\n\n\
                 Um número de telefone acaba de ser verificado e adicionado à sua conta em {{tenant_name}}. \
                 Códigos enviados a ele por mensagem de texto podem agora fazer você entrar.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, alguém tem acesso à sua conta: entre, encerre suas outras sessões, \
                 troque sua senha e remova o número na sua página de segurança, \
                 e avise as pessoas responsáveis por {{tenant_name}}.\n",
            ),
            (Self::PhoneNumberRemoved, Language::English) => (
                "Your phone number was removed from your account at {{tenant_name}}",
                "Hello,\n\n\
                 The phone number of your account at {{tenant_name}} was just verified by another \
                 account, which now receives its codes. It was removed from yours.\n\n\
                 If the number is still yours, add it again on your security page: the code \
                 sent to it proves it. If it is not, there is nothing to do.\n",
            ),
            (Self::PhoneNumberRemoved, Language::Portuguese) => (
                "Seu número de telefone foi removido da sua conta em {{tenant_name}}",
                "Olá,\n\n\
                 O número de telefone da sua conta em {{tenant_name}} acaba de ser verificado por outra \
                 conta, que agora recebe os códigos dele. Ele foi removido da sua.\n\n\
                 Se o número ainda é seu, adicione-o de novo na sua página de segurança: o código \
                 enviado a ele prova isso. Se não é, não há nada a fazer.\n",
            ),
            // Texts have no subject. The last line is an origin-bound
            // one-time code: browsers offer it only on a page of `host`.
            // The Portuguese texts keep to the GSM alphabet.
            (Self::SignInCodeText, Language::English) => (
                "",
                "{code} is your code for {tenant_name}. It expires in 5 minutes. Never share it.\n\n@{host} #{code}",
            ),
            (Self::SignInCodeText, Language::Portuguese) => (
                "",
                "Use {code} para entrar em {tenant_name}. Expira em 5 minutos. Nunca o compartilhe.\n\n@{host} #{code}",
            ),
            (Self::PhoneVerificationText, Language::English) => (
                "",
                "{code} adds this number to your account at {tenant_name}. It expires in 5 minutes. Never share it.\n\n@{host} #{code}",
            ),
            (Self::PhoneVerificationText, Language::Portuguese) => (
                "",
                "{code} confirma este telefone na sua conta em {tenant_name}. Expira em 5 minutos. Nunca o compartilhe.\n\n@{host} #{code}",
            ),
            (Self::AccountDeletionRequested, Language::English) => (
                "Your account at {{tenant_name}} will be deleted",
                "Hello,\n\n\
                 You asked for your account at {{tenant_name}} to be deleted. \
                 It will be deleted on {{due_at}}, with everything kept about you, \
                 and you were signed out everywhere.\n\n\
                 If you change your mind, sign in before then: signing in keeps your account.\n\n\
                 If it was not you, someone holds your account: sign in now, \
                 change your password and tell the people who run {{tenant_name}}.\n",
            ),
            (Self::AccountDeletionRequested, Language::Portuguese) => (
                "Sua conta em {{tenant_name}} será excluída",
                "Olá,\n\n\
                 Você pediu a exclusão da sua conta em {{tenant_name}}. \
                 Ela será excluída em {{due_at}}, com tudo o que guardamos sobre você, \
                 e você saiu de todas as sessões.\n\n\
                 Se mudar de ideia, entre antes disso: entrar mantém a sua conta.\n\n\
                 Se não foi você, alguém tem acesso à sua conta: entre agora, \
                 troque sua senha e avise as pessoas responsáveis por {{tenant_name}}.\n",
            ),
            (Self::EmailChangeVerification, Language::English) => (
                "Confirm your new email address for {{tenant_name}}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to make this the email address of an account at {{tenant_name}}.\n\n\
                 To confirm that the address is yours, open this link:\n\n\
                 [Confirm your new address]({{link}})\n\n\
                 The account keeps its current address until then. \
                 The link works once and stops working on {{expires_at}}.\n\n\
                 If it was not you, ignore this message and nothing will happen.\n",
            ),
            (Self::EmailChangeVerification, Language::Portuguese) => (
                "Confirme seu novo endereço de email em {{tenant_name}}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para tornar este o endereço de email de uma conta em {{tenant_name}}.\n\n\
                 Para confirmar que o endereço é seu, abra este link:\n\n\
                 [Confirmar o novo endereço]({{link}})\n\n\
                 Até lá, a conta mantém o endereço atual. \
                 O link funciona uma única vez e deixa de funcionar em {{expires_at}}.\n\n\
                 Se não foi você, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::EmailInUse, Language::English) => (
                "This address already has an account at {{tenant_name}}",
                "Hello,\n\n\
                 Someone asked to move an account at {{tenant_name}} to this address, \
                 but the address already belongs to an account there, so nothing was changed.\n\n\
                 If it was you, sign in with this address as usual, or choose another address.\n\n\
                 If it was not you, ignore this message. Your account was not changed.\n",
            ),
            (Self::EmailInUse, Language::Portuguese) => (
                "Este endereço já tem uma conta em {{tenant_name}}",
                "Olá,\n\n\
                 Alguém pediu para mudar uma conta em {{tenant_name}} para este endereço, \
                 mas o endereço já pertence a uma conta lá, então nada foi alterado.\n\n\
                 Se foi você, entre com este endereço como de costume, ou escolha outro endereço.\n\n\
                 Se não foi você, ignore esta mensagem. Sua conta não foi alterada.\n",
            ),
            (Self::EmailChanged, Language::English) => (
                "The email address of your account at {{tenant_name}} was changed",
                "Hello,\n\n\
                 The email address of your account at {{tenant_name}} was just changed, \
                 and this address is no longer the account's.\n\n\
                 If it was you, there is nothing to do.\n\n\
                 If it was not you, tell the people who run {{tenant_name}} at once.\n",
            ),
            (Self::EmailChanged, Language::Portuguese) => (
                "O endereço de email da sua conta em {{tenant_name}} foi alterado",
                "Olá,\n\n\
                 O endereço de email da sua conta em {{tenant_name}} acaba de ser alterado, \
                 e este endereço não é mais o da conta.\n\n\
                 Se foi você, não há nada a fazer.\n\n\
                 Se não foi você, avise imediatamente as pessoas responsáveis por {{tenant_name}}.\n",
            ),
            (Self::OrganizationInvitation, Language::English) => (
                "You are invited to join {{organization_name}} at {{tenant_name}}",
                "Hello,\n\n\
                 You are invited to join {{organization_name}} at {{tenant_name}}.\n\n\
                 To accept, open this link:\n\n\
                 [Accept the invitation]({{link}})\n\n\
                 If you have no account yet, you will choose a password there. \
                 The link works once and stops working on {{expires_at}}.\n\n\
                 If you do not know why you were invited, ignore this message and nothing will happen.\n",
            ),
            (Self::OrganizationInvitation, Language::Portuguese) => (
                "Você foi convidado para {{organization_name}} em {{tenant_name}}",
                "Olá,\n\n\
                 Você foi convidado para fazer parte de {{organization_name}} em {{tenant_name}}.\n\n\
                 Para aceitar, abra este link:\n\n\
                 [Aceitar o convite]({{link}})\n\n\
                 Se ainda não tiver uma conta, você escolherá uma senha lá. \
                 O link funciona uma única vez e deixa de funcionar em {{expires_at}}.\n\n\
                 Se não souber por que foi convidado, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::SignInCode, Language::English) => (
                "Your code to sign in to {{tenant_name}}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to sign in to {{tenant_name}} with this address.\n\n\
                 Type this code on the sign-in page, in the browser where you asked for it:\n\n\
                 **{{code}}**\n\n\
                 The code works once and stops working on {{expires_at}}. Nobody from {{tenant_name}} \
                 will ever ask you for it.\n\n\
                 If it was not you, ignore this message. Nobody can sign in with it without the browser that asked.\n",
            ),
            (Self::SignInCode, Language::Portuguese) => (
                "Seu código para entrar em {{tenant_name}}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para entrar em {{tenant_name}} com este endereço.\n\n\
                 Digite este código na página de entrada, no navegador em que o pediu:\n\n\
                 **{{code}}**\n\n\
                 O código funciona uma única vez e deixa de funcionar em {{expires_at}}. Ninguém de \
                 {{tenant_name}} vai pedi-lo a você.\n\n\
                 Se não foi você, ignore esta mensagem. Ninguém entra com ele sem o navegador que o pediu.\n",
            ),
            (Self::SignInLink, Language::English) => (
                "Your link to sign in to {{tenant_name}}",
                "Hello,\n\n\
                 Someone, hopefully you, asked to sign in to {{tenant_name}} with this address.\n\n\
                 To sign in, open this link in the browser where you asked for it:\n\n\
                 [Sign in]({{link}})\n\n\
                 The link works once and stops working on {{expires_at}}. Opened in another browser, \
                 it signs nobody in.\n\n\
                 If it was not you, ignore this message and nothing will happen.\n",
            ),
            (Self::SignInLink, Language::Portuguese) => (
                "Seu link para entrar em {{tenant_name}}",
                "Olá,\n\n\
                 Alguém, esperamos que você, pediu para entrar em {{tenant_name}} com este endereço.\n\n\
                 Para entrar, abra este link no navegador em que o pediu:\n\n\
                 [Entrar]({{link}})\n\n\
                 O link funciona uma única vez e deixa de funcionar em {{expires_at}}. Aberto em outro \
                 navegador, não faz ninguém entrar.\n\n\
                 Se não foi você, ignore esta mensagem e nada acontecerá.\n",
            ),
            (Self::BackchannelAuthenticationRequest, Language::English) => (
                "{{application_name}} asks you to approve a sign-in at {{tenant_name}}",
                "Hello,\n\n\
                 {{application_name}} asked for your approval of a sign-in with your account at \
                 {{tenant_name}}.\n\n\
                 To see what it asks and approve or deny it, sign in to your account page as you \
                 always do:\n\n\
                 [Open your account page]({{link}})\n\n\
                 The request stops waiting on {{expires_at}}.\n\n\
                 If you did not expect it, deny it there or ignore this message: \
                 nothing is approved unless you approve it.\n",
            ),
            (Self::SecurityAlert, Language::English) => (
                "Security alert for {{tenant_name}}: {{alert}}",
                "Hello,\n\n\
                 Hodor raised a security alert in {{tenant_name}}: {{alert}}.\n\n\
                 Severity: {{severity}}\n\
                 When: {{occurred_at}}\n\
                 Alert: {{alert_id}}\n\n\
                 Open the audit log of the console to see who and how. \
                 You receive this message because this address is a security contact of \
                 {{tenant_name}}.\n",
            ),
            (Self::SecurityAlert, Language::Portuguese) => (
                "Alerta de segurança em {{tenant_name}}: {{alert}}",
                "Olá,\n\n\
                 O Hodor emitiu um alerta de segurança em {{tenant_name}}: {{alert}}.\n\n\
                 Gravidade: {{severity}}\n\
                 Quando: {{occurred_at}}\n\
                 Alerta: {{alert_id}}\n\n\
                 Abra o registro de auditoria do console para ver quem e como. \
                 Você recebe esta mensagem porque este endereço é um contato de segurança de \
                 {{tenant_name}}.\n",
            ),
            (Self::BackchannelAuthenticationRequest, Language::Portuguese) => (
                "{{application_name}} pede que você aprove uma entrada em {{tenant_name}}",
                "Olá,\n\n\
                 {{application_name}} pediu sua aprovação para uma entrada com a sua conta em \
                 {{tenant_name}}.\n\n\
                 Para ver o que ele pede e aprovar ou recusar, entre na página da sua conta como \
                 sempre faz:\n\n\
                 [Abrir a página da sua conta]({{link}})\n\n\
                 O pedido deixa de esperar em {{expires_at}}.\n\n\
                 Se você não esperava por ele, recuse-o lá ou ignore esta mensagem: \
                 nada é aprovado sem que você aprove.\n",
            ),
        }
    }
}

impl Template {
    /// Writes the body of a text message in the language that best fits
    /// `locale`, the tenant's name cut to 30 characters.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if a variable the template needs is missing.
    pub fn render_text(
        self,
        locale: &str,
        variables: &BTreeMap<String, String>,
    ) -> Result<String, DomainError> {
        let (_, body) = self.text(Language::for_locale(locale));
        let mut variables = variables.clone();
        if let Some(name) = variables.get_mut("tenant_name")
            && let Some((cut, _)) = name.char_indices().nth(LONGEST_TENANT_NAME_IN_A_TEXT)
        {
            name.truncate(cut);
        }
        fill(body, &variables)
    }
}

/// The tags of the languages Hodor writes every template in.
const BUILT_IN_LANGUAGES: [&str; 2] = ["en", "pt-BR"];

/// The languages Hodor's own templates are written in.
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

/// Replaces each `{name}` of a text message's template once, reading the text a single time, so that a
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::template_language::parse;

    #[test]
    fn every_built_in_template_is_written_in_the_template_language_and_uses_its_variables() {
        for template in Template::written_by_tenants() {
            for language in Template::built_in_languages() {
                let (subject, body) = template.built_in(&language).expect("written");
                let parsed = parse(subject, body).unwrap_or_else(|error| {
                    panic!("{} {language}: {}", template.key(), error.message())
                });
                template.check(&parsed).expect("its variables");
                let named = parsed.placeholders();
                for name in template.variables() {
                    assert!(
                        named.contains(name),
                        "{} in {language} does not use `{name}`",
                        template.key()
                    );
                }
            }
        }
    }

    fn text_variables(code: &str, tenant_name: &str, host: &str) -> BTreeMap<String, String> {
        [("code", code), ("tenant_name", tenant_name), ("host", host)]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    #[test]
    fn a_text_reads_as_specified_and_ends_with_an_origin_bound_code() {
        let text = Template::SignInCodeText
            .render_text("en", &text_variables("123456", "Acme", "id.example.com"))
            .expect("renders");
        assert_eq!(
            text,
            "123456 is your code for Acme. It expires in 5 minutes. Never share it.\n\n@id.example.com #123456"
        );
        for template in [Template::SignInCodeText, Template::PhoneVerificationText] {
            assert_eq!(template.channel(), Channel::TextMessage);
            for locale in ["en", "pt-BR"] {
                let text = template
                    .render_text(locale, &text_variables("654321", "Acme", "id.example.com"))
                    .expect("renders");
                assert!(text.ends_with("\n\n@id.example.com #654321"), "{text}");
            }
        }
        assert_eq!(Template::PhoneNumberAdded.channel(), Channel::Email);
    }

    #[test]
    fn a_text_fits_one_message_with_a_long_tenant_name() {
        let long_name = "A".repeat(80);
        for template in [Template::SignInCodeText, Template::PhoneVerificationText] {
            for locale in ["en", "pt-BR"] {
                let text = template
                    .render_text(
                        locale,
                        &text_variables("123456", &long_name, "id.example.com"),
                    )
                    .expect("renders");
                assert!(text.contains(&"A".repeat(30)) && !text.contains(&"A".repeat(31)));
                // Plain ASCII is within the GSM alphabet: one message is
                // 160 characters.
                assert!(text.is_ascii(), "{text}");
                assert!(
                    text.chars().count() <= 160,
                    "{} {locale}: {}",
                    template.key(),
                    text.len()
                );
            }
        }
        // A name of characters outside ASCII is cut by characters, not bytes.
        let text = Template::SignInCodeText
            .render_text("en", &text_variables("123456", &"é".repeat(40), "h"))
            .expect("renders");
        assert!(text.contains(&"é".repeat(30)) && !text.contains(&"é".repeat(31)));
    }

    #[test]
    fn channels_read_back() {
        for channel in [Channel::Email, Channel::TextMessage] {
            assert_eq!(Channel::from_stored(channel.as_str()).ok(), Some(channel));
        }
        assert!(Channel::from_stored("pigeon").is_err());
    }

    #[test]
    fn a_version_names_only_its_variables_and_uses_the_one_it_must() {
        let check = |template: Template, body: &str| {
            parse("Subject", body).and_then(|parsed| template.check(&parsed))
        };
        assert!(check(Template::EmailVerification, "[Go]({{link}})").is_ok());
        let unknown =
            check(Template::EmailVerification, "[Go]({{link}}) {{code}}").expect_err("unknown");
        assert_eq!(unknown.code(), "notification.template_variable_unknown");
        assert!(
            unknown.message().contains("{{code}}"),
            "{}",
            unknown.message()
        );
        for (template, body) in [
            (Template::EmailVerification, "No link here."),
            (Template::SignInCode, "No code here."),
            (Template::AccountDeletionRequested, "No date."),
            (Template::SecurityAlert, "No alert."),
        ] {
            let error = check(template, body).expect_err(template.key());
            assert_eq!(error.code(), "notification.template_variable_required");
        }
        assert!(check(Template::PasswordChanged, "Just words.").is_ok());
        let in_subject = parse("Deleted on {{due_at}}", "Words.")
            .and_then(|parsed| Template::AccountDeletionRequested.check(&parsed));
        assert!(in_subject.is_ok());
    }

    #[test]
    fn hodor_writes_english_and_brazilian_portuguese_only() {
        let english = LanguageTag::english();
        let portuguese = LanguageTag::parse("pt-BR").expect("tag");
        let spanish = LanguageTag::parse("es").expect("tag");
        let template = Template::PasswordChanged;
        assert_ne!(template.built_in(&english), template.built_in(&portuguese));
        assert_eq!(template.built_in(&spanish), None);
        assert_eq!(Template::built_in_languages(), vec![english, portuguese]);
    }

    #[test]
    fn stored_names_round_trip() {
        for template in Template::ALL {
            assert_eq!(Template::from_key(template.key()).ok(), Some(template));
        }
        assert!(Template::from_key("nope").is_err());
        let error = Template::named("nope").expect_err("unknown");
        assert_eq!(error.code(), "notification.unknown_template");
        assert_eq!(error.kind(), hodor_kernel::ErrorKind::NotFound);
    }

    #[test]
    fn a_tenant_writes_every_template_of_email_and_no_text() {
        assert_eq!(Template::written_by_tenants().count(), 16);
        for template in Template::written_by_tenants() {
            assert_eq!(Template::named(template.key()).ok(), Some(template));
        }
        for text in [Template::SignInCodeText, Template::PhoneVerificationText] {
            let error = Template::named(text.key()).expect_err("a text");
            assert_eq!(error.code(), "notification.unknown_template");
        }
    }
}
