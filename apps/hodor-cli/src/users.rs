//! The commands for the tenant's users, a person's standard claims and a
//! person's custom attributes.
//!
//! Specified in `docs/architecture/contexts/identity.md`, "Command-line
//! tool". The rules are the identity context's, so a value the
//! administration interface refuses is refused here with the same code.

use crate::attributes;
use crate::lists::{ListOptions, every};
use crate::{caller, existing, written};
use clap::Subcommand;
use hodor_adapters_postgres::{
    Database, PgBreakGlassAccountStore, PgTenantDirectory, PgTenantRepository, PgUserRepository,
};
use hodor_identity::api::{
    BreakGlassAccount, BreakGlassService, ClaimField, IdentifierKind, IdentityService,
    StandardClaims, USERS, User,
};
use hodor_kernel::{DomainError, SystemClock, TenantContext, UserId};
use hodor_tenant::api::TenantService;
use std::sync::Arc;

#[derive(Subcommand)]
pub(crate) enum UserCommand {
    /// List the tenant's users, of every kind, that the options read.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        #[command(flatten)]
        list: ListOptions,
    },
    /// Change a person's standard claims and print them. The claims not
    /// given are kept; an empty value removes one. Without any, only
    /// prints.
    Claims(Box<ClaimArgs>),
    /// Set and clear a person's custom attributes, as an administrator, and
    /// print every value the person has. The attributes not given are kept.
    /// Without any option, only prints.
    Attributes {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The user: its identifier, or a username or an email address it
        /// has.
        #[arg(long)]
        user: String,
        /// `<name>=<value>`, the value as text, read by the attribute's
        /// type. Repeat it for several.
        #[arg(long, value_name = "NAME=VALUE")]
        set: Vec<String>,
        /// The name of an attribute whose value is removed. Repeat it for
        /// several.
        #[arg(long, value_name = "NAME")]
        unset: Vec<String>,
    },
    /// Mark a person as a break-glass account, or mark them again after a
    /// use, as Hodor itself; or, with `--remove`, take the mark away.
    BreakGlass {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The person: their identifier, or a username or an email address
        /// they have.
        #[arg(long)]
        user: String,
        /// Why the tenant keeps the account: 1 to 500 characters.
        #[arg(long, required_unless_present = "remove", conflicts_with = "remove")]
        reason: Option<String>,
        /// Take the mark away.
        #[arg(long)]
        remove: bool,
    },
    /// List the tenant's break-glass accounts, oldest mark first, with
    /// their uses since they were marked.
    BreakGlassAccounts {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
}

#[derive(clap::Args)]
pub(crate) struct ClaimArgs {
    /// Slug of the tenant.
    #[arg(long)]
    tenant: String,
    /// The user: its identifier, or a username or an email address it has.
    #[arg(long)]
    user: String,
    /// `given_name`.
    #[arg(long)]
    given_name: Option<String>,
    /// `family_name`.
    #[arg(long)]
    family_name: Option<String>,
    /// `middle_name`.
    #[arg(long)]
    middle_name: Option<String>,
    /// `nickname`.
    #[arg(long)]
    nickname: Option<String>,
    /// `profile`: the address of the person's page elsewhere.
    #[arg(long)]
    profile: Option<String>,
    /// `picture`: the address of a picture of the person.
    #[arg(long)]
    picture: Option<String>,
    /// `website`.
    #[arg(long)]
    website: Option<String>,
    /// `gender`.
    #[arg(long)]
    gender: Option<String>,
    /// `birthdate`: `YYYY-MM-DD`, `0000-MM-DD` or `YYYY`.
    #[arg(long)]
    birthdate: Option<String>,
    /// `zoneinfo`: a name of the time zone database, such as `Europe/Paris`.
    #[arg(long)]
    zoneinfo: Option<String>,
    /// `phone_number`, in E.164.
    #[arg(long)]
    phone_number: Option<String>,
    /// Whether someone vouched for the telephone number.
    #[arg(long)]
    phone_number_verified: Option<bool>,
    /// The whole postal address.
    #[arg(long)]
    formatted_address: Option<String>,
    /// The street of the postal address.
    #[arg(long)]
    street_address: Option<String>,
    /// The city or locality.
    #[arg(long)]
    locality: Option<String>,
    /// The state or region.
    #[arg(long)]
    region: Option<String>,
    /// The postal code.
    #[arg(long)]
    postal_code: Option<String>,
    /// The country.
    #[arg(long)]
    country: Option<String>,
}

impl ClaimArgs {
    /// Each field given, with its value.
    fn given(&self) -> Vec<(ClaimField, &str)> {
        [
            (ClaimField::GivenName, &self.given_name),
            (ClaimField::FamilyName, &self.family_name),
            (ClaimField::MiddleName, &self.middle_name),
            (ClaimField::Nickname, &self.nickname),
            (ClaimField::Profile, &self.profile),
            (ClaimField::Picture, &self.picture),
            (ClaimField::Website, &self.website),
            (ClaimField::Gender, &self.gender),
            (ClaimField::Birthdate, &self.birthdate),
            (ClaimField::Zoneinfo, &self.zoneinfo),
            (ClaimField::PhoneNumber, &self.phone_number),
            (ClaimField::AddressFormatted, &self.formatted_address),
            (ClaimField::AddressStreetAddress, &self.street_address),
            (ClaimField::AddressLocality, &self.locality),
            (ClaimField::AddressRegion, &self.region),
            (ClaimField::AddressPostalCode, &self.postal_code),
            (ClaimField::AddressCountry, &self.country),
        ]
        .into_iter()
        .filter_map(|(field, value)| value.as_deref().map(|value| (field, value)))
        .collect()
    }
}

pub(crate) fn identity(database: &Database) -> IdentityService {
    IdentityService::new(
        Arc::new(database.clone()),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
}

/// The use cases of break-glass accounts, on the database.
pub(crate) fn break_glass(database: &Database) -> BreakGlassService {
    BreakGlassService::new(
        Arc::new(database.clone()),
        Arc::new(PgBreakGlassAccountStore),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
}

pub(crate) async fn tenant_of(
    database: &Database,
    slug: &str,
) -> Result<TenantContext, DomainError> {
    let tenants = TenantService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    );
    Ok(TenantContext::assume(
        existing(&tenants, slug).await?.tenant_id,
    ))
}

/// The user named by its identifier, or by a login identifier it has.
async fn named(
    service: &IdentityService,
    tenant: &TenantContext,
    named: &str,
) -> Result<User, DomainError> {
    if let Ok(id) = named.parse::<UserId>() {
        return service.get(tenant, id).await;
    }
    service
        .find_by_login(tenant, named)
        .await?
        .ok_or_else(not_found)
}

fn not_found() -> DomainError {
    DomainError::not_found("identity.user_not_found", "the user does not exist")
}

/// `<id> <kind> <status> <email or -> <display name>`.
fn listed(user: &User) -> String {
    let email = user
        .identifiers()
        .iter()
        .find(|identifier| identifier.value.kind() == IdentifierKind::Email)
        .map_or("-", |identifier| identifier.value.normalized());
    format!(
        "{} {} {} {} {}",
        user.id(),
        user.kind().as_str(),
        user.status().as_str(),
        email,
        user.snapshot()
            .profile
            .display_name
            .as_deref()
            .unwrap_or_default()
    )
}

/// `<id> <address or -> uses <count> marked <time> [last-used <time>]`.
async fn break_glass_line(
    service: &IdentityService,
    tenant: &TenantContext,
    account: &BreakGlassAccount,
) -> Result<String, DomainError> {
    let state = account.snapshot();
    let address = service
        .get(tenant, state.user_id)
        .await
        .ok()
        .and_then(|user| {
            user.identifiers()
                .iter()
                .find(|identifier| identifier.value.kind() == IdentifierKind::Email)
                .map(|identifier| identifier.value.normalized().to_owned())
        })
        .unwrap_or_else(|| "-".to_owned());
    let mut line = format!(
        "{} {address} uses {} marked {}",
        state.user_id,
        state.uses,
        written(state.marked_at)
    );
    if let Some(last) = state.last_used_at {
        line.push_str(&format!(" last-used {}", written(last)));
    }
    Ok(line)
}

/// One line per claim the person has, `address.` and the part for the
/// parts of the address, then whether the number is verified.
fn printed(user: &User) -> String {
    let claims = &user.snapshot().claims;
    let mut lines: Vec<String> = ClaimField::ALL
        .into_iter()
        .filter_map(|field| {
            claims
                .get(field)
                .map(|value| format!("{} {}", field.as_str(), value.replace('\n', "\\n")))
        })
        .collect();
    if claims.phone_number.is_some() {
        lines.push(format!(
            "phone_number_verified {}",
            claims.phone_number_verified
        ));
    }
    lines.join("\n")
}

pub(crate) async fn run(database: &Database, command: UserCommand) -> Result<String, DomainError> {
    let service = identity(database);
    match command {
        UserCommand::List { tenant, list } => {
            let tenant = tenant_of(database, &tenant).await?;
            let users = every(list.query(&USERS)?, |query| {
                let (service, tenant) = (&service, &tenant);
                async move { service.find(tenant, &query).await }
            })
            .await?;
            Ok(users.iter().map(listed).collect::<Vec<_>>().join("\n"))
        }
        UserCommand::Claims(arguments) => {
            let tenant = tenant_of(database, &arguments.tenant).await?;
            let user = named(&service, &tenant, &arguments.user).await?;
            let given = arguments.given();
            if given.is_empty() && arguments.phone_number_verified.is_none() {
                return Ok(printed(&user));
            }
            let mut claims: StandardClaims = user.snapshot().claims.clone();
            for (field, value) in given {
                claims.set(field, Some(value.to_owned()));
            }
            if let Some(verified) = arguments.phone_number_verified {
                claims.phone_number_verified = verified;
            } else if arguments.phone_number.is_some() {
                // A new number is not verified unless the operator says so.
                claims.phone_number_verified = false;
            }
            let user = service
                .change_claims(&tenant, user.id(), claims, caller())
                .await?;
            Ok(printed(&user))
        }
        UserCommand::Attributes {
            tenant,
            user,
            set,
            unset,
        } => {
            let tenant = tenant_of(database, &tenant).await?;
            let user = named(&service, &tenant, &user).await?;
            if set.is_empty() && unset.is_empty() {
                return Ok(attributes::printed(&user));
            }
            let change = attributes::operator_change(&set, &unset)?;
            let user = attributes::service(database, &service)
                .change(&tenant, user.id(), change, caller())
                .await?;
            Ok(attributes::printed(&user))
        }
        UserCommand::BreakGlass {
            tenant,
            user,
            reason,
            remove,
        } => {
            let tenant = tenant_of(database, &tenant).await?;
            let user = named(&service, &tenant, &user).await?;
            let marks = break_glass(database);
            if remove {
                marks.unmark(&tenant, user.id(), caller()).await?;
                return Ok(format!("break-glass {} removed", user.id()));
            }
            let account = marks
                .mark(
                    &tenant,
                    user.id(),
                    reason.as_deref().unwrap_or_default(),
                    caller(),
                )
                .await?;
            Ok(format!(
                "break-glass {} marked {}",
                user.id(),
                written(account.snapshot().marked_at)
            ))
        }
        UserCommand::BreakGlassAccounts { tenant } => {
            let tenant = tenant_of(database, &tenant).await?;
            let mut lines = Vec::new();
            for account in break_glass(database).list(&tenant).await? {
                lines.push(break_glass_line(&service, &tenant, &account).await?);
            }
            Ok(lines.join("\n"))
        }
    }
}
