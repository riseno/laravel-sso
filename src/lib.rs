#![doc = include_str!("../README.md")]

mod console;
mod error;
pub mod events;
mod integrations;
mod models;
mod oidc;
mod saml;
mod service_provider;
mod support;

pub use error::Error;
pub use models::{Connection, Driver, PendingRedirect, Settings, SsoUser, Status};
pub use models::{HasSsoIdentities, Identity};
pub use oidc::{ClientAuth, Oidc};
pub use saml::Saml;
pub use service_provider::{SsoServiceProvider, migrations};

/// The package's tables, for an application's migration that names them, such as one turning on
/// laravel-organization's row-level security in a shared database:
///
/// ```no_run
/// # #[cfg(feature = "organization")]
/// pub async fn migrate(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
///     for table in laravel_sso::TABLES {
///         laravel_organization::rls::enable(tx, table).await?;
///     }
///     Ok(())
/// }
/// ```
pub const TABLES: [&str; 4] = [
    "sso_connections",
    "sso_logins",
    "sso_replays",
    "sso_identities",
];

/// What most code needs: `use laravel_sso::prelude::*;`.
pub mod prelude {
    pub use crate::Saml;
    pub use crate::{Connection, Error, Oidc, SsoServiceProvider, SsoUser};
    pub use crate::{HasSsoIdentities, Identity};
}
