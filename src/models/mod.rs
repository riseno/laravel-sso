pub(crate) mod connection;
pub(crate) mod identity;
mod lifecycle;
pub(crate) mod login;
pub(crate) mod replay;
pub(crate) mod user;

pub use connection::{Connection, Driver, PendingRedirect, Settings, Status};
pub use identity::{HasSsoIdentities, Identity};
pub use user::SsoUser;

/// Each model's query in the current organization, which laravel-organization's guard asks of
/// every read and write of a scoped table.
macro_rules! in_organization {
    ($($model:ty),*) => {$(
        impl $model {
            pub(crate) fn in_organization() -> laravel::Result<laravel::db::Builder<Self>> {
                Ok(Self::query().filter(Self::organization_id.eq(crate::integrations::organization::organization()?)))
            }
        }
    )*};
}

in_organization!(
    connection::ConnectionRow,
    login::LoginRow,
    identity::IdentityRow,
    replay::ReplayRow
);
