//! The `organization` feature: each laravel-organization `Organization` sets up its own identity
//! providers. Without the feature, everything is organization `0`.

use crate::{Connection, Error};

/// The current organization's ID. Connections live in an organization, so none fails closed.
#[cfg(feature = "organization")]
pub(crate) fn organization() -> laravel::Result<i64> {
    laravel_organization::Organization::current()
        .map(|organization| organization.id)
        .ok_or_else(|| laravel_organization::Error::NoCurrentOrganization.into())
}

#[cfg(not(feature = "organization"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "fails without a current organization under the feature"
)]
pub(crate) fn organization() -> laravel::Result<i64> {
    Ok(0)
}

/// The current organization's slug, for a line that says whose a connection is: `None` without
/// the feature.
#[cfg(feature = "organization")]
pub(crate) fn slug() -> Option<String> {
    laravel_organization::Organization::current().map(|organization| organization.slug.clone())
}

#[cfg(not(feature = "organization"))]
pub(crate) fn slug() -> Option<String> {
    None
}

/// Whether `connection` is the current organization's: one read in another organization, or kept
/// from before, isn't checked there, nor outside any.
pub(crate) fn in_reach(connection: &Connection) -> laravel::Result<()> {
    if connection.organization_id != organization()? {
        return Err(Error::ConnectionNotFound {
            connection: connection.id,
        }
        .into());
    }
    Ok(())
}

/// Keeps a claimed sign-in and a replay row when the request then fails, which row-level security
/// rolls back otherwise: the request's writes stand, so a callback and an assertion work once.
#[cfg(feature = "organization")]
pub(crate) fn keep_writes() {
    laravel_organization::rls::commit_even_on_error();
}

#[cfg(not(feature = "organization"))]
pub(crate) fn keep_writes() {}
