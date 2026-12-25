//! The `organization` feature: each laravel-organization `Organization` sets up its own identity
//! providers. Without the feature, everything is organization `0`.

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
