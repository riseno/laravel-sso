//! `sso:prune`, scheduled hourly.

use laravel::console::{Console, clap};
use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;

use super::Organizations;
use crate::integrations::organization::organization;
use crate::models::login::LoginRow;

/// Delete the sign-ins whose callback never came, past their 10 minutes, and the SAML assertions
/// past the time they could be accepted, in every organization.
#[derive(clap::Parser)]
#[command(name = "sso:prune")]
pub(crate) struct Prune {
    #[command(flatten)]
    organizations: Organizations,
}

#[laravel::console::command]
impl Prune {
    async fn handle(self, console: &mut Console) -> laravel::Result<()> {
        let now = Timestamp::from(laravel::now());
        let pruned = self.organizations.each(|| prune(now)).await?;
        let logins: u64 = pruned.iter().map(|(logins, _)| logins).sum();
        let replays: u64 = pruned.iter().map(|(_, replays)| replays).sum();
        console.info(format!(
            "Sign-ins pruned: {logins}. Assertions pruned: {replays}."
        ));
        Ok(())
    }
}

/// The current organization's expired sign-ins and assertions, deleted, as how many of each.
async fn prune(now: Timestamp) -> laravel::Result<(u64, u64)> {
    let logins = LoginRow::in_organization()?
        .filter(LoginRow::expires_at.le(now))
        .delete()
        .await?;
    let replays = ReplayRow::query()
        .filter(ReplayRow::organization_id.eq(organization()?) & ReplayRow::expires_at.le(now))
        .delete()
        .await?;
    Ok((logins, replays))
}

/// A row of `sso_replays`: a SAML assertion a sign-in used, kept until it expires.
#[cfg_attr(
    feature = "organization",
    laravel_organization::belongs_to_organization
)]
#[model(table = "sso_replays")]
struct ReplayRow {
    pub id: String,
    #[default]
    pub organization_id: i64,
    pub connection_id: Uuid,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
}
