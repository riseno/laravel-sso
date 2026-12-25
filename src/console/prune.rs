//! `sso:prune`, scheduled hourly.

use laravel::console::{Console, clap};
use laravel::time::Timestamp;

use super::Organizations;
use crate::models::login::LoginRow;
use crate::models::replay::ReplayRow;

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
    let replays = ReplayRow::in_organization()?
        .filter(ReplayRow::expires_at.le(now))
        .delete()
        .await?;
    Ok((logins, replays))
}
